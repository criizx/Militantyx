"""Experiment orchestrator: unit tests for aggregation + config, E2E on synthetic PCAPs."""

import copy
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from militantyx_ml.run_experiments import (
    ExperimentError,
    build_comparison,
    build_pairs,
    build_row,
    common_cohort,
    main,
    paired_delta,
    render_markdown,
    run_experiments,
    select_pool_graphs,
    summarize_values,
    validate_config,
)
from militantyx_ml.synthetic_pcap import generate_session_pcap

REPO_ROOT = Path(__file__).resolve().parents[3]
CPP_BIN = REPO_ROOT / ".build" / "checks" / "militantyx"
HOSTS = ("10.0.0.10", "10.0.0.20")
EXTRACT_ARGS = [
    "--targets",
    ",".join(HOSTS),
    "--window-ms",
    "60000",
    "--origin-ms",
    "0",
]
SEEDS = [42, 43]
CMP_KEYS = ("tp", "fp", "fn", "tn", "recall", "precision", "average_precision")


# ---------------------------------------------------------------- unit tests


def _metrics(recall, ap=None, tp=1, fn=1):
    scen = {
        "tp": tp,
        "fn": fn,
        "fp": 0,
        "tn": 3,
        "recall": recall,
    }
    return {
        "recall": recall,
        "average_precision": ap,
        "precision": 1.0,
        "f1": None,
        "false_alerts_per_benign_node_hour": 0.0,
        "by_scenario": {
            "s1": scen,
            "benign": {**scen, "tp": 0, "fn": 0, "recall": None},
        },
    }


def _rec(group, window, node, label, score, *, status="scored"):
    return {
        "capture_id": group,
        "group_id": group,
        "window_id": window,
        "node_id": node,
        "window_start_ms": 0,
        "window_end_ms": 60000,
        "window_status": "ok",
        "target": True,
        "label": label,
        "status": status,
        "score": score,
        "scenario": "s1" if label == 1 else "benign",
    }


def test_paired_delta_uses_common_cohort_and_paired_ci():
    # B0-like run: the idle malicious window is not_applicable. B1 scores it low (FN).
    a = [
        _rec("g1", "0", "h1", 1, 0.9),
        _rec("g1", "1", "h1", 1, None, status="not_applicable"),
        _rec("g1", "0", "h2", 0, 0.1),
        _rec("g2", "0", "h1", 1, 0.8),
        _rec("g2", "0", "h2", 0, 0.2),
    ]
    b = [
        _rec("g1", "0", "h1", 1, 0.9),
        _rec("g1", "1", "h1", 1, 0.0),
        _rec("g1", "0", "h2", 0, 0.1),
        _rec("g2", "0", "h1", 1, 0.3),
        _rec("g2", "0", "h2", 0, 0.2),
    ]
    ca, cb = common_cohort(a, b)
    assert len(ca) == len(cb) == 4  # the idle window is outside the common cohort
    res = paired_delta(a, 0.5, b, 0.5, n_resamples=50, seed=1)
    assert res["common_targets"] == 4
    # Common cohort: a recalls 2/2, b recalls 1/2 -> delta -0.5 (marginals would give 2/2 vs 1/3).
    assert res["delta"]["recall"] == pytest.approx(-0.5)
    ci = res["ci"]["recall"]
    assert ci["ci_low"] <= -0.5 <= ci["ci_high"] and ci["valid_resamples"] == 50
    # One group: no interval.
    one = paired_delta(a[:3], 0.5, b[:3], 0.5, n_resamples=50, seed=1)
    assert one["ci"]["recall"] is None


def test_summarize_values_null_handling():
    out = summarize_values([0.5, None, 1.0])
    assert out["mean"] == pytest.approx(0.75)
    assert out["std"] == pytest.approx(0.25)  # population std
    assert out["values"] == [0.5, None, 1.0]
    empty = summarize_values([None, None])
    assert empty["mean"] is None and empty["std"] is None
    assert summarize_values([0.3])["std"] == 0.0


def test_build_row_and_pairs_and_markdown():
    cis = {"recall": {"ci_low": 0.1, "ci_high": 0.9}}
    row_a = build_row(
        "B1", "B1", {}, ["B1-s1", "B1-s2"], [_metrics(0.5), _metrics(1.0)], cis, 1
    )
    row_b = build_row(
        "B3", "B3", {}, ["B3-s1", "B3-s2"], [_metrics(1.0, 0.8), _metrics(None, None)]
    )
    assert row_a["metrics"]["recall"]["mean"] == pytest.approx(0.75)
    assert row_a["metrics"]["recall"]["ci_low"] == 0.1
    assert row_a["metrics"]["recall"]["ci_seed"] == 1
    assert row_a["metrics"]["average_precision"]["mean"] is None
    assert row_a["metrics"]["average_precision"]["ci_low"] is None
    assert row_b["metrics"]["recall"]["values"] == [1.0, None]
    assert row_b["metrics"]["recall"]["std"] == 0.0
    sc = row_a["by_scenario"]
    assert sc["s1"]["known_malicious"] == 2 and sc["s1"]["known_normal"] == 3
    assert sc["benign"]["known_malicious"] == 0
    assert sc["benign"]["recall"]["mean"] is None

    pairs = build_pairs([row_a, row_b])
    assert [(p["a"], p["b"]) for p in pairs] == [("B1", "B3")]
    assert pairs[0]["delta"]["recall"] == pytest.approx(1.0 - 0.75)
    assert pairs[0]["delta"]["average_precision"] is None  # a has no mean

    grid_row = build_row(
        "B3 p=5%", "B3", {"contamination": 0.05}, ["x"], [_metrics(1.0)]
    )
    assert build_pairs([row_a, grid_row]) == []

    cfg = {"synthetic": True, "fpr": 0.01, "seeds": [1, 2]}
    boot = {"n_resamples": 0, "ci": None, "n_groups": 1, "small_sample_warning": True}
    comp = build_comparison("e1", [row_a, row_b], cfg=cfg, bootstrap_info=boot)
    assert comp["schema"] == "militantyx-comparison-v1"
    assert set(comp) == {
        "schema", "experiment", "synthetic", "fpr", "seeds", "rows", "pairs",
        "bootstrap", "notes",
    }  # fmt: skip
    assert any("synthetic" in n for n in comp["notes"])
    md = render_markdown(comp)
    assert "| B1 |" in md and "s1" in md and "Is the neural" not in md
    json.dumps(comp, allow_nan=False)


def _graph(cap, win, labels, targets):
    return {
        "capture_id": cap,
        "window_id": win,
        "labels": labels,
        "target_mask": targets,
        "scenario": "x",
    }


def test_select_pool_graphs_fraction_and_order():
    clean = [_graph("c", "w0", [0, 0], [True, True])]
    # Decimal window ids sort wrongly as strings ("10" < "9"): order is chronological.
    pool = []
    for i in (10, 9, 8):
        graph = _graph("p", str(i), [1, 1], [True, True])
        graph["window_start_ms"] = i * 60000
        pool.append(graph)
    chosen, info = select_pool_graphs(clean, pool, 0.0)
    assert chosen == [] and info["achieved"] == 0.0
    chosen, info = select_pool_graphs(clean, pool, 0.6)
    assert [g["window_id"] for g in chosen] == ["8", "9"]
    assert info["achieved"] == pytest.approx(4 / 6)
    with pytest.raises(ExperimentError, match="too small"):
        select_pool_graphs(clean, pool[:1], 0.9)


def _raw_config():
    return {
        "graphs": ["g.json"],
        "slices": ["s.ndjson"],
        "labels": "l.csv",
        "split": "s.yaml",
        "variants": ["B0", "N1"],
        "seeds": [1],
    }


def test_config_validation_strict():
    cfg = validate_config(_raw_config())
    assert cfg["fpr"] == 0.01 and cfg["bootstrap"] == 1000 and cfg["e4"] is None
    assert cfg["autoencoder"]["hidden"] == 64
    assert cfg["autoencoder"]["edge_weight"] == "log1p_bytes"
    assert cfg["autoencoder"]["batch_graphs"] == 16
    assert cfg["autoencoder"]["context_top_k"] is None
    assert cfg["feature_subset"] == "all"
    assert cfg["exclude_history_warmup"] is False
    with pytest.raises(ExperimentError, match="exclude_history_warmup"):
        validate_config({**_raw_config(), "exclude_history_warmup": "yes"})
    raw = _raw_config()
    raw["feature_subset"] = "v1"
    raw["autoencoder"] = {"context_top_k": 8, "scaler": "robust", "score_exclude": []}
    cfg = validate_config(raw)
    assert cfg["feature_subset"] == "v1" and cfg["autoencoder"]["score_exclude"] == []
    cases = [
        ("bogus", 1),
        ("feature_subset", "v3"),
        ("autoencoder", {"edge_weight": "bytes"}),
        ("autoencoder", {"context_top_k": -1}),
        ("autoencoder", {"batch_graphs": 0}),
        ("autoencoder", {"scaler": "minmax"}),
        ("iforest", {"n_trees": 3}),
        ("autoencoder", {"epoch": 3}),
        ("fpr", 1.5),
        ("seeds", [1, 1]),
        ("variants", ["B9"]),
        ("synthetic", "yes"),
        ("e4", {"fractions": [0.1], "variants": ["B3"], "pool_graphs": ["p"]}),
        ("e5", {"extractor": "x", "extract_args": ["--out", "d"], "test_pcaps": {"c": "p"},
                "attacker_ips": ["10.0.0.1"], "delays_s": [0], "pads_bytes": [0],
                "variants": ["B0"]}),
    ]  # fmt: skip
    for key, value in cases:
        raw = _raw_config()
        raw[key] = value
        with pytest.raises(ExperimentError):
            validate_config(raw)
    raw = _raw_config()
    del raw["slices"]
    with pytest.raises(ExperimentError, match="slices"):
        validate_config(raw)


def test_refuses_existing_out(tmp_path):
    config = tmp_path / "c.yaml"
    config.write_text(yaml.safe_dump(_raw_config()), encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(ExperimentError, match="already exists"):
        run_experiments(config, out)
    with pytest.raises(SystemExit):
        main(["--config", str(config), "--out", str(out)])
    assert list(out.iterdir()) == []


# ------------------------------------------------------------ end-to-end


def _extract(pcap, cap_id, out_dir):
    res = subprocess.run(
        [str(CPP_BIN), "extract", "--pcap", str(pcap), "--out", str(out_dir),
         "--capture-id", cap_id, *EXTRACT_ARGS],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    assert json.loads(res.stdout)["rejected"] == 0


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    if not CPP_BIN.exists():
        pytest.skip("C++ militantyx binary not built in .build/checks")
    root = tmp_path_factory.mktemp("orchestrator")
    sessions = [
        ("cap-train", "grp-train", "train", 6, ()),
        ("cap-val", "grp-val", "validation", 4, ()),
        ("cap-cal", "grp-cal", "calibration", 4, ()),
        ("cap-test", "grp-test", "test", 4, (1, 3)),
    ]
    graphs, slices, pcaps = [], [], {}
    labels = ["capture_id,host_ip,start_ms,end_ms,scenario,label"]
    split = ["captures:"]
    for i, (cap, grp, name, n_win, attack) in enumerate(sessions):
        pcap = root / f"{cap}.pcap"
        generate_session_pcap(pcap, n_win, attack_windows=attack, background_seed=i)
        out = root / "extracted" / cap
        _extract(pcap, cap, out)
        graphs.append(str(out / "graphs.json"))
        slices.append(str(out / "flow-window-slices.ndjson"))
        pcaps[cap] = pcap
        labels.append(f"{cap},*,0,{n_win * 60000},benign,0")
        for w in attack:
            labels.append(
                f"{cap},10.0.0.10,{w * 60000},{(w + 1) * 60000},held_out_exfil,1"
            )
        split += [f"  {cap}:", f"    group_id: {grp}", f"    split: {name}"]
    # Contamination pool: every window attacked on both hosts.
    pool_pcap = root / "cap-pool.pcap"
    generate_session_pcap(pool_pcap, 6, attack_windows=range(6), background_seed=9)
    pool_out = root / "extracted" / "cap-pool"
    _extract(pool_pcap, "cap-pool", pool_out)

    def pool_labels(scenario):
        lines = ["capture_id,host_ip,start_ms,end_ms,scenario,label"]
        lines.append("cap-pool,*,0,360000,benign,0")
        lines += [f"cap-pool,{h},0,360000,{scenario},1" for h in HOSTS]
        path = root / f"pool-labels-{scenario}.csv"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(path)

    labels_csv = root / "labels.csv"
    labels_csv.write_text("\n".join(labels) + "\n", encoding="utf-8")
    split_yaml = root / "split.yaml"
    split_yaml.write_text(
        "\n".join(split + ["held_out_scenarios:", "  - held_out_exfil"]) + "\n",
        encoding="utf-8",
    )
    split_open = root / "split-open.yaml"  # no held-out declaration
    split_open.write_text("\n".join(split) + "\n", encoding="utf-8")
    config = {
        "name": "tiny",
        "graphs": graphs,
        "slices": slices,
        "labels": str(labels_csv),
        "split": str(split_yaml),
        "variants": ["B0", "B1", "B2", "B3", "N0", "N1"],
        "seeds": SEEDS,
        "fpr": 0.05,
        "bootstrap": 20,
        "synthetic": True,
        "iforest": {"n_estimators": 20},
        "autoencoder": {"epochs": 3, "patience": 2, "hidden": 8, "latent": 4},
        "e4": {
            "fractions": [0.0, 0.3],
            "variants": ["B3", "N1"],
            "pool_graphs": [str(pool_out / "graphs.json")],
            "pool_labels": pool_labels("pool_attack"),
            "self_clean_drop_fraction": 0.1,
        },
        "e5": {
            "extractor": str(CPP_BIN),
            "extract_args": EXTRACT_ARGS,
            "test_pcaps": {"cap-test": str(pcaps["cap-test"])},
            "attacker_ips": ["10.0.0.10"],
            "delays_s": [0, 0.5],
            "pads_bytes": [0],
            "variants": ["B3", "N1"],
        },
    }
    return {
        "root": root,
        "config": config,
        "split_open": str(split_open),
        "overlap_labels": pool_labels("held_out_exfil"),
    }


def _write_config(world, name, config):
    path = world["root"] / name
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def full_run(world):
    config = _write_config(world, "full.yaml", world["config"])
    out = world["root"] / "full-out"
    summary = run_experiments(config, out)
    return out, summary


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def test_full_run_layout_and_provenance(full_run):
    out, summary = full_run
    assert summary["preflight"] == "valid_research_v1"
    assert set(summary["experiments"]) == {"e1", "e4", "e5"}
    resolved = _load(out / "config.resolved.json")
    assert resolved["git"]["commit"] is None or len(resolved["git"]["commit"]) == 40
    assert isinstance(resolved["git"]["dirty"], (bool, type(None)))
    assert {"python", "torch", "sklearn"} <= set(resolved["versions"])
    assert all(len(h) == 64 for h in resolved["input_sha256"].values())
    assert resolved["settings"]["seeds"] == SEEDS
    assert (out / "data" / "test.json").is_file()
    assert (out / "models" / "N1-s42.pt").is_file()


def _check_schema(directory, experiment, n_rows):
    comp = _load(directory / "comparison.json")
    assert comp["schema"] == "militantyx-comparison-v1"
    assert comp["experiment"] == experiment
    assert comp["synthetic"] is True and comp["fpr"] == 0.05
    assert comp["seeds"] == SEEDS
    assert len(comp["rows"]) == n_rows
    for row in comp["rows"]:
        assert {"label", "variant", "params", "runs", "metrics", "by_scenario"} <= set(
            row
        )
        assert len(row["runs"]) == len(SEEDS)
        for run in row["runs"]:
            assert (directory / run / "metrics.json").is_file()
            assert (directory / run / "scores.ndjson").is_file()
        for name in ("recall", "precision", "f1", "average_precision",
                     "false_alerts_per_benign_node_hour"):  # fmt: skip
            entry = row["metrics"][name]
            assert {"mean", "std", "values", "ci_low", "ci_high", "ci_seed"} <= set(
                entry
            )
            assert len(entry["values"]) == len(SEEDS)
    assert comp["bootstrap"]["n_resamples"] == 20
    assert (directory / "comparison.md").read_text().startswith("# ")
    meta = _load(directory / "dashboard_meta.json")
    assert meta["synthetic"] is True and meta["title"] == f"tiny {experiment.upper()}"
    return comp


def test_e1_comparison(full_run):
    out, _ = full_run
    comp = _check_schema(out / "e1", "e1", 6)
    assert [r["variant"] for r in comp["rows"]] == ["B0", "B1", "B2", "B3", "N0", "N1"]
    assert [(p["a"], p["b"]) for p in comp["pairs"]] == [
        ("B0", "B1"), ("B1", "B3"), ("N0", "N1"), ("B3", "N1"),
    ]  # fmt: skip
    for pair in comp["pairs"]:
        assert pair["cohort"] == "common" and pair["common_targets"] > 0
        assert pair["delta_ci"]["recall"] is None  # one test group: no interval
    n1 = next(r for r in comp["rows"] if r["variant"] == "N1")
    assert n1["by_scenario"]["held_out_exfil"]["known_malicious"] == 2
    # One independent test group: a group bootstrap cannot estimate an interval.
    assert comp["bootstrap"]["n_groups"] == 1
    assert n1["metrics"]["recall"]["ci_low"] is None
    assert n1["metrics"]["recall"]["ci_seed"] is None
    assert any("only one independent test group" in note for note in comp["notes"])
    assert n1["runs"] == ["N1-s42", "N1-s43"]


def _same_metrics(a, b):
    ma, mb = _load(a / "metrics.json"), _load(b / "metrics.json")
    for key in CMP_KEYS:
        assert ma[key] == mb[key], key
    assert ma["by_scenario"] == mb["by_scenario"]


def test_e4_contamination(full_run):
    out, _ = full_run
    comp = _check_schema(out / "e4", "e4", 8)  # 2 variants x 2 p x (plain, clean)
    params = {json.dumps(r["params"], sort_keys=True) for r in comp["rows"]}
    assert '{"contamination": 0.0}' in params
    assert '{"contamination": 0.3, "self_clean_drop_fraction": 0.1}' in params
    stats = _load(out / "e4" / "contamination.json")
    assert stats["0"]["achieved"] == 0.0
    assert stats["30"]["achieved"] >= 0.3 and stats["30"]["pool_graphs_added"] > 0
    for variant in ("B3", "N1"):
        for seed in SEEDS:
            _same_metrics(
                out / "e4" / f"{variant}-p0-s{seed}", out / "e1" / f"{variant}-s{seed}"
            )
    contaminated = _load(out / "e4" / "B3-p30-s42" / "metrics.json")["baseline"]
    assert contaminated["contamination_experiment"] is True
    assert contaminated["train_contamination"]["contaminated_target_nodes"] > 0


def test_e5_zero_perturbation_reproduces_e1(full_run):
    out, _ = full_run
    comp = _check_schema(out / "e5", "e5", 4)  # 2 variants x 2 delays x 1 pad
    assert {tuple(r["params"].items()) for r in comp["rows"]} == {
        (("delay_s", 0.0), ("pad_bytes", 0)),
        (("delay_s", 0.5), ("pad_bytes", 0)),
    }
    for variant in ("B3", "N1"):
        for seed in SEEDS:
            _same_metrics(
                out / "e5" / f"{variant}-d0-k0-s{seed}",
                out / "e1" / f"{variant}-s{seed}",
            )
    assert (out / "work" / "e5" / "d0.5-k0" / "cap-test" / "perturb.json").is_file()


def test_pool_scenario_overlap_aborts(world):
    config = copy.deepcopy(world["config"])
    config.update(variants=["B1"], seeds=[42], bootstrap=0, split=world["split_open"])
    config["e5"] = None
    config["e4"]["variants"] = ["B3"]
    config["e4"]["pool_labels"] = world["overlap_labels"]
    path = _write_config(world, "overlap.yaml", config)
    with pytest.raises(ExperimentError, match="overlap"):
        run_experiments(path, world["root"] / "overlap-out")


def test_held_out_pool_scenario_aborts(world):
    config = copy.deepcopy(world["config"])
    config.update(variants=["B1"], seeds=[42], bootstrap=0)
    config["e5"] = None
    config["e4"]["variants"] = ["B3"]
    config["e4"]["pool_labels"] = world["overlap_labels"]
    path = _write_config(world, "heldout.yaml", config)
    with pytest.raises(ExperimentError, match="leaked|overlap"):
        run_experiments(path, world["root"] / "heldout-out")


def test_unknown_config_key_errors(world):
    config = copy.deepcopy(world["config"])
    config["e4"]["fractons"] = [0.1]
    path = _write_config(world, "typo.yaml", config)
    with pytest.raises(ExperimentError, match="fractons"):
        run_experiments(path, world["root"] / "typo-out")
    assert not (world["root"] / "typo-out").exists()
