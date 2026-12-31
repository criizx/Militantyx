"""Full end-to-end integration test: PCAP -> C++ militantyx extract -> labels -> preflight -> B0-B3 & N0/N1 -> compare."""

import json
import subprocess
from pathlib import Path

import pytest

from militantyx_ml.baselines import run_b0_baseline, run_host_baseline
from militantyx_ml.data import load_dataset
from militantyx_ml.evaluate import assert_test_disjoint, compute_metrics
from militantyx_ml.experiments import compare_result_dirs
from militantyx_ml.infer import load_checkpoint, score_dataset, write_records
from militantyx_ml.labels import join_and_split
from militantyx_ml.preflight import prepare_splits
from militantyx_ml.synthetic_pcap import generate_session_pcap
from militantyx_ml.train import train_autoencoder


@pytest.mark.parametrize("schema", ["v1", "v2"])
def test_full_cpp_extract_to_ml_pipeline(tmp_path, schema):
    repo_root = Path(__file__).resolve().parents[3]
    cpp_bin = repo_root / ".build" / "checks" / "militantyx"
    if not cpp_bin.exists():
        pytest.skip("C++ militantyx binary not built in .build/checks")

    sessions = [
        ("cap-train", "grp-train", "train", 6, ()),
        ("cap-val", "grp-val", "validation", 4, ()),
        ("cap-cal", "grp-cal", "calibration", 4, ()),
        ("cap-test", "grp-test", "test", 4, (1, 3)),
    ]

    graph_paths = []
    slice_paths = []
    label_lines = ["capture_id,host_ip,start_ms,end_ms,scenario,label"]
    split_lines = ["captures:"]

    for cap_id, grp_id, split_name, n_win, atk_wins in sessions:
        pcap_path = tmp_path / f"{cap_id}.pcap"
        generate_session_pcap(pcap_path, n_win, attack_windows=atk_wins)
        out_dir = tmp_path / "extracted" / cap_id
        res = subprocess.run(
            [
                str(cpp_bin),
                "extract",
                "--pcap",
                str(pcap_path),
                "--targets",
                "10.0.0.10,10.0.0.20",
                "--window-ms",
                "60000",
                "--origin-ms",
                "0",
                "--capture-id",
                cap_id,
                "--out",
                str(out_dir),
                *(
                    ["--feature-schema", "v2", "--history-windows", "5"]
                    if schema == "v2"
                    else ["--feature-schema", "v1"]
                ),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        ext = json.loads(res.stdout)
        assert ext["windows"] == n_win
        assert ext["rejected"] == 0
        graph_paths.append(out_dir / "graphs.json")
        slice_paths.append(out_dir / "flow-window-slices.ndjson")

        label_lines.append(f"{cap_id},*,0,{n_win * 60000},benign,0")
        for w in atk_wins:
            label_lines.append(
                f"{cap_id},10.0.0.10,{w * 60000},{(w + 1) * 60000},held_out_exfil,1"
            )
        split_lines.extend(
            [
                f"  {cap_id}:",
                f"    group_id: {grp_id}",
                f"    split: {split_name}",
            ]
        )

    split_lines.extend(["held_out_scenarios:", "  - held_out_exfil"])
    labels_csv = tmp_path / "labels.csv"
    labels_csv.write_text("\n".join(label_lines) + "\n", encoding="utf-8")
    split_yaml = tmp_path / "split.yaml"
    split_yaml.write_text("\n".join(split_lines) + "\n", encoding="utf-8")

    # 1. Join labels & create disjoint splits
    data_dir = tmp_path / "data"
    join_report = join_and_split(graph_paths, labels_csv, split_yaml, data_dir)
    assert join_report["splits"]["test"]["target_malicious"] == 2

    # 2. Preflight all 4 splits
    train_p = data_dir / "train.json"
    val_p = data_dir / "validation.json"
    cal_p = data_dir / "calibration.json"
    test_p = data_dir / "test.json"
    *_, preflight_report = prepare_splits(train_p, val_p, cal_p, test_p)
    assert preflight_report["status"] == "valid_research_v1"
    expected_features = 21 if schema == "v2" else 18
    assert len(load_dataset(train_p)["feature_names"]) == expected_features

    # 3. Run Isolation Forest baselines B0, B1, B2, B3
    res_dir = tmp_path / "results"
    b0 = run_b0_baseline(
        train_p, cal_p, test_p, slice_paths, res_dir / "B0", n_estimators=40, fpr=0.05
    )
    b1 = run_host_baseline(
        train_p,
        cal_p,
        test_p,
        "B1",
        res_dir / "B1",
        validation_path=val_p,
        n_estimators=40,
        fpr=0.05,
    )
    b2 = run_host_baseline(
        train_p,
        cal_p,
        test_p,
        "B2",
        res_dir / "B2",
        validation_path=val_p,
        n_estimators=40,
        fpr=0.05,
    )
    b3 = run_host_baseline(
        train_p,
        cal_p,
        test_p,
        "B3",
        res_dir / "B3",
        validation_path=val_p,
        n_estimators=40,
        fpr=0.05,
    )
    for m in (b0, b1, b2, b3):
        assert m["average_precision"] is not None
        assert "held_out_exfil" in m["by_scenario"]

    # 4. Train & evaluate N0 and N1
    for name, no_edges in (("N0", True), ("N1", False)):
        ckpt_path = tmp_path / "models" / f"{name}.pt"
        train_autoencoder(
            train_p,
            val_p,
            cal_p,
            ckpt_path,
            epochs=8,
            patience=4,
            hidden=16,
            latent=4,
            fpr=0.05,
            seed=42,
            no_edges=no_edges,
        )
        ckpt, model = load_checkpoint(ckpt_path)
        test_ds = load_dataset(test_p)
        assert_test_disjoint(ckpt, test_ds)
        recs = score_dataset(ckpt, model, test_ds)
        metrics = compute_metrics(recs, ckpt["threshold"])
        assert metrics["tp"] == 2 and metrics["recall"] == 1.0
        out = res_dir / name
        out.mkdir(parents=True)
        write_records(out / "scores.ndjson", recs)
        (out / "metrics.json").write_text(
            json.dumps(metrics, indent=2), encoding="utf-8"
        )

    # 5. Build comparison table with group bootstrap
    comparison = compare_result_dirs(
        [(v, res_dir / v) for v in ("B0", "B1", "B2", "B3", "N0", "N1")],
        n_resamples=30,
        seed=42,
    )
    assert len(comparison["rows"]) == 6
    assert "| N1 |" in comparison["markdown"]
    assert "| B0 |" in comparison["markdown"]
