"""Tests for training (N0/N1, E4 contamination/self-cleaning) and Isolation Forest baselines (B0-B3)."""

import json
import subprocess
import sys

import numpy as np
import pytest

from militantyx_ml.baselines import (
    _select_feature_indices,
    extract_flow_slice_features,
    run_b0_baseline,
    run_host_baseline,
)
from militantyx_ml.data import (
    HOST_WINDOW_V1_FEATURES,
    HOST_WINDOW_V2_FEATURES,
    fit_scaler,
    load_dataset,
)
from militantyx_ml.evaluate import compute_metrics
from militantyx_ml.infer import load_checkpoint, score_dataset
from militantyx_ml.train import train_autoencoder


def _make_v1_dataset(
    split,
    n_graphs=8,
    *,
    anomalous_every=None,
    scenario="verified-benign",
    attack_scenario="c2-beacon",
    context_scale=1.0,
    seed=123,
    include_idle_target=False,
    feature_names=HOST_WINDOW_V1_FEATURES,
):
    rng = np.random.default_rng(seed)
    graphs = []
    for k in range(n_graphs):
        n_nodes = 4
        x = rng.normal(0.0, 0.15, (n_nodes, len(feature_names)))
        x[2:] *= context_scale
        labels = [0] * n_nodes
        scen = scenario
        refs = [
            [f"f-{split}-{k}-0"],
            [f"f-{split}-{k}-1"],
            [f"f-{split}-{k}-0"],
            [f"f-{split}-{k}-1"],
        ]
        if include_idle_target and k % 2 == 1:
            refs[1] = []
        if anomalous_every is not None and k % anomalous_every == 0:
            x[0] += 8.0
            labels[0] = 1
            scen = attack_scenario
        graphs.append(
            {
                "capture_id": f"cap-{split}-{k // 4}",
                "group_id": f"grp-{split}-{k // 4}",
                "scenario": scen,
                "window_id": str(k),
                "window_start_ms": k * 60000,
                "window_end_ms": (k + 1) * 60000,
                "node_ids": ["10.0.0.10", "10.0.0.20", "198.51.100.1", "198.51.100.2"],
                "x": x.tolist(),
                "edges": [[0, 2], [2, 0], [1, 3], [3, 1]],
                "edge_ip_bytes": [1200, 4800, 300, 900],
                "target_mask": [True, True, False, False],
                "labels": labels,
                "evidence_refs": refs,
            }
        )
    return {
        "schema_version": 1,
        "window_ms": 60000,
        "feature_names": list(feature_names),
        "graphs": graphs,
    }


def _write_json(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def _make_splits(
    tmp_path,
    *,
    contaminate_train=False,
    include_idle_target=False,
    feature_names=HOST_WINDOW_V1_FEATURES,
):
    paths = {}
    paths["train"] = _write_json(
        tmp_path / "train.json",
        _make_v1_dataset(
            "train",
            n_graphs=12,
            anomalous_every=4 if contaminate_train else None,
            seed=10,
            include_idle_target=include_idle_target,
            feature_names=feature_names,
        ),
    )
    paths["validation"] = _write_json(
        tmp_path / "validation.json",
        _make_v1_dataset(
            "validation",
            n_graphs=6,
            seed=20,
            include_idle_target=include_idle_target,
            feature_names=feature_names,
        ),
    )
    paths["calibration"] = _write_json(
        tmp_path / "calibration.json",
        _make_v1_dataset(
            "calibration",
            n_graphs=6,
            seed=30,
            include_idle_target=include_idle_target,
            feature_names=feature_names,
        ),
    )
    paths["test"] = _write_json(
        tmp_path / "test.json",
        _make_v1_dataset(
            "test",
            n_graphs=8,
            anomalous_every=2,
            seed=40,
            include_idle_target=include_idle_target,
            feature_names=feature_names,
        ),
    )
    return paths


def test_scaler_scope_targets_excludes_context():
    ds = _make_v1_dataset("train", n_graphs=4, context_scale=100.0, seed=7)
    all_scaler = fit_scaler(ds, scope="all")
    target_scaler = fit_scaler(ds, scope="targets")
    assert max(target_scaler["std"]) < 1.0
    assert max(all_scaler["std"]) > 10.0


def test_train_autoencoder_n1_and_n0_reproducible_and_evaluate(tmp_path):
    splits = _make_splits(tmp_path)
    ckpt_n1_a = tmp_path / "n1_a.pt"
    ckpt_n1_b = tmp_path / "n1_b.pt"
    ckpt_n0 = tmp_path / "n0.pt"

    sum_a = train_autoencoder(
        splits["train"],
        splits["validation"],
        splits["calibration"],
        ckpt_n1_a,
        epochs=6,
        patience=3,
        hidden=16,
        latent=4,
        seed=42,
    )
    sum_b = train_autoencoder(
        splits["train"],
        splits["validation"],
        splits["calibration"],
        ckpt_n1_b,
        epochs=6,
        patience=3,
        hidden=16,
        latent=4,
        seed=42,
    )
    assert sum_a["threshold"] == pytest.approx(sum_b["threshold"])
    assert sum_a["validation_loss"] == pytest.approx(sum_b["validation_loss"])
    assert sum_a["use_edges"] is True

    sum_n0 = train_autoencoder(
        splits["train"],
        splits["validation"],
        splits["calibration"],
        ckpt_n0,
        epochs=6,
        patience=3,
        hidden=16,
        latent=4,
        seed=42,
        no_edges=True,
        scaler_scope="targets",
    )
    assert sum_n0["use_edges"] is False
    assert sum_n0["scaler_scope"] == "targets"

    ckpt, model = load_checkpoint(ckpt_n1_a)
    assert ckpt["model_config"]["latent_relu"] is False
    test_ds = load_dataset(splits["test"])
    records = score_dataset(ckpt, model, test_ds)
    metrics = compute_metrics(records, ckpt["threshold"])
    assert metrics["tp"] >= 1
    assert (
        metrics["average_precision"] is not None and metrics["average_precision"] > 0.8
    )
    assert "c2-beacon" in metrics["by_scenario"]
    assert "verified-benign" in metrics["by_scenario"]

    # Also verify CLI evaluate works with --device cpu
    eval_out = tmp_path / "eval_n1"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "militantyx_ml.evaluate",
            "--checkpoint",
            str(ckpt_n1_a),
            "--test",
            str(splits["test"]),
            "--output",
            str(eval_out),
            "--device",
            "cpu",
        ],
        check=True,
        capture_output=True,
    )
    saved = json.loads((eval_out / "metrics.json").read_text(encoding="utf-8"))
    assert saved["tp"] == metrics["tp"]


def test_train_e4_contamination_and_self_cleaning(tmp_path):
    splits = _make_splits(tmp_path, contaminate_train=True)
    with pytest.raises(ValueError, match="verified-normal"):
        train_autoencoder(
            splits["train"],
            splits["validation"],
            splits["calibration"],
            tmp_path / "rejected.pt",
            epochs=3,
            hidden=8,
            latent=4,
        )

    out = tmp_path / "e4_cleaned.pt"
    summary = train_autoencoder(
        splits["train"],
        splits["validation"],
        splits["calibration"],
        out,
        epochs=4,
        patience=2,
        hidden=8,
        latent=4,
        contamination_experiment=True,
        self_clean_drop_fraction=0.15,
        seed=42,
    )
    assert summary["contamination_experiment"] is True
    assert summary["train_contamination"]["contaminated_target_nodes"] == 3
    assert summary["self_cleaning"]["enabled"] is True
    assert summary["self_cleaning"]["dropped_targets"] == 3
    assert summary["self_cleaning"]["pass1_validation_loss"] is not None


@pytest.mark.parametrize(
    "variant,expected_dim",
    [("B1", 12), ("B2", 6), ("B3", 18)],
)
def test_host_baselines_b1_b2_b3(tmp_path, variant, expected_dim):
    splits = _make_splits(tmp_path)
    out_dir = tmp_path / f"res_{variant}"
    metrics = run_host_baseline(
        splits["train"],
        splits["calibration"],
        splits["test"],
        variant,
        out_dir,
        validation_path=splits["validation"],
        n_estimators=50,
        fpr=0.05,
        seed=42,
    )
    assert len(metrics["baseline"]["feature_names"]) == expected_dim
    assert metrics["average_precision"] is not None
    assert (out_dir / "scores.ndjson").exists()
    assert (out_dir / "metrics.json").exists()
    assert (out_dir / "baseline.json").exists()
    assert "c2-beacon" in metrics["by_scenario"]


def test_baseline_e4_contamination_and_self_cleaning(tmp_path):
    splits = _make_splits(tmp_path, contaminate_train=True)
    with pytest.raises(ValueError, match="verified-normal"):
        run_host_baseline(
            splits["train"],
            splits["calibration"],
            splits["test"],
            "B3",
            tmp_path / "fail_b3",
            n_estimators=30,
        )
    metrics = run_host_baseline(
        splits["train"],
        splits["calibration"],
        splits["test"],
        "B3",
        tmp_path / "e4_b3",
        n_estimators=30,
        contamination_experiment=True,
        self_clean_drop_fraction=0.15,
    )
    assert metrics["baseline"]["contamination_experiment"] is True
    assert metrics["baseline"]["self_cleaning"]["dropped_targets"] == 3


def test_b0_flow_slice_symmetry_dedup_and_idle_not_applicable(tmp_path):
    base_slice = {
        "packets_a": 10,
        "ip_bytes_a": 1200,
        "packets_b": 3,
        "ip_bytes_b": 400,
        "duration_ms": 5000,
        "packet_ip_size_mean": 123.0,
        "packet_ip_size_std": 20.0,
        "packet_iat_mean_ms": 100.0,
        "packet_iat_std_ms": 15.0,
        "missing_iat": False,
        "protocol": 6,
    }
    swapped = {
        **base_slice,
        "packets_a": 3,
        "ip_bytes_a": 400,
        "packets_b": 10,
        "ip_bytes_b": 1200,
    }
    assert extract_flow_slice_features(base_slice) == extract_flow_slice_features(
        swapped
    )

    splits = _make_splits(tmp_path, include_idle_target=True)
    rng = np.random.default_rng(99)
    slices_path = tmp_path / "slices.ndjson"
    lines = []
    seen = set()
    for split_name in ("train", "validation", "calibration", "test"):
        ds = json.loads(splits[split_name].read_text(encoding="utf-8"))
        for g in ds["graphs"]:
            # Also share one flow slice across both targets in train to verify deduplication.
            if split_name == "train" and g["window_id"] == "0":
                g["evidence_refs"][1] = list(g["evidence_refs"][0])
            for node_idx, refs in enumerate(g["evidence_refs"]):
                is_mal = g["labels"][node_idx] == 1
                for fid in refs:
                    key = (g["capture_id"], g["window_id"], fid)
                    if key in seen:
                        continue
                    seen.add(key)
                    mult = 50 if is_mal else 1
                    lines.append(
                        json.dumps(
                            {
                                "capture_id": g["capture_id"],
                                "window_id": g["window_id"],
                                "flow_id": fid,
                                "packets_a": int(rng.integers(2, 8)) * mult,
                                "ip_bytes_a": int(rng.integers(120, 600)) * mult,
                                "packets_b": int(rng.integers(1, 5)) * mult,
                                "ip_bytes_b": int(rng.integers(60, 300)) * mult,
                                "duration_ms": float(rng.uniform(100, 1000)) * mult,
                                "packet_ip_size_mean": float(rng.uniform(60, 120))
                                * (5 if is_mal else 1),
                                "packet_ip_size_std": float(rng.uniform(5, 25)),
                                "packet_iat_mean_ms": float(rng.uniform(10, 80)),
                                "packet_iat_std_ms": float(rng.uniform(1, 10)),
                                "missing_iat": False,
                                "protocol": 6,
                            }
                        )
                    )
        if split_name == "train":
            splits["train"].write_text(json.dumps(ds), encoding="utf-8")
    slices_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    out_dir = tmp_path / "res_b0"
    metrics = run_b0_baseline(
        splits["train"],
        splits["calibration"],
        splits["test"],
        [slices_path],
        out_dir,
        n_estimators=50,
        fpr=0.05,
        seed=42,
    )
    # Test has 8 graphs * 2 targets = 16 target observations; 4 odd windows have 1 idle target each.
    assert metrics["target_observations"] == 16
    assert metrics["not_applicable_target_observations"] == 4
    assert metrics["scored_target_observations"] == 12
    assert metrics["average_precision"] is not None
    # Verify deduplication in train: 12 graphs, 6 have 2 targets, 6 have 1 target = 18 refs, minus 1 shared = 17 unique slices.
    assert metrics["baseline"]["train_slices"] == 17


def test_select_feature_indices_v1_and_v2():
    v1, v2 = list(HOST_WINDOW_V1_FEATURES), list(HOST_WINDOW_V2_FEATURES)
    assert len(v2) == 21 and v2[:18] == v1
    assert _select_feature_indices(v1, "B3")[0] == list(range(18))
    assert _select_feature_indices(v2, "B1")[0] == list(range(0, 12))
    assert _select_feature_indices(v2, "B2")[0] == list(range(12, 18))
    idx, names = _select_feature_indices(v2, "B3")
    assert idx == list(range(21)) and names == v2


def test_v2_21_feature_pipeline_train_infer_evaluate_baseline(tmp_path):
    splits = _make_splits(tmp_path, feature_names=HOST_WINDOW_V2_FEATURES)
    ckpt_path = tmp_path / "v2.pt"
    train_autoencoder(
        splits["train"],
        splits["validation"],
        splits["calibration"],
        ckpt_path,
        epochs=3,
        patience=2,
        hidden=8,
        latent=3,
        fpr=0.05,
        seed=42,
    )
    ckpt, model = load_checkpoint(ckpt_path)
    assert ckpt["model_config"]["features"] == 21
    assert list(ckpt["feature_names"]) == list(HOST_WINDOW_V2_FEATURES)
    records = score_dataset(ckpt, model, load_dataset(splits["test"]))
    metrics = compute_metrics(records, ckpt["threshold"])
    assert metrics["average_precision"] is not None
    for variant, dim in (("B1", 12), ("B2", 6), ("B3", 21)):
        result = run_host_baseline(
            splits["train"],
            splits["calibration"],
            splits["test"],
            variant,
            tmp_path / f"res_{variant}",
            validation_path=splits["validation"],
            n_estimators=20,
            fpr=0.05,
            seed=42,
        )
        assert len(result["baseline"]["feature_names"]) == dim


def test_train_options_context_pruning_robust_scaler_and_score_features(tmp_path):
    splits = _make_splits(tmp_path)
    ckpt_path = tmp_path / "opts.pt"
    summary = train_autoencoder(
        splits["train"],
        splits["validation"],
        splits["calibration"],
        ckpt_path,
        epochs=3,
        patience=2,
        hidden=8,
        latent=4,
        batch_graphs=4,
        context_top_k=1,
        scaler_kind="robust",
    )
    assert summary["context_top_k"] == 1 and summary["scaler_kind"] == "robust"
    assert summary["edge_weight"] == "log1p_bytes" and summary["batch_graphs"] == 4
    assert "missing_iat" not in summary["score_features"]
    assert len(summary["score_features"]) == len(HOST_WINDOW_V1_FEATURES) - 1
    ckpt, model = load_checkpoint(ckpt_path)
    assert ckpt["artifact_version"] == 3
    records = score_dataset(ckpt, model, load_dataset(splits["test"]))
    # Each test graph keeps both targets and the context host with most bytes to them.
    by_window = {}
    for r in records:
        by_window.setdefault(r["window_id"], []).append(r["node_id"])
        assert "missing_iat" not in r["top_residual_features"]
        assert r["window_status"] == "ok"
    assert all(
        nodes == ["10.0.0.10", "10.0.0.20", "198.51.100.1"]
        for nodes in by_window.values()
    )


def test_edge_weighting_requires_edge_bytes(tmp_path):
    splits = _make_splits(tmp_path)
    for name in ("train", "validation", "calibration"):
        data = json.loads(splits[name].read_text())
        for graph in data["graphs"]:
            del graph["edge_ip_bytes"]
        splits[name].write_text(json.dumps(data))
    args = dict(epochs=2, patience=1, hidden=8, latent=4)
    with pytest.raises(ValueError, match="edge_ip_bytes"):
        train_autoencoder(
            splits["train"],
            splits["validation"],
            splits["calibration"],
            tmp_path / "weighted.pt",
            **args,
        )
    for kwargs in ({"edge_weight": "none"}, {"no_edges": True}):
        out = tmp_path / f"ok-{len(kwargs)}-{next(iter(kwargs))}.pt"
        train_autoencoder(
            splits["train"],
            splits["validation"],
            splits["calibration"],
            out,
            **args,
            **kwargs,
        )


def test_legacy_v2_checkpoint_keeps_unweighted_all_feature_scores(tmp_path):
    import torch

    splits = _make_splits(tmp_path)
    ckpt_path = tmp_path / "v3.pt"
    train_autoencoder(
        splits["train"],
        splits["validation"],
        splits["calibration"],
        ckpt_path,
        epochs=2,
        patience=1,
        hidden=8,
        latent=4,
    )
    artifact = torch.load(ckpt_path, weights_only=True)
    for key in ("edge_weight", "context_top_k", "score_features", "scaler_kind"):
        del artifact[key]
    artifact["artifact_version"] = 2
    legacy_path = tmp_path / "v2.pt"
    torch.save(artifact, legacy_path)
    ckpt, model = load_checkpoint(legacy_path)
    assert ckpt["edge_weight"] == "none" and ckpt["context_top_k"] is None
    assert ckpt["score_features"] == list(HOST_WINDOW_V1_FEATURES)
    records = score_dataset(ckpt, model, load_dataset(splits["test"]))
    assert len(records) == 8 * 4
