"""Regression tests use fixed weights/fixtures; never invoke training or an optimizer."""

import copy
import json
import subprocess
import sys

import pytest
import torch

from militantyx_ml.data import load_dataset, tensors, validate_splits
from militantyx_ml.evaluate import assert_test_disjoint, compute_metrics
from militantyx_ml.infer import load_checkpoint, score_dataset
from militantyx_ml.model import GraphAutoencoder
from militantyx_ml.preflight import prepare_splits


def dataset(split="train"):
    return {
        "schema_version": 1,
        "window_ms": 60000,
        "feature_names": ["f"],
        "graphs": [
            {
                "capture_id": split,
                "group_id": split,
                "scenario": "fixture",
                "window_id": "0",
                "window_start_ms": 0,
                "window_end_ms": 60000,
                "node_ids": ["target", "context"],
                "x": [[2.0], [20.0]],
                "edges": [[0, 1]],
                "labels": [0, 0],
                "target_mask": [True, False],
                "evidence_refs": [["flow1"], []],
            }
        ],
    }


def write_data(tmp_path, data, name="data.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


@pytest.mark.parametrize(
    "key,value",
    [
        ("labels", [False, 0]),
        ("labels", [0.0, 0]),
        ("labels", [0, 2]),
        ("x", [["2", 0], [1]]),
        ("x", [[True], [0]]),
        ("x", [[float("nan")], [0]]),
        ("x", [[1e100], [0]]),
        ("edges", [[False, 1]]),
        ("edges", [[0, 2]]),
        ("edges", [[0, 1], [0, 1]]),
        ("edges", [[0, 0]]),
        ("window_start_ms", False),
        ("window_end_ms", 60000.0),
        ("target_mask", [1, 0]),
        ("target_mask", [False, False]),
        ("node_ids", ["", "context"]),
        ("evidence_refs", ["flow1", []]),
        ("evidence_refs", [["flow1", "flow1"], []]),
    ],
)
def test_invalid_graph_is_rejected(tmp_path, key, value):
    data = dataset()
    data["graphs"][0][key] = value
    with pytest.raises(ValueError):
        load_dataset(write_data(tmp_path, data))


@pytest.mark.parametrize(
    "key,value",
    [
        ("schema_version", True),
        ("feature_names", [1]),
        ("feature_names", ["f", "f"]),
        ("window_ms", True),
    ],
)
def test_invalid_header_is_rejected(tmp_path, key, value):
    data = dataset()
    data[key] = value
    with pytest.raises(ValueError):
        load_dataset(write_data(tmp_path, data))


def test_overlapping_windows_rejected(tmp_path):
    data = dataset()
    other = copy.deepcopy(data["graphs"][0])
    other.update(window_id="1", window_start_ms=30000, window_end_ms=90000)
    data["graphs"].append(other)
    with pytest.raises(ValueError, match="Overlapping"):
        load_dataset(write_data(tmp_path, data))


def test_labels_optional_only_for_inference(tmp_path):
    data = dataset()
    del data["graphs"][0]["labels"]
    del data["graphs"][0]["scenario"]
    del data["graphs"][0]["group_id"]
    path = write_data(tmp_path, data)
    with pytest.raises(ValueError):
        load_dataset(path)
    loaded = load_dataset(path, require_labels=False)
    assert loaded["graphs"][0]["labels"] == [-1, -1]
    assert loaded["graphs"][0]["scenario"] == "unlabeled"
    assert loaded["graphs"][0]["group_id"] == loaded["graphs"][0]["capture_id"]


def test_calibration_is_disjoint_and_normal():
    train, validation, calibration = [
        dataset(s) for s in ("train", "validation", "calibration")
    ]
    validate_splits(train, validation, calibration)
    calibration["graphs"][0]["group_id"] = "validation"
    with pytest.raises(ValueError, match="groups overlap"):
        validate_splits(train, validation, calibration)
    # Unknown context is allowed; unknown targets, malicious hosts and degraded
    # windows are not.
    calibration = dataset("calibration")
    calibration["graphs"][0]["labels"][1] = -1
    validate_splits(train, validation, calibration)
    for change in (
        lambda g: g["labels"].__setitem__(0, -1),
        lambda g: g["labels"].__setitem__(1, 1),
        lambda g: g.update(status="degraded", rejected_packets=1),
    ):
        calibration = dataset("calibration")
        change(calibration["graphs"][0])
        with pytest.raises(ValueError, match="verified-normal"):
            validate_splits(train, validation, calibration)


def checkpoint():
    model = GraphAutoencoder(1, hidden=2, latent=1)
    with torch.no_grad():
        for p in model.parameters():
            p.zero_()
    artifact = {
        "artifact_version": 2,
        "schema_version": 1,
        "model_config": {"features": 1, "hidden": 2, "latent": 1},
        "model_state": model.state_dict(),
        "feature_names": ["f"],
        "window_ms": 60000,
        "use_edges": True,
        "threshold": 1.0,
        "scaler": {"mean": [0.0], "std": [1.0]},
    }
    for split in ("train", "validation", "calibration"):
        for field in ("groups", "captures"):
            artifact[f"{split}_{field}"] = [split]
    return artifact, model


def test_context_high_score_cannot_alert():
    artifact, model = checkpoint()
    rows = score_dataset(artifact, model, dataset("test"))
    assert rows[0]["score"] == 4.0 and rows[0]["alert"]
    assert rows[1]["score"] == 400.0 and not rows[1]["alert"]


def test_strict_threshold_boundary():
    artifact, model = checkpoint()
    artifact["threshold"] = 4.0
    assert not score_dataset(artifact, model, dataset("test"))[0]["alert"]


def test_test_cannot_reuse_calibration():
    artifact, _ = checkpoint()
    with pytest.raises(ValueError, match="calibration"):
        assert_test_disjoint(artifact, dataset("calibration"))


@pytest.mark.parametrize(
    "key,value",
    [
        ("threshold", float("nan")),
        ("threshold", -1),
        ("scaler", {"mean": [0], "std": [0]}),
        ("artifact_version", 1),
    ],
)
def test_invalid_checkpoint_rejected(tmp_path, key, value):
    artifact, _ = checkpoint()
    artifact[key] = value
    path = tmp_path / "fixture.pt"
    torch.save(artifact, path)
    with pytest.raises(ValueError):
        load_checkpoint(path)


def test_unknown_labels_and_context_excluded_from_metrics():
    artifact, model = checkpoint()
    rows = score_dataset(artifact, model, dataset("test"))
    rows[0]["label"] = -1
    result = compute_metrics(rows, artifact["threshold"])
    assert result["known_labels"] == 0 and result["unknown_target_labels"] == 1
    assert result["precision"] is None and result["recall"] is None
    assert result["false_alerts_per_benign_node_hour"] is None


def test_degraded_windows_counted_but_outside_main_metrics():
    artifact, model = checkpoint()
    rows = score_dataset(artifact, model, dataset("test"))
    rows[0]["window_status"] = "degraded"
    result = compute_metrics(rows, artifact["threshold"])
    assert result["degraded_target_observations"] == 1
    assert result["known_labels"] == 0 and result["unknown_target_labels"] == 0
    assert result["false_alerts"] == 0 and result["benign_node_hours"] == 0


def test_benign_exposure_and_undefined_recall():
    artifact, model = checkpoint()
    rows = score_dataset(artifact, model, dataset("test"))
    result = compute_metrics(rows, artifact["threshold"])
    assert result["false_alerts"] == 1
    assert result["false_alerts_per_benign_node_hour"] == 60.0
    assert result["recall"] is None and result["average_precision"] is None


def test_preflight_does_not_construct_model(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("preflight must not create models or optimizers")

    monkeypatch.setattr(GraphAutoencoder, "__init__", forbidden)
    monkeypatch.setattr(torch.optim.AdamW, "__init__", forbidden)
    paths = [
        write_data(tmp_path, dataset(s), s + ".json")
        for s in ("train", "validation", "calibration", "test")
    ]
    *_, scaler, report = prepare_splits(*paths)
    assert scaler["mean"] == [11.0]
    assert report["training_started"] is False
    assert set(report["splits"]) == {"train", "validation", "calibration", "test"}


def test_nonfinite_standardization_rejected():
    with pytest.raises(ValueError, match="standardized"):
        tensors(dataset()["graphs"][0], {"mean": [0.0], "std": [1e-300]}, "cpu")


def test_cli_inference_and_evaluation_without_training(tmp_path):
    artifact, _ = checkpoint()
    path = tmp_path / "fixed.pt"
    torch.save(artifact, path)
    test = dataset("test")
    test_path = write_data(tmp_path, test)
    out = tmp_path / "evaluation"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "militantyx_ml.evaluate",
            "--checkpoint",
            str(path),
            "--test",
            str(test_path),
            "--output",
            str(out),
        ],
        check=True,
        capture_output=True,
    )
    assert json.loads((out / "metrics.json").read_text())["false_alerts"] == 1
    del test["graphs"][0]["labels"]
    input_path = write_data(tmp_path, test, "unlabeled.json")
    predictions = tmp_path / "inference.ndjson"
    args = [
        sys.executable,
        "-m",
        "militantyx_ml.infer",
        "--checkpoint",
        str(path),
        "--input",
        str(input_path),
        "--output",
        str(predictions),
    ]
    subprocess.run(args, check=True, capture_output=True)
    rows = [json.loads(line) for line in predictions.read_text().splitlines()]
    assert rows[0]["label"] == -1 and rows[1]["alert"] is False
    assert subprocess.run(args, capture_output=True).returncode != 0
