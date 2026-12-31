"""Held-out evaluation with explicit undefined metrics, scenario breakdown, and split leakage checks."""

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import average_precision_score

from .data import groups, load_dataset
from .infer import load_checkpoint, score_dataset, write_records


def assert_test_disjoint(checkpoint, test):
    for split in ("train", "validation", "calibration"):
        if set(checkpoint[f"{split}_groups"]) & set(groups(test)) or set(
            checkpoint[f"{split}_captures"]
        ) & {g["capture_id"] for g in test["graphs"]}:
            raise ValueError(f"Test overlaps with {split}")


def _metrics_for_targets(targets, threshold):
    scored_targets = [
        r
        for r in targets
        if r.get("status", "scored") == "scored" and r.get("score") is not None
    ]
    not_applicable = len(targets) - len(scored_targets)
    # Degraded windows (malformed packets inside) stay in scores.ndjson but are outside
    # the main comparable evaluation, like unknown labels; both are counted below.
    eligible = [r for r in scored_targets if r.get("window_status", "ok") == "ok"]
    known = [r for r in eligible if r["label"] != -1]
    labels = np.array([r["label"] for r in known], dtype=int)
    scores = np.array([r["score"] for r in known], dtype=float)
    predictions = scores > threshold if len(scores) else np.array([], dtype=bool)
    tp = int(np.sum(predictions & (labels == 1)))
    fp = int(np.sum(predictions & (labels == 0)))
    fn = int(np.sum(~predictions & (labels == 1)))
    tn = int(np.sum(~predictions & (labels == 0)))
    hours = sum(
        (r["window_end_ms"] - r["window_start_ms"]) / 3600000
        for r in known
        if r["label"] == 0
    )
    reasons = {}

    def ratio(name, numerator, denominator, reason):
        if denominator == 0:
            reasons[name] = reason
            return None
        return numerator / denominator

    ap = None
    if len(np.unique(labels)) == 2:
        ap = float(average_precision_score(labels, scores))
    else:
        reasons["average_precision"] = "requires both normal and malicious targets"
    return {
        "target_observations": len(targets),
        "degraded_target_observations": len(scored_targets) - len(eligible),
        "scored_target_observations": len(scored_targets),
        "not_applicable_target_observations": not_applicable,
        "known_labels": len(known),
        "unknown_target_labels": len(eligible) - len(known),
        "threshold": threshold,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": ratio(
            "precision", tp, tp + fp, "no predicted positives among known targets"
        ),
        "recall": ratio("recall", tp, tp + fn, "no known malicious targets"),
        "f1": ratio(
            "f1",
            2 * tp,
            2 * tp + fp + fn,
            "no actual or predicted positives among known targets",
        ),
        "average_precision": ap,
        "false_alerts": fp,
        "benign_node_hours": hours,
        "false_alerts_per_benign_node_hour": ratio(
            "false_alerts_per_benign_node_hour", fp, hours, "no known benign exposure"
        ),
        "undefined_metric_reasons": reasons,
    }


def compute_metrics(records, threshold):
    targets = [r for r in records if r["target"]]
    metrics = {"observations": len(records)}
    metrics.update(_metrics_for_targets(targets, threshold))
    by_scenario = {}
    scenarios = sorted({r.get("scenario", "unknown") for r in targets})
    for scenario in scenarios:
        subset = [r for r in targets if r.get("scenario", "unknown") == scenario]
        by_scenario[scenario] = _metrics_for_targets(subset, threshold)
    metrics["by_scenario"] = by_scenario
    return metrics


def evaluate_checkpoint(checkpoint_path, test_path, output_dir, *, device="cpu"):
    """Score a held-out test split and write scores.ndjson + metrics.json to a new dir."""
    torch.set_num_threads(1)
    checkpoint, model = load_checkpoint(checkpoint_path, device=device)
    test = load_dataset(test_path)
    assert_test_disjoint(checkpoint, test)
    records = score_dataset(checkpoint, model, test, device=device)
    metrics = compute_metrics(records, checkpoint["threshold"])
    metrics.update(
        variant="N1" if checkpoint["use_edges"] else "N0",
        test_sha256=test["sha256"],
        checkpoint_sha256=hashlib.sha256(
            Path(checkpoint_path).read_bytes()
        ).hexdigest(),
    )
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=False)
    write_records(output / "scores.ndjson", records)
    (output / "metrics.json").write_text(
        json.dumps(metrics, indent=2, allow_nan=False), encoding="utf-8"
    )
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", required=True)
    parser.add_argument("--test", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--device", choices=["cpu", "cuda", "mps"], default="cpu")
    args = parser.parse_args()
    try:
        metrics = evaluate_checkpoint(
            args.checkpoint, args.test, args.output, device=args.device
        )
    except (ValueError, FileExistsError) as exc:
        parser.error(str(exc))
    print(json.dumps(metrics, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
