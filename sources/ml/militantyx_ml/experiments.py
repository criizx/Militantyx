"""Session-level bootstrap confidence intervals and comparison table builder (E1/E2)."""

import argparse
import json
from pathlib import Path

import numpy as np

from .evaluate import compute_metrics

TRACKED_METRICS = (
    "average_precision",
    "recall",
    "precision",
    "f1",
    "false_alerts_per_benign_node_hour",
)


def load_scores_ndjson(path):
    records = []
    with Path(path).open("r", encoding="utf-8") as stream:
        for line in stream:
            text = line.strip()
            if text:
                records.append(json.loads(text))
    return records


def bootstrap_ci_by_group(records, threshold, *, n_resamples=1000, ci=0.95, seed=42):
    """Bootstrap confidence intervals by independent group_id (session), not adjacent windows."""
    if n_resamples <= 0 or not (0 < ci < 1):
        raise ValueError("Invalid bootstrap parameters")
    by_group = {}
    for rec in records:
        gid = rec.get("group_id") or rec.get("capture_id")
        if not gid:
            raise ValueError(
                "Records require group_id or capture_id for group bootstrap"
            )
        by_group.setdefault(gid, []).append(rec)
    group_ids = sorted(by_group)
    n_groups = len(group_ids)
    point = compute_metrics(records, threshold)
    rng = np.random.default_rng(seed)
    samples = {name: [] for name in TRACKED_METRICS}
    for _ in range(n_resamples):
        drawn = rng.choice(n_groups, size=n_groups, replace=True)
        sampled_records = []
        for idx in drawn:
            sampled_records.extend(by_group[group_ids[int(idx)]])
        res = compute_metrics(sampled_records, threshold)
        for name in TRACKED_METRICS:
            val = res.get(name)
            if val is not None:
                samples[name].append(float(val))

    alpha = (1.0 - ci) / 2.0
    intervals = {}
    for name in TRACKED_METRICS:
        vals = samples[name]
        if vals:
            lo = float(np.quantile(vals, alpha))
            hi = float(np.quantile(vals, 1.0 - alpha))
            intervals[name] = {
                "point": point.get(name),
                "ci_low": lo,
                "ci_high": hi,
                "valid_resamples": len(vals),
            }
        else:
            intervals[name] = {
                "point": point.get(name),
                "ci_low": None,
                "ci_high": None,
                "valid_resamples": 0,
            }
    return {
        "n_groups": n_groups,
        "group_ids": group_ids,
        "n_resamples": n_resamples,
        "ci": ci,
        "seed": seed,
        "small_sample_warning": n_groups < 5,
        "metrics": intervals,
    }


def _fmt(value):
    if value is None:
        return "n/a"
    return f"{value:.4f}"


def compare_result_dirs(variant_dirs, *, n_resamples=0, seed=42):
    rows = []
    for variant, directory in variant_dirs:
        root = Path(directory)
        metrics = json.loads((root / "metrics.json").read_text(encoding="utf-8"))
        row = {
            "variant": variant,
            "threshold": metrics["threshold"],
            "ap": metrics["average_precision"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1": metrics["f1"],
            "fp_per_hour": metrics["false_alerts_per_benign_node_hour"],
            "tp": metrics["tp"],
            "fp": metrics["fp"],
            "fn": metrics["fn"],
            "tn": metrics["tn"],
            "scored_targets": metrics.get(
                "scored_target_observations", metrics["target_observations"]
            ),
            "not_applicable": metrics.get("not_applicable_target_observations", 0),
        }
        if n_resamples > 0 and (root / "scores.ndjson").exists():
            recs = load_scores_ndjson(root / "scores.ndjson")
            row["bootstrap"] = bootstrap_ci_by_group(
                recs, metrics["threshold"], n_resamples=n_resamples, seed=seed
            )
        rows.append(row)

    lines = [
        "| Variant | AP | Recall | Precision | F1 | FP / node-h | TP/FP/FN/TN | Scored (N/A) |",
        "|---|---:|---:|---:|---:|---:|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['variant']} | {_fmt(r['ap'])} | {_fmt(r['recall'])} | "
            f"{_fmt(r['precision'])} | {_fmt(r['f1'])} | {_fmt(r['fp_per_hour'])} | "
            f"{r['tp']}/{r['fp']}/{r['fn']}/{r['tn']} | "
            f"{r['scored_targets']} ({r['not_applicable']}) |"
        )
    return {"rows": rows, "markdown": "\n".join(lines)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run",
        action="append",
        required=True,
        help="Variant=ResultDir pair, e.g. --run B1=results/b1 --run N1=results/n1",
    )
    parser.add_argument("--bootstrap", type=int, default=0)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output-json")
    parser.add_argument("--output-md")
    args = parser.parse_args()
    pairs = []
    for item in args.run:
        if "=" not in item:
            parser.error(f"Expected VARIANT=DIR, got {item!r}")
        variant, path = item.split("=", 1)
        pairs.append((variant.strip(), path.strip()))
    for path in (args.output_json, args.output_md):
        if path and Path(path).exists():
            parser.error(f"Refusing to overwrite existing output: {path}")
    summary = compare_result_dirs(pairs, n_resamples=args.bootstrap, seed=args.seed)
    if args.output_json:
        with Path(args.output_json).open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(summary, indent=2, allow_nan=False))
    if args.output_md:
        with Path(args.output_md).open("x", encoding="utf-8") as stream:
            stream.write(summary["markdown"] + "\n")
    print(summary["markdown"])


if __name__ == "__main__":
    main()
