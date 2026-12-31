"""Isolation Forest baselines (B0 flow-slices, B1 traffic-only, B2 graph-only, B3 combined)."""

import argparse
import json
import math
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

from .data import (
    FLOW_SLICE_V1_FEATURES,
    GRAPH_V1_FEATURES,
    HOST_WINDOW_V1_FEATURES,
    HOST_WINDOW_V2_FEATURES,
    TRAFFIC_V1_FEATURES,
    fit_scaler,
    groups,
    load_dataset,
    train_contamination_summary,
    validate_splits,
)
from .evaluate import compute_metrics
from .infer import write_records

HOST_VARIANTS = ("B1", "B2", "B3")
ALL_VARIANTS = ("B0", "B1", "B2", "B3")


def _select_feature_indices(feature_names, variant):
    if variant == "B3":
        return list(range(len(feature_names))), list(feature_names)
    if list(feature_names) in (
        list(HOST_WINDOW_V1_FEATURES),
        list(HOST_WINDOW_V2_FEATURES),
    ):
        # v2 appends history features 19-21, which only B3 uses.
        wanted = TRAFFIC_V1_FEATURES if variant == "B1" else GRAPH_V1_FEATURES
        indices = [feature_names.index(name) for name in wanted]
        return indices, list(wanted)
    if variant == "B1":
        indices = [
            i for i, name in enumerate(feature_names) if name in TRAFFIC_V1_FEATURES
        ]
    else:
        indices = [
            i for i, name in enumerate(feature_names) if name in GRAPH_V1_FEATURES
        ]
    if not indices:
        raise ValueError(
            f"Variant {variant} requires host-window-v1 traffic/graph feature names"
        )
    return indices, [feature_names[i] for i in indices]


def _extract_host_matrix(dataset, indices, scaler, *, targets_only=False):
    rows = []
    meta = []
    mean = np.asarray(scaler["mean"], dtype=np.float64)[indices]
    std = np.asarray(scaler["std"], dtype=np.float64)[indices]
    for graph in dataset["graphs"]:
        x_full = np.asarray(graph["x"], dtype=np.float64)
        x_sub = (x_full[:, indices] - mean) / std
        if not np.isfinite(x_sub).all():
            raise ValueError("Nonfinite standardized features in baseline")
        for i, node_id in enumerate(graph["node_ids"]):
            if targets_only and not graph["target_mask"][i]:
                continue
            rows.append(x_sub[i])
            meta.append(
                {
                    "capture_id": graph["capture_id"],
                    "group_id": graph["group_id"],
                    "scenario": graph["scenario"],
                    "window_id": graph["window_id"],
                    "node_id": node_id,
                    "window_start_ms": graph["window_start_ms"],
                    "window_end_ms": graph["window_end_ms"],
                    "window_status": graph.get("status", "ok"),
                    "label": graph["labels"][i],
                    "target": graph["target_mask"][i],
                    "evidence_refs": graph["evidence_refs"][i],
                }
            )
    matrix = (
        np.asarray(rows, dtype=np.float64)
        if rows
        else np.empty((0, len(indices)), dtype=np.float64)
    )
    return matrix, meta


def _fit_iforest(x_train, *, n_estimators, seed):
    if len(x_train) == 0:
        raise ValueError("Cannot fit IsolationForest on zero training rows")
    max_samples = min(256, len(x_train))
    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=max_samples,
        random_state=seed,
        n_jobs=1,
    )
    model.fit(x_train)
    return model


def _anomaly_scores(model, x):
    if len(x) == 0:
        return np.array([], dtype=np.float64)
    # Invert score_samples so higher score = more anomalous, matching N0/N1.
    scores = -model.score_samples(x)
    if not np.isfinite(scores).all():
        raise ValueError("Nonfinite IsolationForest anomaly scores")
    return scores


def _validate_host_splits(
    train, calibration, test, validation=None, *, allow_train_contamination=False
):
    validate_splits(
        train,
        validation,
        calibration,
        test,
        allow_train_contamination=allow_train_contamination,
    )


def run_host_baseline(
    train_path,
    calibration_path,
    test_path,
    variant,
    output_dir,
    *,
    validation_path=None,
    n_estimators=200,
    fpr=0.01,
    seed=42,
    contamination_experiment=False,
    self_clean_drop_fraction=0.0,
    scaler_scope="all",
):
    if variant not in HOST_VARIANTS:
        raise ValueError(f"Expected host variant in {HOST_VARIANTS}, got {variant!r}")
    if (
        not (0 < fpr < 1 and 0 <= self_clean_drop_fraction < 0.5)
        or n_estimators <= 0
        or not 0 <= seed < 2**32
    ):
        raise ValueError("Invalid baseline parameters")
    train = load_dataset(train_path)
    calibration = load_dataset(calibration_path)
    test = load_dataset(test_path)
    validation = load_dataset(validation_path) if validation_path else None
    _validate_host_splits(
        train,
        calibration,
        test,
        validation,
        allow_train_contamination=contamination_experiment,
    )
    indices, selected_names = _select_feature_indices(train["feature_names"], variant)
    scaler = fit_scaler(train, scope=scaler_scope)
    x_train, _ = _extract_host_matrix(train, indices, scaler, targets_only=True)
    model = _fit_iforest(x_train, n_estimators=n_estimators, seed=seed)

    self_clean_info = {
        "enabled": bool(self_clean_drop_fraction > 0),
        "drop_fraction": float(self_clean_drop_fraction),
        "dropped_targets": 0,
        "total_targets": len(x_train),
    }
    if self_clean_drop_fraction > 0:
        train_scores = _anomaly_scores(model, x_train)
        drop_count = int(np.floor(len(x_train) * self_clean_drop_fraction))
        if drop_count >= len(x_train):
            raise ValueError("Self-cleaning would drop all training targets")
        order = np.argsort(-train_scores, kind="stable")
        keep_mask = np.ones(len(x_train), dtype=bool)
        keep_mask[order[:drop_count]] = False
        self_clean_info["dropped_targets"] = drop_count
        model = _fit_iforest(x_train[keep_mask], n_estimators=n_estimators, seed=seed)

    x_cal, _ = _extract_host_matrix(calibration, indices, scaler, targets_only=True)
    if not len(x_cal):
        raise ValueError("calibration split has no target nodes")
    cal_scores = _anomaly_scores(model, x_cal)
    threshold = float(np.quantile(cal_scores, 1 - fpr, method="higher"))

    x_test, test_meta = _extract_host_matrix(test, indices, scaler, targets_only=False)
    test_scores = _anomaly_scores(model, x_test)
    records = []
    for row, score in zip(test_meta, test_scores.tolist()):
        records.append(
            {
                **row,
                "status": "scored",
                "score": float(score),
                "threshold": threshold,
                "alert": bool(row["target"] and score > threshold),
                "top_residual_features": [],
                "top_residual_values": [],
            }
        )
    metrics = compute_metrics(records, threshold)
    summary = {
        "variant": variant,
        "method": "IsolationForest",
        "feature_names": selected_names,
        "n_estimators": n_estimators,
        "max_samples": min(256, len(x_train)),
        "seed": seed,
        "requested_fpr": fpr,
        "threshold": threshold,
        "threshold_source": "independent_normal_calibration",
        "normal_calibration_nodes": len(cal_scores),
        "empirical_calibration_fpr": float(np.mean(cal_scores > threshold)),
        "scaler_scope": scaler_scope,
        "contamination_experiment": bool(contamination_experiment),
        "train_contamination": train_contamination_summary(train),
        "self_cleaning": self_clean_info,
        "train_groups": groups(train),
        "calibration_groups": groups(calibration),
        "test_groups": groups(test),
        "train_sha256": train["sha256"],
        "calibration_sha256": calibration["sha256"],
        "test_sha256": test["sha256"],
    }
    metrics["baseline"] = summary

    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=False)
    write_records(out_root / "scores.ndjson", records)
    (out_root / "metrics.json").write_text(
        json.dumps(metrics, indent=2, allow_nan=False), encoding="utf-8"
    )
    (out_root / "baseline.json").write_text(
        json.dumps(summary, indent=2, allow_nan=False), encoding="utf-8"
    )
    return metrics


def extract_flow_slice_features(flow_slice):
    """Compute flow-slice-v1 (12 features) per DEVELOPMENT_SPEC §10.2.

    Orders the two directional sides by (packets, ip_bytes) descending so d0/d1
    preserve per-direction pairing without leaking numerical IP order (A/B).
    """
    side_a = (int(flow_slice["packets_a"]), int(flow_slice["ip_bytes_a"]))
    side_b = (int(flow_slice["packets_b"]), int(flow_slice["ip_bytes_b"]))
    if min(side_a[0], side_a[1], side_b[0], side_b[1]) < 0:
        raise ValueError("Flow slice packet/byte counters must be non-negative")
    d0, d1 = (side_a, side_b) if side_a >= side_b else (side_b, side_a)
    duration_ms = float(flow_slice["duration_ms"])
    size_mean = float(flow_slice["packet_ip_size_mean"])
    size_std = float(flow_slice["packet_ip_size_std"])
    iat_mean_ms = float(flow_slice["packet_iat_mean_ms"])
    iat_std_ms = float(flow_slice["packet_iat_std_ms"])
    missing_iat = 1.0 if bool(flow_slice["missing_iat"]) else 0.0
    proto = int(flow_slice["protocol"])
    if proto not in (6, 17):
        raise ValueError(f"Unsupported flow slice protocol: {proto}")
    vals = [
        math.log1p(d0[0]),
        math.log1p(d1[0]),
        math.log1p(d0[1]),
        math.log1p(d1[1]),
        math.log1p(max(0.0, duration_ms)),
        math.log1p(max(0.0, size_mean)),
        math.log1p(max(0.0, size_std)),
        math.log1p(max(0.0, iat_mean_ms)),
        math.log1p(max(0.0, iat_std_ms)),
        missing_iat,
        1.0 if proto == 6 else 0.0,
        1.0 if proto == 17 else 0.0,
    ]
    if not all(math.isfinite(v) for v in vals):
        raise ValueError("Nonfinite flow slice feature")
    return vals


def _load_flow_slices(path):
    slices = {}
    with Path(path).open("r", encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, start=1):
            text = line.strip()
            if not text:
                continue
            item = json.loads(text)
            key = (
                str(item["capture_id"]),
                str(item["window_id"]),
                str(item["flow_id"]),
            )
            if key in slices:
                raise ValueError(
                    f"Duplicate flow slice {key} at line {line_no} of {path}"
                )
            slices[key] = extract_flow_slice_features(item)
    return slices


def _collect_b0_train_rows(train_dataset, slice_map):
    seen_slices = set()
    rows = []
    for graph in train_dataset["graphs"]:
        cap = graph["capture_id"]
        win = graph["window_id"]
        for is_target, refs in zip(graph["target_mask"], graph["evidence_refs"]):
            if not is_target:
                continue
            for flow_id in refs:
                key = (cap, win, flow_id)
                if key in seen_slices:
                    # Do not double-count a slice shared by two target hosts.
                    continue
                if key not in slice_map:
                    raise ValueError(f"Missing flow slice for reference {key}")
                seen_slices.add(key)
                rows.append(slice_map[key])
    if not rows:
        raise ValueError("No flow slices available in B0 train split")
    return np.asarray(rows, dtype=np.float64)


def _score_b0_dataset(dataset, slice_map, model, mean, std, threshold=None):
    records = []
    target_scores = []
    for graph in dataset["graphs"]:
        cap = graph["capture_id"]
        win = graph["window_id"]
        for i, node_id in enumerate(graph["node_ids"]):
            is_target = graph["target_mask"][i]
            refs = graph["evidence_refs"][i]
            if not refs:
                status = "not_applicable"
                score = None
                alert = False
            else:
                slice_rows = []
                for flow_id in refs:
                    key = (cap, win, flow_id)
                    if key not in slice_map:
                        raise ValueError(f"Missing flow slice for reference {key}")
                    slice_rows.append(slice_map[key])
                x_s = (np.asarray(slice_rows, dtype=np.float64) - mean) / std
                slice_scores = _anomaly_scores(model, x_s)
                score = float(np.max(slice_scores))
                status = "scored"
                alert = bool(is_target and threshold is not None and score > threshold)
                if is_target:
                    target_scores.append(score)
            records.append(
                {
                    "capture_id": cap,
                    "group_id": graph["group_id"],
                    "scenario": graph["scenario"],
                    "window_id": win,
                    "node_id": node_id,
                    "window_start_ms": graph["window_start_ms"],
                    "window_end_ms": graph["window_end_ms"],
                    "window_status": graph.get("status", "ok"),
                    "label": graph["labels"][i],
                    "status": status,
                    "score": score,
                    "threshold": threshold,
                    "target": is_target,
                    "alert": alert,
                    "evidence_refs": refs,
                    "top_residual_features": [],
                    "top_residual_values": [],
                }
            )
    return records, np.asarray(target_scores, dtype=np.float64)


def run_b0_baseline(
    train_path,
    calibration_path,
    test_path,
    slices_paths,
    output_dir,
    *,
    validation_path=None,
    n_estimators=200,
    fpr=0.01,
    seed=42,
    contamination_experiment=False,
):
    if not (0 < fpr < 1) or n_estimators <= 0 or not 0 <= seed < 2**32:
        raise ValueError("Invalid B0 baseline parameters")
    train = load_dataset(train_path)
    calibration = load_dataset(calibration_path)
    test = load_dataset(test_path)
    validation = load_dataset(validation_path) if validation_path else None
    _validate_host_splits(
        train,
        calibration,
        test,
        validation,
        allow_train_contamination=contamination_experiment,
    )
    slice_map = {}
    for p in slices_paths:
        loaded = _load_flow_slices(p)
        overlap = set(slice_map) & set(loaded)
        if overlap:
            raise ValueError(f"Duplicate flow slices across files: {len(overlap)}")
        slice_map.update(loaded)

    raw_train = _collect_b0_train_rows(train, slice_map)
    mean = raw_train.mean(axis=0)
    std = raw_train.std(axis=0)
    std = np.where(std < 1e-6, 1.0, std)
    x_train = (raw_train - mean) / std
    model = _fit_iforest(x_train, n_estimators=n_estimators, seed=seed)

    # Calibrate threshold AFTER host-window max aggregation on calibration split.
    _, cal_scores = _score_b0_dataset(calibration, slice_map, model, mean, std)
    if len(cal_scores) == 0:
        raise ValueError("No non-empty calibration target windows for B0")
    threshold = float(np.quantile(cal_scores, 1 - fpr, method="higher"))

    records, _ = _score_b0_dataset(
        test, slice_map, model, mean, std, threshold=threshold
    )
    metrics = compute_metrics(records, threshold)
    summary = {
        "variant": "B0",
        "method": "IsolationForest(flow-slice-v1, max aggregation)",
        "feature_names": list(FLOW_SLICE_V1_FEATURES),
        "n_estimators": n_estimators,
        "max_samples": min(256, len(x_train)),
        "train_slices": len(x_train),
        "seed": seed,
        "requested_fpr": fpr,
        "threshold": threshold,
        "threshold_source": "independent_normal_calibration_post_max_aggregation",
        "normal_calibration_nodes": len(cal_scores),
        "empirical_calibration_fpr": float(np.mean(cal_scores > threshold)),
        "contamination_experiment": bool(contamination_experiment),
        "train_contamination": train_contamination_summary(train),
        "train_groups": groups(train),
        "calibration_groups": groups(calibration),
        "test_groups": groups(test),
        "train_sha256": train["sha256"],
        "calibration_sha256": calibration["sha256"],
        "test_sha256": test["sha256"],
    }
    metrics["baseline"] = summary

    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=False)
    write_records(out_root / "scores.ndjson", records)
    (out_root / "metrics.json").write_text(
        json.dumps(metrics, indent=2, allow_nan=False), encoding="utf-8"
    )
    (out_root / "baseline.json").write_text(
        json.dumps(summary, indent=2, allow_nan=False), encoding="utf-8"
    )
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", required=True)
    parser.add_argument("--validation")
    parser.add_argument("--calibration", required=True)
    parser.add_argument("--test", required=True)
    parser.add_argument("--variant", choices=list(ALL_VARIANTS), required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument(
        "--slices", nargs="+", help="Required for B0: flow-window-slices NDJSON"
    )
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--fpr", type=float, default=0.01)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--contamination-experiment", action="store_true")
    parser.add_argument("--self-clean-drop-fraction", type=float, default=0.0)
    parser.add_argument("--scaler-scope", choices=["all", "targets"], default="all")
    args = parser.parse_args()
    try:
        if args.variant == "B0":
            if not args.slices:
                raise ValueError("--slices is required for variant B0")
            metrics = run_b0_baseline(
                args.train,
                args.calibration,
                args.test,
                args.slices,
                args.output,
                validation_path=args.validation,
                n_estimators=args.n_estimators,
                fpr=args.fpr,
                seed=args.seed,
                contamination_experiment=args.contamination_experiment,
            )
        else:
            metrics = run_host_baseline(
                args.train,
                args.calibration,
                args.test,
                args.variant,
                args.output,
                validation_path=args.validation,
                n_estimators=args.n_estimators,
                fpr=args.fpr,
                seed=args.seed,
                contamination_experiment=args.contamination_experiment,
                self_clean_drop_fraction=args.self_clean_drop_fraction,
                scaler_scope=args.scaler_scope,
            )
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(metrics, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
