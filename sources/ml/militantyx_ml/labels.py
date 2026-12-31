"""Join host+interval ground truth (labels.csv) onto extracted graphs and create disjoint splits."""

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .data import (
    FEATURE_SUBSETS,
    load_dataset,
    select_features,
    validate_dataset_object,
    validate_splits,
    write_dataset,
)

VALID_SPLITS = ("train", "validation", "calibration", "test")


def _parse_timestamp_ms(raw):
    text = str(raw).strip()
    if not text:
        raise ValueError("Empty timestamp in labels.csv")
    try:
        return int(text)
    except ValueError:
        pass
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(round(dt.timestamp() * 1000))


def load_labels_csv(path):
    rows = []
    with Path(path).open("r", encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames:
            raise ValueError("labels.csv has no header")
        fields = set(reader.fieldnames)
        start_col = "start_ms" if "start_ms" in fields else "start"
        end_col = "end_ms" if "end_ms" in fields else "end"
        required = {"capture_id", "host_ip", start_col, end_col, "scenario", "label"}
        missing = required - fields
        if missing:
            raise ValueError(f"labels.csv missing columns: {sorted(missing)}")
        for line_no, raw in enumerate(reader, start=2):
            capture_id = raw["capture_id"].strip()
            host_ip = raw["host_ip"].strip()
            scenario = raw["scenario"].strip()
            if not capture_id or not host_ip or not scenario:
                raise ValueError(f"labels.csv line {line_no}: empty required string")
            start_ms = _parse_timestamp_ms(raw[start_col])
            end_ms = _parse_timestamp_ms(raw[end_col])
            if end_ms < start_ms:
                raise ValueError(
                    f"labels.csv line {line_no}: end ({end_ms}) < start ({start_ms})"
                )
            try:
                label = int(raw["label"].strip())
            except ValueError as exc:
                raise ValueError(
                    f"labels.csv line {line_no}: non-integer label"
                ) from exc
            if label not in (-1, 0, 1):
                raise ValueError(f"labels.csv line {line_no}: label must be -1, 0 or 1")
            rows.append(
                {
                    "capture_id": capture_id,
                    "host_ip": host_ip,
                    "start_ms": start_ms,
                    "end_ms": end_ms,
                    "scenario": scenario,
                    "label": label,
                }
            )
    return rows


def load_split_manifest(path):
    raw_path = Path(path)
    text = raw_path.read_text(encoding="utf-8")
    if raw_path.suffix.lower() == ".json":
        manifest = json.loads(text)
    else:
        manifest = yaml.safe_load(text)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("captures"), dict):
        raise ValueError("Split manifest must be an object with a 'captures' mapping")
    captures = {}
    group_to_split = {}
    for capture_id, meta in manifest["captures"].items():
        if not isinstance(capture_id, str) or not capture_id.strip():
            raise ValueError("Invalid capture_id in split manifest")
        if not isinstance(meta, dict):
            raise ValueError(f"Split entry for {capture_id} must be an object")
        split = meta.get("split")
        group_id = meta.get("group_id", capture_id)
        if split not in VALID_SPLITS:
            raise ValueError(
                f"Capture {capture_id} has invalid split {split!r}; expected one of {VALID_SPLITS}"
            )
        if not isinstance(group_id, str) or not group_id.strip():
            raise ValueError(f"Capture {capture_id} has invalid group_id")
        prev_split = group_to_split.setdefault(group_id, split)
        if prev_split != split:
            raise ValueError(
                f"Group {group_id!r} assigned to multiple splits ({prev_split}, {split})"
            )
        captures[capture_id] = {"split": split, "group_id": group_id}
    held_out = manifest.get("held_out_scenarios", [])
    if not isinstance(held_out, list) or not all(
        isinstance(s, str) and s.strip() for s in held_out
    ):
        raise ValueError("held_out_scenarios must be a list of nonempty strings")
    return {"captures": captures, "held_out_scenarios": sorted(set(held_out))}


def _overlaps(start_ms, end_ms, win_start, win_end):
    if start_ms == end_ms:
        return win_start <= start_ms < win_end
    return start_ms < win_end and end_ms > win_start


def _covers_interval(intervals, win_start, win_end):
    clipped = []
    for start, end in intervals:
        lo = max(start, win_start)
        hi = min(end, win_end)
        if lo < hi:
            clipped.append((lo, hi))
    if not clipped:
        return False
    clipped.sort()
    covered_end = clipped[0][0]
    if covered_end > win_start:
        return False
    for lo, hi in clipped:
        if lo > covered_end:
            return False
        if hi > covered_end:
            covered_end = hi
    return covered_end >= win_end


def _resolve_node_label(exact_rows, wildcard_rows, win_start, win_end):
    """Resolve one host-window label.

    Exact host rows are consulted first; capture-wide ``*`` rows only if no exact
    row overlaps the window. Within the chosen row set (DESIGN 5.1: a window is
    malicious if it overlaps a malicious interval):
      1. any overlapping label-1 row -> 1 (scenario = '+'-joined sorted label-1 scenarios);
      2. else any overlapping label--1 row -> -1;
      3. else 0 only if label-0 rows fully cover the window, otherwise -1.
    An infected host also produces benign/background traffic, so 1 beats 0 and -1.
    """

    def _hits(rows):
        return [
            r for r in rows if _overlaps(r["start_ms"], r["end_ms"], win_start, win_end)
        ]

    hits = _hits(exact_rows) or _hits(wildcard_rows)
    if not hits:
        return -1, None
    malicious = sorted({r["scenario"] for r in hits if r["label"] == 1})
    if malicious:
        return 1, "+".join(malicious)
    if any(r["label"] == -1 for r in hits):
        return -1, None
    zero_rows = [r for r in hits if r["label"] == 0]
    if zero_rows and _covers_interval(
        [(r["start_ms"], r["end_ms"]) for r in zero_rows], win_start, win_end
    ):
        return 0, "+".join(sorted({r["scenario"] for r in zero_rows}))
    # Partial normal coverage without full window confirmation -> unknown.
    return -1, None


def join_and_split(
    graph_paths,
    labels_path,
    split_path,
    output_dir,
    *,
    allow_train_contamination=False,
    feature_subset="all",
    exclude_history_warmup=False,
):
    """Join labels onto graphs and write the four splits.

    ``exclude_history_warmup`` drops host-window-v2 windows whose history is still in
    warm-up (``history_complete: false``, fewer than H preceding windows in the capture)
    from every split, counted as ``warmup_dropped``; graphs without the field (v1 or old
    extractions) are an error then, so the option never silently does nothing.
    """
    datasets = [
        select_features(load_dataset(p, require_labels=False), feature_subset)
        for p in graph_paths
    ]
    if not datasets:
        raise ValueError("At least one graphs.json input is required")
    feature_names = datasets[0]["feature_names"]
    window_ms = datasets[0]["window_ms"]
    for ds in datasets[1:]:
        if ds["feature_names"] != feature_names:
            raise ValueError("All input graphs.json files must share feature_names")
        if ds["window_ms"] != window_ms:
            raise ValueError("All input graphs.json files must share window_ms")

    label_rows = load_labels_csv(labels_path)
    split_manifest = load_split_manifest(split_path)
    captures_meta = split_manifest["captures"]
    held_out = set(split_manifest["held_out_scenarios"])

    exact_index = {}
    wildcard_index = {}
    for row in label_rows:
        if row["host_ip"] == "*":
            wildcard_index.setdefault(row["capture_id"], []).append(row)
        else:
            exact_index.setdefault((row["capture_id"], row["host_ip"]), []).append(row)

    buckets = {name: [] for name in VALID_SPLITS}
    stats = {
        name: {
            "graphs": 0,
            "target_normal": 0,
            "target_malicious": 0,
            "target_unknown": 0,
            "degraded_dropped": 0,
            "warmup_dropped": 0,
            "scenarios": {},
        }
        for name in VALID_SPLITS
    }

    for ds in datasets:
        # Graphs are mutated in place: each input file is loaded fresh for this join.
        for graph in ds["graphs"]:
            capture_id = graph["capture_id"]
            if capture_id not in captures_meta:
                raise ValueError(f"Capture {capture_id!r} missing from split manifest")
            entry = captures_meta[capture_id]
            split_name = entry["split"]
            graph["group_id"] = entry["group_id"]
            win_start = graph["window_start_ms"]
            win_end = graph["window_end_ms"]
            node_labels = []
            malicious_scenarios = set()
            normal_scenarios = set()
            for node_id, is_target in zip(graph["node_ids"], graph["target_mask"]):
                lbl, scen = _resolve_node_label(
                    exact_index.get((capture_id, node_id), ()),
                    wildcard_index.get(capture_id, ()),
                    win_start,
                    win_end,
                )
                node_labels.append(lbl)
                if lbl == 1 and scen:
                    malicious_scenarios.add(scen)
                elif lbl == 0 and scen:
                    normal_scenarios.add(scen)
                if is_target:
                    if lbl == 0:
                        stats[split_name]["target_normal"] += 1
                    elif lbl == 1:
                        stats[split_name]["target_malicious"] += 1
                    else:
                        stats[split_name]["target_unknown"] += 1
            graph["labels"] = node_labels
            targets_normal = all(
                v == 0 for v, t in zip(node_labels, graph["target_mask"]) if t
            )
            if malicious_scenarios:
                graph["scenario"] = "+".join(sorted(malicious_scenarios))
            elif normal_scenarios and targets_normal:
                graph["scenario"] = "+".join(sorted(normal_scenarios))
            else:
                graph["scenario"] = "unknown"

            if split_name != "test":
                # Scenario strings may be '+'-joined (several overlapping intervals);
                # compare their atoms so 'c2+scan' cannot hide held-out 'c2'.
                atoms = {
                    atom
                    for scen in malicious_scenarios
                    | normal_scenarios
                    | {graph["scenario"]}
                    for atom in scen.split("+")
                }
                leaked = atoms & held_out
                if leaked:
                    raise ValueError(
                        f"Held-out scenario(s) {sorted(leaked)} leaked into {split_name}"
                    )

            if exclude_history_warmup:
                if "history_complete" not in graph:
                    raise ValueError(
                        f"Window {capture_id}/{graph['window_id']} has no history_complete; "
                        "excluding warm-up needs host-window-v2 graphs from the current extractor"
                    )
                if not graph["history_complete"]:
                    # Dropped from every split, test included; like degraded_dropped, the
                    # target_* counters above still describe all joined windows.
                    stats[split_name]["warmup_dropped"] += 1
                    continue
            if split_name != "test" and graph["status"] != "ok":
                # Malformed packets inside: unusable as verified-normal evidence. Test keeps
                # them (with their status) so the evaluated cohort is not silently shrunk.
                stats[split_name]["degraded_dropped"] += 1
                continue
            buckets[split_name].append(graph)
            stats[split_name]["graphs"] += 1
            scen_key = graph["scenario"]
            stats[split_name]["scenarios"][scen_key] = (
                stats[split_name]["scenarios"].get(scen_key, 0) + 1
            )

    built = {}
    for split_name in VALID_SPLITS:
        if not buckets[split_name]:
            raise ValueError(f"Split {split_name!r} has zero graphs")
        payload = {
            "schema_version": 1,
            "window_ms": window_ms,
            "feature_names": feature_names,
            "graphs": buckets[split_name],
        }
        built[split_name] = validate_dataset_object(payload, require_labels=True)

    validate_splits(
        built["train"],
        built["validation"],
        built["calibration"],
        built["test"],
        allow_train_contamination=allow_train_contamination,
    )

    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=False)
    for split_name in VALID_SPLITS:
        serializable = {
            "schema_version": built[split_name]["schema_version"],
            "window_ms": built[split_name]["window_ms"],
            "feature_names": built[split_name]["feature_names"],
            "graphs": built[split_name]["graphs"],
        }
        # Compact and streamed: split files can hold millions of feature values.
        write_dataset(serializable, out_root / f"{split_name}.json")
    report = {
        "window_ms": window_ms,
        "feature_subset": feature_subset,
        "feature_names": feature_names,
        "held_out_scenarios": split_manifest["held_out_scenarios"],
        "allow_train_contamination": bool(allow_train_contamination),
        "exclude_history_warmup": bool(exclude_history_warmup),
        "splits": stats,
    }
    (out_root / "split_report.json").write_text(
        json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graphs", nargs="+", required=True)
    parser.add_argument("--labels", required=True)
    parser.add_argument("--split", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--contamination-experiment", action="store_true")
    parser.add_argument(
        "--exclude-history-warmup",
        action="store_true",
        help="drop v2 windows with history_complete=false (first H windows of a capture)",
    )
    parser.add_argument(
        "--feature-subset",
        choices=sorted(FEATURE_SUBSETS),
        default="all",
        help="v1 keeps the 18 host-window-v1 columns of v2 graphs (v1-vs-v2 ablation)",
    )
    args = parser.parse_args()
    try:
        report = join_and_split(
            args.graphs,
            args.labels,
            args.split,
            args.out,
            allow_train_contamination=args.contamination_experiment,
            feature_subset=args.feature_subset,
            exclude_history_warmup=args.exclude_history_warmup,
        )
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
