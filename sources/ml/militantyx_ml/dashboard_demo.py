"""Synthetic demo pipeline producing extracts/results for the local results dashboard.

Wiring check only: generated PCAPs are not a detection benchmark.
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .run_experiments import ExperimentError, run_experiments
from .synthetic_pcap import generate_session_pcap

WINDOW_MS = 60000
TARGETS = "10.0.0.10,10.0.0.20"
FPR = 0.05
SEED = 42
SEEDS = [42, 43]
VARIANTS = ("B0", "B1", "B2", "B3", "N0", "N1")
EXFIL = "held_out_exfil"
BEACON = "held_out_beacon"
META = {
    "title": "Synthetic demo",
    "synthetic": True,
    "note": "Generated PCAPs; wiring check only, not a detection benchmark.",
}
# (capture_id, group_id, split, windows, exfil windows, beacon windows)
SESSIONS = [
    ("cap-train", "grp-train", "train", 30, (), ()),
    ("cap-val", "grp-val", "validation", 10, (), ()),
    ("cap-cal", "grp-cal", "calibration", 10, (), ()),
    ("cap-test", "grp-test", "test", 12, (2, 5, 8), (4, 7, 10)),
]
# Test window where host 10.0.0.20 has an explicit unknown (-1) label.
UNKNOWN_WINDOW = 11


def _check_empty(path, name, force):
    if path.exists() and (not path.is_dir() or any(path.iterdir())):
        if not force:
            raise SystemExit(
                f"error: --{name} {path} exists and is not empty; use --force to replace it"
            )
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    path.mkdir(parents=True, exist_ok=True)


def _extract(extractor, pcap, cap_id, out_dir, n_win):
    res = subprocess.run(
        [
            str(extractor),
            "extract",
            "--pcap",
            str(pcap),
            "--targets",
            TARGETS,
            "--window-ms",
            str(WINDOW_MS),
            "--origin-ms",
            "0",
            "--capture-id",
            cap_id,
            "--out",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    summary = json.loads(res.stdout)
    if summary["windows"] != n_win or summary["rejected"] != 0:
        raise RuntimeError(f"Unexpected extractor summary for {cap_id}: {summary}")


def _run(extractor, extracts, results, work):
    graph_paths, slice_paths = [], []
    label_lines = ["capture_id,host_ip,start_ms,end_ms,scenario,label"]
    split_lines = ["captures:"]
    for index, (cap_id, grp_id, split_name, n_win, exfil, beacon) in enumerate(
        SESSIONS
    ):
        pcap = work / "pcaps" / f"{cap_id}.pcap"
        pcap.parent.mkdir(parents=True, exist_ok=True)
        generate_session_pcap(
            pcap,
            n_win,
            attack_windows=exfil,
            beacon_windows=beacon,
            background_seed=SEED + index,
        )
        out_dir = extracts / cap_id
        _extract(extractor, pcap, cap_id, out_dir, n_win)
        graph_paths.append(out_dir / "graphs.json")
        slice_paths.append(out_dir / "flow-window-slices.ndjson")
        label_lines.append(f"{cap_id},*,0,{n_win * WINDOW_MS},benign,0")
        for w in exfil:
            label_lines.append(
                f"{cap_id},10.0.0.10,{w * WINDOW_MS},{(w + 1) * WINDOW_MS},{EXFIL},1"
            )
        for w in beacon:
            label_lines.append(
                f"{cap_id},10.0.0.20,{w * WINDOW_MS},{(w + 1) * WINDOW_MS},{BEACON},1"
            )
        if split_name == "test":
            # Unknown must stay -1: never treated as verified-normal.
            label_lines.append(
                f"{cap_id},10.0.0.20,{UNKNOWN_WINDOW * WINDOW_MS},"
                f"{(UNKNOWN_WINDOW + 1) * WINDOW_MS},unlabeled,-1"
            )
        split_lines += [
            f"  {cap_id}:",
            f"    group_id: {grp_id}",
            f"    split: {split_name}",
        ]
    split_lines += ["held_out_scenarios:", f"  - {EXFIL}", f"  - {BEACON}"]
    labels_csv = work / "labels.csv"
    labels_csv.write_text("\n".join(label_lines) + "\n", encoding="utf-8")
    split_yaml = work / "split.yaml"
    split_yaml.write_text("\n".join(split_lines) + "\n", encoding="utf-8")

    config = {
        "name": "synthetic-demo",
        "graphs": [str(p) for p in graph_paths],
        "slices": [str(p) for p in slice_paths],
        "labels": str(labels_csv),
        "split": str(split_yaml),
        "variants": list(VARIANTS),
        "seeds": SEEDS,
        "fpr": FPR,
        "bootstrap": 50,
        "synthetic": True,
        "iforest": {"n_estimators": 40},
        "autoencoder": {"epochs": 15, "patience": 5, "hidden": 16, "latent": 4},
    }
    config_path = work / "experiment.yaml"
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    # The same path as the real pipeline: preflight, seeds, CIs, comparison.json.
    try:
        run_experiments(config_path, work / "exp")
    except ExperimentError as exc:
        raise RuntimeError(f"Demo experiment failed: {exc}") from exc

    # `results` is created (empty) by main(); the dashboard points at the e1 dir.
    shutil.rmtree(results)
    shutil.copytree(work / "exp" / "e1", results)
    (results / "dashboard_meta.json").write_text(
        json.dumps(META, indent=2), encoding="utf-8"
    )
    comparison = json.loads((results / "comparison.json").read_text(encoding="utf-8"))
    return {
        "runs": {
            row["label"]: {
                "runs": row["runs"],
                "average_precision": row["metrics"]["average_precision"]["mean"],
                "recall": row["metrics"]["recall"]["mean"],
                "by_scenario": sorted(row["by_scenario"]),
            }
            for row in comparison["rows"]
        },
        "extracts": sorted(p.name for p in extracts.iterdir()),
        "results": str(results),
        "synthetic": True,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extractor", required=True, help="path to militantyx binary")
    parser.add_argument("--extracts", required=True)
    parser.add_argument("--results", required=True)
    parser.add_argument("--work", help="directory for intermediates (default: temp)")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    extractor = Path(args.extractor)
    if not extractor.exists():
        parser.error(f"extractor not found: {extractor}")
    extracts, results = Path(args.extracts), Path(args.results)
    # Validate both before touching either.
    for path, name in ((extracts, "extracts"), (results, "results")):
        if path.exists() and any(path.iterdir()) and not args.force:
            raise SystemExit(
                f"error: --{name} {path} exists and is not empty; use --force to replace it"
            )
    _check_empty(extracts, "extracts", args.force)
    _check_empty(results, "results", args.force)
    if args.work:
        work = Path(args.work)
        work.mkdir(parents=True, exist_ok=True)
        if any(work.iterdir()):
            raise SystemExit(f"error: --work {work} exists and is not empty")
        summary = _run(extractor, extracts, results, work)
    else:
        with tempfile.TemporaryDirectory(prefix="militantyx-demo-") as tmp:
            summary = _run(extractor, extracts, results, Path(tmp))
    print(json.dumps(summary))


if __name__ == "__main__":
    sys.exit(main())
