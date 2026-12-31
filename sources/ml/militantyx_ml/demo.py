"""Synthetic wiring check, never a traffic detection benchmark."""

import argparse
import json
from pathlib import Path

import numpy as np


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(42)
    for split, count in (
        ("train", 24),
        ("validation", 8),
        ("calibration", 8),
        ("test", 8),
    ):
        graphs = []
        for k in range(count):
            x = rng.normal(0, 0.2, (6, 4))
            labels = [0] * 6
            if split == "test" and k % 2 == 0:
                x[0] += 6
                labels[0] = 1
            graphs.append(
                {
                    "capture_id": f"synthetic-{split}",
                    "group_id": f"synthetic-{split}",
                    "scenario": "synthetic-only",
                    "window_id": str(k),
                    "window_start_ms": k * 60000,
                    "window_end_ms": (k + 1) * 60000,
                    "node_ids": [f"node-{i}" for i in range(6)],
                    "x": x.tolist(),
                    "edges": [[i, (i + 1) % 6] for i in range(6)],
                    "target_mask": [True] * 6,
                    "labels": labels,
                    "evidence_refs": [[] for _ in range(6)],
                }
            )
        data = {
            "schema_version": 1,
            "window_ms": 60000,
            "feature_names": [f"demo_{i}" for i in range(4)],
            "graphs": graphs,
        }
        (args.output / f"{split}.json").write_text(json.dumps(data))
    print(
        "Synthetic train/validation/calibration/test created; no real detection claim."
    )


if __name__ == "__main__":
    main()
