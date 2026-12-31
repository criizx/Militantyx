"""Validate prepared splits without creating a model or running training."""

import argparse
import json
from pathlib import Path

from .data import (
    SCALER_KINDS,
    fit_scaler,
    groups,
    load_dataset,
    prune_context,
    tensors,
    train_contamination_summary,
    validate_splits,
)


def prepare_splits(
    train_path,
    validation_path,
    calibration_path,
    test_path=None,
    *,
    allow_train_contamination=False,
    scaler_scope="all",
    scaler_kind="standard",
    context_top_k=None,
):
    train, validation, calibration = [
        load_dataset(path) for path in (train_path, validation_path, calibration_path)
    ]
    test = load_dataset(test_path) if test_path else None
    validate_splits(
        train,
        validation,
        calibration,
        test,
        allow_train_contamination=allow_train_contamination,
    )
    if context_top_k is not None:
        for data in (train, validation, calibration, test):
            if data is not None:
                data["graphs"] = [
                    prune_context(g, context_top_k) for g in data["graphs"]
                ]
    scaler = fit_scaler(train, scope=scaler_scope, kind=scaler_kind)
    splits = dict(train=train, validation=validation, calibration=calibration)
    if test is not None:
        splits["test"] = test
    report = {
        "status": "valid_research_v1",
        "training_started": False,
        "contamination_experiment": bool(allow_train_contamination),
        "scaler_scope": scaler_scope,
        "scaler_kind": scaler_kind,
        "context_top_k": context_top_k,
        "train_contamination": train_contamination_summary(train),
        "splits": {},
        "limitations": [
            "Labels/group lineage are supplied by the data producer, not independently verified",
            "PCAP extraction, quality/coverage and real detection quality are not validated",
        ],
    }
    for name, data in splits.items():
        for graph in data["graphs"]:
            tensors(graph, scaler, "cpu")
        report["splits"][name] = {
            "sha256": data["sha256"],
            "groups": groups(data),
            "graphs": len(data["graphs"]),
            "target_nodes": sum(sum(g["target_mask"]) for g in data["graphs"]),
            "unknown_target_labels": sum(
                label == -1 and target
                for g in data["graphs"]
                for label, target in zip(g["labels"], g["target_mask"])
            ),
        }
    return train, validation, calibration, scaler, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("train", "validation", "calibration"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--test")
    parser.add_argument("--output")
    parser.add_argument("--contamination-experiment", action="store_true")
    parser.add_argument("--scaler-scope", choices=["all", "targets"], default="all")
    parser.add_argument("--scaler", choices=list(SCALER_KINDS), default="standard")
    parser.add_argument("--context-top-k", type=int)
    args = parser.parse_args()
    *_, report = prepare_splits(
        args.train,
        args.validation,
        args.calibration,
        args.test,
        allow_train_contamination=args.contamination_experiment,
        scaler_scope=args.scaler_scope,
        scaler_kind=args.scaler,
        context_top_k=args.context_top_k,
    )
    text = json.dumps(report, indent=2, allow_nan=False)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x", encoding="utf-8") as stream:
            stream.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
