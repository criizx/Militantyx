"""Label-free research inference; this is not a quality-gated operator API."""

import argparse
import json
from pathlib import Path

import numpy as np
import torch

from .data import (
    EDGE_WEIGHTS,
    load_dataset,
    prune_context,
    require_edge_bytes,
    tensors,
    validate_scaler,
)
from .model import GraphAutoencoder

# Artifact v2 predates these options; its behaviour equals the values below.
LEGACY_V2_DEFAULTS = {"edge_weight": "none", "context_top_k": None}


def with_legacy_defaults(checkpoint):
    """Fill options that artifact v2 lacked with the behaviour v2 had."""
    if checkpoint.get("artifact_version") == 3:
        return checkpoint
    return {
        **LEGACY_V2_DEFAULTS,
        "score_features": checkpoint.get("feature_names"),
        **checkpoint,
    }


def load_checkpoint(path, *, device="cpu"):
    checkpoint = torch.load(path, map_location="cpu", weights_only=True)
    if not isinstance(checkpoint, dict) or checkpoint.get("artifact_version") not in (
        2,
        3,
    ):
        raise ValueError(
            "Expected artifact_version 2 or 3 with independent calibration; legacy checkpoint requires migration"
        )
    checkpoint = with_legacy_defaults(checkpoint)
    config = checkpoint.get("model_config", {})
    allowed_keys = {"features", "hidden", "latent", "latent_relu"}
    required_keys = {"features", "hidden", "latent"}
    if (
        not isinstance(config, dict)
        or not required_keys.issubset(config)
        or not set(config).issubset(allowed_keys)
        or any(type(config[k]) is not int or config[k] <= 0 for k in required_keys)
        or ("latent_relu" in config and type(config["latent_relu"]) is not bool)
    ):
        raise ValueError("Invalid model configuration")
    names = checkpoint.get("feature_names")
    if (
        not isinstance(names, list)
        or len(names) != config["features"]
        or not all(isinstance(v, str) and v.strip() for v in names)
        or len(set(names)) != len(names)
    ):
        raise ValueError("Invalid checkpoint feature names")
    if (
        type(checkpoint.get("schema_version")) is not int
        or checkpoint["schema_version"] != 1
    ):
        raise ValueError("Unsupported dataset schema in checkpoint")
    if type(checkpoint.get("window_ms")) is not int or checkpoint["window_ms"] <= 0:
        raise ValueError("Invalid checkpoint window_ms")
    if type(checkpoint.get("use_edges")) is not bool:
        raise ValueError("Invalid checkpoint use_edges")
    threshold = checkpoint.get("threshold")
    if (
        type(threshold) not in (int, float)
        or not np.isfinite(threshold)
        or threshold < 0
    ):
        raise ValueError("Invalid threshold")
    validate_scaler(checkpoint.get("scaler"), config["features"])
    if checkpoint.get("edge_weight") not in EDGE_WEIGHTS:
        raise ValueError("Invalid checkpoint edge_weight")
    top_k = checkpoint.get("context_top_k")
    if top_k is not None and (type(top_k) is not int or top_k < 0):
        raise ValueError("Invalid checkpoint context_top_k")
    scored = checkpoint.get("score_features")
    if (
        not isinstance(scored, list)
        or not scored
        or len(set(scored)) != len(scored)
        or not set(scored) <= set(names)
    ):
        raise ValueError("Invalid checkpoint score_features")
    for split in ("train", "validation", "calibration"):
        for kind in ("groups", "captures"):
            value = checkpoint.get(f"{split}_{kind}")
            if (
                not isinstance(value, list)
                or not value
                or not all(isinstance(v, str) and v.strip() for v in value)
            ):
                raise ValueError(f"Missing checkpoint provenance: {split}_{kind}")
    model_kwargs = {
        "features": config["features"],
        "hidden": config["hidden"],
        "latent": config["latent"],
        "latent_relu": config.get("latent_relu", False),
    }
    model = GraphAutoencoder(**model_kwargs)
    model.load_state_dict(checkpoint["model_state"])
    if not all(torch.isfinite(v).all() for v in model.state_dict().values()):
        raise ValueError("Nonfinite checkpoint weights")
    return checkpoint, model.to(device).eval()


def score_dataset(checkpoint, model, data, *, device="cpu"):
    if data["feature_names"] != checkpoint["feature_names"]:
        raise ValueError("Feature schema differs from training")
    if data["window_ms"] != checkpoint["window_ms"]:
        raise ValueError("Window configuration differs from training")
    checkpoint = with_legacy_defaults(checkpoint)
    if checkpoint["use_edges"]:
        require_edge_bytes(data, checkpoint["edge_weight"])
    names = data["feature_names"]
    score_index = np.asarray([names.index(n) for n in checkpoint["score_features"]])
    records = []
    with torch.inference_mode():
        for graph in data["graphs"]:
            # Same context as in training; pruned context hosts get no score record.
            graph = prune_context(graph, checkpoint["context_top_k"])
            x, edges, weights = tensors(
                graph,
                checkpoint["scaler"],
                device,
                checkpoint["use_edges"],
                checkpoint["edge_weight"],
            )
            residuals = (model(x, edges, weights) - x).square().cpu().numpy()
            residuals = residuals[:, score_index]
            scores = residuals.mean(1)
            if not np.isfinite(residuals).all() or not np.isfinite(scores).all():
                raise ValueError("Nonfinite inference error; check feature ranges")
            for i, node in enumerate(graph["node_ids"]):
                top = np.argsort(-residuals[i], kind="stable")[:3]
                records.append(
                    {
                        "capture_id": graph["capture_id"],
                        "group_id": graph["group_id"],
                        "scenario": graph["scenario"],
                        "window_id": graph["window_id"],
                        "node_id": node,
                        "window_start_ms": graph["window_start_ms"],
                        "window_end_ms": graph["window_end_ms"],
                        "window_status": graph.get("status", "ok"),
                        "label": graph["labels"][i],
                        "status": "scored",
                        "score": float(scores[i]),
                        "threshold": float(checkpoint["threshold"]),
                        "target": graph["target_mask"][i],
                        "alert": bool(
                            graph["target_mask"][i]
                            and scores[i] > checkpoint["threshold"]
                        ),
                        "evidence_refs": graph["evidence_refs"][i],
                        "top_residual_features": [names[score_index[j]] for j in top],
                        "top_residual_values": [float(residuals[i, j]) for j in top],
                    }
                )
    return records


def write_records(path, records):
    with Path(path).open("x", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record, allow_nan=False) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", required=True)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--device", choices=["cpu", "cuda", "mps"], default="cpu")
    args = parser.parse_args()
    torch.set_num_threads(1)
    try:
        checkpoint, model = load_checkpoint(args.checkpoint, device=args.device)
        data = load_dataset(args.input, require_labels=False)
        records = score_dataset(checkpoint, model, data, device=args.device)
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        write_records(output, records)
    except (ValueError, FileExistsError) as exc:
        parser.error(str(exc))
    print(json.dumps({"observations": len(records), "output": str(output)}))


if __name__ == "__main__":
    main()
