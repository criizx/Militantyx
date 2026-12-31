"""Train GraphAutoencoder (N0/N1) with independent normal calibration and optional E4 self-cleaning."""

import argparse
import copy
import hashlib
import json
import random
from pathlib import Path

import numpy as np
import torch

from .data import (
    EDGE_WEIGHTS,
    SCALER_KINDS,
    groups,
    require_edge_bytes,
    tensors,
    train_contamination_summary,
)
from .model import GraphAutoencoder
from .preflight import prepare_splits

DEFAULT_SCORE_EXCLUDE = ("missing_iat",)


def _seed_everything(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.set_num_threads(1)


def _prepare(graphs, scaler, device, use_edges, edge_weight):
    """Standardize once: (x, edges, edge weights) per graph."""
    return [tensors(g, scaler, device, use_edges, edge_weight) for g in graphs]


def _union(items):
    """Disjoint union of (x, edges, weights, target mask) graphs as one batch graph."""
    xs, edges, weights, targets, offset = [], [], [], [], 0
    for (x, e, w), mask in items:
        xs.append(x)
        edges.append(e + offset)
        weights.append(w)
        targets.extend(mask)
        offset += len(x)
    x = torch.cat(xs)
    target = torch.tensor(targets, dtype=torch.bool, device=x.device)
    return x, torch.cat(edges), torch.cat(weights), target


def node_scores(model, x, edges, weights, score_index):
    """Per-node score: mean squared standardized residual over the scored features."""
    return (model(x, edges, weights) - x)[:, score_index].square().mean(1)


def _fit_loop(
    train_tensors,
    train_graphs,
    validation_tensors,
    validation_graphs,
    config,
    *,
    epochs,
    patience,
    lr,
    mask_rate,
    seed,
    device,
    batch_graphs,
    score_index,
    train_masks=None,
):
    _seed_everything(seed)
    model = GraphAutoencoder(**config).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    best_loss, best_state, best_epoch, stale, history = (
        float("inf"),
        None,
        0,
        0,
        [],
    )
    masks = (
        train_masks
        if train_masks is not None
        else [g["target_mask"] for g in train_graphs]
    )
    usable = [i for i, mask in enumerate(masks) if any(mask)]
    if not usable:
        raise ValueError("No training target nodes remain")
    for epoch in range(epochs):
        model.train()
        order = list(usable)
        random.shuffle(order)
        total_loss, count = 0.0, 0
        for start in range(0, len(order), batch_graphs):
            batch = order[start : start + batch_graphs]
            x, edges, weights, target = _union(
                [(train_tensors[i], masks[i]) for i in batch]
            )
            noisy = x.masked_fill(torch.rand_like(x) < mask_rate, 0)
            optimizer.zero_grad()
            residual = (model(noisy, edges, weights) - x)[target][:, score_index]
            loss = residual.square().mean()
            if not torch.isfinite(loss):
                raise ValueError("Nonfinite training loss")
            loss.backward()
            torch.nn.utils.clip_grad_norm_(
                model.parameters(), 5.0, error_if_nonfinite=True
            )
            optimizer.step()
            target_count = int(target.sum())
            total_loss += loss.item() * target_count
            count += target_count
        model.eval()
        with torch.no_grad():
            val_errors = []
            for (x, edges, weights), graph in zip(
                validation_tensors, validation_graphs
            ):
                target = torch.tensor(
                    graph["target_mask"], dtype=torch.bool, device=device
                )
                scores = node_scores(model, x, edges, weights, score_index)
                val_errors.extend(scores[target].cpu().tolist())
        val_loss = float(np.mean(val_errors))
        if not np.isfinite(val_loss):
            raise ValueError("Nonfinite validation loss")
        history.append(
            {
                "epoch": epoch + 1,
                "train_loss": total_loss / count,
                "validation_loss": val_loss,
            }
        )
        if val_loss < best_loss:
            best_loss, stale = val_loss, 0
            best_state = copy.deepcopy(model.state_dict())
            best_epoch = epoch + 1
        else:
            stale += 1
        if stale >= patience:
            break
    model.load_state_dict(best_state)
    model.eval()
    return model, best_state, best_loss, best_epoch, history


def _select_self_clean_masks(
    model, train_tensors, train_graphs, score_index, drop_frac
):
    scored = []
    with torch.no_grad():
        for g_idx, ((x, edges, weights), graph) in enumerate(
            zip(train_tensors, train_graphs)
        ):
            errors = node_scores(model, x, edges, weights, score_index).cpu().tolist()
            for n_idx, is_target in enumerate(graph["target_mask"]):
                if is_target:
                    scored.append((errors[n_idx], g_idx, n_idx))
    total = len(scored)
    drop_count = int(np.floor(total * drop_frac))
    if drop_count >= total:
        raise ValueError("Self-cleaning would drop all training targets")
    # Deterministic tie-breaking: drop highest error, then latest index.
    scored.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    dropped = {(g_idx, n_idx) for _, g_idx, n_idx in scored[:drop_count]}
    masks = []
    for g_idx, graph in enumerate(train_graphs):
        masks.append(
            [
                bool(is_target and (g_idx, n_idx) not in dropped)
                for n_idx, is_target in enumerate(graph["target_mask"])
            ]
        )
    return masks, drop_count, total


def resolve_score_features(feature_names, score_exclude):
    """Features that enter loss and score; ``None`` excludes ``missing_iat`` if present.

    Excluded features stay model inputs (e.g. the missing-IAT indicator explains imputed
    zeros) but a rare binary flip no longer dominates the squared-error score.
    """
    if score_exclude is None:
        score_exclude = [n for n in DEFAULT_SCORE_EXCLUDE if n in feature_names]
    unknown = sorted(set(score_exclude) - set(feature_names))
    if unknown:
        raise ValueError(f"score_exclude names unknown features: {unknown}")
    scored = [n for n in feature_names if n not in set(score_exclude)]
    if not scored:
        raise ValueError("score_exclude leaves no scored features")
    return scored


def train_autoencoder(
    train_path,
    validation_path,
    calibration_path,
    output_path,
    *,
    epochs=100,
    patience=10,
    hidden=64,
    latent=8,
    lr=0.001,
    mask_rate=0.15,
    fpr=0.01,
    seed=42,
    device="cpu",
    no_edges=False,
    contamination_experiment=False,
    self_clean_drop_fraction=0.0,
    scaler_scope="all",
    scaler_kind="standard",
    latent_relu=False,
    batch_graphs=16,
    edge_weight="log1p_bytes",
    context_top_k=None,
    score_exclude=None,
    training_args=None,
):
    if (
        not (0 <= mask_rate < 1 and 0 < fpr < 1 and 0 <= self_clean_drop_fraction < 0.5)
        or min(epochs, patience, hidden, latent, lr, batch_graphs) <= 0
        or not np.isfinite(lr)
        or not 0 <= seed < 2**32
        or edge_weight not in EDGE_WEIGHTS
        or scaler_kind not in SCALER_KINDS
        or (context_top_k is not None and context_top_k < 0)
    ):
        raise ValueError("Invalid training parameters")
    output = Path(output_path)
    summary_path = output.with_suffix(".training.json")
    if output == summary_path or output.exists() or summary_path.exists():
        raise ValueError(
            "Checkpoint/summary must be distinct new paths; existing artifacts are never overwritten"
        )
    train, validation, calibration, scaler, _ = prepare_splits(
        train_path,
        validation_path,
        calibration_path,
        allow_train_contamination=contamination_experiment,
        scaler_scope=scaler_scope,
        scaler_kind=scaler_kind,
        context_top_k=context_top_k,
    )
    for name, data in (("validation", validation), ("calibration", calibration)):
        if not any(any(g["target_mask"]) for g in data["graphs"]):
            raise ValueError(f"{name} split has no target nodes")
    use_edges = not no_edges
    if use_edges:
        for data in (train, validation, calibration):
            require_edge_bytes(data, edge_weight)
    score_features = resolve_score_features(train["feature_names"], score_exclude)
    score_index = torch.tensor(
        [train["feature_names"].index(n) for n in score_features], device=device
    )
    train_tensors, validation_tensors, calibration_tensors = (
        _prepare(data["graphs"], scaler, device, use_edges, edge_weight)
        for data in (train, validation, calibration)
    )
    config = {
        "features": len(train["feature_names"]),
        "hidden": hidden,
        "latent": latent,
        "latent_relu": bool(latent_relu),
    }
    fit_args = dict(
        epochs=epochs,
        patience=patience,
        lr=lr,
        mask_rate=mask_rate,
        seed=seed,
        device=device,
        batch_graphs=batch_graphs,
        score_index=score_index,
    )
    model, best_state, best_loss, best_epoch, history = _fit_loop(
        train_tensors,
        train["graphs"],
        validation_tensors,
        validation["graphs"],
        config,
        **fit_args,
    )
    self_clean_info = {
        "enabled": bool(self_clean_drop_fraction > 0),
        "drop_fraction": float(self_clean_drop_fraction),
        "dropped_targets": 0,
        "total_targets": sum(sum(g["target_mask"]) for g in train["graphs"]),
        "pass1_validation_loss": None,
    }
    if self_clean_drop_fraction > 0:
        self_clean_info["pass1_validation_loss"] = best_loss
        cleaned_masks, drop_count, total_targets = _select_self_clean_masks(
            model,
            train_tensors,
            train["graphs"],
            score_index,
            self_clean_drop_fraction,
        )
        self_clean_info["dropped_targets"] = drop_count
        self_clean_info["total_targets"] = total_targets
        model, best_state, best_loss, best_epoch, history = _fit_loop(
            train_tensors,
            train["graphs"],
            validation_tensors,
            validation["graphs"],
            config,
            train_masks=cleaned_masks,
            **fit_args,
        )
    scores = []
    with torch.no_grad():
        for (x, edges, weights), graph in zip(
            calibration_tensors, calibration["graphs"]
        ):
            target = torch.tensor(graph["target_mask"], dtype=torch.bool, device=device)
            node = node_scores(model, x, edges, weights, score_index)
            scores.extend(node[target].cpu().tolist())
    if not np.isfinite(scores).all():
        raise ValueError("Nonfinite calibration scores")
    threshold = float(np.quantile(scores, 1 - fpr, method="higher"))
    code_hash = hashlib.sha256()
    for name in ("model.py", "data.py", "train.py", "preflight.py"):
        code_hash.update(Path(__file__).with_name(name).read_bytes())
    contamination_stats = train_contamination_summary(train)
    artifact = {
        "artifact_version": 3,
        "model_state": {k: v.cpu() for k, v in best_state.items()},
        "model_config": config,
        "scaler": scaler,
        "scaler_scope": scaler_scope,
        "scaler_kind": scaler_kind,
        "edge_weight": edge_weight,
        "context_top_k": context_top_k,
        "score_features": score_features,
        "batch_graphs": batch_graphs,
        "threshold": threshold,
        "feature_names": train["feature_names"],
        "schema_version": 1,
        "window_ms": train["window_ms"],
        "use_edges": use_edges,
        "seed": seed,
        "training_args": training_args or {},
        "contamination_experiment": bool(contamination_experiment),
        "train_contamination": contamination_stats,
        "self_cleaning": self_clean_info,
        "train_groups": groups(train),
        "validation_groups": groups(validation),
        "calibration_groups": groups(calibration),
        "calibration_captures": sorted(
            {g["capture_id"] for g in calibration["graphs"]}
        ),
        "calibration_sha256": calibration["sha256"],
        "threshold_source": "independent_normal_calibration",
        "train_captures": sorted({g["capture_id"] for g in train["graphs"]}),
        "validation_captures": sorted({g["capture_id"] for g in validation["graphs"]}),
        "train_sha256": train["sha256"],
        "validation_sha256": validation["sha256"],
        "code_sha256": code_hash.hexdigest(),
        "torch_version": str(torch.__version__),
        "score_definition": "mean squared scaled reconstruction error over score_features",
        "best_epoch": best_epoch,
        "history": history,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        torch.save(artifact, stream)
    summary = {
        "best_epoch": best_epoch,
        "validation_loss": best_loss,
        "threshold": threshold,
        "normal_calibration_nodes": len(scores),
        "empirical_calibration_fpr": float(np.mean(np.array(scores) > threshold)),
        "requested_fpr": fpr,
        "contamination_experiment": bool(contamination_experiment),
        "train_contamination": contamination_stats,
        "self_cleaning": self_clean_info,
        "scaler_scope": scaler_scope,
        "scaler_kind": scaler_kind,
        "use_edges": use_edges,
        "edge_weight": edge_weight,
        "context_top_k": context_top_k,
        "score_features": score_features,
        "batch_graphs": batch_graphs,
        "checkpoint": str(output),
    }
    with summary_path.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(summary, indent=2, allow_nan=False))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", required=True)
    parser.add_argument("--validation", required=True)
    parser.add_argument("--calibration", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--epochs", type=int, default=100)
    parser.add_argument("--patience", type=int, default=10)
    parser.add_argument("--hidden", type=int, default=64)
    parser.add_argument("--latent", type=int, default=8)
    parser.add_argument("--lr", type=float, default=0.001)
    parser.add_argument("--mask-rate", type=float, default=0.15)
    parser.add_argument("--fpr", type=float, default=0.01)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--device", choices=["cpu", "cuda", "mps"], default="cpu")
    parser.add_argument("--no-edges", action="store_true")
    parser.add_argument("--contamination-experiment", action="store_true")
    parser.add_argument("--self-clean-drop-fraction", type=float, default=0.0)
    parser.add_argument("--scaler-scope", choices=["all", "targets"], default="all")
    parser.add_argument("--scaler", choices=list(SCALER_KINDS), default="standard")
    parser.add_argument("--latent-relu", action="store_true")
    parser.add_argument("--batch-graphs", type=int, default=16)
    parser.add_argument(
        "--edge-weight", choices=list(EDGE_WEIGHTS), default="log1p_bytes"
    )
    parser.add_argument(
        "--context-top-k",
        type=int,
        help="Keep only the K context hosts with most bytes to targets (default: all)",
    )
    parser.add_argument(
        "--score-exclude",
        nargs="*",
        help="Features kept as inputs but left out of loss/score (default: missing_iat)",
    )
    args = parser.parse_args()
    try:
        summary = train_autoencoder(
            args.train,
            args.validation,
            args.calibration,
            args.output,
            epochs=args.epochs,
            patience=args.patience,
            hidden=args.hidden,
            latent=args.latent,
            lr=args.lr,
            mask_rate=args.mask_rate,
            fpr=args.fpr,
            seed=args.seed,
            device=args.device,
            no_edges=args.no_edges,
            contamination_experiment=args.contamination_experiment,
            self_clean_drop_fraction=args.self_clean_drop_fraction,
            scaler_scope=args.scaler_scope,
            scaler_kind=args.scaler,
            latent_relu=args.latent_relu,
            batch_graphs=args.batch_graphs,
            edge_weight=args.edge_weight,
            context_top_k=args.context_top_k,
            score_exclude=args.score_exclude,
            training_args=vars(args),
        )
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(summary, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
