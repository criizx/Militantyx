"""Experiment orchestrator: E1/E2 grid, E4 contamination, E5 perturbation from one YAML config.

Everything is written to a new output directory (never overwritten). Existing
building blocks (labels, preflight, baselines, train, evaluate, perturb,
experiments) are called as-is; this module only wires them together and
aggregates their metrics into ``comparison.json`` (schema militantyx-comparison-v1).
"""

import argparse
import csv
import dataclasses
import hashlib
import ipaddress
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import yaml

from .baselines import run_b0_baseline, run_host_baseline
from .data import (
    EDGE_WEIGHTS,
    FEATURE_SUBSETS,
    SCALER_KINDS,
    load_dataset,
    write_dataset,
)
from .evaluate import compute_metrics, evaluate_checkpoint
from .experiments import TRACKED_METRICS, bootstrap_ci_by_group, load_scores_ndjson
from .labels import join_and_split, load_labels_csv, load_split_manifest
from .perturb import perturb_pcap
from .preflight import prepare_splits
from .train import train_autoencoder

SCHEMA = "militantyx-comparison-v1"
ALL_VARIANTS = ("B0", "B1", "B2", "B3", "N0", "N1")
NEURAL = ("N0", "N1")
CI_LEVEL = 0.95
PAIR_QUESTIONS = (
    ("B0", "B1", "Does host-level aggregation help?"),
    ("B1", "B3", "Do graph features help?"),
    ("N0", "N1", "Does message passing help?"),
    ("B3", "N1", "Is the neural model needed?"),
)
PAIR_METRICS = ("recall", "average_precision")
REPO_ROOT = Path(__file__).resolve().parents[3]


class ExperimentError(ValueError):
    """Invalid configuration, data or leakage guard violation."""


def _log(message):
    print(f"[run_experiments] {message}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

DEFAULT_AUTOENCODER = {
    "epochs": 100,
    "patience": 10,
    "hidden": 64,
    "latent": 8,
    "lr": 0.001,
    "mask_rate": 0.15,
    "device": "cpu",
    "batch_graphs": 16,
    "edge_weight": "log1p_bytes",
    "context_top_k": None,
    "scaler": "standard",
    "score_exclude": None,
}


def _check_keys(obj, where, *, required=(), optional=()):
    if not isinstance(obj, dict):
        raise ExperimentError(f"{where} must be a mapping")
    unknown = set(obj) - set(required) - set(optional)
    if unknown:
        raise ExperimentError(f"Unknown key(s) in {where}: {sorted(unknown)}")
    missing = set(required) - set(obj)
    if missing:
        raise ExperimentError(f"Missing key(s) in {where}: {sorted(missing)}")


def _is_int(v):
    return type(v) is int


def _is_num(v):
    return type(v) in (int, float) and np.isfinite(v)


def _str_list(value, where, *, allow_empty=False):
    if (
        not isinstance(value, list)
        or (not value and not allow_empty)
        or not all(isinstance(v, str) and v.strip() for v in value)
    ):
        raise ExperimentError(f"{where} must be a nonempty list of nonempty strings")
    return list(value)


def _str(value, where):
    if not isinstance(value, str) or not value.strip():
        raise ExperimentError(f"{where} must be a nonempty string")
    return value


def _variants(value, where):
    names = _str_list(value, where)
    bad = [v for v in names if v not in ALL_VARIANTS]
    if bad or len(set(names)) != len(names):
        raise ExperimentError(
            f"{where} must be unique names from {ALL_VARIANTS}, got {names}"
        )
    return names


def _validate_autoencoder(raw):
    _check_keys(raw, "autoencoder", optional=DEFAULT_AUTOENCODER)
    ae = {**DEFAULT_AUTOENCODER, **raw}
    for key in ("epochs", "patience", "hidden", "latent"):
        if not _is_int(ae[key]) or ae[key] <= 0:
            raise ExperimentError(f"autoencoder.{key} must be a positive integer")
    if not _is_num(ae["lr"]) or ae["lr"] <= 0:
        raise ExperimentError("autoencoder.lr must be positive")
    if not _is_num(ae["mask_rate"]) or not 0 <= ae["mask_rate"] < 1:
        raise ExperimentError("autoencoder.mask_rate must be in [0, 1)")
    if ae["device"] not in ("cpu", "cuda", "mps"):
        raise ExperimentError("autoencoder.device must be cpu, cuda or mps")
    if not _is_int(ae["batch_graphs"]) or ae["batch_graphs"] <= 0:
        raise ExperimentError("autoencoder.batch_graphs must be a positive integer")
    if ae["edge_weight"] not in EDGE_WEIGHTS:
        raise ExperimentError(f"autoencoder.edge_weight must be one of {EDGE_WEIGHTS}")
    top_k = ae["context_top_k"]
    if top_k is not None and (not _is_int(top_k) or top_k < 0):
        raise ExperimentError(
            "autoencoder.context_top_k must be null or an integer >= 0"
        )
    if ae["scaler"] not in SCALER_KINDS:
        raise ExperimentError(f"autoencoder.scaler must be one of {SCALER_KINDS}")
    if ae["score_exclude"] is not None:
        ae["score_exclude"] = _str_list(
            ae["score_exclude"], "autoencoder.score_exclude", allow_empty=True
        )
    return ae


def _validate_e4(raw, variants):
    _check_keys(
        raw,
        "e4",
        required=("fractions", "variants", "pool_graphs", "pool_labels"),
        optional=("pool_slices", "self_clean_drop_fraction"),
    )
    fractions = raw["fractions"]
    if (
        not isinstance(fractions, list)
        or not fractions
        or not all(_is_num(f) and 0 <= f < 1 for f in fractions)
        or len(set(fractions)) != len(fractions)
    ):
        raise ExperimentError("e4.fractions must be unique numbers in [0, 1)")
    e4 = {
        "fractions": [float(f) for f in fractions],
        "variants": _variants(raw["variants"], "e4.variants"),
        "pool_graphs": _str_list(raw["pool_graphs"], "e4.pool_graphs"),
        "pool_labels": _str(raw["pool_labels"], "e4.pool_labels"),
        "pool_slices": _str_list(
            raw.get("pool_slices", []), "e4.pool_slices", allow_empty=True
        ),
        "self_clean_drop_fraction": raw.get("self_clean_drop_fraction"),
    }
    sc = e4["self_clean_drop_fraction"]
    if sc is not None and not (_is_num(sc) and 0 < sc < 0.5):
        raise ExperimentError("e4.self_clean_drop_fraction must be in (0, 0.5)")
    if "B0" in e4["variants"] and not e4["pool_slices"]:
        raise ExperimentError("e4.pool_slices is required when B0 is in e4.variants")
    return e4


def _validate_e5(raw, variants):
    _check_keys(
        raw,
        "e5",
        required=(
            "extractor",
            "extract_args",
            "test_pcaps",
            "attacker_ips",
            "delays_s",
            "pads_bytes",
            "variants",
        ),
        optional=("perturb_seed",),
    )
    args = _str_list(raw["extract_args"], "e5.extract_args")
    reserved = {"--pcap", "--out", "--capture-id"} & set(args)
    if reserved:
        raise ExperimentError(f"e5.extract_args must not contain {sorted(reserved)}")
    pcaps = raw["test_pcaps"]
    if (
        not isinstance(pcaps, dict)
        or not pcaps
        or not all(
            isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()
            for k, v in pcaps.items()
        )
    ):
        raise ExperimentError("e5.test_pcaps must map capture_id to pcap path")
    ips = _str_list(raw["attacker_ips"], "e5.attacker_ips")
    for ip in ips:
        try:
            ipaddress.IPv4Address(ip.strip())
        except ValueError as exc:
            raise ExperimentError(f"e5.attacker_ips: invalid IPv4 {ip!r}") from exc
    delays, pads = raw["delays_s"], raw["pads_bytes"]
    if (
        not isinstance(delays, list)
        or not delays
        or not all(_is_num(d) and d >= 0 for d in delays)
        or len(set(delays)) != len(delays)
    ):
        raise ExperimentError("e5.delays_s must be unique numbers >= 0")
    if (
        not isinstance(pads, list)
        or not pads
        or not all(_is_int(p) and p >= 0 for p in pads)
        or len(set(pads)) != len(pads)
    ):
        raise ExperimentError("e5.pads_bytes must be unique integers >= 0")
    e5_variants = _variants(raw["variants"], "e5.variants")
    missing = [v for v in e5_variants if v not in variants]
    if missing:
        raise ExperimentError(
            f"e5.variants {missing} must also be in variants (E5 reuses E1 models)"
        )
    seed = raw.get("perturb_seed", 42)
    if not _is_int(seed) or not 0 <= seed < 2**32:
        raise ExperimentError("e5.perturb_seed must be an integer in [0, 2**32)")
    return {
        "extractor": _str(raw["extractor"], "e5.extractor"),
        "extract_args": args,
        "test_pcaps": dict(pcaps),
        "attacker_ips": ips,
        "delays_s": [float(d) for d in delays],
        "pads_bytes": list(pads),
        "variants": e5_variants,
        "perturb_seed": seed,
    }


def validate_config(raw, *, default_name="experiment"):
    """Strictly validate a parsed config and return it with defaults filled in."""
    _check_keys(
        raw,
        "config",
        required=("graphs", "labels", "split", "variants", "seeds"),
        optional=(
            "name",
            "slices",
            "fpr",
            "bootstrap",
            "synthetic",
            "iforest",
            "autoencoder",
            "feature_subset",
            "exclude_history_warmup",
            "e4",
            "e5",
        ),
    )
    feature_subset = raw.get("feature_subset", "all")
    if feature_subset not in FEATURE_SUBSETS:
        raise ExperimentError(
            f"feature_subset must be one of {sorted(FEATURE_SUBSETS)}"
        )
    variants = _variants(raw["variants"], "variants")
    seeds = raw["seeds"]
    if (
        not isinstance(seeds, list)
        or not seeds
        or not all(_is_int(s) and 0 <= s < 2**32 for s in seeds)
        or len(set(seeds)) != len(seeds)
    ):
        raise ExperimentError("seeds must be a nonempty list of unique integers")
    fpr = raw.get("fpr", 0.01)
    if not _is_num(fpr) or not 0 < fpr < 1:
        raise ExperimentError("fpr must be in (0, 1)")
    bootstrap = raw.get("bootstrap", 1000)
    if not _is_int(bootstrap) or bootstrap < 0:
        raise ExperimentError("bootstrap must be an integer >= 0")
    synthetic = raw.get("synthetic", False)
    if type(synthetic) is not bool:
        raise ExperimentError("synthetic must be a boolean")
    exclude_warmup = raw.get("exclude_history_warmup", False)
    if type(exclude_warmup) is not bool:
        raise ExperimentError("exclude_history_warmup must be a boolean")
    iforest_raw = raw.get("iforest", {})
    _check_keys(iforest_raw, "iforest", optional=("n_estimators",))
    n_estimators = iforest_raw.get("n_estimators", 200)
    if not _is_int(n_estimators) or n_estimators <= 0:
        raise ExperimentError("iforest.n_estimators must be a positive integer")
    cfg = {
        "name": _str(raw.get("name", default_name), "name"),
        "graphs": _str_list(raw["graphs"], "graphs"),
        "slices": _str_list(raw.get("slices", []), "slices", allow_empty=True),
        "labels": _str(raw["labels"], "labels"),
        "split": _str(raw["split"], "split"),
        "variants": variants,
        "seeds": list(seeds),
        "fpr": float(fpr),
        "bootstrap": bootstrap,
        "synthetic": synthetic,
        "iforest": {"n_estimators": n_estimators},
        "autoencoder": _validate_autoencoder(raw.get("autoencoder", {})),
        "feature_subset": feature_subset,
        "exclude_history_warmup": exclude_warmup,
        "e4": None,
        "e5": None,
    }
    if raw.get("e4") is not None:
        cfg["e4"] = _validate_e4(raw["e4"], variants)
    if raw.get("e5") is not None:
        cfg["e5"] = _validate_e5(raw["e5"], variants)
    needs_b0 = "B0" in variants
    if needs_b0 and not cfg["slices"]:
        raise ExperimentError("slices are required when B0 is in variants")
    return cfg


def load_config(path):
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ExperimentError(f"Cannot read config {path}: {exc}") from exc
    return raw, validate_config(raw, default_name=path.stem)


def _input_paths(cfg):
    paths = [*cfg["graphs"], *cfg["slices"], cfg["labels"], cfg["split"]]
    if cfg["e4"]:
        paths += [
            *cfg["e4"]["pool_graphs"],
            *cfg["e4"]["pool_slices"],
            cfg["e4"]["pool_labels"],
        ]
    if cfg["e5"]:
        paths += [cfg["e5"]["extractor"], *cfg["e5"]["test_pcaps"].values()]
    return paths


# --------------------------------------------------------------------------
# Provenance
# --------------------------------------------------------------------------


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git(*args):
    try:
        res = subprocess.run(
            ["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return res.stdout.strip()


def git_info():
    commit = _git("rev-parse", "HEAD")
    status = _git("status", "--porcelain")
    return {"commit": commit, "dirty": None if status is None else bool(status)}


def library_versions():
    import sklearn
    import torch

    return {
        "python": platform.python_version(),
        "torch": str(torch.__version__),
        "sklearn": str(sklearn.__version__),
        "numpy": str(np.__version__),
    }


def write_resolved_config(out, config_path, raw, cfg):
    config_path = Path(config_path)
    resolved = {
        "config_path": str(config_path),
        "config_sha256": sha256_file(config_path),
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "argv": sys.argv,
        "config_raw": raw,
        "settings": cfg,
        "input_sha256": {p: sha256_file(p) for p in _input_paths(cfg)},
        "git": git_info(),
        "versions": library_versions(),
    }
    (out / "config.resolved.json").write_text(
        json.dumps(resolved, indent=2, allow_nan=False), encoding="utf-8"
    )
    with (out / "config.yaml").open("xb") as stream:
        stream.write(config_path.read_bytes())


# --------------------------------------------------------------------------
# Aggregation (pure functions, no extractor / training required)
# --------------------------------------------------------------------------


def summarize_values(values):
    """Population mean/std over non-null values; nulls kept in ``values``."""
    present = [float(v) for v in values if v is not None]
    return {
        "mean": float(np.mean(present)) if present else None,
        "std": float(np.std(present)) if present else None,
        "values": [None if v is None else float(v) for v in values],
    }


def _metric_entry(values, ci, ci_seed):
    entry = summarize_values(values)
    entry["ci_low"] = ci.get("ci_low") if ci else None
    entry["ci_high"] = ci.get("ci_high") if ci else None
    entry["ci_seed"] = ci_seed if ci else None
    return entry


def build_row(label, variant, params, run_names, run_metrics, cis=None, ci_seed=None):
    """Build one comparison row from per-seed metrics.json dicts."""
    cis = cis or {}
    metrics = {
        name: _metric_entry([m.get(name) for m in run_metrics], cis.get(name), ci_seed)
        for name in TRACKED_METRICS
    }
    by_scenario = {}
    scenarios = sorted({s for m in run_metrics for s in m.get("by_scenario", {})})
    for scenario in scenarios:
        subs = [m.get("by_scenario", {}).get(scenario) for m in run_metrics]
        first = next(s for s in subs if s is not None)
        recall = summarize_values([None if s is None else s["recall"] for s in subs])
        by_scenario[scenario] = {
            "recall": recall,
            "known_malicious": int(first["tp"] + first["fn"]),
            "known_normal": int(first["fp"] + first["tn"]),
        }
    return {
        "label": label,
        "variant": variant,
        "params": dict(params),
        "runs": list(run_names),
        "metrics": metrics,
        "by_scenario": by_scenario,
    }


def _round_delta(a, b):
    if a is None or b is None:
        return None
    return float(b - a)


def _cohort_key(record):
    return (record["capture_id"], record["window_id"], record["node_id"])


def _comparable(record):
    """Target with a score, eligible window and known label (evaluate.py main cohort)."""
    return (
        record["target"]
        and record.get("status", "scored") == "scored"
        and record.get("score") is not None
        and record.get("window_status", "ok") == "ok"
        and record["label"] != -1
    )


def common_cohort(records_a, records_b):
    """Restrict two runs to host-windows comparable in both (e.g. B0 skips idle windows)."""
    keys = {_cohort_key(r) for r in records_a if _comparable(r)} & {
        _cohort_key(r) for r in records_b if _comparable(r)
    }

    def pick(records):
        return [r for r in records if _comparable(r) and _cohort_key(r) in keys]

    return pick(records_a), pick(records_b)


def _deltas(records_a, thr_a, records_b, thr_b):
    ma, mb = compute_metrics(records_a, thr_a), compute_metrics(records_b, thr_b)
    return {m: _round_delta(ma[m], mb[m]) for m in PAIR_METRICS}


def paired_delta(records_a, thr_a, records_b, thr_b, *, n_resamples=0, seed=42):
    """delta = metric(b) - metric(a) on the common cohort, with a paired group bootstrap.

    Both runs are resampled with the same independent groups (sessions), so the interval
    reflects the difference itself rather than two unrelated marginal intervals.
    """
    a, b = common_cohort(records_a, records_b)
    result = {
        "common_targets": len(a),
        "delta": _deltas(a, thr_a, b, thr_b),
        "ci": {m: None for m in PAIR_METRICS},
    }
    by_group_a, by_group_b = {}, {}
    for r in a:
        by_group_a.setdefault(r.get("group_id") or r["capture_id"], []).append(r)
    for r in b:
        by_group_b.setdefault(r.get("group_id") or r["capture_id"], []).append(r)
    groups = sorted(by_group_a)
    if n_resamples <= 0 or len(groups) < 2:
        return result
    rng = np.random.default_rng(seed)
    samples = {m: [] for m in PAIR_METRICS}
    for _ in range(n_resamples):
        drawn = [groups[int(i)] for i in rng.choice(len(groups), size=len(groups))]
        sa = [r for g in drawn for r in by_group_a[g]]
        sb = [r for g in drawn for r in by_group_b[g]]
        for m, v in _deltas(sa, thr_a, sb, thr_b).items():
            if v is not None:
                samples[m].append(v)
    alpha = (1.0 - CI_LEVEL) / 2.0
    for m, vals in samples.items():
        if vals:
            result["ci"][m] = {
                "ci_low": float(np.quantile(vals, alpha)),
                "ci_high": float(np.quantile(vals, 1.0 - alpha)),
                "valid_resamples": len(vals),
            }
    return result


def build_pairs(rows, paired=None):
    """The four DESIGN 4.4 questions, for rows without grid params, if both exist.

    ``paired`` maps (a, b) to per-seed ``paired_delta`` results (first seed carries the
    CI). Without it the deltas fall back to differences of per-variant means, whose
    cohorts may differ (B0 has no idle windows) — kept only for pure unit use.
    """
    plain = {r["variant"]: r for r in rows if not r["params"]}
    pairs = []
    for a, b, question in PAIR_QUESTIONS:
        if a not in plain or b not in plain:
            continue
        per_seed = (paired or {}).get((a, b))
        if per_seed:
            delta = {
                m: summarize_values([p["delta"][m] for p in per_seed])["mean"]
                for m in PAIR_METRICS
            }
            pairs.append(
                {
                    "a": a,
                    "b": b,
                    "question": question,
                    "delta": delta,
                    "delta_ci": per_seed[0]["ci"],
                    "cohort": "common",
                    "common_targets": per_seed[0]["common_targets"],
                }
            )
            continue
        delta = {
            m: _round_delta(
                plain[a]["metrics"][m]["mean"], plain[b]["metrics"][m]["mean"]
            )
            for m in PAIR_METRICS
        }
        pairs.append(
            {
                "a": a,
                "b": b,
                "question": question,
                "delta": delta,
                "delta_ci": {m: None for m in PAIR_METRICS},
                "cohort": "per_variant",
                "common_targets": None,
            }
        )
    return pairs


def compute_paired(base_dir, groups, cfg):
    """Per-seed common-cohort deltas for the DESIGN 4.4 pairs from E1 run dirs."""
    base = Path(base_dir)
    runs = {variant: names for _, variant, params, names in groups if not params}
    paired = {}
    for a, b, _ in PAIR_QUESTIONS:
        if a not in runs or b not in runs:
            continue
        results = []
        for i, (name_a, name_b) in enumerate(zip(runs[a], runs[b])):
            ma, mb = _read_metrics(base / name_a), _read_metrics(base / name_b)
            results.append(
                paired_delta(
                    load_scores_ndjson(base / name_a / "scores.ndjson"),
                    ma["threshold"],
                    load_scores_ndjson(base / name_b / "scores.ndjson"),
                    mb["threshold"],
                    n_resamples=cfg["bootstrap"] if i == 0 else 0,
                    seed=cfg["seeds"][0],
                )
            )
        paired[(a, b)] = results
    return paired


def collect_notes(rows, reasons_by_label, bootstrap_info):
    notes = []
    for row in rows:
        reasons = reasons_by_label.get(row["label"], {})
        for name, entry in row["metrics"].items():
            if entry["mean"] is None:
                why = reasons.get(name, "undefined")
                notes.append(f"{row['label']}: {name} undefined for all seeds ({why})")
    no_malicious = sorted(
        {
            s
            for row in rows
            for s, v in row["by_scenario"].items()
            if v["known_malicious"] == 0
        }
    )
    for scenario in no_malicious:
        notes.append(
            f"scenario {scenario!r} has no known malicious windows (recall undefined)"
        )
    if bootstrap_info["n_resamples"] and bootstrap_info["n_groups"] < 2:
        notes.append(
            "only one independent test group: bootstrap CIs are not computed (null)"
        )
    elif bootstrap_info["n_resamples"] and bootstrap_info["small_sample_warning"]:
        notes.append(
            f"only {bootstrap_info['n_groups']} independent test groups: "
            "bootstrap CIs are unreliable (small sample)"
        )
    if not bootstrap_info["n_resamples"]:
        notes.append("bootstrap disabled: CI fields are null")
    return notes


def build_comparison(experiment, rows, *, cfg, bootstrap_info, notes=(), paired=None):
    all_notes = list(notes)
    if cfg["synthetic"]:
        all_notes.append("synthetic data: wiring check only, not a detection benchmark")
    return {
        "schema": SCHEMA,
        "experiment": experiment,
        "synthetic": cfg["synthetic"],
        "fpr": cfg["fpr"],
        "seeds": cfg["seeds"],
        "rows": rows,
        "pairs": build_pairs(rows, paired) if experiment == "e1" else [],
        "bootstrap": bootstrap_info,
        "notes": all_notes,
    }


def _fmt_stat(entry, ci=True):
    if entry["mean"] is None:
        return "n/a"
    text = f"{entry['mean']:.4f} ± {entry['std']:.4f}"
    if ci and entry["ci_low"] is not None and entry["ci_high"] is not None:
        text += f" [{entry['ci_low']:.4f}, {entry['ci_high']:.4f}]"
    return text


def _fmt_delta(value):
    return "n/a" if value is None else f"{value:+.4f}"


def render_markdown(comparison):
    exp = comparison["experiment"].upper()
    cols = list(TRACKED_METRICS)
    lines = [
        f"# {exp} comparison (FPR {comparison['fpr']}, seeds {comparison['seeds']})",
        "",
        "Cells: mean ± std over seeds [95% group-bootstrap CI of the first seed].",
        "",
        "| Run | " + " | ".join(cols) + " |",
        "|---|" + "---|" * len(cols),
    ]
    for row in comparison["rows"]:
        cells = [_fmt_stat(row["metrics"][c]) for c in cols]
        lines.append(f"| {row['label']} | " + " | ".join(cells) + " |")
    scenarios = sorted(
        {
            s
            for row in comparison["rows"]
            for s, v in row["by_scenario"].items()
            if v["known_malicious"] > 0
        }
    )
    lines += ["", f"## {exp} per-scenario recall (held-out scenarios)", ""]
    if scenarios:
        lines += [
            "| Run | " + " | ".join(scenarios) + " |",
            "|---|" + "---|" * len(scenarios),
        ]
        for row in comparison["rows"]:
            cells = [
                _fmt_stat(row["by_scenario"][s]["recall"], ci=False)
                if s in row["by_scenario"]
                else "n/a"
                for s in scenarios
            ]
            lines.append(f"| {row['label']} | " + " | ".join(cells) + " |")
    else:
        lines.append("No scenario with known malicious windows.")
    if comparison["pairs"]:
        lines += [
            "",
            "## Pairwise questions (delta = b - a)",
            "",
            "Common cohort: target host-windows scored by both variants (B0 skips idle "
            "windows); mean over seeds [95% paired group-bootstrap CI of the first seed].",
            "",
            "| a | b | Question | Common targets | recall | average_precision |",
            "|---|---|---|---|---|---|",
        ]
        for p in comparison["pairs"]:
            d, ci = p["delta"], p.get("delta_ci") or {}
            cells = []
            for m in PAIR_METRICS:
                text = _fmt_delta(d[m])
                if ci.get(m):
                    text += f" [{ci[m]['ci_low']:+.4f}, {ci[m]['ci_high']:+.4f}]"
                cells.append(text)
            common = p.get("common_targets")
            lines.append(
                f"| {p['a']} | {p['b']} | {p['question']} | "
                f"{'n/a' if common is None else common} | " + " | ".join(cells) + " |"
            )
    if comparison["notes"]:
        lines += ["", "## Notes", ""] + [f"- {n}" for n in comparison["notes"]]
    return "\n".join(lines) + "\n"


def _read_metrics(run_dir):
    return json.loads((Path(run_dir) / "metrics.json").read_text(encoding="utf-8"))


def _compute_ci(run_dir, metrics, n_resamples, seed):
    if n_resamples <= 0:
        return None, None
    records = load_scores_ndjson(Path(run_dir) / "scores.ndjson")
    res = bootstrap_ci_by_group(
        records,
        metrics["threshold"],
        n_resamples=n_resamples,
        ci=CI_LEVEL,
        seed=seed,
    )
    return res["metrics"], res


def _n_groups(run_dir):
    records = load_scores_ndjson(Path(run_dir) / "scores.ndjson")
    return len({r.get("group_id") or r.get("capture_id") for r in records})


def aggregate_experiment(experiment, base_dir, groups, cfg, *, notes=()):
    """Aggregate run dirs into comparison.json/.md and dashboard_meta.json.

    ``groups``: iterable of (label, variant, params, [run dir names]).
    """
    base = Path(base_dir)
    rows, reasons = [], {}
    first_run = None
    for label, variant, params, run_names in groups:
        run_metrics = [_read_metrics(base / name) for name in run_names]
        first_run = first_run or base / run_names[0]
        # Resampling one independent session always returns the same sample:
        # the interval would collapse to a point and look falsely precise.
        resamples = cfg["bootstrap"] if _n_groups(base / run_names[0]) >= 2 else 0
        cis, _ = _compute_ci(
            base / run_names[0], run_metrics[0], resamples, cfg["seeds"][0]
        )
        rows.append(
            build_row(
                label, variant, params, run_names, run_metrics, cis, cfg["seeds"][0]
            )
        )
        reasons[label] = run_metrics[0].get("undefined_metric_reasons", {})
    n_groups = _n_groups(first_run)
    bootstrap_info = {
        "n_resamples": cfg["bootstrap"],
        "ci": CI_LEVEL if cfg["bootstrap"] else None,
        "n_groups": n_groups,
        "small_sample_warning": n_groups < 5,
    }
    all_notes = [*notes, *collect_notes(rows, reasons, bootstrap_info)]
    paired = compute_paired(base, groups, cfg) if experiment == "e1" else None
    comparison = build_comparison(
        experiment,
        rows,
        cfg=cfg,
        bootstrap_info=bootstrap_info,
        notes=all_notes,
        paired=paired,
    )
    (base / "comparison.json").write_text(
        json.dumps(comparison, indent=2, allow_nan=False), encoding="utf-8"
    )
    (base / "comparison.md").write_text(render_markdown(comparison), encoding="utf-8")
    meta = {
        "title": f"{cfg['name']} {experiment.upper()}",
        "synthetic": cfg["synthetic"],
        "note": None,
    }
    (base / "dashboard_meta.json").write_text(
        json.dumps(meta, indent=2), encoding="utf-8"
    )
    return comparison


# --------------------------------------------------------------------------
# Running single cells
# --------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class SplitPaths:
    train: Path
    validation: Path
    calibration: Path
    test: Path
    slices: tuple = ()


def train_neural(variant, split, ckpt, cfg, seed, *, contamination, self_clean):
    ae = cfg["autoencoder"]
    train_autoencoder(
        split.train,
        split.validation,
        split.calibration,
        ckpt,
        epochs=ae["epochs"],
        patience=ae["patience"],
        hidden=ae["hidden"],
        latent=ae["latent"],
        lr=ae["lr"],
        mask_rate=ae["mask_rate"],
        fpr=cfg["fpr"],
        seed=seed,
        device=ae["device"],
        no_edges=variant == "N0",
        contamination_experiment=contamination,
        self_clean_drop_fraction=self_clean,
        scaler_kind=ae["scaler"],
        batch_graphs=ae["batch_graphs"],
        edge_weight=ae["edge_weight"],
        context_top_k=ae["context_top_k"],
        score_exclude=ae["score_exclude"],
    )


def run_baseline(variant, split, run_dir, cfg, seed, *, contamination, self_clean):
    common = dict(
        validation_path=split.validation,
        n_estimators=cfg["iforest"]["n_estimators"],
        fpr=cfg["fpr"],
        seed=seed,
        contamination_experiment=contamination,
    )
    if variant == "B0":
        return run_b0_baseline(
            split.train,
            split.calibration,
            split.test,
            list(split.slices),
            run_dir,
            **common,
        )
    return run_host_baseline(
        split.train,
        split.calibration,
        split.test,
        variant,
        run_dir,
        self_clean_drop_fraction=self_clean,
        **common,
    )


def run_cell(
    variant,
    split,
    run_dir,
    cfg,
    seed,
    *,
    ckpt,
    contamination=False,
    self_clean=0.0,
):
    """Train + score one variant/seed into ``run_dir`` (metrics.json + scores.ndjson)."""
    if variant in NEURAL:
        train_neural(
            variant,
            split,
            ckpt,
            cfg,
            seed,
            contamination=contamination,
            self_clean=self_clean,
        )
        return evaluate_checkpoint(
            ckpt, split.test, run_dir, device=cfg["autoencoder"]["device"]
        )
    return run_baseline(
        variant,
        split,
        run_dir,
        cfg,
        seed,
        contamination=contamination,
        self_clean=self_clean,
    )


# --------------------------------------------------------------------------
# Data preparation
# --------------------------------------------------------------------------


def prepare_data(cfg, out):
    data_dir = out / "data"
    join_and_split(
        cfg["graphs"],
        cfg["labels"],
        cfg["split"],
        data_dir,
        feature_subset=cfg["feature_subset"],
        exclude_history_warmup=cfg["exclude_history_warmup"],
    )
    split = SplitPaths(
        data_dir / "train.json",
        data_dir / "validation.json",
        data_dir / "calibration.json",
        data_dir / "test.json",
        tuple(Path(p) for p in cfg["slices"]),
    )
    *_, report = prepare_splits(
        split.train, split.validation, split.calibration, split.test
    )
    if report["status"] != "valid_research_v1":
        raise ExperimentError(f"Preflight failed: {report['status']}")
    with (data_dir / "preflight.json").open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
    return split, report


# --------------------------------------------------------------------------
# E1 / E2
# --------------------------------------------------------------------------


def run_e1(cfg, split, out):
    e1 = out / "e1"
    e1.mkdir()
    groups = []
    for variant in cfg["variants"]:
        names = []
        for seed in cfg["seeds"]:
            name = f"{variant}-s{seed}"
            _log(f"E1 {name}")
            run_cell(
                variant,
                split,
                e1 / name,
                cfg,
                seed,
                ckpt=out / "models" / f"{name}.pt",
            )
            names.append(name)
        groups.append((variant, variant, {}, names))
    return aggregate_experiment("e1", e1, groups, cfg)


# --------------------------------------------------------------------------
# E4 contamination
# --------------------------------------------------------------------------


def _scenario_atoms(graphs):
    atoms = set()
    for graph in graphs:
        if any(label == 1 for label in graph["labels"]):
            atoms.update(graph["scenario"].split("+"))
    return atoms


def _target_counts(graphs):
    total = contaminated = 0
    for graph in graphs:
        for label, is_target in zip(graph["labels"], graph["target_mask"]):
            if is_target:
                total += 1
                contaminated += label == 1
    return total, contaminated


def select_pool_graphs(clean_graphs, pool_graphs, fraction):
    """Add whole pool graphs (ordered by capture_id, window start) until the
    contaminated-target fraction of the train split reaches ``fraction``.
    """
    total, contaminated = _target_counts(clean_graphs)
    if total == 0:
        raise ExperimentError("Clean train split has no target nodes")
    chosen = []
    if fraction > 0:
        # window_id is a decimal string ("10" < "9"); order chronologically instead.
        ordered = sorted(
            pool_graphs, key=lambda g: (g["capture_id"], g["window_start_ms"])
        )
        for graph in ordered:
            if contaminated / total >= fraction:
                break
            t, c = _target_counts([graph])
            chosen.append(graph)
            total += t
            contaminated += c
        if contaminated / total < fraction:
            raise ExperimentError(
                f"Contamination pool too small for p={fraction}: whole pool reaches "
                f"only {contaminated / total:.4f}"
            )
    return chosen, {
        "requested": fraction,
        "achieved": contaminated / total,
        "pool_graphs_added": len(chosen),
        "total_train_targets": total,
        "contaminated_train_targets": contaminated,
    }


def _graph_capture_ids(paths):
    ids = set()
    for p in paths:
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        ids.update(g["capture_id"] for g in data["graphs"])
    return ids


def build_pool_context(cfg, out, split):
    """Join clean + pool graphs once; return (clean train, pool graphs, test guard)."""
    e4 = cfg["e4"]
    manifest = load_split_manifest(cfg["split"])
    pool_caps = _graph_capture_ids(e4["pool_graphs"])
    clash = pool_caps & set(manifest["captures"])
    if clash:
        raise ExperimentError(
            f"Pool captures {sorted(clash)} are already in the main split manifest"
        )
    scratch = out / "work" / "e4" / "pool-join"
    scratch.mkdir(parents=True)
    rows = load_labels_csv(cfg["labels"]) + load_labels_csv(e4["pool_labels"])
    labels_csv = scratch / "labels.csv"
    with labels_csv.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream,
            ["capture_id", "host_ip", "start_ms", "end_ms", "scenario", "label"],
        )
        writer.writeheader()
        writer.writerows(rows)
    captures = {
        **manifest["captures"],
        **{c: {"split": "train", "group_id": f"pool:{c}"} for c in sorted(pool_caps)},
    }
    manifest_json = scratch / "split.json"
    manifest_json.write_text(
        json.dumps(
            {
                "captures": captures,
                "held_out_scenarios": manifest["held_out_scenarios"],
            }
        ),
        encoding="utf-8",
    )
    join_dir = scratch / "join"
    try:
        join_and_split(
            [*cfg["graphs"], *e4["pool_graphs"]],
            labels_csv,
            manifest_json,
            join_dir,
            allow_train_contamination=True,
            feature_subset=cfg["feature_subset"],
            exclude_history_warmup=cfg["exclude_history_warmup"],
        )
    except ValueError as exc:
        raise ExperimentError(f"E4 pool join failed: {exc}") from exc
    for name in ("validation", "calibration", "test"):
        if (
            load_dataset(join_dir / f"{name}.json")["sha256"]
            != load_dataset(getattr(split, name))["sha256"]
        ):
            raise ExperimentError(f"E4 pool join changed the {name} split")
    joined_train = load_dataset(join_dir / "train.json")["graphs"]
    pool = [g for g in joined_train if g["capture_id"] in pool_caps]
    test = load_dataset(split.test)
    overlap = _scenario_atoms(pool) & _scenario_atoms(test["graphs"])
    if overlap:
        raise ExperimentError(
            f"Leakage: pool scenarios {sorted(overlap)} overlap test scenarios"
        )
    return pool


def _pct(p):
    return f"{p * 100:g}"


def _write_train(path, template, graphs):
    payload = {
        "schema_version": 1,
        "window_ms": template["window_ms"],
        "feature_names": template["feature_names"],
        "graphs": graphs,
    }
    write_dataset(payload, path)


def run_e4(cfg, split, out):
    e4 = cfg["e4"]
    pool = build_pool_context(cfg, out, split)
    clean = load_dataset(split.train)
    pool_slices = tuple(Path(p) for p in e4["pool_slices"])
    e4_dir = out / "e4"
    e4_dir.mkdir()
    stats, groups, notes = {}, [], []
    for p in e4["fractions"]:
        chosen, info = select_pool_graphs(clean["graphs"], pool, p)
        stats[_pct(p)] = info
        notes.append(
            f"p={_pct(p)}%: achieved contaminated-target fraction "
            f"{info['achieved']:.4f} ({info['pool_graphs_added']} pool windows added)"
        )
        if p == 0:
            train_path = split.train
        else:
            train_path = out / "work" / "e4" / f"train-p{_pct(p)}.json"
            _write_train(train_path, clean, [*clean["graphs"], *chosen])
        contaminated = info["contaminated_train_targets"] > 0
        p_split = dataclasses.replace(
            split, train=train_path, slices=(*split.slices, *pool_slices)
        )
        arms = [("", 0.0)]
        if e4["self_clean_drop_fraction"]:
            arms.append(("-clean", float(e4["self_clean_drop_fraction"])))
        for variant in e4["variants"]:
            for suffix, drop in arms:
                if drop and variant == "B0":
                    continue
                names = []
                for seed in cfg["seeds"]:
                    name = f"{variant}-p{_pct(p)}{suffix}-s{seed}"
                    _log(f"E4 {name}")
                    run_cell(
                        variant,
                        p_split,
                        e4_dir / name,
                        cfg,
                        seed,
                        ckpt=out / "models" / "e4" / f"{name}.pt",
                        contamination=contaminated,
                        self_clean=drop,
                    )
                    names.append(name)
                label = f"{variant} p={_pct(p)}%" + (" +clean" if drop else "")
                params = {"contamination": p}
                if drop:
                    params["self_clean_drop_fraction"] = drop
                groups.append((label, variant, params, names))
    (e4_dir / "contamination.json").write_text(
        json.dumps(stats, indent=2, allow_nan=False), encoding="utf-8"
    )
    return aggregate_experiment("e4", e4_dir, groups, cfg, notes=notes)


# --------------------------------------------------------------------------
# E5 perturbation
# --------------------------------------------------------------------------


def _fmt_g(value):
    return f"{value:g}"


def run_extractor(extractor, pcap, capture_id, out_dir, extract_args):
    cmd = [
        str(extractor),
        "extract",
        "--pcap",
        str(pcap),
        "--out",
        str(out_dir),
        "--capture-id",
        capture_id,
        *extract_args,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise ExperimentError(f"Extractor failed for {capture_id}: {res.stderr[-500:]}")
    return json.loads(res.stdout)


def _filter_ndjson(path, drop_captures, dest):
    """Return ``path`` or a filtered copy without lines of ``drop_captures``."""
    kept, dropped = [], 0
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip() and json.loads(line)["capture_id"] in drop_captures:
            dropped += 1
        else:
            kept.append(line)
    if not dropped:
        return Path(path)
    dest.write_text("\n".join(kept) + "\n", encoding="utf-8")
    return dest


def _filter_graphs(path, drop_captures, dest):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    kept = [g for g in data["graphs"] if g["capture_id"] not in drop_captures]
    if len(kept) == len(data["graphs"]):
        return Path(path)
    if not kept:
        return None
    data["graphs"] = kept
    dest.write_text(json.dumps(data), encoding="utf-8")
    return dest


def _perturbed_test_split(cfg, split, out, tag, delay, pad):
    e5 = cfg["e5"]
    work = out / "work" / "e5" / tag
    work.mkdir(parents=True)
    replaced = set(e5["test_pcaps"])
    graphs, slices = [], []
    for i, path in enumerate(cfg["graphs"]):
        kept = _filter_graphs(path, replaced, work / f"orig-graphs-{i}.json")
        if kept is not None:
            graphs.append(kept)
    for i, path in enumerate(cfg["slices"]):
        slices.append(_filter_ndjson(path, replaced, work / f"orig-slices-{i}.ndjson"))
    for cap, pcap in sorted(e5["test_pcaps"].items()):
        cap_dir = work / cap
        cap_dir.mkdir(parents=True, exist_ok=True)
        perturb_pcap(
            pcap,
            cap_dir / "perturbed.pcap",
            attacker_ips=e5["attacker_ips"],
            delay_max_s=delay,
            pad_max_bytes=pad,
            seed=e5["perturb_seed"],
            manifest_path=cap_dir / "perturb.json",
        )
        run_extractor(
            e5["extractor"],
            cap_dir / "perturbed.pcap",
            cap,
            cap_dir / "extract",
            e5["extract_args"],
        )
        graphs.append(cap_dir / "extract" / "graphs.json")
        slices.append(cap_dir / "extract" / "flow-window-slices.ndjson")
    join_dir = work / "join"
    join_and_split(
        graphs,
        cfg["labels"],
        cfg["split"],
        join_dir,
        feature_subset=cfg["feature_subset"],
        exclude_history_warmup=cfg["exclude_history_warmup"],
    )
    for name in ("train", "validation", "calibration"):
        if (
            load_dataset(join_dir / f"{name}.json")["sha256"]
            != load_dataset(getattr(split, name))["sha256"]
        ):
            raise ExperimentError(f"E5 perturbation changed the {name} split")
    return dataclasses.replace(split, test=join_dir / "test.json", slices=tuple(slices))


def _check_e5_captures(cfg, split):
    test_caps = {g["capture_id"] for g in load_dataset(split.test)["graphs"]}
    bad = sorted(set(cfg["e5"]["test_pcaps"]) - test_caps)
    if bad:
        raise ExperimentError(f"e5.test_pcaps {bad} are not test-split captures")


def run_e5(cfg, split, out):
    e5 = cfg["e5"]
    _check_e5_captures(cfg, split)
    e5_dir = out / "e5"
    e5_dir.mkdir()
    cells = {}
    for delay in e5["delays_s"]:
        for pad in e5["pads_bytes"]:
            tag = f"d{_fmt_g(delay)}-k{pad}"
            _log(f"E5 perturb+extract {tag}")
            p_split = _perturbed_test_split(cfg, split, out, tag, delay, pad)
            for variant in e5["variants"]:
                names = []
                for seed in cfg["seeds"]:
                    name = f"{variant}-{tag}-s{seed}"
                    _log(f"E5 {name}")
                    if variant in NEURAL:
                        ckpt = out / "models" / f"{variant}-s{seed}.pt"
                        evaluate_checkpoint(
                            ckpt,
                            p_split.test,
                            e5_dir / name,
                            device=cfg["autoencoder"]["device"],
                        )
                    else:
                        run_baseline(
                            variant,
                            p_split,
                            e5_dir / name,
                            cfg,
                            seed,
                            contamination=False,
                            self_clean=0.0,
                        )
                    names.append(name)
                label = f"{variant} d={_fmt_g(delay)}s k={pad}B"
                params = {"delay_s": delay, "pad_bytes": pad}
                cells[(variant, tag)] = (label, variant, params, names)
    groups = list(cells.values())
    notes = [
        "Offline PCAP perturbation measures detector sensitivity; "
        "it does not prove protocol liveness."
    ]
    return aggregate_experiment("e5", e5_dir, groups, cfg, notes=notes)


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------


def run_experiments(config_path, out_dir):
    raw, cfg = load_config(config_path)
    out = Path(out_dir)
    if out.exists():
        raise ExperimentError(f"Output directory {out} already exists")
    missing = [p for p in _input_paths(cfg) if not Path(p).exists()]
    if missing:
        raise ExperimentError(f"Input file(s) not found: {missing}")
    out.mkdir(parents=True)
    write_resolved_config(out, config_path, raw, cfg)
    _log("preparing data")
    split, report = prepare_data(cfg, out)
    summary = {
        "out": str(out),
        "preflight": report["status"],
        "synthetic": cfg["synthetic"],
        "experiments": {},
    }
    stages = [("e1", run_e1)]
    if cfg["e4"]:
        stages.append(("e4", run_e4))
    if cfg["e5"]:
        stages.append(("e5", run_e5))
    for name, stage in stages:
        comparison = stage(cfg, split, out)
        summary["experiments"][name] = {
            "comparison": str(out / name / "comparison.json"),
            "rows": len(comparison["rows"]),
        }
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--out", required=True, help="new directory (must not exist)")
    args = parser.parse_args(argv)
    try:
        summary = run_experiments(args.config, args.out)
    except ExperimentError as exc:
        parser.error(str(exc))
    print(json.dumps(summary, allow_nan=False))


if __name__ == "__main__":
    main()
