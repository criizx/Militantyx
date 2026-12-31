"""Strict validation of the research JSON v1 format and flow-slice datasets."""

import hashlib
import json
from itertools import combinations
from pathlib import Path

import numpy as np
import torch

HOST_WINDOW_V1_FEATURES = (
    "packets_out_log1p",
    "packets_in_log1p",
    "ip_bytes_out_log1p",
    "ip_bytes_in_log1p",
    "active_flows_log1p",
    "tcp_flow_fraction",
    "udp_flow_fraction",
    "packet_ip_size_mean_log1p",
    "packet_ip_size_std_log1p",
    "packet_iat_mean_ms_log1p",
    "packet_iat_std_ms_log1p",
    "missing_iat",
    "out_neighbors_log1p",
    "in_neighbors_log1p",
    "union_neighbors_log1p",
    "outgoing_bytes_entropy",
    "largest_destination_fraction",
    "repeated_destination_fraction",
)

HISTORY_V2_FEATURES = (
    "new_destination_fraction",
    "beacon_regularity",
    "beacon_period_log1p",
)

HOST_WINDOW_V2_FEATURES = HOST_WINDOW_V1_FEATURES + HISTORY_V2_FEATURES

FEATURE_SUBSETS = {"all": None, "v1": HOST_WINDOW_V1_FEATURES}

WINDOW_STATUSES = ("ok", "degraded")

TRAFFIC_V1_FEATURES = HOST_WINDOW_V1_FEATURES[:12]
GRAPH_V1_FEATURES = HOST_WINDOW_V1_FEATURES[12:]

FLOW_SLICE_V1_FEATURES = (
    "packets_d0_log1p",
    "packets_d1_log1p",
    "ip_bytes_d0_log1p",
    "ip_bytes_d1_log1p",
    "duration_ms_log1p",
    "packet_ip_size_mean_log1p",
    "packet_ip_size_std_log1p",
    "packet_iat_mean_ms_log1p",
    "packet_iat_std_ms_log1p",
    "missing_iat",
    "is_tcp",
    "is_udp",
)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _strings(value, name):
    _require(
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) and item.strip() for item in value),
        f"{name} must be a nonempty list of nonempty strings",
    )
    _require(len(set(value)) == len(value), f"{name} must be unique")


def _numeric_rows(rows):
    width = len(rows[0]) if rows and isinstance(rows[0], list) else -1
    return all(
        isinstance(row, list)
        and len(row) == width
        and all(type(v) in (int, float) for v in row)
        for row in rows
    )


def _compact_features(obj):
    """``json`` object hook: turn each graph's ``x`` into a float64 array right after
    that graph is parsed, so a large file never holds all features as Python floats
    (~4x smaller). Malformed rows stay lists and are reported by the validator."""
    rows = obj.get("x")
    if "node_ids" in obj and isinstance(rows, list) and rows and _numeric_rows(rows):
        try:
            obj["x"] = np.asarray(rows, dtype=np.float64)
        except (ValueError, OverflowError):
            pass
    return obj


def _json_default(value):
    if isinstance(value, np.ndarray):
        return value.tolist()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def dumps_dataset(data, **kwargs):
    """``json.dumps`` for datasets whose features are numpy arrays (values round-trip)."""
    return json.dumps(data, default=_json_default, allow_nan=False, **kwargs)


def write_dataset(data, path):
    """Stream a dataset as compact JSON into a new file (never overwrites)."""
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(
            data, stream, default=_json_default, allow_nan=False, separators=(",", ":")
        )


def _file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_dataset(path, *, require_labels=True):
    # Hash by streaming and parse from text, so the raw bytes are not held alongside.
    sha256 = _file_sha256(path)
    data = json.loads(
        Path(path).read_text(encoding="utf-8"), object_hook=_compact_features
    )
    return validate_dataset_object(data, sha256=sha256, require_labels=require_labels)


def validate_dataset_object(data, *, raw_bytes=None, sha256=None, require_labels=True):
    _require(isinstance(data, dict), "Dataset must be an object")
    _require(
        type(data.get("schema_version")) is int and data["schema_version"] == 1,
        "Expected schema_version=1",
    )
    names = data.get("feature_names")
    _strings(names, "feature_names")
    _require(
        type(data.get("window_ms")) is int and data["window_ms"] > 0,
        "Need a positive integer window_ms",
    )
    graphs = data.get("graphs")
    _require(isinstance(graphs, list) and bool(graphs), "Dataset must contain graphs")
    observations, windows, captures, intervals = set(), set(), {}, {}
    for graph in graphs:
        _require(isinstance(graph, dict), "Graph must be an object")
        for key in ("capture_id", "window_id"):
            _require(
                isinstance(graph.get(key), str) and bool(graph[key].strip()),
                f"Missing string field: {key}",
            )
        if not require_labels:
            if "group_id" not in graph:
                graph["group_id"] = graph["capture_id"]
            if "scenario" not in graph:
                graph["scenario"] = "unlabeled"
        for key in ("group_id", "scenario"):
            _require(
                isinstance(graph.get(key), str) and bool(graph[key].strip()),
                f"Missing string field: {key}",
            )
        capture, window = graph["capture_id"], graph["window_id"]
        _require(
            captures.setdefault(capture, graph["group_id"]) == graph["group_id"],
            "One capture must belong to one group",
        )
        _require((capture, window) not in windows, "Duplicate capture-window graph")
        windows.add((capture, window))
        nodes = graph.get("node_ids")
        _strings(nodes, "node_ids")
        rows = graph.get("x")
        if isinstance(rows, np.ndarray):
            _require(
                rows.dtype == np.float64 and rows.shape == (len(nodes), len(names)),
                "Invalid numeric node feature shape",
            )
            x = rows
        else:
            _require(
                isinstance(rows, list)
                and len(rows) == len(nodes)
                and all(
                    isinstance(row, list)
                    and len(row) == len(names)
                    and all(type(v) in (int, float) for v in row)
                    for row in rows
                ),
                "Invalid numeric node feature shape",
            )
            try:
                x = np.asarray(rows, dtype=np.float64)
            except (ValueError, OverflowError) as exc:
                raise ValueError("Features exceed numeric range") from exc
        graph["x"] = x
        _require(
            np.isfinite(x).all() and (np.abs(x) <= np.finfo(np.float32).max).all(),
            "Features must be finite float32 values",
        )
        if "labels" not in graph and not require_labels:
            graph["labels"] = [-1] * len(nodes)
        labels = graph.get("labels")
        _require(
            isinstance(labels, list)
            and len(labels) == len(nodes)
            and all(type(v) is int and v in (-1, 0, 1) for v in labels),
            "Labels must be integers -1=unknown, 0=normal, 1=malicious",
        )
        edges = graph.get("edges")
        _require(
            isinstance(edges, list)
            and all(
                isinstance(e, list)
                and len(e) == 2
                and all(type(i) is int and 0 <= i < len(nodes) for i in e)
                for e in edges
            ),
            "Invalid directed edge index",
        )
        _require(
            len({tuple(e) for e in edges}) == len(edges)
            and all(a != b for a, b in edges),
            "Aggregate duplicate edges; self edges are implicit",
        )
        if "edge_ip_bytes" in graph:
            weights = graph["edge_ip_bytes"]
            _require(
                isinstance(weights, list)
                and len(weights) == len(edges)
                and all(type(v) is int and v > 0 for v in weights),
                "edge_ip_bytes must hold one positive integer per edge",
            )
        _require(
            graph.setdefault("status", "ok") in WINDOW_STATUSES,
            f"Window status must be one of {WINDOW_STATUSES}",
        )
        rejected = graph.setdefault("rejected_packets", 0)
        _require(
            type(rejected) is int
            and rejected >= 0
            and (rejected > 0) == (graph["status"] == "degraded"),
            "rejected_packets must be a nonnegative integer, > 0 exactly for degraded windows",
        )
        _require(
            type(graph.get("history_complete", True)) is bool,
            "history_complete must be a boolean when present",
        )
        start, end = graph.get("window_start_ms"), graph.get("window_end_ms")
        _require(
            type(start) is int
            and type(end) is int
            and start >= 0
            and end - start == data["window_ms"],
            "Invalid integer window bounds/duration",
        )
        refs = graph.get("evidence_refs")
        _require(
            isinstance(refs, list)
            and len(refs) == len(nodes)
            and all(
                isinstance(row, list)
                and all(isinstance(v, str) and v.strip() for v in row)
                and len(set(row)) == len(row)
                for row in refs
            ),
            "Need one evidence_refs list of unique nonempty strings per node",
        )
        target = graph.get("target_mask")
        _require(
            isinstance(target, list)
            and len(target) == len(nodes)
            and all(type(v) is bool for v in target)
            and any(target),
            "Need a boolean target_mask with at least one target host",
        )
        for node in nodes:
            key = (capture, window, node)
            _require(key not in observations, "Duplicate host-window observation")
            observations.add(key)
            intervals.setdefault((capture, node), []).append((start, end))
    for spans in intervals.values():
        spans.sort()
        _require(
            all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
            "Overlapping host windows would double-count exposure",
        )
    if sha256 is None:
        if raw_bytes is None:
            raw_bytes = dumps_dataset(data, sort_keys=True).encode("utf-8")
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
    data["sha256"] = sha256
    return data


def groups(data):
    return sorted({g["group_id"] for g in data["graphs"]})


def assert_disjoint(left, right):
    if set(groups(left)) & set(groups(right)):
        raise ValueError("Related capture groups overlap between splits")
    if {g["capture_id"] for g in left["graphs"]} & {
        g["capture_id"] for g in right["graphs"]
    }:
        raise ValueError("Capture IDs overlap between splits")
    if left["feature_names"] != right["feature_names"]:
        raise ValueError("Feature names/order differ")
    if left["window_ms"] != right["window_ms"]:
        raise ValueError("Window configuration differs")


def normal_graph_issue(graph, *, allow_malicious=False):
    """Why ``graph`` cannot enter a normal-only split (train/validation/calibration), or None.

    Target hosts must be verified normal (0); context hosts may be unknown (-1) because
    they are only message-passing neighbours and are never scored or trained on, but a
    known-malicious (1) host anywhere makes the window non-normal. Degraded windows
    (malformed packets inside) are excluded as well. With ``allow_malicious`` (explicit
    E4 contamination experiments only) label 1 is allowed, unknown targets are not.
    """
    if graph.get("status", "ok") != "ok":
        return "degraded window"
    for label, is_target in zip(graph["labels"], graph["target_mask"]):
        if label == 1 and not allow_malicious:
            return "malicious host"
        if is_target and label == -1:
            return "unknown target label"
    return None


def validate_splits(
    train, validation, calibration, test=None, *, allow_train_contamination=False
):
    splits = [d for d in (train, validation, calibration, test) if d is not None]
    for left, right in combinations(splits, 2):
        assert_disjoint(left, right)
    for name, data in (("validation", validation), ("calibration", calibration)):
        if data is None:
            continue
        for graph in data["graphs"]:
            issue = normal_graph_issue(graph)
            if issue:
                raise ValueError(
                    f"{name} must hold verified-normal target windows ({issue} in "
                    f"{graph['capture_id']}/{graph['window_id']})"
                )
    for graph in train["graphs"]:
        issue = normal_graph_issue(graph, allow_malicious=allow_train_contamination)
        if issue:
            suffix = (
                " (contamination experiment)"
                if allow_train_contamination
                else "; malicious windows need --contamination-experiment"
            )
            raise ValueError(
                f"train must hold verified-normal target windows ({issue} in "
                f"{graph['capture_id']}/{graph['window_id']}){suffix}"
            )


def train_contamination_summary(train):
    total_nodes = 0
    contaminated_nodes = 0
    total_targets = 0
    contaminated_targets = 0
    for graph in train["graphs"]:
        for label, is_target in zip(graph["labels"], graph["target_mask"]):
            total_nodes += 1
            if label == 1:
                contaminated_nodes += 1
            if is_target:
                total_targets += 1
                if label == 1:
                    contaminated_targets += 1
    return {
        "total_nodes": total_nodes,
        "contaminated_nodes": contaminated_nodes,
        "contaminated_node_fraction": (
            contaminated_nodes / total_nodes if total_nodes else 0.0
        ),
        "total_target_nodes": total_targets,
        "contaminated_target_nodes": contaminated_targets,
        "contaminated_target_fraction": (
            contaminated_targets / total_targets if total_targets else 0.0
        ),
    }


SCALER_KINDS = ("standard", "robust")


def fit_scaler(data, *, scope="all", kind="standard"):
    """Per-feature center/scale; stored as ``mean``/``std`` for every kind.

    ``standard``: mean and population std. ``robust``: median and IQR/1.349 (the std of
    a normal distribution with that IQR), falling back to std when the IQR is ~0, e.g.
    for mostly-constant indicator features.
    """
    _require(scope in ("all", "targets"), "Scaler scope must be 'all' or 'targets'")
    _require(kind in SCALER_KINDS, f"Scaler kind must be one of {SCALER_KINDS}")
    rows = []
    for g in data["graphs"]:
        arr = np.asarray(g["x"], dtype=np.float64)
        if scope == "targets":
            mask = np.asarray(g["target_mask"], dtype=bool)
            arr = arr[mask]
        if len(arr):
            rows.append(arr)
    _require(bool(rows), "No rows available to fit scaler")
    # Float64 accumulation prevents overflow for valid float32 inputs.
    x = np.concatenate(rows, axis=0)
    mean, std = x.mean(0), x.std(0)
    if kind == "robust":
        q25, median, q75 = np.quantile(x, [0.25, 0.5, 0.75], axis=0)
        iqr_std = (q75 - q25) / 1.349
        mean, std = median, np.where(iqr_std < 1e-6, std, iqr_std)
    std = np.where(std < 1e-6, 1.0, std)
    _require(np.isfinite(mean).all() and np.isfinite(std).all(), "Nonfinite scaler")
    return {"mean": mean.tolist(), "std": std.tolist()}


def validate_scaler(scaler, features):
    _require(isinstance(scaler, dict), "Invalid scaler")
    for key in ("mean", "std"):
        values = scaler.get(key)
        _require(
            isinstance(values, list)
            and len(values) == features
            and all(type(v) in (int, float) and np.isfinite(v) for v in values),
            f"Invalid scaler {key}",
        )
    _require(all(v > 0 for v in scaler["std"]), "Scaler std must be positive")


EDGE_WEIGHTS = ("log1p_bytes", "none")


def require_edge_bytes(data, edge_weight):
    if edge_weight == "log1p_bytes":
        missing = sum(
            1 for g in data["graphs"] if g["edges"] and "edge_ip_bytes" not in g
        )
        _require(
            missing == 0,
            f"{missing} graphs lack edge_ip_bytes required by edge weighting "
            "'log1p_bytes'; re-extract or use edge weighting 'none'",
        )


def tensors(graph, scaler, device, use_edges=True, edge_weight="none"):
    validate_scaler(scaler, len(graph["x"][0]))
    # Normalize in float64 on CPU, then transfer float32 (including MPS).
    x = (np.asarray(graph["x"], dtype=np.float64) - scaler["mean"]) / scaler["std"]
    _require(
        np.isfinite(x).all() and (np.abs(x) <= np.finfo(np.float32).max).all(),
        "Nonfinite/out-of-range standardized features",
    )
    x = torch.tensor(x, dtype=torch.float32, device=device)
    edges = torch.tensor(
        graph["edges"] if use_edges else [], dtype=torch.long, device=device
    ).reshape(-1, 2)
    if not use_edges or edge_weight == "none":
        weights = torch.ones(len(edges), dtype=torch.float32, device=device)
    else:
        _require(edge_weight in EDGE_WEIGHTS, f"Edge weight must be in {EDGE_WEIGHTS}")
        weights = torch.log1p(
            torch.tensor(graph["edge_ip_bytes"], dtype=torch.float64)
        ).to(device=device, dtype=torch.float32)
    return x, edges, weights


def select_features(data, subset):
    """Project a dataset onto a named feature subset (``all`` keeps it unchanged).

    ``v1`` keeps the 18 host-window-v1 columns of a v2 extraction, so the v1-vs-v2
    ablation needs only one extraction (the v1 prefix of v2 is computed identically).
    """
    _require(
        subset in FEATURE_SUBSETS,
        f"Feature subset must be in {sorted(FEATURE_SUBSETS)}",
    )
    wanted = FEATURE_SUBSETS[subset]
    if wanted is None or list(data["feature_names"]) == list(wanted):
        return data
    names = list(data["feature_names"])
    missing = [n for n in wanted if n not in names]
    _require(not missing, f"Dataset lacks {subset} features: {missing}")
    indices = [names.index(n) for n in wanted]
    for graph in data["graphs"]:
        graph["x"] = np.asarray(graph["x"], dtype=np.float64)[:, indices]
    data["feature_names"] = list(wanted)
    return data


def prune_context(graph, top_k):
    """Keep all targets plus the ``top_k`` context hosts with most bytes exchanged with targets.

    Only message passing is affected: target features were computed by the extractor
    on full traffic. Ties break by node id. Edges between dropped nodes disappear.
    """
    if top_k is None:
        return graph
    _require(type(top_k) is int and top_k >= 0, "context top-k must be an integer >= 0")
    targets = graph["target_mask"]
    weights = graph.get("edge_ip_bytes") or [1] * len(graph["edges"])
    volume = {}
    for (src, dst), w in zip(graph["edges"], weights):
        if targets[src] and not targets[dst]:
            volume[dst] = volume.get(dst, 0) + w
        elif targets[dst] and not targets[src]:
            volume[src] = volume.get(src, 0) + w
    context = [i for i, t in enumerate(targets) if not t]
    if len(context) <= top_k:
        return graph
    ranked = sorted(context, key=lambda i: (-volume.get(i, 0), graph["node_ids"][i]))
    keep = sorted([i for i, t in enumerate(targets) if t] + ranked[:top_k])
    index = {old: new for new, old in enumerate(keep)}
    pruned = dict(graph)
    for key in ("node_ids", "x", "labels", "target_mask", "evidence_refs"):
        pruned[key] = [graph[key][i] for i in keep]
    if isinstance(graph["x"], np.ndarray):
        pruned["x"] = graph["x"][keep]
    kept_edges = [
        k
        for k, (src, dst) in enumerate(graph["edges"])
        if src in index and dst in index
    ]
    pruned["edges"] = [
        [index[graph["edges"][k][0]], index[graph["edges"][k][1]]] for k in kept_edges
    ]
    if "edge_ip_bytes" in graph:
        pruned["edge_ip_bytes"] = [graph["edge_ip_bytes"][k] for k in kept_edges]
    return pruned
