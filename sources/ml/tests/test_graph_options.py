"""Edge-weighted aggregation, context pruning, robust scaling and feature subsets."""

import json

import pytest
import torch

from militantyx_ml.data import (
    HOST_WINDOW_V1_FEATURES,
    HOST_WINDOW_V2_FEATURES,
    fit_scaler,
    prune_context,
    select_features,
    validate_dataset_object,
)
from militantyx_ml.model import DirectionalMean
from militantyx_ml.train import resolve_score_features


def _graph(**overrides):
    graph = {
        "capture_id": "cap",
        "group_id": "cap",
        "scenario": "s",
        "window_id": "0",
        "window_start_ms": 0,
        "window_end_ms": 60000,
        "node_ids": ["t", "c1", "c2", "c3"],
        "x": [[0.0], [1.0], [2.0], [3.0]],
        "edges": [[0, 1], [2, 0], [0, 3], [1, 2]],
        "edge_ip_bytes": [100, 500, 100, 7],
        "labels": [0, -1, -1, -1],
        "target_mask": [True, False, False, False],
        "evidence_refs": [["f1"], [], [], []],
    }
    graph.update(overrides)
    return graph


def _dataset(graph, names=("f",)):
    return {
        "schema_version": 1,
        "window_ms": 60000,
        "feature_names": list(names),
        "graphs": [graph],
    }


def test_directional_mean_is_edge_weighted():
    layer = DirectionalMean(1, 1)
    with torch.no_grad():
        layer.linear.weight.copy_(torch.tensor([[0.0, 1.0, 0.0]]))  # incoming mean only
        layer.linear.bias.zero_()
    x = torch.tensor([[0.0], [1.0], [3.0]])
    edges = torch.tensor([[1, 0], [2, 0]])
    assert layer(x, edges)[0].item() == pytest.approx(2.0)
    weighted = layer(x, edges, torch.tensor([1.0, 3.0]))
    assert weighted[0].item() == pytest.approx(2.5)
    assert weighted[1].item() == 0.0  # no incoming edges


def test_prune_context_keeps_heaviest_neighbours_and_remaps_edges():
    graph = _graph()
    assert prune_context(graph, None) is graph
    assert prune_context(graph, 3) is graph
    pruned = prune_context(graph, 1)
    # c2 exchanged 500 B with the target, c1 and c3 100 B each.
    assert pruned["node_ids"] == ["t", "c2"]
    assert pruned["edges"] == [[1, 0]] and pruned["edge_ip_bytes"] == [500]
    assert pruned["labels"] == [0, -1] and pruned["x"] == [[0.0], [2.0]]
    two = prune_context(graph, 2)
    assert two["node_ids"] == ["t", "c1", "c2"]  # tie c1/c3 broken by node id
    assert two["edges"] == [[0, 1], [2, 0], [1, 2]]
    only_targets = prune_context(graph, 0)
    assert only_targets["node_ids"] == ["t"] and only_targets["edges"] == []
    assert graph["node_ids"] == ["t", "c1", "c2", "c3"]  # input untouched


def test_robust_scaler_uses_median_and_iqr():
    data = {"graphs": [{"x": [[v, 1.0] for v in (1.0, 2.0, 3.0, 4.0, 1000.0)]}]}
    standard = fit_scaler(data)
    robust = fit_scaler(data, kind="robust")
    assert robust["mean"][0] == 3.0
    assert robust["std"][0] == pytest.approx(2.0 / 1.349)
    assert standard["std"][0] > 300
    assert robust["std"][1] == 1.0  # constant feature
    with pytest.raises(ValueError, match="kind"):
        fit_scaler(data, kind="minmax")


def test_select_features_projects_v2_onto_v1():
    rows = [[float(i) for i in range(21)]]
    graph = _graph(node_ids=["t"], x=rows, edges=[], edge_ip_bytes=[])
    graph.update(labels=[0], target_mask=[True], evidence_refs=[[]])
    data = select_features(_dataset(graph, HOST_WINDOW_V2_FEATURES), "v1")
    assert data["feature_names"] == list(HOST_WINDOW_V1_FEATURES)
    assert data["graphs"][0]["x"].tolist() == [rows[0][:18]]
    assert select_features(data, "all") is data
    with pytest.raises(ValueError, match="lacks"):
        select_features(_dataset(_graph()), "v1")


def test_score_features_exclude_missing_iat_by_default():
    names = list(HOST_WINDOW_V1_FEATURES)
    assert resolve_score_features(names, None) == [
        n for n in names if n != "missing_iat"
    ]
    assert resolve_score_features(["f"], None) == ["f"]
    assert resolve_score_features(names, []) == names
    with pytest.raises(ValueError, match="unknown"):
        resolve_score_features(names, ["nope"])
    with pytest.raises(ValueError, match="no scored"):
        resolve_score_features(["f"], ["f"])


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"edge_ip_bytes": [1, 2, 3]}, "edge_ip_bytes"),
        ({"edge_ip_bytes": [1, 2, 0, 4]}, "edge_ip_bytes"),
        ({"status": "broken"}, "status"),
        ({"status": "degraded"}, "rejected_packets"),
        ({"rejected_packets": 2}, "rejected_packets"),
    ],
)
def test_window_quality_and_edge_bytes_are_validated(overrides, message):
    data = json.loads(json.dumps(_dataset(_graph(**overrides))))
    with pytest.raises(ValueError, match=message):
        validate_dataset_object(data)


def test_window_status_defaults_to_ok():
    data = validate_dataset_object(_dataset(_graph()))
    assert data["graphs"][0]["status"] == "ok"
    assert data["graphs"][0]["rejected_packets"] == 0
