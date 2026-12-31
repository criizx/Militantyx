import unittest

import torch

from militantyx_ml.data import assert_disjoint, fit_scaler
from militantyx_ml.model import DirectionalMean, GraphAutoencoder


class ContractTests(unittest.TestCase):
    def test_neighbor_direction_and_isolated_node(self):
        layer = DirectionalMean(1, 1)
        with torch.no_grad():
            layer.linear.weight.copy_(torch.tensor([[1.0, 10.0, 100.0]]))
            layer.linear.bias.zero_()
        x = torch.tensor([[2.0], [3.0], [4.0]])
        out = layer(x, torch.tensor([[0, 1]]))
        torch.testing.assert_close(out, torch.tensor([[302.0], [23.0], [4.0]]))

    def test_model_is_equivariant_to_node_order(self):
        torch.manual_seed(42)
        model = GraphAutoencoder(4, hidden=8, latent=2).eval()
        x = torch.randn(4, 4)
        edges = torch.tensor([[0, 1], [1, 2], [3, 0]])
        permutation = torch.tensor([2, 0, 3, 1])
        inverse = torch.argsort(permutation)
        torch.testing.assert_close(
            model(x[permutation], inverse[edges]), model(x, edges)[permutation]
        )

    def test_related_groups_are_rejected(self):
        left = {
            "feature_names": ["f"],
            "window_ms": 60000,
            "graphs": [{"capture_id": "a", "group_id": "same-session"}],
        }
        right = {
            "feature_names": ["f"],
            "window_ms": 60000,
            "graphs": [{"capture_id": "b", "group_id": "same-session"}],
        }
        with self.assertRaisesRegex(ValueError, "groups overlap"):
            assert_disjoint(left, right)

    def test_scaler_uses_only_supplied_training_rows(self):
        result = fit_scaler({"graphs": [{"x": [[1.0, 7.0], [3.0, 7.0]]}]})
        self.assertEqual(result["mean"], [2.0, 7.0])
        self.assertEqual(result["std"], [1.0, 1.0])


if __name__ == "__main__":
    unittest.main()
