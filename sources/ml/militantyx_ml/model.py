import torch
from torch import nn


class DirectionalMean(nn.Module):
    """GraphSAGE-inspired weighted means, separately for incoming and outgoing edges.

    ``weights`` holds one positive weight per edge (all ones = plain mean).
    """

    def __init__(self, inputs, outputs):
        super().__init__()
        self.linear = nn.Linear(inputs * 3, outputs)

    def forward(self, x, edges, weights=None):
        incoming, outgoing = torch.zeros_like(x), torch.zeros_like(x)
        in_weight = x.new_zeros((len(x), 1))
        out_weight = x.new_zeros((len(x), 1))
        if edges.numel():
            src, dst = edges.T
            w = x.new_ones((len(src), 1)) if weights is None else weights.view(-1, 1)
            incoming.index_add_(0, dst, w * x[src])
            outgoing.index_add_(0, src, w * x[dst])
            in_weight.index_add_(0, dst, w)
            out_weight.index_add_(0, src, w)
        return self.linear(
            torch.cat(
                (
                    x,
                    incoming / in_weight.clamp_min(1e-12),
                    outgoing / out_weight.clamp_min(1e-12),
                ),
                dim=1,
            )
        )


class GraphAutoencoder(nn.Module):
    def __init__(self, features, hidden=64, latent=8, latent_relu=False):
        super().__init__()
        self.latent_relu = bool(latent_relu)
        self.first = DirectionalMean(features, hidden)
        self.second = DirectionalMean(hidden, latent)
        self.decoder = nn.Sequential(
            nn.Linear(latent, hidden), nn.ReLU(), nn.Linear(hidden, features)
        )

    def forward(self, x, edges, weights=None):
        h = torch.relu(self.first(x, edges, weights))
        z = self.second(h, edges, weights)
        if self.latent_relu:
            z = torch.relu(z)
        return self.decoder(z)
