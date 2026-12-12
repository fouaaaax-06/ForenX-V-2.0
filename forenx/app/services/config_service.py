"""Runtime configuration service (scoring weights)."""

from __future__ import annotations

from ..pipeline.threat_scoring import DEFAULT_WEIGHTS, load_weights, save_weights


def get_scoring_weights() -> dict:
    return load_weights()


def update_scoring_weights(weights: dict[str, float]) -> dict:
    return save_weights(weights)


def reset_scoring_weights() -> dict:
    return save_weights(dict(DEFAULT_WEIGHTS))
