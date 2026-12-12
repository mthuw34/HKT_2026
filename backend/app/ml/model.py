"""Inference for the on-device-compatible scam classifier (logistic regression on hashed features)."""
import json
import math
import struct
from functools import lru_cache
from pathlib import Path

from app.ml.featurizer import DIM, VERSION, feature_indices

MODEL_DIR = Path(__file__).resolve().parents[2] / "data" / "ml" / "model"


class ScamModel:
    def __init__(self, weights: list[float], bias: float, threshold: float):
        self.weights, self.bias, self.threshold = weights, bias, threshold

    @classmethod
    def load(cls, directory: Path = MODEL_DIR) -> "ScamModel":
        meta = json.loads((directory / "scam_model.json").read_text(encoding="utf-8"))
        if meta["featurizer_version"] != VERSION or meta["dim"] != DIM:
            raise ValueError("Model was trained with a different featurizer")
        raw = (directory / "scam_model.bin").read_bytes()
        weights = list(struct.unpack(f"<{DIM}f", raw))
        return cls(weights, meta["bias"], meta["threshold"])

    def probability(self, text: str) -> float:
        idx = feature_indices(text)
        if not idx:
            return 0.0
        z = self.bias + sum(self.weights[i] for i in idx) / math.sqrt(len(idx))
        return 1.0 / (1.0 + math.exp(-z))


@lru_cache(maxsize=1)
def get_model() -> ScamModel | None:
    try:
        return ScamModel.load()
    except (OSError, ValueError, KeyError):
        return None
