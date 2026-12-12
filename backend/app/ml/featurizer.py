"""Text features for the scam classifier.

This file is a SPEC: android/.../domain/ScamModel.kt must produce identical feature
indices. Keep both in sync and regenerate backend/data/ml/featurizer_vectors.json
(used by the Kotlin unit test) whenever this file changes.

Pipeline: normalize -> tokens -> word 1-2 grams + char 3-5 grams of each token
-> FNV-1a 32-bit hash mod DIM -> set of indices (binary features, L2-normalised).
"""
import re
import unicodedata

DIM = 1 << 18
VERSION = 1

_URL = re.compile(r"(?:https?://|www\.)\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|vn|net|org|info|top|xyz|vip|click|icu|online|site|shop|link|me|io|cc|co)\b\S*")
_MONEY = re.compile(r"\d+(?:[.,]\d+)?\s*(?:trieu|tr|k|nghin|ngan|dong|vnd|d|ty)\b")
_TOKEN = re.compile(r"\[[a-z_]+\]|[a-z0-9]+")


def normalize(text: str) -> str:
    s = text.lower().replace("đ", "d")
    s = unicodedata.normalize("NFD", s)
    s = "".join(c for c in s if unicodedata.category(c) != "Mn")
    s = _URL.sub(lambda m: " [link] " + m.group(0) + " ", s)
    s = _MONEY.sub(" [money] ", s)
    s = re.sub(r"\d+", "0", s)
    return re.sub(r"\s+", " ", s).strip()


def tokens(text: str) -> list[str]:
    return _TOKEN.findall(normalize(text))


def fnv1a(s: str) -> int:
    h = 0x811C9DC5
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def feature_strings(text: str) -> list[str]:
    toks = tokens(text)
    feats = ["w:" + t for t in toks]
    feats += ["b:" + a + " " + b for a, b in zip(toks, toks[1:])]
    for t in toks:
        if t.startswith("["):
            continue
        padded = "<" + t + ">"
        for n in (3, 4, 5):
            feats += ["c:" + padded[i:i + n] for i in range(len(padded) - n + 1)]
    return feats


def feature_indices(text: str) -> list[int]:
    """Sorted unique hashed indices. Each has value 1/sqrt(len) (binary + L2 norm)."""
    return sorted({fnv1a(f) % DIM for f in feature_strings(text)})
