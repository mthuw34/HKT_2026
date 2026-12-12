"""Text features for the scam classifier.

This file is a SPEC: android/.../domain/ScamModel.kt must produce identical feature
indices. Keep both in sync and regenerate backend/data/ml/featurizer_vectors.json
(used by the Kotlin unit test) whenever this file changes.

Pipeline: normalize -> tokens -> word 1-2 grams + char 3-5 grams of each token
+ shape meta-features (v2) -> FNV-1a 32-bit hash mod DIM -> set of indices
(binary features, L2-normalised).
"""
import re
import unicodedata

DIM = 1 << 18
VERSION = 2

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


_TLD = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.([a-z]{2,10})\b")


def meta_features(text: str) -> list[str]:
    """Shape signals lost by lowercasing (v2). Portable definitions:
    letters = Unicode category L*, upper = Lu, lower = Ll, on the NFC text;
    lengths count Unicode code points (not UTF-16 units)."""
    t = unicodedata.normalize("NFC", text)
    words, cur = [], []
    for c in t:
        if unicodedata.category(c).startswith("L"):
            cur.append(c)
        else:
            if cur: words.append(cur)
            cur = []
    if cur: words.append(cur)
    long = [w for w in words if len(w) > 1]
    out = []
    if long:
        cat = unicodedata.category
        title = sum(1 for w in long if cat(w[0]) == "Lu" and all(cat(c) == "Ll" for c in w[1:])) / len(long)
        upper = sum(1 for w in long if all(cat(c) == "Lu" for c in w)) / len(long)
        out += ["m:title%d" % min(4, int(title * 5)), "m:upper%d" % min(4, int(upper * 5))]
    out += ["m:tld:" + x for x in _TLD.findall(normalize(text))]
    letters = [c for c in t if unicodedata.category(c).startswith("L")]
    accented = sum(1 for c in letters if ord(c) > 127) / max(1, len(letters))
    out += ["m:acc%d" % min(3, int(accented * 20)), "m:len%d" % min(5, len(t) // 60)]
    return out


def feature_indices(text: str) -> list[int]:
    """Sorted unique hashed indices. Each has value 1/sqrt(len) (binary + L2 norm)."""
    return sorted({fnv1a(f) % DIM for f in feature_strings(text) + meta_features(text)})
