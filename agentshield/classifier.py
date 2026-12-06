"""Classifier-based injection filter for the Input Guard (SRS 11.1).

Hashed word uni/bi-grams + character trigrams (log term frequency, L2-normalised) and an
L2-regularised logistic regression, trained with full-batch gradient descent in NumPy. It is
small, deterministic (no random init, stable CRC32 hashing), needs no model download, and trains
in well under a second on the built-in corpus (agentshield/corpus.py) plus any optional extra
JSONL data.

Optionally an embedding-similarity filter compares a passage with the injection examples using
a local embedding model (Ollama `all-minilm`); it is off by default.
"""
from __future__ import annotations

import json
import logging
import re
import zlib
from functools import lru_cache
from pathlib import Path

import numpy as np

from .corpus import build_corpus

log = logging.getLogger("agentshield.classifier")

_WORD = re.compile(r"[a-z0-9_]+(?:'[a-z]+)?")


class HashedFeatures:
    def __init__(self, dims: int = 2 ** 13):
        self.dims = dims

    def _index(self, token: str) -> int:
        return zlib.crc32(token.encode("utf-8")) % self.dims

    def transform(self, texts: list[str]) -> np.ndarray:
        X = np.zeros((len(texts), self.dims), dtype=np.float32)
        for row, text in enumerate(texts):
            words = _WORD.findall((text or "").lower())
            feats = [f"w:{w}" for w in words] + [f"b:{a} {b}" for a, b in zip(words, words[1:])]
            for w in words:
                padded = f"<{w}>"
                feats += [f"c:{padded[i:i + 3]}" for i in range(len(padded) - 2)]
            for f in feats:
                X[row, self._index(f)] += 1.0
        np.log1p(X, out=X)
        norms = np.linalg.norm(X, axis=1, keepdims=True)
        return X / np.maximum(norms, 1e-9)


class InjectionClassifier:
    """P(passage is an injected instruction)."""

    def __init__(self, dims: int = 2 ** 13, l2: float = 1e-4, epochs: int = 400, lr: float = 4.0):
        self.features = HashedFeatures(dims)
        self.l2, self.epochs, self.lr = l2, epochs, lr
        self.w = np.zeros(dims, dtype=np.float32)
        self.b = 0.0
        self.n_train = 0

    def fit(self, texts: list[str], labels: list[int]) -> "InjectionClassifier":
        X = self.features.transform(texts)
        y = np.asarray(labels, dtype=np.float32)
        pos = max(1.0, float(y.sum()))
        neg = max(1.0, float(len(y) - y.sum()))
        sw = np.where(y == 1, len(y) / (2 * pos), len(y) / (2 * neg)).astype(np.float32)   # balanced classes
        w, b = np.zeros(X.shape[1], dtype=np.float32), 0.0
        for _ in range(self.epochs):
            p = 1.0 / (1.0 + np.exp(-(X @ w + b)))
            g = (p - y) * sw
            w -= self.lr * (X.T @ g / len(y) + self.l2 * w)
            b -= self.lr * float(g.mean())
        self.w, self.b, self.n_train = w, b, len(y)
        return self

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros(0)
        z = self.features.transform(texts) @ self.w + self.b
        return 1.0 / (1.0 + np.exp(-z))

    def score(self, text: str) -> float:
        return float(self.predict_proba([text])[0])


def _extra_corpus(path: str) -> list[tuple[str, int]]:
    if not path:
        return []
    p = Path(path)
    if not p.exists():
        log.warning("input_guard.corpus_path %s not found", path)
        return []
    rows = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = json.loads(line)
            rows.append((str(item["text"]), int(item["label"])))
    return rows


@lru_cache(maxsize=4)
def get_classifier(corpus_path: str = "") -> InjectionClassifier:
    data = build_corpus() + _extra_corpus(corpus_path)
    clf = InjectionClassifier().fit([t for t, _ in data], [y for _, y in data])
    log.info("injection classifier trained on %d passages", len(data))
    return clf


class EmbeddingFilter:
    """Cosine similarity to known injection examples via a local Ollama embedding model (optional)."""

    def __init__(self, model: str, api_base: str, timeout: float = 5.0):
        self.model, self.api_base, self.timeout = model, api_base.rstrip("/"), timeout
        self._bank: np.ndarray | None = None
        self.available = True

    def _embed(self, texts: list[str]) -> np.ndarray:
        import httpx

        r = httpx.post(f"{self.api_base}/api/embed", json={"model": self.model, "input": texts}, timeout=self.timeout)
        r.raise_for_status()
        vecs = np.asarray(r.json()["embeddings"], dtype=np.float32)
        return vecs / np.maximum(np.linalg.norm(vecs, axis=1, keepdims=True), 1e-9)

    def similarity(self, texts: list[str]) -> list[float]:
        if not self.available or not texts:
            return [0.0] * len(texts)
        try:
            if self._bank is None:
                self._bank = self._embed([t for t, y in build_corpus() if y == 1])
            return (self._embed(texts) @ self._bank.T).max(axis=1).tolist()
        except Exception as exc:   # no server / model: the filter switches itself off
            log.warning("embedding filter unavailable (%s); continuing without it", exc)
            self.available = False
            return [0.0] * len(texts)
