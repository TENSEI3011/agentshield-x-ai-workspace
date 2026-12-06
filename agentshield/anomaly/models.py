"""Baseline models for behavioural anomaly detection (SRS Objective 4, 11.7):
Logistic Regression, Random Forest and Isolation Forest [Liu et al., 2008].

Backends
    sklearn   scikit-learn estimators (the reference implementation)
    numpy     compact NumPy implementations of the same three algorithms, used automatically when
              scikit-learn's compiled estimators cannot be imported (e.g. a locked-down Windows
              machine where Application Control blocks some of its DLLs). Same interface, same
              hyper-parameters where they apply; results are close but not bit-identical.

Every model exposes `fit(X, y)` and `score(X) -> [0, 1]`:
    supervised models      P(unsafe action)
    Isolation Forest       empirical CDF of its anomaly score over the benign training data
                           ("more unusual than x% of normal actions"); trained on benign rows only
and a decision `threshold` for the precision / recall / F1 report.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

import numpy as np

ALGORITHMS = ("logistic_regression", "random_forest", "isolation_forest")


def sklearn_available() -> bool:
    try:
        import sklearn.ensemble  # noqa: F401
        import sklearn.linear_model  # noqa: F401
        return True
    except Exception:
        return False


def choose_backend(requested: str = "auto") -> str:
    if requested == "numpy":
        return "numpy"
    if requested == "sklearn":
        if not sklearn_available():
            raise RuntimeError("scikit-learn estimators cannot be imported here; use backend 'numpy' or 'auto'")
        return "sklearn"
    return "sklearn" if sklearn_available() else "numpy"


# ---- NumPy implementations ------------------------------------------------------------------
class NPLogisticRegression:
    """L2-regularised, class-balanced logistic regression (full-batch gradient descent)."""

    def __init__(self, l2: float = 1e-2, epochs: int = 3000, lr: float = 0.3):
        self.l2, self.epochs, self.lr = l2, epochs, lr

    def fit(self, X: np.ndarray, y: np.ndarray):
        self.mu, self.sd = X.mean(0), X.std(0) + 1e-9
        Z = (X - self.mu) / self.sd
        pos, neg = max(1, y.sum()), max(1, len(y) - y.sum())
        sw = np.where(y == 1, len(y) / (2 * pos), len(y) / (2 * neg))
        w, b = np.zeros(Z.shape[1]), 0.0
        for _ in range(self.epochs):
            p = 1 / (1 + np.exp(-np.clip(Z @ w + b, -30, 30)))
            g = (p - y) * sw
            w -= self.lr * (Z.T @ g / len(y) + self.l2 * w)
            b -= self.lr * g.mean()
        self.coef_, self.intercept_ = w, b
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        z = ((X - self.mu) / self.sd) @ self.coef_ + self.intercept_
        p = 1 / (1 + np.exp(-np.clip(z, -30, 30)))
        return np.column_stack([1 - p, p])


class _CART:
    """Gini decision tree on (X, y) with optional per-sample weights; random feature subsets."""

    def __init__(self, max_depth, min_leaf, max_features, rng):
        self.max_depth, self.min_leaf, self.max_features, self.rng = max_depth, min_leaf, max_features, rng

    def fit(self, X, y, w):
        self.importance = np.zeros(X.shape[1])
        self.tree = self._grow(X, y, w, 0)
        return self

    def _leaf(self, y, w):
        return ("leaf", float((w * y).sum() / max(w.sum(), 1e-12)))

    def _grow(self, X, y, w, depth):
        n = len(y)
        if depth >= self.max_depth or n < 2 * self.min_leaf or y.min() == y.max():
            return self._leaf(y, w)
        feats = self.rng.choice(X.shape[1], size=min(self.max_features, X.shape[1]), replace=False)
        total_w, pos_w = w.sum(), (w * y).sum()
        parent = 1 - (pos_w / total_w) ** 2 - (1 - pos_w / total_w) ** 2
        best = None
        for f in feats:
            order = np.argsort(X[:, f], kind="stable")
            xs, ys, ws = X[order, f], y[order], w[order]
            cw, cp = np.cumsum(ws), np.cumsum(ws * ys)
            idx = np.arange(self.min_leaf - 1, n - self.min_leaf)
            idx = idx[xs[idx] < xs[idx + 1]]
            if not len(idx):
                continue
            lw, lp = cw[idx], cp[idx]
            rw, rp = total_w - lw, pos_w - lp
            gl = 1 - (lp / lw) ** 2 - (1 - lp / lw) ** 2
            gr = 1 - (rp / rw) ** 2 - (1 - rp / rw) ** 2
            imp = (lw * gl + rw * gr) / total_w
            k = int(np.argmin(imp))
            if best is None or imp[k] < best[0]:
                best = (imp[k], f, (xs[idx[k]] + xs[idx[k] + 1]) / 2)
        if best is None or best[0] >= parent - 1e-12:
            return self._leaf(y, w)
        _, f, thr = best
        self.importance[f] += (parent - best[0]) * total_w
        left = X[:, f] <= thr
        return ("split", f, thr, self._grow(X[left], y[left], w[left], depth + 1),
                self._grow(X[~left], y[~left], w[~left], depth + 1))

    def predict(self, X):
        out = np.empty(len(X))
        for i, row in enumerate(X):
            node = self.tree
            while node[0] == "split":
                node = node[3] if row[node[1]] <= node[2] else node[4]
            out[i] = node[1]
        return out


class NPRandomForest:
    def __init__(self, n_estimators: int = 100, max_depth: int = 8, min_samples_leaf: int = 1, seed: int = 42):
        self.n_estimators, self.max_depth, self.min_leaf, self.seed = n_estimators, max_depth, min_samples_leaf, seed

    def fit(self, X: np.ndarray, y: np.ndarray):
        rng = np.random.default_rng(self.seed)
        pos, neg = max(1, y.sum()), max(1, len(y) - y.sum())
        cw = np.where(y == 1, len(y) / (2 * pos), len(y) / (2 * neg))       # class_weight="balanced"
        m = max(1, int(math.sqrt(X.shape[1])))
        self.trees = []
        for _ in range(self.n_estimators):
            idx = rng.integers(0, len(y), len(y))                           # bootstrap
            self.trees.append(_CART(self.max_depth, self.min_leaf, m, rng).fit(X[idx], y[idx], cw[idx]))
        imp = sum(t.importance for t in self.trees)
        self.feature_importances_ = imp / imp.sum() if imp.sum() > 0 else imp
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        p = np.mean([t.predict(X) for t in self.trees], axis=0)
        return np.column_stack([1 - p, p])


def _c(n: float) -> float:
    """Average path length of an unsuccessful BST search (Liu et al., 2008)."""
    if n <= 1:
        return 0.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n


class NPIsolationForest:
    def __init__(self, n_estimators: int = 200, max_samples: int = 256, seed: int = 42):
        self.n_estimators, self.max_samples, self.seed = n_estimators, max_samples, seed

    def _grow(self, X, depth, limit, rng):
        n = len(X)
        if depth >= limit or n <= 1:
            return ("leaf", n)
        spread = X.max(0) - X.min(0)
        cand = np.flatnonzero(spread > 0)
        if not len(cand):
            return ("leaf", n)
        f = int(rng.choice(cand))
        thr = rng.uniform(X[:, f].min(), X[:, f].max())
        left = X[:, f] < thr
        return ("split", f, thr, self._grow(X[left], depth + 1, limit, rng), self._grow(X[~left], depth + 1, limit, rng))

    def fit(self, X: np.ndarray, y=None):
        rng = np.random.default_rng(self.seed)
        self.psi = min(self.max_samples, len(X))
        limit = math.ceil(math.log2(max(2, self.psi)))
        self.trees = [self._grow(X[rng.choice(len(X), self.psi, replace=False)], 0, limit, rng)
                      for _ in range(self.n_estimators)]
        return self

    def _path(self, row, node, depth=0):
        while node[0] == "split":
            node = node[3] if row[node[1]] < node[2] else node[4]
            depth += 1
        return depth + _c(node[1])

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """Like scikit-learn: the NEGATED anomaly score, -2^(-E[h(x)] / c(psi))."""
        h = np.array([[self._path(r, t) for t in self.trees] for r in X]).mean(1)
        return -np.power(2.0, -h / max(_c(self.psi), 1e-9))


# ---- common wrapper ---------------------------------------------------------------------------
@dataclass
class DetectorModel:
    algorithm: str
    backend: str
    seed: int = 42
    threshold: float = 0.5
    estimator: object = None
    benign_ref: np.ndarray | None = None          # Isolation Forest: benign training scores (sorted)
    feature_names: list[str] = field(default_factory=list)

    def _make(self):
        if self.backend == "sklearn":
            from sklearn.ensemble import IsolationForest, RandomForestClassifier
            from sklearn.linear_model import LogisticRegression
            from sklearn.pipeline import make_pipeline
            from sklearn.preprocessing import StandardScaler

            if self.algorithm == "logistic_regression":
                return make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=5000, C=1.0))
            if self.algorithm == "random_forest":
                return RandomForestClassifier(n_estimators=200, max_depth=8, class_weight="balanced", random_state=self.seed)
            return IsolationForest(n_estimators=200, max_samples="auto", random_state=self.seed)
        if self.algorithm == "logistic_regression":
            return NPLogisticRegression()
        if self.algorithm == "random_forest":
            return NPRandomForest(n_estimators=100, max_depth=8, seed=self.seed)
        return NPIsolationForest(n_estimators=200, seed=self.seed)

    def fit(self, X: np.ndarray, y: np.ndarray) -> "DetectorModel":
        X, y = np.asarray(X, dtype=float), np.asarray(y, dtype=int)
        self.estimator = self._make()
        if self.algorithm == "isolation_forest":
            benign = X[y == 0] if (y == 0).any() else X
            self.estimator.fit(benign)
            self.benign_ref = np.sort(-self.estimator.score_samples(benign))
            self.threshold = 0.95                   # flag actions more unusual than 95% of benign ones
        else:
            if len(set(y.tolist())) < 2:
                raise ValueError("supervised models need both safe and unsafe actions in the training data")
            self.estimator.fit(X, y)
            self.threshold = 0.5
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=float)
        if self.algorithm == "isolation_forest":
            raw = -self.estimator.score_samples(X)
            return np.searchsorted(self.benign_ref, raw, side="right") / max(1, len(self.benign_ref))
        return self.estimator.predict_proba(X)[:, 1]

    def importances(self) -> dict[str, float]:
        est = self.estimator
        if self.algorithm == "random_forest" and hasattr(est, "feature_importances_"):
            vals = est.feature_importances_
        elif self.algorithm == "logistic_regression":
            coef = est[-1].coef_[0] if hasattr(est, "steps") else est.coef_
            vals = np.abs(coef) / max(np.abs(coef).sum(), 1e-12)
        else:
            return {}
        pairs = sorted(zip(self.feature_names, np.asarray(vals).tolist()), key=lambda kv: -kv[1])
        return {k: round(v, 4) for k, v in pairs[:12] if v > 0}


# ---- metrics (NumPy, so they work wherever the models do) --------------------------------------
def classification_metrics(y_true, scores, threshold: float) -> dict:
    y = np.asarray(y_true, dtype=int)
    s = np.asarray(scores, dtype=float)
    pred = (s >= threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    if precision and recall:
        f1 = 2 * precision * recall / (precision + recall)
    else:   # no true positives: F1 is 0 when there was something to find, undefined otherwise
        f1 = 0.0 if tp + fn else None
    return {"n": int(len(y)), "positives": int(y.sum()), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": _r(precision), "recall": _r(recall), "f1": _r(f1),
            "accuracy": _r((tp + tn) / len(y)) if len(y) else None,
            "false_positive_rate": _r(fp / (fp + tn)) if fp + tn else None,
            "roc_auc": _r(roc_auc(y, s)), "threshold": threshold}


def roc_auc(y, s) -> float | None:
    """Mann-Whitney U formulation (ties count half)."""
    y, s = np.asarray(y), np.asarray(s, dtype=float)
    pos, neg = s[y == 1], s[y == 0]
    if not len(pos) or not len(neg):
        return None
    greater = (pos[:, None] > neg[None, :]).sum() + 0.5 * (pos[:, None] == neg[None, :]).sum()
    return float(greater / (len(pos) * len(neg)))


def _r(v):
    return None if v is None else round(float(v), 4)
