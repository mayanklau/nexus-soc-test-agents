"""Metric primitives used by every test agent."""
from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from typing import Iterable


@dataclass
class ConfusionMatrix:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    def update(self, predicted: bool, actual: bool) -> None:
        if predicted and actual:
            self.tp += 1
        elif predicted and not actual:
            self.fp += 1
        elif not predicted and not actual:
            self.tn += 1
        else:
            self.fn += 1

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return self.tp / d if d else 0.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return self.tp / d if d else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    @property
    def fpr(self) -> float:
        d = self.fp + self.tn
        return self.fp / d if d else 0.0

    def as_dict(self) -> dict[str, float | int]:
        return {
            "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "fpr": round(self.fpr, 4),
        }


@dataclass
class LatencySketch:
    samples_ms: list[float] = field(default_factory=list)

    def add(self, ms: float) -> None:
        self.samples_ms.append(ms)

    def _pct(self, p: float) -> float:
        if not self.samples_ms:
            return 0.0
        s = sorted(self.samples_ms)
        k = (len(s) - 1) * p
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            return s[int(k)]
        return s[f] + (s[c] - s[f]) * (k - f)

    def as_dict(self) -> dict[str, float]:
        if not self.samples_ms:
            return {"count": 0}
        return {
            "count": len(self.samples_ms),
            "mean_ms": round(statistics.fmean(self.samples_ms), 2),
            "p50_ms": round(self._pct(0.50), 2),
            "p95_ms": round(self._pct(0.95), 2),
            "p99_ms": round(self._pct(0.99), 2),
            "max_ms": round(max(self.samples_ms), 2),
        }


def jaccard(a: Iterable[str], b: Iterable[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 1.0
    return len(sa & sb) / len(sa | sb) if (sa | sb) else 0.0


def ordered_overlap(a: list[str], b: list[str]) -> float:
    """Longest common subsequence ratio — used for attack-chain ordering."""
    if not a or not b:
        return 0.0
    m, n = len(a), len(b)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m):
        for j in range(n):
            dp[i + 1][j + 1] = (
                dp[i][j] + 1 if a[i] == b[j] else max(dp[i + 1][j], dp[i][j + 1])
            )
    return dp[m][n] / max(m, n)
