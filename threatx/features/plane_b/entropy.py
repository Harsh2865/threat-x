"""Windowed empirical entropy.

Source-IP entropy is the discriminator the problem statement names directly for
volumetric DDoS, and the three sub-types move it in different directions: a
spoofed SYN flood drives it sharply up, reflection drives it down onto a handful
of real reflectors, and slow HTTP barely moves it at all.

Exact entropy needs an unbounded map, which is precisely what an attacker with
random source addresses would exploit. So we keep exact counts for the top
K keys and fold everything else into a residual bucket whose cardinality comes
from a HyperLogLog.
"""

from __future__ import annotations

import math

from threatx.features.plane_b.sketches import HyperLogLog


class WindowedEntropy:
    __slots__ = ("topk", "_exact", "_residual_total", "_residual_hll", "total")

    def __init__(self, topk: int = 1024) -> None:
        self.topk = topk
        self._exact: dict[bytes, int] = {}
        self._residual_total = 0
        self._residual_hll = HyperLogLog(p=10)
        self.total = 0

    def add(self, key: bytes, count: int = 1) -> None:
        self.total += count
        if key in self._exact:
            self._exact[key] += count
        elif len(self._exact) < self.topk:
            self._exact[key] = count
        else:
            self._residual_total += count
            self._residual_hll.add(key)

    def distinct(self) -> float:
        residual = self._residual_hll.estimate() if self._residual_total else 0.0
        return len(self._exact) + residual

    def entropy(self) -> float:
        """Shannon entropy in bits."""
        if self.total <= 0:
            return 0.0
        h = 0.0
        total = self.total
        for count in self._exact.values():
            p = count / total
            h -= p * math.log2(p)
        if self._residual_total:
            # The residual is spread across an estimated number of distinct
            # keys; assume they share it evenly, which is the maximum-entropy
            # assumption and therefore the conservative one for flood detection.
            r = max(1.0, self._residual_hll.estimate())
            p = (self._residual_total / r) / total
            if p > 0:
                h -= self._residual_total / total * math.log2(p)
        return h

    def normalized(self) -> float:
        """Entropy as a fraction of the maximum for this many distinct keys.

        Robust to volume: 1.0 means every key appeared equally often, near 0
        means one key dominates.
        """
        n = self.distinct()
        if n <= 1:
            return 0.0
        return self.entropy() / math.log2(n)

    def clear(self) -> None:
        self._exact.clear()
        self._residual_total = 0
        self._residual_hll.clear()
        self.total = 0
