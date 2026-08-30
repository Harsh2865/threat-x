"""Per-entity baselines.

"Unusual for this host" is a different question from "large", and only the first
one is useful. A 2 GB upload is routine for the backup server and alarming from
a PLC, so exfiltration has to be scored against the host's own history rather
than a global threshold.

Baselines are meaningless until they have seen enough traffic, so every one
carries a warm-up state and dependent alerts stay suppressed until it clears.
"""

from __future__ import annotations

from collections import OrderedDict

from threatx.contracts.enums import BaselineState


class EwmaBaseline:
    """Exponentially weighted mean and variance for one entity and metric."""

    __slots__ = ("alpha", "warmup_samples", "mean", "var", "samples", "last_ts_ns")

    def __init__(self, alpha: float = 0.05, warmup_samples: int = 30) -> None:
        if not 0 < alpha <= 1:
            raise ValueError("alpha must be in (0, 1]")
        self.alpha = alpha
        self.warmup_samples = warmup_samples
        self.mean = 0.0
        self.var = 0.0
        self.samples = 0
        self.last_ts_ns = 0

    def update(self, value: float, ts_ns: int = 0) -> None:
        if self.samples == 0:
            self.mean = value
        else:
            delta = value - self.mean
            self.mean += self.alpha * delta
            self.var = (1 - self.alpha) * (self.var + self.alpha * delta * delta)
        self.samples += 1
        self.last_ts_ns = ts_ns

    @property
    def std(self) -> float:
        return self.var**0.5

    @property
    def state(self) -> BaselineState:
        return BaselineState.READY if self.samples >= self.warmup_samples else BaselineState.WARMING

    @property
    def ready(self) -> bool:
        return self.samples >= self.warmup_samples

    def zscore(self, value: float) -> float:
        """Deviation in standard deviations. Zero while warming.

        The floor on the denominator stops a perfectly steady entity from
        producing an infinite z-score the first time it varies at all, which is
        how naive baselining generates its first false positive.
        """
        if not self.ready:
            return 0.0
        return (value - self.mean) / max(self.std, 1e-6, abs(self.mean) * 0.01)


class BaselineTable:
    """Bounded collection of per-entity baselines, LRU-evicted."""

    def __init__(
        self, alpha: float = 0.05, warmup_samples: int = 30, capacity: int = 100_000
    ) -> None:
        self.alpha = alpha
        self.warmup_samples = warmup_samples
        self.capacity = capacity
        self._items: OrderedDict[str, EwmaBaseline] = OrderedDict()
        self.evictions = 0

    def get(self, entity: str) -> EwmaBaseline:
        base = self._items.get(entity)
        if base is None:
            if len(self._items) >= self.capacity:
                self._items.popitem(last=False)
                self.evictions += 1
            base = EwmaBaseline(self.alpha, self.warmup_samples)
            self._items[entity] = base
        else:
            self._items.move_to_end(entity)
        return base

    def update(self, entity: str, value: float, ts_ns: int = 0) -> EwmaBaseline:
        base = self.get(entity)
        base.update(value, ts_ns)
        return base

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, entity: object) -> bool:
        return entity in self._items
