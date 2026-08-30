"""Sliding and tumbling windows over capture time.

Everything here advances on the observation clock, never wall clock, so a paused
or fast-forwarded replay produces the same windows it would have produced live.

Sliding windows are bucketed rather than exact: a 60 s window is ten 6 s buckets
that rotate as time advances. The cost is up to one bucket of staleness, which
is the right trade when the alternative is retaining every event in the window.
"""

from __future__ import annotations

from threatx.features.plane_b.sketches import HyperLogLog

NS = 1_000_000_000


class SlidingCounter:
    """Approximate sum over a trailing window."""

    __slots__ = ("window_ns", "buckets", "_bucket_ns", "_values", "_index", "_bucket_start_ns")

    def __init__(self, window_s: float, buckets: int = 10) -> None:
        self.window_ns = int(window_s * NS)
        self.buckets = buckets
        self._bucket_ns = max(1, self.window_ns // buckets)
        self._values = [0.0] * buckets
        self._index = 0
        self._bucket_start_ns = 0

    def _advance(self, now_ns: int) -> None:
        if self._bucket_start_ns == 0:
            self._bucket_start_ns = now_ns
            return
        elapsed = now_ns - self._bucket_start_ns
        if elapsed < self._bucket_ns:
            return
        steps = elapsed // self._bucket_ns
        if steps >= self.buckets:
            self._values = [0.0] * self.buckets
            self._index = 0
        else:
            for _ in range(steps):
                self._index = (self._index + 1) % self.buckets
                self._values[self._index] = 0.0
        self._bucket_start_ns += steps * self._bucket_ns

    def add(self, now_ns: int, value: float = 1.0) -> None:
        self._advance(now_ns)
        self._values[self._index] += value

    def total(self, now_ns: int) -> float:
        self._advance(now_ns)
        return sum(self._values)

    def rate_per_s(self, now_ns: int) -> float:
        return self.total(now_ns) / (self.window_ns / NS)


class SlidingCardinality:
    """Approximate distinct count over a trailing window.

    One HyperLogLog per bucket plus a running union. Register-wise maximum is an
    exact union for HLL, which is why this works at all with a set-like
    structure that never stores a key.
    """

    __slots__ = (
        "window_ns",
        "buckets",
        "_bucket_ns",
        "_hlls",
        "_index",
        "_bucket_start_ns",
        "p",
        "_union",
        "_dirty",
    )

    def __init__(self, window_s: float, buckets: int = 6, p: int = 12) -> None:
        self.window_ns = int(window_s * NS)
        self.buckets = buckets
        self.p = p
        self._bucket_ns = max(1, self.window_ns // buckets)
        self._hlls = [HyperLogLog(p) for _ in range(buckets)]
        self._index = 0
        self._bucket_start_ns = 0
        # Running union of the live buckets. Adds fold in directly; only an
        # expiring bucket forces a rebuild, because a union cannot be undone.
        self._union = HyperLogLog(p)
        self._dirty = False

    def _rebuild_union(self) -> None:
        union = HyperLogLog(self.p)
        for hll in self._hlls:
            union.merge_from(hll)
        self._union = union

    def _advance(self, now_ns: int) -> None:
        if self._bucket_start_ns == 0:
            self._bucket_start_ns = now_ns
            return
        elapsed = now_ns - self._bucket_start_ns
        if elapsed < self._bucket_ns:
            return
        steps = elapsed // self._bucket_ns
        if steps >= self.buckets:
            self._hlls = [HyperLogLog(self.p) for _ in range(self.buckets)]
            self._index = 0
            self._union = HyperLogLog(self.p)
            self._dirty = False
        else:
            for _ in range(steps):
                self._index = (self._index + 1) % self.buckets
                self._hlls[self._index].clear()
            # An expiring bucket cannot be subtracted from the union, so the
            # rebuild is deferred until an estimate is actually wanted.
            self._dirty = True
        self._bucket_start_ns += steps * self._bucket_ns

    def add(self, now_ns: int, key: bytes) -> None:
        self._advance(now_ns)
        self._hlls[self._index].add(key)
        self._union.add(key)

    def estimate(self, now_ns: int) -> float:
        self._advance(now_ns)
        if self._dirty:
            self._rebuild_union()
            self._dirty = False
        return self._union.estimate()


class TumblingWindow:
    """Fixed non-overlapping windows. Alerts fire on these.

    ``tick`` returns True exactly once per boundary crossing, which is the
    signal to evaluate the window that just closed and reset for the next.
    """

    __slots__ = ("width_ns", "start_ns", "index", "_started")

    def __init__(self, width_s: float) -> None:
        self.width_ns = int(width_s * NS)
        self.start_ns = 0
        self.index = 0
        self._started = False

    def tick(self, now_ns: int) -> bool:
        if not self._started:
            self.start_ns = now_ns
            self._started = True
            return False
        if now_ns - self.start_ns < self.width_ns:
            return False
        steps = (now_ns - self.start_ns) // self.width_ns
        self.start_ns += steps * self.width_ns
        self.index += steps
        return True

    @property
    def end_ns(self) -> int:
        return self.start_ns + self.width_ns
