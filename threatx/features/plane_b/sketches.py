"""Bounded-memory counters for per-entity statistics.

Cardinality is the entire scan signal and rate is the entire flood signal, and
both have to be tracked per source across an unbounded key space. Exact counting
means memory grows with the attack, which is the wrong way round: a scan of a
/16 would cost more to watch than to launch.

Hand-rolled rather than pulled from a library so the error bounds are ours to
state and the update path stays a few array writes.
"""

from __future__ import annotations

import math
from hashlib import blake2b

_HASH_CACHE_CAP = 1 << 16


def key_hash(key: bytes) -> int:
    """64-bit hash. blake2b because Python's hash() is per-process randomised,
    which would make sketch behaviour irreproducible between runs."""
    return int.from_bytes(blake2b(key, digest_size=8).digest(), "little")


def ip_key(ip: str) -> bytes:
    return ip.encode("ascii", "replace")


class CountMinSketch:
    """Frequency estimates in fixed memory. Never underestimates.

    Default 2048 x 4 of 32-bit counters is 32 KB per sketch, with an error bound
    of 2e/w = 0.13% of the total count at 99.9% confidence.
    """

    __slots__ = ("w", "d", "_rows", "total")

    def __init__(self, w: int = 2048, d: int = 4) -> None:
        self.w = w
        self.d = d
        self._rows = [[0] * w for _ in range(d)]
        self.total = 0

    def add(self, key: bytes, count: int = 1) -> None:
        h = key_hash(key)
        h1, h2 = h & 0xFFFFFFFF, (h >> 32) | 1
        for i in range(self.d):
            self._rows[i][(h1 + i * h2) % self.w] += count
        self.total += count

    def estimate(self, key: bytes) -> int:
        h = key_hash(key)
        h1, h2 = h & 0xFFFFFFFF, (h >> 32) | 1
        return min(self._rows[i][(h1 + i * h2) % self.w] for i in range(self.d))

    def clear(self) -> None:
        for row in self._rows:
            for i in range(self.w):
                row[i] = 0
        self.total = 0


class HyperLogLog:
    """Distinct-count estimator.

    p=12 gives 4096 registers in 4 KB with about 1.6% standard error, which is
    ample: the difference between a host touching 3 destinations and 3000 is
    what matters, not the third significant figure.
    """

    __slots__ = ("p", "m", "_reg", "_alpha", "version", "_cached_version", "_cached")

    def __init__(self, p: int = 12) -> None:
        if not 4 <= p <= 16:
            raise ValueError("p must be between 4 and 16")
        self.p = p
        self.m = 1 << p
        self._reg = bytearray(self.m)
        self._alpha = {16: 0.673, 32: 0.697, 64: 0.709}.get(self.m, 0.7213 / (1 + 1.079 / self.m))
        # Estimates are read far more often than registers change, so the
        # version counter only moves when a register actually rises.
        self.version = 0
        self._cached_version = -1
        self._cached = 0.0

    def add(self, key: bytes) -> None:
        h = key_hash(key)
        idx = h & (self.m - 1)
        w = h >> self.p
        rank = 1 if w == 0 else ((w & -w).bit_length())
        if rank > self._reg[idx]:
            self._reg[idx] = min(rank, 255)
            self.version += 1

    def merge_from(self, other: HyperLogLog) -> None:
        """Register-wise maximum, which is an exact union for HLL."""
        if other.m != self.m:
            raise ValueError("cannot merge sketches of different precision")
        merged = bytearray(map(max, self._reg, other._reg))
        if merged != self._reg:
            self._reg = merged
            self.version += 1

    def estimate(self) -> float:
        if self._cached_version == self.version:
            return self._cached
        reg = self._reg
        zeros = reg.count(0)
        if zeros:
            # Linear counting is far more accurate while the sketch is sparse,
            # which is where most entities live, and it costs one C-level count.
            est = self.m * math.log(self.m / zeros)
            if est <= 2.5 * self.m:
                self._cached_version, self._cached = self.version, est
                return est
        raw = self._alpha * self.m * self.m / sum(2.0**-r for r in reg)
        self._cached_version, self._cached = self.version, raw
        return raw

    def clear(self) -> None:
        self._reg = bytearray(self.m)
        self.version += 1

    def __len__(self) -> int:
        return int(self.estimate())


class MisraGries:
    """Heavy hitters in k counters. Reports a superset of the true top-k.

    Feeds victim identification: during a flood, the destination taking the
    traffic is a heavy hitter by definition.
    """

    __slots__ = ("k", "_counts", "total")

    def __init__(self, k: int = 256) -> None:
        self.k = k
        self._counts: dict[bytes, int] = {}
        self.total = 0

    def add(self, key: bytes, count: int = 1) -> None:
        self.total += count
        if key in self._counts:
            self._counts[key] += count
        elif len(self._counts) < self.k:
            self._counts[key] = count
        else:
            # Decrement everything; whatever hits zero was never frequent.
            drop = []
            for k_, v in self._counts.items():
                v -= count
                if v <= 0:
                    drop.append(k_)
                else:
                    self._counts[k_] = v
            for k_ in drop:
                del self._counts[k_]

    def top(self, n: int = 10) -> list[tuple[bytes, int]]:
        return sorted(self._counts.items(), key=lambda kv: -kv[1])[:n]

    def estimate(self, key: bytes) -> int:
        return self._counts.get(key, 0)

    def clear(self) -> None:
        self._counts.clear()
        self.total = 0
