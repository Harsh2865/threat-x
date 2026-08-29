"""Bounded ring buffer between the reader and the workers.

Policy: **never block the reader, drop and count**. A pipeline that silently
discards 40% of packets while claiming 100k pps is worse than one that admits
60k pps -- so the drop counter is a first-class output, surfaced on the
dashboard health tile and in every bench report (execution plan VII.2.5).

Tail-drop (discard the newest) rather than head-drop: under overload we prefer a
contiguous, correctly-timed prefix of the traffic over a shuffled sample, since
timing features depend on inter-arrival gaps.
"""

from __future__ import annotations

import threading
from collections import deque
from typing import Generic, TypeVar

T = TypeVar("T")


class RingBuffer(Generic[T]):
    """Thread-safe bounded queue with an explicit drop counter."""

    __slots__ = ("_dq", "_cap", "_lock", "_not_empty", "_dropped", "_pushed", "_closed", "_hwm")

    def __init__(self, capacity: int = 65536) -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        self._dq: deque[T] = deque()
        self._cap = capacity
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._dropped = 0
        self._pushed = 0
        self._hwm = 0  # high-water mark, for the health tile
        self._closed = False

    def push(self, item: T) -> bool:
        """Enqueue without blocking. Returns False if the item was dropped."""
        with self._not_empty:
            if len(self._dq) >= self._cap:
                self._dropped += 1
                return False
            self._dq.append(item)
            self._pushed += 1
            if len(self._dq) > self._hwm:
                self._hwm = len(self._dq)
            self._not_empty.notify()
            return True

    def pop(self, timeout: float | None = None) -> T | None:
        """Dequeue, waiting up to ``timeout``. ``None`` means empty or closed."""
        with self._not_empty:
            if not self._dq and not self._closed:
                self._not_empty.wait(timeout)
            if not self._dq:
                return None
            return self._dq.popleft()

    def pop_batch(self, max_items: int, timeout: float | None = None) -> list[T]:
        """Drain up to ``max_items``. Batching is what keeps the consumer cheap."""
        with self._not_empty:
            if not self._dq and not self._closed:
                self._not_empty.wait(timeout)
            n = min(max_items, len(self._dq))
            return [self._dq.popleft() for _ in range(n)]

    def close(self) -> None:
        with self._not_empty:
            self._closed = True
            self._not_empty.notify_all()

    @property
    def dropped(self) -> int:
        return self._dropped

    @property
    def pushed(self) -> int:
        return self._pushed

    @property
    def high_water_mark(self) -> int:
        return self._hwm

    @property
    def depth(self) -> int:
        return len(self._dq)

    @property
    def drop_pct(self) -> float:
        total = self._pushed + self._dropped
        return 100.0 * self._dropped / total if total else 0.0

    def __len__(self) -> int:
        return len(self._dq)
