"""The ring buffer's contract: never block the reader, drop and count."""

from __future__ import annotations

import threading

from threatx.ingest.ring import RingBuffer


def test_drops_are_counted_not_hidden():
    """The whole point: an honest 60k pps beats a fictional 100k pps."""
    ring: RingBuffer[int] = RingBuffer(capacity=10)
    accepted = sum(1 for i in range(100) if ring.push(i))
    assert accepted == 10
    assert ring.dropped == 90
    assert ring.drop_pct == 90.0


def test_tail_drop_preserves_a_contiguous_prefix():
    """Timing features depend on contiguous gaps, so we drop the newest rather
    than shuffling the window."""
    ring: RingBuffer[int] = RingBuffer(capacity=5)
    for i in range(10):
        ring.push(i)
    assert ring.pop_batch(10) == [0, 1, 2, 3, 4]


def test_high_water_mark_is_tracked():
    ring: RingBuffer[int] = RingBuffer(capacity=100)
    for i in range(40):
        ring.push(i)
    ring.pop_batch(40)
    assert ring.high_water_mark == 40
    assert ring.depth == 0


def test_pop_blocks_until_pushed_then_returns():
    ring: RingBuffer[str] = RingBuffer(capacity=4)

    def producer():
        ring.push("packet")

    threading.Timer(0.05, producer).start()
    assert ring.pop(timeout=2.0) == "packet"


def test_close_releases_a_waiting_consumer():
    ring: RingBuffer[str] = RingBuffer(capacity=4)
    threading.Timer(0.05, ring.close).start()
    assert ring.pop(timeout=2.0) is None
