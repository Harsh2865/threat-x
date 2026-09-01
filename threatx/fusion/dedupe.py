"""Alert suppression.

A scan that touches 4000 ports is one event, not 4000 alerts. Without
suppression the dashboard becomes unusable within seconds of any real attack,
which is the failure mode that makes operators stop reading alerts at all.

Repeats fold into the first alert's ``repeat_count`` rather than disappearing,
so the volume is still visible without being unreadable. A materially worse
repeat escalates: an attack that got significantly more severe deserves a fresh
alert, or suppression would hide exactly the change worth seeing.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass

NS = 1_000_000_000


@dataclass(slots=True)
class _Entry:
    first_ns: int
    last_ns: int
    count: int
    severity_score: float


class Suppressor:
    def __init__(
        self, window_s: float = 60.0, escalation_delta: float = 0.15, capacity: int = 200_000
    ) -> None:
        self.window_ns = int(window_s * NS)
        self.escalation_delta = escalation_delta
        self.capacity = capacity
        self._seen: OrderedDict[tuple[str, str, str], _Entry] = OrderedDict()
        self.suppressed = 0
        self.escalations = 0

    def admit(
        self,
        key: tuple[str, str, str],
        now_ns: int,
        severity_score: float,
        window_ns: int | None = None,
    ) -> tuple[bool, int]:
        """Return (emit, repeat_count).

        ``repeat_count`` counts how many times this entity and class have fired
        in the current window, including the alert being admitted.

        ``window_ns`` overrides the default for classes that describe a
        sustained activity rather than a moment. A transfer that runs for ten
        minutes is one event; at the default window it reported itself six
        times on a real capture.
        """
        window = self.window_ns if window_ns is None else window_ns
        entry = self._seen.get(key)
        if entry is not None and now_ns - entry.first_ns <= window:
            entry.count += 1
            entry.last_ns = now_ns
            self._seen.move_to_end(key)
            if severity_score >= entry.severity_score + self.escalation_delta:
                entry.severity_score = severity_score
                entry.first_ns = now_ns
                self.escalations += 1
                return True, entry.count
            self.suppressed += 1
            return False, entry.count

        if len(self._seen) >= self.capacity:
            self._seen.popitem(last=False)
        self._seen[key] = _Entry(now_ns, now_ns, 1, severity_score)
        return True, 1

    def repeat_count(self, key: tuple[str, str, str]) -> int:
        entry = self._seen.get(key)
        return entry.count if entry else 0

    def __len__(self) -> int:
        return len(self._seen)
