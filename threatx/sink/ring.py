"""In-memory alert ring for the dashboard.

Bounded, because a noisy capture must not be able to exhaust the enclave through
the UI buffer.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator

from threatx.contracts.alert import Alert
from threatx.contracts.enums import Severity, ThreatClass


class AlertRing:
    def __init__(self, capacity: int = 5000) -> None:
        self._items: deque[Alert] = deque(maxlen=capacity)
        self.total = 0

    def add(self, alert: Alert) -> None:
        self._items.append(alert)
        self.total += 1

    def recent(self, limit: int = 100) -> list[Alert]:
        return list(self._items)[-limit:][::-1]

    def by_class(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for a in self._items:
            counts[a.threat_class.value] = counts.get(a.threat_class.value, 0) + 1
        return counts

    def by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for a in self._items:
            counts[a.severity.value] += 1
        return counts

    def for_entity(self, entity: str, limit: int = 100) -> list[Alert]:
        return [a for a in self._items if a.entity.value == entity][-limit:][::-1]

    def for_class(self, threat_class: ThreatClass, limit: int = 100) -> list[Alert]:
        return [a for a in self._items if a.threat_class is threat_class][-limit:][::-1]

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[Alert]:
        return iter(self._items)
