"""Correlating alerts into incidents.

An analyst does not want twelve alerts about one host. They want to know that
10.4.19.32 scanned the subnet, then started checking in to an address nobody
else talks to, then moved two gigabytes out of the network -- and that those are
the same story.

Escalation is ordered, not just counted. Three reconnaissance alerts from one
host is noisy scanning. Reconnaissance followed by command-and-control followed
by exfiltration is an intrusion, and it outranks any of its parts. The ordering
comes from the MITRE tactic each class maps to, so the rule is stated in terms a
SOC already uses rather than invented here.

Summaries are templates. An enclave with no route out cannot call a language
model, and a deterministic sentence is what a forensic record needs anyway.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime

from threatx.contracts.alert import Alert
from threatx.contracts.enums import Severity, ThreatClass

NS = 1_000_000_000

#: Where each class sits in an intrusion. The number is the order, not a score.
KILL_CHAIN_STAGE: dict[ThreatClass, int] = {
    ThreatClass.RECON_VERTICAL_SCAN: 1,
    ThreatClass.RECON_HORIZONTAL_SCAN: 1,
    ThreatClass.RECON_SLOW_SCAN: 1,
    ThreatClass.DGA_DOMAIN: 2,
    ThreatClass.C2_BEACONING: 3,
    ThreatClass.ENCRYPTED_C2: 3,
    ThreatClass.DNS_TUNNELING: 3,
    ThreatClass.DATA_EXFILTRATION: 4,
}

STAGE_NAMES = {
    1: "reconnaissance",
    2: "command-and-control setup",
    3: "command and control",
    4: "exfiltration",
}

STAGE_TACTIC = {1: "TA0043", 2: "TA0011", 3: "TA0011", 4: "TA0010"}

_PHRASE = {
    ThreatClass.RECON_VERTICAL_SCAN: "swept the ports of a host",
    ThreatClass.RECON_HORIZONTAL_SCAN: "swept a subnet for one service",
    ThreatClass.RECON_SLOW_SCAN: "scanned slowly enough to stay under a one-minute window",
    ThreatClass.DGA_DOMAIN: "queried a large number of algorithmically generated domains",
    ThreatClass.C2_BEACONING: "checked in on a fixed schedule to a single destination",
    ThreatClass.ENCRYPTED_C2: "held encrypted sessions with a non-browser client stack",
    ThreatClass.DNS_TUNNELING: "carried data in DNS subdomains under one registered domain",
    ThreatClass.DATA_EXFILTRATION: "moved an unusual volume of data outbound",
    ThreatClass.DDOS_SYN_FLOOD: "was targeted by a spoofed SYN flood",
    ThreatClass.DDOS_UDP_AMPLIFICATION: "was targeted by a reflection attack",
    ThreatClass.DDOS_SLOW_HTTP: "held open a large number of slow HTTP requests",
    ThreatClass.ANOMALY_UNCLASSIFIED: "behaved unlike anything else on the network",
}


@dataclass
class Incident:
    incident_id: str
    entity: str
    first_seen: datetime
    last_seen: datetime
    alert_ids: list[str] = field(default_factory=list)
    record_hashes: list[str] = field(default_factory=list)
    classes: list[ThreatClass] = field(default_factory=list)
    severity: Severity = Severity.LOW
    severity_score: float = 0.0
    escalated: bool = False

    @property
    def stages(self) -> list[int]:
        return sorted({KILL_CHAIN_STAGE[c] for c in self.classes if c in KILL_CHAIN_STAGE})

    @property
    def is_multi_stage(self) -> bool:
        """Two or more distinct kill-chain stages, seen in order."""
        return len(self.stages) >= 2

    def summary(self) -> str:
        ordered = sorted(set(self.classes), key=lambda c: (KILL_CHAIN_STAGE.get(c, 99), c.value))
        parts = [_PHRASE.get(c, c.value.replace("_", " ")) for c in ordered]
        body = parts[0] if len(parts) == 1 else ", then ".join(parts)
        span = (self.last_seen - self.first_seen).total_seconds()
        return f"{self.entity} {body}, over {span:.0f} seconds"

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "entity": self.entity,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "alerts": len(self.alert_ids),
            "classes": [c.value for c in sorted(set(self.classes), key=lambda c: c.value)],
            "stages": [STAGE_NAMES[s] for s in self.stages],
            "tactics": [STAGE_TACTIC[s] for s in self.stages],
            "severity": self.severity.value,
            "severity_score": round(self.severity_score, 4),
            "multi_stage": self.is_multi_stage,
            "summary": self.summary(),
        }


class IncidentCorrelator:
    """Groups alerts by entity within a rolling window."""

    def __init__(
        self, window_s: float = 3600.0, capacity: int = 20_000, retain_closed: int = 5_000
    ) -> None:
        self.window_ns = int(window_s * NS)
        self.capacity = capacity
        self._open: OrderedDict[str, Incident] = OrderedDict()
        # An incident that ends is the one an analyst most wants in the record,
        # so closed ones are kept rather than dropped on eviction. Bounded,
        # because a month-long run would otherwise hold every incident it ever
        # saw; past the bound the oldest are lost and `dropped` says how many.
        self._closed: deque[Incident] = deque(maxlen=retain_closed)
        self.dropped = 0
        # Per instance. As a class attribute this is shared by every
        # correlator, so one test would leak state into the next and two
        # sites would share incident windows.
        self._started_ns: dict[str, int] = {}
        self._sequence = 0
        self.closed = 0

    def add(self, alert: Alert, now_ns: int) -> Incident:
        entity = alert.entity.value
        incident = self._open.get(entity)
        if (
            incident is not None
            and (now_ns - self._started_ns.get(entity, now_ns)) > self.window_ns
        ):
            self._retire(entity)
            incident = None

        if incident is None:
            self._sequence += 1
            stamp = alert.detected_at.strftime("%Y-%m-%d")
            incident = Incident(
                incident_id=f"inc_{stamp}_{self._sequence:04d}",
                entity=entity,
                first_seen=alert.detected_at,
                last_seen=alert.detected_at,
            )
            if len(self._open) >= self.capacity:
                oldest, _ = next(iter(self._open.items()))
                self._retire(oldest)
            self._open[entity] = incident
            self._started_ns[entity] = now_ns
        else:
            self._open.move_to_end(entity)

        incident.alert_ids.append(str(alert.alert_id))
        if alert.provenance.record_hash:
            incident.record_hashes.append(alert.provenance.record_hash)
        incident.classes.append(alert.threat_class)
        incident.last_seen = max(incident.last_seen, alert.detected_at)
        if alert.severity_score > incident.severity_score:
            incident.severity_score = alert.severity_score
            incident.severity = alert.severity
        return incident

    def _retire(self, entity: str) -> None:
        incident = self._open.pop(entity, None)
        self._started_ns.pop(entity, None)
        if incident is None:
            return
        if len(self._closed) == self._closed.maxlen:
            self.dropped += 1
        self._closed.append(incident)
        self.closed += 1

    def open_incidents(self) -> list[Incident]:
        return list(self._open.values())

    def all_incidents(self) -> list[Incident]:
        """Everything correlated this run, closed and still open."""
        return list(self._closed) + list(self._open.values())

    def multi_stage(self) -> list[Incident]:
        return [i for i in self.all_incidents() if i.is_multi_stage]

    def __len__(self) -> int:
        return len(self._open)
