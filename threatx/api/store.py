"""In-memory index over an alert run.

Alerts arrive as a hash-chained JSONL file, which is append-only and cheap to
tail but useless for the queries a dashboard makes -- by id, by entity, by
class. This builds the indices once at load and keeps them updated as new lines
arrive, so the server never re-reads the file to answer a request.

Everything here is read-only by construction. The dashboard cannot modify an
alert, and an alert that has been written and chained is not ours to edit.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_ALERTS = 50_000


@dataclass
class Health:
    """Whatever the run reported about itself, plus what we can see."""

    stats: dict[str, Any] = field(default_factory=dict)
    capture_mode: str = "unknown"
    degraded: bool = False
    chain_head: str = ""
    alerts_path: str = ""
    incidents_path: str = ""


class AlertStore:
    def __init__(
        self,
        alerts_path: Path,
        incidents_path: Path | None = None,
        ledger_dir: Path | None = None,
    ) -> None:
        self.alerts_path = Path(alerts_path)
        # An alert is written the moment it is raised, which is before the
        # ledger has batched and committed it, and the log is append-only by
        # design -- so the ledger_status recorded in the record says "pending"
        # for ever, even once the alert is anchored. Reading that field as if
        # it were current state told the dashboard every alert was unanchored
        # while the chain held thousands of them. Anchoring is a question for
        # the ledger, so it gets asked there.
        self.batches_path = Path(ledger_dir) / "batches.jsonl" if ledger_dir else None
        self.anchored: set[str] = set()
        self._batch_offset = 0
        self.incidents_path = (
            Path(incidents_path)
            if incidents_path
            else self.alerts_path.with_suffix(".incidents.jsonl")
        )
        self.alerts: deque[dict] = deque(maxlen=MAX_ALERTS)
        self.by_id: dict[str, dict] = {}
        self.by_entity: defaultdict[str, list[dict]] = defaultdict(list)
        self.by_class: Counter[str] = Counter()
        self.by_severity: Counter[str] = Counter()
        self.incidents: list[dict] = []
        self.health = Health()
        self.malformed = 0
        self._offset = 0
        self._file_id: tuple[int, int] | None = None

    # -- loading ------------------------------------------------------------

    def _forget(self) -> None:
        """Drop everything read from the previous log."""
        self.alerts.clear()
        self.by_id.clear()
        self.by_entity.clear()
        self.by_class.clear()
        self.by_severity.clear()
        self.malformed = 0
        self._offset = 0

    def load(self) -> int:
        """Read everything appended since the last call. Returns new alert count."""
        added = 0
        if self.alerts_path.exists():
            # A demo-reset and a fresh detect run replace this file while the
            # dashboard stays up. Seeking to an offset past the new, shorter
            # file reads nothing for ever, so the screen keeps showing the run
            # before it -- which looked exactly like a detector that had
            # stopped firing. Identity as well as length, because a replacement
            # can reach the old size between two polls.
            stat = self.alerts_path.stat()
            file_id = (stat.st_ino, stat.st_dev)
            replaced = self._file_id is not None and file_id != self._file_id
            if replaced or stat.st_size < self._offset:
                self._forget()
            self._file_id = file_id
            # newline="" and tell() rather than counting encoded bytes: on
            # Windows the reader collapses CRLF to LF, so a byte count drifts
            # one per line and the next poll starts mid-record.
            with self.alerts_path.open("r", encoding="utf-8", newline="") as fh:
                fh.seek(self._offset)
                while True:
                    line = fh.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        # A partially flushed final line. Leave the offset before
                        # it so the next poll re-reads it whole.
                        break
                    self._offset = fh.tell()
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        alert = json.loads(line)
                    except json.JSONDecodeError:
                        self.malformed += 1
                        continue
                    self._index(alert)
                    added += 1
        self._load_incidents()
        self._load_run()
        self._load_anchors()
        return added

    def _index(self, alert: dict) -> None:
        if len(self.alerts) == self.alerts.maxlen:
            evicted = self.alerts[0]
            self.by_id.pop(str(evicted.get("alert_id")), None)
        self.alerts.append(alert)
        self.by_id[str(alert.get("alert_id"))] = alert
        entity = (alert.get("entity") or {}).get("value", "")
        if entity:
            self.by_entity[entity].append(alert)
        self.by_class[alert.get("threat_class", "unknown")] += 1
        self.by_severity[alert.get("severity", "unknown")] += 1

    def _load_anchors(self) -> None:
        """Record hashes the ledger has committed, read forward from last time.

        The batch index is append-only, so this only ever reads what is new.
        """
        if self.batches_path is None or not self.batches_path.exists():
            return
        try:
            size = self.batches_path.stat().st_size
            if size < self._batch_offset:  # a reset replaced the ledger
                self._batch_offset = 0
                self.anchored.clear()
            if size == self._batch_offset:
                return
            with self.batches_path.open("r", encoding="utf-8", newline="") as fh:
                fh.seek(self._batch_offset)
                while True:
                    line = fh.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        break  # half-written; pick it up next poll
                    self._batch_offset = fh.tell()
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        batch = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    for h in batch.get("records") or ():
                        self.anchored.add(h)
        except OSError:
            return

    def ledger_state(self, alert: dict) -> str:
        """Where this alert stands in the chain, now rather than when written."""
        record_hash = (alert.get("provenance") or {}).get("record_hash")
        if record_hash and record_hash in self.anchored:
            return "committed"
        return "pending"

    def annotate(self, alert: dict) -> dict:
        """Stamp the live ledger state onto a record on its way out."""
        alert["ledger_state"] = self.ledger_state(alert)
        return alert

    def _load_incidents(self) -> None:
        if not self.incidents_path.exists():
            return
        out: list[dict] = []
        with self.incidents_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    self.malformed += 1
        self.incidents = out

    def _load_run(self) -> None:
        """Whatever the detect run recorded about itself, if it is beside the log."""
        path = self.alerts_path.with_suffix(".run.json")
        if not path.exists():
            return
        try:
            stats = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return
        self.health.stats = stats
        self.health.capture_mode = stats.get("capture_mode", "unknown")
        self.health.degraded = bool(stats.get("degraded", False))
        self.health.chain_head = stats.get("chain_head", "")
        self.health.alerts_path = stats.get("alerts_path", "")
        self.health.incidents_path = stats.get("incidents_path", "")

    # -- queries ------------------------------------------------------------

    def query(
        self,
        threat_class: str | None = None,
        severity: str | None = None,
        entity: str | None = None,
        since: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        """Newest first, because that is the order an analyst reads in."""
        out: list[dict] = []
        for alert in reversed(self.alerts):
            if threat_class and alert.get("threat_class") != threat_class:
                continue
            if severity and alert.get("severity") != severity:
                continue
            if entity and (alert.get("entity") or {}).get("value") != entity:
                continue
            if since and str(alert.get("detected_at", "")) <= since:
                continue
            out.append(alert)
            if len(out) >= limit:
                break
        return out

    def entity_view(self, ip: str) -> dict:
        alerts = list(reversed(self.by_entity.get(ip, [])))
        classes = Counter(a.get("threat_class") for a in alerts)
        peers: Counter[str] = Counter()
        for a in alerts:
            tup = a.get("five_tuple") or {}
            dst = tup.get("dst_ip")
            if dst:
                peers[dst] += 1
        incidents = [i for i in self.incidents if i.get("entity") == ip]
        return {
            "entity": ip,
            "alerts": alerts[:200],
            "alert_count": len(alerts),
            "classes": dict(classes),
            "top_destinations": peers.most_common(10),
            "incidents": incidents,
            "first_seen": alerts[-1].get("detected_at") if alerts else None,
            "last_seen": alerts[0].get("detected_at") if alerts else None,
        }

    def summary(self) -> dict:
        staged = [i for i in self.incidents if i.get("multi_stage")]
        return {
            "alerts": len(self.alerts),
            "by_class": dict(self.by_class),
            "by_severity": dict(self.by_severity),
            "incidents": len(self.incidents),
            "multi_stage_incidents": len(staged),
            "entities": len(self.by_entity),
            "malformed_lines": self.malformed,
            "capture_mode": self.health.capture_mode,
            "degraded": self.health.degraded,
            "chain_head": self.health.chain_head,
            "stats": self.health.stats,
        }
