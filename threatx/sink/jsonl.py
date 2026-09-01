"""Append-only alert log with a per-record hash chain.

This is the first layer of the chain of custody the problem statement opens
with. Each record carries the hash of the one before it, so altering any alert
after the fact breaks every hash that follows and the tampering is detectable
without trusting whoever holds the file.

The chain is computed synchronously and always completes before an alert is
emitted, so it works offline, single-node, with no peers and no network. The
signed multi-party ledger builds on top of this rather than replacing it, which
is why a ledger outage can never stop alerts from being recorded.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from threatx.contracts.alert import Alert
from threatx.util.canonical import canonical_hash

GENESIS = "0" * 64


def alert_record_hash(alert: Alert) -> str:
    """Hash of the alert with the hash fields themselves excluded.

    ``record_hash`` cannot cover itself, and ``ledger_*`` fields are filled in
    asynchronously afterwards, so including either would make the chain
    unverifiable the moment the ledger caught up.
    """
    payload = alert.model_dump(mode="json")
    prov = dict(payload.get("provenance") or {})
    for field in ("record_hash", "ledger_status", "ledger_block_index", "merkle_root"):
        prov.pop(field, None)
    payload["provenance"] = prov
    return canonical_hash(payload)


@dataclass
class ChainVerification:
    ok: bool
    records: int
    broken_at: int | None = None
    reason: str = ""
    head: str = GENESIS

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "records": self.records,
            "head": self.head,
            "broken_at": self.broken_at,
            "reason": self.reason,
        }


class AlertSink:
    """Writes alerts as hash-chained JSONL."""

    def __init__(self, path: str | Path, append: bool = False, autoflush: bool = False) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev_hash = GENESIS
        self.count = 0
        # An alert sitting in the stream buffer has been detected and not
        # delivered. Anything tailing this file -- the dashboard does -- sees
        # nothing until the buffer fills, which on a paced replay meant alerts
        # arriving four at a time, seventeen seconds behind the packets that
        # caused them. Batch runs leave this off: there is no reader waiting,
        # and a flush per alert costs throughput the bench measures.
        self.autoflush = autoflush
        if append and self.path.exists():
            self.prev_hash, self.count = _tail_hash(self.path)
        self._fh = self.path.open("a" if append else "w", encoding="utf-8", newline="\n")

    def write(self, alert: Alert) -> Alert:
        alert.provenance.prev_alert_hash = self.prev_hash
        alert.provenance.record_hash = alert_record_hash(alert)
        self._fh.write(alert.model_dump_json() + "\n")
        self.prev_hash = alert.provenance.record_hash
        self.count += 1
        if self.autoflush:
            self._fh.flush()
        return alert

    def flush(self) -> None:
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> AlertSink:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _tail_hash(path: Path) -> tuple[str, int]:
    prev = GENESIS
    count = 0
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                prev = json.loads(line)["provenance"]["record_hash"]
                count += 1
    return prev, count


def verify_chain(path: str | Path) -> ChainVerification:
    """Walk the log, recomputing every hash and every link.

    Two independent failures are distinguished: a record whose content no longer
    matches its own hash, and a record whose link to its predecessor is wrong.
    The first means an alert was edited, the second that one was removed or
    reordered.
    """
    p = Path(path)
    if not p.exists():
        return ChainVerification(ok=False, records=0, reason=f"{p} does not exist")

    prev = GENESIS
    count = 0
    with p.open(encoding="utf-8") as fh:
        for index, line in enumerate(fh):
            if not line.strip():
                continue
            try:
                alert = Alert.model_validate_json(line)
            except Exception as exc:  # malformed line is itself tampering
                return ChainVerification(
                    ok=False, records=count, broken_at=index, reason=f"unparsable record: {exc}"
                )
            count += 1
            if alert.provenance.prev_alert_hash != prev:
                return ChainVerification(
                    ok=False,
                    records=count,
                    broken_at=index,
                    reason=(
                        f"link broken at record {index}: expected prev {prev[:12]}, "
                        f"found {(alert.provenance.prev_alert_hash or '')[:12]}"
                    ),
                    head=prev,
                )
            recomputed = alert_record_hash(alert)
            if recomputed != alert.provenance.record_hash:
                return ChainVerification(
                    ok=False,
                    records=count,
                    broken_at=index,
                    reason=(
                        f"record {index} ({alert.alert_id}) was altered: stored hash "
                        f"{(alert.provenance.record_hash or '')[:12]}, recomputed {recomputed[:12]}"
                    ),
                    head=prev,
                )
            prev = recomputed
    return ChainVerification(ok=True, records=count, head=prev)
