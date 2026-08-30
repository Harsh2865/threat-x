"""Feeds alert digests to the ledger without ever blocking detection.

The alert log is written and hash-chained synchronously; the ledger is not. A
peer being slow, unreachable or absent must never delay an alert, so submissions
go through a bounded queue drained by a background thread. If the queue fills,
digests are dropped and counted rather than applying backpressure to the
pipeline -- a monitor that stalls because its audit trail is busy has the
priorities backwards.

Alerts are emitted with ledger_status PENDING and the log is never rewritten.
Which block an alert landed in is answered by looking it up in the batch index,
which is how an append-only log is supposed to work.
"""

from __future__ import annotations

import json
import queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from threatx.contracts.alert import Alert
from threatx.ledger.block import BlockBuilder
from threatx.ledger.node import LedgerCluster


@dataclass
class ClientStats:
    submitted: int = 0
    dropped: int = 0
    blocks_committed: int = 0
    blocks_failed: int = 0
    last_commit_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "submitted": self.submitted,
            "dropped": self.dropped,
            "blocks_committed": self.blocks_committed,
            "blocks_failed": self.blocks_failed,
            "last_commit_ms": round(self.last_commit_ms, 3),
        }


class BatchIndex:
    """Digests per committed block, so proofs can be rebuilt later.

    Only hashes are stored. The index reveals nothing about the traffic and is
    still enough for an auditor to prove an alert was in the batch it claims.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, block_index: int, record_hashes: list[str]) -> None:
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"index": block_index, "records": record_hashes}) + "\n")

    def batches(self) -> dict[int, list[str]]:
        out: dict[int, list[str]] = {}
        if not self.path.exists():
            return out
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    entry = json.loads(line)
                    out[entry["index"]] = entry["records"]
        return out

    def find(self, record_hash: str) -> tuple[int, list[str], int] | None:
        """Return (block_index, batch, position) for an alert digest."""
        for index, records in self.batches().items():
            if record_hash in records:
                return index, records, records.index(record_hash)
        return None


class LedgerClient:
    def __init__(
        self,
        cluster: LedgerCluster,
        batch_index: BatchIndex,
        *,
        max_alerts: int = 100,
        interval_s: float = 5.0,
        queue_size: int = 10_000,
        background: bool = True,
        policy_hash: str | None = None,
        capture_sha256: str | None = None,
        model_registry_root: str | None = None,
    ) -> None:
        self.cluster = cluster
        self.index = batch_index
        self.builder = BlockBuilder(max_alerts=max_alerts, interval_s=interval_s)
        self.stats = ClientStats()
        self.policy_hash = policy_hash
        self.capture_sha256 = capture_sha256
        self.model_registry_root = model_registry_root

        self._queue: queue.Queue[str] = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        if background:
            self._thread = threading.Thread(target=self._run, daemon=True, name="ledger-client")
            self._thread.start()

    def submit(self, alert: Alert) -> bool:
        """Queue an alert's digest. Never blocks."""
        digest = alert.provenance.record_hash
        if not digest:
            return False
        try:
            self._queue.put_nowait(digest)
            self.stats.submitted += 1
            return True
        except queue.Full:
            self.stats.dropped += 1
            return False

    def _run(self) -> None:
        while not self._stop.is_set():
            self._drain(timeout=0.2)
            self._seal_if_due()
        self._drain(timeout=0.0)
        self._seal(force=True)

    def _drain(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while True:
            try:
                remaining = max(0.0, deadline - time.monotonic())
                digest = (
                    self._queue.get(timeout=remaining) if remaining else self._queue.get_nowait()
                )
            except queue.Empty:
                return
            with self._lock:
                self.builder.add(digest, time.monotonic_ns())

    def _seal_if_due(self) -> None:
        with self._lock:
            due = self.builder.due(time.monotonic_ns())
        if due:
            self._seal()

    def _seal(self, force: bool = False) -> bool:
        with self._lock:
            if not self.builder.pending:
                return False
            if not force and not self.builder.due(time.monotonic_ns()):
                return False
            hashes, _first, _last = self.builder.take()

        started = time.perf_counter()
        block = self.cluster.round(
            hashes,
            policy_hash=self.policy_hash,
            capture_sha256=self.capture_sha256,
            model_registry_root=self.model_registry_root,
        )
        self.stats.last_commit_ms = (time.perf_counter() - started) * 1000
        if block is None:
            self.stats.blocks_failed += 1
            return False
        self.index.append(block.index, hashes)
        self.stats.blocks_committed += 1
        return True

    def flush(self, timeout: float = 5.0) -> None:
        """Drain everything queued and seal the remainder."""
        deadline = time.monotonic() + timeout
        while not self._queue.empty() and time.monotonic() < deadline:
            time.sleep(0.01)
        self._drain(timeout=0.0)
        self._seal(force=True)

    def close(self, timeout: float = 5.0) -> None:
        self.flush(timeout)
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def status(self) -> dict:
        return {
            **self.stats.to_dict(),
            "height": self.cluster.height(),
            "backlog": self._queue.qsize(),
            "pending_in_batch": self.builder.pending,
        }

    def __enter__(self) -> LedgerClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
