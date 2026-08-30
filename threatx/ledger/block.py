"""Block sealing and the chain file.

A block header binds a batch of alerts to the model and the thresholds that
produced them. That is what makes this more than a log: six months later you can
show not only that an alert was not altered, but which model version and which
configuration were running when it fired. Swap the model quietly after the fact
and verification fails.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from threatx.contracts.alert import Window
from threatx.contracts.ledger import LedgerBlock, NodeSignature
from threatx.ledger.merkle import merkle_root
from threatx.util.canonical import canonical_hash

GENESIS_HASH = "0" * 64


def block_hash(block: LedgerBlock) -> str:
    """Hash of the header with signatures excluded.

    Signatures cannot cover the hash they sign, and every endorser has to arrive
    at the same value independently, so they are stripped before hashing.
    """
    payload = block.model_dump(mode="json")
    payload.pop("signatures", None)
    return canonical_hash(payload)


def seal(
    index: int,
    chain_id: str,
    prev_block_hash: str,
    record_hashes: list[str],
    producer: str,
    *,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    model_registry_root: str | None = None,
    capture_sha256: str | None = None,
    policy_hash: str | None = None,
    created_at: datetime | None = None,
) -> LedgerBlock:
    now = created_at or datetime.now(UTC)
    return LedgerBlock(
        index=index,
        chain_id=chain_id,
        prev_block_hash=prev_block_hash,
        merkle_root=merkle_root(record_hashes),
        alert_count=len(record_hashes),
        window=Window(start=window_start or now, end=window_end or now),
        producer=producer,
        model_registry_root=model_registry_root,
        capture_sha256=capture_sha256,
        policy_hash=policy_hash,
        created_at=now,
        signatures=[],
    )


class BlockBuilder:
    """Accumulates alert digests until a block is due.

    Sealing on whichever of count or elapsed time comes first keeps latency
    bounded on a quiet link without producing a block per alert on a busy one.
    """

    def __init__(self, max_alerts: int = 100, interval_s: float = 5.0) -> None:
        self.max_alerts = max_alerts
        self.interval_ns = int(interval_s * 1_000_000_000)
        self._hashes: list[str] = []
        self._first_ns = 0
        self._last_ns = 0

    def add(self, record_hash: str, ts_ns: int) -> None:
        if not self._hashes:
            self._first_ns = ts_ns
        self._hashes.append(record_hash)
        self._last_ns = ts_ns

    def due(self, now_ns: int) -> bool:
        if not self._hashes:
            return False
        return len(self._hashes) >= self.max_alerts or (now_ns - self._first_ns) >= self.interval_ns

    def take(self) -> tuple[list[str], int, int]:
        hashes, first, last = self._hashes, self._first_ns, self._last_ns
        self._hashes = []
        self._first_ns = self._last_ns = 0
        return hashes, first, last

    @property
    def pending(self) -> int:
        return len(self._hashes)


class LedgerChain:
    """The committed chain, one block per line."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.height = 0
        self.head = GENESIS_HASH
        if self.path.exists():
            for block in self.read():
                self.height = block.index + 1
                self.head = block_hash(block)

    def append(self, block: LedgerBlock) -> None:
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(block.model_dump_json() + "\n")
        self.height = block.index + 1
        self.head = block_hash(block)

    def read(self) -> Iterator[LedgerBlock]:
        if not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield LedgerBlock.model_validate_json(line)

    def block_at(self, index: int) -> LedgerBlock | None:
        for block in self.read():
            if block.index == index:
                return block
        return None

    def add_signature(self, block: LedgerBlock, node: str, signature: str) -> None:
        if any(s.node == node for s in block.signatures):
            return
        block.signatures.append(NodeSignature(node=node, sig=signature))
