"""Independent verification of the ledger and of a single alert.

Three separate questions, answered separately so a failure says which one broke:

  was this alert altered           the per-record hash in the alert log
  was it in the batch it claims    a Merkle inclusion proof against the block
  did the authorities agree        block signatures against the genesis set

A verifier needs the chain, the batch index and genesis. It does not need the
alerts, the model, or any cooperation from the enclave that produced them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from threatx.ledger.block import GENESIS_HASH, LedgerChain, block_hash
from threatx.ledger.client import BatchIndex
from threatx.ledger.keys import Genesis, verify_signature
from threatx.ledger.merkle import merkle_proof, merkle_root, verify_proof


@dataclass
class ChainReport:
    ok: bool
    blocks: int = 0
    alerts: int = 0
    head: str = GENESIS_HASH
    broken_at: int | None = None
    reason: str = ""
    signers_per_block: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "blocks": self.blocks,
            "alerts_anchored": self.alerts,
            "head": self.head,
            "broken_at": self.broken_at,
            "reason": self.reason,
            "min_signers": min(self.signers_per_block) if self.signers_per_block else 0,
        }


@dataclass
class AlertReport:
    ok: bool
    record_hash: str
    found: bool = False
    block_index: int | None = None
    merkle_root: str | None = None
    recomputed_root: str | None = None
    proof_len: int = 0
    signers: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "record_hash": self.record_hash,
            "found": self.found,
            "block_index": self.block_index,
            "merkle_root": self.merkle_root,
            "recomputed_root": self.recomputed_root,
            "proof_length": self.proof_len,
            "signers": self.signers,
            "reason": self.reason,
        }


def verify_ledger(chain_path: str | Path, genesis: Genesis) -> ChainReport:
    """Walk every block: links, proposer order, signatures and quorum."""
    chain = LedgerChain.__new__(LedgerChain)
    chain.path = Path(chain_path)
    if not chain.path.exists():
        return ChainReport(ok=False, reason=f"{chain_path} does not exist")

    prev = GENESIS_HASH
    blocks = alerts = 0
    signers_per_block: list[int] = []

    for block in chain.read():
        if block.chain_id != genesis.chain_id:
            return ChainReport(
                ok=False,
                blocks=blocks,
                alerts=alerts,
                head=prev,
                broken_at=block.index,
                reason=f"block {block.index} belongs to chain {block.chain_id}",
            )
        if block.index != blocks:
            return ChainReport(
                ok=False,
                blocks=blocks,
                alerts=alerts,
                head=prev,
                broken_at=block.index,
                reason=f"height jumps to {block.index}, expected {blocks}",
            )
        if block.prev_block_hash != prev:
            return ChainReport(
                ok=False,
                blocks=blocks,
                alerts=alerts,
                head=prev,
                broken_at=block.index,
                reason=(
                    f"block {block.index} links to {block.prev_block_hash[:12]}, "
                    f"but the previous block hashes to {prev[:12]}"
                ),
            )
        expected_proposer = genesis.proposer_for(block.index)
        if block.producer != expected_proposer:
            return ChainReport(
                ok=False,
                blocks=blocks,
                alerts=alerts,
                head=prev,
                broken_at=block.index,
                reason=(
                    f"block {block.index} produced by {block.producer}, "
                    f"but {expected_proposer} holds that slot"
                ),
            )

        digest = block_hash(block).encode()
        valid = []
        for sig in block.signatures:
            key = genesis.public_key(sig.node)
            if key and sig.node not in valid and verify_signature(key, digest, sig.sig):
                valid.append(sig.node)
        if len(valid) < genesis.quorum:
            return ChainReport(
                ok=False,
                blocks=blocks,
                alerts=alerts,
                head=prev,
                broken_at=block.index,
                reason=(
                    f"block {block.index} carries {len(valid)} valid signatures, "
                    f"quorum is {genesis.quorum}"
                ),
            )
        signers_per_block.append(len(valid))
        alerts += block.alert_count
        blocks += 1
        prev = block_hash(block)

    return ChainReport(
        ok=True, blocks=blocks, alerts=alerts, head=prev, signers_per_block=signers_per_block
    )


def verify_alert(
    record_hash: str,
    chain_path: str | Path,
    batches_path: str | Path,
    genesis: Genesis,
) -> AlertReport:
    """Prove one alert was in the batch its block anchors."""
    index = BatchIndex(batches_path)
    located = index.find(record_hash)
    if located is None:
        return AlertReport(
            ok=False,
            record_hash=record_hash,
            reason="digest is not in any committed batch; the alert was never anchored",
        )
    block_index, batch, position = located

    chain = LedgerChain.__new__(LedgerChain)
    chain.path = Path(chain_path)
    block = chain.block_at(block_index)
    if block is None:
        return AlertReport(
            ok=False,
            record_hash=record_hash,
            found=True,
            block_index=block_index,
            reason=f"batch claims block {block_index}, which is not in the chain",
        )

    proof = merkle_proof(batch, position)
    recomputed = merkle_root(batch)
    digest = block_hash(block).encode()
    signers = [
        s.node
        for s in block.signatures
        if genesis.public_key(s.node)
        and verify_signature(genesis.public_key(s.node) or "", digest, s.sig)
    ]

    if not verify_proof(proof, block.merkle_root):
        return AlertReport(
            ok=False,
            record_hash=record_hash,
            found=True,
            block_index=block_index,
            merkle_root=block.merkle_root,
            recomputed_root=recomputed,
            proof_len=len(proof.siblings),
            signers=signers,
            reason="inclusion proof does not reach the block's Merkle root",
        )
    if len(signers) < genesis.quorum:
        return AlertReport(
            ok=False,
            record_hash=record_hash,
            found=True,
            block_index=block_index,
            merkle_root=block.merkle_root,
            recomputed_root=recomputed,
            proof_len=len(proof.siblings),
            signers=signers,
            reason=f"block has {len(signers)} valid signatures, quorum is {genesis.quorum}",
        )

    return AlertReport(
        ok=True,
        record_hash=record_hash,
        found=True,
        block_index=block_index,
        merkle_root=block.merkle_root,
        recomputed_root=recomputed,
        proof_len=len(proof.siblings),
        signers=signers,
    )
