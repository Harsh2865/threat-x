"""Proof-of-authority consensus across enclave peers.

Deliberately small. The authority set is fixed at genesis, the proposer for each
height is round-robin, and a block commits once a quorum of authorities has
signed it. There is no mining, no token and no leader election, because none of
those solve a problem a monitoring enclave has: the participants are known in
advance, and the only question is whether they agreed on what was recorded.

Proposals carry the alert *digests*, not the alerts. A digest is one-way, so a
peer can independently recompute the Merkle root and check it against the header
without ever seeing traffic it has no right to see. Peers that only checked the
header would be rubber-stamping.

What this is not: Byzantine fault tolerant. With round-robin proposers and no
view change, a silent proposer stalls its own slot until the next height. That
is an acceptable trade for a three-node forensic ledger and it is stated here
rather than implied otherwise.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from threatx.contracts.ledger import LedgerBlock, NodeSignature
from threatx.ledger.block import GENESIS_HASH, LedgerChain, block_hash, seal
from threatx.ledger.keys import Genesis, NodeKey, verify_signature
from threatx.ledger.merkle import merkle_root


@dataclass
class BlockProposal:
    """A sealed header plus the digests needed to verify its root."""

    block: LedgerBlock
    record_hashes: list[str]


@dataclass
class EndorsementResult:
    accepted: bool
    signature: str | None = None
    reason: str = ""


@dataclass
class NodeStats:
    proposed: int = 0
    endorsed: int = 0
    rejected: int = 0
    committed: int = 0
    rejections: list[str] = field(default_factory=list)


class LedgerNode:
    def __init__(
        self,
        genesis: Genesis,
        key: NodeKey,
        chain_path: str | Path,
    ) -> None:
        if genesis.public_key(key.node_id) is None:
            raise ValueError(f"{key.node_id} is not in the authority set for {genesis.chain_id}")
        self.genesis = genesis
        self.key = key
        self.chain = LedgerChain(chain_path)
        self.stats = NodeStats()

    @property
    def node_id(self) -> str:
        return self.key.node_id

    def is_proposer(self, index: int) -> bool:
        return self.genesis.proposer_for(index) == self.node_id

    # -- proposing ----------------------------------------------------------

    def propose(
        self,
        record_hashes: list[str],
        *,
        window_start: datetime | None = None,
        window_end: datetime | None = None,
        model_registry_root: str | None = None,
        capture_sha256: str | None = None,
        policy_hash: str | None = None,
    ) -> BlockProposal:
        index = self.chain.height
        block = seal(
            index=index,
            chain_id=self.genesis.chain_id,
            prev_block_hash=self.chain.head,
            record_hashes=record_hashes,
            producer=self.node_id,
            window_start=window_start,
            window_end=window_end,
            model_registry_root=model_registry_root,
            capture_sha256=capture_sha256,
            policy_hash=policy_hash,
        )
        block.signatures.append(
            NodeSignature(node=self.node_id, sig=self.key.sign(block_hash(block).encode()))
        )
        self.stats.proposed += 1
        return BlockProposal(block=block, record_hashes=record_hashes)

    # -- endorsing ----------------------------------------------------------

    def endorse(self, proposal: BlockProposal) -> EndorsementResult:
        block = proposal.block
        reason = self._reject_reason(proposal)
        if reason:
            self.stats.rejected += 1
            self.stats.rejections.append(reason)
            return EndorsementResult(accepted=False, reason=reason)
        self.stats.endorsed += 1
        return EndorsementResult(accepted=True, signature=self.key.sign(block_hash(block).encode()))

    def _reject_reason(self, proposal: BlockProposal) -> str:
        block = proposal.block
        if block.chain_id != self.genesis.chain_id:
            return f"wrong chain: {block.chain_id}"
        if block.index != self.chain.height:
            return f"height {block.index} does not follow our head at {self.chain.height}"
        if block.prev_block_hash != self.chain.head:
            return f"prev hash {block.prev_block_hash[:12]} does not match our head"
        expected = self.genesis.proposer_for(block.index)
        if block.producer != expected:
            return f"{block.producer} is not the proposer for height {block.index}, {expected} is"
        if block.alert_count != len(proposal.record_hashes):
            return (
                f"header claims {block.alert_count} alerts, "
                f"proposal carries {len(proposal.record_hashes)}"
            )
        if merkle_root(proposal.record_hashes) != block.merkle_root:
            return "merkle root does not match the digests supplied"

        producer_key = self.genesis.public_key(block.producer)
        digest = block_hash(block).encode()
        own = [s for s in block.signatures if s.node == block.producer]
        if not own or not verify_signature(producer_key or "", digest, own[0].sig):
            return f"missing or invalid signature from proposer {block.producer}"
        return ""

    # -- committing ---------------------------------------------------------

    def valid_signatures(self, block: LedgerBlock) -> list[str]:
        digest = block_hash(block).encode()
        signers = []
        for sig in block.signatures:
            key = self.genesis.public_key(sig.node)
            if key and sig.node not in signers and verify_signature(key, digest, sig.sig):
                signers.append(sig.node)
        return signers

    def commit(self, block: LedgerBlock) -> bool:
        """Append once a quorum of authorities has signed."""
        if len(self.valid_signatures(block)) < self.genesis.quorum:
            return False
        if block.index != self.chain.height or block.prev_block_hash != self.chain.head:
            return False
        self.chain.append(block)
        self.stats.committed += 1
        return True


class LedgerCluster:
    """Runs a round of consensus across a set of nodes.

    In-process here. The peers exchange only headers and digests, so the same
    exchange works over a socket without changing what is sent -- which is the
    point of keeping the transport out of the consensus logic.
    """

    def __init__(self, nodes: list[LedgerNode]) -> None:
        if not nodes:
            raise ValueError("a cluster needs at least one node")
        self.nodes = nodes
        self.genesis = nodes[0].genesis
        self.forks_avoided = 0

    def node(self, node_id: str) -> LedgerNode:
        for n in self.nodes:
            if n.node_id == node_id:
                return n
        raise KeyError(node_id)

    def height(self) -> int:
        return min(n.chain.height for n in self.nodes)

    def round(self, record_hashes: list[str], **meta) -> LedgerBlock | None:
        """One block: propose, collect endorsements, commit if quorum is reached."""
        index = self.height()
        proposer = self.node(self.genesis.proposer_for(index))
        proposal = proposer.propose(record_hashes, **meta)

        for peer in self.nodes:
            if peer.node_id == proposer.node_id:
                continue
            result = peer.endorse(proposal)
            if result.accepted and result.signature:
                proposal.block.signatures.append(
                    NodeSignature(node=peer.node_id, sig=result.signature)
                )

        if len(proposer.valid_signatures(proposal.block)) < self.genesis.quorum:
            self.forks_avoided += 1
            return None

        for peer in self.nodes:
            peer.commit(proposal.block)
        return proposal.block


def build_cluster(genesis: Genesis, keys: list[NodeKey], chain_dir: str | Path) -> LedgerCluster:
    directory = Path(chain_dir)
    return LedgerCluster(
        [LedgerNode(genesis, key, directory / f"{key.node_id}.chain.jsonl") for key in keys]
    )


def new_cluster(
    chain_id: str, node_ids: list[str], chain_dir: str | Path, quorum: int | None = None
) -> tuple[Genesis, list[NodeKey], LedgerCluster]:
    """Fresh keys, genesis and cluster. Convenience for tests and the demo."""
    keys = [NodeKey.generate(nid) for nid in node_ids]
    genesis = Genesis(
        chain_id=chain_id,
        authorities={k.node_id: k.public_key_hex() for k in keys},
        quorum=quorum if quorum is not None else len(keys) // 2 + 1,
    )
    return genesis, keys, build_cluster(genesis, keys, chain_dir)


#: Written into a ledger directory while a run is committing to it. A chain is
#: a single sequence and cannot have two authors: two runs against one directory
#: interleave their heights and the result fails verification, which is the one
#: claim this whole component exists to support. Measured on a ledger that had
#: been written by two overlapping runs -- 348 discontinuities, heights reading
#: 601, 594, 602, 595. Nothing warned; it simply stopped verifying.
LOCK_NAME = ".writer.lock"


class LedgerBusy(RuntimeError):
    """Another run is already committing to this ledger."""


def _claim(directory: Path) -> None:
    """Take the single-writer lock, or explain who has it."""
    import os

    lock = directory / LOCK_NAME
    if lock.exists():
        try:
            holder = lock.read_text(encoding="utf-8").strip()
        except OSError:
            holder = "unknown"
        pid = holder.split()[0] if holder else ""
        # A lock left by a run that has since died must not block the next one.
        if pid.isdigit() and not _alive(int(pid)):
            lock.unlink(missing_ok=True)
        else:
            raise LedgerBusy(
                f"{directory} is already being committed to by process {pid or holder}. "
                "Two runs writing one chain interleave their block heights and the "
                "result stops verifying. Stop that run, or give this one its own "
                "--ledger-dir."
            )
    lock.write_text(str(os.getpid()), encoding="utf-8")


def _alive(pid: int) -> bool:
    """Whether a process id is still running, without signalling it."""
    import os

    if pid == os.getpid():
        return True
    try:
        if os.name == "nt":
            import subprocess

            out = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
            return str(pid) in out
        os.kill(pid, 0)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return True


def release_ledger(ledger_dir: str | Path) -> None:
    """Give the lock up. Safe to call when it was never held."""
    (Path(ledger_dir) / LOCK_NAME).unlink(missing_ok=True)


def load_cluster(
    keys_dir: str | Path, genesis_path: str | Path, ledger_dir: str | Path
) -> LedgerCluster:
    """Build a cluster from keys on disk.

    In deployment each authority runs its own process and holds only its own
    key. Running all three here is a demo convenience, not the architecture.
    Every node commits the same blocks, so the chains end up byte-identical;
    the first authority's copy is kept at the well-known chain.jsonl so
    verification has an obvious target.
    """
    genesis = Genesis.read(genesis_path)
    directory = Path(ledger_dir)
    directory.mkdir(parents=True, exist_ok=True)
    _claim(directory)
    nodes = []
    for position, node_id in enumerate(genesis.order):
        key = NodeKey.load(Path(keys_dir) / f"{node_id}.key.json", node_id)
        name = "chain.jsonl" if position == 0 else f"{node_id}.chain.jsonl"
        nodes.append(LedgerNode(genesis, key, directory / name))
    return LedgerCluster(nodes)


def utcnow() -> datetime:
    return datetime.now(UTC)


__all__ = [
    "BlockProposal",
    "EndorsementResult",
    "GENESIS_HASH",
    "LedgerCluster",
    "LedgerNode",
    "NodeStats",
    "build_cluster",
    "load_cluster",
    "new_cluster",
]
