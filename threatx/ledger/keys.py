"""Ed25519 identities for ledger nodes.

Each enclave signs the blocks it produces and countersigns the blocks its peers
produce. That is what makes the chain multi-party rather than a log one operator
could rewrite: a single node cannot move history on its own, because a block
without a quorum of signatures is not a block.

Private keys never leave the node that generated them, and never enter the repo.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

SIG_PREFIX = "ed25519:"


class NodeKey:
    """A node's signing identity."""

    def __init__(self, private: Ed25519PrivateKey, node_id: str) -> None:
        self._private = private
        self.node_id = node_id

    @classmethod
    def generate(cls, node_id: str) -> NodeKey:
        return cls(Ed25519PrivateKey.generate(), node_id)

    @classmethod
    def load(cls, path: str | Path, node_id: str | None = None) -> NodeKey:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data["private_key"]))
        return cls(private, node_id or data["node_id"])

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            json.dumps(
                {
                    "node_id": self.node_id,
                    "private_key": self._private.private_bytes(
                        Encoding.Raw, PrivateFormat.Raw, NoEncryption()
                    ).hex(),
                    "public_key": self.public_key_hex(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        # Best effort on Windows, which has no real POSIX mode bits.
        with contextlib.suppress(OSError):
            os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
        return p

    def public_key_hex(self) -> str:
        return self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def sign(self, payload: bytes) -> str:
        return SIG_PREFIX + self._private.sign(payload).hex()


def verify_signature(public_key_hex: str, payload: bytes, signature: str) -> bool:
    if not signature.startswith(SIG_PREFIX):
        return False
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        public.verify(bytes.fromhex(signature[len(SIG_PREFIX) :]), payload)
        return True
    except (InvalidSignature, ValueError):
        return False


class Genesis:
    """The authority set, pinned before the first block.

    Membership is fixed at genesis rather than negotiated, which is the whole
    point of a permissioned chain: the parties are known, and the question the
    ledger answers is whether they agreed, not who they are.
    """

    def __init__(self, chain_id: str, authorities: dict[str, str], quorum: int) -> None:
        if not authorities:
            raise ValueError("a chain needs at least one authority")
        if not 1 <= quorum <= len(authorities):
            raise ValueError(f"quorum {quorum} impossible with {len(authorities)} authorities")
        self.chain_id = chain_id
        self.authorities = dict(authorities)
        self.quorum = quorum

    @property
    def order(self) -> list[str]:
        """Round-robin proposer order. Sorted so every node computes the same one."""
        return sorted(self.authorities)

    def proposer_for(self, block_index: int) -> str:
        return self.order[block_index % len(self.order)]

    def public_key(self, node_id: str) -> str | None:
        return self.authorities.get(node_id)

    def to_dict(self) -> dict:
        return {
            "chain_id": self.chain_id,
            "quorum": self.quorum,
            "authorities": self.authorities,
        }

    def write(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return p

    @classmethod
    def read(cls, path: str | Path) -> Genesis:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data["chain_id"], data["authorities"], data["quorum"])
