"""Merkle trees over batches of alerts.

An inclusion proof lets an auditor confirm that one specific alert was in a
sealed batch, given only that alert and the block header. They do not need the
other alerts, which matters because the other alerts describe traffic they may
have no right to see.

Leaves and internal nodes are hashed with different prefixes. Without that
separation an attacker can pass an internal node off as a leaf and forge a proof
for data that was never in the tree, which is the standard second-preimage
attack on this structure.
"""

from __future__ import annotations

from hashlib import sha256

from threatx.contracts.ledger import MerkleProof

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_ROOT = "0" * 64


def hash_leaf(record_hash: str) -> bytes:
    return sha256(LEAF_PREFIX + bytes.fromhex(record_hash)).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    return sha256(NODE_PREFIX + left + right).digest()


def _levels(leaves: list[bytes]) -> list[list[bytes]]:
    """Every level of the tree, leaves first."""
    if not leaves:
        return []
    levels = [leaves]
    current = leaves
    while len(current) > 1:
        # An odd node is promoted by pairing it with itself, which keeps the
        # tree complete without inventing a leaf.
        if len(current) % 2:
            current = current + [current[-1]]
        current = [hash_node(current[i], current[i + 1]) for i in range(0, len(current), 2)]
        levels.append(current)
    return levels


def merkle_root(record_hashes: list[str]) -> str:
    if not record_hashes:
        return EMPTY_ROOT
    leaves = [hash_leaf(h) for h in record_hashes]
    return _levels(leaves)[-1][0].hex()


def merkle_proof(record_hashes: list[str], index: int) -> MerkleProof:
    if not 0 <= index < len(record_hashes):
        raise IndexError(f"index {index} outside a batch of {len(record_hashes)}")
    leaves = [hash_leaf(h) for h in record_hashes]
    levels = _levels(leaves)

    siblings: list[str] = []
    directions: list[str] = []
    pos = index
    for level in levels[:-1]:
        padded = level + [level[-1]] if len(level) % 2 else level
        if pos % 2 == 0:
            siblings.append(padded[pos + 1].hex())
            directions.append("R")
        else:
            siblings.append(padded[pos - 1].hex())
            directions.append("L")
        pos //= 2

    return MerkleProof(
        leaf=record_hashes[index],
        siblings=siblings,
        directions=directions,  # type: ignore[arg-type]
        root=levels[-1][0].hex(),
    )


def verify_proof(proof: MerkleProof, expected_root: str | None = None) -> bool:
    """Fold a leaf up through its siblings and check it reaches the root."""
    try:
        node = hash_leaf(proof.leaf)
    except ValueError:
        return False
    if len(proof.siblings) != len(proof.directions):
        return False
    for sibling_hex, direction in zip(proof.siblings, proof.directions, strict=True):
        try:
            sibling = bytes.fromhex(sibling_hex)
        except ValueError:
            return False
        node = hash_node(node, sibling) if direction == "R" else hash_node(sibling, node)
    root = node.hex()
    if root != proof.root:
        return False
    return expected_root is None or root == expected_root
