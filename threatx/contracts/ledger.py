"""Evidence Ledger contracts -- frozen in Phase 0, implemented in Phase 5.

Defined now so the alert sink can carry ledger provenance from day one and the
ledger track can build in parallel without touching anyone else's code.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from threatx.contracts.alert import Window
from threatx.contracts.enums import ThreatClass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NodeSignature(_Strict):
    node: str
    sig: str  # "ed25519:<hex>"


class MerkleProof(_Strict):
    """Inclusion proof for one alert in one block.

    Leaves are sha256(0x00 || record_hash); internal nodes are
    sha256(0x01 || left || right). The domain-separation prefixes block
    second-preimage attacks; an odd node is duplicated at each level.
    """

    leaf: str
    siblings: list[str] = Field(default_factory=list)
    directions: list[Literal["L", "R"]] = Field(default_factory=list)
    root: str


class LedgerBlock(_Strict):
    """One sealed batch of alerts.

    ``model_registry_root`` and ``policy_hash`` are what make this more than a
    log: the chain proves *which model and which thresholds* produced the
    verdicts inside. Swap the model silently after the fact and verification
    fails.
    """

    index: int
    chain_id: str
    prev_block_hash: str
    merkle_root: str
    alert_count: int
    window: Window
    producer: str
    model_registry_root: str | None = None
    capture_sha256: str | None = None
    policy_hash: str | None = None
    created_at: datetime
    signatures: list[NodeSignature] = Field(default_factory=list)


class IoCCommitment(_Strict):
    """Privacy-preserving indicator for cross-enclave sharing.

    ``commitment`` is HMAC-SHA256(site_key, "<kind>:<value>"). Two enclaves that
    independently observe the same C2 address produce the same commitment and
    can corroborate each other, while an outside reader learns nothing about
    either network. Raw IPs and qnames never reach the shared chain.
    """

    commitment: str
    kind: Literal["ipv4", "ipv6", "domain", "ja3", "ja4"]
    threat_class: ThreatClass
    first_seen_hour: datetime
    last_seen_hour: datetime
    confidence_bucket: Literal["low", "medium", "high"]
    observation_count: int
    site: str  # pseudonymous site id, never a location
