"""Frozen data contracts.

Nothing downstream may be built until these are settled -- every track touches
only this package, which is what lets the four parallel tracks in the execution
plan proceed without stepping on each other.

Hot path (per packet, ~100k/s): slotted dataclasses -- Observation, FlowRecord.
Cold path (per alert, ~10/s):   pydantic models -- Alert, LedgerBlock, Config.
"""

from threatx.contracts.alert import (
    SCHEMA_VERSION,
    Alert,
    DetectorRef,
    Entity,
    Evidence,
    FiveTuple,
    MitreRef,
    Provenance,
    Window,
)
from threatx.contracts.enums import (
    BaselineState,
    CaptureMode,
    Direction,
    Fidelity,
    LedgerStatus,
    ObservedDirections,
    Proto,
    Severity,
    ThreatClass,
)
from threatx.contracts.features import REGISTRY, FeatureSpec, FeatureVector
from threatx.contracts.flow import DirectionStats, FlowKey, FlowRecord
from threatx.contracts.ledger import IoCCommitment, LedgerBlock, MerkleProof, NodeSignature
from threatx.contracts.observation import IngestStats, Observation

__all__ = [
    "REGISTRY",
    "SCHEMA_VERSION",
    "Alert",
    "BaselineState",
    "CaptureMode",
    "DetectorRef",
    "Direction",
    "DirectionStats",
    "Entity",
    "Evidence",
    "FeatureSpec",
    "FeatureVector",
    "Fidelity",
    "FiveTuple",
    "FlowKey",
    "FlowRecord",
    "IngestStats",
    "IoCCommitment",
    "LedgerBlock",
    "LedgerStatus",
    "MerkleProof",
    "MitreRef",
    "NodeSignature",
    "Observation",
    "ObservedDirections",
    "Proto",
    "Provenance",
    "Severity",
    "ThreatClass",
    "Window",
]
