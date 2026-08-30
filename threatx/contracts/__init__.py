"""Frozen data contracts shared by every part of the pipeline.

Slotted dataclasses on the hot path (Observation, FlowRecord), pydantic on the
cold path (Alert, LedgerBlock, Config) where validation cost doesn't matter and
JSON Schema export does.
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
