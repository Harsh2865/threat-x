"""Alert schema v2.0.0 -- brief constraint (e), "standardized alert schema".

Pydantic here (unlike Observation/FlowRecord) because alerts are low-rate,
JSON Schema export is a deliverable, and validation cost is irrelevant at tens
per second.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from threatx.contracts.enums import (
    BaselineState,
    CaptureMode,
    Fidelity,
    LedgerStatus,
    ObservedDirections,
    Severity,
    ThreatClass,
)

SCHEMA_VERSION = "2.0.0"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False)


class Window(_Strict):
    start: datetime
    end: datetime


class FiveTuple(_Strict):
    src_ip: str
    src_port: int | None = None
    dst_ip: str
    dst_port: int | None = None
    protocol: int
    ip_version: Literal[4, 6] = 4


class Entity(_Strict):
    """What the alert is *about*. Correlation and dedupe key off this."""

    type: Literal["host", "flow", "subnet", "domain", "ja3"]
    value: str


class Evidence(_Strict):
    """One supporting feature -- the brief's "supporting evidence feature".

    Uniform across every tier. Tier-1 fills ``contribution`` from SHAP; Tier-0
    rules fill it from normalised threshold exceedance; specialists from their
    own score decomposition. This is what lets rule alerts and model alerts
    render identically in the UI (research-file gap XII.5).
    """

    feature: str
    value: float
    baseline: float | None = None
    unit: str = ""
    contribution: float = Field(ge=-1.0, le=1.0)
    note: str = ""


class DetectorRef(_Strict):
    name: str
    version: str
    tier: int = Field(ge=0, le=3)


class MitreRef(_Strict):
    tactic: str  # e.g. "TA0011"
    technique: str  # e.g. "T1071.001"


class Provenance(_Strict):
    """Chain of custody -- the brief's opening paragraph asks for exactly this.

    ``record_hash`` and ``prev_alert_hash`` are the L1 hash chain (always
    present). The ledger fields are filled asynchronously by the L2 evidence
    ledger; ``PENDING`` is a designed state, not a failure.
    """

    capture_sha256: str | None = None
    policy_hash: str | None = None
    model_registry_root: str | None = None
    prev_alert_hash: str | None = None
    record_hash: str | None = None
    ledger_status: LedgerStatus = LedgerStatus.PENDING
    ledger_block_index: int | None = None
    merkle_root: str | None = None


class Alert(_Strict):
    schema_version: Literal["2.0.0"] = SCHEMA_VERSION
    alert_id: UUID
    detected_at: datetime
    observed_window: Window
    capture_relative_ns: int

    flow_id: str | None = None
    five_tuple: FiveTuple | None = None
    entity: Entity
    vantage: str = ""

    threat_class: ThreatClass
    severity: Severity
    severity_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_calibration: str = "uncalibrated"
    confidence_ceiling_applied: float | None = None

    detector: DetectorRef
    model_bundle: str | None = None
    feature_extractor_version: str

    evidence: list[Evidence] = Field(default_factory=list)
    mitre_attack: MitreRef | None = None

    capture_mode: CaptureMode
    degraded: bool = False
    degraded_reason: str | None = None
    ingest_fidelity: Fidelity
    observed_directions: ObservedDirections | None = None
    baselines_state: BaselineState = BaselineState.READY

    detection_latency_ms: int
    repeat_count: int = 1
    incident_id: str | None = None

    provenance: Provenance = Field(default_factory=Provenance)

    def suppression_key(self) -> tuple[str, str, str]:
        """Dedupe key: (entity, class, capture_mode). Repeats increment
        ``repeat_count`` rather than emitting a new alert."""
        return (self.entity.value, self.threat_class.value, self.capture_mode.value)
