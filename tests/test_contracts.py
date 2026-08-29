"""Phase 0: the contracts every track depends on.

If these are wrong, four parallel tracks build against the wrong shape and the
integration day fails. Hence: freeze first, test the freeze.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from threatx import CONTRACTS_VERSION
from threatx.contracts import (
    SCHEMA_VERSION,
    Alert,
    CaptureMode,
    DetectorRef,
    Entity,
    Evidence,
    Fidelity,
    FiveTuple,
    LedgerBlock,
    NodeSignature,
    Observation,
    Severity,
    ThreatClass,
    Window,
)
from threatx.contracts.flow import field_fingerprint as flow_fp
from threatx.contracts.observation import field_fingerprint as obs_fp
from threatx.util.canonical import canonical_hash, canonical_json


def make_alert(**kw) -> Alert:
    base = dict(
        alert_id=uuid4(),
        detected_at=datetime.now(UTC),
        observed_window=Window(start=datetime.now(UTC), end=datetime.now(UTC)),
        capture_relative_ns=412_903_000_000,
        flow_id="f7c1a9d38b2e4a60",
        five_tuple=FiveTuple(
            src_ip="10.4.19.32", src_port=51422, dst_ip="185.203.116.44", dst_port=443, protocol=6
        ),
        entity=Entity(type="host", value="10.4.19.32"),
        threat_class=ThreatClass.C2_BEACONING,
        severity=Severity.HIGH,
        severity_score=0.78,
        confidence=0.87,
        detector=DetectorRef(name="beacon_periodicity", version="0.4.1", tier=1),
        feature_extractor_version="0.1.0",
        evidence=[
            Evidence(feature="iat_cv", value=0.061, baseline=0.94, contribution=0.41, unit="ratio")
        ],
        capture_mode=CaptureMode.EGRESS_ONLY,
        degraded=True,
        degraded_reason="no reverse channel",
        ingest_fidelity=Fidelity.FULL_PACKET,
        detection_latency_ms=1840,
    )
    base.update(kw)
    return Alert(**base)


def test_alert_round_trips():
    alert = make_alert()
    again = Alert.model_validate(json.loads(alert.model_dump_json()))
    assert again == alert
    assert again.schema_version == SCHEMA_VERSION == "2.0.0"


def test_alert_rejects_unknown_fields():
    """A typo in a producer must fail loudly, not vanish into the void."""
    with pytest.raises(ValidationError):
        make_alert(threat_clas=ThreatClass.BENIGN)


def test_confidence_and_contribution_are_bounded():
    with pytest.raises(ValidationError):
        make_alert(confidence=1.4)
    with pytest.raises(ValidationError):
        make_alert(evidence=[Evidence(feature="x", value=1.0, contribution=3.0)])


def test_alert_carries_every_field_the_brief_names():
    """Constraint (e): timestamp, flow identifier, threat class, confidence
    score, and supporting evidence feature."""
    alert = make_alert()
    assert alert.detected_at is not None
    assert alert.flow_id
    assert alert.threat_class
    assert 0.0 <= alert.confidence <= 1.0
    assert alert.evidence and alert.evidence[0].feature


def test_suppression_key_is_entity_class_mode():
    a = make_alert()
    assert a.suppression_key() == ("10.4.19.32", "c2_beaconing", "egress_only")


def test_observation_is_slotted_for_the_hot_path():
    """Per-packet allocation cost is a throughput requirement, not a style
    preference: a __dict__ per Observation would cost us the pps target."""
    o = Observation(ts_ns=0, wall_ns=0, src_ip="1.1.1.1", dst_ip="2.2.2.2", proto=6, ip_version=4)
    assert not hasattr(o, "__dict__")
    with pytest.raises(AttributeError):
        o.undeclared_field = 1


def test_observation_to_dict_never_leaks_payload_bytes():
    """Serialising an Observation must not put payload into a log line."""
    o = Observation(
        ts_ns=0,
        wall_ns=0,
        src_ip="1.1.1.1",
        dst_ip="2.2.2.2",
        proto=17,
        ip_version=4,
        payload_slice=b"SECRETVALUE",
        payload_kind="dns",
    )
    assert b"SECRETVALUE" not in json.dumps(o.to_dict()).encode()
    assert "11 bytes" in o.to_dict()["payload_slice"]


def test_fidelity_ordering_gates_detectors():
    assert Fidelity.FULL_PACKET.satisfies(Fidelity.SAMPLED_1_IN_N)
    assert not Fidelity.FLOW_RECORD.satisfies(Fidelity.FULL_PACKET)
    assert Fidelity.SAMPLED_1_IN_N.satisfies(Fidelity.FLOW_RECORD)


def test_taxonomy_covers_all_six_families_in_the_brief():
    classes = {c.value for c in ThreatClass}
    assert any(c.startswith("ddos_") for c in classes)  # (a)
    assert "c2_beaconing" in classes  # (b)
    assert {"dga_domain", "dns_tunneling"} <= classes  # (c)
    assert "encrypted_c2" in classes  # (d)
    assert any(c.startswith("recon_") for c in classes)  # (e)
    assert "data_exfiltration" in classes  # (f)


def test_ledger_block_round_trips():
    block = LedgerBlock(
        index=412,
        chain_id="threat-x-testnet",
        prev_block_hash="00" * 32,
        merkle_root="9c" * 32,
        alert_count=37,
        window=Window(start=datetime.now(UTC), end=datetime.now(UTC)),
        producer="enclave-node-01",
        created_at=datetime.now(UTC),
        signatures=[NodeSignature(node="enclave-node-01", sig="ed25519:ab")],
    )
    assert LedgerBlock.model_validate_json(block.model_dump_json()) == block


def test_canonical_json_is_key_order_independent():
    """Two nodes must hash the same alert to the same bytes, or the chain is
    theatre."""
    a = {"b": 1, "a": {"y": 2, "x": [1, 2, 3]}}
    b = {"a": {"x": [1, 2, 3], "y": 2}, "b": 1}
    assert canonical_json(a) == canonical_json(b)
    assert canonical_hash(a) == canonical_hash(b)


def test_canonical_json_rejects_non_finite_floats():
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})


def test_field_fingerprints_are_stable_and_versioned():
    """CI diffs these files; a change without a CONTRACTS_VERSION bump fails."""
    assert CONTRACTS_VERSION == "1.0.0"
    assert "ts_ns" in obs_fp()
    assert "payload_slice" in obs_fp()
    assert set(flow_fp()) == {"FlowKey", "DirectionStats", "FlowRecord"}
