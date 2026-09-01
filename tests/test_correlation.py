"""Tier-2 anomaly detection and Tier-3 incident correlation."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from threatx.contracts.alert import Alert, DetectorRef, Entity, Evidence, Window
from threatx.contracts.enums import CaptureMode, Fidelity, Severity, ThreatClass
from threatx.detect.engine import load_thresholds
from threatx.detect.tier2_anomaly import ANOMALY_FEATURES, AnomalyDetector, ScoreWindow, to_vector
from threatx.features.extractor import FeatureRow
from threatx.fusion.incidents import KILL_CHAIN_STAGE, IncidentCorrelator

NS = 1_000_000_000
THRESHOLDS = load_thresholds("config/thresholds.yaml")


def row(ts_s: float = 0.0, src: str = "10.4.19.20", **values) -> FeatureRow:
    base = dict.fromkeys(ANOMALY_FEATURES, 0.0)
    base.update(values)
    return FeatureRow(
        flow_id="f",
        ts_ns=int(ts_s * NS),
        src_ip=src,
        dst_ip="93.184.216.34",
        dst_port=443,
        protocol=6,
        capture_mode=CaptureMode.BIDIRECTIONAL,
        fidelity=Fidelity.FULL_PACKET,
        values=base,
    )


def alert(
    threat_class: ThreatClass,
    entity: str = "10.4.19.32",
    *,
    at: datetime | None = None,
    score: float = 0.6,
    severity: Severity = Severity.MEDIUM,
) -> Alert:
    now = at or datetime.now(UTC)
    return Alert(
        alert_id=uuid4(),
        detected_at=now,
        observed_window=Window(start=now, end=now),
        capture_relative_ns=1,
        entity=Entity(type="host", value=entity),
        threat_class=threat_class,
        severity=severity,
        severity_score=score,
        confidence=0.9,
        detector=DetectorRef(name="t", version="1", tier=1),
        feature_extractor_version="0.1.0",
        capture_mode=CaptureMode.BIDIRECTIONAL,
        ingest_fidelity=Fidelity.FULL_PACKET,
        detection_latency_ms=100,
        evidence=[Evidence(feature="x", value=1.0, contribution=1.0)],
    )


# -- anomaly tier -----------------------------------------------------------


def test_score_window_tracks_a_percentile():
    w = ScoreWindow(size=1000)
    for i in range(1000):
        w.add(i / 1000)
    assert 0.98 <= w.quantile(0.99) <= 1.0
    assert 0.48 <= w.quantile(0.5) <= 0.52


def test_vector_uses_the_curated_subset_and_log_scales_counts():
    v = to_vector(row(bytes_total=1_000_000, iat_cv_fwd=0.5))
    assert set(v) == set(ANOMALY_FEATURES)
    assert v["bytes_total"] < 20, "heavy-tailed counts should be compressed"
    assert v["iat_cv_fwd"] == 0.5, "bounded ratios should pass through"


def test_unavailable_features_are_not_treated_as_anomalies():
    r = row(bytes_ratio_out_in=0.0)
    r.unavailable.add("src_bytes_out_60s")
    r.values["src_bytes_out_60s"] = 99999.0
    assert to_vector(r)["src_bytes_out_60s"] == 0.0


def test_warmup_is_floored_at_the_model_window():
    """Half-Space Trees score everything 0 until their first window fills, so a
    shorter warm-up gives a detector that is blind rather than cautious."""
    thresholds = {
        **THRESHOLDS,
        "anomaly_unclassified": {
            **THRESHOLDS["anomaly_unclassified"],
            "window_size": 500,
            "warmup_samples": 10,
        },
    }
    assert AnomalyDetector(thresholds).warmup >= 1000


def test_detector_says_nothing_until_it_has_a_baseline():
    """An opinion formed from ten flows is not a baseline."""
    detector = AnomalyDetector(THRESHOLDS)
    rng = random.Random(1)
    for i in range(50):
        hit = detector.observe(row(ts_s=i, bytes_total=rng.uniform(100, 500)))
        assert hit is None
    assert not detector.ready


def test_a_warm_detector_scores_and_can_emit():
    """End to end through the real model, with the shipped thresholds.

    Kept deliberately loose: pinning an assertion to a particular Half-Space
    Trees score would be testing river's internals rather than this tier.
    """
    thresholds = {
        **THRESHOLDS,
        "anomaly_unclassified": {
            **THRESHOLDS["anomaly_unclassified"],
            "window_size": 50,
            "warmup_samples": 200,
        },
    }
    detector = AnomalyDetector(thresholds)
    rng = random.Random(2)
    for i in range(400):
        detector.observe(
            row(
                ts_s=i * 0.1,
                bytes_total=rng.uniform(400, 600),
                packets=rng.uniform(4, 8),
                duration_s=rng.uniform(0.1, 0.4),
            )
        )
    assert detector.ready
    assert detector.stats()["population"] == 400
    # Whatever it decides, an emitted hit must be well formed and must not
    # claim a class it has no basis for.
    hit = detector.observe(row(ts_s=100, bytes_total=5e8, packets=90000, duration_s=900))
    if hit is not None:
        assert hit.threat_class is ThreatClass.ANOMALY_UNCLASSIFIED
        assert "no class is claimed" in hit.evidence[0].note
        assert hit.confidence <= THRESHOLDS["anomaly_unclassified"]["max_confidence"]


def test_detector_does_not_learn_from_flagged_traffic():
    """An attack that runs for ten minutes must not teach the model that it is
    normal, which is what learning from everything would do."""
    detector = AnomalyDetector(THRESHOLDS)
    for i in range(100):
        detector.observe(row(ts_s=i, bytes_total=1e9), flagged=True)
    assert detector.learned == 0
    assert detector.seen == 100


def test_flagged_rows_never_produce_an_anomaly_alert():
    """Another tier already named it, so an unnamed duplicate adds nothing."""
    thresholds = {
        **THRESHOLDS,
        "anomaly_unclassified": {
            **THRESHOLDS["anomaly_unclassified"],
            "window_size": 10,
            "warmup_samples": 20,
        },
    }
    detector = AnomalyDetector(thresholds)
    for i in range(50):
        detector.observe(row(ts_s=i, bytes_total=500))
    assert detector.observe(row(ts_s=100, bytes_total=1e9), flagged=True) is None


def test_the_hourly_budget_caps_emissions():
    """A percentile flags a fixed fraction of traffic, so without a budget the
    alert count measures volume rather than strangeness.

    Exercised directly: a detector tuned to alert on everything would spend its
    budget during its own warm-up, which tests the wrong thing.
    """
    detector = AnomalyDetector(THRESHOLDS)
    detector.budget_per_hour = 3
    # The budget has two halves; this test is about the hourly one, so the
    # volume half is given enough observed flows not to be the binding
    # constraint.
    detector.seen = 100_000
    admitted = [detector._within_budget(i * NS, 0.9) for i in range(40)]
    assert sum(admitted) == 3


def test_the_budget_refills_in_the_next_hour():
    detector = AnomalyDetector(THRESHOLDS)
    detector.budget_per_hour = 2
    detector.seen = 100_000
    first = [detector._within_budget(i * NS, 0.9) for i in range(6)]
    later = [detector._within_budget((7200 + i) * NS, 0.9) for i in range(6)]
    assert sum(first) == 2
    assert sum(later) == 2


def test_the_budget_is_a_cap_not_a_displacement():
    """An emitted alert has already been written and hash-chained, so replacing
    a weaker one would just be a second alert wearing the first one's budget."""
    detector = AnomalyDetector(THRESHOLDS)
    detector.budget_per_hour = 1
    detector.seen = 100_000
    assert detector._within_budget(0, 0.10) is True
    assert detector._within_budget(NS, 0.99) is False


# -- incident correlation ---------------------------------------------------


def test_alerts_from_one_host_become_one_incident():
    corr = IncidentCorrelator()
    for cls in (ThreatClass.RECON_VERTICAL_SCAN, ThreatClass.C2_BEACONING):
        corr.add(alert(cls), 0)
    assert len(corr) == 1
    assert len(corr.open_incidents()[0].alert_ids) == 2


def test_different_hosts_stay_separate():
    corr = IncidentCorrelator()
    corr.add(alert(ThreatClass.C2_BEACONING, "10.4.19.32"), 0)
    corr.add(alert(ThreatClass.C2_BEACONING, "10.4.19.33"), 0)
    assert len(corr) == 2


def test_recon_then_c2_then_exfiltration_is_multi_stage():
    """The sequence is the finding. Any one of these alone is ordinary noise."""
    corr = IncidentCorrelator()
    base = datetime.now(UTC)
    for offset, cls in (
        (0, ThreatClass.RECON_HORIZONTAL_SCAN),
        (120, ThreatClass.C2_BEACONING),
        (300, ThreatClass.DATA_EXFILTRATION),
    ):
        corr.add(alert(cls, at=base + timedelta(seconds=offset)), offset * NS)
    incident = corr.open_incidents()[0]
    assert incident.is_multi_stage
    assert incident.stages == [1, 3, 4]
    assert incident.to_dict()["tactics"] == ["TA0043", "TA0011", "TA0010"]


def test_repeated_recon_alone_is_not_multi_stage():
    """Three scans from one host is noisy scanning, not an intrusion."""
    corr = IncidentCorrelator()
    for cls in (
        ThreatClass.RECON_VERTICAL_SCAN,
        ThreatClass.RECON_HORIZONTAL_SCAN,
        ThreatClass.RECON_SLOW_SCAN,
    ):
        corr.add(alert(cls), 0)
    assert not corr.open_incidents()[0].is_multi_stage
    assert corr.multi_stage() == []


def test_summary_reads_in_kill_chain_order():
    corr = IncidentCorrelator()
    base = datetime.now(UTC)
    corr.add(alert(ThreatClass.DATA_EXFILTRATION, at=base + timedelta(seconds=300)), 300 * NS)
    corr.add(alert(ThreatClass.RECON_HORIZONTAL_SCAN, at=base), 0)
    summary = corr.open_incidents()[0].summary()
    assert summary.index("swept") < summary.index("moved an unusual volume")
    assert "10.4.19.32" in summary


def test_incident_keeps_the_highest_severity_of_its_parts():
    corr = IncidentCorrelator()
    corr.add(alert(ThreatClass.RECON_SLOW_SCAN, score=0.4, severity=Severity.LOW), 0)
    corr.add(alert(ThreatClass.DATA_EXFILTRATION, score=0.9, severity=Severity.CRITICAL), 0)
    incident = corr.open_incidents()[0]
    assert incident.severity is Severity.CRITICAL
    assert incident.severity_score == 0.9


def test_an_incident_expires_after_its_window():
    corr = IncidentCorrelator(window_s=60)
    first = corr.add(alert(ThreatClass.C2_BEACONING), 0)
    later = corr.add(alert(ThreatClass.C2_BEACONING), 120 * NS)
    assert first.incident_id != later.incident_id
    assert corr.closed == 1


def test_incidents_carry_their_component_record_hashes():
    """So an incident's composition can be proved on the ledger, not just its
    parts individually."""
    corr = IncidentCorrelator()
    a = alert(ThreatClass.C2_BEACONING)
    a.provenance.record_hash = "ab" * 32
    incident = corr.add(a, 0)
    assert incident.record_hashes == ["ab" * 32]


def test_correlators_do_not_share_state():
    """As a class attribute the window map was shared by every instance, so one
    site's incidents would leak into another's."""
    a, b = IncidentCorrelator(), IncidentCorrelator()
    a.add(alert(ThreatClass.C2_BEACONING), 0)
    assert len(a) == 1
    assert len(b) == 0


def test_ddos_classes_are_not_part_of_an_intrusion_chain():
    """A flood victim is not walking a kill chain, and treating it as one would
    escalate every DDoS to CRITICAL."""
    for cls in (
        ThreatClass.DDOS_SYN_FLOOD,
        ThreatClass.DDOS_UDP_AMPLIFICATION,
        ThreatClass.DDOS_SLOW_HTTP,
    ):
        assert cls not in KILL_CHAIN_STAGE


def test_correlator_state_is_bounded():
    corr = IncidentCorrelator(capacity=25)
    for i in range(200):
        corr.add(alert(ThreatClass.C2_BEACONING, f"10.4.{i // 250}.{i % 250}"), 0)
    assert len(corr) <= 25
    assert corr.closed > 0


@pytest.mark.parametrize(
    "cls,stage",
    [
        (ThreatClass.RECON_VERTICAL_SCAN, 1),
        (ThreatClass.DGA_DOMAIN, 2),
        (ThreatClass.ENCRYPTED_C2, 3),
        (ThreatClass.DATA_EXFILTRATION, 4),
    ],
)
def test_kill_chain_ordering_matches_the_attack_lifecycle(cls, stage):
    assert KILL_CHAIN_STAGE[cls] == stage


def test_closed_incidents_are_still_reported():
    """An incident that ends is the one worth keeping, so eviction must not be
    the same thing as deletion."""
    correlator = IncidentCorrelator(window_s=60.0)
    correlator.add(alert(ThreatClass.RECON_VERTICAL_SCAN, "10.0.0.5"), 0)
    correlator.add(alert(ThreatClass.C2_BEACONING, "10.0.0.5"), 3600 * NS)
    assert len(correlator.open_incidents()) == 1
    assert len(correlator.all_incidents()) == 2
    assert correlator.closed == 1


def test_capacity_eviction_retires_the_oldest_not_the_newest():
    correlator = IncidentCorrelator(window_s=3600.0, capacity=2)
    for i in range(4):
        correlator.add(alert(ThreatClass.RECON_VERTICAL_SCAN, f"10.0.0.{i}"), i * NS)
    assert [i.entity for i in correlator.open_incidents()] == ["10.0.0.2", "10.0.0.3"]
    assert [i.entity for i in correlator.all_incidents()][:2] == ["10.0.0.0", "10.0.0.1"]


def test_retention_bound_is_reported_not_silent():
    correlator = IncidentCorrelator(window_s=3600.0, capacity=1, retain_closed=2)
    for i in range(6):
        correlator.add(alert(ThreatClass.RECON_VERTICAL_SCAN, f"10.0.0.{i}"), i * NS)
    assert len(correlator.all_incidents()) == 3
    assert correlator.dropped == 3


def test_flood_alerts_are_keyed_on_the_victim_not_the_spoofed_source():
    """A spoofed flood has a fresh source per packet. Keying on the source makes
    every packet its own entity, which suppression can never collapse."""
    from threatx.detect.engine import alert_entity

    victim = FeatureRow(
        flow_id="f",
        ts_ns=0,
        src_ip="203.0.113.9",
        dst_ip="10.4.20.80",
        dst_port=80,
        protocol=6,
        capture_mode=CaptureMode.BIDIRECTIONAL,
        fidelity=Fidelity.FULL_PACKET,
        values={},
    )
    assert alert_entity(ThreatClass.DDOS_SYN_FLOOD, victim) == "10.4.20.80"
    assert alert_entity(ThreatClass.DDOS_UDP_AMPLIFICATION, victim) == "10.4.20.80"
    assert alert_entity(ThreatClass.DDOS_SLOW_HTTP, victim) == "10.4.20.80"
    # Source-oriented classes still name the actor.
    assert alert_entity(ThreatClass.DATA_EXFILTRATION, victim) == "203.0.113.9"
    assert alert_entity(ThreatClass.C2_BEACONING, victim) == "203.0.113.9"
    assert alert_entity(ThreatClass.RECON_HORIZONTAL_SCAN, victim) == "203.0.113.9"


def test_suppression_collapses_a_spoofed_flood_to_one_entity():
    from threatx.detect.engine import alert_entity

    entities = {
        alert_entity(
            ThreatClass.DDOS_SYN_FLOOD,
            FeatureRow(
                flow_id=f"f{i}",
                ts_ns=i,
                src_ip=f"198.51.{i // 256}.{i % 256}",
                dst_ip="10.4.20.80",
                dst_port=80,
                protocol=6,
                capture_mode=CaptureMode.BIDIRECTIONAL,
                fidelity=Fidelity.FULL_PACKET,
                values={},
            ),
        )
        for i in range(5000)
    }
    assert entities == {"10.4.20.80"}


def test_the_budget_also_scales_with_observed_volume():
    """An hourly cap alone binds on a busy link and never on a quiet one, so the
    tier emitted the raw percentile exactly where least was happening: five
    unnamed leads against two real detections on CTU-13 scenario 6."""
    detector = AnomalyDetector(THRESHOLDS)
    detector.budget_per_hour = 100
    detector.budget_per_10k_flows = 2.0

    detector.seen = 5_000
    admitted_quiet = sum(detector._within_budget(i * NS, 0.9) for i in range(20))

    busy = AnomalyDetector(THRESHOLDS)
    busy.budget_per_hour = 100
    busy.budget_per_10k_flows = 2.0
    busy.seen = 500_000
    admitted_busy = sum(busy._within_budget(i * NS, 0.9) for i in range(20))

    assert admitted_quiet < admitted_busy
    assert admitted_quiet >= 1, "one lead is always allowed through"


def test_the_hourly_cap_still_binds_on_a_busy_link():
    """The volume budget is an additional constraint, not a replacement."""
    detector = AnomalyDetector(THRESHOLDS)
    detector.budget_per_hour = 3
    detector.budget_per_10k_flows = 1000.0
    detector.seen = 1_000_000
    assert sum(detector._within_budget(i * NS, 0.9) for i in range(40)) == 3
