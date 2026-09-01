"""Tier-0 detection, severity, suppression and the hash-chained alert log."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from synth.generate import Scenario, write
from threatx.config import Config, load_config
from threatx.contracts.alert import Alert, DetectorRef, Entity, Evidence, Window
from threatx.contracts.enums import CaptureMode, Fidelity, Severity, ThreatClass
from threatx.detect.base import exceedance
from threatx.detect.engine import DetectionEngine, load_thresholds
from threatx.detect.tier0_rules import SourceRules, VolumetricRules
from threatx.features.plane_b.entities import SourceFeatures, VictimFeatures
from threatx.fusion.dedupe import Suppressor
from threatx.fusion.severity import SeverityScorer
from threatx.ingest.pcap_replay import PcapReplaySource
from threatx.pipeline import Pipeline
from threatx.sink.exporters import to_cef, to_ecs
from threatx.sink.jsonl import GENESIS, AlertSink, verify_chain
from threatx.sink.ring import AlertRing

NS = 1_000_000_000
THRESHOLDS = load_thresholds("config/thresholds.yaml")


def victim(**kw) -> VictimFeatures:
    base = dict(
        entity="10.4.20.80",
        ts_ns=NS,
        window_s=1.0,
        packets_per_s=0.0,
        bytes_per_s=0.0,
        bytes_per_packet=0.0,
        src_ip_entropy=0.0,
        src_ip_entropy_normalized=0.0,
        distinct_sources=0.0,
        syn_frac=0.0,
        syn_no_ack_frac=0.0,
        amplifier_byte_share=0.0,
        ttl_spread=0.0,
    )
    base.update(kw)
    return VictimFeatures(**base)


def source(**kw) -> SourceFeatures:
    base = dict(
        entity="10.4.19.77",
        ts_ns=NS,
        distinct_dst_hosts_60s=0.0,
        distinct_dst_hosts_600s=0.0,
        distinct_dst_ports_60s=0.0,
        distinct_dst_ports_600s=0.0,
        flows_per_s_60s=0.0,
        one_packet_flow_frac=0.0,
        unanswered_flow_frac=0.0,
        bytes_out_60s=0.0,
        bytes_in_60s=0.0,
        mean_bytes_per_flow=0.0,
        out_in_ratio=None,
        concurrent_long_flows=0.0,
        egress_zscore=0.0,
        baseline_ready=True,
    )
    base.update(kw)
    return SourceFeatures(**base)


def make_alert(**kw) -> Alert:
    now = datetime.now(UTC)
    base = dict(
        alert_id=uuid4(),
        detected_at=now,
        observed_window=Window(start=now, end=now),
        capture_relative_ns=1000,
        entity=Entity(type="host", value="10.4.19.32"),
        threat_class=ThreatClass.C2_BEACONING,
        severity=Severity.HIGH,
        severity_score=0.7,
        confidence=0.9,
        detector=DetectorRef(name="t", version="1", tier=0),
        feature_extractor_version="0.1.0",
        capture_mode=CaptureMode.BIDIRECTIONAL,
        ingest_fidelity=Fidelity.FULL_PACKET,
        detection_latency_ms=100,
        evidence=[Evidence(feature="iat_cv", value=0.06, baseline=0.9, contribution=1.0)],
    )
    base.update(kw)
    return Alert(**base)


# -- evidence ---------------------------------------------------------------


def test_exceedance_grows_with_distance_past_the_threshold():
    assert exceedance(100, 100) == 0.0
    assert 0 < exceedance(150, 100) < exceedance(1000, 100) <= 1.0


def test_exceedance_handles_below_thresholds():
    assert exceedance(50, 100, below=True) > 0
    assert exceedance(150, 100, below=True) == 0.0


def test_rule_evidence_contributions_sum_to_one():
    """The evidence panel reads as shares, so a rule alert and a model alert
    render the same way."""
    hits = VolumetricRules(THRESHOLDS).evaluate(
        victim(
            packets_per_s=5000,
            syn_no_ack_frac=0.99,
            src_ip_entropy_normalized=0.98,
            src_ip_entropy=11.0,
            bytes_per_packet=60,
        )
    )
    assert hits
    assert sum(e.contribution for e in hits[0].evidence) == pytest.approx(1.0, abs=0.01)


# -- volumetric rules -------------------------------------------------------


def test_syn_flood_fires_on_its_signature():
    hits = VolumetricRules(THRESHOLDS).evaluate(
        victim(
            packets_per_s=5000,
            syn_no_ack_frac=0.99,
            src_ip_entropy_normalized=0.98,
            src_ip_entropy=11.0,
            bytes_per_packet=60,
        )
    )
    assert [h.threat_class for h in hits] == [ThreatClass.DDOS_SYN_FLOOD]


def test_syn_flood_does_not_fire_on_a_busy_but_legitimate_server():
    """High packet rate alone is a backup job, not an attack. The conjunction is
    what keeps this rule precise."""
    hits = VolumetricRules(THRESHOLDS).evaluate(
        victim(
            packets_per_s=50_000,
            syn_no_ack_frac=0.01,
            src_ip_entropy_normalized=0.2,
            bytes_per_packet=1400,
        )
    )
    assert hits == []


def test_amplification_fires_on_large_responses_from_few_reflectors():
    hits = VolumetricRules(THRESHOLDS).evaluate(
        victim(
            bytes_per_s=50_000_000,
            amplifier_byte_share=0.95,
            bytes_per_packet=1400,
            distinct_sources=12,
        )
    )
    assert [h.threat_class for h in hits] == [ThreatClass.DDOS_UDP_AMPLIFICATION]


def test_amplification_does_not_fire_on_a_spoofed_flood():
    """Thousands of distinct sources means spoofing, not reflection."""
    hits = VolumetricRules(THRESHOLDS).evaluate(
        victim(
            bytes_per_s=50_000_000,
            amplifier_byte_share=0.95,
            bytes_per_packet=1400,
            distinct_sources=50_000,
        )
    )
    assert ThreatClass.DDOS_UDP_AMPLIFICATION not in [h.threat_class for h in hits]


# -- source rules -----------------------------------------------------------


def test_vertical_scan_fires_on_many_ports_few_hosts():
    hits = SourceRules(THRESHOLDS).evaluate(
        source(
            distinct_dst_ports_60s=900,
            distinct_dst_hosts_60s=1,
            one_packet_flow_frac=0.95,
            mean_bytes_per_flow=60,
        ),
        flow_age_s=0.1,
        bytes_per_flow=60,
    )
    assert [h.threat_class for h in hits] == [ThreatClass.RECON_VERTICAL_SCAN]


def test_reflector_is_not_mistaken_for_a_vertical_scan():
    """An amplification reflector sprays large responses at random high ports on
    one victim, which by cardinality alone is indistinguishable from a port
    sweep. Packet size is what separates a probe from a response.
    """
    hits = SourceRules(THRESHOLDS).evaluate(
        source(
            distinct_dst_ports_60s=900,
            distinct_dst_hosts_60s=1,
            one_packet_flow_frac=0.95,
            mean_bytes_per_flow=1400,
        ),
        flow_age_s=0.1,
        bytes_per_flow=1400,
    )
    assert hits == []


def test_horizontal_scan_fires_on_many_hosts_one_port():
    hits = SourceRules(THRESHOLDS).evaluate(
        source(
            distinct_dst_hosts_60s=200,
            distinct_dst_ports_60s=1,
            one_packet_flow_frac=0.95,
            mean_bytes_per_flow=60,
        ),
        flow_age_s=0.1,
        bytes_per_flow=60,
    )
    assert ThreatClass.RECON_HORIZONTAL_SCAN in [h.threat_class for h in hits]


def test_slow_scan_fires_only_on_the_ten_minute_window():
    """Reach spread thin enough that the one-minute window never notices."""
    rules = SourceRules(THRESHOLDS)
    slow = source(
        distinct_dst_hosts_600s=200,
        distinct_dst_hosts_60s=3,
        flows_per_s_60s=0.3,
        one_packet_flow_frac=0.9,
        mean_bytes_per_flow=60,
    )
    assert ThreatClass.RECON_SLOW_SCAN in [h.threat_class for h in rules.evaluate(slow, 0.1, 60)]


def test_slow_http_fires_on_concurrency_not_rate():
    hits = SourceRules(THRESHOLDS).evaluate(
        source(concurrent_long_flows=200), flow_age_s=120, bytes_per_flow=500
    )
    assert [h.threat_class for h in hits] == [ThreatClass.DDOS_SLOW_HTTP]


def test_slow_http_does_not_fire_on_a_bulk_transfer():
    """Long-lived flows carrying real data are backups, not Slowloris."""
    hits = SourceRules(THRESHOLDS).evaluate(
        source(concurrent_long_flows=200), flow_age_s=120, bytes_per_flow=50_000_000
    )
    assert hits == []


# -- severity ---------------------------------------------------------------


def test_exfiltration_outranks_recon_at_equal_confidence():
    scorer = SeverityScorer(Config().site, Config().fusion.severity)
    exfil, _ = scorer.score(ThreatClass.DATA_EXFILTRATION, 0.9, 0.5, "10.4.19.32")
    recon, _ = scorer.score(ThreatClass.RECON_VERTICAL_SCAN, 0.9, 0.5, "10.4.19.32")
    order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert order.index(exfil) > order.index(recon)


def test_asset_criticality_raises_severity():
    cfg = load_config("config/threatx.yaml")
    scorer = SeverityScorer(cfg.site, cfg.fusion.severity)
    _, ot = scorer.score(ThreatClass.C2_BEACONING, 0.9, 0.5, "10.4.19.32")
    _, unknown = scorer.score(ThreatClass.C2_BEACONING, 0.9, 0.5, "203.0.113.9")
    assert ot > unknown


def test_degraded_capture_can_never_produce_a_critical():
    """If we could not see the reverse direction, we do not get to be certain."""
    cfg = load_config("config/threatx.yaml")
    scorer = SeverityScorer(cfg.site, cfg.fusion.severity)
    clean, score = scorer.score(ThreatClass.DATA_EXFILTRATION, 0.99, 1.0, "10.4.19.32")
    assert clean is Severity.CRITICAL
    degraded, degraded_score = scorer.score(
        ThreatClass.DATA_EXFILTRATION, 0.99, 1.0, "10.4.19.32", degraded=True
    )
    assert degraded is Severity.HIGH
    assert degraded_score == score, "the score is unchanged; only the label is capped"


def test_low_confidence_cannot_produce_a_critical():
    cfg = load_config("config/threatx.yaml")
    scorer = SeverityScorer(cfg.site, cfg.fusion.severity)
    sev, _ = scorer.score(ThreatClass.DATA_EXFILTRATION, 0.5, 1.0, "10.4.19.32", killchain=True)
    assert sev is not Severity.CRITICAL


def test_killchain_bonus_escalates():
    cfg = load_config("config/threatx.yaml")
    scorer = SeverityScorer(cfg.site, cfg.fusion.severity)
    _, alone = scorer.score(ThreatClass.C2_BEACONING, 0.9, 0.4, "10.4.19.32")
    _, chained = scorer.score(ThreatClass.C2_BEACONING, 0.9, 0.4, "10.4.19.32", killchain=True)
    assert chained > alone


# -- suppression ------------------------------------------------------------


def test_repeats_fold_into_one_alert():
    s = Suppressor(window_s=60)
    key = ("10.4.19.77", "recon_vertical_scan", "bidirectional")
    emit, count = s.admit(key, 0, 0.5)
    assert emit and count == 1
    for i in range(1, 500):
        emit, count = s.admit(key, i * NS // 100, 0.5)
        assert not emit
    assert count == 500
    assert s.suppressed == 499


def test_a_materially_worse_repeat_escalates():
    """Suppression must not hide an attack that got significantly worse."""
    s = Suppressor(window_s=60, escalation_delta=0.15)
    key = ("10.4.20.80", "ddos_syn_flood", "bidirectional")
    s.admit(key, 0, 0.50)
    assert s.admit(key, NS, 0.55)[0] is False
    assert s.admit(key, 2 * NS, 0.80)[0] is True
    assert s.escalations == 1


def test_suppression_expires_with_its_window():
    s = Suppressor(window_s=60)
    key = ("h", "c", "m")
    s.admit(key, 0, 0.5)
    assert s.admit(key, 61 * NS, 0.5)[0] is True


# -- alert sink -------------------------------------------------------------


def test_chain_links_every_record(tmp_path):
    path = tmp_path / "a.jsonl"
    with AlertSink(path) as sink:
        first = sink.write(make_alert())
        second = sink.write(make_alert())
    assert first.provenance.prev_alert_hash == GENESIS
    assert second.provenance.prev_alert_hash == first.provenance.record_hash
    assert verify_chain(path).ok


def test_editing_any_alert_breaks_verification(tmp_path):
    """The point of the chain: altering evidence after the fact is detectable
    without trusting whoever holds the file."""
    path = tmp_path / "a.jsonl"
    with AlertSink(path) as sink:
        for _ in range(6):
            sink.write(make_alert())

    lines = path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[3])
    rec["severity"] = "low"
    lines[3] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_chain(path)
    assert result.ok is False
    assert result.broken_at == 3
    assert "altered" in result.reason


def test_removing_an_alert_breaks_the_link(tmp_path):
    path = tmp_path / "a.jsonl"
    with AlertSink(path) as sink:
        for _ in range(5):
            sink.write(make_alert())
    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[2]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = verify_chain(path)
    assert result.ok is False
    assert "link broken" in result.reason


def test_ledger_fields_are_excluded_from_the_record_hash(tmp_path):
    """The ledger fills these in asynchronously; hashing them would make the
    chain unverifiable the moment the ledger caught up."""
    from threatx.contracts.enums import LedgerStatus
    from threatx.sink.jsonl import alert_record_hash

    alert = make_alert()
    before = alert_record_hash(alert)
    alert.provenance.ledger_status = LedgerStatus.COMMITTED
    alert.provenance.ledger_block_index = 412
    alert.provenance.merkle_root = "9c" * 32
    assert alert_record_hash(alert) == before


def test_appending_resumes_the_existing_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    with AlertSink(path) as sink:
        sink.write(make_alert())
        head = sink.prev_hash
    with AlertSink(path, append=True) as sink:
        assert sink.prev_hash == head
        sink.write(make_alert())
    assert verify_chain(path).ok
    assert verify_chain(path).records == 2


# -- exporters --------------------------------------------------------------


def test_ecs_export_has_the_fields_a_siem_indexes_on():
    doc = to_ecs(make_alert())
    assert doc["event"]["kind"] == "alert"
    assert doc["threatx"]["confidence"] == 0.9
    assert doc["event"]["risk_score"] == 0.7


def test_cef_export_is_well_formed():
    line = to_cef(make_alert())
    assert line.startswith("CEF:0|ThreatX|ThreatX|")
    assert "cs1Label=confidence" in line
    assert line.count("|") >= 7


# -- ring -------------------------------------------------------------------


def test_ring_is_bounded_and_counts_by_severity():
    ring = AlertRing(capacity=10)
    for _ in range(50):
        ring.add(make_alert())
    assert len(ring) == 10
    assert ring.total == 50
    assert ring.by_severity()["high"] == 10


# -- engine, end to end -----------------------------------------------------


def _run(pcap, cfg, tmp_path):
    sink = AlertSink(tmp_path / "alerts.jsonl")
    engine = DetectionEngine(cfg, sink=sink)

    class _Adapter:
        def observe(self, obs):
            engine.observe(obs)
            return []

    src = PcapReplaySource(path=pcap, pace=False, fidelity=cfg.capture.fidelity)
    with Pipeline(cfg, src, install_guards=False, extractor=_Adapter()) as pipe:
        for rec in pipe.records():
            engine.on_flow(rec)
    sink.close()
    return engine


@pytest.fixture(scope="module")
def attack_pcap(tmp_path_factory):
    d = tmp_path_factory.mktemp("detect")
    spec = Scenario.model_validate(
        {
            "name": "t0",
            "seed": 5,
            "duration_s": 200.0,
            "background": {"enabled": ["ntp", "modbus"], "ntp_clients": 2, "modbus_pollers": 2},
            "episodes": [
                {
                    "family": "ddos_syn_flood",
                    "start_s": 20,
                    "end_s": 60,
                    "params": {"dst": "10.4.20.80", "pps": 2000},
                },
                {
                    "family": "recon_vertical_scan",
                    "start_s": 80,
                    "end_s": 120,
                    "params": {"src": "10.4.19.77", "dst": "10.4.20.10", "ports": 900, "rate": 200},
                },
                {
                    "family": "recon_horizontal_scan",
                    "start_s": 130,
                    "end_s": 170,
                    "params": {"src": "10.4.19.78", "hosts": 254, "rate": 100},
                },
            ],
        }
    )
    pcap, _ = write(spec, d / "attack.pcap")
    return pcap


@pytest.fixture(scope="module")
def benign_pcap(tmp_path_factory):
    d = tmp_path_factory.mktemp("benign")
    spec = Scenario.model_validate(
        {
            "name": "clean",
            "seed": 99,
            "duration_s": 300.0,
            "background": {
                "enabled": ["web", "ntp", "modbus", "telemetry", "cdn"],
                "clients": 8,
                "cdn_clients": 4,
            },
            "episodes": [],
        }
    )
    pcap, _ = write(spec, d / "benign.pcap")
    return pcap


def test_engine_detects_each_attack_family(attack_pcap, tmp_path):
    engine = _run(attack_pcap, load_config("config/threatx.yaml"), tmp_path)
    found = set(engine.ring.by_class())
    assert "ddos_syn_flood" in found
    assert "recon_vertical_scan" in found
    assert "recon_horizontal_scan" in found


def test_engine_produces_no_alerts_on_clean_traffic(benign_pcap, tmp_path):
    """False positives per hour is the first number an operator asks for.

    The benign mix here contains the hard negatives on purpose: NTP and Modbus
    poll loops are more periodic than any implant, and CDN churn touches more
    hosts than most scans.
    """
    engine = _run(benign_pcap, load_config("config/threatx.yaml"), tmp_path)
    assert engine.stats.alerts_emitted == 0, f"false positives: {engine.ring.by_class()}"


def test_alerts_carry_every_field_the_schema_requires(attack_pcap, tmp_path):
    engine = _run(attack_pcap, load_config("config/threatx.yaml"), tmp_path)
    assert engine.ring.total > 0
    for alert in engine.ring:
        assert alert.evidence, "an alert with no evidence is not intelligence"
        if alert.threat_class is ThreatClass.ANOMALY_UNCLASSIFIED:
            # ATT&CK has no technique for "strange, and we cannot say why".
            # Mapping one anyway would invent the attribution the tier exists
            # to avoid claiming.
            assert alert.mitre_attack is None
        else:
            assert alert.mitre_attack is not None
        assert 0 <= alert.severity_score <= 1
        assert alert.provenance.record_hash
        assert alert.provenance.policy_hash
        assert alert.provenance.capture_sha256 is None or len(alert.provenance.capture_sha256) == 64


def test_detection_latency_is_bounded_by_the_active_timeout(attack_pcap, tmp_path):
    """Latency measures the evidence window, not how long a connection was open.

    Measuring from flow start reported a 200-second-old Slowloris socket as
    200 seconds of detection latency, which is a different quantity entirely.
    """
    cfg = load_config("config/threatx.yaml")
    engine = _run(attack_pcap, cfg, tmp_path)
    assert engine.stats.percentile(95) <= (cfg.flow.active_timeout_s + 1) * 1000


def test_egress_only_marks_every_alert_degraded(attack_pcap, tmp_path):
    cfg = load_config("config/threatx.yaml")
    cfg.capture.mode = CaptureMode.EGRESS_ONLY
    engine = _run(attack_pcap, cfg, tmp_path)
    assert engine.degraded
    for alert in engine.ring:
        assert alert.degraded
        assert alert.severity is not Severity.CRITICAL


def test_detectors_are_disabled_rather_than_fed_unusable_input():
    cfg = load_config("config/threatx.yaml")
    cfg.capture.fidelity = Fidelity.FLOW_RECORD
    engine = DetectionEngine(cfg)
    assert "tier0_volumetric" in engine.stats.disabled_detectors
    assert "fidelity" in engine.stats.disabled_detectors["tier0_volumetric"]


def test_emitted_alerts_form_an_intact_chain(attack_pcap, tmp_path):
    _run(attack_pcap, load_config("config/threatx.yaml"), tmp_path)
    result = verify_chain(tmp_path / "alerts.jsonl")
    assert result.ok
    assert result.records > 0


def test_latency_reports_the_recent_run_not_the_whole_history():
    """A run left going all day accumulated one latency per alert for ever, and
    the percentile over all of them stopped moving: after a few hundred samples
    a new one shifts p95 by nothing, so the figure on a live dashboard sat
    still while every number beside it changed. It also grew without bound.
    """
    from threatx.detect.engine import LATENCY_WINDOW, EngineStats

    stats = EngineStats()
    for _ in range(5_000):
        stats.latency_ms.append(100)
    assert stats.percentile(95) == 100.0

    # Conditions change. The figure has to follow, and reasonably soon.
    for _ in range(LATENCY_WINDOW + 50):
        stats.latency_ms.append(4_000)
    assert stats.percentile(95) == 4_000.0

    assert len(stats.latency_ms) == LATENCY_WINDOW, "the window has to bound memory too"


def test_a_short_run_is_unaffected_by_the_window():
    """Batch runs emit far fewer alerts than the window holds, so every number
    already published stays exactly what it was."""
    from threatx.detect.engine import LATENCY_WINDOW, EngineStats

    stats = EngineStats()
    samples = [3, 9, 27, 81, 243]
    assert len(samples) < LATENCY_WINDOW
    for v in samples:
        stats.latency_ms.append(v)
    assert stats.percentile(50) == 27.0
    assert stats.percentile(99) == 243.0
