"""Specialist detectors: periodicity, DGA, DNS tunnelling, encrypted sessions."""

from __future__ import annotations

import dataclasses
import random

import numpy as np
import pytest

from synth.protocols import client_hello
from threatx.config import load_config
from threatx.contracts.enums import CaptureMode, Fidelity, ThreatClass
from threatx.contracts.observation import Observation
from threatx.detect.beacon import (
    BeaconDetector,
    autocorrelation_peak,
    coefficient_of_variation,
    mad_ratio,
    spectral_peak_ratio,
)
from threatx.detect.dns_abuse import DgaDetector, DnsTunnelDetector
from threatx.detect.encrypted import EncryptedC2Detector, splt_shape
from threatx.detect.engine import load_thresholds
from threatx.features.extractor import FeatureRow
from threatx.flow.table import FlowTable

NS = 1_000_000_000
THRESHOLDS = load_thresholds("config/thresholds.yaml")
INTERNAL = ["10.0.0.0/8"]


def obs(ts_s, src, dst, sport, dport, length=500, flags=None, proto=6):
    return Observation(
        ts_ns=int(ts_s * NS),
        wall_ns=0,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        proto=proto,
        ip_version=4,
        l3_len=length,
        tcp_flags=flags,
        ttl=64,
    )


def session(table, t, src, dst, sport, dport, out_bytes, in_bytes):
    """A two-packet exchange, which is the shape a check-in has."""
    for rec in table.add(obs(t, src, dst, sport, dport, out_bytes, flags=0x18)):
        yield rec
    for rec in table.add(obs(t + 0.05, dst, src, dport, sport, in_bytes, flags=0x18)):
        yield rec


def run_beacon(period_s, jitter, count, *, dst="185.203.116.44", size=512, reply=486):
    """Drive the detector with a synthetic check-in series."""
    detector = BeaconDetector(THRESHOLDS, INTERNAL)
    table = FlowTable(active_timeout_s=2.0, idle_timeout_s=4.0)
    rng = random.Random(11)
    hits = []
    t = 10.0
    for i in range(count):
        for rec in session(table, t, "10.4.19.32", dst, 40000 + i, 8080, size, reply):
            hit = detector.observe(rec)
            if hit:
                hits.append(hit)
        t += period_s * (1.0 + rng.uniform(-jitter, jitter))
    for rec in table.flush():
        hit = detector.observe(rec)
        if hit:
            hits.append(hit)
    return hits


# -- periodicity maths ------------------------------------------------------


def test_regular_intervals_have_low_variation():
    assert coefficient_of_variation(np.full(20, 60.0)) == 0.0
    assert coefficient_of_variation(np.array([1, 90, 3, 200, 5.0])) > 1.0


def test_mad_survives_a_missed_check_in():
    """One skipped beacon doubles a gap and wrecks the standard deviation,
    while the median barely moves."""
    intervals = np.full(20, 60.0)
    intervals[7] = 120.0
    assert mad_ratio(intervals) == 0.0
    assert coefficient_of_variation(intervals) > mad_ratio(intervals)


def _arrivals(jitter, n=40, period=60.0, seed=2):
    rng = random.Random(seed)
    times, t = [], 0.0
    for _ in range(n):
        t += period * (1.0 + rng.uniform(-jitter, jitter))
        times.append(int(t * NS))
    return np.asarray(times, dtype=np.int64)


def test_spectral_peak_recovers_the_period_of_a_clean_beacon():
    ratio, period = spectral_peak_ratio(_arrivals(0.0))
    assert ratio > 10.0
    assert 40 < period < 90


def test_spectral_peak_stops_discriminating_above_moderate_jitter():
    """Measured, not assumed: at 20% jitter this term reports 2.9 against 2.8
    for Poisson arrivals. It is weighted for that, and the interval dispersion
    carries the detection from there.
    """
    jittered, _ = spectral_peak_ratio(_arrivals(0.20))
    rng = random.Random(3)
    times, t = [], 0.0
    for _ in range(40):
        t += rng.expovariate(1 / 60.0)
        times.append(int(t * NS))
    noise, _ = spectral_peak_ratio(np.asarray(times, dtype=np.int64))
    assert jittered / max(noise, 0.01) < 1.5, "the limit this test records has moved"
    assert spectral_peak_ratio(_arrivals(0.10))[0] > noise * 1.8


def test_spectral_peak_is_low_for_bursty_traffic():
    rng = random.Random(3)
    times, t = [], 0.0
    for _ in range(40):
        t += rng.expovariate(1 / 60.0)
        times.append(int(t * NS))
    ratio, _ = spectral_peak_ratio(np.asarray(times, dtype=np.int64))
    assert ratio < 8.0


def test_autocorrelation_rises_for_a_repeating_series():
    regular = np.asarray([int(i * 30 * NS) for i in range(64)], dtype=np.int64)
    assert autocorrelation_peak(regular) > 0.3


# -- beaconing --------------------------------------------------------------


def test_beacon_fires_on_a_jittered_check_in_series():
    hits = run_beacon(period_s=30, jitter=0.15, count=14)
    assert hits
    assert hits[0].threat_class is ThreatClass.C2_BEACONING
    assert hits[0].entity == "10.4.19.32"
    assert any(e.feature == "iat_cv" for e in hits[0].evidence)


def test_beacon_stays_quiet_below_the_observation_floor():
    """Three contacts are not a pattern."""
    assert run_beacon(period_s=30, jitter=0.1, count=4) == []


def test_beacon_ignores_an_internal_poll_loop():
    """Modbus at 1 Hz is more regular than any implant and entirely benign.

    Destination locality is what separates them, and it is scored rather than
    allowlisted so a beacon to an internal pivot is still caught.
    """
    assert run_beacon(period_s=1, jitter=0.0, count=40, dst="10.4.30.11") == []


def test_beacon_ignores_tiny_payload_services():
    """NTP is 48 bytes on a perfect 64 s cadence to an internal server."""
    assert run_beacon(period_s=64, jitter=0.0, count=20, dst="10.4.0.123", size=48, reply=48) == []


def test_beacon_survives_moderate_jitter_and_degrades_honestly():
    """The curve worth reporting is where it stops working, not that it works."""
    detected = {j: bool(run_beacon(30, j, 16)) for j in (0.0, 0.1, 0.25, 0.9)}
    assert detected[0.0] and detected[0.1] and detected[0.25]
    assert not detected[0.9], "extreme jitter should fall outside the claim"


def test_beacon_is_disabled_under_sampling():
    """Sampled input destroys the arrival series; scoring it would be nonsense."""
    detector = BeaconDetector(THRESHOLDS, INTERNAL)
    assert not detector.enabled_for(CaptureMode.BIDIRECTIONAL, Fidelity.SAMPLED_1_IN_N)
    assert detector.enabled_for(CaptureMode.BIDIRECTIONAL, Fidelity.FULL_PACKET)


def test_beacon_state_is_bounded():
    detector = BeaconDetector(
        {**THRESHOLDS, "c2_beaconing": {**THRESHOLDS["c2_beaconing"], "tracked_pairs": 10}},
        INTERNAL,
    )
    table = FlowTable(active_timeout_s=2.0, idle_timeout_s=4.0)
    for i in range(60):
        for rec in session(
            table, i * 0.1, f"10.4.19.{i % 200}", "8.8.8.8", 40000 + i, 443, 500, 500
        ):
            detector.observe(rec)
    for rec in table.flush():
        detector.observe(rec)
    assert len(detector) <= 10


# -- the flow-assembly bug the beacon detector exposed ----------------------


def test_teardown_ack_does_not_open_a_second_flow():
    """The final ACK of a close arrives after both FINs.

    Without a grace period it opened a new flow milliseconds after the real one,
    so a perfectly periodic conversation looked erratic and the beacon detector
    saw alternating gaps of 0.05 s and 30 s.
    """
    table = FlowTable(active_timeout_s=5.0, idle_timeout_s=10.0, fin_grace_s=2.0)
    records = []
    records += table.add(obs(0.0, "10.4.19.32", "9.9.9.9", 5000, 443, 500, flags=0x02))
    records += table.add(obs(0.1, "9.9.9.9", "10.4.19.32", 443, 5000, 500, flags=0x12))
    records += table.add(obs(0.2, "10.4.19.32", "9.9.9.9", 5000, 443, 60, flags=0x11))
    records += table.add(obs(0.3, "9.9.9.9", "10.4.19.32", 443, 5000, 60, flags=0x11))
    # The trailing ACK.
    records += table.add(obs(0.4, "10.4.19.32", "9.9.9.9", 5000, 443, 40, flags=0x10))
    records += table.flush()

    assert len(records) == 1, f"teardown produced {len(records)} records"
    assert table.stats.post_close_packets == 1


def test_the_grace_period_expires():
    """A genuinely new connection reusing the same port must still be tracked."""
    table = FlowTable(active_timeout_s=5.0, idle_timeout_s=10.0, fin_grace_s=1.0)
    table.add(obs(0.0, "10.4.19.32", "9.9.9.9", 5000, 443, 500, flags=0x18))
    table.add(obs(0.1, "10.4.19.32", "9.9.9.9", 5000, 443, 60, flags=0x11))
    table.add(obs(0.2, "9.9.9.9", "10.4.19.32", 443, 5000, 60, flags=0x11))
    table.add(obs(5.0, "10.4.19.32", "9.9.9.9", 5000, 443, 500, flags=0x02))
    assert len(table) == 1, "a new connection after the grace window must be tracked"


# -- DNS abuse --------------------------------------------------------------


def row(**values) -> FeatureRow:
    base = {
        "dns_unique_qnames_per_min": 0.0,
        "dns_unique_registered_domains": 0.0,
        "dns_bigram_loglik": -2.0,
        "dns_repeat_query_frac": 0.0,
        "dns_max_subdomains_per_parent": 0.0,
        "dns_mean_subdomain_len_per_parent": 0.0,
        "dns_tunnel_qtype_share": 0.0,
        "dns_queries_per_min": 0.0,
    }
    base.update(values)
    return FeatureRow(
        flow_id="f",
        ts_ns=NS,
        src_ip="10.4.19.55",
        dst_ip="10.4.0.53",
        dst_port=53,
        protocol=17,
        capture_mode=CaptureMode.BIDIRECTIONAL,
        fidelity=Fidelity.FULL_PACKET,
        values=base,
        qname="something.example.com",
    )


def test_dga_fires_on_many_names_across_many_parents():
    hit = DgaDetector(THRESHOLDS).observe(
        row(
            dns_unique_qnames_per_min=180,
            dns_unique_registered_domains=150,
            dns_bigram_loglik=-6.5,
            dns_repeat_query_frac=0.4,
        )
    )
    assert hit is not None
    assert hit.threat_class is ThreatClass.DGA_DOMAIN


def test_dga_does_not_fire_on_a_tunnel():
    """Many names under one parent is tunnelling. Reporting it as DGA as well
    would double-alert the same activity under two classes."""
    assert (
        DgaDetector(THRESHOLDS).observe(
            row(
                dns_unique_qnames_per_min=400,
                dns_unique_registered_domains=1,
                dns_bigram_loglik=-7.0,
            )
        )
        is None
    )


def test_dictionary_dga_is_still_caught_by_cardinality():
    """suppobox builds names from real words, so the n-gram score looks normal.
    Cardinality is what survives that, and the evidence says so."""
    hit = DgaDetector(THRESHOLDS).observe(
        row(
            dns_unique_qnames_per_min=200, dns_unique_registered_domains=180, dns_bigram_loglik=-2.0
        )
    )
    assert hit is not None
    note = next(e.note for e in hit.evidence if e.feature == "dns_bigram_loglik")
    assert "cardinality" in note


def test_dga_ignores_ordinary_browsing():
    assert (
        DgaDetector(THRESHOLDS).observe(
            row(dns_unique_qnames_per_min=20, dns_unique_registered_domains=12)
        )
        is None
    )


def test_neither_dns_detector_scores_a_resolver():
    """CTU-13 scenario 9 measured this: the CVUT resolver 147.32.80.9 produced
    75 of the run's 79 false positives, split across the DGA detector, the
    classifier and the anomaly tier. Its traffic is every client's lookups at
    once, which is exactly what a DGA host looks like from one side. Excluding
    it took the scenario from 79 false positives to 49 and cost no detection
    in any of the eleven scenarios."""
    resolver = dataclasses.replace(
        row(
            dns_unique_qnames_per_min=900,
            dns_unique_registered_domains=700,
            dns_bigram_loglik=-7.0,
        ),
        is_resolver=True,
    )
    dga = DgaDetector(THRESHOLDS)
    assert dga.observe(resolver) is None
    assert dga.skipped_resolver == 1

    tunnel_row = dataclasses.replace(
        row(
            dns_max_subdomains_per_parent=400,
            dns_unique_registered_domains=1,
            dns_mean_subdomain_len_per_parent=50,
            dns_tunnel_qtype_share=1.0,
        ),
        is_resolver=True,
    )
    tunnel = DnsTunnelDetector(THRESHOLDS)
    assert tunnel.observe(tunnel_row) is None
    assert tunnel.skipped_resolver == 1


def test_the_same_evidence_from_an_ordinary_client_still_alerts():
    """The exclusion has to be about who the host is, not about the numbers --
    otherwise it would suppress the detection everywhere."""
    hit = DgaDetector(THRESHOLDS).observe(
        row(
            dns_unique_qnames_per_min=900,
            dns_unique_registered_domains=700,
            dns_bigram_loglik=-7.0,
        )
    )
    assert hit is not None
    assert hit.threat_class is ThreatClass.DGA_DOMAIN


def test_tunnel_fires_on_many_long_subdomains_under_one_parent():
    hit = DnsTunnelDetector(THRESHOLDS).observe(
        row(
            dns_max_subdomains_per_parent=160,
            dns_unique_registered_domains=1,
            dns_mean_subdomain_len_per_parent=50,
            dns_tunnel_qtype_share=1.0,
            dns_queries_per_min=600,
        )
    )
    assert hit is not None
    assert hit.threat_class is ThreatClass.DNS_TUNNELING


def test_tunnel_does_not_fire_on_a_dga_host():
    assert (
        DnsTunnelDetector(THRESHOLDS).observe(
            row(
                dns_max_subdomains_per_parent=60,
                dns_unique_registered_domains=150,
                dns_mean_subdomain_len_per_parent=30,
            )
        )
        is None
    )


def test_tunnel_ignores_short_subdomains():
    """A CDN uses many subdomains too; they are just short."""
    assert (
        DnsTunnelDetector(THRESHOLDS).observe(
            row(
                dns_max_subdomains_per_parent=200,
                dns_unique_registered_domains=1,
                dns_mean_subdomain_len_per_parent=8,
            )
        )
        is None
    )


# -- encrypted sessions -----------------------------------------------------


def tls_row(**values) -> FeatureRow:
    base = {
        "tls_ja3_rarity": 0.99,
        "tls_has_grease": 0.0,
        "tls_cipher_count": 8.0,
        "tls_has_sni": 1.0,
    }
    base.update(values)
    return FeatureRow(
        flow_id="f",
        ts_ns=NS,
        src_ip="10.4.19.141",
        dst_ip="45.147.230.19",
        dst_port=443,
        protocol=6,
        capture_mode=CaptureMode.BIDIRECTIONAL,
        fidelity=Fidelity.FULL_PACKET,
        values=base,
        ja3="deadbeef" * 4,
        sni="cdn-eu-metrics.net",
    )


def make_record(splt):
    table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
    t = 0.0
    for length in splt:
        if length > 0:
            table.add(obs(t, "10.4.19.141", "45.147.230.19", 40000, 443, length, flags=0x18))
        else:
            table.add(obs(t, "45.147.230.19", "10.4.19.141", 443, 40000, -length, flags=0x18))
        t += 0.05
    return table.flush()[0]


def test_encrypted_requires_a_client_hello():
    """Without one there is no evidence the session is encrypted, and an OT poll
    loop satisfies every behavioural test by accident."""
    rec = make_record([400, -420, 400, -410, 400, -415])
    plain = tls_row()
    plain.ja3 = ""
    assert EncryptedC2Detector(THRESHOLDS).observe(rec, plain) is None


def test_encrypted_fires_on_check_in_shaped_exchanges():
    rec = make_record([400, -420, 400, -410, 400, -415, 400, -418])
    hit = EncryptedC2Detector(THRESHOLDS).observe(rec, tls_row())
    assert hit is not None
    assert hit.threat_class is ThreatClass.ENCRYPTED_C2


def test_encrypted_ignores_page_loading():
    """Browsing pulls far more than it pushes, in wildly varying sizes."""
    rec = make_record([400, -14000, -9000, -21000, 300, -30000, -1200, -18000])
    browser = tls_row(tls_ja3_rarity=0.1, tls_has_grease=1.0, tls_cipher_count=17.0)
    assert EncryptedC2Detector(THRESHOLDS).observe(rec, browser) is None


def test_encrypted_ignores_a_bulk_upload():
    """A backup gets tiny acknowledgements, not replies. An upper bound alone
    on the reply ratio lets every backup job through."""
    rec = make_record([60000, -60, 60000, -60, 60000, -60, 60000, -60])
    backup = tls_row(tls_ja3_rarity=0.05, tls_has_grease=1.0, tls_cipher_count=17.0)
    assert EncryptedC2Detector(THRESHOLDS).observe(rec, backup) is None


def test_two_agreeing_signals_score_higher_than_one():
    rec = make_record([400, -420, 400, -410, 400, -415, 400, -418])
    both = EncryptedC2Detector(THRESHOLDS).observe(rec, tls_row())
    odd_shape = make_record([400, -8000, 400, -9000, 400, -7000, 400, -12000])
    fingerprint_only = EncryptedC2Detector(THRESHOLDS).observe(odd_shape, tls_row())
    assert fingerprint_only is not None
    assert both.confidence > fingerprint_only.confidence


def test_detector_still_works_with_the_fingerprint_removed():
    """Fingerprints are copyable, so the ablation that matters is whether the
    behavioural half carries the detection on its own."""
    rec = make_record([400, -420, 400, -410, 400, -415, 400, -418])
    browser_fingerprint = tls_row(tls_ja3_rarity=0.02, tls_has_grease=1.0, tls_cipher_count=17.0)
    detector = EncryptedC2Detector(THRESHOLDS, use_fingerprint=False)
    assert detector.observe(rec, browser_fingerprint) is not None


def test_rarity_needs_a_population_before_it_has_an_opinion():
    """The first fingerprint in a capture is unique by construction; calling it
    rare turns the opening minute of every run into false positives."""
    from threatx.features.plane_c.tls import FingerprintRarity

    rarity = FingerprintRarity(min_observations=50)
    for _ in range(10):
        rarity.observe("aa")
    assert rarity.rarity("bb") == 0.0
    for _ in range(60):
        rarity.observe("aa")
    assert rarity.rarity("bb") > 0.9


def test_splt_shape_separates_the_two_patterns():
    check_in = make_record([400, -420, 400, -410])
    browsing = make_record([400, -14000, -9000, -21000])
    assert splt_shape(check_in)[0] < splt_shape(browsing)[0]
    assert splt_shape(check_in)[1] < splt_shape(browsing)[1]


# -- mode ceilings ----------------------------------------------------------


@pytest.mark.parametrize(
    "mode,expected",
    [
        (CaptureMode.BIDIRECTIONAL, 1.0),
        (CaptureMode.EGRESS_ONLY, 0.93),
        (CaptureMode.INGRESS_ONLY, 0.60),
    ],
)
def test_beaconing_confidence_ceiling_reflects_the_vantage(mode, expected):
    """Check-ins are client-side, so an egress tap barely degrades and an
    ingress-only one cannot see them at all."""
    from threatx.detect.beacon import mode_confidence_cap

    assert mode_confidence_cap(mode) == expected


def test_engine_caps_confidence_under_a_degraded_mode():
    from threatx.detect.engine import DetectionEngine

    cfg = load_config("config/threatx.yaml")
    cfg.capture.mode = CaptureMode.EGRESS_ONLY
    engine = DetectionEngine(cfg)
    assert engine._confidence_ceiling(ThreatClass.ENCRYPTED_C2) == 0.78
    assert engine._confidence_ceiling(ThreatClass.C2_BEACONING) == 0.93
    assert engine._confidence_ceiling(ThreatClass.DATA_EXFILTRATION) == 0.70


def test_client_hello_profiles_model_grease_correctly():
    """Firefox does send GREASE. Modelling it as not sending GREASE made every
    benign Firefox session look like an implant."""
    from threatx.features.plane_c.tls import parse_client_hello

    for profile in ("chrome", "firefox"):
        hello = parse_client_hello(client_hello("example.com", profile, random.Random(1)))
        assert hello.has_grease, f"{profile} should send GREASE"
    for profile in ("go_implant", "custom_openssl"):
        hello = parse_client_hello(client_hello("example.com", profile, random.Random(1)))
        assert not hello.has_grease


def test_a_degraded_vantage_is_held_to_a_higher_bar():
    """A one-way tap cannot separate a check-in from a host polling on a timer,
    so it fires on both. Measured on demo_full under egress_only: real beacons
    score 0.745 to 0.835 and the false ones 0.570 to 0.646, and the floor sits
    in the gap.
    """
    floor = THRESHOLDS["c2_beaconing"]["min_confidence_degraded"]
    assert 0.646 < floor <= 0.745, "the floor must sit inside the measured gap"


def test_the_mode_cap_is_above_anything_a_degraded_vantage_scores():
    """The caps do not bind, which is why the floor exists. Lowering a cap
    removes no false positive and only starts costing true detections."""
    from threatx.detect.beacon import mode_confidence_cap

    highest_real_egress_score = 0.835
    assert mode_confidence_cap(CaptureMode.EGRESS_ONLY) > highest_real_egress_score


def test_the_model_path_is_held_to_a_higher_bar_on_a_degraded_vantage():
    """Where the measured false positives actually came from.

    On demo_full under egress_only the model raised 31 false beaconing alerts
    scoring 0.570 to 0.646, against real ones at 0.745 to 0.835. The floor sits
    in that gap, and the per-mode confidence ceilings could not have helped: a
    ceiling bounds how sure an alert claims to be, never whether it fires.
    """
    from threatx.detect.tier1_lgbm import Tier1Classifier

    classifier = Tier1Classifier.__new__(Tier1Classifier)
    classifier.emit_threshold = 0.55
    classifier.degraded_emit_threshold = 0.70
    classifier.withheld_degraded = 0
    classifier._benign_index = 0

    # A false positive from the measured range.
    assert classifier.should_emit(3, 0.646, degraded=True) is False
    assert classifier.withheld_degraded == 1
    # A real detection from the measured range survives it.
    assert classifier.should_emit(3, 0.745, degraded=True) is True
    # Bidirectional is untouched: the same score still emits.
    assert classifier.should_emit(3, 0.646, degraded=False) is True
    # Benign never emits, whatever the vantage.
    assert classifier.should_emit(0, 0.99, degraded=False) is False


def test_a_degraded_floor_below_the_normal_one_would_be_meaningless():
    """Config allows it, so the relationship is asserted where it matters."""
    from threatx.config import load_config

    cfg = load_config("config/threatx.yaml")
    assert cfg.detect.degraded_emit_threshold >= cfg.detect.emit_threshold


def quic_row(**values) -> FeatureRow:
    """The same client, speaking HTTP/3 instead of TCP.

    Only the feature prefix changes. A detector reading `tls_` unconditionally
    scores this against nothing and lets it straight past, which is exactly what
    happened to every QUIC flow before the QUIC plane existed.
    """
    base = {
        "quic_ja3_rarity": 0.99,
        "quic_has_grease": 0.0,
        "quic_cipher_count": 8.0,
        "quic_has_sni": 1.0,
    }
    base.update(values)
    row = tls_row()
    row.values = base
    row.protocol = 17
    return row


def test_encrypted_fires_on_a_check_in_carried_by_quic():
    """The brief names TLS and QUIC together. A check-in over HTTP/3 has to
    reach the same verdict as the identical one over TCP, or the transport is
    an evasion rather than a detail."""
    rec = make_record([400, -420, 400, -410, 400, -415, 400, -418])
    hit = EncryptedC2Detector(THRESHOLDS).observe(rec, quic_row())
    assert hit is not None
    assert hit.threat_class is ThreatClass.ENCRYPTED_C2


def test_quic_evidence_names_the_transport_it_actually_read():
    """Evidence citing `tls_ja3_rarity` on a UDP flow sends an analyst looking
    for a TLS session that was never there."""
    rec = make_record([400, -420, 400, -410, 400, -415, 400, -418])
    hit = EncryptedC2Detector(THRESHOLDS).observe(rec, quic_row())
    assert hit is not None
    named = {e.feature for e in hit.evidence}
    assert "quic_ja3_rarity" in named
    assert "tls_ja3_rarity" not in named


def test_a_quic_browser_is_still_ignored():
    """The QUIC path must not be a softer path. GREASE and a common
    fingerprint mean a browser whichever transport carried the hello."""
    rec = make_record([400, -14000, -9000, -21000, 300, -30000, -1200, -18000])
    browser = quic_row(quic_ja3_rarity=0.1, quic_has_grease=1.0, quic_cipher_count=17.0)
    assert EncryptedC2Detector(THRESHOLDS).observe(rec, browser) is None
