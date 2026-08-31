"""Feature planes: per-flow vectors and per-entity aggregates."""

from __future__ import annotations

import random

from threatx.contracts.enums import CaptureMode, Fidelity
from threatx.contracts.features import REGISTRY
from threatx.contracts.flow import FlowRecord
from threatx.contracts.observation import Observation
from threatx.features.plane_a import FLOW_FEATURE_NAMES, flow_features, to_vector
from threatx.features.plane_b.entities import EntityTracker
from threatx.features.plane_b.entropy import WindowedEntropy
from threatx.features.plane_b.ewma import BaselineTable, EwmaBaseline
from threatx.features.plane_b.sketches import CountMinSketch, HyperLogLog, MisraGries
from threatx.features.plane_b.windows import SlidingCardinality, SlidingCounter, TumblingWindow
from threatx.flow.table import FlowTable

NS = 1_000_000_000


# -- sketches ---------------------------------------------------------------


def test_count_min_never_underestimates():
    cms = CountMinSketch(w=512, d=4)
    truth = {}
    rng = random.Random(1)
    for _ in range(5000):
        key = f"10.0.0.{rng.randint(1, 200)}".encode()
        cms.add(key)
        truth[key] = truth.get(key, 0) + 1
    for key, exact in truth.items():
        assert cms.estimate(key) >= exact


def test_hyperloglog_is_accurate_enough_to_separate_a_scan_from_a_client():
    hll = HyperLogLog(p=12)
    for i in range(10_000):
        hll.add(f"10.4.{i // 256}.{i % 256}".encode())
    est = hll.estimate()
    assert abs(est - 10_000) / 10_000 < 0.05, f"estimate {est:.0f} off by more than 5%"


def test_hyperloglog_is_exact_enough_when_sparse():
    """Linear counting covers the low end, where most entities live."""
    hll = HyperLogLog(p=12)
    for i in range(50):
        hll.add(str(i).encode())
    assert abs(hll.estimate() - 50) < 3


def test_hyperloglog_memory_does_not_grow_with_cardinality():
    hll = HyperLogLog(p=12)
    for i in range(200_000):
        hll.add(str(i).encode())
    assert len(hll._reg) == 4096


def test_misra_gries_keeps_the_heavy_hitter():
    mg = MisraGries(k=16)
    for _ in range(2000):
        mg.add(b"victim")
    rng = random.Random(2)
    for _ in range(2000):
        mg.add(f"noise-{rng.randint(0, 5000)}".encode())
    assert mg.top(1)[0][0] == b"victim"


# -- entropy ----------------------------------------------------------------


def test_entropy_separates_spoofed_flood_from_reflection():
    """The discriminator the problem statement names: source-IP entropy.

    Random spoofed sources drive it up, a handful of reflectors drive it down.
    """
    spoofed = WindowedEntropy()
    rng = random.Random(3)
    for _ in range(5000):
        spoofed.add(f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.0.1".encode())

    reflection = WindowedEntropy()
    for i in range(5000):
        reflection.add(f"reflector-{i % 12}".encode())

    assert spoofed.entropy() > reflection.entropy() + 3
    assert spoofed.normalized() > 0.9
    assert reflection.normalized() <= 1.01


def test_entropy_is_zero_for_a_single_source():
    e = WindowedEntropy()
    for _ in range(100):
        e.add(b"one")
    assert e.entropy() == 0.0
    assert e.normalized() == 0.0


def test_entropy_memory_is_bounded_by_topk():
    """An attacker with random sources must not be able to grow our state."""
    e = WindowedEntropy(topk=64)
    for i in range(50_000):
        e.add(str(i).encode())
    assert len(e._exact) == 64
    assert e.distinct() > 1000


# -- baselines --------------------------------------------------------------


def test_baseline_reports_warming_then_ready():
    b = EwmaBaseline(alpha=0.2, warmup_samples=10)
    for _ in range(9):
        b.update(100.0)
    assert not b.ready
    assert b.zscore(10_000.0) == 0.0, "must not score while warming"
    b.update(100.0)
    assert b.ready


def test_baseline_flags_a_host_deviating_from_its_own_history():
    b = EwmaBaseline(alpha=0.2, warmup_samples=5)
    rng = random.Random(4)
    for _ in range(50):
        b.update(1000 + rng.uniform(-50, 50))
    assert abs(b.zscore(1000)) < 2
    assert b.zscore(500_000) > 10


def test_steady_baseline_does_not_produce_an_infinite_zscore():
    """A perfectly flat entity would divide by zero on its first variation."""
    b = EwmaBaseline(alpha=0.2, warmup_samples=3)
    for _ in range(20):
        b.update(500.0)
    z = b.zscore(501.0)
    assert 0 <= z < 1000


def test_baseline_table_is_lru_bounded():
    t = BaselineTable(capacity=10)
    for i in range(50):
        t.update(f"host-{i}", 1.0)
    assert len(t) == 10
    assert t.evictions == 40


# -- windows ----------------------------------------------------------------


def test_sliding_counter_forgets_old_buckets():
    c = SlidingCounter(window_s=10, buckets=10)
    for i in range(10):
        c.add(i * NS, 1.0)
    assert c.total(9 * NS) == 10
    assert c.total(60 * NS) == 0


def test_sliding_cardinality_unions_its_buckets():
    c = SlidingCardinality(window_s=60, buckets=6)
    for i in range(300):
        c.add(int(i * 0.1 * NS), f"dst-{i}".encode())
    assert c.estimate(30 * NS) > 250


def test_tumbling_window_ticks_once_per_boundary():
    w = TumblingWindow(1.0)
    assert w.tick(0) is False
    assert w.tick(int(0.5 * NS)) is False
    assert w.tick(int(1.2 * NS)) is True
    assert w.tick(int(1.4 * NS)) is False
    assert w.tick(int(2.1 * NS)) is True


# -- plane A ----------------------------------------------------------------


def _obs(
    ts_s, src="10.4.19.32", dst="185.203.116.44", sport=40000, dport=443, length=500, flags=None
):
    return Observation(
        ts_ns=int(ts_s * NS),
        wall_ns=0,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        proto=6,
        ip_version=4,
        l3_len=length,
        tcp_flags=flags,
        ttl=64,
    )


def _record(observations, capture_mode=CaptureMode.BIDIRECTIONAL) -> FlowRecord:
    table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6, capture_mode=capture_mode)
    for o in observations:
        table.add(o)
    return table.flush()[0]


def test_flow_vector_matches_the_registered_plane_a_features():
    rec = _record([_obs(0.0), _obs(0.1)])
    values = flow_features(rec)
    assert set(values) == set(FLOW_FEATURE_NAMES)
    plane_a = {n for n in REGISTRY.names() if REGISTRY.get(n).plane == "A"}
    assert plane_a == set(FLOW_FEATURE_NAMES)


def test_vector_masks_features_that_need_the_unseen_direction():
    """Egress-only capture cannot compute an out:in ratio, and says so."""
    rec = _record([_obs(0.0), _obs(0.1)], capture_mode=CaptureMode.EGRESS_ONLY)
    vec = to_vector(rec)
    masked = {n for n, ok in zip(vec.names, vec.mask, strict=True) if not ok}
    assert "bytes_ratio_out_in" in masked
    assert "handshake_completed" in masked
    assert vec.as_dict()["bytes_ratio_out_in"] is None


def test_one_sided_flow_is_masked_even_on_a_bidirectional_tap():
    """Asymmetric routing is a per-flow condition, not a deployment setting."""
    rec = _record([_obs(0.0), _obs(0.1)], capture_mode=CaptureMode.BIDIRECTIONAL)
    vec = to_vector(rec)
    masked = {n for n, ok in zip(vec.names, vec.mask, strict=True) if not ok}
    assert "bytes_ratio_out_in" in masked


def test_bidirectional_flow_keeps_the_ratio():
    rec = _record(
        [
            _obs(0.0, length=1000),
            _obs(0.1, src="185.203.116.44", dst="10.4.19.32", sport=443, dport=40000, length=250),
        ]
    )
    vec = to_vector(rec)
    d = vec.as_dict()
    assert d["bytes_ratio_out_in"] == 4.0


def test_splt_is_masked_when_fidelity_cannot_support_it():
    table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6, fidelity=Fidelity.SAMPLED_1_IN_N)
    table.add(_obs(0.0))
    rec = table.flush()[0]
    vec = to_vector(rec)
    masked = {n for n, ok in zip(vec.names, vec.mask, strict=True) if not ok}
    assert "splt_len_00" in masked


def test_periodic_flow_has_low_iat_cv():
    rec = _record([_obs(i * 1.0) for i in range(20)])
    assert flow_features(rec)["iat_cv_fwd"] < 0.05


# -- plane B, end to end ----------------------------------------------------


def test_tracker_sees_scan_fan_out():
    tracker = EntityTracker()
    table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
    feats = None
    for i in range(300):
        for rec in table.add(
            _obs(i * 0.01, dst=f"10.4.20.{i % 254 + 1}", dport=445, sport=40000 + i)
        ):
            feats = tracker.observe_flow(rec)
    for rec in table.flush():
        feats = tracker.observe_flow(rec)
    assert feats is not None
    assert feats.distinct_dst_hosts_60s > 200
    assert feats.one_packet_flow_frac > 0.9
    assert feats.unanswered_flow_frac > 0.9


def test_tracker_sees_vertical_scan_port_fan_out():
    tracker = EntityTracker()
    table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
    feats = None
    for i in range(400):
        for rec in table.add(_obs(i * 0.01, dst="10.4.20.10", dport=i + 1, sport=40000 + i)):
            feats = tracker.observe_flow(rec)
    for rec in table.flush():
        feats = tracker.observe_flow(rec)
    assert feats.distinct_dst_ports_60s > 300
    assert feats.distinct_dst_hosts_60s < 5


def test_tracker_sees_spoofed_flood_as_high_entropy():
    tracker = EntityTracker(window_s=1.0)
    rng = random.Random(9)
    windows = []
    for i in range(3000):
        src = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.9"
        windows += tracker.observe_packet(
            _obs(i * 0.0005, src=src, dst="10.4.20.80", dport=80, length=60, flags=0x02)
        )
    windows += tracker.flush_windows(int(2 * NS))
    victim = [w for w in windows if w.entity == "10.4.20.80"]
    assert victim
    peak = max(victim, key=lambda w: w.packets_per_s)
    assert peak.packets_per_s > 1000
    assert peak.src_ip_entropy_normalized > 0.9
    assert peak.syn_no_ack_frac > 0.9
    assert peak.bytes_per_packet < 100


def test_tracker_sees_amplification_as_few_sources_and_large_packets():
    tracker = EntityTracker(window_s=1.0)
    rng = random.Random(10)
    reflectors = [f"203.0.113.{i}" for i in range(1, 13)]
    windows = []
    for i in range(2000):
        windows += tracker.observe_packet(
            Observation(
                ts_ns=int(i * 0.0005 * NS),
                wall_ns=0,
                src_ip=rng.choice(reflectors),
                dst_ip="10.4.20.80",
                src_port=53,
                dst_port=rng.randint(1024, 65535),
                proto=17,
                ip_version=4,
                l3_len=1400,
                ttl=55,
            )
        )
    windows += tracker.flush_windows(int(2 * NS))
    peak = max((w for w in windows if w.entity == "10.4.20.80"), key=lambda w: w.bytes_per_s)
    assert peak.amplifier_byte_share > 0.95
    assert peak.bytes_per_packet > 1000
    assert peak.distinct_sources < 30


def test_tracker_is_memory_bounded():
    tracker = EntityTracker(source_capacity=50, victim_capacity=50)
    table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
    for i in range(500):
        for rec in table.add(_obs(i * 0.01, src=f"10.9.{i // 254}.{i % 254 + 1}")):
            tracker.observe_flow(rec)
    for rec in table.flush():
        tracker.observe_flow(rec)
    assert len(tracker) <= 50
    assert tracker.source_evictions > 0


def test_egress_baseline_flags_an_unusual_upload_for_that_host():
    tracker = EntityTracker(warmup_samples=5)
    table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
    feats = None
    for i in range(40):
        for rec in table.add(_obs(i * 0.5, sport=40000 + i, length=800)):
            feats = tracker.observe_flow(rec)
    for rec in table.flush():
        feats = tracker.observe_flow(rec)
    assert feats.baseline_ready

    table2 = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
    for rec in table2.add(_obs(100.0, sport=59999, length=60000)):
        feats = tracker.observe_flow(rec)
    for rec in table2.flush():
        feats = tracker.observe_flow(rec)
    assert feats.egress_zscore > 5


def test_anomaly_is_scored_before_it_joins_the_baseline():
    """Folding a flow in before scoring lets a spike inflate its own baseline.

    Each size gets a fresh tracker with identical history, because a single
    tracker would legitimately learn from the first anomaly before seeing the
    second.
    """

    def score(size: int) -> float:
        tracker = EntityTracker(warmup_samples=5)
        table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
        for i in range(30):
            table.add(_obs(i * 0.5, sport=40000 + i, length=800))
        for rec in table.flush():
            tracker.observe_flow(rec)
        spike = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
        spike.add(_obs(100.0, sport=59999, length=size))
        return [tracker.observe_flow(r) for r in spike.flush()][-1].egress_zscore

    assert score(600_000) > score(60_000), "a bigger anomaly must not score lower"


def test_rates_are_not_computed_over_a_microsecond_window():
    """Two packets a microsecond apart is one inter-arrival gap, not a rate.

    Real captures are full of back-to-back packets; the synthesiser never
    produced them, so an unfloored quotient reported two million packets per
    second on live traffic and read as a vertical scan.
    """
    from threatx.contracts.observation import Observation
    from threatx.features.plane_a import flow_features
    from threatx.flow.table import FlowTable

    def packet(ts_ns: int) -> Observation:
        return Observation(
            ts_ns=ts_ns,
            wall_ns=0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=40000,
            dst_port=443,
            proto=6,
            ip_version=4,
            l3_len=100,
            tcp_flags=0x18,
            ttl=64,
        )

    table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
    table.add(packet(0))
    table.add(packet(1_000))  # one microsecond later
    rec = table.flush()[0]

    values = flow_features(rec)
    assert values["duration_s"] < 0.001, "the window really is sub-millisecond"
    assert values["pkts_per_s"] <= 2_000, f"unfloored rate: {values['pkts_per_s']}"
    assert values["bytes_per_s"] <= 200_000
