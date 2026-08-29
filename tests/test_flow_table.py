"""Flow assembly: canonical keying, streaming windows, bounded memory."""

from __future__ import annotations

from threatx.contracts.enums import CaptureMode, Direction, Fidelity, ObservedDirections
from threatx.contracts.flow import FlowKey
from threatx.contracts.observation import Observation
from threatx.flow.table import FlowTable

S = 1_000_000_000  # one second in ns


def obs(
    ts_s: float,
    src="10.4.19.32",
    dst="185.203.116.44",
    sport=51422,
    dport=443,
    proto=6,
    length=500,
    flags=None,
) -> Observation:
    return Observation(
        ts_ns=int(ts_s * S),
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


def table(**kw) -> FlowTable:
    defaults = dict(
        capacity=1024,
        active_timeout_s=5.0,
        idle_timeout_s=15.0,
        sweep_interval_s=0.1,
        splt_n=20,
        capture_mode=CaptureMode.BIDIRECTIONAL,
        fidelity=Fidelity.FULL_PACKET,
    )
    defaults.update(kw)
    return FlowTable(**defaults)


# -- canonical keying -------------------------------------------------------


def test_key_is_direction_independent():
    """A->B and B->A must collapse into one record in every capture mode."""
    k1, d1 = FlowKey.from_packet("10.0.0.1", 1000, "10.0.0.2", 443, 6, 4)
    k2, d2 = FlowKey.from_packet("10.0.0.2", 443, "10.0.0.1", 1000, 6, 4)
    assert k1 == k2
    assert k1.flow_id() == k2.flow_id()
    assert d1 is Direction.FWD and d2 is Direction.REV


def test_key_ordering_is_by_packed_address_not_string():
    """String ordering would put "10.0.0.9" after "10.0.0.10"."""
    k1, _ = FlowKey.from_packet("10.0.0.9", 1, "10.0.0.10", 2, 6, 4)
    k2, _ = FlowKey.from_packet("10.0.0.10", 2, "10.0.0.9", 1, 6, 4)
    assert k1 == k2


def test_ipv6_keys_do_not_collide_with_ipv4():
    k4, _ = FlowKey.from_packet("10.0.0.1", 1, "10.0.0.2", 2, 6, 4)
    k6, _ = FlowKey.from_packet("2001:db8::1", 1, "2001:db8::2", 2, 6, 6)
    assert k4.flow_id() != k6.flow_id()


# -- streaming windows ------------------------------------------------------


def test_active_timeout_emits_partial_records():
    """The heart of constraint (c): a long flow yields records while it runs,
    not one report when it ends."""
    t = table(active_timeout_s=1.0, idle_timeout_s=30.0)
    records = []
    for i in range(40):  # 4 seconds at 10 pps
        records.extend(t.add(obs(i * 0.1)))

    partials = [r for r in records if not r.is_final]
    assert len(partials) >= 3, "no partial records: the pipeline is batch, not streaming"
    assert all(r.close_reason == "active_timeout" for r in partials)
    assert [r.window_index for r in partials] == list(range(len(partials)))


def test_window_counters_reset_but_flow_context_persists():
    """IPFIX semantics: each partial describes its own window."""
    t = table(active_timeout_s=1.0, idle_timeout_s=30.0)
    records = []
    for i in range(30):
        records.extend(t.add(obs(i * 0.1, length=100)))
    partials = [r for r in records if not r.is_final]
    assert len(partials) >= 2
    # Each window counts only its own packets, so none accumulates the total.
    assert all(r.packets < 30 for r in partials)
    # But flow identity is stable across windows.
    assert len({r.flow_id for r in partials}) == 1


def test_idle_timeout_emits_final_record():
    t = table(active_timeout_s=30.0, idle_timeout_s=2.0)
    out = []
    out.extend(t.add(obs(0.0)))
    out.extend(t.add(obs(0.5)))
    out.extend(t.add(obs(10.0, sport=9999)))  # advances the clock, different flow
    finals = [r for r in out if r.is_final and r.close_reason == "idle_timeout"]
    assert len(finals) == 1
    assert finals[0].packets == 2


def test_fin_closes_the_flow_early():
    """Closing on FIN tightens detection latency on short connections."""
    t = table()
    out = []
    out.extend(t.add(obs(0.0, flags=0x02)))  # SYN
    out.extend(
        t.add(obs(0.1, src="185.203.116.44", dst="10.4.19.32", sport=443, dport=51422, flags=0x12))
    )
    out.extend(t.add(obs(0.2, flags=0x11)))  # FIN+ACK
    out.extend(
        t.add(obs(0.3, src="185.203.116.44", dst="10.4.19.32", sport=443, dport=51422, flags=0x11))
    )
    finals = [r for r in out if r.close_reason == "fin"]
    assert len(finals) == 1
    assert finals[0].is_final


def test_rst_closes_the_flow():
    t = table()
    out = list(t.add(obs(0.0, flags=0x02)))
    out += list(t.add(obs(0.1, flags=0x04)))  # RST
    assert any(r.close_reason == "rst" for r in out)


# -- bounded memory ---------------------------------------------------------


def test_eviction_under_table_pressure_is_counted():
    """A table that silently forgets flows produces silently wrong features."""
    t = table(capacity=3, idle_timeout_s=1000.0, active_timeout_s=1000.0)
    out = []
    for i in range(10):
        out.extend(t.add(obs(i * 0.001, sport=40000 + i)))
    assert len(t) <= 3
    assert t.stats.evictions == 7
    assert sum(1 for r in out if r.close_reason == "evicted") == 7


def test_flush_emits_everything_remaining():
    t = table()
    for i in range(5):
        t.add(obs(i * 0.01, sport=40000 + i))
    finals = t.flush()
    assert len(finals) == 5
    assert all(r.is_final and r.close_reason == "flush" for r in finals)
    assert len(t) == 0


# -- record content ---------------------------------------------------------


def test_initiator_inferred_from_syn():
    t = table()
    t.add(obs(0.0, flags=0x02))
    t.add(obs(0.1, src="185.203.116.44", dst="10.4.19.32", sport=443, dport=51422, flags=0x12))
    rec = t.flush()[0]
    assert rec.initiator == "a"
    five = rec.key.as_five_tuple(rec.initiator)
    assert five["src_ip"] == "10.4.19.32" and five["dst_port"] == 443


def test_observed_directions_reflects_what_was_actually_seen():
    """Per-flow degradation: an asymmetrically routed flow is one-sided even
    with a bidirectional tap (research-file gap XII.7)."""
    t = table()
    t.add(obs(0.0))
    t.add(obs(0.1))
    rec = t.flush()[0]
    assert rec.observed_directions is ObservedDirections.FWD
    assert rec.bytes_ratio_out_in is None  # cannot be computed; not faked as 0


def test_bidirectional_flow_computes_byte_ratio():
    """The brief names outbound:inbound byte ratio directly in detection (f)."""
    t = table()
    t.add(obs(0.0, length=1000))
    t.add(obs(0.1, src="185.203.116.44", dst="10.4.19.32", sport=443, dport=51422, length=250))
    rec = t.flush()[0]
    assert rec.observed_directions is ObservedDirections.BOTH
    assert rec.bytes_ratio_out_in == 4.0


def test_splt_captures_flow_prefix_with_signed_lengths():
    t = table(splt_n=5)
    t.add(obs(0.0, length=100))
    t.add(obs(0.01, src="185.203.116.44", dst="10.4.19.32", sport=443, dport=51422, length=200))
    t.add(obs(0.02, length=300))
    rec = t.flush()[0]
    assert len(rec.splt) == 3
    assert [ln for ln, _ in rec.splt] == [100, -200, 300]
    assert rec.splt_valid is True


def test_splt_marked_invalid_under_sampling():
    """A model must never train on a zero-padded phantom SPLT."""
    t = table(fidelity=Fidelity.SAMPLED_1_IN_N)
    t.add(obs(0.0))
    assert t.flush()[0].splt_valid is False


def test_iat_cv_separates_periodic_from_bursty():
    """iat_cv is the workhorse beaconing scalar; this is its sanity check."""
    # Long timeouts so the whole series lands in one window: this test is about
    # the statistic, not about windowing.
    periodic = table(active_timeout_s=1e6, idle_timeout_s=1e6)
    for i in range(20):
        periodic.add(obs(i * 1.0))
    cv_periodic = periodic.flush()[0].fwd.iat_cv

    bursty = table(active_timeout_s=1e6, idle_timeout_s=1e6)
    gaps = [0.01, 0.02, 3.0, 0.01, 5.0, 0.03, 0.01, 8.0, 0.02, 0.01]
    ts = 0.0
    for gap in gaps * 2:
        ts += gap
        bursty.add(obs(ts))
    cv_bursty = bursty.flush()[0].fwd.iat_cv

    assert cv_periodic < 0.05
    assert cv_bursty > 1.0


def test_icmp_collapses_into_one_flow_per_host_pair():
    """No ports on ICMP; inventing them would fragment the flow table."""
    t = table()
    for i in range(5):
        t.add(obs(i * 0.1, sport=None, dport=None, proto=1))
    assert len(t.flush()) == 1
