"""Per-entity aggregates: the plane-B feature source.

Two sides, because the two families need opposite views. Scanning, beaconing and
exfiltration are properties of a *source*, and are accumulated over sliding
windows as flow records arrive. Volumetric floods are properties of a
*destination* and need per-packet resolution with a one-second alerting window,
because a flood that is only visible after five seconds of aggregation has
already succeeded.

Both sides are LRU-bounded. An attacker who can make us track unbounded state is
an attacker who can exhaust the monitor, which would be a worse outcome than
missing the scan.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from threatx.contracts.enums import TCP_ACK, TCP_SYN
from threatx.contracts.flow import FlowRecord
from threatx.contracts.observation import Observation
from threatx.features.plane_b.entropy import WindowedEntropy
from threatx.features.plane_b.ewma import BaselineTable
from threatx.features.plane_b.sketches import MisraGries, ip_key
from threatx.features.plane_b.windows import SlidingCardinality, SlidingCounter, TumblingWindow

NS = 1_000_000_000

#: Source ports that reflect far more than they receive. A large share of a
#: victim's inbound bytes arriving from these is the amplification signature.
AMPLIFIER_PORTS = frozenset({53, 123, 161, 389, 1900, 11211, 19, 137})


@dataclass
class SourceState:
    """Sliding aggregates for one source address."""

    dst_hosts_60: SlidingCardinality = field(default_factory=lambda: SlidingCardinality(60))
    dst_hosts_600: SlidingCardinality = field(default_factory=lambda: SlidingCardinality(600))
    dst_ports_60: SlidingCardinality = field(default_factory=lambda: SlidingCardinality(60))
    dst_ports_600: SlidingCardinality = field(default_factory=lambda: SlidingCardinality(600))
    flows_60: SlidingCounter = field(default_factory=lambda: SlidingCounter(60))
    one_packet_flows_60: SlidingCounter = field(default_factory=lambda: SlidingCounter(60))
    unanswered_60: SlidingCounter = field(default_factory=lambda: SlidingCounter(60))
    bytes_out_60: SlidingCounter = field(default_factory=lambda: SlidingCounter(60))
    bytes_in_60: SlidingCounter = field(default_factory=lambda: SlidingCounter(60))
    long_flows_60: SlidingCounter = field(default_factory=lambda: SlidingCounter(60))
    dst_asns_600: SlidingCardinality = field(default_factory=lambda: SlidingCardinality(600))
    last_seen_ns: int = 0


@dataclass(slots=True)
class SourceFeatures:
    """What a source-side detector sees."""

    entity: str
    ts_ns: int
    distinct_dst_hosts_60s: float
    distinct_dst_hosts_600s: float
    distinct_dst_ports_60s: float
    distinct_dst_ports_600s: float
    flows_per_s_60s: float
    one_packet_flow_frac: float
    unanswered_flow_frac: float
    bytes_out_60s: float
    bytes_in_60s: float
    mean_bytes_per_flow: float
    out_in_ratio: float | None
    concurrent_long_flows: float
    egress_zscore: float
    baseline_ready: bool


@dataclass(slots=True)
class VictimFeatures:
    """What a volumetric detector sees, once per tumbling window."""

    entity: str
    ts_ns: int
    window_s: float
    packets_per_s: float
    bytes_per_s: float
    bytes_per_packet: float
    src_ip_entropy: float
    src_ip_entropy_normalized: float
    distinct_sources: float
    syn_frac: float
    syn_no_ack_frac: float
    amplifier_byte_share: float
    ttl_spread: float


class EntityTracker:
    def __init__(
        self,
        window_s: float = 1.0,
        source_capacity: int = 100_000,
        victim_capacity: int = 50_000,
        entropy_topk: int = 1024,
        ewma_alpha: float = 0.05,
        warmup_samples: int = 30,
        idle_windows_before_drop: int = 30,
    ) -> None:
        self.window = TumblingWindow(window_s)
        self.window_s = window_s
        self.source_capacity = source_capacity
        self.victim_capacity = victim_capacity
        self.entropy_topk = entropy_topk
        self.idle_windows_before_drop = idle_windows_before_drop
        self._sources: OrderedDict[str, SourceState] = OrderedDict()
        self._victims: OrderedDict[str, _VictimAccumulator] = OrderedDict()
        self.egress_baseline = BaselineTable(ewma_alpha, warmup_samples)
        self.heavy_destinations = MisraGries(256)
        self.source_evictions = 0
        self.victim_evictions = 0

    # -- packet plane: victim side -----------------------------------------

    def observe_packet(self, obs: Observation) -> list[VictimFeatures]:
        """Cheap per-packet update. Returns snapshots when a window closes."""
        closed: list[VictimFeatures] = []
        if self.window.tick(obs.ts_ns):
            closed = self._close_windows(obs.ts_ns)

        acc = self._victims.get(obs.dst_ip)
        if acc is None:
            if len(self._victims) >= self.victim_capacity:
                self._victims.popitem(last=False)
                self.victim_evictions += 1
            acc = _VictimAccumulator(self.entropy_topk)
            self._victims[obs.dst_ip] = acc
        else:
            self._victims.move_to_end(obs.dst_ip)
        acc.add(obs)
        self.heavy_destinations.add(ip_key(obs.dst_ip), obs.l3_len)
        return closed

    def _close_windows(self, now_ns: int) -> list[VictimFeatures]:
        out: list[VictimFeatures] = []
        idle: list[str] = []
        for ip, acc in self._victims.items():
            if acc.packets:
                out.append(acc.snapshot(ip, now_ns, self.window_s))
                acc.reset()
                acc.idle_windows = 0
            else:
                # Resetting an already-empty accumulator allocates a fresh
                # sketch for nothing, once per second per destination ever seen.
                acc.idle_windows += 1
                if acc.idle_windows > self.idle_windows_before_drop:
                    idle.append(ip)
        for ip in idle:
            del self._victims[ip]
        return out

    def flush_windows(self, now_ns: int) -> list[VictimFeatures]:
        return self._close_windows(now_ns)

    # -- flow plane: source side -------------------------------------------

    def observe_flow(self, rec: FlowRecord) -> SourceFeatures:
        src = rec.key.ip_a if rec.initiator != "b" else rec.key.ip_b
        dst = rec.key.ip_b if rec.initiator != "b" else rec.key.ip_a
        dport = rec.key.port_b if rec.initiator != "b" else rec.key.port_a
        fwd = rec.fwd if rec.initiator != "b" else rec.rev
        rev = rec.rev if rec.initiator != "b" else rec.fwd
        now = rec.last_seen_ns

        st = self._sources.get(src)
        if st is None:
            if len(self._sources) >= self.source_capacity:
                self._sources.popitem(last=False)
                self.source_evictions += 1
            st = SourceState()
            self._sources[src] = st
        else:
            self._sources.move_to_end(src)
        st.last_seen_ns = now

        dst_bytes = ip_key(dst)
        st.dst_hosts_60.add(now, dst_bytes)
        st.dst_hosts_600.add(now, dst_bytes)
        port_bytes = str(dport).encode()
        st.dst_ports_60.add(now, port_bytes)
        st.dst_ports_600.add(now, port_bytes)
        st.flows_60.add(now, 1.0)
        st.bytes_out_60.add(now, fwd.bytes_)
        st.bytes_in_60.add(now, rev.bytes_)
        if rec.packets <= 1:
            st.one_packet_flows_60.add(now, 1.0)
        if rev.packets == 0:
            st.unanswered_60.add(now, 1.0)
        if rec.flow_age_ns > 30 * NS:
            st.long_flows_60.add(now, 1.0)
        st.dst_asns_600.add(
            now, dst_bytes[: dst_bytes.rfind(b".")] if b"." in dst_bytes else dst_bytes
        )

        flows = st.flows_60.total(now)
        bytes_out = st.bytes_out_60.total(now)
        bytes_in = st.bytes_in_60.total(now)
        # Score against the baseline as it stood *before* this flow, then fold
        # the flow in. Updating first lets a large anomaly inflate its own
        # baseline and score itself down, which is exactly backwards.
        base = self.egress_baseline.get(src)
        egress_z = base.zscore(fwd.bytes_)
        baseline_ready = base.ready
        base.update(fwd.bytes_, now)

        return SourceFeatures(
            entity=src,
            ts_ns=now,
            distinct_dst_hosts_60s=st.dst_hosts_60.estimate(now),
            distinct_dst_hosts_600s=st.dst_hosts_600.estimate(now),
            distinct_dst_ports_60s=st.dst_ports_60.estimate(now),
            distinct_dst_ports_600s=st.dst_ports_600.estimate(now),
            flows_per_s_60s=flows / 60.0,
            one_packet_flow_frac=st.one_packet_flows_60.total(now) / max(flows, 1.0),
            unanswered_flow_frac=st.unanswered_60.total(now) / max(flows, 1.0),
            bytes_out_60s=bytes_out,
            bytes_in_60s=bytes_in,
            mean_bytes_per_flow=bytes_out / max(flows, 1.0),
            out_in_ratio=(bytes_out / bytes_in) if bytes_in > 0 else None,
            concurrent_long_flows=st.long_flows_60.total(now),
            egress_zscore=egress_z,
            baseline_ready=baseline_ready,
        )

    def __len__(self) -> int:
        return len(self._sources)


class _VictimAccumulator:
    """One tumbling window of inbound traffic to one destination."""

    __slots__ = (
        "packets",
        "bytes_",
        "syn",
        "syn_no_ack",
        "amplifier_bytes",
        "entropy",
        "ttl_min",
        "ttl_max",
        "_ttl_seen",
        "idle_windows",
    )

    def __init__(self, entropy_topk: int) -> None:
        self.entropy = WindowedEntropy(entropy_topk)
        self.idle_windows = 0
        self.reset()

    def reset(self) -> None:
        self.packets = 0
        self.bytes_ = 0
        self.syn = 0
        self.syn_no_ack = 0
        self.amplifier_bytes = 0
        self.ttl_min = 255
        self.ttl_max = 0
        self._ttl_seen = False
        self.entropy.clear()

    def add(self, obs: Observation) -> None:
        self.packets += 1
        self.bytes_ += obs.l3_len
        self.entropy.add(ip_key(obs.src_ip))
        if obs.tcp_flags is not None and obs.tcp_flags & TCP_SYN:
            self.syn += 1
            if not obs.tcp_flags & TCP_ACK:
                self.syn_no_ack += 1
        if obs.src_port in AMPLIFIER_PORTS:
            self.amplifier_bytes += obs.l3_len
        if obs.ttl is not None:
            self._ttl_seen = True
            if obs.ttl < self.ttl_min:
                self.ttl_min = obs.ttl
            if obs.ttl > self.ttl_max:
                self.ttl_max = obs.ttl

    def snapshot(self, entity: str, ts_ns: int, window_s: float) -> VictimFeatures:
        return VictimFeatures(
            entity=entity,
            ts_ns=ts_ns,
            window_s=window_s,
            packets_per_s=self.packets / window_s,
            bytes_per_s=self.bytes_ / window_s,
            bytes_per_packet=self.bytes_ / max(self.packets, 1),
            src_ip_entropy=self.entropy.entropy(),
            src_ip_entropy_normalized=self.entropy.normalized(),
            distinct_sources=self.entropy.distinct(),
            syn_frac=self.syn / max(self.packets, 1),
            syn_no_ack_frac=self.syn_no_ack / max(self.packets, 1),
            amplifier_byte_share=self.amplifier_bytes / max(self.bytes_, 1),
            ttl_spread=float(self.ttl_max - self.ttl_min) if self._ttl_seen else 0.0,
        )
