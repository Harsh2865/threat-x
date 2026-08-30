"""Assembles the three planes into one row per flow record.

Plane A comes from the flow record itself, plane B from the entity trackers, and
plane C from whichever protocol metadata was seen on that flow. Rows carry the
availability mask, so a consumer can tell a measured zero from a value this
capture mode could never have produced.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from threatx.config import Config
from threatx.contracts.enums import CaptureMode, Fidelity, ObservedDirections
from threatx.contracts.features import REGISTRY
from threatx.contracts.flow import FlowKey, FlowRecord
from threatx.contracts.observation import Observation
from threatx.features.plane_a import FLOW_FEATURE_NAMES, availability_mask, flow_features
from threatx.features.plane_b.entities import EntityTracker, SourceFeatures, VictimFeatures
from threatx.features.plane_c.dns import DnsTracker
from threatx.features.plane_c.tls import TlsTracker


@dataclass
class FeatureRow:
    flow_id: str
    ts_ns: int
    src_ip: str
    dst_ip: str
    dst_port: int | None
    protocol: int
    capture_mode: CaptureMode
    fidelity: Fidelity
    values: dict[str, float] = field(default_factory=dict)
    unavailable: set[str] = field(default_factory=set)
    source: SourceFeatures | None = None
    sni: str = ""
    ja3: str = ""
    qname: str = ""

    def available(self, name: str) -> bool:
        return name in self.values and name not in self.unavailable

    def get(self, name: str, default: float = 0.0) -> float:
        return self.values.get(name, default)


class FeatureExtractor:
    """Owns the entity and protocol trackers for one capture."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.entities = EntityTracker(
            window_s=float(config.sketches.windows_s[0]),
            entropy_topk=config.sketches.entropy_topk,
            ewma_alpha=config.sketches.ewma_alpha,
        )
        self.dns = DnsTracker()
        self.tls = TlsTracker()
        # Protocol metadata arrives on a packet; the flow record that carries it
        # is emitted later, so it is parked against the flow until then.
        self._pending: OrderedDict[str, dict] = OrderedDict()
        self._pending_cap = 100_000
        self.rows_emitted = 0

    def observe(self, obs: Observation) -> list[VictimFeatures]:
        """Per-packet update. Returns victim windows that just closed."""
        closed = self.entities.observe_packet(obs)
        if obs.payload_kind == "dns":
            result = self.dns.observe(obs)
            if result is not None:
                query, feats = result
                self._park(obs, {**feats, "_qname": query.qname})
        elif obs.payload_kind == "tls":
            result = self.tls.observe(obs)
            if result is not None:
                hello, feats = result
                self._park(obs, feats)
        return closed

    def _park(self, obs: Observation, feats: dict) -> None:
        key, _ = FlowKey.from_packet(
            obs.src_ip, obs.src_port, obs.dst_ip, obs.dst_port, obs.proto, obs.ip_version
        )
        flow_id = key.flow_id()
        if flow_id not in self._pending and len(self._pending) >= self._pending_cap:
            self._pending.popitem(last=False)
        self._pending[flow_id] = feats

    def on_flow(self, rec: FlowRecord) -> FeatureRow:
        source = self.entities.observe_flow(rec)
        values = flow_features(rec)
        mask = availability_mask(
            rec.capture_mode,
            rec.fidelity,
            rec.observed_directions is ObservedDirections.BOTH,
            rec.splt_valid,
        )
        unavailable = {n for n, ok in zip(FLOW_FEATURE_NAMES, mask, strict=True) if not ok}

        values.update(
            {
                "src_distinct_dst_hosts_60s": source.distinct_dst_hosts_60s,
                "src_distinct_dst_hosts_600s": source.distinct_dst_hosts_600s,
                "src_distinct_dst_ports_60s": source.distinct_dst_ports_60s,
                "src_distinct_dst_ports_600s": source.distinct_dst_ports_600s,
                "src_flows_per_s": source.flows_per_s_60s,
                "src_one_packet_flow_frac": source.one_packet_flow_frac,
                "src_unanswered_flow_frac": source.unanswered_flow_frac,
                "src_bytes_out_60s": source.bytes_out_60s,
                "src_bytes_in_60s": source.bytes_in_60s,
                "src_out_in_ratio": source.out_in_ratio if source.out_in_ratio is not None else 0.0,
                "src_concurrent_long_flows": source.concurrent_long_flows,
                "src_egress_zscore": source.egress_zscore,
            }
        )
        if source.out_in_ratio is None:
            unavailable.add("src_out_in_ratio")
        if not source.baseline_ready:
            # A baseline that has not warmed up is not a measurement.
            unavailable.add("src_egress_zscore")

        sni = ja3 = qname = ""
        parked = self._pending.pop(rec.flow_id, None)
        if parked:
            for name, value in parked.items():
                if name == "_qname":
                    qname = str(value)
                elif name == "tls_sni":
                    sni = str(value)
                elif name == "tls_ja3_hash":
                    ja3 = str(value)
                elif isinstance(value, (int, float)):
                    values[name] = float(value)

        initiator_is_a = rec.initiator != "b"
        self.rows_emitted += 1
        return FeatureRow(
            flow_id=rec.flow_id,
            ts_ns=rec.last_seen_ns,
            src_ip=rec.key.ip_a if initiator_is_a else rec.key.ip_b,
            dst_ip=rec.key.ip_b if initiator_is_a else rec.key.ip_a,
            dst_port=rec.key.port_b if initiator_is_a else rec.key.port_a,
            protocol=rec.key.proto,
            capture_mode=rec.capture_mode,
            fidelity=rec.fidelity,
            values=values,
            unavailable=unavailable,
            source=source,
            sni=sni,
            ja3=ja3,
            qname=qname,
        )

    def column_names(self) -> list[str]:
        """Stable column order for a feature matrix."""
        return sorted(set(REGISTRY.names()))


_SOURCE_COLUMNS: tuple[tuple[str, str, str, str], ...] = (
    ("src_distinct_dst_hosts_60s", "float", "distinct destinations in the last minute", "count"),
    ("src_distinct_dst_hosts_600s", "float", "distinct destinations over ten minutes", "count"),
    (
        "src_distinct_dst_ports_60s",
        "float",
        "distinct destination ports in the last minute",
        "count",
    ),
    (
        "src_distinct_dst_ports_600s",
        "float",
        "distinct destination ports over ten minutes",
        "count",
    ),
    ("src_flows_per_s", "float", "flow rate from this source", "1/s"),
    ("src_one_packet_flow_frac", "float", "share of flows that never got a second packet", "ratio"),
    ("src_unanswered_flow_frac", "float", "share of flows that got no reply at all", "ratio"),
    ("src_bytes_out_60s", "float", "bytes sent by this source in the last minute", "bytes"),
    ("src_bytes_in_60s", "float", "bytes received by this source in the last minute", "bytes"),
    ("src_out_in_ratio", "float", "outbound to inbound ratio for this source", "ratio"),
    (
        "src_concurrent_long_flows",
        "float",
        "flows lasting over 30 s; the slow-HTTP signal",
        "count",
    ),
    ("src_egress_zscore", "float", "upload volume against this host's own baseline", "sigma"),
)


def _register_source_features() -> None:
    from threatx.contracts.features import FeatureSpec

    for name, dtype, desc, unit in _SOURCE_COLUMNS:
        if name in REGISTRY:
            continue
        REGISTRY.register(
            FeatureSpec(
                name=name,
                plane="B",
                dtype=dtype,
                description=desc,
                unit=unit,
                min_fidelity=Fidelity.FLOW_RECORD,
            )
        )


_register_source_features()
