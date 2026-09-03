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
from threatx.features.plane_b.graph import CommunicationGraph
from threatx.features.plane_c.dns import DnsTracker
from threatx.features.plane_c.quic import QuicTracker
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
    #: This host answers DNS for other clients, so the lookups on it are the
    #: network's rather than its own.
    is_resolver: bool = False

    def available(self, name: str) -> bool:
        return name in self.values and name not in self.unavailable

    def get(self, name: str, default: float = 0.0) -> float:
        return self.values.get(name, default)


class FeatureExtractor:
    """Owns the entity and protocol trackers for one capture."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.graph = CommunicationGraph(
            node_capacity=config.sketches.graph_nodes,
            peer_capacity=config.sketches.graph_peers,
        )
        self.entities = EntityTracker(
            window_s=float(config.sketches.windows_s[0]),
            entropy_topk=config.sketches.entropy_topk,
            ewma_alpha=config.sketches.ewma_alpha,
        )
        self.dns = DnsTracker()
        self.tls = TlsTracker()
        self.quic = QuicTracker()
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
        elif obs.payload_kind == "quic":
            result = self.quic.observe(obs)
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

        # The flow key is canonically ordered so either direction produces the
        # same identity, which is what makes it a key and exactly what an
        # adjacency needs not to use: fed the key's own order, in-degree and
        # out-degree would be assigned by address sort. Direction comes from the
        # initiator, and when it could not be inferred the graph is left alone
        # rather than given a guess.
        initiator_is_a = rec.initiator != "b"
        graph_src = rec.key.ip_a if initiator_is_a else rec.key.ip_b
        graph_dst = rec.key.ip_b if initiator_is_a else rec.key.ip_a
        graph = self.graph.observe(graph_src, graph_dst, rec.last_seen_ns)
        values.update(
            {
                "graph_out_degree": graph.out_degree,
                "graph_in_degree": graph.in_degree,
                "graph_degree_ratio": graph.degree_ratio,
                "graph_new_peer_frac": graph.new_peer_frac,
                "graph_peer_reuse": graph.peer_reuse,
                "graph_clustering": graph.clustering,
                "graph_bridging": graph.bridging,
                "graph_mutual_frac": graph.mutual_frac,
            }
        )
        if rec.capture_mode is not CaptureMode.BIDIRECTIONAL:
            unavailable.add("graph_mutual_frac")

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
                elif name in ("tls_sni", "quic_sni"):
                    sni = str(value)
                elif name in ("tls_ja3_hash", "quic_ja3_hash"):
                    # Both are the JA3 construction over a ClientHello; the only
                    # difference is whether TCP or QUIC carried it. They share
                    # the row field so a fingerprint seen over both transports
                    # is one entity downstream rather than two.
                    ja3 = str(value)
                elif isinstance(value, (int, float)):
                    values[name] = float(value)

        initiator_is_a = rec.initiator != "b"
        self.rows_emitted += 1
        return FeatureRow(
            flow_id=rec.flow_id,
            ts_ns=rec.last_seen_ns,
            is_resolver=self.dns.is_resolver(rec.key.ip_a if initiator_is_a else rec.key.ip_b),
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

#: Graph position. Separate from the source columns because two of them are only
#: meaningful when both directions are visible, and the registry has to say so.
_GRAPH_COLUMNS: tuple[tuple[str, str, str, str], ...] = (
    ("graph_out_degree", "float", "distinct hosts this source contacted", "count"),
    ("graph_in_degree", "float", "distinct hosts that contacted this source", "count"),
    (
        "graph_degree_ratio",
        "float",
        "outbound against inbound degree; a scanner talks to many and is talked to by none",
        "ratio",
    ),
    (
        "graph_new_peer_frac",
        "float",
        "share of this host's flows that reached a first-time peer",
        "ratio",
    ),
    (
        "graph_peer_reuse",
        "float",
        "contacts per distinct peer; beaconing repeats, scanning does not",
        "ratio",
    ),
    (
        "graph_clustering",
        "float",
        "how much this host's peers talk to each other; user traffic clusters, scans do not",
        "ratio",
    ),
    (
        "graph_bridging",
        "float",
        "local stand-in for betweenness: peers that do not know each other",
        "ratio",
    ),
)

#: Needs both directions to mean anything -- a one-way vantage drives it to zero
#: for reasons that have nothing to do with the host.
_GRAPH_BIDI_COLUMNS: tuple[tuple[str, str, str, str], ...] = (
    ("graph_mutual_frac", "float", "share of peers that talked back", "ratio"),
)


def _register_source_features() -> None:
    from threatx.contracts.features import FeatureSpec

    for name, dtype, desc, unit in _SOURCE_COLUMNS + _GRAPH_COLUMNS:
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

    for name, dtype, desc, unit in _GRAPH_BIDI_COLUMNS:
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
                valid_modes=frozenset({CaptureMode.BIDIRECTIONAL}),
            )
        )


_register_source_features()
