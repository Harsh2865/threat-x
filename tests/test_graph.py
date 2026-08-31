from __future__ import annotations

from threatx.features.plane_b.graph import CommunicationGraph

NS = 1_000_000_000


def test_a_scanner_and_a_server_have_opposite_degree_ratios():
    """The shape the ratio exists to separate: one talks to many and is talked
    to by none, the other is the reverse."""
    graph = CommunicationGraph()
    for i in range(40):
        scan = graph.observe("10.0.0.9", f"10.0.1.{i}", i * NS)
    for i in range(40):
        graph.observe(f"10.0.2.{i}", "10.0.0.80", i * NS)
        graph.observe("10.0.0.80", f"10.0.2.{i}", i * NS)

    assert scan.out_degree == 40
    assert scan.in_degree == 0
    assert scan.degree_ratio == 1.0

    server = graph.observe("10.0.0.80", "10.0.2.0", 100 * NS)
    assert server.in_degree == 40
    assert server.degree_ratio < scan.degree_ratio


def test_beaconing_reuses_one_peer_and_scanning_does_not():
    graph = CommunicationGraph()
    for i in range(60):
        beacon = graph.observe("10.0.0.5", "185.1.1.1", i * 60 * NS)
    for i in range(60):
        scan = graph.observe("10.0.0.6", f"10.0.9.{i}", i * NS)

    assert beacon.peer_reuse == 60.0
    assert beacon.out_degree == 1
    assert scan.peer_reuse == 1.0
    assert scan.out_degree == 60
    assert beacon.new_peer_frac < scan.new_peer_frac


def test_clustering_separates_a_clique_from_a_fan():
    """User traffic clusters; a scan's targets have nothing to do with each
    other."""
    graph = CommunicationGraph()
    clique = ["10.0.3.1", "10.0.3.2", "10.0.3.3", "10.0.3.4"]
    for a in clique:
        for b in clique:
            if a != b:
                graph.observe(a, b, NS)
    clustered = graph.observe(clique[0], clique[1], 2 * NS)

    for i in range(20):
        fan = graph.observe("10.0.4.1", f"203.0.113.{i}", i * NS)

    assert clustered.clustering > 0.5
    assert fan.clustering == 0.0
    assert fan.bridging > clustered.bridging


def test_bridging_needs_more_than_two_peers():
    """Two unrelated peers is not a bridge, it is a host with two peers."""
    graph = CommunicationGraph()
    small = graph.observe("10.0.5.1", "10.0.5.2", NS)
    assert small.bridging == 0.0
    graph.observe("10.0.5.1", "10.0.5.3", NS)
    still_small = graph.observe("10.0.5.1", "10.0.5.4", NS)
    assert still_small.out_degree == 3
    assert still_small.bridging > 0.0


def test_mutual_frac_counts_peers_that_answered():
    graph = CommunicationGraph()
    graph.observe("10.0.6.1", "10.0.6.2", NS)
    graph.observe("10.0.6.1", "10.0.6.3", NS)
    one_way = graph.observe("10.0.6.1", "10.0.6.4", NS)
    assert one_way.mutual_frac == 0.0

    graph.observe("10.0.6.2", "10.0.6.1", 2 * NS)
    answered = graph.observe("10.0.6.1", "10.0.6.2", 3 * NS)
    assert 0.0 < answered.mutual_frac <= 1.0


def test_nodes_are_bounded_and_evictions_counted():
    """A gateway sees more addresses than any graph should hold."""
    graph = CommunicationGraph(node_capacity=64, peer_capacity=8)
    for i in range(500):
        graph.observe(f"10.1.{i // 256}.{i % 256}", f"10.2.{i // 256}.{i % 256}", i * NS)
    assert len(graph) <= 64
    assert graph.node_evictions > 0
    assert graph.stats()["nodes"] == len(graph)


def test_peers_are_bounded_per_node():
    graph = CommunicationGraph(node_capacity=1000, peer_capacity=16)
    for i in range(200):
        row = graph.observe("10.3.0.1", f"10.4.{i // 256}.{i % 256}", i * NS)
    assert row.out_degree <= 16


def test_direction_comes_from_the_initiator_not_the_flow_key():
    """The regression guard for the wiring, not for the graph.

    A FlowKey is canonically ordered so either direction of a conversation
    produces the same identity. Feeding the graph that order would assign
    in-degree and out-degree by address sort, making every degree feature noise.
    Both flows below share one key; only the initiator differs.
    """
    from threatx.config import load_config
    from threatx.contracts.observation import Observation
    from threatx.features.extractor import FeatureExtractor
    from threatx.flow.table import FlowTable

    LOW, HIGH = "10.0.0.1", "10.0.0.9"

    def packet(ts_s, src, dst, sport, dport):
        return Observation(
            ts_ns=int(ts_s * NS),
            wall_ns=0,
            src_ip=src,
            dst_ip=dst,
            src_port=sport,
            dst_port=dport,
            proto=6,
            ip_version=4,
            l3_len=500,
            tcp_flags=0x02,
            ttl=64,
        )

    def extract(initiator_low: bool):
        cfg = load_config("config/threatx.yaml")
        extractor = FeatureExtractor(cfg)
        table = FlowTable(active_timeout_s=1e6, idle_timeout_s=1e6)
        if initiator_low:
            table.add(packet(0.0, LOW, HIGH, 40000, 80))
        else:
            table.add(packet(0.0, HIGH, LOW, 40000, 80))
        for rec in table.flush():
            extractor.on_flow(rec)
        return extractor.graph

    low_initiates = extract(True)
    high_initiates = extract(False)

    assert low_initiates._nodes[LOW].out_peers, "the initiator must have an out edge"
    assert not low_initiates._nodes[LOW].in_peers
    assert high_initiates._nodes[LOW].in_peers, "the responder must have an in edge"
    assert not high_initiates._nodes[LOW].out_peers


def test_mutual_frac_is_unavailable_on_a_one_way_vantage():
    """It measures whether peers answered, which a one-way tap cannot see."""
    from threatx.contracts.enums import CaptureMode, Fidelity
    from threatx.contracts.features import REGISTRY

    spec = REGISTRY.get("graph_mutual_frac")
    assert spec.available(CaptureMode.BIDIRECTIONAL, Fidelity.FULL_PACKET)
    assert not spec.available(CaptureMode.EGRESS_ONLY, Fidelity.FULL_PACKET)
    assert not spec.available(CaptureMode.INGRESS_ONLY, Fidelity.FULL_PACKET)

    for name in ("graph_out_degree", "graph_clustering", "graph_bridging"):
        assert REGISTRY.get(name).available(CaptureMode.EGRESS_ONLY, Fidelity.FULL_PACKET)
