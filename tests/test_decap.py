"""Encapsulation handling -- research-file gap XII.3.

A parser that assumes plain Ethernet/IPv4 silently drops or misparses a large
fraction of real gateway and peering traffic. Each case here is a golden frame
built by hand, so the parser and its fixtures share no third-party code path.
"""

from __future__ import annotations

from threatx.contracts.observation import IngestStats
from threatx.ingest.decap import PacketParser
from threatx.testing import pcapgen as g


def parse(frame: bytes, linktype: int = 1):
    return PacketParser().parse(frame, linktype, ts_ns=0, wall_ns=0, stats=IngestStats())


def test_plain_ipv4_tcp():
    obs = parse(g.tcp_syn("10.4.19.32", "185.203.116.44", 51422, 443))
    assert (obs.src_ip, obs.dst_ip) == ("10.4.19.32", "185.203.116.44")
    assert (obs.src_port, obs.dst_port) == (51422, 443)
    assert obs.proto == 6 and obs.ip_version == 4
    assert obs.tcp_flags == 0x02  # SYN
    assert obs.ttl == 64
    assert obs.encap == ()


def test_single_vlan_tag():
    inner = g.ipv4(g.tcp(sport=1000, dport=80), "10.1.1.1", "10.1.1.2", 6)
    frame = g.ethernet(g.vlan(inner, vid=100), ethertype=0x8100)
    obs = parse(frame)
    assert obs.src_ip == "10.1.1.1" and obs.dst_port == 80
    assert "vlan:100" in obs.encap


def test_qinq_double_tag():
    """Provider bridging: two stacked tags. Common on carrier handoffs."""
    inner = g.ipv4(g.tcp(sport=1000, dport=443), "10.2.2.1", "10.2.2.2", 6)
    frame = g.ethernet(g.vlan(g.vlan(inner, vid=100), vid=200, inner_type=0x8100), ethertype=0x88A8)
    obs = parse(frame)
    assert obs.src_ip == "10.2.2.1" and obs.dst_port == 443
    assert "vlan:200" in obs.encap and "vlan:100" in obs.encap


def test_mpls_label_stack():
    """MPLS carries no protocol id, so the parser infers IP version from the
    first nibble after the bottom-of-stack label."""
    inner = g.ipv4(g.udp(sport=5000, dport=53), "10.3.3.1", "10.3.3.2", 17)
    frame = g.ethernet(g.mpls(inner, labels=[16, 24]), ethertype=0x8847)
    obs = parse(frame)
    assert obs.src_ip == "10.3.3.1" and obs.dst_port == 53
    assert "mpls:16" in obs.encap and "mpls:24" in obs.encap


def test_gre_tunnel():
    inner = g.ipv4(g.tcp(sport=2000, dport=22), "192.168.1.5", "192.168.1.9", 6)
    outer = g.ipv4(g.gre(inner, inner_type=0x0800), "10.5.5.1", "10.5.5.2", 47)
    obs = parse(g.ethernet(outer))
    # The inner flow is the one that matters; the tunnel is context.
    assert (obs.src_ip, obs.dst_ip) == ("192.168.1.5", "192.168.1.9")
    assert obs.dst_port == 22
    assert "gre" in obs.encap


def test_gre_with_key_field():
    inner = g.ipv4(g.tcp(sport=2001, dport=445), "192.168.2.5", "192.168.2.9", 6)
    outer = g.ipv4(g.gre(inner, inner_type=0x0800, key=0xDEADBEEF), "10.5.5.1", "10.5.5.2", 47)
    obs = parse(g.ethernet(outer))
    assert obs.dst_port == 445, "optional GRE key field mis-sized the header"


def test_vxlan_overlay():
    """Datacentre overlay: UDP/4789, then a complete inner Ethernet frame."""
    inner_frame = g.ethernet(g.ipv4(g.tcp(sport=3000, dport=8080), "172.16.0.1", "172.16.0.2", 6))
    outer = g.ipv4(
        g.udp(g.vxlan(inner_frame, vni=5001), sport=45000, dport=4789), "10.6.6.1", "10.6.6.2", 17
    )
    obs = parse(g.ethernet(outer))
    assert (obs.src_ip, obs.dst_ip) == ("172.16.0.1", "172.16.0.2")
    assert obs.dst_port == 8080
    assert "vxlan:5001" in obs.encap


def test_ipv6_plain():
    frame = g.ethernet(
        g.ipv6(g.tcp(sport=4000, dport=443), "2001:db8::1", "2001:db8::2", 6), ethertype=0x86DD
    )
    obs = parse(frame)
    assert obs.ip_version == 6
    assert obs.src_ip == "2001:db8::1"
    assert obs.dst_port == 443


def test_ipv6_extension_header_chain():
    """Destination-options header between IPv6 and TCP. A parser that does not
    walk the chain reads the extension header as if it were TCP."""
    tcp = g.tcp(sport=4001, dport=993)
    frame = g.ethernet(
        g.ipv6(g.ipv6_ext(tcp, next_hdr=6), "2001:db8::a", "2001:db8::b", next_hdr=60),
        ethertype=0x86DD,
    )
    obs = parse(frame)
    assert obs.proto == 6, "extension header chain not walked"
    assert obs.dst_port == 993
    assert any(e.startswith("ip6ext") for e in obs.encap)


def test_ipv4_first_fragment_parses_l4():
    frame = g.ethernet(
        g.ipv4(g.tcp(sport=5000, dport=80), "10.7.7.1", "10.7.7.2", 6, more_frags=True, df=False)
    )
    obs = parse(frame)
    assert obs.is_fragment is True
    assert obs.dst_port == 80  # first fragment carries the transport header


def test_ipv4_later_fragment_has_no_ports():
    """Later fragments have no transport header. Inventing ports here would
    corrupt flow keying; we mark the packet and move on."""
    frame = g.ethernet(
        g.ipv4(bytes(64), "10.7.7.1", "10.7.7.2", 6, more_frags=False, frag_offset=185, df=False)
    )
    obs = parse(frame)
    assert obs.is_fragment is True
    assert obs.src_port is None and obs.dst_port is None


def test_arp_is_not_ip_traffic():
    assert parse(g.ethernet(bytes(28), ethertype=0x0806)) is None


def test_stats_count_encapsulations_and_fragments():
    stats = IngestStats()
    parser = PacketParser()
    inner = g.ipv4(g.tcp(sport=1000, dport=80), "10.1.1.1", "10.1.1.2", 6)
    parser.parse(g.ethernet(g.vlan(inner, vid=7), ethertype=0x8100), 1, 0, 0, stats)
    parser.parse(
        g.ethernet(g.ipv4(bytes(32), "10.1.1.1", "10.1.1.2", 6, frag_offset=100, df=False)),
        1,
        0,
        0,
        stats,
    )
    parser.parse(g.ethernet(bytes(28), ethertype=0x0806), 1, 0, 0, stats)
    assert stats.encap_counts.get("vlan") == 1
    assert stats.fragments_seen == 1
    assert stats.unsupported_l3 == 1
    assert stats.packets_parsed == 2


def test_raw_ip_linktype():
    """Some captures have no link layer at all (linktype 101)."""
    obs = parse(g.ipv4(g.tcp(sport=1, dport=2), "10.8.8.1", "10.8.8.2", 6), linktype=101)
    assert obs.src_ip == "10.8.8.1"


def test_malformed_frame_is_counted_not_crashed():
    stats = IngestStats()
    assert PacketParser().parse(b"\x00\x01\x02", 1, 0, 0, stats) is None
    assert stats.packets_in == 1
    assert stats.packets_parsed == 0
