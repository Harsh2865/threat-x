"""Hand-rolled packet builders for tests and for a small Phase-1 demo capture.

Dependency-free on purpose: the golden captures that exercise the parser must
not be built by the same library the parser uses, or a shared misunderstanding
of a header layout would cancel out and the test would pass while both were
wrong.

This is *not* the Phase-2 traffic synthesiser. There is no ground-truth
manifest, no attack realism and no benign hard negatives here -- only enough
structure to exercise decapsulation, flow assembly and replay timing.
"""

from __future__ import annotations

import socket
import struct
from pathlib import Path

from threatx.ingest.pcap import PcapWriter

MAC_A = bytes.fromhex("020000000001")
MAC_B = bytes.fromhex("020000000002")


# -- layer 2 ----------------------------------------------------------------


def ethernet(
    payload: bytes, ethertype: int = 0x0800, src: bytes = MAC_A, dst: bytes = MAC_B
) -> bytes:
    return dst + src + struct.pack("!H", ethertype) + payload


def vlan(payload: bytes, vid: int, inner_type: int = 0x0800) -> bytes:
    """One 802.1Q tag body: TCI + inner ethertype.

    The TPID (0x8100, or 0x88a8 for the outer tag of a QinQ stack) lives in the
    *enclosing* header's ethertype field, so wrap this with
    ``ethernet(..., ethertype=0x8100)``. QinQ is two nested calls.
    """
    return struct.pack("!HH", vid & 0x0FFF, inner_type) + payload


def mpls(payload: bytes, labels: list[int]) -> bytes:
    out = b""
    for i, label in enumerate(labels):
        bottom = 1 if i == len(labels) - 1 else 0
        word = (label << 12) | (0 << 9) | (bottom << 8) | 64  # exp=0, bos, ttl=64
        out += struct.pack("!I", word)
    return out + payload


# -- layer 3 ----------------------------------------------------------------


def ipv4(
    payload: bytes,
    src: str,
    dst: str,
    proto: int,
    ttl: int = 64,
    ip_id: int = 0x1234,
    df: bool = True,
    more_frags: bool = False,
    frag_offset: int = 0,
) -> bytes:
    flags_frag = (0x4000 if df else 0) | (0x2000 if more_frags else 0) | (frag_offset & 0x1FFF)
    total_len = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id,
        flags_frag,
        ttl,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return hdr + payload


def ipv6(payload: bytes, src: str, dst: str, next_hdr: int, hop_limit: int = 64) -> bytes:
    return (
        struct.pack("!IHBB", 0x60000000, len(payload), next_hdr, hop_limit)
        + socket.inet_pton(socket.AF_INET6, src)
        + socket.inet_pton(socket.AF_INET6, dst)
        + payload
    )


def ipv6_ext(payload: bytes, next_hdr: int, ext_type: int = 60, ext_len: int = 0) -> bytes:
    """A destination-options / hop-by-hop style extension header."""
    body = bytes((ext_len + 1) * 8 - 2)
    return struct.pack("!BB", next_hdr, ext_len) + body + payload


# -- layer 4 ----------------------------------------------------------------


def tcp(
    payload: bytes = b"",
    sport: int = 12345,
    dport: int = 80,
    flags: int = 0x02,
    seq: int = 1,
    ack: int = 0,
    window: int = 64240,
    options: bytes = b"",
) -> bytes:
    if len(options) % 4:
        options += bytes(4 - len(options) % 4)
    doff = (20 + len(options)) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, doff << 4, flags, window, 0, 0)
    return hdr + options + payload


def udp(payload: bytes = b"", sport: int = 12345, dport: int = 53) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def gre(payload: bytes, inner_type: int = 0x0800, key: int | None = None) -> bytes:
    flags = 0x2000 if key is not None else 0
    hdr = struct.pack("!HH", flags, inner_type)
    if key is not None:
        hdr += struct.pack("!I", key)
    return hdr + payload


def vxlan(inner_frame: bytes, vni: int) -> bytes:
    return (
        struct.pack(
            "!BBBBBBBB", 0x08, 0, 0, 0, (vni >> 16) & 0xFF, (vni >> 8) & 0xFF, vni & 0xFF, 0
        )
        + inner_frame
    )


# -- convenience ------------------------------------------------------------


def dns_query(qname: str, qtype: int = 1) -> bytes:
    """A minimal DNS query. The question section is cleartext by design."""
    labels = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    return (
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)
    )


def tcp_syn(src: str, dst: str, sport: int, dport: int, ttl: int = 64) -> bytes:
    return ethernet(ipv4(tcp(sport=sport, dport=dport, flags=0x02), src, dst, 6, ttl=ttl))


def tcp_data(
    src: str, dst: str, sport: int, dport: int, payload: bytes, flags: int = 0x18
) -> bytes:
    return ethernet(ipv4(tcp(payload, sport=sport, dport=dport, flags=flags), src, dst, 6))


def udp_packet(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    return ethernet(ipv4(udp(payload, sport=sport, dport=dport), src, dst, 17))


def write_pcap(path: str | Path, packets: list[tuple[int, bytes]], linktype: int = 1) -> Path:
    """``packets`` is [(ts_ns, frame_bytes), ...] in ascending time order."""
    p = Path(path)
    with PcapWriter(p, linktype=linktype) as w:
        for ts_ns, data in packets:
            w.write(ts_ns, data)
    return p


def make_demo_capture(path: str | Path, seconds: int = 30) -> Path:
    """A small mixed capture so Phase 1 has something to replay.

    Contains, deliberately: a periodic client (the shape a beacon detector will
    later have to distinguish from an NTP client), a bursty web session, a port
    sweep, and DNS. No labels, no manifest -- that arrives in Phase 2.
    """
    pkts: list[tuple[int, bytes]] = []
    ns = 1_000_000_000

    # Periodic check-in every 2 s, near-identical sizes.
    for i in range(seconds // 2):
        t = i * 2 * ns
        sport = 40000 + i
        pkts.append((t, tcp_syn("10.4.19.32", "185.203.116.44", sport, 443)))
        pkts.append(
            (t + 20_000_000, tcp_data("10.4.19.32", "185.203.116.44", sport, 443, bytes(512)))
        )
        pkts.append(
            (
                t + 45_000_000,
                tcp_data("185.203.116.44", "10.4.19.32", 443, sport, bytes(486), flags=0x18),
            )
        )

    # Bursty browsing: many packets, irregular gaps, varied sizes.
    for i in range(seconds * 6):
        t = int(i * 0.16 * ns) + (i % 7) * 3_000_000
        size = 200 + (i * 137) % 1200
        pkts.append((t, tcp_data("10.4.19.50", "93.184.216.34", 51000 + (i % 5), 443, bytes(size))))

    # Vertical port sweep: one source, many ports, one packet each.
    for i in range(300):
        t = int(10 * ns + i * 0.01 * ns)
        pkts.append((t, tcp_syn("10.4.19.77", "10.4.20.10", 55000, 1 + i, ttl=48)))

    # DNS lookups.
    for i in range(seconds):
        t = i * ns + 500_000_000
        name = f"host{i}.example.com"
        pkts.append((t, udp_packet("10.4.19.50", "10.4.0.53", 33000 + i, 53, dns_query(name))))

    pkts.sort(key=lambda x: x[0])
    return write_pcap(path, pkts)
