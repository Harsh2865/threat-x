"""Zero-copy packet header parser with full encapsulation handling.

DESIGN NOTE -- why not dpkt.
The execution plan named dpkt for the hot path. Two reasons this hand-rolled
parser replaces it:

1. Constraint (b) enforcement. dpkt eagerly materialises payload objects for
   every layer, so "the enclave never held the payload" stops being a property
   we can demonstrate. Here, payload bytes are reached exactly once, through
   ``PayloadBudgetGuard``, and everything else is a length.
2. Speed. We only need header fields, so ``struct.unpack_from`` over a
   ``memoryview`` avoids the per-layer object allocation dpkt performs.

Research-file gap XII.3: a real gateway or peering link carries VLAN, QinQ,
MPLS, GRE, VXLAN, IPv6 with extension headers, and fragments. A parser that
assumes plain Ethernet/IPv4 silently drops or misparses a large fraction of
realistic traffic. All of the above are handled here and each has a golden-pcap
test in tests/test_decap.py.
"""

from __future__ import annotations

import socket
import struct
from zlib import crc32

from threatx.contracts.enums import Direction, Fidelity
from threatx.contracts.observation import IngestStats, Observation
from threatx.guards import PayloadBudgetGuard

# -- link types (libpcap) ---------------------------------------------------
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229

# -- ethertypes -------------------------------------------------------------
ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
ETH_VLAN = 0x8100
ETH_QINQ = 0x88A8
ETH_QINQ_ALT = 0x9100
ETH_IPV6 = 0x86DD
ETH_MPLS_UC = 0x8847
ETH_MPLS_MC = 0x8848
ETH_TEB = 0x6558  # transparent ethernet bridging, used by GRE

# -- protocol numbers -------------------------------------------------------
IP_ICMP = 1
IP_TCP = 6
IP_UDP = 17
IP_IPV6 = 41
IP_GRE = 47
IP_ICMPV6 = 58
IP_SCTP = 132

VXLAN_PORT = 4789
GENEVE_PORT = 6081

#: IPv6 extension headers we skip over to reach the transport header.
_IPV6_EXT = {0, 43, 44, 51, 60, 135}

_MAX_DECAP_DEPTH = 4  # GRE-in-GRE-in-VXLAN is pathological; bound it

_u16 = struct.Struct("!H")
_ipv4_hdr = struct.Struct("!BBHHHBBH4s4s")
_ipv6_hdr = struct.Struct("!IHBB16s16s")
_tcp_hdr = struct.Struct("!HHIIBBHHH")
_udp_hdr = struct.Struct("!HHHH")
_gre_hdr = struct.Struct("!HH")


class _IpCache:
    """Bounded packed-bytes -> dotted-string cache.

    Addresses repeat heavily in real traffic, so this turns two ``inet_ntop``
    calls per packet into two dict hits for all but the first sighting.
    """

    __slots__ = ("_v4", "_v6", "_cap")

    def __init__(self, cap: int = 65536) -> None:
        self._v4: dict[bytes, str] = {}
        self._v6: dict[bytes, str] = {}
        self._cap = cap

    def v4(self, packed: bytes) -> str:
        s = self._v4.get(packed)
        if s is None:
            s = socket.inet_ntop(socket.AF_INET, packed)
            if len(self._v4) < self._cap:
                self._v4[packed] = s
        return s

    def v6(self, packed: bytes) -> str:
        s = self._v6.get(packed)
        if s is None:
            s = socket.inet_ntop(socket.AF_INET6, packed)
            if len(self._v6) < self._cap:
                self._v6[packed] = s
        return s


class PacketParser:
    """Turns raw capture bytes into an ``Observation``, or ``None``."""

    def __init__(self, payload_guard: PayloadBudgetGuard | None = None) -> None:
        self.payload_guard = payload_guard or PayloadBudgetGuard()
        self._ips = _IpCache()

    # -- entry point --------------------------------------------------------

    def parse(
        self,
        buf: bytes,
        linktype: int,
        ts_ns: int,
        wall_ns: int,
        stats: IngestStats,
        vantage: str = "",
        fidelity: Fidelity = Fidelity.FULL_PACKET,
        sample_rate: int = 1,
    ) -> Observation | None:
        mv = memoryview(buf)
        stats.packets_in += 1
        stats.bytes_in += len(buf)
        try:
            encap: list[str] = []
            off, ethertype = self._strip_l2(mv, linktype, encap)
            if off < 0:
                stats.unsupported_l3 += 1
                return None
            obs = self._parse_ip(mv, off, ethertype, encap, ts_ns, wall_ns, 0)
        except (struct.error, IndexError, ValueError):
            stats.parse_errors += 1
            return None
        if obs is None:
            stats.unsupported_l3 += 1
            return None
        obs.wire_len = len(buf)
        obs.vantage = vantage
        obs.fidelity = fidelity
        obs.sample_rate = sample_rate
        if obs.is_fragment:
            stats.fragments_seen += 1
        for e in obs.encap:
            tag = e.split(":", 1)[0]
            stats.encap_counts[tag] = stats.encap_counts.get(tag, 0) + 1
        stats.packets_parsed += 1
        return obs

    # -- layer 2 ------------------------------------------------------------

    def _strip_l2(self, mv: memoryview, linktype: int, encap: list[str]) -> tuple[int, int]:
        """Return (offset of L3, ethertype). Offset -1 means unsupported."""
        if linktype == LINKTYPE_ETHERNET:
            return self._strip_ethernet(mv, 0, encap)
        if linktype == LINKTYPE_RAW:
            # Raw IP: infer version from the first nibble.
            version = mv[0] >> 4
            return 0, ETH_IPV4 if version == 4 else ETH_IPV6 if version == 6 else -1
        if linktype == LINKTYPE_IPV4:
            return 0, ETH_IPV4
        if linktype == LINKTYPE_IPV6:
            return 0, ETH_IPV6
        if linktype == LINKTYPE_LINUX_SLL:
            return 16, _u16.unpack_from(mv, 14)[0]
        return -1, -1

    def _strip_ethernet(self, mv: memoryview, off: int, encap: list[str]) -> tuple[int, int]:
        if len(mv) < off + 14:
            return -1, -1
        ethertype = _u16.unpack_from(mv, off + 12)[0]
        off += 14
        # VLAN / QinQ stack, up to 3 tags.
        for _ in range(3):
            if ethertype in (ETH_VLAN, ETH_QINQ, ETH_QINQ_ALT):
                tci = _u16.unpack_from(mv, off)[0]
                encap.append(f"vlan:{tci & 0x0FFF}")
                ethertype = _u16.unpack_from(mv, off + 2)[0]
                off += 4
            else:
                break
        # MPLS label stack: walk to the bottom-of-stack bit, then guess the
        # network layer from the first nibble (MPLS carries no protocol id).
        if ethertype in (ETH_MPLS_UC, ETH_MPLS_MC):
            for _ in range(8):
                label = int.from_bytes(mv[off : off + 3], "big") >> 4
                bottom = mv[off + 2] & 0x01
                encap.append(f"mpls:{label}")
                off += 4
                if bottom:
                    break
            version = mv[off] >> 4
            ethertype = ETH_IPV4 if version == 4 else ETH_IPV6 if version == 6 else -1
        return off, ethertype

    # -- layer 3 ------------------------------------------------------------

    def _parse_ip(
        self,
        mv: memoryview,
        off: int,
        ethertype: int,
        encap: list[str],
        ts_ns: int,
        wall_ns: int,
        depth: int,
    ) -> Observation | None:
        if depth > _MAX_DECAP_DEPTH:
            return None
        if ethertype == ETH_IPV4:
            return self._parse_ipv4(mv, off, encap, ts_ns, wall_ns, depth)
        if ethertype == ETH_IPV6:
            return self._parse_ipv6(mv, off, encap, ts_ns, wall_ns, depth)
        return None  # ARP, LLDP, STP and friends: not IP traffic

    def _parse_ipv4(
        self,
        mv: memoryview,
        off: int,
        encap: list[str],
        ts_ns: int,
        wall_ns: int,
        depth: int,
    ) -> Observation | None:
        (
            ver_ihl,
            _tos,
            total_len,
            ip_id,
            flags_frag,
            ttl,
            proto,
            _csum,
            src,
            dst,
        ) = _ipv4_hdr.unpack_from(mv, off)
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20:
            return None
        frag_off = flags_frag & 0x1FFF
        more_frags = bool(flags_frag & 0x2000)
        df = bool(flags_frag & 0x4000)
        l4_off = off + ihl
        # total_len can be 0 under TSO/LRO offload; fall back to what we have.
        l3_len = total_len if total_len else (len(mv) - off)

        obs = Observation(
            ts_ns=ts_ns,
            wall_ns=wall_ns,
            src_ip=self._ips.v4(src),
            dst_ip=self._ips.v4(dst),
            proto=proto,
            ip_version=4,
            l3_len=l3_len,
            ttl=ttl,
            ip_id=ip_id,
            df_flag=df,
            is_fragment=more_frags or frag_off > 0,
            encap=tuple(encap),
        )
        # Only the first fragment carries a transport header.
        if frag_off == 0:
            end = min(off + l3_len, len(mv))
            return self._parse_l4(mv, l4_off, end, obs, encap, ts_ns, wall_ns, depth)
        obs.l4_payload_len = max(0, l3_len - ihl)
        return obs

    def _parse_ipv6(
        self,
        mv: memoryview,
        off: int,
        encap: list[str],
        ts_ns: int,
        wall_ns: int,
        depth: int,
    ) -> Observation | None:
        _vtc, payload_len, next_hdr, hop_limit, src, dst = _ipv6_hdr.unpack_from(mv, off)
        end = min(off + 40 + payload_len, len(mv)) if payload_len else len(mv)
        cur = off + 40
        is_frag = False
        # Walk the extension-header chain to the transport header.
        for _ in range(8):
            if next_hdr not in _IPV6_EXT or cur + 2 > len(mv):
                break
            if next_hdr == 44:  # fragment header: fixed 8 bytes
                is_frag = True
                nxt = mv[cur]
                encap.append("ipv6frag")
                cur += 8
                next_hdr = nxt
                continue
            nxt = mv[cur]
            ext_len = mv[cur + 1]
            size = (ext_len + 2) * 4 if next_hdr == 51 else (ext_len + 1) * 8
            encap.append(f"ip6ext:{next_hdr}")
            cur += size
            next_hdr = nxt

        obs = Observation(
            ts_ns=ts_ns,
            wall_ns=wall_ns,
            src_ip=self._ips.v6(src),
            dst_ip=self._ips.v6(dst),
            proto=next_hdr,
            ip_version=6,
            l3_len=40 + payload_len if payload_len else (len(mv) - off),
            ttl=hop_limit,
            is_fragment=is_frag,
            encap=tuple(encap),
        )
        return self._parse_l4(mv, cur, end, obs, encap, ts_ns, wall_ns, depth)

    # -- layer 4 and tunnels ------------------------------------------------

    def _parse_l4(
        self,
        mv: memoryview,
        off: int,
        end: int,
        obs: Observation,
        encap: list[str],
        ts_ns: int,
        wall_ns: int,
        depth: int,
    ) -> Observation | None:
        proto = obs.proto

        if proto == IP_TCP:
            if off + 20 > len(mv):
                return obs
            sport, dport, seq, _ack, doff_res, flags, win, _csum, _urg = _tcp_hdr.unpack_from(
                mv, off
            )
            doff = (doff_res >> 4) * 4
            obs.src_port = sport
            obs.dst_port = dport
            obs.tcp_seq = seq
            obs.tcp_flags = flags
            obs.tcp_window = win
            if doff > 20:
                obs.tcp_opts_hash = crc32(bytes(mv[off + 20 : off + doff])) & 0xFFFFFFFF
            payload_off = off + doff
            obs.l4_payload_len = max(0, end - payload_off)
            self._retain_payload(mv, payload_off, end, obs)
            return obs

        if proto == IP_UDP:
            if off + 8 > len(mv):
                return obs
            sport, dport, ulen, _csum = _udp_hdr.unpack_from(mv, off)
            obs.src_port = sport
            obs.dst_port = dport
            payload_off = off + 8
            payload_end = min(off + ulen, end) if ulen >= 8 else end
            obs.l4_payload_len = max(0, payload_end - payload_off)

            # VXLAN: 8-byte header then a complete inner Ethernet frame.
            if dport == VXLAN_PORT and payload_off + 8 < len(mv):
                vni = int.from_bytes(mv[payload_off + 4 : payload_off + 7], "big")
                encap.append(f"vxlan:{vni}")
                inner_off, inner_type = self._strip_ethernet(mv, payload_off + 8, encap)
                if inner_off > 0:
                    inner = self._parse_ip(
                        mv, inner_off, inner_type, encap, ts_ns, wall_ns, depth + 1
                    )
                    if inner is not None:
                        return inner
            self._retain_payload(mv, payload_off, payload_end, obs)
            return obs

        if proto == IP_GRE:
            flags_ver, inner_type = _gre_hdr.unpack_from(mv, off)
            hdr = 4
            if flags_ver & 0x8000:  # checksum present
                hdr += 4
            if flags_ver & 0x2000:  # key present
                hdr += 4
            if flags_ver & 0x1000:  # sequence present
                hdr += 4
            encap.append("gre")
            inner_off = off + hdr
            if inner_type == ETH_TEB:
                inner_off, inner_type = self._strip_ethernet(mv, inner_off, encap)
                if inner_off < 0:
                    return obs
            inner = self._parse_ip(mv, inner_off, inner_type, encap, ts_ns, wall_ns, depth + 1)
            return inner if inner is not None else obs

        if proto == IP_IPV6:  # 6-in-4
            encap.append("6in4")
            inner = self._parse_ipv6(mv, off, encap, ts_ns, wall_ns, depth + 1)
            return inner if inner is not None else obs

        # ICMP, SCTP, ESP, anything else: identity and length only. Ports stay
        # None, so ICMP between a host pair collapses into one flow, which is
        # the standard passive-monitoring convention.
        obs.l4_payload_len = max(0, end - off)
        return obs

    def _retain_payload(self, mv: memoryview, start: int, end: int, obs: Observation) -> None:
        """The only place in Threat-X where payload bytes are kept.

        Everything not covered by a declared budget is discarded here and only
        its length survives -- brief constraint (b).
        """
        if end <= start:
            return
        kind = self.payload_guard.kind_for(obs.proto, obs.src_port, obs.dst_port)
        if kind is None:
            return
        data, taken = self.payload_guard.slice_for(kind, mv[start:end])
        obs.payload_slice = data
        obs.payload_kind = taken


def direction_for(obs: Observation, capture_mode: str) -> Direction:
    """Placeholder for vantage-based direction assignment.

    Real direction comes from the canonical flow key (threatx.flow.key); this
    exists so ingest sources can annotate when the tap itself knows which side
    it is on (e.g. an egress-only diode).
    """
    return obs.direction
