"""Flow identity and the emitted flow record.

The canonical key collapses A->B and B->A into one record in every capture
mode, with ``initiator`` stored separately. In egress_only mode the same key
function runs unchanged, we just only ever populate one direction's
counters.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field, fields
from hashlib import blake2b

from threatx.contracts.enums import (
    CaptureMode,
    Direction,
    Fidelity,
    ObservedDirections,
)

#: Keying runs once per packet and addresses repeat heavily, so the packed form
#: is memoised rather than re-parsed.
_SORT_KEYS: dict[str, bytes] = {}


def _ip_sort_key(ip: str) -> bytes:
    """Sort IPs by their packed bytes so ordering is version-consistent."""
    packed = _SORT_KEYS.get(ip)
    if packed is None:
        try:
            packed = ipaddress.ip_address(ip).packed
        except ValueError:  # malformed address: fall back to raw bytes
            packed = ip.encode("utf-8", "replace")
        if len(_SORT_KEYS) < 1 << 17:
            _SORT_KEYS[ip] = packed
    return packed


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Canonical, direction-independent flow identity.

    Endpoints are ordered by (packed_ip, port) so that either direction of the
    same conversation produces an identical key.
    """

    ip_a: str
    port_a: int
    ip_b: str
    port_b: int
    proto: int
    ip_version: int

    @classmethod
    def from_packet(
        cls,
        src_ip: str,
        src_port: int | None,
        dst_ip: str,
        dst_port: int | None,
        proto: int,
        ip_version: int,
    ) -> tuple[FlowKey, Direction]:
        """Build the canonical key and report which side this packet is on.

        Returns ``(key, Direction.FWD)`` when the packet travels a->b.
        """
        sp = src_port if src_port is not None else 0
        dp = dst_port if dst_port is not None else 0
        left = (_ip_sort_key(src_ip), sp)
        right = (_ip_sort_key(dst_ip), dp)
        if left <= right:
            return cls(src_ip, sp, dst_ip, dp, proto, ip_version), Direction.FWD
        return cls(dst_ip, dp, src_ip, sp, proto, ip_version), Direction.REV

    def flow_id(self) -> str:
        """Stable 16-hex-char identifier. blake2b is faster than sha256 here
        and this value is an identifier, not a security claim."""
        h = blake2b(digest_size=8)
        h.update(
            f"{self.ip_a}|{self.port_a}|{self.ip_b}|{self.port_b}|"
            f"{self.proto}|{self.ip_version}".encode()
        )
        return h.hexdigest()

    def as_five_tuple(self, initiator: str | None) -> dict:
        """Render src/dst from the initiator's point of view when known."""
        if initiator == "b":
            return {
                "src_ip": self.ip_b,
                "src_port": self.port_b,
                "dst_ip": self.ip_a,
                "dst_port": self.port_a,
                "protocol": self.proto,
                "ip_version": self.ip_version,
            }
        return {
            "src_ip": self.ip_a,
            "src_port": self.port_a,
            "dst_ip": self.ip_b,
            "dst_port": self.port_b,
            "protocol": self.proto,
            "ip_version": self.ip_version,
        }


@dataclass(slots=True)
class DirectionStats:
    """Per-direction accumulators. Mean/variance via Welford so one pass over
    the packets is enough and nothing is retained."""

    packets: int = 0
    bytes_: int = 0
    len_min: int = 0
    len_max: int = 0
    len_mean: float = 0.0
    len_m2: float = 0.0  # Welford's sum of squared deviations
    iat_min_ns: int = 0
    iat_max_ns: int = 0
    iat_mean_ns: float = 0.0
    iat_m2_ns: float = 0.0
    iat_count: int = 0
    ttl_mean: float = 0.0
    ttl_m2: float = 0.0
    ttl_count: int = 0
    small_pkts: int = 0  # < 100 B
    mtu_pkts: int = 0  # > 1400 B
    # TCP flag tallies
    syn: int = 0
    fin: int = 0
    rst: int = 0
    psh: int = 0
    ack: int = 0
    urg: int = 0
    ece: int = 0
    cwr: int = 0
    init_win: int | None = None

    @property
    def len_std(self) -> float:
        return (self.len_m2 / (self.packets - 1)) ** 0.5 if self.packets > 1 else 0.0

    @property
    def iat_std_ns(self) -> float:
        return (self.iat_m2_ns / (self.iat_count - 1)) ** 0.5 if self.iat_count > 1 else 0.0

    @property
    def iat_cv(self) -> float:
        """Coefficient of variation of inter-arrival times.

        The single most useful beaconing scalar: implants are periodic (low CV),
        humans and applications are bursty (high CV).
        """
        return self.iat_std_ns / self.iat_mean_ns if self.iat_mean_ns > 0 else 0.0

    @property
    def ttl_std(self) -> float:
        return (self.ttl_m2 / (self.ttl_count - 1)) ** 0.5 if self.ttl_count > 1 else 0.0


@dataclass(slots=True)
class FlowRecord:
    """What flow assembly emits: one record per flow per active window.

    window_index separates "fifth window of an ongoing flow" from "a new flow",
    which is what keeps this streaming rather than batch. is_final marks closure
    by idle timeout, FIN/RST or table eviction.
    """

    flow_id: str
    key: FlowKey
    initiator: str | None  # "a" | "b" | None when it could not be inferred
    first_seen_ns: int  # start of *this window*
    #: First packet of the whole flow. Distinct from first_seen_ns once a long
    #: flow starts rolling windows, and the only way to know a flow's real age --
    #: which is what separates a slow-HTTP socket from an ordinary short one.
    flow_start_ns: int
    last_seen_ns: int
    window_index: int
    is_final: bool
    close_reason: str  # "active_timeout" | "idle_timeout" | "fin" | "rst" | "evicted"

    fwd: DirectionStats
    rev: DirectionStats

    observed_directions: ObservedDirections
    capture_mode: CaptureMode
    fidelity: Fidelity
    sample_rate: int = 1
    vantage: str = ""
    encap: tuple[str, ...] = ()

    # Sequence of packet lengths and times: the core encrypted-traffic feature,
    # and entirely metadata. [(signed_len, iat_ns), ...] for the first N packets;
    # length is negative for reverse-direction packets.
    splt: list[tuple[int, int]] = field(default_factory=list)
    splt_valid: bool = True  # False under sampling / flow-record fidelity

    @property
    def duration_ns(self) -> int:
        """Length of this window, not of the flow."""
        return max(0, self.last_seen_ns - self.first_seen_ns)

    @property
    def flow_age_ns(self) -> int:
        """How long the flow has been open, across all its windows."""
        return max(0, self.last_seen_ns - self.flow_start_ns)

    @property
    def packets(self) -> int:
        return self.fwd.packets + self.rev.packets

    @property
    def bytes_total(self) -> int:
        return self.fwd.bytes_ + self.rev.bytes_

    @property
    def bytes_ratio_out_in(self) -> float | None:
        """Outbound:inbound byte ratio.

        None when the reverse direction was never observed, which is the
        egress-only degradation case. Not faked as zero.
        """
        if self.rev.packets == 0:
            return None
        return self.fwd.bytes_ / max(1, self.rev.bytes_)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["key"] = asdict(self.key)
        d["encap"] = list(self.encap)
        d["duration_ns"] = self.duration_ns
        d["flow_age_ns"] = self.flow_age_ns
        d["packets"] = self.packets
        d["bytes_total"] = self.bytes_total
        d["bytes_ratio_out_in"] = self.bytes_ratio_out_in
        return d


def field_fingerprint() -> dict[str, dict[str, str]]:
    return {
        "FlowKey": {f.name: str(f.type) for f in fields(FlowKey)},
        "DirectionStats": {f.name: str(f.type) for f in fields(DirectionStats)},
        "FlowRecord": {f.name: str(f.type) for f in fields(FlowRecord)},
    }
