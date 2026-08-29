"""The single record type that every ingest source produces.

DESIGN NOTE -- why a slotted dataclass and not a pydantic model.
The execution plan (Phase 0.2) specified pydantic for all contracts. That is
right for the cold path (alerts, ledger blocks, config) where validation cost is
irrelevant and JSON Schema export is a deliverable. It is wrong here: an
Observation is created once per packet, and the throughput requirement (brief
constraint (d)) is ~100k packets/sec/core. Pydantic validation costs roughly
3-6 us per model; that alone would cap us near 200k/s before any real work.

``@dataclass(slots=True)`` gives us: no __dict__ (lower memory per packet), fast
attribute access, and free construction. Schema stability is still enforced --
``field_fingerprint()`` is exported to contracts/schemas/ and diffed in CI, so a
field cannot change without a CONTRACTS_VERSION bump.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields

from threatx.contracts.enums import Direction, Fidelity


@dataclass(slots=True)
class Observation:
    """One observed packet (or one flow-record row from IPFIX/sFlow).

    Timestamps follow the capture-relative policy (research gap XII.6): in a
    diode enclave you cannot NTP-sync against the production side, so all
    internal timing is monotonic capture-relative nanoseconds. ``wall_ns`` is
    the enclave's own clock, attached once at ingest, and both travel to the
    alert so a forensic reader can reconcile them.
    """

    # --- timing -------------------------------------------------------------
    ts_ns: int  # capture-relative monotonic nanoseconds
    wall_ns: int  # enclave wall clock at ingest, nanoseconds since epoch

    # --- L3 / L4 identity ---------------------------------------------------
    src_ip: str
    dst_ip: str
    proto: int  # IANA protocol number
    ip_version: int  # 4 or 6
    src_port: int | None = None
    dst_port: int | None = None

    # --- sizes --------------------------------------------------------------
    l3_len: int = 0  # total IP datagram length (header + payload)
    l4_payload_len: int = 0  # bytes above the transport header
    wire_len: int = 0  # bytes on the wire including L2 and any encapsulation

    # --- L4 detail (None when not applicable or not observable) -------------
    tcp_flags: int | None = None
    tcp_window: int | None = None
    tcp_seq: int | None = None
    tcp_opts_hash: int | None = None

    # --- header oddities: cheap spoofing / crafting tells -------------------
    ttl: int | None = None
    ip_id: int | None = None
    df_flag: bool = False
    is_fragment: bool = False

    # --- provenance / capture context ---------------------------------------
    direction: Direction = Direction.UNKNOWN
    fidelity: Fidelity = Fidelity.FULL_PACKET
    sample_rate: int = 1  # N for 1-in-N sampled sources; 1 otherwise
    encap: tuple[str, ...] = ()  # e.g. ("vlan:100", "vxlan:5001")
    vantage: str = ""  # which tap / peer produced this

    # --- the ONLY payload bytes in the system -------------------------------
    # Populated exclusively by PayloadBudgetGuard from a declared cleartext
    # allow-list (DNS question, TLS ClientHello, QUIC Initial, HTTP request
    # line). Everything else is discarded at ingest -- brief constraint (b).
    payload_slice: bytes | None = None
    payload_kind: str | None = None  # "dns" | "tls" | "quic" | "http"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["encap"] = list(self.encap)
        if self.payload_slice is not None:
            # Never serialise raw bytes: length only. An Observation that
            # reaches a log or an alert must not carry payload.
            d["payload_slice"] = f"<{len(self.payload_slice)} bytes, {self.payload_kind}>"
        return d


def field_fingerprint() -> dict[str, str]:
    """Field name -> type, exported to contracts/schemas/ and diffed in CI."""
    return {f.name: str(f.type) for f in fields(Observation)}


@dataclass(slots=True)
class IngestStats:
    """Counters every source maintains. Drops are reported, never hidden --
    a pipeline that admits 60k pps beats one that silently discards 40% and
    claims 100k (execution plan VII.2.5)."""

    packets_in: int = 0
    packets_parsed: int = 0
    packets_dropped_ring: int = 0
    packets_dropped_source: int = 0  # tap/diode loss detected via sequence gaps
    bytes_in: int = 0
    parse_errors: int = 0
    unsupported_l3: int = 0
    fragments_seen: int = 0
    encap_counts: dict[str, int] = field(default_factory=dict)

    @property
    def drop_pct(self) -> float:
        total = self.packets_in + self.packets_dropped_source
        if total == 0:
            return 0.0
        dropped = self.packets_dropped_ring + self.packets_dropped_source
        return 100.0 * dropped / total

    def to_dict(self) -> dict:
        d = asdict(self)
        d["drop_pct"] = round(self.drop_pct, 4)
        return d
