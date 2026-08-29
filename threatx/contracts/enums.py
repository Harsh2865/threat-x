"""Frozen vocabulary for Threat-X.

Everything downstream keys off these. Changing a member value is a breaking
change to the alert schema and requires a CONTRACTS_VERSION bump.
"""

from __future__ import annotations

from enum import IntEnum, StrEnum


class CaptureMode(StrEnum):
    """Which directions of a conversation the enclave can observe.

    See EXECUTION_PLAN Part II.3. This is a deployment property, not a per-flow
    one -- but note ``ObservedDirections`` below, which is the per-flow reality
    (asymmetric routing means a bidirectional tap still yields one-sided flows).
    """

    BIDIRECTIONAL = "bidirectional"
    EGRESS_ONLY = "egress_only"
    INGRESS_ONLY = "ingress_only"


class Fidelity(StrEnum):
    """At what resolution the enclave observes traffic.

    Detectors declare ``min_fidelity``; the orchestrator refuses to run one
    whose requirement is unmet rather than silently producing noise.
    """

    FULL_PACKET = "full_packet"
    SAMPLED_1_IN_N = "sampled_1_in_n"
    FLOW_RECORD = "flow_record"

    @property
    def rank(self) -> int:
        return {"flow_record": 0, "sampled_1_in_n": 1, "full_packet": 2}[self.value]

    def satisfies(self, minimum: Fidelity) -> bool:
        return self.rank >= minimum.rank


class Direction(StrEnum):
    """Direction of a single packet relative to its flow's canonical key."""

    FWD = "fwd"
    REV = "rev"
    UNKNOWN = "unknown"


class ObservedDirections(StrEnum):
    """Which directions were actually seen for one specific flow.

    Research-file gap XII.7: at a peering link, asymmetric routing means even a
    bidirectional tap yields flows we only ever see one side of. Degradation is
    therefore a per-flow property, not only a per-deployment one.
    """

    FWD = "fwd"
    REV = "rev"
    BOTH = "both"


class ThreatClass(StrEnum):
    """The 13-label taxonomy. Maps onto the brief's six families -- see
    EXECUTION_PLAN Appendix D for the mapping and the MITRE technique ids."""

    BENIGN = "benign"
    DDOS_SYN_FLOOD = "ddos_syn_flood"
    DDOS_UDP_AMPLIFICATION = "ddos_udp_amplification"
    DDOS_SLOW_HTTP = "ddos_slow_http"
    RECON_VERTICAL_SCAN = "recon_vertical_scan"
    RECON_HORIZONTAL_SCAN = "recon_horizontal_scan"
    RECON_SLOW_SCAN = "recon_slow_scan"
    C2_BEACONING = "c2_beaconing"
    ENCRYPTED_C2 = "encrypted_c2"
    DGA_DOMAIN = "dga_domain"
    DNS_TUNNELING = "dns_tunneling"
    DATA_EXFILTRATION = "data_exfiltration"
    ANOMALY_UNCLASSIFIED = "anomaly_unclassified"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class LedgerStatus(StrEnum):
    """State of an alert's journey onto the evidence ledger. ``PENDING`` is a
    designed state, not an error -- L1 hash chaining is always complete before
    an alert is emitted."""

    PENDING = "pending"
    COMMITTED = "committed"
    FAILED = "failed"


class BaselineState(StrEnum):
    """EWMA baselines are meaningless until they have warmed up. Alerts that
    depend on a per-host baseline are suppressed while ``WARMING``."""

    WARMING = "warming"
    READY = "ready"


class Proto(IntEnum):
    """IANA protocol numbers we care about by name."""

    ICMP = 1
    IGMP = 2
    IPV4 = 4
    TCP = 6
    UDP = 17
    IPV6 = 41
    GRE = 47
    ESP = 50
    AH = 51
    ICMPV6 = 58
    SCTP = 132


# TCP flag bits, for readability at call sites.
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80
