"""Shared vocabulary.

Changing a member value breaks the alert schema, so it needs a
CONTRACTS_VERSION bump.
"""

from __future__ import annotations

from enum import IntEnum, StrEnum


class CaptureMode(StrEnum):
    """Which directions of a conversation the tap gives us.

    A deployment property. ObservedDirections below is the per-flow reality,
    which can differ: asymmetric routing yields one-sided flows even on a
    bidirectional tap.
    """

    BIDIRECTIONAL = "bidirectional"
    EGRESS_ONLY = "egress_only"
    INGRESS_ONLY = "ingress_only"


class Fidelity(StrEnum):
    """Resolution of what we observe.

    Detectors declare min_fidelity and are left disabled when it isn't met,
    rather than running on input that can't support them.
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
    """Which directions we actually saw for one flow.

    Degradation is per-flow, not just per-deployment: at a peering link,
    asymmetric routing leaves plenty of flows one-sided.
    """

    FWD = "fwd"
    REV = "rev"
    BOTH = "both"


class ThreatClass(StrEnum):
    """Detection taxonomy, mapping onto the six threat families in the spec."""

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
    """Where an alert has got to on the evidence ledger.

    PENDING is normal, not an error: the per-alert hash chain is always complete
    before the alert is emitted.
    """

    PENDING = "pending"
    COMMITTED = "committed"
    FAILED = "failed"


class BaselineState(StrEnum):
    """Alerts that depend on a per-host EWMA baseline are suppressed while
    WARMING, because the baseline is meaningless until it has filled."""

    WARMING = "warming"
    READY = "ready"


class Proto(IntEnum):
    """The IANA protocol numbers we refer to by name."""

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
