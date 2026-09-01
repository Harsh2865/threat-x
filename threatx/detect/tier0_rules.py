"""Deterministic streaming rules.

These are the physics. A flood arriving at 400 SYNs per second from thousands of
sources that never complete a handshake is arithmetic, and treating it as an
inference problem would be worse in every way: slower, less precise, and capable
of being out of distribution.

Their job is high-precision anchors and instant latency. They also give the
model tiers something to be compared against, and they keep working when a model
is missing or refuses to load.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from threatx.contracts.enums import Fidelity, ThreatClass
from threatx.detect.base import ALL_MODES, DetectorBase, normalise_contributions, rule_evidence
from threatx.features.plane_b.entities import SourceFeatures, VictimFeatures

MITRE = {
    ThreatClass.DDOS_SYN_FLOOD: ("TA0040", "T1499.001"),
    ThreatClass.DDOS_UDP_AMPLIFICATION: ("TA0040", "T1498.002"),
    ThreatClass.DDOS_SLOW_HTTP: ("TA0040", "T1499.003"),
    ThreatClass.RECON_VERTICAL_SCAN: ("TA0043", "T1046"),
    ThreatClass.RECON_HORIZONTAL_SCAN: ("TA0043", "T1595.001"),
    ThreatClass.RECON_SLOW_SCAN: ("TA0043", "T1595.001"),
}


@dataclass
class RuleHit:
    """A fired rule, before it becomes an Alert."""

    threat_class: ThreatClass
    entity_type: str
    entity: str
    confidence: float
    evidence: list = field(default_factory=list)
    impact: float = 0.0
    detector: str = "tier0"
    #: Explanation deferred until the alert survives suppression. SHAP costs
    #: milliseconds per row, and most scored rows are folded into an existing
    #: alert rather than emitted, so explaining them all is almost all waste.
    deferred_evidence: Callable[[], list] | None = None


class VolumetricRules(DetectorBase):
    """Victim-side rules, evaluated once per one-second window."""

    name = "tier0_volumetric"
    version = "0.1.0"
    tier = 0
    requires_modes = ALL_MODES
    # Ingress traffic to the victim is what carries the signal, so an
    # egress-only tap sees a flood from the wrong side.
    min_fidelity = Fidelity.SAMPLED_1_IN_N

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.t = thresholds

    def evaluate(self, vf: VictimFeatures) -> list[RuleHit]:
        hits: list[RuleHit] = []
        syn = self.t["ddos_syn_flood"]
        if (
            vf.packets_per_s >= syn["syn_packets_per_s"]
            and vf.syn_no_ack_frac >= syn["syn_no_ack_frac"]
            and vf.src_ip_entropy_normalized >= syn["src_ip_entropy_normalized"]
            and vf.bytes_per_packet <= syn["max_bytes_per_packet"]
        ):
            hits.append(
                RuleHit(
                    threat_class=ThreatClass.DDOS_SYN_FLOOD,
                    entity_type="host",
                    entity=vf.entity,
                    confidence=self.t["rule_confidence"],
                    impact=_log_impact(vf.packets_per_s, 100_000),
                    detector=self.name,
                    evidence=normalise_contributions(
                        [
                            rule_evidence(
                                "packets_per_s",
                                vf.packets_per_s,
                                syn["syn_packets_per_s"],
                                "pkt/s",
                                "inbound packet rate at the victim",
                            ),
                            rule_evidence(
                                "src_ip_entropy",
                                vf.src_ip_entropy,
                                syn["src_ip_entropy_normalized"] * 10,
                                "bits",
                                "source addresses spread far wider than a real client population",
                            ),
                            rule_evidence(
                                "syn_no_ack_frac",
                                vf.syn_no_ack_frac,
                                syn["syn_no_ack_frac"],
                                "ratio",
                                "bare SYNs that never complete a handshake",
                            ),
                            rule_evidence(
                                "bytes_per_packet",
                                vf.bytes_per_packet,
                                syn["max_bytes_per_packet"],
                                "bytes",
                                "packets too small to carry a request",
                                below=True,
                            ),
                        ]
                    ),
                )
            )

        amp = self.t["ddos_udp_amplification"]
        if (
            vf.bytes_per_s >= amp["bytes_per_s"]
            and vf.amplifier_byte_share >= amp["amplifier_byte_share"]
            and vf.bytes_per_packet >= amp["min_bytes_per_packet"]
            and vf.distinct_sources <= amp["max_distinct_sources"]
        ):
            hits.append(
                RuleHit(
                    threat_class=ThreatClass.DDOS_UDP_AMPLIFICATION,
                    entity_type="host",
                    entity=vf.entity,
                    confidence=self.t["rule_confidence"],
                    impact=_log_impact(vf.bytes_per_s, 1_000_000_000),
                    detector=self.name,
                    evidence=normalise_contributions(
                        [
                            rule_evidence(
                                "amplifier_byte_share",
                                vf.amplifier_byte_share,
                                amp["amplifier_byte_share"],
                                "ratio",
                                "inbound bytes arriving from known reflector ports",
                            ),
                            rule_evidence(
                                "bytes_per_s",
                                vf.bytes_per_s,
                                amp["bytes_per_s"],
                                "bytes/s",
                                "inbound byte rate at the victim",
                            ),
                            rule_evidence(
                                "bytes_per_packet",
                                vf.bytes_per_packet,
                                amp["min_bytes_per_packet"],
                                "bytes",
                                "responses far larger than the requests that provoked them",
                            ),
                            rule_evidence(
                                "distinct_sources",
                                vf.distinct_sources,
                                amp["max_distinct_sources"],
                                "count",
                                "a small reflector set, not spoofed randomness",
                                below=True,
                            ),
                        ]
                    ),
                )
            )
        return hits


class SourceRules(DetectorBase):
    """Source-side rules, evaluated per flow record."""

    name = "tier0_source"
    version = "0.1.0"
    tier = 0
    requires_modes = ALL_MODES
    min_fidelity = Fidelity.FLOW_RECORD

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.t = thresholds

    def evaluate(
        self, sf: SourceFeatures, flow_age_s: float, bytes_per_flow: float
    ) -> list[RuleHit]:
        hits: list[RuleHit] = []

        vs = self.t["recon_vertical_scan"]
        if (
            sf.distinct_dst_ports_60s >= vs["distinct_dst_ports_60s"]
            and sf.one_packet_flow_frac >= vs["one_packet_flow_frac"]
            and sf.distinct_dst_hosts_60s <= vs["max_distinct_dst_hosts_60s"]
            and sf.mean_bytes_per_flow <= vs["max_bytes_per_flow"]
        ):
            hits.append(
                self._scan_hit(
                    ThreatClass.RECON_VERTICAL_SCAN,
                    sf,
                    [
                        rule_evidence(
                            "distinct_dst_ports_60s",
                            sf.distinct_dst_ports_60s,
                            vs["distinct_dst_ports_60s"],
                            "count",
                            "ports touched on one host in the last minute",
                        ),
                        rule_evidence(
                            "distinct_dst_hosts_60s",
                            sf.distinct_dst_hosts_60s,
                            vs["max_distinct_dst_hosts_60s"],
                            "count",
                            "concentrated on very few hosts, which is what makes it vertical",
                            below=True,
                        ),
                        rule_evidence(
                            "one_packet_flow_frac",
                            sf.one_packet_flow_frac,
                            vs["one_packet_flow_frac"],
                            "ratio",
                            "connections that never became conversations",
                        ),
                        rule_evidence(
                            "mean_bytes_per_flow",
                            sf.mean_bytes_per_flow,
                            vs["max_bytes_per_flow"],
                            "bytes",
                            "probe-sized, which separates a scanner from a reflector "
                            "spraying large responses across random ports",
                            below=True,
                        ),
                    ],
                    impact=_log_impact(sf.distinct_dst_ports_60s, 65535),
                )
            )

        hs = self.t["recon_horizontal_scan"]
        if (
            sf.distinct_dst_hosts_60s >= hs["distinct_dst_hosts_60s"]
            and sf.one_packet_flow_frac >= hs["one_packet_flow_frac"]
            and sf.distinct_dst_ports_60s <= hs["max_distinct_dst_ports_60s"]
            and sf.mean_bytes_per_flow <= hs["max_bytes_per_flow"]
        ):
            hits.append(
                self._scan_hit(
                    ThreatClass.RECON_HORIZONTAL_SCAN,
                    sf,
                    [
                        rule_evidence(
                            "distinct_dst_hosts_60s",
                            sf.distinct_dst_hosts_60s,
                            hs["distinct_dst_hosts_60s"],
                            "count",
                            "hosts contacted in the last minute",
                        ),
                        rule_evidence(
                            "distinct_dst_ports_60s",
                            sf.distinct_dst_ports_60s,
                            hs["max_distinct_dst_ports_60s"],
                            "count",
                            "the same service across all of them",
                            below=True,
                        ),
                        rule_evidence(
                            "one_packet_flow_frac",
                            sf.one_packet_flow_frac,
                            hs["one_packet_flow_frac"],
                            "ratio",
                            "connections that never became conversations",
                        ),
                    ],
                    impact=_log_impact(sf.distinct_dst_hosts_60s, 65535),
                )
            )

        ss = self.t["recon_slow_scan"]
        if (
            sf.distinct_dst_hosts_600s >= ss["distinct_dst_hosts_600s"]
            and sf.flows_per_s_60s <= ss["max_flows_per_s"]
            and sf.one_packet_flow_frac >= ss["one_packet_flow_frac"]
            and sf.mean_bytes_per_flow <= ss["max_bytes_per_flow"]
            and not any(h.threat_class is ThreatClass.RECON_HORIZONTAL_SCAN for h in hits)
        ):
            hits.append(
                self._scan_hit(
                    ThreatClass.RECON_SLOW_SCAN,
                    sf,
                    [
                        rule_evidence(
                            "distinct_dst_hosts_600s",
                            sf.distinct_dst_hosts_600s,
                            ss["distinct_dst_hosts_600s"],
                            "count",
                            "reach over ten minutes, invisible in a one-minute window",
                        ),
                        rule_evidence(
                            "flows_per_s",
                            sf.flows_per_s_60s,
                            ss["max_flows_per_s"],
                            "1/s",
                            "slow enough that a rate threshold never fires",
                            below=True,
                        ),
                        rule_evidence(
                            "one_packet_flow_frac",
                            sf.one_packet_flow_frac,
                            ss["one_packet_flow_frac"],
                            "ratio",
                            "connections that never became conversations",
                        ),
                    ],
                    impact=_log_impact(sf.distinct_dst_hosts_600s, 65535),
                )
            )

        sh = self.t["ddos_slow_http"]
        if (
            sf.concurrent_long_flows >= sh["concurrent_long_flows"]
            and bytes_per_flow <= sh["max_bytes_per_flow"]
            and flow_age_s >= sh["min_flow_age_s"]
            # Concentration is what separates the attack from a browser. A
            # slowloris holds its connections against one server; a browser
            # holds just as many, spread across everything on the page. Without
            # this the rule fires on ordinary browsing -- measured at 40 and 44
            # concurrent flows across 28 destinations on a real capture.
            and sf.distinct_dst_hosts_60s <= sh["max_distinct_dst_hosts_60s"]
        ):
            hits.append(
                RuleHit(
                    threat_class=ThreatClass.DDOS_SLOW_HTTP,
                    entity_type="host",
                    entity=sf.entity,
                    confidence=self.t["rule_confidence"],
                    impact=_log_impact(sf.concurrent_long_flows, 5000),
                    detector=self.name,
                    evidence=normalise_contributions(
                        [
                            rule_evidence(
                                "concurrent_long_flows",
                                sf.concurrent_long_flows,
                                sh["concurrent_long_flows"],
                                "count",
                                "simultaneous long-lived connections from one source",
                            ),
                            rule_evidence(
                                "bytes_per_flow",
                                bytes_per_flow,
                                sh["max_bytes_per_flow"],
                                "bytes",
                                "each one carrying almost nothing, so a rate threshold never fires",
                                below=True,
                            ),
                            rule_evidence(
                                "flow_age_s",
                                flow_age_s,
                                sh["min_flow_age_s"],
                                "s",
                                "held open far longer than a real request needs",
                            ),
                        ]
                    ),
                )
            )
        return hits

    def _scan_hit(
        self, cls: ThreatClass, sf: SourceFeatures, evidence: list, impact: float
    ) -> RuleHit:
        return RuleHit(
            threat_class=cls,
            entity_type="host",
            entity=sf.entity,
            confidence=self.t["rule_confidence"],
            impact=impact,
            detector=self.name,
            evidence=normalise_contributions(evidence),
        )


def _log_impact(value: float, ceiling: float) -> float:
    """Blast radius on a log scale, since these quantities span decades."""
    import math

    if value <= 0:
        return 0.0
    return min(1.0, math.log10(1 + value) / math.log10(1 + ceiling))
