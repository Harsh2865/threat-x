"""Severity scoring.

The problem statement asks the system to detect, classify *and score*. A schema
field called severity that nothing computes is not scoring, so this is the piece
that turns a class and a confidence into something an analyst can queue by.

Four inputs, all of which a real triage decision uses: how bad the class is,
how sure we are, how much of the network it touches, and how much the affected
asset matters. Multi-stage incidents add a bonus, because recon followed by C2
followed by exfiltration from one host is worse than the sum of three alerts.

The interesting line is the gate. A degraded capture mode cannot produce a
CRITICAL, no matter how the arithmetic comes out. If we could not see the
reverse direction, we do not get to be certain about it.
"""

from __future__ import annotations

import ipaddress

from threatx.config import SeverityConfig, SiteConfig
from threatx.contracts.enums import Severity, ThreatClass

#: Baseline risk per class, before evidence. Exfiltration outranks a flood
#: because a flood is loud, bounded and recoverable, and stolen data is none of
#: those.
BASE_RISK: dict[ThreatClass, float] = {
    ThreatClass.DATA_EXFILTRATION: 0.95,
    ThreatClass.C2_BEACONING: 0.90,
    ThreatClass.ENCRYPTED_C2: 0.88,
    ThreatClass.DDOS_SYN_FLOOD: 0.80,
    ThreatClass.DDOS_UDP_AMPLIFICATION: 0.80,
    ThreatClass.DDOS_SLOW_HTTP: 0.78,
    ThreatClass.DNS_TUNNELING: 0.80,
    ThreatClass.DGA_DOMAIN: 0.60,
    ThreatClass.RECON_VERTICAL_SCAN: 0.40,
    ThreatClass.RECON_HORIZONTAL_SCAN: 0.42,
    ThreatClass.RECON_SLOW_SCAN: 0.45,
    ThreatClass.ANOMALY_UNCLASSIFIED: 0.30,
    ThreatClass.BENIGN: 0.0,
}


class SeverityScorer:
    def __init__(self, site: SiteConfig, config: SeverityConfig) -> None:
        self.config = config
        self._assets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, float]] = []
        for cidr, weight in site.asset_criticality.items():
            self._assets.append((ipaddress.ip_network(cidr, strict=False), float(weight)))

    def asset_criticality(self, ip: str) -> float:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return 0.0
        for net, weight in self._assets:
            if addr.version == net.version and addr in net:
                return weight
        return 0.0

    def score(
        self,
        threat_class: ThreatClass,
        confidence: float,
        impact: float,
        entity_ip: str,
        *,
        degraded: bool = False,
        killchain: bool = False,
    ) -> tuple[Severity, float]:
        w = self.config.weights
        score = (
            w["base"] * BASE_RISK.get(threat_class, 0.5)
            + w["conf"] * confidence
            + w["impact"] * max(0.0, min(1.0, impact))
            + w["asset"] * self.asset_criticality(entity_ip)
        )
        if killchain:
            score += self.config.killchain_bonus
        score = max(0.0, min(1.0, score))

        t = self.config.thresholds
        if score >= t["critical"]:
            severity = Severity.CRITICAL
        elif score >= t["high"]:
            severity = Severity.HIGH
        elif score >= t["medium"]:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        if severity is Severity.CRITICAL:
            blocked = confidence < self.config.critical_min_confidence or (
                degraded and self.config.critical_requires_not_degraded
            )
            if blocked:
                severity = Severity.HIGH
        return severity, round(score, 4)
