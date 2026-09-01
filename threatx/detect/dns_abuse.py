"""DGA lookups and DNS tunnelling.

Two detectors sharing one parser, kept apart because they are different shapes.
A DGA host queries many distinct registered domains that mostly fail. A tunnel
queries one registered domain with many long subdomains that all succeed. Merged
into a single "suspicious DNS" detector, each would dilute the other.

Both are per-client aggregates rather than per-query verdicts. One strange
domain is noise; three hundred never-before-seen registered domains from one
host in a minute is a DGA host, and that distinction is the whole detector.
Leaning on cardinality rather than string entropy is also what keeps the DGA
side working against dictionary generators, which defeat entropy by design.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any

from threatx.contracts.alert import Evidence
from threatx.contracts.enums import CaptureMode, Fidelity, ThreatClass
from threatx.detect.base import ALL_MODES, DetectorBase, normalise_contributions
from threatx.detect.tier0_rules import RuleHit
from threatx.features.extractor import FeatureRow


class DgaDetector(DetectorBase):
    name = "dga_client"
    version = "0.1.0"
    tier = 1
    requires_modes = ALL_MODES
    min_fidelity = Fidelity.FULL_PACKET

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.t = thresholds["dga_domain"]
        self.skipped_resolver = 0

    def observe(self, row: FeatureRow) -> RuleHit | None:
        if not row.qname:
            return None
        if row.is_resolver:
            # A resolver carries the whole network's lookups and is therefore
            # the most prolific DGA client on any link it serves. On CTU-13
            # scenario 9 the CVUT resolver produced 75 of 79 false positives.
            # The queries are real; they are not this host's.
            self.skipped_resolver += 1
            return None
        unique = row.get("dns_unique_qnames_per_min")
        parents = row.get("dns_unique_registered_domains")
        bigram = row.get("dns_bigram_loglik")
        repeats = row.get("dns_repeat_query_frac")

        if unique < self.t["min_unique_qnames_per_min"]:
            return None
        # Many distinct names under one parent is a tunnel, not a DGA. The
        # ratio is what separates them and it has to be checked here, or every
        # tunnel is reported twice under two different classes.
        if parents < self.t["min_registered_domains"]:
            return None

        looks_random = bigram <= self.t["max_bigram_loglik"]
        confidence = self.t["base_confidence"] + (0.07 if looks_random else 0.0)
        confidence += 0.05 if repeats >= self.t["min_repeat_frac"] else 0.0

        return RuleHit(
            threat_class=ThreatClass.DGA_DOMAIN,
            entity_type="host",
            entity=row.src_ip,
            confidence=round(min(self.t["max_confidence"], confidence), 4),
            impact=min(1.0, unique / 600.0),
            detector=self.name,
            evidence=normalise_contributions(
                [
                    Evidence(
                        feature="dns_unique_qnames_per_min",
                        value=round(unique, 1),
                        baseline=self.t["min_unique_qnames_per_min"],
                        unit="1/min",
                        contribution=min(1.0, unique / 300.0),
                        note="distinct names queried per minute by one host",
                    ),
                    Evidence(
                        feature="dns_unique_registered_domains",
                        value=round(parents, 1),
                        baseline=self.t["min_registered_domains"],
                        unit="count",
                        contribution=min(1.0, parents / 200.0),
                        note="spread across many registered domains, not one parent",
                    ),
                    Evidence(
                        feature="dns_bigram_loglik",
                        value=round(bigram, 3),
                        baseline=self.t["max_bigram_loglik"],
                        unit="log2",
                        contribution=0.6 if looks_random else 0.15,
                        note=(
                            "character sequences improbable for a real domain"
                            if looks_random
                            else "readable names, so cardinality is carrying this"
                        ),
                    ),
                    Evidence(
                        feature="dns_repeat_query_frac",
                        value=round(repeats, 3),
                        baseline=self.t["min_repeat_frac"],
                        unit="ratio",
                        contribution=0.4 if repeats >= self.t["min_repeat_frac"] else 0.1,
                        note="repeated lookups, implying resolutions that failed",
                    ),
                ]
            ),
        )


class DnsTunnelDetector(DetectorBase):
    name = "dns_tunnel"
    version = "0.1.0"
    tier = 1
    requires_modes = ALL_MODES
    min_fidelity = Fidelity.FULL_PACKET

    def __init__(self, thresholds: dict[str, Any]) -> None:
        self.t = thresholds["dns_tunneling"]
        self._alerted: OrderedDict[str, int] = OrderedDict()
        self.skipped_resolver = 0

    def observe(self, row: FeatureRow) -> RuleHit | None:
        if not row.qname:
            return None
        if row.is_resolver:
            self.skipped_resolver += 1
            return None
        subdomains = row.get("dns_max_subdomains_per_parent")
        parents = row.get("dns_unique_registered_domains")
        mean_len = row.get("dns_mean_subdomain_len_per_parent")
        qtype_share = row.get("dns_tunnel_qtype_share")
        rate = row.get("dns_queries_per_min")

        if subdomains < self.t["min_subdomains_per_parent"]:
            return None
        if mean_len < self.t["min_subdomain_len"]:
            return None
        # Concentrated on one parent domain. Spread across many is a DGA.
        if parents > self.t["max_registered_domains"]:
            return None

        confidence = self.t["base_confidence"]
        if qtype_share >= self.t["min_tunnel_qtype_share"]:
            confidence += 0.06
        if mean_len >= self.t["long_subdomain_len"]:
            confidence += 0.04

        return RuleHit(
            threat_class=ThreatClass.DNS_TUNNELING,
            entity_type="host",
            entity=row.src_ip,
            confidence=round(min(self.t["max_confidence"], confidence), 4),
            impact=min(1.0, rate / 1200.0),
            detector=self.name,
            evidence=normalise_contributions(
                [
                    Evidence(
                        feature="dns_max_subdomains_per_parent",
                        value=round(subdomains, 1),
                        baseline=self.t["min_subdomains_per_parent"],
                        unit="count",
                        contribution=min(1.0, subdomains / 200.0),
                        note="distinct subdomains under a single registered domain",
                    ),
                    Evidence(
                        feature="dns_mean_subdomain_len_per_parent",
                        value=round(mean_len, 1),
                        baseline=self.t["min_subdomain_len"],
                        unit="chars",
                        contribution=min(1.0, mean_len / 63.0),
                        note="labels near the 63-byte limit, which is where data goes",
                    ),
                    Evidence(
                        feature="dns_tunnel_qtype_share",
                        value=round(qtype_share, 3),
                        baseline=self.t["min_tunnel_qtype_share"],
                        unit="ratio",
                        contribution=0.5 * qtype_share + 0.1,
                        note="record types chosen to carry payload rather than resolve",
                    ),
                    Evidence(
                        feature="dns_queries_per_min",
                        value=round(rate, 1),
                        baseline=60.0,
                        unit="1/min",
                        contribution=min(1.0, rate / 600.0),
                        note="sustained query rate to one parent",
                    ),
                ]
            ),
        )


def dns_mode_cap(mode: CaptureMode) -> float:
    """Query-side features survive an egress-only tap; the failure signal does not.

    NXDOMAIN is the classic DGA feature and it lives in the response, so an
    egress-only vantage has to lean on repeated queries instead and cannot be as
    sure. Tunnelling barely degrades, being almost entirely query-side.
    """
    return 0.85 if mode is CaptureMode.EGRESS_ONLY else 1.0
