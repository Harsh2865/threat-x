"""Cross-enclave corroboration over a shared feed.

Two sites watching the same C2 infrastructure cannot ask each other anything.
Neither is reachable from the other's production network, and neither will
publish its internal addressing to a third party. What they can do is write
one-way to a shared permissioned chain -- the same direction alerts already
travel, so this adds no return path to either enclave.

Each site publishes HMAC commitments over the external indicators it saw. A
second site that independently observes the same address derives the same
commitment and can corroborate it, while a reader without the site key learns
nothing and cannot enumerate candidates either.

The uplift is deliberately small. Another site seeing the same address is
evidence, not proof, and two sites running this same detector can be wrong in
exactly the same way -- correlated error is the standing risk of federating
identical software, and a large uplift would compound it rather than correct it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from threatx.contracts.alert import Alert
from threatx.contracts.enums import ThreatClass
from threatx.ledger.ioc import IoCLedger, Kind, build, commit, shareable

#: Classes whose external peer is the indicator worth sharing. Recon and the
#: DDoS families are excluded: the "indicator" there is a spoofed or scanned
#: address, and publishing those would fill the feed with noise nobody can act
#: on.
SHAREABLE_CLASSES = frozenset(
    {
        ThreatClass.C2_BEACONING,
        ThreatClass.ENCRYPTED_C2,
        ThreatClass.DATA_EXFILTRATION,
        ThreatClass.DNS_TUNNELING,
        ThreatClass.DGA_DOMAIN,
    }
)


@dataclass
class Corroboration:
    alert_id: str
    threat_class: str
    entity: str
    indicator_kind: str
    commitment: str
    peers: int
    confidence_before: float
    confidence_after: float

    @property
    def uplifted(self) -> bool:
        return self.confidence_after > self.confidence_before


@dataclass
class SiteReport:
    site: str
    published: int = 0
    skipped_internal: int = 0
    corroborated: list[Corroboration] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "site": self.site,
            "published": self.published,
            "skipped_internal": self.skipped_internal,
            "corroborated": [c.__dict__ for c in self.corroborated],
        }


def indicator_of(alert: Alert, networks: list) -> tuple[Kind, str] | None:
    """The external peer this alert is about, if it has one worth sharing."""
    if alert.threat_class not in SHAREABLE_CLASSES:
        return None
    tuple_ = alert.five_tuple
    if tuple_ is None or not tuple_.dst_ip:
        return None
    if not shareable(tuple_.dst_ip, networks):
        return None
    kind: Kind = "ipv6" if tuple_.ip_version == 6 else "ipv4"
    return kind, tuple_.dst_ip


def publish_site(
    site: str,
    site_key: bytes,
    alerts: list[Alert],
    networks: list,
    feed: IoCLedger,
) -> SiteReport:
    """Commit this site's external indicators to the shared feed."""
    report = SiteReport(site=site)
    seen: dict[str, int] = {}
    for alert in alerts:
        found = indicator_of(alert, networks)
        if found is None:
            tuple_ = alert.five_tuple
            if (
                alert.threat_class in SHAREABLE_CLASSES
                and tuple_ is not None
                and tuple_.dst_ip
                and not shareable(tuple_.dst_ip, networks)
            ):
                report.skipped_internal += 1
            continue
        kind, value = found
        digest = commit(site_key, kind, value)
        seen[digest] = seen.get(digest, 0) + 1
        feed.publish(
            build(
                site_key,
                site,
                kind,
                value,
                alert.threat_class,
                first_seen=alert.observed_window.start,
                last_seen=alert.observed_window.end,
                confidence=alert.confidence,
                observation_count=seen[digest],
            )
        )
        report.published += 1
    return report


def corroborate(
    site: str,
    site_key: bytes,
    alerts: list[Alert],
    networks: list,
    feed: IoCLedger,
) -> SiteReport:
    """Raise confidence where a peer independently reported the same indicator.

    Only peers count. A site corroborating itself is a site counting its own
    evidence twice, which is how a feedback loop starts.
    """
    report = SiteReport(site=site)
    for alert in alerts:
        found = indicator_of(alert, networks)
        if found is None:
            continue
        kind, value = found
        digest = commit(site_key, kind, value)
        peers = len({e.site for e in feed.lookup(site_key, kind, value) if e.site != site})
        if peers == 0:
            continue
        uplift = min(0.10, 0.05 * peers)
        before = alert.confidence
        after = round(min(1.0, before + uplift), 4)
        report.corroborated.append(
            Corroboration(
                alert_id=str(alert.alert_id),
                threat_class=alert.threat_class.value,
                entity=alert.entity.value,
                indicator_kind=kind,
                commitment=digest,
                peers=peers,
                confidence_before=before,
                confidence_after=after,
            )
        )
    return report


def now_hour() -> datetime:
    return datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
