"""Indicator sharing between enclaves that cannot query each other.

Two critical-infrastructure sites both watching for the same C2 infrastructure
have no way to ask each other anything: neither is reachable from the other's
production network, and neither wants to publish its internal addressing to a
third party. Publishing one-way to a shared permissioned chain fits that shape
exactly.

What goes on the shared chain is an HMAC commitment, never the indicator. Two
sites that independently observe the same address derive the same commitment
under a shared site key and can corroborate each other, while a reader without
the key learns nothing -- and cannot enumerate candidates either, because the
key is what makes the mapping unguessable.
"""

from __future__ import annotations

import hmac
from datetime import UTC, datetime
from hashlib import sha256
from typing import Literal

from threatx.contracts.enums import ThreatClass
from threatx.contracts.ledger import IoCCommitment

#: No "ja4". Nothing in the pipeline computes one -- the TLS plane deliberately
#: publishes its own order-independent fingerprint instead, because the extended
#: JA4 variants carry their own licence terms (see features/plane_c/tls.py).
#: A kind the system can never emit is an invitation for another enclave to
#: publish commitments this one cannot corroborate.
Kind = Literal["ipv4", "ipv6", "domain", "ja3"]


def commit(site_key: bytes, kind: Kind, value: str) -> str:
    """HMAC-SHA256 over "<kind>:<value>". Deterministic across sites sharing a key."""
    if not site_key:
        raise ValueError("a site key is required; an unkeyed hash would be enumerable")
    return hmac.new(site_key, f"{kind}:{value}".encode(), sha256).hexdigest()


def matches(site_key: bytes, commitment: str, kind: Kind, value: str) -> bool:
    """Constant-time check that a candidate produces a published commitment."""
    return hmac.compare_digest(commitment, commit(site_key, kind, value))


def _hour(ts: datetime) -> datetime:
    return ts.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def confidence_bucket(confidence: float) -> Literal["low", "medium", "high"]:
    """Buckets rather than a number: a precise confidence leaks how much of the
    activity a site saw, which is itself intelligence about that site."""
    if confidence >= 0.85:
        return "high"
    if confidence >= 0.6:
        return "medium"
    return "low"


def build(
    site_key: bytes,
    site: str,
    kind: Kind,
    value: str,
    threat_class: ThreatClass,
    *,
    first_seen: datetime,
    last_seen: datetime,
    confidence: float,
    observation_count: int = 1,
) -> IoCCommitment:
    return IoCCommitment(
        commitment=commit(site_key, kind, value),
        kind=kind,
        threat_class=threat_class,
        # Bucketed to the hour, because exact timing reveals when a site is
        # watched and how quickly it reacts.
        first_seen_hour=_hour(first_seen),
        last_seen_hour=_hour(last_seen),
        confidence_bucket=confidence_bucket(confidence),
        observation_count=observation_count,
        site=site,
    )


def shareable(value: str, networks: list) -> bool:
    """Whether an address is worth publishing to a shared feed.

    Internal addresses are excluded for two reasons that point the same way: a
    peer's DNS resolver is useless to anyone else as an indicator, and 10.4.0.53
    published under a key a peer holds is our own network topology handed over.
    A DGA alert names the resolver it queried through, so without this filter
    the first thing federation would share is the inside of the network.
    """
    import ipaddress

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        # Not an address at all -- a domain or a fingerprint. Those carry no
        # internal topology and are shareable on their own terms.
        return True
    if address.is_private or address.is_loopback or address.is_link_local:
        return False
    return not any(address in net for net in networks)


class IoCLedger:
    """Corroboration across sites, without any site revealing what it sees."""

    def __init__(self) -> None:
        self._by_commitment: dict[str, list[IoCCommitment]] = {}

    def publish(self, entry: IoCCommitment) -> None:
        self._by_commitment.setdefault(entry.commitment, []).append(entry)

    def append_to(self, path) -> None:
        """Write the feed out. One JSON object per line, append-only."""
        from pathlib import Path

        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8") as fh:
            for entries in self._by_commitment.values():
                for entry in entries:
                    fh.write(entry.model_dump_json() + "\n")

    @classmethod
    def read(cls, path) -> IoCLedger:
        """Load a shared feed. Missing file means nobody has published yet."""
        from pathlib import Path

        ledger = cls()
        p = Path(path)
        if not p.exists():
            return ledger
        with p.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    ledger.publish(IoCCommitment.model_validate_json(line))
        return ledger

    def corroboration(self, commitment: str) -> int:
        """How many distinct sites reported this indicator."""
        return len({e.site for e in self._by_commitment.get(commitment, [])})

    def lookup(self, site_key: bytes, kind: Kind, value: str) -> list[IoCCommitment]:
        return list(self._by_commitment.get(commit(site_key, kind, value), []))

    def confidence_uplift(self, commitment: str) -> float:
        """Extra confidence from independent corroboration.

        Capped, and deliberately modest: another site seeing the same address is
        evidence, not proof, and two sites running the same detector can be
        wrong in the same way.
        """
        others = max(0, self.corroboration(commitment) - 1)
        return min(0.10, 0.05 * others)

    def __len__(self) -> int:
        return len(self._by_commitment)
