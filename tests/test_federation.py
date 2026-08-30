from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from threatx.contracts.alert import Alert, Entity, FiveTuple, Window
from threatx.contracts.enums import CaptureMode, Fidelity, Severity, ThreatClass
from threatx.ledger.federation import (
    SHAREABLE_CLASSES,
    corroborate,
    indicator_of,
    publish_site,
)
from threatx.ledger.ioc import IoCLedger, commit, matches, shareable

NETS = [ipaddress.ip_network("10.4.0.0/16")]
KEY_A = b"shared-site-key"
KEY_B = b"a-different-key"


def alert(
    threat_class: ThreatClass = ThreatClass.C2_BEACONING,
    dst: str = "185.203.116.44",
    entity: str = "10.4.19.32",
    confidence: float = 0.9,
) -> Alert:
    now = datetime.now(UTC)
    return Alert(
        alert_id=uuid4(),
        detected_at=now,
        observed_window=Window(start=now, end=now),
        capture_relative_ns=0,
        entity=Entity(type="host", value=entity),
        five_tuple=FiveTuple(src_ip=entity, dst_ip=dst, dst_port=8080, protocol=6),
        threat_class=threat_class,
        severity=Severity.HIGH,
        severity_score=0.7,
        confidence=confidence,
        detector={"name": "test", "version": "0", "tier": 1},
        feature_extractor_version="0.1.0",
        capture_mode=CaptureMode.BIDIRECTIONAL,
        ingest_fidelity=Fidelity.FULL_PACKET,
        detection_latency_ms=10,
    )


def test_commitments_agree_across_sites_sharing_a_key():
    """Two sites seeing the same address derive the same commitment."""
    assert commit(KEY_A, "ipv4", "185.203.116.44") == commit(KEY_A, "ipv4", "185.203.116.44")
    assert matches(KEY_A, commit(KEY_A, "ipv4", "185.203.116.44"), "ipv4", "185.203.116.44")


def test_a_different_key_gives_a_different_commitment():
    assert commit(KEY_A, "ipv4", "185.203.116.44") != commit(KEY_B, "ipv4", "185.203.116.44")


def test_an_unkeyed_commitment_is_refused():
    """Without a key the mapping is enumerable: an attacker hashes every address
    in the space and reads the feed."""
    with pytest.raises(ValueError):
        commit(b"", "ipv4", "185.203.116.44")


def test_internal_addresses_are_never_shareable():
    """A DGA alert names the resolver it queried through. Publishing that hands
    a peer our own topology, and is useless to them as an indicator."""
    assert shareable("185.203.116.44", NETS) is True
    assert shareable("10.4.0.53", NETS) is False
    assert shareable("192.168.1.1", NETS) is False
    assert shareable("127.0.0.1", NETS) is False


def test_domains_and_fingerprints_stay_shareable():
    assert shareable("cdn-metrics.link", NETS) is True


def test_only_classes_with_a_meaningful_peer_are_shared():
    """A spoofed flood source is not an indicator anyone can act on."""
    assert ThreatClass.DDOS_SYN_FLOOD not in SHAREABLE_CLASSES
    assert ThreatClass.RECON_VERTICAL_SCAN not in SHAREABLE_CLASSES
    assert indicator_of(alert(ThreatClass.DDOS_SYN_FLOOD), NETS) is None
    assert indicator_of(alert(ThreatClass.C2_BEACONING), NETS) == ("ipv4", "185.203.116.44")


def test_an_internal_destination_is_skipped_and_counted():
    feed = IoCLedger()
    report = publish_site(
        "site-alpha",
        KEY_A,
        [alert(ThreatClass.DGA_DOMAIN, dst="10.4.0.53")],
        NETS,
        feed,
    )
    assert report.published == 0
    assert report.skipped_internal == 1
    assert len(feed) == 0


def test_a_peer_raises_confidence():
    feed = IoCLedger()
    publish_site("site-alpha", KEY_A, [alert()], NETS, feed)
    found = corroborate(
        "site-beta", KEY_A, [alert(entity="10.7.31.68", confidence=0.88)], NETS, feed
    )
    assert len(found.corroborated) == 1
    row = found.corroborated[0]
    assert row.peers == 1
    assert row.confidence_after == pytest.approx(0.93)
    assert row.uplifted


def test_a_site_does_not_corroborate_itself():
    """Counting your own evidence twice is how a feedback loop starts."""
    feed = IoCLedger()
    publish_site("site-alpha", KEY_A, [alert()], NETS, feed)
    found = corroborate("site-alpha", KEY_A, [alert()], NETS, feed)
    assert found.corroborated == []


def test_uplift_is_capped_however_many_peers_agree():
    """Sites running this same detector can be wrong in the same way, so
    corroboration is evidence rather than proof."""
    feed = IoCLedger()
    for site in ("a", "b", "c", "d", "e", "f"):
        publish_site(site, KEY_A, [alert()], NETS, feed)
    found = corroborate("site-beta", KEY_A, [alert(confidence=0.80)], NETS, feed)
    assert found.corroborated[0].confidence_after == pytest.approx(0.90)


def test_a_site_without_the_key_learns_nothing(tmp_path: Path):
    """The feed is readable; the indicators in it are not."""
    feed = IoCLedger()
    publish_site("site-alpha", KEY_A, [alert()], NETS, feed)
    path = tmp_path / "ioc.jsonl"
    feed.append_to(path)

    published = path.read_text(encoding="utf-8")
    assert "185.203.116.44" not in published
    assert "10.4.19.32" not in published

    # Holding the wrong key, the same address does not resolve to the entry.
    reloaded = IoCLedger.read(path)
    assert reloaded.lookup(KEY_B, "ipv4", "185.203.116.44") == []
    assert len(reloaded.lookup(KEY_A, "ipv4", "185.203.116.44")) == 1


def test_the_feed_round_trips_through_a_file(tmp_path: Path):
    feed = IoCLedger()
    publish_site("site-alpha", KEY_A, [alert()], NETS, feed)
    path = tmp_path / "ioc.jsonl"
    feed.append_to(path)
    assert len(IoCLedger.read(path)) == len(feed)


def test_reading_a_feed_nobody_has_written_is_empty_not_an_error(tmp_path: Path):
    assert len(IoCLedger.read(tmp_path / "absent.jsonl")) == 0
