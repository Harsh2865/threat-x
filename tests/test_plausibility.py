from __future__ import annotations

from threatx.contracts.enums import CaptureMode, Fidelity, ThreatClass
from threatx.detect.engine import load_thresholds
from threatx.detect.plausibility import check
from threatx.features.extractor import FeatureRow

THRESHOLDS = load_thresholds()

TCP = 6
UDP = 17


def row(
    protocol: int = TCP,
    dst_port: int = 443,
    ja3: str = "",
    is_resolver: bool = False,
    **values,
) -> FeatureRow:
    return FeatureRow(
        flow_id="f",
        ts_ns=0,
        src_ip="10.3.76.245",
        dst_ip="203.0.113.9",
        dst_port=dst_port,
        protocol=protocol,
        capture_mode=CaptureMode.BIDIRECTIONAL,
        fidelity=Fidelity.FULL_PACKET,
        values=values,
        ja3=ja3,
        is_resolver=is_resolver,
    )


def test_amplification_over_tcp_is_impossible():
    """Measured on real browsing: the model called a TCP flow to 443 a UDP
    amplification attack."""
    verdict = check(ThreatClass.DDOS_UDP_AMPLIFICATION, row(protocol=TCP), THRESHOLDS)
    assert not verdict.ok
    assert "UDP" in verdict.reason


def test_amplification_needs_a_reflector_port():
    assert not check(
        ThreatClass.DDOS_UDP_AMPLIFICATION, row(protocol=UDP, dst_port=443), THRESHOLDS
    ).ok
    assert check(ThreatClass.DDOS_UDP_AMPLIFICATION, row(protocol=UDP, dst_port=53), THRESHOLDS).ok


def test_a_reply_to_our_own_connection_is_not_a_flood_or_a_probe():
    """Every flood and scan false positive on real browsing arrived at an
    ephemeral port -- a server closing a connection this host opened."""
    for cls in (ThreatClass.DDOS_SYN_FLOOD, ThreatClass.RECON_SLOW_SCAN):
        assert not check(cls, row(dst_port=54978), THRESHOLDS).ok
        assert check(cls, row(dst_port=80, src_distinct_dst_hosts_600s=50), THRESHOLDS).ok


def test_a_flood_is_not_vetoed_by_packet_count():
    """An earlier version gated on packets and removed a real detection: under
    an egress-only vantage a flood is visible only as single-packet flows."""
    assert check(ThreatClass.DDOS_SYN_FLOOD, row(dst_port=80, packets=1), THRESHOLDS).ok


def test_a_scan_needs_fan_out():
    assert not check(
        ThreatClass.RECON_VERTICAL_SCAN, row(src_distinct_dst_ports_60s=2), THRESHOLDS
    ).ok
    assert check(
        ThreatClass.RECON_VERTICAL_SCAN, row(src_distinct_dst_ports_60s=120), THRESHOLDS
    ).ok
    assert not check(
        ThreatClass.RECON_HORIZONTAL_SCAN, row(src_distinct_dst_hosts_60s=3), THRESHOLDS
    ).ok


def test_exfiltration_needs_volume_and_abnormality():
    """A 40-byte packet was being called exfiltration at full confidence, by a
    host uploading less than its own baseline."""
    assert not check(
        ThreatClass.DATA_EXFILTRATION, row(bytes_total=40, src_egress_zscore=5.0), THRESHOLDS
    ).ok
    assert not check(
        ThreatClass.DATA_EXFILTRATION,
        row(bytes_total=5_000_000, src_egress_zscore=-0.2),
        THRESHOLDS,
    ).ok
    assert check(
        ThreatClass.DATA_EXFILTRATION,
        row(bytes_total=5_000_000, src_egress_zscore=3.0),
        THRESHOLDS,
    ).ok


def test_encrypted_c2_needs_a_client_hello():
    assert not check(ThreatClass.ENCRYPTED_C2, row(ja3=""), THRESHOLDS).ok
    assert check(ThreatClass.ENCRYPTED_C2, row(ja3="abc123"), THRESHOLDS).ok


def test_dns_classes_need_dns():
    assert not check(ThreatClass.DGA_DOMAIN, row(), THRESHOLDS).ok
    assert check(ThreatClass.DGA_DOMAIN, row(dns_unique_registered_domains=40), THRESHOLDS).ok


def test_the_dns_classes_veto_a_resolver_the_way_the_rules_do():
    """Excluding the resolver from the rule tier alone made things worse: on
    CTU-13 scenario 9 the classifier's false positives on 147.32.80.9 went from
    28 to 46, firing on exactly the features the rule had stopped trusting. A
    necessary condition has to bind both tiers or the verdict just moves."""
    evidence = dict(dns_unique_registered_domains=700, dns_qname_entropy=4.1)
    for cls in (ThreatClass.DGA_DOMAIN, ThreatClass.DNS_TUNNELING):
        assert check(cls, row(**evidence), THRESHOLDS).ok
        vetoed = check(cls, row(is_resolver=True, **evidence), THRESHOLDS)
        assert not vetoed.ok
        assert "resolver" in vetoed.reason


def test_an_unknown_class_is_not_vetoed():
    """The gate is a veto on specific claims, not a whitelist."""
    assert check(ThreatClass.ANOMALY_UNCLASSIFIED, row(), THRESHOLDS).ok
    assert check(ThreatClass.BENIGN, row(), THRESHOLDS).ok
