"""Necessary conditions on a classifier verdict.

The rule tier encodes what each threat class physically is: an amplification
attack is UDP traffic from reflector ports, a scan reaches many hosts or many
ports, exfiltration moves an unusual volume outward. The model was never told
any of that. It learned correlations from synthetic captures in which those
conditions happened to hold on every positive example, so it has no notion that
they are the definition rather than an incidental feature of the training set.

Against real traffic that shows immediately. Measured on ten minutes of ordinary
browsing, the model called a TCP flow to port 443 a UDP amplification attack,
a single 40-byte packet an exfiltration at full confidence, and a host that
contacted exactly one destination on exactly one port a reconnaissance scan.

So each class gets a necessary condition, drawn from the same physics the rule
tier uses and deliberately looser than the rule's own threshold -- the model is
allowed to be more sensitive than a rule, just not to contradict what the class
means. Failing the condition vetoes the verdict rather than lowering its score,
because no confidence is appropriate for a claim the evidence cannot support.

This is not a substitute for the model having seen realistic traffic. It is a
floor under how wrong an unrealistic model is permitted to be.
"""

from __future__ import annotations

from dataclasses import dataclass

from threatx.contracts.enums import Proto, ThreatClass
from threatx.features.extractor import FeatureRow

#: Ports that answer a small query with a large reply. An amplification attack
#: without one of these is not an amplification attack.
REFLECTOR_PORTS = frozenset({19, 53, 123, 137, 161, 389, 1900, 11211})

#: A resolver carries every client's lookups, so it satisfies every measure of
#: a DGA host while originating none of the queries. The rule tier excludes it
#: and the model tier has to as well: on CTU-13 scenario 9 excluding it from
#: only the rule moved 28 false positives on the resolver to 46, because the
#: classifier fired on the same features the rule had just stopped trusting.

#: IANA dynamic range. A packet arriving at an ephemeral port is the far end
#: answering something this host started -- a RST from a server that closed the
#: connection, most often. It is not a probe and not a flood, whatever it looks
#: like in isolation. Every flood and scan false positive on real browsing
#: targeted one of these; the real flood targeted port 80.
EPHEMERAL_PORT = 49152


@dataclass(frozen=True)
class Verdict:
    ok: bool
    reason: str = ""


def _v(name: str, row: FeatureRow, default: float = 0.0) -> float:
    value = row.values.get(name)
    return default if value is None else float(value)


def check(threat_class: ThreatClass, row: FeatureRow, thresholds: dict) -> Verdict:
    """Whether the evidence can support this class at all."""
    t = thresholds.get("plausibility", {})

    if threat_class is ThreatClass.DDOS_UDP_AMPLIFICATION:
        if row.protocol != int(Proto.UDP):
            return Verdict(False, "amplification is UDP; this flow is not")
        ports = {row.dst_port, row.values.get("src_port")}
        if not (ports & REFLECTOR_PORTS):
            return Verdict(False, "no reflector port involved")
        return Verdict(True)

    if threat_class is ThreatClass.DDOS_SYN_FLOOD:
        # Not a packet count: under an egress-only vantage a real flood is
        # visible only as single-packet flows, and counting packets vetoed it.
        if row.dst_port and row.dst_port >= EPHEMERAL_PORT:
            return Verdict(False, "ephemeral destination port; this is a reply")
        return Verdict(True)

    if threat_class is ThreatClass.DDOS_SLOW_HTTP:
        if _v("flow_age_s", row) < t.get("min_slow_http_age_s", 20.0):
            return Verdict(False, "not held open long enough")
        return Verdict(True)

    if threat_class is ThreatClass.RECON_VERTICAL_SCAN:
        if _v("src_distinct_dst_ports_60s", row) < t.get("min_scan_ports", 8):
            return Verdict(False, "a handful of ports is not a port sweep")
        return Verdict(True)

    if threat_class is ThreatClass.RECON_HORIZONTAL_SCAN:
        if _v("src_distinct_dst_hosts_60s", row) < t.get("min_scan_hosts", 8):
            return Verdict(False, "a handful of hosts is not a subnet sweep")
        return Verdict(True)

    if threat_class is ThreatClass.RECON_SLOW_SCAN:
        if row.dst_port and row.dst_port >= EPHEMERAL_PORT:
            return Verdict(False, "ephemeral destination port; this is a reply")
        hosts = _v("src_distinct_dst_hosts_600s", row)
        ports = _v("src_distinct_dst_ports_600s", row)
        if max(hosts, ports) < t.get("min_slow_scan_reach", 8):
            return Verdict(False, "no fan-out in ten minutes")
        return Verdict(True)

    if threat_class is ThreatClass.DATA_EXFILTRATION:
        # Exfiltration is an unusual volume leaving. Both halves matter: a large
        # transfer from a host that always makes large transfers is a backup,
        # and a 40-byte packet is not a transfer at all.
        if _v("bytes_total", row) < t.get("min_exfil_bytes", 100_000):
            return Verdict(False, "too little data to be an exfiltration")
        if _v("src_egress_zscore", row) < t.get("min_exfil_zscore", 1.0):
            return Verdict(False, "outbound volume is normal for this host")
        return Verdict(True)

    if threat_class is ThreatClass.DGA_DOMAIN:
        if _v("dns_unique_registered_domains", row) <= 0:
            return Verdict(False, "no DNS activity on this flow")
        if row.is_resolver:
            return Verdict(False, "a resolver's queries are its clients', not its own")
        return Verdict(True)

    if threat_class is ThreatClass.DNS_TUNNELING:
        if _v("dns_qname_entropy", row) <= 0 and _v("dns_unique_registered_domains", row) <= 0:
            return Verdict(False, "no DNS activity on this flow")
        if row.is_resolver:
            return Verdict(False, "a resolver's queries are its clients', not its own")
        return Verdict(True)

    if threat_class is ThreatClass.ENCRYPTED_C2:
        if not row.ja3:
            return Verdict(False, "no ClientHello was seen, over TLS or QUIC")
        return Verdict(True)

    return Verdict(True)
