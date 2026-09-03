"""Malware inside encrypted sessions, from metadata alone.

Two independent signals, and the design depends on them staying independent.

The client's TLS stack is a fingerprint: malware built on Go, or on a custom
OpenSSL, offers a cipher list and extension ordering no browser produces, and
omits the GREASE values every modern browser inserts. That signal is cheap and
strong and *copyable* -- an author who cares can lift a browser's ClientHello
verbatim, and some do.

So the packet size and timing sequence sits alongside it rather than behind it.
A check-in is a small request and a small reply on a schedule; page loading is a
burst of large replies. That shape survives a copied fingerprint, and the
ablation that matters is measuring this detector with the fingerprint feature
removed entirely.
"""

from __future__ import annotations

from typing import Any

import numpy as np

from threatx.contracts.alert import Evidence
from threatx.contracts.enums import CaptureMode, Fidelity, ThreatClass
from threatx.contracts.flow import FlowRecord
from threatx.detect.base import ALL_MODES, DetectorBase, normalise_contributions
from threatx.detect.tier0_rules import RuleHit
from threatx.features.extractor import FeatureRow

NS = 1_000_000_000


def splt_shape(rec: FlowRecord) -> tuple[float, float, float]:
    """Reply-to-request size ratio, reply variability, and exchange count.

    Browsing pulls far more than it pushes and the reply sizes vary wildly.
    A check-in pulls about as much as it pushes, every time.
    """
    if not rec.splt:
        return 0.0, 0.0, 0.0
    lengths = np.array([length for length, _ in rec.splt], dtype=np.float64)
    outbound = lengths[lengths > 0]
    inbound = -lengths[lengths < 0]
    if not len(outbound) or not len(inbound):
        return 0.0, 0.0, float(len(lengths))
    ratio = float(inbound.sum() / max(outbound.sum(), 1.0))
    median = float(np.median(inbound))
    variability = float(np.median(np.abs(inbound - median)) / median) if median > 0 else 1.0
    return ratio, variability, float(len(lengths))


class EncryptedC2Detector(DetectorBase):
    name = "encrypted_session"
    version = "0.1.0"
    tier = 1
    requires_modes = ALL_MODES
    # The ClientHello and the packet sequence both need whole packets.
    min_fidelity = Fidelity.FULL_PACKET

    def __init__(self, thresholds: dict[str, Any], use_fingerprint: bool = True) -> None:
        self.t = thresholds["encrypted_c2"]
        # Turned off for the ablation, which is the honest way to find out
        # whether the behavioural half is doing any work.
        self.use_fingerprint = use_fingerprint

    def observe(self, rec: FlowRecord, row: FeatureRow) -> RuleHit | None:
        # A ClientHello is the evidence that this session is encrypted at all.
        # Scoring packet shape without it means scoring arbitrary traffic, and
        # an OT poll loop passes every behavioural test by accident.
        if not row.ja3:
            return None

        # A ClientHello is the same structure whichever transport carried it, so
        # the fingerprint half works on QUIC exactly as it does on TCP. Only the
        # feature prefix differs. Reading `tls_` unconditionally is how a client
        # speaking HTTP/3 used to walk past this detector: the fingerprint was
        # extracted, and then every threshold below compared it against nothing.
        proto = "quic" if row.available("quic_ja3_rarity") else "tls"
        rarity = row.get(f"{proto}_ja3_rarity")
        has_grease = row.get(f"{proto}_has_grease")
        cipher_count = row.get(f"{proto}_cipher_count")
        has_sni = row.get(f"{proto}_has_sni")
        saw_hello = bool(row.ja3)

        ratio, variability, exchanges = splt_shape(rec)
        behavioural = (
            exchanges >= self.t["min_splt_packets"]
            and self.t["min_reply_ratio"] <= ratio <= self.t["max_reply_ratio"]
            and variability <= self.t["max_reply_variability"]
        )

        fingerprint = False
        if self.use_fingerprint and saw_hello:
            fingerprint = (
                rarity >= self.t["min_ja3_rarity"]
                and not has_grease
                and cipher_count <= self.t["max_cipher_count"]
            )

        if not behavioural and not fingerprint:
            return None

        confidence = self.t["base_confidence"]
        if behavioural and fingerprint:
            # Two independent signals agreeing is worth more than either alone,
            # because the fingerprint half can be forged and the behavioural
            # half cannot be forged as cheaply.
            confidence += 0.10
        elif fingerprint and not behavioural:
            confidence -= 0.08

        evidence = [
            Evidence(
                feature="splt_reply_ratio",
                value=round(ratio, 3),
                baseline=self.t["max_reply_ratio"],
                unit="ratio",
                contribution=0.9 if behavioural else 0.2,
                note="replies about the size of requests, unlike page loading",
            ),
            Evidence(
                feature="splt_reply_variability",
                value=round(variability, 3),
                baseline=self.t["max_reply_variability"],
                unit="ratio",
                contribution=0.7 if behavioural else 0.2,
                note="near-identical response sizes across the session",
            ),
        ]
        if saw_hello:
            evidence.append(
                Evidence(
                    feature=f"{proto}_ja3_rarity",
                    value=round(rarity, 4),
                    baseline=self.t["min_ja3_rarity"],
                    unit="ratio",
                    contribution=0.8 if fingerprint else 0.15,
                    note="a client fingerprint almost nothing else on this network uses",
                )
            )
            evidence.append(
                Evidence(
                    feature=f"{proto}_has_grease",
                    value=float(has_grease),
                    baseline=1.0,
                    unit="bool",
                    contribution=0.5 if not has_grease else 0.05,
                    note="no GREASE values, which every modern browser sends",
                )
            )
        if not has_sni and saw_hello:
            evidence.append(
                Evidence(
                    feature=f"{proto}_has_sni",
                    value=0.0,
                    baseline=1.0,
                    unit="bool",
                    contribution=0.3,
                    note="no server name offered",
                )
            )

        return RuleHit(
            threat_class=ThreatClass.ENCRYPTED_C2,
            entity_type="host",
            entity=row.src_ip,
            confidence=round(min(self.t["max_confidence"], confidence), 4),
            impact=0.5,
            detector=self.name,
            evidence=normalise_contributions(evidence),
        )


def encrypted_mode_cap(mode: CaptureMode) -> float:
    """An egress-only tap loses the server side entirely.

    No ServerHello, no certificate, and only half the packet sequence. The
    client fingerprint survives, so the detector still works, but it is not
    entitled to the same confidence.
    """
    if mode is CaptureMode.INGRESS_ONLY:
        return 0.50
    if mode is CaptureMode.EGRESS_ONLY:
        return 0.78
    return 1.0
