"""Wires features to detectors to scored, deduplicated, hash-chained alerts.

Detection latency is measured from the first observation in the evidence window
to the moment the alert exists, not from whenever it was convenient to start the
clock. That definition is written down here and in the docs so the number cannot
quietly become an easier one.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from threatx import FEATURE_EXTRACTOR_VERSION
from threatx.config import Config
from threatx.contracts.alert import (
    Alert,
    DetectorRef,
    Entity,
    FiveTuple,
    MitreRef,
    Provenance,
    Window,
)
from threatx.contracts.enums import (
    BaselineState,
    CaptureMode,
    Fidelity,
    LedgerStatus,
    ThreatClass,
)
from threatx.detect import plausibility
from threatx.detect.beacon import BeaconDetector
from threatx.detect.beacon import mode_confidence_cap as beacon_cap
from threatx.detect.dns_abuse import DgaDetector, DnsTunnelDetector
from threatx.detect.dns_abuse import dns_mode_cap as dns_cap
from threatx.detect.encrypted import EncryptedC2Detector
from threatx.detect.encrypted import encrypted_mode_cap as encrypted_cap
from threatx.detect.tier0_rules import MITRE, RuleHit, SourceRules, VolumetricRules
from threatx.detect.tier1_lgbm import (
    Tier1Batcher,
    Tier1Classifier,
    latest_bundle,
    load_bundle,
)
from threatx.detect.tier2_anomaly import AnomalyDetector
from threatx.features.extractor import FeatureExtractor, FeatureRow
from threatx.fusion.dedupe import Suppressor
from threatx.fusion.incidents import IncidentCorrelator
from threatx.fusion.severity import SeverityScorer
from threatx.sink.jsonl import AlertSink
from threatx.sink.ring import AlertRing

NS = 1_000_000_000
DEFAULT_THRESHOLDS = Path("config/thresholds.yaml")

SPECIALIST_MITRE = {
    ThreatClass.C2_BEACONING: ("TA0011", "T1071.001"),
    ThreatClass.ENCRYPTED_C2: ("TA0011", "T1573.002"),
    ThreatClass.DGA_DOMAIN: ("TA0011", "T1568.002"),
    ThreatClass.DNS_TUNNELING: ("TA0011", "T1071.004"),
    ThreatClass.DATA_EXFILTRATION: ("TA0010", "T1048"),
}


def load_thresholds(path: str | Path | None = None) -> dict[str, Any]:
    p = Path(path) if path else DEFAULT_THRESHOLDS
    if not p.exists():
        raise FileNotFoundError(f"threshold file not found: {p}")
    return yaml.safe_load(p.read_text(encoding="utf-8"))


#: Classes named for the host under attack rather than the one attacking. A
#: spoofed flood presents a fresh source per packet, so keying its alerts on the
#: source gives one alert per flow and defeats suppression entirely -- 79,000
#: alerts for one flood, every one of them technically true.
VICTIM_ORIENTED = frozenset(
    {
        ThreatClass.DDOS_SYN_FLOOD,
        ThreatClass.DDOS_UDP_AMPLIFICATION,
        ThreatClass.DDOS_SLOW_HTTP,
    }
)


def alert_entity(threat_class: ThreatClass, row: FeatureRow) -> str:
    """Who the alert is about: the target for floods, the actor otherwise."""
    return row.dst_ip if threat_class in VICTIM_ORIENTED else row.src_ip


#: How many recent alerts the latency percentiles are taken over.
#:
#: Every latency since the run began was kept before this, which made the
#: figure describe the run's whole history: after a few hundred alerts a new
#: sample moves p95 by nothing, so the number on the dashboard sat still while
#: everything around it changed, and on a run left going all day it would never
#: move again. It also grew without limit, one integer per alert forever.
#: A window answers the question a live reader is actually asking -- how is it
#: doing *now* -- and bounds the memory. Batch runs emit fewer alerts than this
#: in total, so their reported figures are unchanged.
LATENCY_WINDOW = 512


@dataclass
class EngineStats:
    alerts_emitted: int = 0
    alerts_suppressed: int = 0
    implausible: int = 0
    escalations: int = 0
    rules_fired: int = 0
    latency_ms: deque[int] = field(default_factory=lambda: deque(maxlen=LATENCY_WINDOW))
    disabled_detectors: dict[str, str] = field(default_factory=dict)
    incidents: int = 0
    multi_stage_incidents: int = 0

    def percentile(self, p: float) -> float:
        if not self.latency_ms:
            return 0.0
        ordered = sorted(self.latency_ms)
        idx = min(len(ordered) - 1, int(p / 100 * len(ordered)))
        return float(ordered[idx])

    def to_dict(self) -> dict:
        return {
            "alerts_emitted": self.alerts_emitted,
            "alerts_suppressed": self.alerts_suppressed,
            "implausible_verdicts": self.implausible,
            "escalations": self.escalations,
            "rules_fired": self.rules_fired,
            "latency_p50_ms": self.percentile(50),
            "latency_p95_ms": self.percentile(95),
            "latency_p99_ms": self.percentile(99),
            # Percentiles are the right measure and a poor live indicator: three
            # new samples cannot move the 95th of five hundred, so the figure
            # sits still while alerts arrive. The newest one moves every time,
            # and answers a question an operator has anyway -- how long ago did
            # the detector know about the thing it just told me.
            "latency_last_ms": float(self.latency_ms[-1]) if self.latency_ms else 0.0,
            "latency_samples": len(self.latency_ms),
            "disabled_detectors": self.disabled_detectors,
            "incidents": self.incidents,
            "multi_stage_incidents": self.multi_stage_incidents,
        }


class DetectionEngine:
    def __init__(
        self,
        config: Config,
        thresholds: dict[str, Any] | None = None,
        sink: AlertSink | None = None,
        capture_sha256: str | None = None,
        ledger: Any | None = None,
        model_dir: str | None = None,
    ) -> None:
        self.config = config
        self.thresholds = thresholds if thresholds is not None else load_thresholds()
        self.extractor = FeatureExtractor(config)
        self.scorer = SeverityScorer(config.site, config.fusion.severity)
        self.suppressor = Suppressor(
            window_s=config.fusion.dedupe_window_s,
            escalation_delta=config.fusion.escalation_delta,
        )
        self.ring = AlertRing(config.sink.ring_size)
        self.sink = sink
        self.ledger = ledger
        self.stats = EngineStats()
        self.capture_sha256 = capture_sha256
        self.policy_hash = config.policy_hash()

        self.volumetric = VolumetricRules(self.thresholds)
        self.source_rules = SourceRules(self.thresholds)
        self.beacon = BeaconDetector(self.thresholds, config.capture.networks)
        self.dga = DgaDetector(self.thresholds)
        self.tunnel = DnsTunnelDetector(self.thresholds)
        self.encrypted = EncryptedC2Detector(self.thresholds)
        self.anomaly = AnomalyDetector(self.thresholds)
        # The rule tier is a complete detector on its own, so a missing or
        # unreadable bundle degrades the system rather than stopping it.
        bundle = load_bundle(latest_bundle(model_dir or "models"))
        self.tier1 = (
            Tier1Classifier(
                bundle,
                config.detect.emit_threshold,
                config.detect.degraded_emit_threshold,
            )
            if bundle
            else None
        )
        self.batcher = Tier1Batcher(self.tier1) if self.tier1 else None
        self.model_bundle = bundle.name if bundle else None
        self.model_registry_root = bundle.registry_root if bundle else None
        self.incidents = IncidentCorrelator(window_s=config.fusion.incident_window_s)
        self._detectors = [
            self.volumetric,
            self.source_rules,
            self.beacon,
            self.dga,
            self.tunnel,
            self.encrypted,
            self.anomaly,
        ]
        if self.tier1 is not None:
            self._detectors.append(self.tier1)
        for det in self._detectors:
            reason = det.disabled_reason(config.capture.mode, config.capture.fidelity)
            if reason:
                self.stats.disabled_detectors[det.name] = reason

        # Egress-only capture cannot see a victim's inbound traffic, and every
        # bidirectional feature is unavailable, so alerts say so rather than
        # implying a confidence the vantage cannot support.
        self.degraded = config.capture.mode is not CaptureMode.BIDIRECTIONAL
        self.degraded_reason = (
            None
            if not self.degraded
            else f"capture mode {config.capture.mode.value}: reverse direction not observed"
        )

    # -- ingestion ----------------------------------------------------------

    def observe(self, obs: Any) -> list[Alert]:
        """Per packet. Volumetric rules fire here, on one-second windows."""
        alerts: list[Alert] = []
        for window in self.extractor.observe(obs):
            if not self.volumetric.enabled_for(
                self.config.capture.mode, self.config.capture.fidelity
            ):
                continue
            window_start_ns = window.ts_ns - int(window.window_s * NS)
            for hit in self.volumetric.evaluate(window):
                self.stats.rules_fired += 1
                alert = self._build(hit, window.ts_ns, window_start_ns, None)
                if alert is not None:
                    alerts.append(alert)
        return alerts

    def on_flow(self, rec: Any) -> tuple[FeatureRow, list[Alert]]:
        """Per flow record. Source-side rules fire here."""
        row = self.extractor.on_flow(rec)
        alerts: list[Alert] = []
        mode, fidelity = self.config.capture.mode, self.config.capture.fidelity
        hits: list[RuleHit] = []

        if self.source_rules.enabled_for(mode, fidelity):
            hits.extend(
                self.source_rules.evaluate(
                    row.source, row.get("flow_age_s", 0.0), row.get("bytes_total", 0.0)
                )
            )
        # The specialists run on the same record. Each keeps its own state,
        # because its signal lives in a shape the per-flow vector cannot hold.
        if self.beacon.enabled_for(mode, fidelity):
            hit = self.beacon.observe(rec)
            if hit is not None:
                hits.append(hit)
        if row.qname:
            for detector in (self.dga, self.tunnel):
                if detector.enabled_for(mode, fidelity):
                    hit = detector.observe(row)
                    if hit is not None:
                        hits.append(hit)
        if row.ja3 and self.encrypted.enabled_for(mode, fidelity):
            hit = self.encrypted.observe(rec, row)
            if hit is not None:
                hits.append(hit)

        # Tier-1 scores in batches, so its verdicts arrive a little later than
        # the record that produced them. Bounded by the batcher's time limit.
        tier1_alerts: list[Alert] = []
        if self.batcher is not None and self.tier1.enabled_for(mode, fidelity):
            vector = self.tier1.vectorise(row.values, row.unavailable)
            scored = self.batcher.add(
                vector, (row, rec.last_seen_ns, rec.first_seen_ns), rec.last_seen_ns
            )
            tier1_alerts = self._emit_scored(scored)

        if self.anomaly.enabled_for(mode, fidelity):
            hit = self.anomaly.observe(row, flagged=bool(hits))
            if hit is not None:
                hits.append(hit)

        for hit in hits:
            self.stats.rules_fired += 1
            # The evidence is this window, so latency is measured from the window
            # start. Measuring from flow start would report the age of a
            # long-lived connection as detection latency.
            alert = self._build(hit, rec.last_seen_ns, rec.first_seen_ns, row)
            if alert is not None:
                alerts.append(alert)
        return row, alerts + tier1_alerts

    def flush(self, now_ns: int) -> list[Alert]:
        alerts: list[Alert] = []
        if self.batcher is not None:
            alerts.extend(self._emit_scored(self.batcher.flush()))
        for window in self.extractor.entities.flush_windows(now_ns):
            for hit in self.volumetric.evaluate(window):
                self.stats.rules_fired += 1
                alert = self._build(
                    hit, window.ts_ns, window.ts_ns - int(window.window_s * NS), None
                )
                if alert is not None:
                    alerts.append(alert)
        return alerts

    # -- alert construction -------------------------------------------------

    def _emit_scored(self, scored: list[tuple]) -> list[Alert]:
        """Turn a flushed batch of model verdicts into alerts."""
        out: list[Alert] = []
        for context, index, confidence, vector in scored:
            row, now_ns, evidence_start_ns = context
            if not self.tier1.should_emit(index, confidence, self.degraded):
                continue
            try:
                threat_class = ThreatClass(self.tier1.classes[index])
            except ValueError:
                continue
            verdict = plausibility.check(threat_class, row, self.thresholds)
            if not verdict.ok:
                self.stats.implausible += 1
                continue
            hit = RuleHit(
                threat_class=threat_class,
                entity_type="host",
                entity=alert_entity(threat_class, row),
                confidence=round(confidence, 4),
                impact=0.5,
                detector=self.tier1.name,
                deferred_evidence=(lambda v=vector, i=index: self.tier1.evidence(v, i)),
            )
            self.stats.rules_fired += 1
            alert = self._build(hit, now_ns, evidence_start_ns, row)
            if alert is not None:
                out.append(alert)
        return out

    def _confidence_ceiling(self, threat_class: ThreatClass) -> float:
        """How sure this vantage is entitled to be about this class.

        A tap that cannot see the reverse direction does not get to report the
        confidence of one that can, however well the detector scored.
        """
        mode = self.config.capture.mode
        if mode is CaptureMode.BIDIRECTIONAL:
            return 1.0
        if threat_class is ThreatClass.C2_BEACONING:
            return beacon_cap(mode)
        if threat_class is ThreatClass.ENCRYPTED_C2:
            return encrypted_cap(mode)
        if threat_class in (ThreatClass.DGA_DOMAIN, ThreatClass.DNS_TUNNELING):
            return dns_cap(mode)
        if threat_class is ThreatClass.DATA_EXFILTRATION:
            return 0.70
        return 0.95

    def _build(
        self, hit: RuleHit, now_ns: int, evidence_start_ns: int, row: FeatureRow | None
    ) -> Alert | None:
        ceiling = self._confidence_ceiling(hit.threat_class)
        hit.confidence = min(hit.confidence, ceiling)
        severity, score = self.scorer.score(
            hit.threat_class,
            hit.confidence,
            hit.impact,
            hit.entity,
            degraded=self.degraded,
        )
        key = (hit.entity, hit.threat_class.value, self.config.capture.mode.value)
        per_class = self.config.fusion.dedupe_window_by_class_s.get(hit.threat_class.value)
        emit, repeat = self.suppressor.admit(
            key, now_ns, score, int(per_class * NS) if per_class else None
        )
        if not emit:
            self.stats.alerts_suppressed += 1
            return None

        if hit.deferred_evidence is not None and not hit.evidence:
            hit.evidence = hit.deferred_evidence()

        tactic, technique = MITRE.get(
            hit.threat_class, SPECIALIST_MITRE.get(hit.threat_class, ("", ""))
        )
        wall = time.time()
        # Latency is measured from the first observation that contributes to the
        # evidence, which is the honest definition and the least flattering one.
        latency_ms = max(0, int((now_ns - evidence_start_ns) / 1_000_000))

        alert = Alert(
            alert_id=uuid4(),
            detected_at=_utc(wall),
            observed_window=Window(start=_utc(wall - latency_ms / 1000), end=_utc(wall)),
            capture_relative_ns=now_ns,
            flow_id=row.flow_id if row else None,
            five_tuple=(
                FiveTuple(
                    src_ip=row.src_ip,
                    src_port=None,
                    dst_ip=row.dst_ip,
                    dst_port=row.dst_port,
                    protocol=row.protocol,
                )
                if row
                else None
            ),
            entity=Entity(type=hit.entity_type, value=hit.entity),
            vantage=self.config.capture.vantage,
            threat_class=hit.threat_class,
            severity=severity,
            severity_score=score,
            confidence=hit.confidence,
            confidence_calibration=(
                "isotonic_ovr" if hit.detector.startswith("tier1") else "uncalibrated_rule"
            ),
            confidence_ceiling_applied=(
                ceiling if self.config.capture.mode is not CaptureMode.BIDIRECTIONAL else None
            ),
            detector=DetectorRef(
                name=hit.detector,
                version="0.1.0",
                tier=1 if hit.detector.startswith("tier1") else 0,
            ),
            model_bundle=self.model_bundle,
            feature_extractor_version=FEATURE_EXTRACTOR_VERSION,
            evidence=hit.evidence,
            mitre_attack=MitreRef(tactic=tactic, technique=technique) if tactic else None,
            capture_mode=self.config.capture.mode,
            degraded=self.degraded,
            degraded_reason=self.degraded_reason,
            ingest_fidelity=self.config.capture.fidelity,
            observed_directions=None,
            baselines_state=(
                BaselineState.READY
                if row is None or row.source is None or row.source.baseline_ready
                else BaselineState.WARMING
            ),
            detection_latency_ms=latency_ms,
            repeat_count=repeat,
            provenance=Provenance(
                capture_sha256=self.capture_sha256,
                policy_hash=self.policy_hash,
                model_registry_root=self.model_registry_root,
                ledger_status=LedgerStatus.PENDING,
            ),
        )
        incident = self.incidents.add(alert, now_ns)
        alert.incident_id = incident.incident_id
        if incident.is_multi_stage:
            # Recon, then command and control, then exfiltration from one host
            # is an intrusion, and it outranks any of its parts.
            severity, score = self.scorer.score(
                hit.threat_class,
                hit.confidence,
                hit.impact,
                hit.entity,
                degraded=self.degraded,
                killchain=True,
            )
            alert.severity, alert.severity_score = severity, score
            incident.severity, incident.severity_score = severity, score
            incident.escalated = True

        if self.sink is not None:
            self.sink.write(alert)
        # Anchored here rather than at the call sites, so an alert cannot reach
        # the log by a path that forgets to anchor it. Submission is
        # non-blocking; a slow or absent ledger never delays detection.
        if self.ledger is not None:
            self.ledger.submit(alert)
        self.ring.add(alert)
        self.stats.alerts_emitted += 1
        self.stats.incidents = len(self.incidents.all_incidents())
        self.stats.multi_stage_incidents = len(self.incidents.multi_stage())
        self.stats.escalations = self.suppressor.escalations
        self.stats.latency_ms.append(latency_ms)
        return alert


def _utc(epoch_s: float):
    from datetime import UTC, datetime

    return datetime.fromtimestamp(epoch_s, tz=UTC)


def default_fidelity(config: Config) -> Fidelity:
    return config.capture.fidelity
