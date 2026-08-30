"""Alert formats a real SOC already ingests.

Our own schema is richer, but nobody rebuilds their SIEM around a prototype.
Emitting ECS and CEF as well means the output drops into an existing pipeline
without a translation layer, which is the difference between a demo and
something an operator could actually run.
"""

from __future__ import annotations

import json

from threatx.contracts.alert import Alert

_CEF_SEVERITY = {"low": 3, "medium": 5, "high": 7, "critical": 10}


def to_ecs(alert: Alert) -> dict:
    """Elastic Common Schema, the shape Elastic and OpenSearch expect."""
    doc: dict = {
        "@timestamp": alert.detected_at.isoformat(),
        "event": {
            "kind": "alert",
            "category": ["network", "intrusion_detection"],
            "module": "threatx",
            "dataset": "threatx.alert",
            "severity": _CEF_SEVERITY.get(alert.severity.value, 5),
            "risk_score": alert.severity_score,
            "id": str(alert.alert_id),
            "duration": alert.detection_latency_ms * 1_000_000,
        },
        "rule": {"name": alert.threat_class.value, "version": alert.detector.version},
        "observer": {"vendor": "threatx", "type": "ids", "name": alert.vantage or "enclave"},
        "threatx": {
            "capture_mode": alert.capture_mode.value,
            "ingest_fidelity": alert.ingest_fidelity.value,
            "degraded": alert.degraded,
            "degraded_reason": alert.degraded_reason,
            "confidence": alert.confidence,
            "detector": alert.detector.name,
            "tier": alert.detector.tier,
            "repeat_count": alert.repeat_count,
            "evidence": [e.model_dump(mode="json") for e in alert.evidence],
        },
    }
    if alert.five_tuple:
        doc["source"] = {"ip": alert.five_tuple.src_ip, "port": alert.five_tuple.src_port}
        doc["destination"] = {"ip": alert.five_tuple.dst_ip, "port": alert.five_tuple.dst_port}
        doc["network"] = {"iana_number": str(alert.five_tuple.protocol)}
    if alert.mitre_attack:
        doc["threat"] = {
            "framework": "MITRE ATT&CK",
            "tactic": {"id": alert.mitre_attack.tactic},
            "technique": {"id": alert.mitre_attack.technique},
        }
    if alert.provenance.record_hash:
        doc["threatx"]["record_hash"] = alert.provenance.record_hash
    return doc


def to_ecs_line(alert: Alert) -> str:
    return json.dumps(to_ecs(alert), separators=(",", ":"), default=str)


def _cef_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|").replace("\n", " ")


def to_cef(alert: Alert) -> str:
    """ArcSight CEF, still the lowest common denominator for syslog forwarding."""
    header = "|".join(
        (
            "CEF:0",
            "ThreatX",
            "ThreatX",
            alert.detector.version,
            alert.threat_class.value,
            _cef_escape(alert.threat_class.value.replace("_", " ")),
            str(_CEF_SEVERITY.get(alert.severity.value, 5)),
        )
    )
    ext: dict[str, object] = {
        "rt": int(alert.detected_at.timestamp() * 1000),
        "cs1Label": "confidence",
        "cs1": f"{alert.confidence:.3f}",
        "cs2Label": "captureMode",
        "cs2": alert.capture_mode.value,
        "cs3Label": "degraded",
        "cs3": str(alert.degraded).lower(),
        "cs4Label": "recordHash",
        "cs4": alert.provenance.record_hash or "",
        "cn1Label": "severityScore",
        "cn1": alert.severity_score,
        "cn2Label": "detectionLatencyMs",
        "cn2": alert.detection_latency_ms,
        "cnt": alert.repeat_count,
        "externalId": str(alert.alert_id),
    }
    if alert.five_tuple:
        ext.update(
            {
                "src": alert.five_tuple.src_ip,
                "spt": alert.five_tuple.src_port or 0,
                "dst": alert.five_tuple.dst_ip,
                "dpt": alert.five_tuple.dst_port or 0,
                "proto": alert.five_tuple.protocol,
            }
        )
    if alert.evidence:
        top = alert.evidence[0]
        ext["msg"] = _cef_escape(f"{top.feature}={top.value} (baseline {top.baseline}) {top.note}")
    body = " ".join(f"{k}={_cef_escape(str(v))}" for k, v in ext.items())
    return f"{header}|{body}"
