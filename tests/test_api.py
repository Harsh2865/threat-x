from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from threatx.api.server import create_app
from threatx.api.store import AlertStore


def alert_line(
    alert_id: str,
    threat_class: str,
    entity: str,
    severity: str = "high",
    detected_at: str = "2026-08-30T12:00:00+00:00",
    record_hash: str | None = None,
) -> str:
    return json.dumps(
        {
            "schema_version": "2.0.0",
            "alert_id": alert_id,
            "detected_at": detected_at,
            "threat_class": threat_class,
            "severity": severity,
            "severity_score": 0.7,
            "confidence": 0.9,
            "entity": {"type": "host", "value": entity},
            "detection_latency_ms": 12,
            "evidence": [
                {"feature": "iat_cv", "value": 0.03, "baseline": 0.4, "contribution": 0.6}
            ],
            "provenance": {
                "record_hash": record_hash,
                "ledger_status": "committed" if record_hash else "pending",
            },
        }
    )


@pytest.fixture
def run(tmp_path: Path) -> Path:
    alerts = tmp_path / "a.jsonl"
    alerts.write_text(
        "\n".join(
            [
                alert_line("a1", "c2_beaconing", "10.0.0.1", record_hash="ab" * 32),
                alert_line("a2", "recon_vertical_scan", "10.0.0.1", severity="medium"),
                alert_line("a3", "ddos_syn_flood", "10.0.0.9", severity="critical"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "a.incidents.jsonl").write_text(
        json.dumps(
            {
                "incident_id": "inc_2026-08-30_0001",
                "entity": "10.0.0.1",
                "alerts": 2,
                "stages": ["reconnaissance", "command and control"],
                "tactics": ["TA0043", "TA0011"],
                "severity": "high",
                "severity_score": 0.7,
                "multi_stage": True,
                "summary": "10.0.0.1 swept the ports of a host, then checked in",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return alerts


@pytest.fixture
def client(run: Path):
    with TestClient(create_app(alerts=run)) as c:
        yield c


def test_summary_counts_by_class_and_severity(client):
    s = client.get("/api/summary").json()
    assert s["alerts"] == 3
    assert s["entities"] == 2
    assert s["by_class"]["c2_beaconing"] == 1
    assert s["by_severity"]["critical"] == 1
    assert s["multi_stage_incidents"] == 1


def test_alerts_are_newest_first(client):
    rows = client.get("/api/alerts").json()
    assert [r["alert_id"] for r in rows] == ["a3", "a2", "a1"]


def test_alerts_filter_by_class_severity_and_entity(client):
    assert len(client.get("/api/alerts?threat_class=c2_beaconing").json()) == 1
    assert len(client.get("/api/alerts?severity=critical").json()) == 1
    assert len(client.get("/api/alerts?entity=10.0.0.1").json()) == 2
    assert client.get("/api/alerts?entity=10.0.0.254").json() == []


def test_alert_detail_and_missing_alert(client):
    assert client.get("/api/alerts/a1").json()["threat_class"] == "c2_beaconing"
    assert client.get("/api/alerts/nope").status_code == 404


def test_entity_view_gathers_one_hosts_story(client):
    v = client.get("/api/entities/10.0.0.1").json()
    assert v["alert_count"] == 2
    assert set(v["classes"]) == {"c2_beaconing", "recon_vertical_scan"}
    assert v["incidents"][0]["multi_stage"] is True


def test_verify_without_a_ledger_says_so_rather_than_failing(client):
    r = client.get("/api/alerts/a1/verify").json()
    assert r["ok"] is False
    assert "ledger" in r["reason"]


def test_incidents_can_be_narrowed_to_multi_stage(client):
    assert len(client.get("/api/incidents").json()) == 1
    assert len(client.get("/api/incidents?multi_stage=true").json()) == 1


def test_the_page_and_its_assets_are_served_locally(client):
    """Nothing may be fetched from a CDN: the enclave has no route out."""
    page = client.get("/")
    assert page.status_code == 200
    body = page.text
    assert "http://" not in body.replace('href="/static', "").replace('src="/static', "")
    for asset in ("/static/style.css", "/static/app.js"):
        assert client.get(asset).status_code == 200


def test_store_tails_appended_alerts(run: Path):
    store = AlertStore(run)
    assert store.load() == 3
    assert store.load() == 0
    with run.open("a", encoding="utf-8") as fh:
        fh.write(alert_line("a4", "dga_domain", "10.0.0.2") + "\n")
    assert store.load() == 1
    assert store.by_id["a4"]["threat_class"] == "dga_domain"


def test_store_waits_for_a_partially_written_line(run: Path):
    """The detector is appending while we read. Half a line is not an error."""
    store = AlertStore(run)
    store.load()
    with run.open("a", encoding="utf-8") as fh:
        fh.write('{"alert_id": "a5", "threat_cl')
    assert store.load() == 0
    assert store.malformed == 0
    with run.open("a", encoding="utf-8") as fh:
        fh.write('ass": "dns_tunneling", "entity": {"type": "host", "value": "10.0.0.3"}}\n')
    assert store.load() == 1
    assert store.by_id["a5"]["threat_class"] == "dns_tunneling"


def test_malformed_lines_are_counted_not_fatal(tmp_path: Path):
    p = tmp_path / "a.jsonl"
    p.write_text(
        alert_line("a1", "c2_beaconing", "10.0.0.1") + "\nnot json at all\n", encoding="utf-8"
    )
    store = AlertStore(p)
    assert store.load() == 1
    assert store.malformed == 1


def test_ledger_state_is_read_from_the_chain_not_the_record(tmp_path):
    """An alert is written the moment it is raised, which is before the ledger
    has batched it, and the log is append-only -- so the ledger_status inside
    the record says "pending" for ever, even once the alert is anchored.
    Reading that field as current state told the dashboard every one of several
    thousand anchored alerts was still waiting.
    """
    import json

    from fastapi.testclient import TestClient

    from threatx.api.server import create_app

    anchored_hash = "a" * 64
    waiting_hash = "b" * 64

    alerts = tmp_path / "a.jsonl"
    alerts.write_text(
        "\n".join(
            json.dumps(
                {
                    "alert_id": name,
                    "threat_class": "c2_beaconing",
                    "severity": "high",
                    "detected_at": "2026-09-01T00:00:00Z",
                    "entity": {"value": "10.0.0.1"},
                    # Both records claim pending, because both were written
                    # before either could have been committed.
                    "provenance": {"record_hash": h, "ledger_status": "pending"},
                }
            )
            for name, h in (("anchored", anchored_hash), ("waiting", waiting_hash))
        )
        + "\n",
        encoding="utf-8",
    )

    ledger = tmp_path / "ledger"
    ledger.mkdir()
    (ledger / "batches.jsonl").write_text(
        json.dumps({"index": 0, "records": [anchored_hash]}) + "\n", encoding="utf-8"
    )

    client = TestClient(create_app(alerts=alerts, ledger_dir=ledger))
    rows = {r["alert_id"]: r["ledger_state"] for r in client.get("/api/alerts").json()}

    assert rows["anchored"] == "committed"
    assert rows["waiting"] == "pending"
    assert client.get("/api/health").json()["alerts_anchored"] == 1


def test_without_a_ledger_everything_reads_pending(tmp_path):
    """Serving an alert log with no chain beside it must not claim anything is
    committed."""
    import json

    from fastapi.testclient import TestClient

    from threatx.api.server import create_app

    alerts = tmp_path / "a.jsonl"
    alerts.write_text(
        json.dumps(
            {
                "alert_id": "x",
                "threat_class": "dga_domain",
                "severity": "high",
                "entity": {"value": "10.0.0.2"},
                "provenance": {"record_hash": "c" * 64, "ledger_status": "committed"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    client = TestClient(create_app(alerts=alerts))
    assert client.get("/api/alerts").json()[0]["ledger_state"] == "pending"
