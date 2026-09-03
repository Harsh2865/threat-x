"""Traffic asked for at runtime, and the endpoint that asks for it."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from threatx.api.families import ATTACK_FAMILIES
from threatx.api.server import create_app
from threatx.ingest.live import InjectionRequest, LiveSource
from threatx.testing import pcapgen


def _capture(tmp_path):
    return pcapgen.make_demo_capture(tmp_path / "bg.pcap", seconds=8)


def test_every_offered_family_is_one_the_synthesiser_can_build():
    """The dashboard must not offer a control that does nothing. A family here
    with no builder behind it would accept a click and produce silence."""
    from synth.attacks import ATTACKS

    for family in ATTACK_FAMILIES:
        assert family.name in ATTACKS, f"{family.name} has no builder"


def test_offered_parameters_are_ones_the_builder_reads():
    """A parameter the attack ignores is worse than no parameter: the slider
    moves, the traffic does not change, and nobody can tell."""
    import inspect

    from synth.attacks import ATTACKS

    for family in ATTACK_FAMILIES:
        src = inspect.getsource(ATTACKS[family.name])
        for p in family.params:
            assert f'params.get("{p.name}"' in src, f"{family.name}.{p.name} is never read"


def test_a_request_becomes_traffic_in_the_stream(tmp_path):
    pcap = _capture(tmp_path)
    reqs = tmp_path / "inject.jsonl"
    reqs.write_text("", encoding="utf-8")
    src = LiveSource(path=pcap, requests_path=reqs, speed=200.0)

    stream = src.observations()
    for _ in range(250):
        next(stream)
    reqs.write_text(
        json.dumps({"family": "ddos_udp_amplification", "duration_s": 3, "params": {}}) + "\n",
        encoding="utf-8",
    )
    prev = -1
    for _ in range(2500):
        obs = next(stream)
        assert obs.ts_ns >= prev, "injected frames must not push the stream backwards"
        prev = obs.ts_ns

    assert src.injected == 1
    assert src.injected_frames > 0
    assert src.rejected == 0


def test_a_bad_family_is_counted_not_raised(tmp_path):
    """A malformed request reaching the detector must not end the run.

    Appended after the source starts, because that is when a request arrives:
    the file is a queue of live commands, and anything already in it when a run
    begins belongs to a previous one.
    """
    pcap = _capture(tmp_path)
    reqs = tmp_path / "inject.jsonl"
    reqs.write_text("", encoding="utf-8")
    src = LiveSource(path=pcap, requests_path=reqs, speed=200.0)
    stream = src.observations()
    for _ in range(250):
        next(stream)

    with reqs.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"family": "no_such_attack", "duration_s": 2}) + "\n")
    for _ in range(400):
        next(stream)

    assert src.rejected >= 1
    assert src.injected == 0


def test_duration_is_clamped():
    req = InjectionRequest.parse(json.dumps({"family": "c2_beaconing", "duration_s": 99999}))
    assert req is not None
    assert req.duration_s <= 120

    req = InjectionRequest.parse(json.dumps({"family": "c2_beaconing", "duration_s": -5}))
    assert req is not None
    assert req.duration_s >= 1


def test_garbage_is_not_a_request():
    assert InjectionRequest.parse("not json") is None
    assert InjectionRequest.parse(json.dumps({"duration_s": 5})) is None
    assert InjectionRequest.parse(json.dumps({"family": ""})) is None


def test_the_endpoint_queues_a_known_family(tmp_path):
    alerts = tmp_path / "a.jsonl"
    alerts.write_text("", encoding="utf-8")
    client = TestClient(create_app(alerts=alerts))

    families = client.get("/api/families").json()
    assert len(families) == len(ATTACK_FAMILIES)

    res = client.post("/api/inject", json={"family": "ddos_syn_flood", "duration_s": 10})
    assert res.status_code == 200
    assert res.json()["queued"] is True

    written = (tmp_path / "a.inject.jsonl").read_text(encoding="utf-8").strip()
    assert json.loads(written)["family"] == "ddos_syn_flood"


def test_the_endpoint_refuses_a_family_it_does_not_have(tmp_path):
    """Otherwise the request reaches the detector and is silently dropped
    there, where nobody watching the dashboard would ever learn of it."""
    alerts = tmp_path / "a.jsonl"
    alerts.write_text("", encoding="utf-8")
    client = TestClient(create_app(alerts=alerts))

    assert client.post("/api/inject", json={"family": "rm -rf"}).status_code == 400
    assert client.post("/api/inject", json={}).status_code == 400
    assert not (tmp_path / "a.inject.jsonl").exists()


def test_a_new_run_does_not_relaunch_every_past_request(tmp_path):
    """The request file is a queue of live commands, not a log to replay.

    A run that read it from the beginning re-launched every attack anyone had
    ever asked for. Twenty-one stale requests -- several of them half-million
    frame exfiltrations -- were materialised at once on startup, and the run
    spent its time emitting that backlog instead of the capture: 2.1 million
    packets read and 123 rules fired, on a stream that normally fires hundreds
    of thousands.
    """
    pcap = _capture(tmp_path)
    reqs = tmp_path / "inject.jsonl"
    reqs.write_text(
        "\n".join(
            json.dumps({"family": "ddos_syn_flood", "duration_s": 5, "params": {}})
            for _ in range(6)
        )
        + "\n",
        encoding="utf-8",
    )

    src = LiveSource(path=pcap, requests_path=reqs, speed=200.0)
    stream = src.observations()
    for _ in range(600):
        next(stream)
    assert src.injected == 0, "requests already in the file must not be replayed"

    # Anything appended after the run starts is a live command and is taken.
    with reqs.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"family": "ddos_syn_flood", "duration_s": 3, "params": {}}) + "\n")
    for _ in range(600):
        next(stream)
    assert src.injected == 1


def test_one_request_cannot_bury_the_capture(tmp_path):
    """A bulk exfiltration is half a million frames. Several at once leave the
    stream emitting synthetic traffic for minutes with the capture stalled
    behind it, which stops it being live in any useful sense."""
    from threatx.ingest.live import MAX_PENDING

    pcap = _capture(tmp_path)
    reqs = tmp_path / "inject.jsonl"
    reqs.write_text("", encoding="utf-8")
    src = LiveSource(path=pcap, requests_path=reqs, speed=400.0)
    stream = src.observations()
    for _ in range(250):
        next(stream)

    reqs.write_text(
        json.dumps({"family": "data_exfiltration", "duration_s": 60, "params": {"total_mb": 900}})
        + "\n",
        encoding="utf-8",
    )
    for _ in range(600):
        next(stream)

    assert src.injected == 1
    assert len(src._pending) <= MAX_PENDING
