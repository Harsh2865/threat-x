"""End-to-end Phase 1: capture -> ingest -> flow assembly -> records.

Includes the diode round trip, which is the demo's opening beat: a separate
process transmits one way into a receive-only socket, and the enclave assembles
flows from what arrives.
"""

from __future__ import annotations

import random
import threading
import time

import pytest

from threatx.config import load_config
from threatx.contracts.enums import CaptureMode
from threatx.ingest.diode_listener import DiodeListenerSource
from threatx.ingest.pcap import capture_sha256
from threatx.ingest.pcap_replay import PcapReplaySource
from threatx.pipeline import Pipeline
from threatx.testing import pcapgen


@pytest.fixture()
def demo_pcap(tmp_path):
    return pcapgen.make_demo_capture(tmp_path / "demo.pcap", seconds=20)


def test_replay_produces_flow_records(demo_pcap):
    cfg = load_config("config/threatx.yaml")
    src = PcapReplaySource(path=demo_pcap, pace=False, vantage="gw-test")
    with Pipeline(cfg, src, install_guards=False) as pipe:
        records = list(pipe.records())

    assert records, "no flow records emitted"
    assert pipe.stats.observations > 0
    assert pipe.stats.ingest.packets_parsed == pipe.stats.observations
    assert pipe.stats.ingest.drop_pct == 0.0
    # The demo capture contains a port sweep, so we expect many short flows.
    assert pipe.stats.flow_table["flows_created"] > 100


def test_pipeline_reports_throughput_and_drops(demo_pcap):
    """Requirement (d) plumbing: the numbers exist and are reported, so the
    bench harness in Phase 10 has something to ramp."""
    cfg = load_config("config/threatx.yaml")
    src = PcapReplaySource(path=demo_pcap, pace=False)
    with Pipeline(cfg, src, install_guards=False) as pipe:
        pipe.run()
    out = pipe.stats.to_dict()
    assert out["packets_per_sec"] > 0
    assert out["flow_records_per_sec"] > 0
    assert "drop_pct" in out["ingest"]
    assert out["ingest"]["packets_dropped_ring"] == 0


def test_guards_are_installed_by_the_pipeline(demo_pcap):
    """The enclave installs the read-only guard before reading a single packet."""
    import socket

    from threatx.guards import ReadOnlyViolation

    cfg = load_config("config/threatx.yaml")
    src = PcapReplaySource(path=demo_pcap, pace=False, max_packets=5)
    with Pipeline(cfg, src) as pipe:
        list(pipe.records())
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with pytest.raises(ReadOnlyViolation):
            s.connect(("10.4.19.32", 443))
        s.close()


def test_capture_mode_is_carried_onto_every_record(demo_pcap):
    """Degradation is a property of the record, not a global footnote."""
    cfg = load_config("config/threatx.yaml")
    cfg.capture.mode = CaptureMode.EGRESS_ONLY
    src = PcapReplaySource(path=demo_pcap, pace=False, max_packets=200)
    with Pipeline(cfg, src, install_guards=False) as pipe:
        records = list(pipe.records())
    assert records
    assert all(r.capture_mode is CaptureMode.EGRESS_ONLY for r in records)


def test_capture_hash_is_stable(demo_pcap):
    """Provenance: every alert cites the hash of the capture it came from."""
    assert capture_sha256(demo_pcap) == capture_sha256(demo_pcap)
    assert len(capture_sha256(demo_pcap)) == 64


def test_diode_round_trip(tmp_path):
    """The demo's opening beat, as a test.

    A sender that cannot receive transmits into a socket that cannot send. The
    enclave reassembles flows from whatever arrives -- and reports what did not.
    """
    from diodesim.sender import transmit

    packets = [
        (i * 2_000_000, pcapgen.tcp_syn("10.4.19.32", "185.203.116.44", 40000 + i, 443))
        for i in range(60)
    ]
    pcap = pcapgen.write_pcap(tmp_path / "diode.pcap", packets)
    port = random.randint(21000, 60000)

    src = DiodeListenerSource(host="127.0.0.1", port=port, idle_exit_s=1.5)
    received: list = []

    def consume():
        received.extend(src.observations())

    listener = threading.Thread(target=consume, daemon=True)
    listener.start()
    time.sleep(0.4)  # let the socket bind

    transmit(pcap, host="127.0.0.1", port=port, speed=50.0)
    listener.join(timeout=15)

    assert len(received) >= 55, f"only {len(received)} of 60 packets arrived"
    assert src.stats.packets_parsed == len(received)


def test_diode_reports_simulated_tap_loss(tmp_path):
    """Loss is measured from the sequence gap, not assumed to be zero.

    A pipeline that hides tap loss reports a throughput it never achieved.
    """
    from diodesim.sender import transmit

    packets = [
        (i * 1_000_000, pcapgen.tcp_syn("10.4.19.32", "185.203.116.44", 40000 + i, 443))
        for i in range(200)
    ]
    pcap = pcapgen.write_pcap(tmp_path / "lossy.pcap", packets)
    port = random.randint(21000, 60000)

    src = DiodeListenerSource(host="127.0.0.1", port=port, idle_exit_s=1.5)
    received: list = []
    listener = threading.Thread(target=lambda: received.extend(src.observations()), daemon=True)
    listener.start()
    time.sleep(0.4)

    transmit(pcap, host="127.0.0.1", port=port, speed=100.0, drop_rate=0.2, seed=7)
    listener.join(timeout=15)

    assert src.stats.packets_dropped_source > 0, "tap loss went unreported"
    assert src.stats.drop_pct > 5.0
