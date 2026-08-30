from __future__ import annotations

from pathlib import Path

import pytest

from bench.bench import (
    BenchReport,
    RampStep,
    StageResult,
    _mbps,
    capture_facts,
    format_report,
    percentiles,
    ramp,
)
from threatx.config import load_config
from threatx.testing import pcapgen


@pytest.fixture()
def demo_pcap(tmp_path: Path) -> Path:
    return pcapgen.make_demo_capture(tmp_path / "demo.pcap", seconds=20)


def step(speed: float, lag: float, kept: bool) -> RampStep:
    return RampStep(
        speed=speed,
        offered_pps=100 * speed,
        achieved_pps=90 * speed,
        mean_lag_ms=lag,
        max_lag_ms=lag * 2,
        late_packets=0,
        ring_drop_pct=0.0,
        kept_up=kept,
    )


def test_megabits_names_the_packet_size_it_assumed():
    """Deriving Mbps from a packet rate without stating the size is the trick
    the brief expects us to be caught by."""
    assert _mbps(1000, 1000) == 8.0
    assert _mbps(1000, 500) == 4.0


def test_percentiles_of_nothing_is_not_zero():
    assert percentiles([]) == {}
    p = percentiles([1.0, 2.0, 3.0, 4.0, 100.0])
    assert p["p50"] == 3.0
    assert p["max"] == 100.0
    assert p["count"] == 5


def test_an_unsaturated_ramp_is_reported_as_a_floor_not_a_ceiling():
    """Claiming the fastest speed tried as the limit would assert a ceiling
    that was never reached."""
    report = BenchReport(
        capture="x.pcap",
        capture_packets=10,
        capture_seconds=1.0,
        mean_packet_bytes=100.0,
        host={"platform": "test", "python": "3.13", "logical_cores": 1},
        knee_pps=500.0,
        knee_megabits_per_s=0.4,
        knee_basis="NOT SATURATED: every offered rate was sustained",
        ramp=[step(1, 0.1, True), step(2, 0.2, True)],
        stages=[
            StageResult(
                stage="ingest_parse",
                includes="parse",
                packets=10,
                elapsed_s=1.0,
                cpu_s=1.0,
                packets_per_s=10.0,
                mean_packet_bytes=100.0,
                megabits_per_s=0.008,
            )
        ],
    )
    text = format_report(report)
    assert "sustained (floor)" in text
    assert "NOT SATURATED" in text
    # Every rate must be stated next to the packet size it assumed.
    assert "B mean" in text


def test_report_states_the_machine_it_ran_on(tmp_path: Path):
    report = BenchReport(
        capture="x.pcap",
        capture_packets=1,
        capture_seconds=1.0,
        mean_packet_bytes=64.0,
        host={"platform": "Windows-11", "python": "3.13.15", "logical_cores": 16},
    )
    text = format_report(report)
    assert "Windows-11" in text
    assert "16 logical cores" in text


def test_capture_facts_uses_original_length(demo_pcap: Path):
    packets, seconds, mean_bytes = capture_facts(demo_pcap)
    assert packets > 0
    assert seconds > 0
    assert mean_bytes > 0


def test_ramp_gates_on_lag_not_on_a_truncated_window(demo_pcap: Path):
    """`offered` is the capture's whole-file average, so a short slice of bursty
    traffic can be quieter than it without anything being wrong."""
    cfg = load_config("config/threatx.yaml")
    packets, seconds, mean_bytes = capture_facts(demo_pcap)
    steps, knee, basis = ramp(
        demo_pcap,
        cfg,
        packets / seconds,
        mean_bytes,
        [1.0],
        seconds_per_step=2.0,
    )
    assert len(steps) == 1
    assert steps[0].kept_up is True
    assert steps[0].achieved_pps < steps[0].offered_pps
    assert knee > 0
