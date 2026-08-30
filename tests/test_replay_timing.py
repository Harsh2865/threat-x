"""Replay has to preserve the capture's own timing.

The failure mode is silent: gaps collapse, timing features turn to noise, and
the pipeline carries on emitting. Two-sample KS on the inter-arrival
distributions, implemented inline to keep the suite dependency-free.
"""

from __future__ import annotations

import math
import random
import time

import pytest

from threatx.contracts.enums import Fidelity
from threatx.ingest.pcap_replay import PcapReplaySource
from threatx.testing import pcapgen


def _ks_2samp(a: list[float], b: list[float]) -> tuple[float, float]:
    """Two-sample KS statistic and asymptotic p-value."""
    a, b = sorted(a), sorted(b)
    n, m = len(a), len(b)
    i = j = 0
    d = 0.0
    while i < n and j < m:
        if a[i] <= b[j]:
            i += 1
        else:
            j += 1
        d = max(d, abs(i / n - j / m))
    en = math.sqrt(n * m / (n + m))
    lam = (en + 0.12 + 0.11 / en) * d
    p = 2.0 * sum((-1) ** (k - 1) * math.exp(-2.0 * k * k * lam * lam) for k in range(1, 101))
    return d, max(0.0, min(1.0, p))


@pytest.fixture()
def timed_pcap(tmp_path):
    """80 packets with a mixed gap distribution around 20 ms.

    Gaps are large relative to OS scheduling jitter (~1 ms), so the test is
    measuring pacing fidelity rather than measuring Windows' timer resolution.
    """
    rng = random.Random(1234)
    gaps_ns = [int(rng.choice([10e6, 20e6, 35e6]) * rng.uniform(0.8, 1.2)) for _ in range(79)]
    ts = 0
    packets = [(0, pcapgen.tcp_syn("10.4.19.32", "185.203.116.44", 40000, 443))]
    for gap in gaps_ns:
        ts += gap
        packets.append(
            (ts, pcapgen.tcp_data("10.4.19.32", "185.203.116.44", 40000, 443, bytes(200)))
        )
    path = pcapgen.write_pcap(tmp_path / "timed.pcap", packets)
    return path, gaps_ns


def test_replay_preserves_inter_arrival_distribution(timed_pcap):
    path, source_gaps = timed_pcap
    src = PcapReplaySource(path=path, speed=1.0, pace=True, fidelity=Fidelity.FULL_PACKET)

    arrivals = [time.perf_counter_ns() for _ in src.observations()]
    observed = [b - a for a, b in zip(arrivals, arrivals[1:], strict=False)]

    assert len(observed) == len(source_gaps)
    d, p = _ks_2samp([float(x) for x in source_gaps], [float(x) for x in observed])
    assert p > 0.05, f"replayed timing differs from source (KS D={d:.3f}, p={p:.4f})"


def test_replay_total_duration_matches_capture(timed_pcap):
    path, source_gaps = timed_pcap
    expected_s = sum(source_gaps) / 1e9
    src = PcapReplaySource(path=path, speed=1.0, pace=True)
    t0 = time.perf_counter()
    list(src.observations())
    elapsed = time.perf_counter() - t0
    assert expected_s * 0.9 <= elapsed <= expected_s * 1.4


def test_speed_factor_scales_time(timed_pcap):
    path, source_gaps = timed_pcap
    expected_s = sum(source_gaps) / 1e9 / 5.0
    src = PcapReplaySource(path=path, speed=5.0, pace=True)
    t0 = time.perf_counter()
    list(src.observations())
    elapsed = time.perf_counter() - t0
    assert expected_s * 0.7 <= elapsed <= expected_s * 2.0


def test_unpaced_replay_is_fast_and_declares_itself(timed_pcap):
    """The CLI reports timing_preserved=false for these runs, so a benchmark
    number can't be mistaken for a live-rate claim."""
    path, source_gaps = timed_pcap
    real_s = sum(source_gaps) / 1e9
    src = PcapReplaySource(path=path, pace=False)
    t0 = time.perf_counter()
    obs = list(src.observations())
    elapsed = time.perf_counter() - t0
    assert len(obs) == 80
    assert elapsed < real_s / 10


def test_pacing_lag_is_measured(timed_pcap):
    """How far behind schedule we fell is reported, not assumed to be zero.

    The assertions are about the counters existing and agreeing with each
    other, not about hitting a particular lag. A tight wall-clock bound here
    passes alone and fails whenever the machine is busy, which is the one
    moment a test suite has to be believable.
    """
    path, _ = timed_pcap
    src = PcapReplaySource(path=path, speed=1.0, pace=True)
    list(src.observations())
    assert src.pacing.samples > 0, "pacing was never sampled"
    assert src.pacing.max_lag_ns >= 0
    assert src.pacing.mean_lag_ns <= src.pacing.max_lag_ns
    # Loose enough to survive a loaded CI box, tight enough that a pacer which
    # stopped waiting altogether would still be caught.
    assert src.pacing.mean_lag_ns < 250_000_000


def test_max_packets_and_seek(timed_pcap):
    path, _ = timed_pcap
    src = PcapReplaySource(path=path, pace=False, max_packets=10)
    assert len(list(src.observations())) == 10

    src2 = PcapReplaySource(path=path, pace=False, seek_s=0.5)
    assert 0 < len(list(src2.observations())) < 80
