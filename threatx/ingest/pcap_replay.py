"""Pcap replay that preserves the capture's inter-packet timing.

Replaying as fast as the file reads collapses every gap, which silently turns
beacon periodicity, SPLT and burstiness into noise while the pipeline carries on
looking healthy. So we reproduce the original gaps scaled by `speed`;
test_replay_timing.py KS-tests the result against the source.

pace=False skips the pacing, for throughput benchmarks only.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from threatx.contracts.enums import Fidelity
from threatx.contracts.observation import IngestStats, Observation
from threatx.guards import PayloadBudgetGuard
from threatx.ingest.decap import PacketParser
from threatx.ingest.pcap import PcapReader


@dataclass(slots=True)
class PacingStats:
    """How faithfully we kept to the capture's own clock."""

    max_lag_ns: int = 0
    total_lag_ns: int = 0
    samples: int = 0
    late_packets: int = 0  # lag > 1 ms

    @property
    def mean_lag_ns(self) -> float:
        return self.total_lag_ns / self.samples if self.samples else 0.0

    def observe(self, lag_ns: int) -> None:
        if lag_ns <= 0:
            return
        self.samples += 1
        self.total_lag_ns += lag_ns
        if lag_ns > self.max_lag_ns:
            self.max_lag_ns = lag_ns
        if lag_ns > 1_000_000:
            self.late_packets += 1


#: Silence inserted between passes of a looping replay, so flows from the
#: previous pass reach their idle timeout before the next reuses the same
#: five-tuples. Sixty seconds is longer than the longest flow timeout.
LOOP_GAP_NS = 60 * 1_000_000_000


class WallClockPacer:
    """Reproduce capture inter-packet gaps, scaled by ``speed``.

    Sleep granularity on Windows is coarse, so we sleep to within ``spin_ns`` of
    the target and busy-wait the remainder. That keeps sub-millisecond gaps
    honest without burning a core on the long ones.
    """

    __slots__ = ("speed", "spin_ns", "_t0_perf", "_t0_cap", "stats")

    def __init__(self, speed: float = 1.0, spin_ns: int = 400_000) -> None:
        if speed <= 0:
            raise ValueError("speed must be > 0")
        self.speed = speed
        self.spin_ns = spin_ns
        self._t0_perf = 0
        self._t0_cap = 0
        self.stats = PacingStats()

    def start(self, first_ts_ns: int) -> None:
        self._t0_perf = time.perf_counter_ns()
        self._t0_cap = first_ts_ns

    def wait_for(self, ts_ns: int) -> None:
        target = self._t0_perf + int((ts_ns - self._t0_cap) / self.speed)
        now = time.perf_counter_ns()
        delta = target - now
        if delta <= 0:
            self.stats.observe(-delta)
            return
        if delta > self.spin_ns:
            time.sleep((delta - self.spin_ns) / 1e9)
        while time.perf_counter_ns() < target:
            pass


@dataclass
class PcapReplaySource:
    """Replay a capture file as a stream of observations."""

    path: str | Path
    speed: float = 1.0
    pace: bool = True
    loop: bool = False
    seek_s: float = 0.0
    max_packets: int | None = None
    vantage: str = ""
    fidelity: Fidelity = Fidelity.FULL_PACKET
    sample_rate: int = 1
    payload_guard: PayloadBudgetGuard | None = None

    stats: IngestStats = field(default_factory=IngestStats)
    pacing: PacingStats = field(default_factory=PacingStats)
    linktype: int = 1
    passes: int = 0
    _stop: bool = False

    def __post_init__(self) -> None:
        self._parser = PacketParser(self.payload_guard or PayloadBudgetGuard())

    def stop(self) -> None:
        self._stop = True

    def observations(self) -> Iterator[Observation]:
        emitted = 0
        # Every pass after the first is offset past the end of the one before.
        # Without this a looping replay restarts its clock at zero, so time runs
        # backwards: flow windows close in the past, rate counters divide by a
        # negative interval and repeat suppression treats a fresh pass as the
        # same second it saw an hour ago. The stream has to stay monotonic even
        # though the file does not.
        pass_offset = 0
        self.passes = 0
        while True:
            reader = PcapReader(self.path)
            self.linktype = reader.linktype
            pacer = WallClockPacer(self.speed) if self.pace else None
            first_ts: int | None = None
            wall0 = time.time_ns()
            rel_ns = 0
            try:
                for pkt in reader:
                    if self._stop:
                        return
                    if first_ts is None:
                        first_ts = pkt.ts_ns
                        if pacer is not None:
                            pacer.start(first_ts + int(self.seek_s * 1e9))
                    rel_ns = pkt.ts_ns - first_ts
                    if rel_ns < self.seek_s * 1e9:
                        continue
                    if pacer is not None:
                        pacer.wait_for(pkt.ts_ns)
                    obs = self._parser.parse(
                        pkt.data,
                        self.linktype,
                        ts_ns=rel_ns + pass_offset,
                        wall_ns=wall0 + rel_ns,
                        stats=self.stats,
                        vantage=self.vantage,
                        fidelity=self.fidelity,
                        sample_rate=self.sample_rate,
                    )
                    if obs is None:
                        continue
                    emitted += 1
                    yield obs
                    if self.max_packets and emitted >= self.max_packets:
                        return
            finally:
                if pacer is not None:
                    self.pacing = pacer.stats
                reader.close()
            self.passes += 1
            # A gap wide enough that the last pass's flows time out and close
            # before the next one reuses the same five-tuples.
            pass_offset += rel_ns + LOOP_GAP_NS
            if not self.loop:
                return

    def close(self) -> None:
        self._stop = True
