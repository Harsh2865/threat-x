"""Measured throughput and latency, stage by stage.

The brief asks us to state and demonstrate a throughput target. Three things
make such a number honest, and this exists to produce all three.

Stages are reported separately. Parsing packets is much cheaper than assembling
flows, which is much cheaper than running detectors over the result, so a single
headline figure hides which part would fall over first. Each stage here is timed
on the same capture with the stages above it included, and the report says what
was included.

Mean packet size is reported beside every rate. Mbps derived from a packet rate
without naming the packet size is the oldest trick in networking benchmarks, and
a research panel checks it first.

The saturation point is found by ramping offered load, not by asserting a
target. On a file source the pipeline never loses packets when it falls behind
-- the reader simply waits -- so saturation shows up as replay lag rather than
loss. That is a property of the source, not of the pipeline: on a live tap the
same point is where the ring buffer begins to drop. The report says which of the
two it measured, because quoting a lag-derived knee as a drop-free rate would be
the same dishonesty as the Mbps trick.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from threatx.config import Config, load_config
from threatx.ingest.pcap_replay import PcapReplaySource
from threatx.pipeline import Pipeline

RESULTS = Path(__file__).parent / "results"

#: Above this, replay is no longer keeping to the capture's clock and the rate
#: being offered is not the rate being sustained.
LAG_BUDGET_MS = 250.0


@dataclass
class StageResult:
    stage: str
    includes: str
    packets: int
    elapsed_s: float
    cpu_s: float
    packets_per_s: float
    mean_packet_bytes: float
    megabits_per_s: float
    records: int = 0
    records_per_s: float = 0.0
    alerts: int = 0
    notes: str = ""

    @property
    def cpu_utilisation(self) -> float:
        return self.cpu_s / self.elapsed_s if self.elapsed_s else 0.0


@dataclass
class RampStep:
    speed: float
    offered_pps: float
    achieved_pps: float
    mean_lag_ms: float
    max_lag_ms: float
    late_packets: int
    ring_drop_pct: float
    kept_up: bool


@dataclass
class BenchReport:
    capture: str
    capture_packets: int
    capture_seconds: float
    mean_packet_bytes: float
    host: dict[str, Any]
    stages: list[StageResult] = field(default_factory=list)
    ramp: list[RampStep] = field(default_factory=list)
    knee_pps: float = 0.0
    knee_megabits_per_s: float = 0.0
    knee_basis: str = ""
    latency_ms: dict[str, float] = field(default_factory=dict)
    generated_at: str = ""

    def to_dict(self) -> dict:
        out = asdict(self)
        for stage, src in zip(out["stages"], self.stages, strict=True):
            stage["cpu_utilisation"] = round(src.cpu_utilisation, 3)
        return out


def host_facts() -> dict[str, Any]:
    """A rate without a machine attached to it is not a measurement."""
    import os

    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor() or "unknown",
        "logical_cores": os.cpu_count(),
    }


def capture_facts(pcap: Path) -> tuple[int, float, float]:
    """Packets, wall duration and mean packet size of the capture itself."""
    from threatx.ingest.pcap import PcapReader

    packets = 0
    total_bytes = 0
    first = last = None
    with PcapReader(pcap) as reader:
        for pkt in reader:
            packets += 1
            # orig_len, not len(data): a snaplen-truncated capture would
            # otherwise understate the wire rate it was taken from.
            total_bytes += pkt.orig_len
            if first is None:
                first = pkt.ts_ns
            last = pkt.ts_ns
    seconds = ((last - first) / 1e9) if (first is not None and last is not None) else 0.0
    mean_bytes = total_bytes / packets if packets else 0.0
    return packets, seconds, mean_bytes


def _source(pcap: Path, cfg: Config, pace: bool = False, speed: float = 1.0) -> PcapReplaySource:
    return PcapReplaySource(
        path=pcap,
        pace=pace,
        speed=speed,
        vantage=cfg.capture.vantage,
        fidelity=cfg.capture.fidelity,
    )


def _rate(packets: int, elapsed: float) -> float:
    return packets / elapsed if elapsed > 0 else 0.0


def _mbps(packets_per_s: float, mean_bytes: float) -> float:
    return packets_per_s * mean_bytes * 8 / 1e6


def bench_parse(pcap: Path, cfg: Config) -> StageResult:
    """Ingest and parse only: no flow table, no features, no detectors."""
    source = _source(pcap, cfg)
    packets = 0
    t0, c0 = time.perf_counter(), time.process_time()
    for _ in source.observations():
        packets += 1
    elapsed, cpu = time.perf_counter() - t0, time.process_time() - c0
    mean_bytes = source.stats.bytes_in / packets if packets else 0.0
    pps = _rate(packets, elapsed)
    return StageResult(
        stage="ingest_parse",
        includes="pcap read, encapsulation decode, header parse",
        packets=packets,
        elapsed_s=round(elapsed, 4),
        cpu_s=round(cpu, 4),
        packets_per_s=round(pps, 1),
        mean_packet_bytes=round(mean_bytes, 1),
        megabits_per_s=round(_mbps(pps, mean_bytes), 1),
    )


def bench_flow(pcap: Path, cfg: Config) -> StageResult:
    """Parse plus flow assembly, to flow records."""
    source = _source(pcap, cfg)
    records = 0
    t0, c0 = time.perf_counter(), time.process_time()
    with Pipeline(cfg, source, install_guards=False) as pipe:
        for _ in pipe.records():
            records += 1
    elapsed, cpu = time.perf_counter() - t0, time.process_time() - c0
    packets = pipe.stats.observations
    mean_bytes = source.stats.bytes_in / packets if packets else 0.0
    pps = _rate(packets, elapsed)
    return StageResult(
        stage="flow_assembly",
        includes="the above, plus canonical keying and per-flow accumulators",
        packets=packets,
        elapsed_s=round(elapsed, 4),
        cpu_s=round(cpu, 4),
        packets_per_s=round(pps, 1),
        mean_packet_bytes=round(mean_bytes, 1),
        megabits_per_s=round(_mbps(pps, mean_bytes), 1),
        records=records,
        records_per_s=round(_rate(records, elapsed), 1),
    )


def bench_detect(pcap: Path, cfg: Config) -> tuple[StageResult, dict[str, float]]:
    """The whole thing, detectors included. Also collects alert latency."""
    from threatx.detect.engine import DetectionEngine

    source = _source(pcap, cfg)
    latencies: list[float] = []
    alerts = 0
    records = 0

    # Built before the clock starts. Loading the booster and the SHAP explainer
    # is startup cost paid once; timing it here would charge a short capture for
    # work a long-running enclave does before the first packet arrives.
    engine = DetectionEngine(cfg, sink=None, capture_sha256=None, ledger=None)
    t0, c0 = time.perf_counter(), time.process_time()

    def _record(produced: list) -> None:
        nonlocal alerts
        for alert in produced:
            alerts += 1
            latencies.append(float(alert.detection_latency_ms))

    class _Adapter:
        def observe(self, obs: object) -> list:
            # The volumetric detectors emit here, not on the flow path.
            # Discarding this return value drops every flood alert and
            # understates both the alert count and the latency distribution.
            _record(engine.observe(obs))
            return []

    last_ns = 0
    with Pipeline(cfg, source, install_guards=False, extractor=_Adapter()) as pipe:
        for rec in pipe.records():
            records += 1
            last_ns = rec.last_seen_ns
            _row, produced = engine.on_flow(rec)
            _record(produced)
    _record(engine.flush(last_ns))

    elapsed, cpu = time.perf_counter() - t0, time.process_time() - c0
    packets = pipe.stats.observations
    mean_bytes = source.stats.bytes_in / packets if packets else 0.0
    pps = _rate(packets, elapsed)
    stage = StageResult(
        stage="end_to_end_detection",
        includes="the above, plus feature planes and every enabled detector tier",
        packets=packets,
        elapsed_s=round(elapsed, 4),
        cpu_s=round(cpu, 4),
        packets_per_s=round(pps, 1),
        mean_packet_bytes=round(mean_bytes, 1),
        megabits_per_s=round(_mbps(pps, mean_bytes), 1),
        records=records,
        records_per_s=round(_rate(records, elapsed), 1),
        alerts=alerts,
        notes="single core, no sharding",
    )
    return stage, percentiles(latencies)


def percentiles(values: list[float]) -> dict[str, float]:
    if not values:
        return {}
    ordered = sorted(values)

    def at(q: float) -> float:
        return ordered[min(len(ordered) - 1, int(q * len(ordered)))]

    return {
        "count": len(ordered),
        "p50": round(at(0.50), 1),
        "p95": round(at(0.95), 1),
        "p99": round(at(0.99), 1),
        "max": round(ordered[-1], 1),
        "mean": round(statistics.fmean(ordered), 1),
    }


def ramp(
    pcap: Path,
    cfg: Config,
    capture_pps: float,
    mean_bytes: float,
    speeds: list[float],
    seconds_per_step: float = 20.0,
) -> tuple[list[RampStep], float, str]:
    """Replay faster and faster until the pipeline stops keeping up.

    Each step is cut off after a wall-clock budget. Paced replay of a ten-minute
    capture at speed 1.0 takes ten minutes, so without a bound the ramp costs
    more than every other measurement combined and nobody runs it.
    """
    from threatx.detect.engine import DetectionEngine

    steps: list[RampStep] = []
    knee = 0.0
    for speed in speeds:
        source = _source(pcap, cfg, pace=True, speed=speed)
        # Detection runs during the ramp. A sustained rate measured with the
        # detectors switched off is the throughput of a pipeline that detects
        # nothing, and it is roughly three times the real one.
        engine = DetectionEngine(cfg, sink=None, capture_sha256=None, ledger=None)

        class _Adapter:
            def __init__(self, e: DetectionEngine) -> None:
                self.engine = e

            def observe(self, obs: object) -> list:
                self.engine.observe(obs)
                return []

        t0 = time.perf_counter()
        with Pipeline(cfg, source, install_guards=False, extractor=_Adapter(engine)) as pipe:
            for rec in pipe.records():
                engine.on_flow(rec)
                if time.perf_counter() - t0 >= seconds_per_step:
                    break
        elapsed = time.perf_counter() - t0
        packets = pipe.stats.observations
        achieved = _rate(packets, elapsed)
        offered = capture_pps * speed

        # Straight off the pacer, not pipe.stats: cutting the step short at the
        # time budget leaves the generator suspended, so the pipeline's own
        # finaliser never runs and its pacing counters stay zero.
        pacing = getattr(source, "pacing", None)
        mean_lag_ms = pacing.mean_lag_ns / 1e6 if pacing else 0.0
        max_lag_ms = pacing.max_lag_ns / 1e6 if pacing else 0.0
        late = pacing.late_packets if pacing else 0

        # Lag, not achieved-against-offered. `offered` is the whole capture's
        # average rate, and a step cut off at the time budget covers a bursty
        # slice of it, so a slice quieter than average reads as a shortfall that
        # never happened. Lag compares against the capture's own clock packet by
        # packet and does not care which slice was sampled.
        kept_up = mean_lag_ms <= LAG_BUDGET_MS
        steps.append(
            RampStep(
                speed=speed,
                offered_pps=round(offered, 1),
                achieved_pps=round(achieved, 1),
                mean_lag_ms=round(mean_lag_ms, 2),
                max_lag_ms=round(max_lag_ms, 2),
                late_packets=late,
                ring_drop_pct=round(source.stats.drop_pct, 4),
                kept_up=kept_up,
            )
        )
        if kept_up:
            knee = max(knee, achieved)
        else:
            break

    saturated = any(not s.kept_up for s in steps)
    basis = (
        "replay lag against the capture clock; a file source cannot drop, so this "
        "is the rate above which the pipeline no longer keeps up, not a loss rate"
    )
    if not saturated:
        # Reporting the fastest speed tried as "the knee" would claim a limit
        # that was never reached. It is a floor, and has to be labelled as one.
        basis = (
            "NOT SATURATED: every offered rate was sustained, so this is a lower "
            "bound set by the ramp, not a measured ceiling. Raise --speeds."
        )
    return steps, knee, basis


def run(
    pcap: Path,
    config_path: Path | None,
    speeds: list[float] | None = None,
    seconds_per_step: float = 20.0,
) -> BenchReport:
    cfg = load_config(config_path)
    packets, seconds, mean_bytes = capture_facts(pcap)
    capture_pps = packets / seconds if seconds else 0.0

    report = BenchReport(
        capture=str(pcap),
        capture_packets=packets,
        capture_seconds=round(seconds, 3),
        mean_packet_bytes=round(mean_bytes, 1),
        host=host_facts(),
        generated_at=datetime.now(UTC).isoformat(),
    )

    report.stages.append(bench_parse(pcap, cfg))
    report.stages.append(bench_flow(pcap, cfg))
    detect_stage, latency = bench_detect(pcap, cfg)
    report.stages.append(detect_stage)
    report.latency_ms = latency

    steps, knee, basis = ramp(
        pcap,
        cfg,
        capture_pps,
        mean_bytes,
        speeds or [1.0, 2.0, 5.0, 10.0, 25.0, 50.0],
        seconds_per_step,
    )
    report.ramp = steps
    report.knee_pps = round(knee, 1)
    report.knee_megabits_per_s = round(_mbps(knee, mean_bytes), 1)
    report.knee_basis = basis
    return report


def format_report(report: BenchReport) -> str:
    lines = [
        f"capture      {report.capture}",
        f"             {report.capture_packets:,} packets over {report.capture_seconds:.1f} s, "
        f"mean {report.mean_packet_bytes:.0f} B",
        f"host         {report.host['platform']}",
        f"             Python {report.host['python']}, "
        f"{report.host['logical_cores']} logical cores",
        "",
        f"{'stage':<22}{'pkt/s':>12}{'Mbps':>10}{'CPU':>8}  includes",
    ]
    for s in report.stages:
        lines.append(
            f"{s.stage:<22}{s.packets_per_s:>12,.0f}{s.megabits_per_s:>10,.1f}"
            f"{s.cpu_utilisation:>8.2f}  {s.includes}"
        )
    if report.latency_ms:
        lat = report.latency_ms
        lines += [
            "",
            f"alert latency  p50 {lat['p50']} ms | p95 {lat['p95']} ms | "
            f"p99 {lat['p99']} ms  (n={lat['count']})",
        ]
    lines += ["", f"{'offered pkt/s':>16}{'achieved':>12}{'mean lag ms':>14}{'kept up':>10}"]
    for step in report.ramp:
        lines.append(
            f"{step.offered_pps:>16,.0f}{step.achieved_pps:>12,.0f}"
            f"{step.mean_lag_ms:>14.1f}{'yes' if step.kept_up else 'no':>10}"
        )
    lines += [
        "",
        f"{'sustained (floor)' if report.knee_basis.startswith('NOT') else 'sustained':<13}"
        f"{report.knee_pps:,.0f} pkt/s = {report.knee_megabits_per_s:,.1f} Mbps "
        f"at {report.mean_packet_bytes:.0f} B mean",
        f"basis        {report.knee_basis}",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure Threat-X throughput and latency.")
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument(
        "--ramp-seconds",
        type=float,
        default=20.0,
        help="wall-clock budget per ramp step",
    )
    parser.add_argument(
        "--speeds",
        type=str,
        default="1,2,5,10,25,50",
        help="replay multipliers for the load ramp",
    )
    args = parser.parse_args(argv)

    speeds = [float(s) for s in args.speeds.split(",") if s.strip()]
    report = run(args.pcap, args.config, speeds, args.ramp_seconds)
    print(format_report(report))

    out = args.out or RESULTS / f"bench_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
