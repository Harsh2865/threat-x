"""Robustness curves, and the capture-mode comparison.

A single recall figure says a detector worked on one capture. A curve says where
it stops working, which is the more useful and much less flattering fact. Each
sweep regenerates one scenario across a parameter -- beacon jitter, scan rate,
exfiltration volume -- and reports where the curve falls off.

Scoring is per episode, not per flow. The question an operator asks is whether
the beacon was caught, not what fraction of its flows scored above a threshold,
and a per-flow figure can look healthy while every individual attack is missed.

The capture-mode comparison runs one capture from all three vantages. It is the
most honest plot this project can produce: a tap that cannot see the reverse
direction genuinely loses classes that depend on it, and showing that loss
measured is worth more than claiming the modes are equivalent.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from threatx.config import load_config
from threatx.contracts.enums import CaptureMode
from threatx.ingest.pcap_replay import PcapReplaySource
from threatx.pipeline import Pipeline

RESULTS = Path(__file__).parent / "results"

#: An alert may land after the episode ends -- a flow is only scored once it is
#: closed or times out. Without this every slow episode reads as a miss.
DETECTION_GRACE_S = 120.0


@dataclass
class EpisodeOutcome:
    episode_id: str
    family: str
    detected: bool
    alerts: int
    best_confidence: float


@dataclass
class RunScore:
    label: str
    capture: str
    capture_mode: str
    episodes: list[EpisodeOutcome] = field(default_factory=list)
    benign_false_positives: int = 0
    alerts_total: int = 0
    packets_filtered: int = 0

    def recall(self, family: str | None = None) -> float:
        rows = [e for e in self.episodes if family is None or e.family == family]
        if not rows:
            return float("nan")
        return sum(e.detected for e in rows) / len(rows)

    def families(self) -> list[str]:
        return sorted({e.family for e in self.episodes})


class _VantageFilter:
    """Drops the half of the traffic the configured vantage cannot see.

    Setting ``capture.mode`` alone does not simulate a one-directional tap: it
    gates detectors and caps confidences, but every packet is still there. A
    comparison run that way scores identical data three times and reports that
    degradation costs nothing, which is worse than not running it. This removes
    the packets for real, so the difference measured is the difference a
    one-way vantage actually causes.
    """

    def __init__(self, inner, mode: CaptureMode, networks: list) -> None:
        self.inner = inner
        self.mode = mode
        self.networks = networks
        self.filtered = 0

    @property
    def stats(self):
        return self.inner.stats

    def _internal(self, ip: str) -> bool:
        import ipaddress

        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in net for net in self.networks)

    def observations(self):
        for obs in self.inner.observations():
            if self.mode is CaptureMode.EGRESS_ONLY and not self._internal(obs.src_ip):
                self.filtered += 1
                continue
            if self.mode is CaptureMode.INGRESS_ONLY and not self._internal(obs.dst_ip):
                self.filtered += 1
                continue
            yield obs


def detect_capture(pcap: Path, manifest_path: Path, mode: CaptureMode, label: str) -> RunScore:
    """Run the engine over one capture and score it against its manifest."""
    from synth.manifest import Manifest
    from threatx.detect.engine import DetectionEngine

    cfg = load_config("config/threatx.yaml")
    cfg.capture.mode = mode
    manifest = Manifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))

    engine = DetectionEngine(cfg, sink=None, capture_sha256=None, ledger=None)
    source = _VantageFilter(
        PcapReplaySource(
            path=pcap, pace=False, vantage=cfg.capture.vantage, fidelity=cfg.capture.fidelity
        ),
        mode,
        cfg.capture_networks(),
    )

    alerts: list = []

    class _Adapter:
        def observe(self, obs: object) -> list:
            # The volumetric detectors fire on the packet path, so discarding
            # what observe() returns loses every flood alert and scores the
            # DDoS families as total misses.
            alerts.extend(engine.observe(obs))
            return []

    last_ns = 0
    with Pipeline(cfg, source, install_guards=False, extractor=_Adapter()) as pipe:
        for rec in pipe.records():
            last_ns = rec.last_seen_ns
            _row, produced = engine.on_flow(rec)
            alerts.extend(produced)
    alerts.extend(engine.flush(last_ns))

    score = RunScore(
        label=label,
        capture=str(pcap),
        capture_mode=mode.value,
        alerts_total=len(alerts),
        packets_filtered=source.filtered,
    )
    benign = set(manifest.benign_hosts) | set(manifest.hard_negatives)
    attack_entities = {e.src for e in manifest.episodes if e.src} | {
        e.dst for e in manifest.episodes if e.dst
    }

    for episode in manifest.episodes:
        start = episode.start_s - manifest.capture_offset_s
        end = episode.end_s - manifest.capture_offset_s + DETECTION_GRACE_S
        hits = [a for a in alerts if _matches(a, episode, start, end)]
        score.episodes.append(
            EpisodeOutcome(
                episode_id=episode.episode_id,
                family=episode.family.value,
                detected=bool(hits),
                alerts=len(hits),
                best_confidence=round(max((a.confidence for a in hits), default=0.0), 4),
            )
        )

    for alert in alerts:
        entity = alert.entity.value
        if entity in benign and entity not in attack_entities:
            score.benign_false_positives += 1
    return score


def _matches(alert, episode, start_s: float, end_s: float) -> bool:
    if alert.threat_class is not episode.family:
        return False
    entity = alert.entity.value
    # Floods are named for the victim, everything else for the actor, so an
    # episode matches on whichever of the two it pinned down.
    wanted = {v for v in (episode.src, episode.dst) if v}
    if wanted and entity not in wanted:
        return False
    at_s = alert.capture_relative_ns / 1e9
    return start_s <= at_s <= end_s


def sweep_parameter(
    scenario_path: Path,
    family: str,
    param: str,
    values: list[float],
    out_dir: Path,
) -> list[RunScore]:
    """Regenerate a scenario across one parameter and score each capture."""
    from synth.generate import load_scenario, sweep, write

    spec = load_scenario(scenario_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    scores: list[RunScore] = []
    for name, clone in sweep(spec, family, param, values):
        pcap_path, _manifest = write(clone, out_dir / f"{name}.pcap")
        manifest_path = pcap_path.with_suffix(".manifest.json")
        scores.append(
            detect_capture(pcap_path, manifest_path, CaptureMode.BIDIRECTIONAL, label=name)
        )
    return scores


def sweep_capture_modes(pcap: Path, manifest_path: Path) -> list[RunScore]:
    """One capture, three vantages. The plot worth showing."""
    return [
        detect_capture(pcap, manifest_path, mode, label=mode.value)
        for mode in (CaptureMode.BIDIRECTIONAL, CaptureMode.EGRESS_ONLY, CaptureMode.INGRESS_ONLY)
    ]


def format_curve(scores: list[RunScore], param: str) -> str:
    if not scores:
        return "(no runs)"
    families = sorted({f for s in scores for f in s.families()})
    header = f"{param:<28}" + "".join(f"{f[:16]:>18}" for f in families) + f"{'benign FP':>12}"
    lines = [header, "-" * len(header)]
    for score in scores:
        cells = "".join(f"{score.recall(f):>18.2f}" for f in families)
        lines.append(f"{score.label[:28]:<28}{cells}{score.benign_false_positives:>12}")
    return "\n".join(lines)


def format_modes(scores: list[RunScore]) -> str:
    if not scores:
        return "(no runs)"
    families = sorted({f for s in scores for f in s.families()})
    base = scores[0]
    header = f"{'class':<26}" + "".join(f"{s.label[:14]:>16}" for s in scores) + f"{'delta':>10}"
    lines = [header, "-" * len(header)]
    for fam in families:
        cells = "".join(f"{s.recall(fam):>16.2f}" for s in scores)
        worst = min(s.recall(fam) for s in scores)
        lines.append(f"{fam:<26}{cells}{worst - base.recall(fam):>10.2f}")
    lines.append("-" * len(header))
    lines.append(
        f"{'alerts raised':<26}" + "".join(f"{s.alerts_total:>16d}" for s in scores) + " " * 10
    )
    lines.append(
        f"{'benign false positives':<26}"
        + "".join(f"{s.benign_false_positives:>16d}" for s in scores)
        + " " * 10
    )
    lines.append(
        f"{'packets not visible':<26}"
        + "".join(f"{s.packets_filtered:>16d}" for s in scores)
        + " " * 10
    )
    lines.append("")
    lines.append(
        "Recall lost is only half the cost of a one-way vantage. Read the false "
        "positive row with it: without the reverse direction, ordinary periodic "
        "client traffic starts to look like a beacon."
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Robustness curves and capture-mode comparison.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_param = sub.add_parser("parameter", help="sweep one episode parameter")
    p_param.add_argument("--scenario", type=Path, required=True)
    p_param.add_argument("--family", required=True)
    p_param.add_argument("--param", required=True)
    p_param.add_argument("--values", required=True, help="comma separated")
    p_param.add_argument("--out-dir", type=Path, default=Path("data/sweep"))

    p_mode = sub.add_parser("modes", help="one capture, three capture modes")
    p_mode.add_argument("--pcap", type=Path, required=True)
    p_mode.add_argument("--manifest", type=Path, default=None)

    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.command == "parameter":
        values = [float(v) for v in args.values.split(",") if v.strip()]
        scores = sweep_parameter(args.scenario, args.family, args.param, values, args.out_dir)
        print(format_curve(scores, args.param))
        stem = f"sweep_{args.family}_{args.param}"
    else:
        manifest = args.manifest or args.pcap.with_suffix(".manifest.json")
        scores = sweep_capture_modes(args.pcap, manifest)
        print(format_modes(scores))
        stem = "sweep_capture_modes"

    out = args.out or RESULTS / f"{stem}_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "generated_at": datetime.now(UTC).isoformat(),
                "runs": [asdict(s) for s in scores],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
