"""Cross-corpus evaluation against CTU-13.

Every other number in this project measures our own synthesiser. This is the one
that does not: train on synthetic, test on a real botnet capture recorded at CVUT
in 2011, and report the drop. There will be a drop. Explaining it is worth more
than not having measured it, and a research panel will look here first.

Scoring is per host, not per flow, and that is a deliberate concession to what
can be aligned honestly. Our alerts name an entity; CTU-13 labels flows. Mapping
one to the other exactly would need the alert's five-tuple to match a binetflow
row on time as well as address, and the two clocks come from different capture
points. Host-level attribution is coarser but it is not a guess.

Three label populations, and conflating them would flatter the result:

  Botnet     hosts that appear as the source of a From-Botnet flow. Known
             infected. An alert here is a detection.
  Normal     hosts appearing in From-Normal or To-Normal flows and never in a
             botnet flow. Curated benign. An alert here is a false positive.
  Background everything else, which is the overwhelming majority. CTU-13 does
             not claim these are clean -- they are simply unlabelled. Counting
             them as false positives would invent a number the dataset does not
             support, so they are reported separately and left unscored.

The DDoS classes break that scheme and have to be handled apart. They are keyed
on the host under attack rather than the host attacking, which is the whole
point of naming a victim -- so an alert on a host CTU-13 labels Normal is what a
correct flood detection looks like. Scenario 4 is `rbot-dos`, and scoring it the
simple way charged 19 correct detections of the DoS against the detector as
false positives on its victim. They are counted separately now. That is not a
free pass: a flood alert on a host nobody attacked is still wrong, and this
metric cannot tell the difference, so the count is reported rather than folded
into either column.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

RESULTS = Path(__file__).parent / "results"


#: Flows a host must appear in before a behavioural detector could have said
#: anything about it. The beacon detector alone needs eight contacts before it
#: forms an opinion, so a host seen four times is not a miss -- it is a host the
#: capture barely contains. Every unfound host across eleven scenarios had five
#: flows or fewer; every host with more than sixty was found.
MIN_OBSERVABLE_FLOWS = 10


@dataclass
class LabelSets:
    botnet: set[str] = field(default_factory=set)
    botnet_flows_by_host: Counter[str] = field(default_factory=Counter)
    normal: set[str] = field(default_factory=set)
    rows: int = 0
    botnet_flows: int = 0
    normal_flows: int = 0
    background_flows: int = 0

    def observable(self) -> set[str]:
        """Infected hosts the capture contains enough of to judge."""
        return {h for h in self.botnet if self.botnet_flows_by_host[h] >= MIN_OBSERVABLE_FLOWS}

    def population(self, host: str) -> str:
        if host in self.botnet:
            return "botnet"
        if host in self.normal:
            return "normal"
        return "background"


def read_labels(path: Path, limit: int | None = None) -> LabelSets:
    """Stream the binetflow and collect the host populations.

    The file is hundreds of megabytes, so it is read once, line by line, and
    only the address columns and the label are kept.
    """
    sets = LabelSets()
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        header = fh.readline().rstrip("\n").split(",")
        try:
            i_src = header.index("SrcAddr")
            i_dst = header.index("DstAddr")
        except ValueError as exc:
            raise ValueError(f"unexpected binetflow header: {header}") from exc

        for line in fh:
            parts = line.rstrip("\n").split(",")
            if len(parts) <= i_dst:
                continue
            sets.rows += 1
            label = parts[-1]
            src, dst = parts[i_src], parts[i_dst]
            if "Botnet" in label:
                sets.botnet_flows += 1
                sets.botnet.add(src)
                sets.botnet_flows_by_host[src] += 1
            elif "Normal" in label:
                sets.normal_flows += 1
                sets.normal.update((src, dst))
            else:
                sets.background_flows += 1
            if limit and sets.rows >= limit:
                break

    # A host seen doing botnet traffic is infected regardless of what else it
    # did, so the botnet set wins any overlap.
    sets.normal -= sets.botnet
    return sets


@dataclass
class CrossCorpusReport:
    capture: str
    labels: str
    alerts: int = 0
    packets: int = 0
    flow_records: int = 0
    detected_botnet_hosts: int = 0
    known_botnet_hosts: int = 0
    observable_botnet_hosts: int = 0
    detected_observable_hosts: int = 0
    victim_named: int = 0
    by_population: dict[str, int] = field(default_factory=dict)
    by_class: dict[str, dict[str, int]] = field(default_factory=dict)
    botnet_hosts_alerted: list[str] = field(default_factory=list)
    normal_hosts_alerted: list[str] = field(default_factory=list)
    label_counts: dict[str, int] = field(default_factory=dict)
    generated_at: str = ""


def evaluate(pcap: Path, binetflow: Path, config_path: str = "config/threatx.yaml"):
    from threatx.config import load_config
    from threatx.detect.engine import DetectionEngine
    from threatx.ingest.pcap_replay import PcapReplaySource
    from threatx.pipeline import Pipeline

    labels = read_labels(binetflow)
    cfg = load_config(config_path)

    engine = DetectionEngine(cfg, sink=None, capture_sha256=None, ledger=None)
    source = PcapReplaySource(
        path=pcap, pace=False, vantage=cfg.capture.vantage, fidelity=cfg.capture.fidelity
    )

    alerts: list = []

    class _Adapter:
        def observe(self, obs: object) -> list:
            alerts.extend(engine.observe(obs))
            return []

    records = 0
    last_ns = 0
    with Pipeline(cfg, source, install_guards=False, extractor=_Adapter()) as pipe:
        for rec in pipe.records():
            records += 1
            last_ns = rec.last_seen_ns
            _row, produced = engine.on_flow(rec)
            alerts.extend(produced)
    alerts.extend(engine.flush(last_ns))

    from threatx.detect.engine import VICTIM_ORIENTED

    by_population: Counter[str] = Counter()
    by_class: dict[str, Counter[str]] = {}
    botnet_hit: set[str] = set()
    normal_hit: set[str] = set()
    victim_named = 0

    for alert in alerts:
        host = alert.entity.value
        population = labels.population(host)
        cls = alert.threat_class.value

        if alert.threat_class in VICTIM_ORIENTED and population != "botnet":
            # Naming a victim is what this class is for, so a non-infected host
            # here is the expected shape rather than a mistake.
            victim_named += 1
            by_class.setdefault(cls, Counter())["victim"] += 1
            continue

        by_population[population] += 1
        by_class.setdefault(cls, Counter())[population] += 1
        if population == "botnet":
            botnet_hit.add(host)
        elif population == "normal":
            normal_hit.add(host)

    return CrossCorpusReport(
        capture=str(pcap),
        labels=str(binetflow),
        alerts=len(alerts),
        packets=pipe.stats.observations,
        flow_records=records,
        detected_botnet_hosts=len(botnet_hit),
        known_botnet_hosts=len(labels.botnet),
        observable_botnet_hosts=len(labels.observable()),
        detected_observable_hosts=len(botnet_hit & labels.observable()),
        victim_named=victim_named,
        by_population=dict(by_population),
        by_class={k: dict(v) for k, v in sorted(by_class.items())},
        botnet_hosts_alerted=sorted(botnet_hit),
        normal_hosts_alerted=sorted(normal_hit)[:50],
        label_counts={
            "rows": labels.rows,
            "botnet_flows": labels.botnet_flows,
            "normal_flows": labels.normal_flows,
            "background_flows": labels.background_flows,
            "botnet_hosts": len(labels.botnet),
            "normal_hosts": len(labels.normal),
        },
        generated_at=datetime.now(UTC).isoformat(),
    )


def format_report(r: CrossCorpusReport) -> str:
    lines = [
        f"capture   {r.capture}",
        f"labels    {r.labels}",
        f"          {r.label_counts['rows']:,} flows | "
        f"{r.label_counts['botnet_flows']:,} botnet, "
        f"{r.label_counts['normal_flows']:,} normal, "
        f"{r.label_counts['background_flows']:,} background",
        f"          {r.label_counts['botnet_hosts']} infected hosts, "
        f"{r.label_counts['normal_hosts']} curated-benign hosts",
        "",
        f"replayed  {r.packets:,} packets -> {r.flow_records:,} flow records "
        f"-> {r.alerts:,} alerts",
        "",
        f"{'alerts by host population':<34}",
        f"  {'botnet (detections)':<30}{r.by_population.get('botnet', 0):>8}",
        f"  {'normal (false positives)':<30}{r.by_population.get('normal', 0):>8}",
        f"  {'background (unscored)':<30}{r.by_population.get('background', 0):>8}",
        f"  {'flood victims (unscored)':<30}{r.victim_named:>8}",
        "",
        f"infected hosts alerted on: {r.detected_botnet_hosts} of {r.known_botnet_hosts}",
        f"  of those the capture contains enough of to judge: "
        f"{r.detected_observable_hosts} of {r.observable_botnet_hosts}",
    ]
    if r.by_class:
        lines += ["", f"{'class':<26}{'botnet':>9}{'normal':>9}{'backgrnd':>10}"]
        for cls, counts in r.by_class.items():
            lines.append(
                f"{cls:<26}{counts.get('botnet', 0):>9}"
                f"{counts.get('normal', 0):>9}{counts.get('background', 0):>10}"
            )
    lines += [
        "",
        "Background hosts are unlabelled, not confirmed clean. Alerts on them are",
        "reported and left unscored rather than counted either way.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate against a CTU-13 scenario.")
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--binetflow", type=Path, required=True)
    parser.add_argument("--config", default="config/threatx.yaml")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = evaluate(args.pcap, args.binetflow, args.config)
    print(format_report(report))

    out = args.out or RESULTS / f"crosscorpus_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
