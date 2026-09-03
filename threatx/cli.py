"""Threat-X command line.

Currently: makepcap, replay, diode-listen, and the introspection commands.
synth, train, eval, bench, keygen, ledger and verify land as those parts do.
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Annotated

import typer

from threatx import CONTRACTS_VERSION, __version__
from threatx.config import Config, load_config
from threatx.contracts.enums import CaptureMode

#: How often a paced run republishes its counters and incidents for the
#: dashboard. Fast enough that a tile is never visibly stale, slow enough that
#: rewriting the files is not part of the measurement.
LIVE_PUBLISH_S = 1.0


def _publish(path: Path, body: str) -> None:
    """Replace a file the dashboard is polling, without ever killing the run.

    Written to a neighbour and renamed, because a reader that catches a plain
    write mid-flight sees truncated JSON. On Windows the rename fails outright
    while the dashboard holds the target open -- WinError 5 -- and an early
    version of this let that exception escape and take the detection run down
    with it. Detection is the job; publishing is a convenience. So the rename
    is retried briefly, then falls back to writing in place, and if even that
    loses a race the sample is dropped: the dashboard keeps the previous
    figures for one poll and catches up on the next.
    """
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        tmp.write_text(body, encoding="utf-8")
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 4:
                    break
                time.sleep(0.02)
        path.write_text(body, encoding="utf-8")
        tmp.unlink(missing_ok=True)
    except OSError:
        tmp.unlink(missing_ok=True)


def _write_run(path: Path, stats: dict) -> None:
    """Publish the run's own account of itself, replaced whole."""
    _publish(path, json.dumps(stats, indent=2))


def _replace_json_lines(path: Path, rows: Iterable[dict]) -> None:
    """Rewrite a JSONL file whole. Incidents grow and merge as alerts arrive
    rather than only appending, so this cannot be a tail."""
    body = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows)
    _publish(path, body)


app = typer.Typer(
    add_completion=False,
    help="Threat-X — AI-based detection of cyber threats in unidirectional IP traffic.",
)
schema_app = typer.Typer(help="Contract schemas.")
app.add_typer(schema_app, name="schema")


def _echo_json(obj: object) -> None:
    typer.echo(json.dumps(obj, indent=2, default=str))


@app.command()
def version() -> None:
    """Print versions."""
    _echo_json(
        {
            "threatx": __version__,
            "contracts": CONTRACTS_VERSION,
            "python": sys.version.split()[0],
        }
    )


@app.command("config-check")
def config_check(
    path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Load and validate the config. An unknown key is a hard error."""
    cfg = load_config(path)
    typer.secho("config OK", fg=typer.colors.GREEN)
    _echo_json(
        {
            "capture_mode": cfg.capture.mode.value,
            "fidelity": cfg.capture.fidelity.value,
            "capture_networks": cfg.capture.networks,
            "policy_hash": cfg.policy_hash(),
        }
    )


@schema_app.command("export")
def schema_export(
    out: Annotated[Path, typer.Option("--out")] = Path("threatx/contracts/schemas"),
) -> None:
    """Write JSON Schema / field fingerprints. CI diffs these."""
    from threatx.contracts import flow as flow_contracts
    from threatx.contracts import observation as obs_contracts
    from threatx.contracts.alert import Alert
    from threatx.contracts.ledger import IoCCommitment, LedgerBlock

    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for name, model in (("alert", Alert), ("ledger_block", LedgerBlock), ("ioc", IoCCommitment)):
        p = out / f"{name}.schema.json"
        p.write_text(json.dumps(model.model_json_schema(), indent=2) + "\n", encoding="utf-8")
        written.append(str(p))
    for name, fp in (
        ("observation", obs_contracts.field_fingerprint()),
        ("flow", flow_contracts.field_fingerprint()),
    ):
        p = out / f"{name}.fields.json"
        p.write_text(
            json.dumps({"contracts_version": CONTRACTS_VERSION, "fields": fp}, indent=2) + "\n",
            encoding="utf-8",
        )
        written.append(str(p))
    _echo_json({"contracts_version": CONTRACTS_VERSION, "written": written})


@app.command()
def makepcap(
    out: Annotated[Path, typer.Option("--out")] = Path("data/demo.pcap"),
    seconds: Annotated[int, typer.Option("--seconds")] = 30,
) -> None:
    """Generate the small Phase-1 demo capture (not the Phase-2 synthesiser)."""
    from threatx.ingest.pcap import capture_sha256
    from threatx.testing.pcapgen import make_demo_capture

    path = make_demo_capture(out, seconds=seconds)
    _echo_json(
        {"path": str(path), "bytes": path.stat().st_size, "capture_sha256": capture_sha256(path)}
    )


@app.command()
def replay(
    pcap: Annotated[Path, typer.Option("--pcap")],
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    speed: Annotated[float, typer.Option("--speed")] = 1.0,
    no_pace: Annotated[
        bool, typer.Option("--no-pace", help="max rate; timing NOT preserved")
    ] = False,
    capture_mode: Annotated[str | None, typer.Option("--capture-mode")] = None,
    max_packets: Annotated[int | None, typer.Option("--max-packets")] = None,
    stats: Annotated[bool, typer.Option("--stats")] = True,
    show_records: Annotated[int, typer.Option("--show-records")] = 0,
) -> None:
    """Replay a capture through ingest and flow assembly."""
    from threatx.ingest.pcap import capture_sha256
    from threatx.ingest.pcap_replay import PcapReplaySource
    from threatx.pipeline import Pipeline

    cfg: Config = load_config(config_path)
    if capture_mode:
        cfg.capture.mode = CaptureMode(capture_mode)

    source = PcapReplaySource(
        path=pcap,
        speed=speed,
        pace=not no_pace,
        max_packets=max_packets,
        vantage=cfg.capture.vantage,
        fidelity=cfg.capture.fidelity,
    )
    shown = 0
    with Pipeline(cfg, source) as pipe:
        for rec in pipe.records():
            if shown < show_records:
                shown += 1
                typer.echo(
                    f"{rec.first_seen_ns / 1e9:9.3f}s  {rec.flow_id}  "
                    f"{rec.key.ip_a}:{rec.key.port_a} <-> {rec.key.ip_b}:{rec.key.port_b} "
                    f"proto={rec.key.proto} w={rec.window_index} "
                    f"pkts={rec.packets} bytes={rec.bytes_total} "
                    f"dirs={rec.observed_directions.value} why={rec.close_reason}"
                )
    if stats:
        out = pipe.stats.to_dict()
        out["capture_sha256"] = capture_sha256(pcap)
        out["capture_mode"] = cfg.capture.mode.value
        out["timing_preserved"] = not no_pace
        _echo_json(out)


@app.command("diode-listen")
def diode_listen(
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    idle_exit: Annotated[float, typer.Option("--idle-exit")] = 5.0,
    show_records: Annotated[int, typer.Option("--show-records")] = 10,
) -> None:
    """Receive traffic from the simulated diode. Receive-only, by construction."""
    from threatx.ingest.diode_listener import DiodeListenerSource
    from threatx.pipeline import Pipeline

    cfg = load_config(config_path)
    source = DiodeListenerSource(
        host=cfg.diode.host,
        port=cfg.diode.port,
        recv_buffer_bytes=cfg.diode.recv_buffer_bytes,
        idle_exit_s=idle_exit,
        vantage=cfg.capture.vantage,
        fidelity=cfg.capture.fidelity,
    )
    typer.secho(
        f"enclave listening on {cfg.diode.host}:{cfg.diode.port} (receive-only)",
        fg=typer.colors.CYAN,
    )
    shown = 0
    with Pipeline(cfg, source) as pipe:
        for rec in pipe.records():
            if shown < show_records:
                shown += 1
                typer.echo(
                    f"  {rec.flow_id} {rec.key.ip_a}:{rec.key.port_a} <-> "
                    f"{rec.key.ip_b}:{rec.key.port_b} pkts={rec.packets} why={rec.close_reason}"
                )
    _echo_json(pipe.stats.to_dict())


@app.command()
def guards(
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Show the enforced read-only and no-decryption policy (constraints a, b)."""
    from threatx.guards import EgressGuard, PayloadBudgetGuard

    cfg = load_config(config_path)
    guard = EgressGuard.from_config(cfg)
    _echo_json(
        {
            "constraint_a_read_only": {
                "denied_networks": [str(n) for n in guard.networks],
                "allowed_hosts": sorted(guard.allow_hosts),
                "raw_sockets": "denied",
                "note": "no probe, no handshake completion, no RST, no inline block",
            },
            "constraint_b_no_decryption": {
                "retained_regions": PayloadBudgetGuard().describe(),
                "note": "all four regions are cleartext by protocol design; "
                "everything else is discarded at ingest and only its length survives",
            },
        }
    )


@app.command()
def features() -> None:
    """Regenerate docs/FEATURES.md from the feature registry."""
    # Importing the extractor pulls in every plane, which is what populates the
    # registry; without it the table comes out empty.
    from threatx.contracts.features import REGISTRY
    from threatx.features import extractor as _planes  # noqa: F401

    out = Path("docs/FEATURES.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(REGISTRY.to_markdown(), encoding="utf-8")
    _echo_json({"written": str(out), "features": len(REGISTRY)})


@app.command()
def extract(
    pcap: Annotated[Path, typer.Option("--pcap")],
    out: Annotated[Path, typer.Option("--out")] = Path("data/features.csv"),
    manifest_path: Annotated[Path | None, typer.Option("--manifest")] = None,
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    capture_mode: Annotated[str | None, typer.Option("--capture-mode")] = None,
) -> None:
    """Extract the feature matrix from a capture, with labels when a manifest is given."""
    import csv
    from collections import Counter

    from threatx.features.extractor import FeatureExtractor
    from threatx.ingest.pcap_replay import PcapReplaySource
    from threatx.pipeline import Pipeline

    cfg = load_config(config_path)
    if capture_mode:
        cfg.capture.mode = CaptureMode(capture_mode)

    manifest = None
    if manifest_path is None:
        guess = pcap.with_suffix(".manifest.json")
        if guess.exists():
            manifest_path = guess
    if manifest_path is not None:
        from synth.manifest import Manifest

        manifest = Manifest.read(manifest_path)

    extractor = FeatureExtractor(cfg)
    columns = extractor.column_names()
    meta = ["flow_id", "ts_s", "src_ip", "dst_ip", "dst_port", "protocol", "sni", "qname"]
    label_cols = ["label", "episode_id", "label_partial"] if manifest else []

    out.parent.mkdir(parents=True, exist_ok=True)
    counts: Counter[str] = Counter()
    masked = 0
    source = PcapReplaySource(path=pcap, pace=False, fidelity=cfg.capture.fidelity)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(meta + columns + label_cols)
        with Pipeline(cfg, source, install_guards=False, extractor=extractor) as pipe:
            for rec in pipe.records():
                row = extractor.on_flow(rec)
                masked += len(row.unavailable)
                line = [
                    row.flow_id,
                    round(row.ts_ns / 1e9, 6),
                    row.src_ip,
                    row.dst_ip,
                    row.dst_port,
                    row.protocol,
                    row.sni,
                    row.qname,
                ]
                # An unavailable feature is written empty, never as a zero.
                line += ["" if c in row.unavailable else row.values.get(c, "") for c in columns]
                if manifest:
                    family, ep_id, partial = manifest.label(
                        row.src_ip,
                        row.dst_ip,
                        row.dst_port,
                        rec.first_seen_ns / 1e9,
                        row.ts_ns / 1e9,
                    )
                    if ep_id is None:
                        family2, ep2, partial2 = manifest.label(
                            row.dst_ip, row.src_ip, None, rec.first_seen_ns / 1e9, row.ts_ns / 1e9
                        )
                        if ep2:
                            family, ep_id, partial = family2, ep2, partial2
                    counts[family.value] += 1
                    line += [family.value, ep_id or "", int(partial)]
                writer.writerow(line)

    _echo_json(
        {
            "rows": extractor.rows_emitted,
            "columns": len(columns),
            "out": str(out),
            "megabytes": round(out.stat().st_size / 1e6, 2),
            "masked_cells": masked,
            "dns_queries": extractor.dns.queries_seen,
            "tls_hellos": extractor.tls.hellos_seen,
            "labels": dict(counts.most_common()) if manifest else None,
        }
    )


@app.command()
def detect(
    pcap: Annotated[Path, typer.Option("--pcap")],
    out: Annotated[Path, typer.Option("--out")] = Path("alerts/alerts.jsonl"),
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    capture_mode: Annotated[str | None, typer.Option("--capture-mode")] = None,
    speed: Annotated[float, typer.Option("--speed")] = 0.0,
    loop: Annotated[
        bool,
        typer.Option("--loop", help="replay the capture end to end, for a demo that keeps moving"),
    ] = False,
    live_inject: Annotated[
        bool,
        typer.Option("--live", help="loop, and take attacks asked for from the dashboard"),
    ] = False,
    show: Annotated[int, typer.Option("--show", help="print the first N alerts")] = 12,
    incidents_out: Annotated[Path | None, typer.Option("--incidents")] = None,
    ledger: Annotated[bool, typer.Option("--ledger/--no-ledger")] = False,
    ledger_dir: Annotated[Path, typer.Option("--ledger-dir")] = Path("ledger"),
    keys_dir: Annotated[Path, typer.Option("--keys-dir")] = Path("keys"),
    genesis_path: Annotated[Path, typer.Option("--genesis")] = Path("config/genesis.json"),
) -> None:
    """Replay a capture and emit scored, hash-chained alerts."""
    from threatx.detect.engine import DetectionEngine
    from threatx.fusion.incidents import STAGE_NAMES
    from threatx.ingest.live import LiveSource
    from threatx.ingest.pcap import capture_identity
    from threatx.ingest.pcap_replay import PcapReplaySource
    from threatx.pipeline import Pipeline
    from threatx.sink.jsonl import AlertSink

    cfg = load_config(config_path)
    if capture_mode:
        cfg.capture.mode = CaptureMode(capture_mode)

    # Hashed once, not once per use, and only in full when the run is a
    # bounded batch. A 70 GB capture takes minutes to digest, which is time
    # spent before the first packet is read.
    capture_id = capture_identity(pcap, full=not (live_inject or loop))

    # --live keeps the capture running underneath as background and takes
    # episodes asked for from the dashboard. What arrives is traffic, not
    # alerts: it goes through the same parser and detectors as everything else,
    # and is allowed to be missed.
    source: PcapReplaySource | LiveSource
    if live_inject:
        source = LiveSource(
            path=pcap,
            requests_path=out.with_suffix(".inject.jsonl"),
            speed=speed or 1.0,
            vantage=cfg.capture.vantage,
            fidelity=cfg.capture.fidelity,
        )
    else:
        source = PcapReplaySource(
            path=pcap,
            pace=speed > 0,
            loop=loop,
            speed=speed or 1.0,
            vantage=cfg.capture.vantage,
            fidelity=cfg.capture.fidelity,
        )
    ledger_client = None
    if ledger:
        from threatx.ledger.client import BatchIndex, LedgerClient
        from threatx.ledger.node import LedgerBusy, load_cluster

        try:
            cluster = load_cluster(keys_dir, genesis_path, ledger_dir)
        except LedgerBusy as busy:
            typer.secho(str(busy), fg=typer.colors.RED, err=True)
            raise typer.Exit(1) from None

        ledger_client = LedgerClient(
            cluster,
            BatchIndex(ledger_dir / "batches.jsonl"),
            max_alerts=cfg.ledger.block_alerts,
            interval_s=cfg.ledger.block_interval_s,
            policy_hash=cfg.policy_hash(),
            capture_sha256=capture_id,
        )

    shown = 0
    incident_path = incidents_out or out.with_suffix(".incidents.jsonl")
    run_path = out.with_suffix(".run.json")
    incident_path.parent.mkdir(parents=True, exist_ok=True)

    def _sorted_incidents() -> list:
        return sorted(
            engine.incidents.all_incidents(),
            key=lambda i: (-len(i.stages), -i.severity_score),
        )

    def _write_incidents(incidents: list) -> None:
        _replace_json_lines(incident_path, (i.to_dict() for i in incidents))

    # A paced replay stands in for a live feed, so alerts have to reach the file
    # as they happen rather than when the buffer fills.
    with AlertSink(out, autoflush=source.pace) as sink:
        engine = DetectionEngine(cfg, sink=sink, capture_sha256=capture_id, ledger=ledger_client)

        # Packet rate is measured between publishes rather than averaged over
        # the run: a live reader wants to know what the tap is carrying now, and
        # a lifetime average stops moving within a minute of starting.
        rate_state = {"at": time.monotonic(), "packets": 0, "pps": 0.0}

        def _packet_rate() -> float:
            now = time.monotonic()
            packets = source.stats.packets_in
            elapsed = now - rate_state["at"]
            if elapsed >= 0.5:
                rate_state["pps"] = max(0.0, (packets - rate_state["packets"]) / elapsed)
                rate_state["at"] = now
                rate_state["packets"] = packets
            return round(rate_state["pps"], 1)

        def _run_stats() -> dict:
            stats = engine.stats.to_dict()
            stats.update(
                {
                    "alerts_path": str(out),
                    "incidents_path": str(incident_path),
                    "anomaly": engine.anomaly.stats(),
                    "by_class": engine.ring.by_class(),
                    "by_severity": engine.ring.by_severity(),
                    "capture_mode": cfg.capture.mode.value,
                    "degraded": engine.degraded,
                    "chain_head": sink.prev_hash,
                    # What the console asked for and what became traffic. Without
                    # these a launch that produced no alert is indistinguishable
                    # from one whose frames were never generated at all.
                    "injected": getattr(source, "injected", 0),
                    "injected_frames": getattr(source, "injected_frames", 0),
                    "injections_rejected": getattr(source, "rejected", 0),
                    "packets_in": source.stats.packets_in,
                    "bytes_in": source.stats.bytes_in,
                    "packets_per_s": _packet_rate(),
                    "drop_pct": round(source.stats.drop_pct, 3),
                }
            )
            return stats

        # Counters the dashboard shows -- suppressed, vetoed, latency, capture
        # mode -- live in this file rather than in the alert log. Writing it
        # only at the end left those tiles showing the *previous* run for the
        # whole of a live one, beside alert counts that were moving. Half a
        # screen updating and half frozen reads as a broken dashboard.
        live = source.pace
        next_publish = time.monotonic() + LIVE_PUBLISH_S
        if live:
            _write_run(run_path, _run_stats())
            _write_incidents([])

        # The engine observes packets through the pipeline, and flow records here.
        # --loop never reaches the end of the capture, so Ctrl-C is the normal
        # way to stop it. Letting KeyboardInterrupt escape would abandon the run
        # with its last flows unclosed and the ledger's final batch uncommitted,
        # leaving a chain that fails verification because it was interrupted
        # rather than because anything was wrong with it.
        rec = None
        interrupted = False
        with Pipeline(cfg, source, install_guards=False, extractor=_EngineAdapter(engine)) as pipe:
            try:
                for rec in pipe.records():
                    _row, alerts = engine.on_flow(rec)
                    for alert in alerts:
                        if shown < show:
                            shown += 1
                            typer.echo(_format_alert(alert))
                    if live and time.monotonic() >= next_publish:
                        _write_run(run_path, _run_stats())
                        _write_incidents(_sorted_incidents())
                        next_publish = time.monotonic() + LIVE_PUBLISH_S
            except KeyboardInterrupt:
                interrupted = True
                source.stop()
                typer.echo("")
                typer.secho("stopping, finishing the run cleanly", fg=typer.colors.YELLOW)
        for alert in engine.flush(rec.last_seen_ns if rec is not None and engine.ring.total else 0):
            if shown < show:
                shown += 1
                typer.echo(_format_alert(alert))

    correlated = _sorted_incidents()
    _write_incidents(correlated)

    # The multi-stage ones are the point of this tier: a host that only scanned
    # is noise an analyst already has, a host that scanned and then called home
    # is the thing they were looking for.
    staged = [i for i in correlated if i.is_multi_stage]
    if staged:
        typer.echo("")
        typer.echo(f"  {len(staged)} multi-stage incident(s):")
        for incident in staged[: show or 5]:
            typer.echo(
                f"    [{incident.severity.value.upper():8s}] {incident.incident_id}  "
                f"{len(incident.alert_ids)} alerts  "
                f"{' -> '.join(STAGE_NAMES[s] for s in incident.stages)}"
            )
            typer.echo(f"      {incident.summary()}")

    out_stats = engine.stats.to_dict()
    out_stats.update(
        {
            "alerts_path": str(out),
            "incidents_path": str(incident_path),
            "anomaly": engine.anomaly.stats(),
            "by_class": engine.ring.by_class(),
            "by_severity": engine.ring.by_severity(),
            "capture_mode": cfg.capture.mode.value,
            "degraded": engine.degraded,
            "chain_head": sink.prev_hash,
            "passes": source.passes,
            "interrupted": interrupted,
        }
    )
    if ledger_client:
        ledger_client.close()
        out_stats["ledger"] = ledger_client.status()
        # Give the single-writer lock up so the next run is not refused. A run
        # killed outright leaves it behind, which is why the claim also checks
        # whether the recorded process is still alive.
        from threatx.ledger.node import release_ledger

        release_ledger(ledger_dir)

    # Beside the alert log rather than only on stdout: the dashboard reads the
    # run's own account of itself, and a number printed to a terminal that has
    # since scrolled away is not evidence of anything.
    _write_run(run_path, out_stats)
    out_stats["run_path"] = str(run_path)
    _echo_json(out_stats)


@app.command()
def serve(
    alerts: Annotated[Path, typer.Option("--alerts")] = Path("alerts/demo.jsonl"),
    incidents: Annotated[Path | None, typer.Option("--incidents")] = None,
    ledger_dir: Annotated[Path | None, typer.Option("--ledger-dir")] = None,
    genesis_path: Annotated[Path, typer.Option("--genesis")] = Path("config/genesis.json"),
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port")] = 8080,
) -> None:
    """Serve the dashboard over a completed or in-progress detection run.

    Binds loopback by default. This process sits on the SOC side of Boundary B
    and has no business being reachable from the monitored network.
    """
    import uvicorn

    from threatx.api.server import create_app

    # Not an error: the intended order for a live demo is to put the dashboard
    # on screen empty and then start the detector, so a missing log usually
    # means the run is seconds away rather than that anything is wrong. The
    # store polls for it and picks it up when it appears. Refusing here made
    # the documented order impossible.
    if not alerts.exists():
        typer.secho(
            f"no alert log at {alerts} yet -- waiting for a detection run to create it",
            fg=typer.colors.YELLOW,
            err=True,
        )
        alerts.parent.mkdir(parents=True, exist_ok=True)

    app_ = create_app(
        alerts=alerts,
        incidents=incidents,
        ledger_dir=ledger_dir,
        genesis_path=genesis_path if ledger_dir else None,
    )
    typer.echo(f"Threat-X dashboard on http://{host}:{port}  (alerts: {alerts})")
    uvicorn.run(app_, host=host, port=port, log_level="warning")


@app.command()
def federate(
    site_a: Annotated[Path, typer.Option("--site-a", help="alert log from the first enclave")],
    site_b: Annotated[Path, typer.Option("--site-b", help="alert log from the second enclave")],
    feed: Annotated[Path, typer.Option("--feed")] = Path("ledger/ioc.jsonl"),
    site_key_hex: Annotated[str | None, typer.Option("--site-key")] = None,
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Corroborate two enclaves' alerts over a shared indicator feed.

    Neither site can query the other. Both write one way to the shared feed, in
    the same direction their alerts already travel, so this adds no return path
    to either enclave.
    """
    from threatx.contracts.alert import Alert
    from threatx.ledger.federation import corroborate, publish_site
    from threatx.ledger.ioc import IoCLedger

    cfg = load_config(config_path)
    networks = cfg.capture_networks()
    key = bytes.fromhex(site_key_hex) if site_key_hex else b"threat-x-shared-site-key"

    def load(path: Path) -> list:
        out = []
        if not path.exists():
            typer.echo(f"no alert log at {path}", err=True)
            raise typer.Exit(1)
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        out.append(Alert.model_validate_json(line))
                    except Exception:
                        continue
        return out

    alerts_a, alerts_b = load(site_a), load(site_b)
    shared = IoCLedger.read(feed)

    published = publish_site("site-alpha", key, alerts_a, networks, shared)
    found = corroborate("site-beta", key, alerts_b, networks, shared)
    shared.append_to(feed)

    for row in found.corroborated[:10]:
        typer.echo(
            f"  {row.threat_class:20s} {row.entity:16s} "
            f"{row.confidence_before:.2f} -> {row.confidence_after:.2f} "
            f"({row.peers} peer) {row.commitment[:16]}..."
        )

    _echo_json(
        {
            "feed": str(feed),
            "site_alpha": published.to_dict() | {"corroborated": len(published.corroborated)},
            "site_beta": {
                "site": found.site,
                "alerts": len(alerts_b),
                "corroborated": len(found.corroborated),
                "uplifted": sum(c.uplifted for c in found.corroborated),
            },
            "distinct_indicators": len(shared),
        }
    )


class _EngineAdapter:
    """Lets the pipeline drive the engine's per-packet path."""

    def __init__(self, engine: object) -> None:
        self.engine = engine
        self.alerts: list = []

    def observe(self, obs: object) -> list:
        self.alerts.extend(self.engine.observe(obs))
        return []


def _format_alert(alert: object) -> str:
    top = alert.evidence[0] if alert.evidence else None
    detail = f"{top.feature}={top.value:g} vs {top.baseline:g}" if top else ""
    return (
        f"  [{alert.severity.value.upper():8s}] {alert.threat_class.value:24s} "
        f"{alert.entity.value:16s} conf={alert.confidence:.2f} "
        f"score={alert.severity_score:.2f} lat={alert.detection_latency_ms}ms  {detail}"
    )


@app.command("demo-reset")
def demo_reset(
    yes: Annotated[bool, typer.Option("--yes", help="skip the confirmation")] = False,
    keep_captures: Annotated[bool, typer.Option("--keep-captures/--drop-captures")] = True,
) -> None:
    """Clear everything a demo run writes, so the next one starts from clean.

    The demo path reuses whatever it finds, which is right while iterating and
    wrong on stage: a stale alert log, or a ledger holding blocks from a capture
    that has since been regenerated, fails verification in a way that looks like
    a code fault rather than leftover state.

    Captures are kept by default -- regenerating one takes minutes and the
    scenario is deterministic, so there is rarely a reason to.
    """
    import shutil

    targets: list[Path] = [Path("alerts"), Path("ledger"), Path("keys")]
    files: list[Path] = [Path("config/genesis.json")]
    if not keep_captures:
        targets.append(Path("data"))

    present = [p for p in targets if p.exists()] + [f for f in files if f.exists()]
    if not present:
        _echo_json({"removed": [], "note": "nothing to clear"})
        return

    if not yes:
        typer.echo("This will delete:")
        for p in present:
            typer.echo(f"  {p}")
        typer.confirm("Proceed?", abort=True)

    # On Windows a file still open by a dashboard or a detect run cannot be
    # deleted, and the traceback that produces is exactly the thing this command
    # exists to prevent: something that looks like a code fault five minutes
    # before a demo. Say which process is holding what, and carry on clearing
    # everything else.
    removed: list[str] = []
    locked: list[str] = []

    def _drop(path: Path) -> None:
        try:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        except PermissionError:
            locked.append(str(path))
            return
        except OSError as err:
            locked.append(f"{path}: {err.strerror or err}")
            return
        removed.append(str(path))

    for p in present:
        if p.is_dir():
            # Remove the tree file by file so one locked alert log does not
            # leave the whole ledger directory behind.
            for child in sorted(p.rglob("*"), key=lambda c: len(c.parts), reverse=True):
                if child.is_file():
                    _drop(child)
            if not any(p.rglob("*")):
                _drop(p)
            elif str(p) not in removed:
                locked.append(str(p))
        else:
            _drop(p)

    Path("alerts").mkdir(exist_ok=True)
    result = {"removed": removed, "captures_kept": keep_captures}
    if locked:
        result["locked"] = locked
        result["note"] = (
            "still in use -- stop the dashboard or detect run holding these, then rerun"
        )
    _echo_json(result)
    if locked:
        raise typer.Exit(1)


@app.command()
def train(
    scenarios: Annotated[str, typer.Option("--scenarios")] = "train_a,train_b,train_c",
    data_dir: Annotated[Path, typer.Option("--data-dir")] = Path("data/train"),
    out_dir: Annotated[Path, typer.Option("--out")] = Path("models"),
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    cap_per_class: Annotated[int, typer.Option("--cap-per-class")] = 20000,
    regenerate: Annotated[bool, typer.Option("--regenerate/--reuse")] = False,
    extra_captures: Annotated[
        str | None,
        typer.Option(
            "--extra-captures",
            help="comma-separated pcaps to fold in; each needs a .manifest.json beside it",
        ),
    ] = None,
) -> None:
    """Generate captures if needed, build the dataset, train and evaluate.

    ``--extra-captures`` exists for real traffic. A model trained only on
    synthetic benign has never seen a browser hold forty concurrent TLS
    connections, or a VPN concentrate every flow onto one endpoint, and calls
    both an attack. Pointing this at a real capture with an episode-free
    manifest labels all of it benign and gives the model the ordinary thing it
    was mistaking.
    """
    from eval.dataset import build, grouped_split
    from eval.evaluate import evaluate
    from eval.train import train as run_training
    from synth.generate import load_scenario
    from synth.generate import write as write_scenario
    from threatx.detect.tier1_lgbm import ModelBundle

    cfg = load_config(config_path)
    data_dir.mkdir(parents=True, exist_ok=True)

    captures: list[tuple[Path, Path]] = []
    for name in (n.strip() for n in scenarios.split(",") if n.strip()):
        pcap = data_dir / f"{name}.pcap"
        manifest = pcap.with_suffix(".manifest.json")
        if regenerate or not pcap.exists() or not manifest.exists():
            typer.echo(f"generating {name} ...")
            write_scenario(load_scenario(f"synth/scenarios/{name}.yaml"), pcap)
        captures.append((pcap, manifest))

    for raw in (c.strip() for c in (extra_captures or "").split(",") if c.strip()):
        pcap = Path(raw)
        manifest = pcap.with_suffix(".manifest.json")
        if not pcap.exists():
            typer.echo(f"no such capture: {pcap}", err=True)
            raise typer.Exit(1)
        if not manifest.exists():
            typer.echo(f"no manifest beside {pcap}; expected {manifest}", err=True)
            raise typer.Exit(1)
        captures.append((pcap, manifest))

    typer.echo(f"extracting features from {len(captures)} captures ...")
    dataset = build(captures, cfg, cap_per_class=cap_per_class)
    split = grouped_split(dataset)
    typer.echo(f"{len(dataset)} rows, {len(dataset.feature_names)} features")

    bundle_path, manifest = run_training(dataset, split, out_dir=out_dir)
    report = evaluate(ModelBundle(bundle_path), dataset, split.test)
    report.save(Path("eval/results") / f"{bundle_path.name}.json")

    _echo_json(
        {
            "bundle": str(bundle_path),
            "rows": manifest["rows"],
            "class_counts": dataset.counts(),
            "leakage_check": manifest["leakage_check"],
            "best_iteration": manifest["best_iteration"],
            "macro_f1": round(report.macro_f1, 4),
            "weighted_f1": round(report.weighted_f1, 4),
            "per_class": {m.name: m.to_dict() for m in report.per_class},
            "expected_calibration_error": report.ece,
        }
    )


@app.command()
def keygen(
    nodes: Annotated[str, typer.Option("--nodes", help="comma separated node ids")] = (
        "enclave-node-01,enclave-node-02,soc-witness"
    ),
    keys_dir: Annotated[Path, typer.Option("--keys-dir")] = Path("keys"),
    genesis_path: Annotated[Path, typer.Option("--genesis")] = Path("config/genesis.json"),
    chain_id: Annotated[str, typer.Option("--chain-id")] = "threat-x-testnet",
) -> None:
    """Generate signing keys and pin the authority set in genesis."""
    from threatx.ledger.keys import Genesis, NodeKey

    node_ids = [n.strip() for n in nodes.split(",") if n.strip()]
    keys = [NodeKey.generate(nid) for nid in node_ids]
    for key in keys:
        key.save(keys_dir / f"{key.node_id}.key.json")
    genesis = Genesis(
        chain_id=chain_id,
        authorities={k.node_id: k.public_key_hex() for k in keys},
        quorum=len(keys) // 2 + 1,
    )
    genesis.write(genesis_path)
    _echo_json(
        {
            "chain_id": chain_id,
            "nodes": node_ids,
            "quorum": genesis.quorum,
            "genesis": str(genesis_path),
            "keys_dir": str(keys_dir),
            "note": "private keys stay on their node and are gitignored",
        }
    )


@app.command()
def verify(
    chain: Annotated[Path, typer.Option("--chain")] = Path("alerts/alerts.jsonl"),
    ledger_dir: Annotated[Path | None, typer.Option("--ledger")] = None,
    genesis_path: Annotated[Path, typer.Option("--genesis")] = Path("config/genesis.json"),
    alert_hash: Annotated[str | None, typer.Option("--alert", help="a record hash")] = None,
) -> None:
    """Verify the alert log, the ledger, and optionally one alert's inclusion."""
    from threatx.sink.jsonl import verify_chain

    failed = False
    report: dict = {}

    result = verify_chain(chain)
    report["alert_log"] = result.to_dict()
    failed |= not result.ok

    if ledger_dir is not None:
        from threatx.ledger.keys import Genesis
        from threatx.ledger.verify import verify_alert, verify_ledger

        genesis = Genesis.read(genesis_path)
        chain_file = ledger_dir / "chain.jsonl"
        batches = ledger_dir / "batches.jsonl"
        ledger_report = verify_ledger(chain_file, genesis)
        report["ledger"] = ledger_report.to_dict()
        failed |= not ledger_report.ok

        if alert_hash:
            inclusion = verify_alert(alert_hash, chain_file, batches, genesis)
            report["alert_inclusion"] = inclusion.to_dict()
            failed |= not inclusion.ok

    _echo_json(report)
    if failed:
        typer.secho("VERIFICATION FAILED", fg=typer.colors.RED, bold=True)
        raise typer.Exit(code=1)
    typer.secho("all checks passed", fg=typer.colors.GREEN)


@app.command()
def synth(
    scenario: Annotated[Path, typer.Option("--scenario", "-s")],
    out: Annotated[Path, typer.Option("--out")] = Path("data/synth.pcap"),
) -> None:
    """Generate a labelled capture and its ground-truth manifest."""
    from synth.generate import load_scenario, write

    spec = load_scenario(scenario)
    pcap_path, manifest = write(spec, out)
    _echo_json(
        {
            "scenario": manifest.scenario,
            "seed": manifest.seed,
            "duration_s": manifest.duration_s,
            "pcap": str(pcap_path),
            "manifest": str(Path(out).with_suffix(".manifest.json")),
            "megabytes": round(pcap_path.stat().st_size / 1e6, 1),
            "packets": manifest.packets,
            "episodes": manifest.counts(),
            "hard_negatives": len(manifest.hard_negatives),
            "capture_sha256": manifest.capture_sha256,
        }
    )


@app.command("synth-sweep")
def synth_sweep(
    scenario: Annotated[Path, typer.Option("--scenario", "-s")],
    family: Annotated[str, typer.Option("--family")],
    param: Annotated[str, typer.Option("--param")],
    values: Annotated[str, typer.Option("--values", help="comma separated")],
    out_dir: Annotated[Path, typer.Option("--out-dir")] = Path("data/sweep"),
) -> None:
    """Regenerate a scenario once per parameter value, for robustness curves."""
    from synth.generate import load_scenario, sweep, write

    spec = load_scenario(scenario)
    parsed = [float(v) for v in values.split(",")]
    out_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for name, clone in sweep(spec, family, param, parsed):
        pcap_path, manifest = write(clone, out_dir / f"{name}.pcap")
        results.append({"name": name, "pcap": str(pcap_path), "packets": manifest.packets})
    _echo_json({"family": family, "param": param, "captures": results})


if __name__ == "__main__":
    app()
