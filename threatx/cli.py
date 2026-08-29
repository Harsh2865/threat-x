"""Threat-X command line.

Phase 1 surface: makepcap, replay, diode-listen, plus the Phase-0 introspection
commands (config check, schema export, features). Later phases add synth,
train, eval, bench, keygen, ledger and verify.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from threatx import CONTRACTS_VERSION, __version__
from threatx.config import Config, load_config
from threatx.contracts.enums import CaptureMode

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
    from threatx.contracts.features import REGISTRY

    out = Path("docs/FEATURES.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(REGISTRY.to_markdown(), encoding="utf-8")
    _echo_json({"written": str(out), "features": len(REGISTRY)})


if __name__ == "__main__":
    app()
