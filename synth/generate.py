"""Scenario -> pcap + ground-truth manifest.

A scenario is a YAML timeline: how much benign background, which attack episodes
run when, and with what parameters. Everything is driven from one seed, so a
scenario regenerates byte-identically and an evaluation stays reproducible.
"""

from __future__ import annotations

import random
from copy import deepcopy
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from synth import background
from synth.attacks import ATTACKS
from synth.manifest import Episode, Manifest
from synth.protocols import Frame
from threatx.ingest.pcap import capture_sha256
from threatx.testing.pcapgen import write_pcap


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BackgroundSpec(_Strict):
    enabled: list[str] = Field(default_factory=lambda: list(background.GENERATORS))
    clients: int = 24
    ntp_clients: int = 6
    modbus_pollers: int = 4
    telemetry_agents: int = 8
    update_checkers: int = 5
    backup_hosts: int = 1
    cdn_clients: int = 6
    web_sessions_per_client_per_min: float = 6.0

    def to_config(self) -> background.BackgroundConfig:
        data = self.model_dump(exclude={"enabled"})
        return background.BackgroundConfig(**data)


class EpisodeSpec(_Strict):
    family: str
    start_s: float
    end_s: float
    params: dict = Field(default_factory=dict)


class Scenario(_Strict):
    name: str
    seed: int = 1337
    duration_s: float = 600.0
    background: BackgroundSpec = Field(default_factory=BackgroundSpec)
    episodes: list[EpisodeSpec] = Field(default_factory=list)

    def validate_families(self) -> None:
        for ep in self.episodes:
            if ep.family not in ATTACKS:
                raise ValueError(f"unknown attack family {ep.family!r}; known: {sorted(ATTACKS)}")
            if ep.end_s <= ep.start_s:
                raise ValueError(f"episode {ep.family} ends before it starts")
            if ep.end_s > self.duration_s:
                raise ValueError(
                    f"episode {ep.family} runs to {ep.end_s}s past the {self.duration_s}s capture"
                )


def load_scenario(path: str | Path) -> Scenario:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    scenario = Scenario.model_validate(data)
    scenario.validate_families()
    return scenario


def build(scenario: Scenario) -> tuple[list[Frame], Manifest]:
    """Generate all frames and the manifest that labels them."""
    scenario.validate_families()
    rng = random.Random(scenario.seed)

    frames, benign_hosts = background.generate(
        rng,
        scenario.duration_s,
        scenario.background.to_config(),
        enabled=scenario.background.enabled,
    )

    episodes: list[Episode] = []
    for i, spec in enumerate(scenario.episodes):
        # Each episode gets its own stream so adding one episode does not
        # reshuffle every other episode's randomness.
        ep_rng = random.Random(scenario.seed * 1000 + i)
        ep_frames, episode = ATTACKS[spec.family](
            ep_rng, f"ep_{i:03d}", spec.start_s, spec.end_s, dict(spec.params)
        )
        frames.extend(ep_frames)
        episodes.append(episode)

    frames = [(t, f) for t, f in frames if 0 <= t <= scenario.duration_s * 1_000_000_000]
    frames.sort(key=lambda x: x[0])

    manifest = Manifest(
        scenario=scenario.name,
        seed=scenario.seed,
        duration_s=scenario.duration_s,
        capture_offset_s=(frames[0][0] / 1_000_000_000) if frames else 0.0,
        packets=len(frames),
        episodes=episodes,
        benign_hosts=benign_hosts,
        hard_negatives=[
            n
            for n in background.HARD_NEGATIVES
            if n.split(":")[0].split("_")[0]
            in {g for g in scenario.background.enabled} | {"cdn", "ntp", "modbus"}
        ],
    )
    return frames, manifest


def write(scenario: Scenario, out: str | Path) -> tuple[Path, Manifest]:
    """Write the capture and its sidecar manifest."""
    frames, manifest = build(scenario)
    pcap_path = write_pcap(out, frames)
    manifest.capture_sha256 = capture_sha256(pcap_path)
    manifest.write(Path(out).with_suffix(".manifest.json"))
    return pcap_path, manifest


def sweep(
    scenario: Scenario, family: str, param: str, values: list[float]
) -> list[tuple[str, Scenario]]:
    """Clone a scenario once per parameter value.

    This is what turns a demo into an evaluation: recall against beacon jitter,
    against scan rate, against exfil volume.
    """
    out: list[tuple[str, Scenario]] = []
    for value in values:
        clone = Scenario.model_validate(deepcopy(scenario.model_dump()))
        touched = False
        for ep in clone.episodes:
            if ep.family == family:
                ep.params[param] = value
                touched = True
        if not touched:
            raise ValueError(f"scenario {scenario.name!r} has no {family} episode to sweep")
        clone.name = f"{scenario.name}_{param}_{value}"
        out.append((clone.name, clone))
    return out
