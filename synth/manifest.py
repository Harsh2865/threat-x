"""Ground truth for generated captures.

Labels live in a sidecar file, never on the packets. Nothing in the detection
path can read this, so there is no way for a detector to accidentally cheat.

Labelling at feature time is an interval join: a flow belongs to an episode if
its endpoints match and its window overlaps the episode. Flows that straddle an
episode boundary are marked partial so strict evaluation can exclude them.

TIME BASE. Episodes are recorded in scenario seconds, counted from zero. Flow
records carry capture-relative time, counted from the first packet in the file,
and those two only coincide when the capture happens to start at t=0. The
difference is ``capture_offset_s`` and ``label()`` applies it, so callers pass
the capture-relative time they actually have.
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from threatx.contracts.enums import ThreatClass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Episode(_Strict):
    """One labelled span of attack traffic."""

    episode_id: str
    family: ThreatClass
    #: None means any source. Spoofed floods and reflection attacks have no
    #: single attacker address, so they are identified by their victim instead.
    src: str | None = None
    dst: str | None = None
    dport: int | None = None
    start_s: float
    end_s: float
    params: dict[str, float | int | str | bool] = Field(default_factory=dict)

    def covers(self, src: str, dst: str, dport: int | None) -> bool:
        if self.src is not None and src != self.src:
            return False
        if self.dst is not None and dst != self.dst:
            return False
        return self.dport is None or dport == self.dport

    def overlap_s(self, start_s: float, end_s: float) -> float:
        return max(0.0, min(end_s, self.end_s) - max(start_s, self.start_s))


class Manifest(_Strict):
    """Everything a scenario produced, plus what it should be scored against."""

    scenario: str
    seed: int
    duration_s: float
    capture_sha256: str | None = None
    #: Scenario time of the first packet in the capture. Replay rebases to this,
    #: so it is the offset between scenario time and capture-relative time.
    capture_offset_s: float = 0.0
    packets: int = 0
    episodes: list[Episode] = Field(default_factory=list)
    benign_hosts: list[str] = Field(default_factory=list)
    hard_negatives: list[str] = Field(default_factory=list)

    def label(
        self,
        src: str,
        dst: str,
        dport: int | None,
        start_s: float,
        end_s: float,
    ) -> tuple[ThreatClass, str | None, bool]:
        """Return (family, episode_id, partial) for one flow window.

        ``start_s`` and ``end_s`` are capture-relative, matching what a
        FlowRecord carries. Anything not inside an episode is benign.
        ``partial`` marks a window that only partly overlaps its episode, which
        happens at the edges and would otherwise punish a detector for a
        boundary it never saw.
        """
        start_s += self.capture_offset_s
        end_s += self.capture_offset_s
        span = end_s - start_s
        best: Episode | None = None
        best_score = 0.0
        for ep in self.episodes:
            if not ep.covers(src, dst, dport):
                continue
            if span <= 0:
                # A single-packet flow is a point in time, not an interval.
                # Scan probes are almost all single packets, so treating them
                # as zero-overlap would leave the whole recon family unlabelled.
                score = 1.0 if ep.start_s <= start_s <= ep.end_s else 0.0
            else:
                score = ep.overlap_s(start_s, end_s) / span
            if score > best_score:
                best, best_score = ep, score
        if best is None:
            return ThreatClass.BENIGN, None, False
        return best.family, best.episode_id, best_score < 0.8

    def scenario_time(self, capture_relative_s: float) -> float:
        return capture_relative_s + self.capture_offset_s

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for ep in self.episodes:
            out[ep.family.value] = out.get(ep.family.value, 0) + 1
        return out

    def write(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        return p

    @classmethod
    def read(cls, path: str | Path) -> Manifest:
        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
