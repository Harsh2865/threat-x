"""A stream that never ends and can be attacked while it runs.

The replay sources give a detector a fixed recording: the same episodes in the
same order every pass, which is fine for measurement and poor for showing
anyone. This one keeps a capture running underneath as background and lets
episodes be asked for at runtime, generating them the moment the request
arrives and merging them into the stream where it has currently reached.

What is injected is *traffic*, not alerts. The synthesiser builds the same
frames it would have written into a capture file, they go through the same
parser, the same feature planes and the same detectors, and the detector is
free to miss them. A control that fabricated an alert would prove nothing; a
control that fabricates packets and then shows what was made of them is the
whole claim of the project, run in front of the person asking.

Requests arrive through a file rather than a queue because the dashboard runs
in its own process. It appends a line, this tails it -- the same arrangement
the dashboard already uses to read alerts, in the other direction.
"""

from __future__ import annotations

import json
import random
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from threatx.contracts.enums import Fidelity
from threatx.contracts.observation import IngestStats, Observation
from threatx.guards import PayloadBudgetGuard
from threatx.ingest.decap import PacketParser
from threatx.ingest.pcap_replay import PcapReplaySource

#: Lead time between a request arriving and the episode starting in the stream.
#: Long enough that the frames land ahead of where the replay has reached,
#: short enough that a judge who clicked Run does not think it was ignored.
INJECT_LEAD_S = 0.5

#: How often the request file is checked. Cheap: a stat() on a file that is
#: almost always unchanged.
POLL_EVERY_OBS = 200

#: Ceiling on the observations one request may add. A bulk exfiltration of a
#: gigabyte is half a million frames; several of those at once buries the
#: capture underneath them and the stream stops looking live at all. What is
#: dropped is the tail of one episode, which the detectors do not need.
MAX_PENDING = 200_000


@dataclass
class InjectionRequest:
    family: str
    params: dict
    duration_s: float = 20.0

    @classmethod
    def parse(cls, line: str) -> InjectionRequest | None:
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            return None
        family = raw.get("family")
        if not isinstance(family, str) or not family:
            return None
        params = raw.get("params")
        try:
            duration = float(raw.get("duration_s", 20.0))
        except (TypeError, ValueError):
            duration = 20.0
        # A judge holding the slider down should not be able to ask for an
        # episode that outlives the demo.
        duration = max(1.0, min(duration, 120.0))
        return cls(family, params if isinstance(params, dict) else {}, duration)


@dataclass
class LiveSource:
    """A looping capture, plus episodes injected while it runs."""

    path: str | Path
    requests_path: Path
    speed: float = 1.0
    seed: int = 1337
    vantage: str = ""
    fidelity: Fidelity = Fidelity.FULL_PACKET
    payload_guard: PayloadBudgetGuard | None = None

    stats: IngestStats = field(default_factory=IngestStats)
    injected: int = 0
    injected_frames: int = 0
    rejected: int = 0
    truncated: int = 0
    last_injected: str = ""

    def __post_init__(self) -> None:
        self._guard = self.payload_guard or PayloadBudgetGuard()
        self._parser = PacketParser(self._guard)
        self._background = PcapReplaySource(
            path=self.path,
            speed=self.speed,
            pace=True,
            loop=True,
            vantage=self.vantage,
            fidelity=self.fidelity,
            payload_guard=self._guard,
            stats=self.stats,
        )
        self._rng = random.Random(self.seed)
        # Start at the end of whatever is already there. These are live
        # commands, not a log to replay: a run that reads the file from the
        # beginning re-launches every attack anyone has ever asked for. Twenty-one
        # stale requests, several of them half-million-frame exfiltrations, were
        # materialised at once on startup and the run spent its time emitting
        # that backlog instead of the capture -- 2.1 million packets read and
        # 123 rules fired.
        try:
            self._offset = self.requests_path.stat().st_size
        except OSError:
            self._offset = 0
        self._pending: list[Observation] = []
        self._seq = 0

    # -- request intake -----------------------------------------------------

    def _read_requests(self) -> list[InjectionRequest]:
        """Whatever has been appended since the last look."""
        if not self.requests_path.exists():
            return []
        try:
            size = self.requests_path.stat().st_size
            if size < self._offset:  # truncated between runs
                self._offset = 0
            if size == self._offset:
                return []
            out: list[InjectionRequest] = []
            with self.requests_path.open("r", encoding="utf-8", newline="") as fh:
                fh.seek(self._offset)
                while True:
                    line = fh.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        break  # half-written; re-read it next time
                    self._offset = fh.tell()
                    line = line.strip()
                    if not line:
                        continue
                    req = InjectionRequest.parse(line)
                    if req is None:
                        self.rejected += 1
                        continue
                    out.append(req)
            return out
        except OSError:
            return []

    def _materialise(self, req: InjectionRequest, now_ns: int) -> None:
        """Turn a request into observations sitting ahead of the stream."""
        from synth.generate import ATTACKS

        attack = ATTACKS.get(req.family)
        if attack is None:
            self.rejected += 1
            return

        self._seq += 1
        start_ns = now_ns + int(INJECT_LEAD_S * 1e9)
        # The synthesiser works in seconds from the start of a capture. Build
        # the episode at zero and shift it, rather than handing it the stream's
        # own clock, so an episode looks the same whenever it is asked for.
        try:
            frames, _episode = attack(
                random.Random(self._rng.getrandbits(32)),
                f"live_{self._seq:03d}",
                0.0,
                req.duration_s,
                dict(req.params),
            )
        except Exception:
            # A bad parameter from the dashboard must not take the run down.
            self.rejected += 1
            return

        for offset_ns, data in frames:
            obs = self._parser.parse(
                data,
                self._background.linktype,
                ts_ns=start_ns + offset_ns,
                wall_ns=start_ns + offset_ns,
                stats=self.stats,
                vantage=self.vantage,
                fidelity=self.fidelity,
            )
            if obs is not None:
                self._pending.append(obs)
        if len(self._pending) > MAX_PENDING:
            del self._pending[MAX_PENDING:]
            self.truncated += 1
        self._pending.sort(key=lambda o: o.ts_ns)
        self.injected += 1
        self.injected_frames += len(frames)
        self.last_injected = req.family

    # -- the stream ---------------------------------------------------------

    def observations(self) -> Iterator[Observation]:
        for seen, obs in enumerate(self._background.observations(), start=1):
            if seen % POLL_EVERY_OBS == 0:
                for req in self._read_requests():
                    self._materialise(req, obs.ts_ns)
            # Anything injected that belongs before this packet goes first, so
            # the stream stays ordered and the flow table never sees time move
            # backwards.
            while self._pending and self._pending[0].ts_ns <= obs.ts_ns:
                yield self._pending.pop(0)
            yield obs

    def close(self) -> None:
        self._background.close()

    def stop(self) -> None:
        self._background.stop()

    @property
    def pacing(self):  # noqa: ANN201 - mirrors PcapReplaySource
        return self._background.pacing

    @property
    def passes(self) -> int:
        return self._background.passes

    @property
    def pace(self) -> bool:
        """Always. A live feed that ran flat out would not be one, and callers
        use this to decide whether anything is waiting on the output."""
        return True
