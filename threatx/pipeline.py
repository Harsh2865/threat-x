"""The Phase-1 orchestrator: source -> parse -> flow assembly -> records.

Detection, fusion, the alert sink and the ledger attach at ``on_record`` in
Phases 4-6. Keeping that seam explicit now means those phases add code without
editing this file.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from threatx.config import Config
from threatx.contracts.flow import FlowRecord
from threatx.contracts.observation import IngestStats, Observation
from threatx.flow.table import FlowTable
from threatx.guards import EgressGuard, PayloadBudgetGuard
from threatx.ingest.base import Source


@dataclass(slots=True)
class PipelineStats:
    """Everything the health tile and the bench report need."""

    started_at: float = 0.0
    elapsed_s: float = 0.0
    observations: int = 0
    records: int = 0
    ingest: IngestStats = field(default_factory=IngestStats)
    flow_table: dict[str, int] = field(default_factory=dict)
    open_flows: int = 0
    pacing_max_lag_ms: float = 0.0
    pacing_mean_lag_ms: float = 0.0
    pacing_late_packets: int = 0

    @property
    def pps(self) -> float:
        return self.observations / self.elapsed_s if self.elapsed_s > 0 else 0.0

    @property
    def records_per_s(self) -> float:
        return self.records / self.elapsed_s if self.elapsed_s > 0 else 0.0

    def to_dict(self) -> dict:
        return {
            "elapsed_s": round(self.elapsed_s, 3),
            "observations": self.observations,
            "records": self.records,
            "packets_per_sec": round(self.pps, 1),
            "flow_records_per_sec": round(self.records_per_s, 1),
            "open_flows": self.open_flows,
            "pacing_max_lag_ms": round(self.pacing_max_lag_ms, 3),
            "pacing_mean_lag_ms": round(self.pacing_mean_lag_ms, 3),
            "pacing_late_packets": self.pacing_late_packets,
            "ingest": self.ingest.to_dict(),
            "flow_table": self.flow_table,
        }


class Pipeline:
    """Wires a source to flow assembly and hands records to a callback."""

    def __init__(
        self,
        config: Config,
        source: Source,
        on_record: Callable[[FlowRecord], None] | None = None,
        install_guards: bool = True,
        extractor: object | None = None,
    ) -> None:
        self.config = config
        self.source = source
        self.on_record = on_record
        self.extractor = extractor
        self.stats = PipelineStats()
        self._egress: EgressGuard | None = None
        self._install_guards = install_guards

        self.payload_guard = PayloadBudgetGuard()
        self.flows = FlowTable(
            capacity=config.flow.table_size,
            active_timeout_s=config.flow.active_timeout_s,
            idle_timeout_s=config.flow.idle_timeout_s,
            sweep_interval_s=config.flow.sweep_interval_s,
            splt_n=config.flow.splt_n,
            close_on_fin=config.flow.close_on_fin,
            fin_grace_s=config.flow.fin_grace_s,
            capture_mode=config.capture.mode,
            fidelity=config.capture.fidelity,
            vantage=config.capture.vantage,
        )

    # -- lifecycle ----------------------------------------------------------

    def __enter__(self) -> Pipeline:
        if self._install_guards:
            # First thing the enclave does, before a single packet is read.
            self._egress = EgressGuard.from_config(self.config).install()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._egress is not None:
            self._egress.uninstall()
            self._egress = None

    # -- execution ----------------------------------------------------------

    def run(self) -> PipelineStats:
        """Drive the source to exhaustion, discarding records after callback."""
        for _ in self.records():
            pass
        return self.stats

    def records(self) -> Iterator[FlowRecord]:
        """Stream flow records as they are emitted."""
        t0 = time.perf_counter()
        self.stats.started_at = t0
        emit = self.on_record
        table = self.flows

        extractor = self.extractor
        for obs in self.source.observations():
            self.stats.observations += 1
            if extractor is not None:
                extractor.observe(obs)
            for rec in table.add(obs):
                self.stats.records += 1
                if emit is not None:
                    emit(rec)
                yield rec

        for rec in table.flush():
            self.stats.records += 1
            if emit is not None:
                emit(rec)
            yield rec

        self._finalise(time.perf_counter() - t0)

    def observations(self) -> Iterator[Observation]:
        """Raw observation stream, for benchmarking ingest in isolation."""
        return self.source.observations()

    def _finalise(self, elapsed: float) -> None:
        self.stats.elapsed_s = elapsed
        self.stats.ingest = self.source.stats
        self.stats.flow_table = self.flows.stats.to_dict()
        self.stats.open_flows = len(self.flows)
        pacing = getattr(self.source, "pacing", None)
        if pacing is not None:
            # Max lag alone is misleading: one late packet on a busy machine
            # looks alarming. Mean lag and the late-packet count say whether
            # replay actually kept to the capture's clock.
            self.stats.pacing_max_lag_ms = pacing.max_lag_ns / 1e6
            self.stats.pacing_mean_lag_ms = pacing.mean_lag_ns / 1e6
            self.stats.pacing_late_packets = pacing.late_packets
