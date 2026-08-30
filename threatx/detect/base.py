"""Detector interface and shared evidence construction.

Every detector declares the capture modes and the minimum ingest fidelity it
needs. The engine refuses to run one whose inputs are unavailable and surfaces
that as a disabled badge, rather than letting a timing model quietly score
1-in-1000 sampled input.

Evidence is uniform across tiers. A rule fills ``contribution`` from normalised
threshold exceedance, a tree model will fill it from SHAP, and a specialist from
its own score decomposition -- so a rule alert and a model alert render
identically to an analyst.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from threatx.contracts.alert import Evidence
from threatx.contracts.enums import CaptureMode, Fidelity

ALL_MODES = frozenset(CaptureMode)


def exceedance(value: float, threshold: float, *, below: bool = False) -> float:
    """How far past a threshold a value sits, squashed into (0, 1].

    Used as the evidence contribution for rule alerts. A value at the threshold
    contributes little; one an order of magnitude past it contributes nearly
    everything.
    """
    if below:
        if threshold <= 0:
            return 1.0 if value <= 0 else 0.0
        ratio = max(0.0, (threshold - value) / threshold)
    else:
        if threshold <= 0:
            return 1.0 if value > 0 else 0.0
        ratio = max(0.0, (value - threshold) / threshold)
    return min(1.0, ratio / (1.0 + ratio) * 2.0)


def rule_evidence(
    feature: str,
    value: float,
    threshold: float,
    unit: str,
    note: str,
    *,
    below: bool = False,
) -> Evidence:
    return Evidence(
        feature=feature,
        value=float(value),
        baseline=float(threshold),
        unit=unit,
        contribution=round(exceedance(value, threshold, below=below), 4),
        note=note,
    )


def normalise_contributions(evidence: list[Evidence]) -> list[Evidence]:
    """Scale contributions to sum to 1 so the evidence panel reads as shares."""
    total = sum(e.contribution for e in evidence)
    if total <= 0:
        return evidence
    for e in evidence:
        e.contribution = round(e.contribution / total, 4)
    return evidence


@runtime_checkable
class Detector(Protocol):
    name: str
    version: str
    tier: int
    requires_modes: frozenset[CaptureMode]
    min_fidelity: Fidelity

    def enabled_for(self, mode: CaptureMode, fidelity: Fidelity) -> bool: ...


class DetectorBase:
    name = "detector"
    version = "0.1.0"
    tier = 0
    requires_modes: frozenset[CaptureMode] = ALL_MODES
    min_fidelity: Fidelity = Fidelity.FLOW_RECORD

    def enabled_for(self, mode: CaptureMode, fidelity: Fidelity) -> bool:
        return mode in self.requires_modes and fidelity.satisfies(self.min_fidelity)

    def disabled_reason(self, mode: CaptureMode, fidelity: Fidelity) -> str | None:
        if mode not in self.requires_modes:
            return f"needs capture mode in {sorted(m.value for m in self.requires_modes)}"
        if not fidelity.satisfies(self.min_fidelity):
            return f"needs at least {self.min_fidelity.value} ingest fidelity"
        return None
