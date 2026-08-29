"""Feature registry.

Every feature declares which capture modes and which ingest fidelity it is
valid under. Detectors declare which features they need; the orchestrator
refuses to run a detector whose inputs are unavailable rather than silently
producing noise.

This registry also *generates* docs/FEATURES.md -- the brief asks for
documentation of the features engineered, so we generate it rather than
maintaining the same list twice.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from threatx.contracts.enums import CaptureMode, Fidelity

ALL_MODES = frozenset(CaptureMode)


@dataclass(frozen=True, slots=True)
class FeatureSpec:
    name: str
    plane: str  # "A" per-flow | "B" entity sketch | "C" protocol metadata
    dtype: str  # "float" | "int" | "bool" | "categorical" | "vector"
    description: str
    unit: str = ""
    valid_modes: frozenset[CaptureMode] = ALL_MODES
    min_fidelity: Fidelity = Fidelity.FULL_PACKET
    # Human-readable note shown in the alert evidence panel.
    evidence_note: str = ""

    def available(self, mode: CaptureMode, fidelity: Fidelity) -> bool:
        return mode in self.valid_modes and fidelity.satisfies(self.min_fidelity)


class FeatureRegistry:
    def __init__(self) -> None:
        self._specs: dict[str, FeatureSpec] = {}

    def register(self, spec: FeatureSpec) -> FeatureSpec:
        if spec.name in self._specs:
            raise ValueError(f"duplicate feature spec: {spec.name}")
        self._specs[spec.name] = spec
        return spec

    def get(self, name: str) -> FeatureSpec:
        return self._specs[name]

    def __contains__(self, name: object) -> bool:
        return name in self._specs

    def __len__(self) -> int:
        return len(self._specs)

    def names(self) -> list[str]:
        return sorted(self._specs)

    def available(self, mode: CaptureMode, fidelity: Fidelity) -> list[str]:
        return sorted(n for n, s in self._specs.items() if s.available(mode, fidelity))

    def unavailable(self, mode: CaptureMode, fidelity: Fidelity) -> list[str]:
        return sorted(n for n, s in self._specs.items() if not s.available(mode, fidelity))

    def to_markdown(self) -> str:
        """Generate docs/FEATURES.md."""
        lines = [
            "# Features",
            "",
            "*Generated from `threatx.contracts.features`. Do not edit by hand.*",
            "",
            "| Feature | Plane | Type | Unit | Valid capture modes | Min fidelity | Description |",
            "|---|---|---|---|---|---|---|",
        ]
        for name in self.names():
            s = self._specs[name]
            modes = (
                "all"
                if s.valid_modes == ALL_MODES
                else ", ".join(sorted(m.value for m in s.valid_modes))
            )
            lines.append(
                f"| `{s.name}` | {s.plane} | {s.dtype} | {s.unit or '—'} | "
                f"{modes} | {s.min_fidelity.value} | {s.description} |"
            )
        return "\n".join(lines) + "\n"


#: The global registry. Planes A/B/C populate it in Phase 3.
REGISTRY = FeatureRegistry()


@dataclass(slots=True)
class FeatureVector:
    """A flat, ordered feature vector plus the mask of what was computable.

    ``mask`` matters: a zero in an unavailable feature is not the same as a
    measured zero, and a model trained on one must never be fed the other.
    """

    flow_id: str
    ts_ns: int
    names: tuple[str, ...]
    values: list[float]
    mask: list[bool] = field(default_factory=list)

    def as_dict(self) -> dict[str, float | None]:
        return {
            n: (v if (not self.mask or self.mask[i]) else None)
            for i, (n, v) in enumerate(zip(self.names, self.values, strict=True))
        }
