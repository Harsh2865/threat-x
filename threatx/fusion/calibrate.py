"""Turns a model score into a probability that means what it says.

A softmax output is not a confidence. A model can be 0.95 certain and right 60%
of the time, and the alert schema's confidence field is worthless if that is
what it carries. Isotonic regression fitted on held-out data fixes the mapping,
so 0.83 means "83% of alerts scored this way were true".

Fitted per class, one against the rest, because a multiclass model is typically
well calibrated for its common classes and badly calibrated for its rare ones,
which are exactly the ones worth alerting on.

Stored as breakpoints in JSON rather than a pickle. A pickle is arbitrary code
execution on load, which is not something to hand a monitoring enclave, and it
breaks whenever scikit-learn changes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np


@dataclass
class IsotonicCurve:
    """A monotone step function stored as its breakpoints."""

    x: list[float]
    y: list[float]

    def apply(self, scores: np.ndarray) -> np.ndarray:
        if not self.x:
            return scores
        return np.interp(scores, self.x, self.y, left=self.y[0], right=self.y[-1])

    def to_dict(self) -> dict:
        return {"x": self.x, "y": self.y}

    @classmethod
    def from_dict(cls, data: dict) -> IsotonicCurve:
        return cls(x=list(data["x"]), y=list(data["y"]))


class Calibrator:
    def __init__(self, curves: dict[str, IsotonicCurve], method: str = "isotonic_ovr") -> None:
        self.curves = curves
        self.method = method

    @classmethod
    def fit(
        cls,
        probabilities: np.ndarray,
        y_true: np.ndarray,
        classes: list[str],
        min_samples: int = 25,
    ) -> Calibrator:
        """Fit one curve per class on held-out predictions."""
        from sklearn.isotonic import IsotonicRegression

        curves: dict[str, IsotonicCurve] = {}
        for index, name in enumerate(classes):
            scores = probabilities[:, index]
            positive = (y_true == index).astype(np.float64)
            # A class with almost no held-out examples cannot be calibrated;
            # inventing a curve from three points would be worse than leaving
            # the raw score alone and saying so.
            if positive.sum() < min_samples or positive.sum() == len(positive):
                continue
            model = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
            model.fit(scores, positive)
            grid = np.linspace(0.0, 1.0, 51)
            curves[name] = IsotonicCurve(
                x=[float(v) for v in grid],
                y=[float(v) for v in model.predict(grid)],
            )
        return cls(curves)

    def apply(self, probabilities: np.ndarray, classes: list[str]) -> np.ndarray:
        out = probabilities.copy()
        for index, name in enumerate(classes):
            curve = self.curves.get(name)
            if curve is not None:
                out[:, index] = curve.apply(probabilities[:, index])
        return out

    def calibrated(self, class_name: str) -> bool:
        return class_name in self.curves

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "curves": {name: c.to_dict() for name, c in self.curves.items()},
        }

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return p

    @classmethod
    def load(cls, path: str | Path) -> Calibrator:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            {name: IsotonicCurve.from_dict(c) for name, c in data["curves"].items()},
            method=data.get("method", "isotonic_ovr"),
        )


def reliability(
    probabilities: np.ndarray, y_true: np.ndarray, class_index: int, bins: int = 10
) -> list[dict]:
    """Reliability diagram data: predicted confidence against observed rate."""
    scores = probabilities[:, class_index]
    positive = (y_true == class_index).astype(np.float64)
    edges = np.linspace(0.0, 1.0, bins + 1)
    out = []
    for lo, hi in zip(edges[:-1], edges[1:], strict=True):
        inside = (scores >= lo) & (scores < hi if hi < 1.0 else scores <= hi)
        if not inside.any():
            continue
        out.append(
            {
                "bin_low": float(lo),
                "bin_high": float(hi),
                "count": int(inside.sum()),
                "mean_predicted": float(scores[inside].mean()),
                "observed_rate": float(positive[inside].mean()),
            }
        )
    return out


def expected_calibration_error(
    probabilities: np.ndarray, y_true: np.ndarray, class_index: int, bins: int = 10
) -> float:
    """Average gap between claimed confidence and observed rate, weighted by count."""
    rows = reliability(probabilities, y_true, class_index, bins)
    total = sum(r["count"] for r in rows)
    if not total:
        return 0.0
    return sum(r["count"] / total * abs(r["mean_predicted"] - r["observed_rate"]) for r in rows)
