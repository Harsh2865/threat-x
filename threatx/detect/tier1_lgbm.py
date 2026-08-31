"""Gradient-boosted classifier over the flow feature vector.

LightGBM rather than a neural network, for reasons that are all operational
rather than aesthetic: microsecond inference on CPU, native handling of missing
features (which the capture-mode mask produces constantly), and tree SHAP.

That last one is the deciding factor. The problem statement requires every alert
to carry a supporting evidence feature, and a tree model gives that exactly,
derived from the model rather than written afterwards as prose. A network would
have to be explained by a second, separately unreliable model.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np

from threatx.contracts.alert import Evidence
from threatx.contracts.enums import CaptureMode, Fidelity, ThreatClass
from threatx.detect.base import ALL_MODES, DetectorBase
from threatx.fusion.calibrate import Calibrator

BATCH_SIZE = 512
EVIDENCE_FEATURES = 4


class BundleError(RuntimeError):
    pass


class ModelBundle:
    """A trained model with everything needed to explain and trust it."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        manifest_path = self.path / "MANIFEST.json"
        if not manifest_path.exists():
            raise BundleError(f"no model bundle at {self.path}")
        self.manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.name = self.path.name
        self.classes: list[str] = self.manifest["classes"]
        self.feature_names: list[str] = self.manifest["features"]

        import lightgbm as lgb

        self.booster = lgb.Booster(model_file=str(self.path / "model.txt"))
        calib = self.path / "calibration.json"
        self.calibrator = Calibrator.load(calib) if calib.exists() else Calibrator({})
        baselines = self.path / "baselines.json"
        self.baselines: dict[str, float] = (
            json.loads(baselines.read_text(encoding="utf-8")) if baselines.exists() else {}
        )
        self._explainer = None

    @property
    def registry_root(self) -> str:
        """Hash of the manifest, stamped into ledger blocks.

        This is what ties a verdict to the model that produced it: swap the
        model afterwards and the chain no longer verifies.
        """
        from threatx.util.canonical import canonical_hash

        return canonical_hash(self.manifest)

    def explainer(self):
        if self._explainer is None:
            import shap

            self._explainer = shap.TreeExplainer(self.booster)
        return self._explainer


class Tier1Classifier(DetectorBase):
    name = "tier1_lgbm"
    version = "0.1.0"
    tier = 1
    requires_modes = ALL_MODES
    min_fidelity = Fidelity.FLOW_RECORD

    def __init__(
        self,
        bundle: ModelBundle,
        emit_threshold: float = 0.55,
        degraded_emit_threshold: float | None = None,
    ) -> None:
        self.bundle = bundle
        self.emit_threshold = emit_threshold
        self.degraded_emit_threshold = (
            emit_threshold if degraded_emit_threshold is None else degraded_emit_threshold
        )
        self.withheld_degraded = 0
        self.classes = bundle.classes
        self._benign_index = (
            self.classes.index(ThreatClass.BENIGN.value)
            if ThreatClass.BENIGN.value in self.classes
            else -1
        )

    def vectorise(self, values: dict[str, float], unavailable: set[str]) -> np.ndarray:
        """One row in the model's feature order, with unavailable features NaN."""
        row = np.empty(len(self.bundle.feature_names), dtype=np.float32)
        for i, name in enumerate(self.bundle.feature_names):
            row[i] = np.nan if name in unavailable else values.get(name, np.nan)
        return row

    def predict(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Batched inference. Returns (class indices, calibrated confidences)."""
        if X.ndim == 1:
            X = X.reshape(1, -1)
        outputs = []
        for start in range(0, len(X), BATCH_SIZE):
            outputs.append(self.bundle.booster.predict(X[start : start + BATCH_SIZE]))
        raw = np.vstack(outputs) if outputs else np.empty((0, len(self.classes)))
        calibrated = self.bundle.calibrator.apply(raw, self.classes)
        indices = raw.argmax(axis=1)
        confidences = calibrated[np.arange(len(indices)), indices]
        return indices, confidences

    def should_emit(self, class_index: int, confidence: float, degraded: bool = False) -> bool:
        if class_index == self._benign_index:
            return False
        floor = self.degraded_emit_threshold if degraded else self.emit_threshold
        if confidence < floor:
            if degraded and confidence >= self.emit_threshold:
                self.withheld_degraded += 1
            return False
        return True

    def evidence(self, row: np.ndarray, class_index: int) -> list[Evidence]:
        """Top contributing features for the predicted class, from tree SHAP.

        Baselines are the class-conditional benign medians shipped in the
        bundle. Computing them at alert time would blow the latency budget, and
        a contribution without a baseline is unreadable to anyone who does not
        already know the feature.
        """
        values = self.bundle.explainer().shap_values(row.reshape(1, -1))
        array = np.asarray(values)
        # shap returns (samples, features, classes) for multiclass boosters and
        # (samples, features) for binary ones.
        contributions = array[0, :, class_index] if array.ndim == 3 else array[0]

        order = np.argsort(-np.abs(contributions))[:EVIDENCE_FEATURES]
        total = float(np.abs(contributions[order]).sum()) or 1.0
        out: list[Evidence] = []
        for position in order:
            feature = self.bundle.feature_names[position]
            value = float(row[position])
            if np.isnan(value):
                continue
            out.append(
                Evidence(
                    feature=feature,
                    value=round(value, 6),
                    baseline=self.bundle.baselines.get(feature),
                    unit="",
                    contribution=round(float(contributions[position]) / total, 4),
                    note=_note(feature),
                )
            )
        return out


class Tier1Batcher:
    """Buffers rows so the model is called on a matrix rather than a row.

    Measured on this model: 297 us per single-row call against 16 us per row
    when batched, an 18x difference that dominates everything else in the
    pipeline. The cost of batching is latency, so the buffer also flushes on a
    time bound and not only when it is full -- on a quiet link a row must not
    sit waiting for 511 companions that never arrive.
    """

    def __init__(
        self, classifier: Tier1Classifier, batch_size: int = BATCH_SIZE, max_delay_s: float = 1.0
    ) -> None:
        self.classifier = classifier
        self.batch_size = batch_size
        self.max_delay_ns = int(max_delay_s * 1_000_000_000)
        self._rows: list[np.ndarray] = []
        self._context: list[tuple] = []
        self._first_ns = 0

    def add(self, vector: np.ndarray, context: tuple, now_ns: int) -> list[tuple]:
        if not self._rows:
            self._first_ns = now_ns
        self._rows.append(vector)
        self._context.append(context)
        if len(self._rows) >= self.batch_size or (now_ns - self._first_ns) >= self.max_delay_ns:
            return self.flush()
        return []

    def flush(self) -> list[tuple]:
        """Score whatever is buffered. Returns (context, class index, confidence)."""
        if not self._rows:
            return []
        matrix = np.vstack(self._rows)
        indices, confidences = self.classifier.predict(matrix)
        out = [
            (ctx, int(idx), float(conf), matrix[i])
            for i, (ctx, idx, conf) in enumerate(
                zip(self._context, indices, confidences, strict=True)
            )
        ]
        self._rows.clear()
        self._context.clear()
        self._first_ns = 0
        return out

    @property
    def pending(self) -> int:
        return len(self._rows)


def _note(feature: str) -> str:
    from threatx.contracts.features import REGISTRY

    if feature in REGISTRY:
        return REGISTRY.get(feature).description
    return ""


def load_bundle(path: str | Path | None) -> ModelBundle | None:
    """Load a bundle if one is present.

    Returns None rather than raising when there is no model: the rule tier is a
    complete detector on its own, and a missing model must degrade the system,
    not stop it.
    """
    if path is None:
        return None
    p = Path(path)
    if not p.exists():
        return None
    return ModelBundle(p)


def latest_bundle(models_dir: str | Path = "models") -> Path | None:
    directory = Path(models_dir)
    if not directory.exists():
        return None
    candidates = [d for d in directory.iterdir() if (d / "MANIFEST.json").exists()]
    return max(candidates, key=lambda d: d.stat().st_mtime) if candidates else None


def mode_ceiling(class_name: str, mode: CaptureMode) -> float:
    """Confidence ceiling for a class under a degraded capture mode.

    Measured properly in the evaluation sweep; these are the starting values
    from the design. The point is that a vantage which cannot see the reverse
    direction is not allowed to report the confidence of one that can.
    """
    if mode is CaptureMode.BIDIRECTIONAL:
        return 1.0
    ceilings = {
        "data_exfiltration": 0.70,
        "encrypted_c2": 0.78,
        "dga_domain": 0.85,
        "dns_tunneling": 0.85,
        "c2_beaconing": 0.93,
    }
    return ceilings.get(class_name, 0.95)
