"""Trains the Tier-1 classifier and writes a model bundle.

A bundle is self-describing on purpose. It carries the model, the calibration
curves, the benign baselines the evidence panel needs, the exact feature order,
and a manifest recording what it was trained on and how it scored. The manifest
hash is what the ledger anchors, so a verdict stays tied to the model that
produced it.
"""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from eval.dataset import Dataset, Split, grouped_split, leakage_report
from threatx import FEATURE_EXTRACTOR_VERSION
from threatx.contracts.enums import ThreatClass
from threatx.fusion.calibrate import Calibrator, expected_calibration_error

PARAMS = {
    "objective": "multiclass",
    "boosting_type": "gbdt",
    "num_leaves": 63,
    "learning_rate": 0.05,
    "min_data_in_leaf": 20,
    "feature_fraction": 0.8,
    "bagging_fraction": 0.8,
    "bagging_freq": 1,
    "verbose": -1,
    "num_threads": 0,
}
NUM_ROUNDS = 600
EARLY_STOPPING = 50


def balanced_weights(y: np.ndarray, n_classes: int) -> np.ndarray:
    """Weight each class inversely to its frequency.

    Row capping already stops one class from swamping the set; this handles the
    remaining tilt, so a class with 200 examples is not simply outvoted by one
    with 20,000.
    """
    counts = np.bincount(y, minlength=n_classes).astype(np.float64)
    counts[counts == 0] = 1.0
    weights = len(y) / (n_classes * counts)
    return weights[y]


def _git_sha() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5
        )
        return out.stdout.strip() or "nogit"
    except Exception:
        return "nogit"


def benign_baselines(dataset: Dataset, index: np.ndarray) -> dict[str, float]:
    """Median of each feature over benign rows.

    This is what makes evidence readable: "0.061 against a benign median of
    0.94" explains itself to someone who has never heard of the feature.
    """
    if ThreatClass.BENIGN.value not in dataset.classes:
        return {}
    benign = dataset.y[index] == dataset.classes.index(ThreatClass.BENIGN.value)
    rows = dataset.X[index][benign]
    if not len(rows):
        return {}
    with np.errstate(all="ignore"):
        medians = np.nanmedian(np.where(dataset.mask[index][benign], rows, np.nan), axis=0)
    return {
        name: float(value)
        for name, value in zip(dataset.feature_names, medians, strict=True)
        if np.isfinite(value)
    }


def train(
    dataset: Dataset,
    split: Split | None = None,
    out_dir: str | Path = "models",
    *,
    num_rounds: int = NUM_ROUNDS,
    params: dict | None = None,
) -> tuple[Path, dict]:
    import lightgbm as lgb

    split = split or grouped_split(dataset)
    X = dataset.masked_X()
    settings = {**PARAMS, **(params or {}), "num_class": len(dataset.classes)}

    train_set = lgb.Dataset(
        X[split.train],
        label=dataset.y[split.train],
        weight=balanced_weights(dataset.y[split.train], len(dataset.classes)),
        feature_name=dataset.feature_names,
        free_raw_data=False,
    )
    valid_set = lgb.Dataset(
        X[split.val],
        label=dataset.y[split.val],
        reference=train_set,
        free_raw_data=False,
    )

    callbacks = [lgb.early_stopping(EARLY_STOPPING, verbose=False)] if len(split.val) else []
    booster = lgb.train(
        settings,
        train_set,
        num_boost_round=num_rounds,
        valid_sets=[valid_set] if len(split.val) else None,
        callbacks=callbacks,
    )

    # Calibration is fitted on the validation split, never on training data:
    # a model's scores on rows it has memorised say nothing about its scores in
    # the field.
    calibrator = Calibrator({})
    ece: dict[str, float] = {}
    if len(split.val):
        val_probs = booster.predict(X[split.val])
        calibrator = Calibrator.fit(val_probs, dataset.y[split.val], dataset.classes)
        calibrated = calibrator.apply(val_probs, dataset.classes)
        for i, name in enumerate(dataset.classes):
            if calibrator.calibrated(name):
                ece[name] = round(
                    expected_calibration_error(calibrated, dataset.y[split.val], i), 4
                )

    train_counts = np.bincount(dataset.y[split.train], minlength=len(dataset.classes))
    under_supported = {
        name: int(train_counts[i])
        for i, name in enumerate(dataset.classes)
        if 0 <= train_counts[i] < settings["min_data_in_leaf"]
    }

    stamp = datetime.now(UTC).strftime("%Y-%m-%d")
    bundle = Path(out_dir) / f"lgbm_{stamp}_{_git_sha()}"
    # Two runs on one commit collide, and the second silently overwrites the
    # first -- which is exactly when it matters, because training twice without
    # committing in between is what trying a change looks like. Suffix rather
    # than clobber.
    if bundle.exists():
        n = 2
        while (candidate := Path(out_dir) / f"{bundle.name}_{n}").exists():
            n += 1
        bundle = candidate
    bundle.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(bundle / "model.txt"))
    calibrator.save(bundle / "calibration.json")
    (bundle / "baselines.json").write_text(
        json.dumps(benign_baselines(dataset, split.train), indent=2), encoding="utf-8"
    )

    manifest = {
        "created_at": datetime.now(UTC).isoformat(),
        "git_sha": _git_sha(),
        "feature_extractor_version": FEATURE_EXTRACTOR_VERSION,
        "classes": dataset.classes,
        "features": dataset.feature_names,
        "params": settings,
        "best_iteration": booster.best_iteration or num_rounds,
        "rows": {"total": len(dataset), **split.sizes()},
        "class_counts": dataset.counts(),
        # A class with fewer training rows than min_data_in_leaf can never form
        # a pure leaf, so its scores are an artefact of the data volume rather
        # than a measurement of the model. Recorded so nobody quotes them.
        "under_supported_classes": under_supported,
        "leakage_check": leakage_report(dataset, split),
        "calibration": {
            "method": calibrator.method,
            "calibrated_classes": sorted(calibrator.curves),
            "expected_calibration_error": ece,
        },
    }
    (bundle / "MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return bundle, manifest
