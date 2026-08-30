"""Metrics that say something an operator would act on.

Accuracy is not among them. On a set that is mostly benign, a model that never
alerts scores 97% and is useless. What matters is per-class precision and recall,
PR-AUC rather than ROC-AUC because the classes are wildly imbalanced, and the
false-positive rate on traffic with no attacks in it at all.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from eval.dataset import Dataset
from threatx.contracts.enums import ThreatClass
from threatx.detect.tier1_lgbm import ModelBundle, Tier1Classifier
from threatx.fusion.calibrate import expected_calibration_error, reliability


@dataclass
class ClassMetrics:
    name: str
    support: int
    precision: float
    recall: float
    f1: float
    pr_auc: float

    def to_dict(self) -> dict:
        return {
            "support": self.support,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "pr_auc": round(self.pr_auc, 4),
        }


@dataclass
class Report:
    per_class: list[ClassMetrics] = field(default_factory=list)
    macro_f1: float = 0.0
    weighted_f1: float = 0.0
    confusion: list[list[int]] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)
    ece: dict[str, float] = field(default_factory=dict)
    reliability: dict[str, list[dict]] = field(default_factory=dict)
    false_positives_per_hour: float | None = None
    benign_hours: float | None = None

    def to_dict(self) -> dict:
        return {
            "macro_f1": round(self.macro_f1, 4),
            "weighted_f1": round(self.weighted_f1, 4),
            "per_class": {m.name: m.to_dict() for m in self.per_class},
            "classes": self.classes,
            "confusion": self.confusion,
            "expected_calibration_error": self.ece,
            "false_positives_per_hour": self.false_positives_per_hour,
            "benign_hours": self.benign_hours,
        }

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = self.to_dict()
        payload["reliability"] = self.reliability
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return p


def _pr_auc(scores: np.ndarray, positive: np.ndarray) -> float:
    """Average precision. Reported instead of ROC-AUC, which flatters a model
    on imbalanced data by rewarding it for the negatives it gets right."""
    if positive.sum() == 0:
        return 0.0
    order = np.argsort(-scores)
    hits = positive[order]
    cumulative = np.cumsum(hits)
    precision = cumulative / np.arange(1, len(hits) + 1)
    return float((precision * hits).sum() / positive.sum())


def evaluate(
    bundle: ModelBundle, dataset: Dataset, index: np.ndarray, *, capture_hours: float | None = None
) -> Report:
    classifier = Tier1Classifier(bundle)
    X = dataset.masked_X()[index]
    y = dataset.y[index]

    raw = bundle.booster.predict(X)
    calibrated = bundle.calibrator.apply(raw, dataset.classes)
    predicted = raw.argmax(axis=1)

    report = Report(classes=dataset.classes)
    n = len(dataset.classes)
    confusion = np.zeros((n, n), dtype=int)
    for actual, guess in zip(y, predicted, strict=True):
        confusion[actual][guess] += 1
    report.confusion = confusion.tolist()

    f1s: list[float] = []
    weights: list[int] = []
    for i, name in enumerate(dataset.classes):
        tp = int(confusion[i][i])
        fp = int(confusion[:, i].sum() - tp)
        fn = int(confusion[i, :].sum() - tp)
        support = int(confusion[i, :].sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        report.per_class.append(
            ClassMetrics(
                name=name,
                support=support,
                precision=precision,
                recall=recall,
                f1=f1,
                pr_auc=_pr_auc(raw[:, i], (y == i).astype(np.float64)),
            )
        )
        if support:
            f1s.append(f1)
            weights.append(support)
        if bundle.calibrator.calibrated(name):
            report.ece[name] = round(expected_calibration_error(calibrated, y, i), 4)
            report.reliability[name] = reliability(calibrated, y, i)

    report.macro_f1 = float(np.mean(f1s)) if f1s else 0.0
    report.weighted_f1 = float(np.average(f1s, weights=weights)) if f1s and sum(weights) else 0.0

    if capture_hours:
        benign_index = (
            dataset.classes.index(ThreatClass.BENIGN.value)
            if ThreatClass.BENIGN.value in dataset.classes
            else -1
        )
        truly_benign = y == benign_index
        emitted = 0
        for row_index in np.flatnonzero(truly_benign):
            guess = int(predicted[row_index])
            confidence = float(calibrated[row_index, guess])
            if classifier.should_emit(guess, confidence):
                emitted += 1
        report.false_positives_per_hour = round(emitted / capture_hours, 2)
        report.benign_hours = round(capture_hours, 3)

    return report


def ablate(
    dataset: Dataset, split, groups: dict[str, list[str]], **train_kwargs
) -> dict[str, float]:
    """Retrain with each feature group removed and report the drop in macro F1.

    This is what shows a feature earns its place rather than merely appearing in
    a list.
    """
    from eval.train import train

    baseline_bundle, _ = train(dataset, split, **train_kwargs)
    baseline = evaluate(ModelBundle(baseline_bundle), dataset, split.test).macro_f1

    results: dict[str, float] = {"__baseline__": round(baseline, 4)}
    for group, prefixes in groups.items():
        keep = [
            i
            for i, name in enumerate(dataset.feature_names)
            if not any(name.startswith(p) for p in prefixes)
        ]
        reduced = Dataset(
            X=dataset.X[:, keep],
            y=dataset.y,
            mask=dataset.mask[:, keep],
            groups=dataset.groups,
            times=dataset.times,
            partial=dataset.partial,
            feature_names=[dataset.feature_names[i] for i in keep],
            classes=dataset.classes,
            sources=dataset.sources,
        )
        bundle_path, _ = train(reduced, split, **train_kwargs)
        score = evaluate(ModelBundle(bundle_path), reduced, split.test).macro_f1
        results[group] = round(score - baseline, 4)
    return results


FEATURE_GROUPS = {
    "timing": ["iat_", "burstiness_", "splt_iat_"],
    "size": ["len_", "bytes_per_pkt", "small_pkt", "mtu_pkt", "splt_len_"],
    "cardinality": ["src_distinct", "src_flows", "src_one_packet", "src_unanswered"],
    "tcp_flags": ["syn_", "fin_", "rst_", "psh_", "ack_", "init_win"],
    "dns": ["dns_"],
    "tls": ["tls_"],
    "baseline": ["src_egress_zscore", "src_bytes"],
}
