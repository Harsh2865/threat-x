"""Dataset construction, splitting, calibration and the Tier-1 classifier."""

from __future__ import annotations

import numpy as np
import pytest

from eval.dataset import Dataset, Split, grouped_split, leakage_report
from eval.evaluate import evaluate
from eval.train import balanced_weights, benign_baselines, train
from threatx.detect.tier1_lgbm import ModelBundle, Tier1Classifier, latest_bundle, load_bundle
from threatx.fusion.calibrate import (
    Calibrator,
    IsotonicCurve,
    expected_calibration_error,
    reliability,
)

CLASSES = ["benign", "c2_beaconing", "data_exfiltration", "recon_vertical_scan"]
FEATURES = ["f_rate", "f_volume", "f_ports", "f_ratio"]


def toy_dataset(rows_per_class: int = 120, hosts_per_class: int = 4, seed: int = 3) -> Dataset:
    """A small separable dataset with several hosts per class.

    Several hosts matter: with one host per class a grouped split cannot put the
    class in more than one bucket.
    """
    rng = np.random.default_rng(seed)
    X, y, groups, times, sources = [], [], [], [], []
    centres = {0: (1, 1, 1, 1), 1: (5, 1, 1, 2), 2: (1, 9, 1, 3), 3: (1, 1, 9, 1)}
    for cls in range(len(CLASSES)):
        for host in range(hosts_per_class):
            name = f"10.0.{cls}.{host}"
            for i in range(rows_per_class // hosts_per_class):
                X.append(np.array(centres[cls], dtype=np.float32) + rng.normal(0, 0.25, 4))
                y.append(cls)
                groups.append(name)
                sources.append(name)
                times.append(float(i))
    X = np.asarray(X, dtype=np.float32)
    return Dataset(
        X=X,
        y=np.asarray(y, dtype=np.int32),
        mask=np.ones_like(X, dtype=bool),
        groups=np.asarray(groups),
        times=np.asarray(times),
        partial=np.zeros(len(y), dtype=bool),
        feature_names=list(FEATURES),
        classes=list(CLASSES),
        sources=np.asarray(sources),
    )


# -- splitting --------------------------------------------------------------


def test_no_host_appears_on_both_sides():
    """The leak the whole grouping exists to prevent."""
    ds = toy_dataset()
    split = grouped_split(ds)
    report = leakage_report(ds, split)
    assert report["group_overlap_train_test"] == []
    assert report["group_overlap_train_val"] == []
    assert report["shared_hosts_train_test"] == []


def test_every_class_reaches_every_split():
    """A class missing from test cannot be measured at all, and a class missing
    from training cannot be learned."""
    ds = toy_dataset()
    split = grouped_split(ds)
    for name, index in (("train", split.train), ("val", split.val), ("test", split.test)):
        present = set(np.unique(ds.y[index]))
        assert present == set(range(len(CLASSES))), f"{name} is missing classes"


def test_training_gets_the_largest_group_of_each_class():
    """A class with fewer training rows than min_data_in_leaf can never form a
    leaf, which reads as a model failure and is really a split failure."""
    ds = toy_dataset()
    split = grouped_split(ds)
    for cls in range(len(CLASSES)):
        counts = [int((ds.y[i] == cls).sum()) for i in (split.train, split.val, split.test)]
        assert counts[0] == max(counts), f"class {cls} has more rows outside training"


def test_split_is_reproducible():
    ds = toy_dataset()
    a, b = grouped_split(ds), grouped_split(ds)
    assert np.array_equal(a.train, b.train)
    assert np.array_equal(a.test, b.test)


def test_too_few_groups_is_an_error():
    ds = toy_dataset(hosts_per_class=1)
    ds.groups = np.full(len(ds.y), "one-host")
    with pytest.raises(ValueError, match="grouped split needs more"):
        grouped_split(ds)


def test_unavailable_features_become_nan_not_zero():
    """A measured zero and an unobservable value are different things."""
    ds = toy_dataset()
    ds.mask[:, 3] = False
    masked = ds.masked_X()
    assert np.isnan(masked[:, 3]).all()
    assert not np.isnan(masked[:, 0]).any()


def test_balanced_weights_lift_the_rare_class():
    y = np.array([0] * 900 + [1] * 100)
    w = balanced_weights(y, 2)
    assert w[y == 1].mean() > w[y == 0].mean() * 5


def test_benign_baselines_come_from_benign_rows_only():
    ds = toy_dataset()
    split = grouped_split(ds)
    baselines = benign_baselines(ds, split.train)
    assert set(baselines) <= set(FEATURES)
    # Class 0 is centred at 1 on every feature.
    assert abs(baselines["f_volume"] - 1.0) < 0.5


# -- calibration ------------------------------------------------------------


def test_isotonic_curve_round_trips():
    curve = IsotonicCurve(x=[0.0, 0.5, 1.0], y=[0.0, 0.4, 1.0])
    assert IsotonicCurve.from_dict(curve.to_dict()).y == curve.y
    assert curve.apply(np.array([0.25]))[0] == pytest.approx(0.2)


def test_calibration_corrects_an_overconfident_model():
    """A model that says 0.9 and is right 60% of the time makes the schema's
    confidence field meaningless."""
    rng = np.random.default_rng(5)
    truth = rng.random(4000) < 0.4
    # Scores pushed towards 1 regardless of outcome: overconfident by design.
    scores = np.where(truth, rng.uniform(0.7, 1.0, 4000), rng.uniform(0.5, 0.95, 4000))
    probs = np.column_stack([1 - scores, scores])

    before = expected_calibration_error(probs, truth.astype(int), 1)
    calibrator = Calibrator.fit(probs, truth.astype(int), ["neg", "pos"])
    after = expected_calibration_error(
        calibrator.apply(probs, ["neg", "pos"]), truth.astype(int), 1
    )
    assert after < before / 2
    assert after < 0.05


def test_a_class_with_too_few_examples_is_left_uncalibrated():
    """Inventing a curve from three points is worse than saying it is raw."""
    probs = np.column_stack([np.linspace(0, 1, 200), np.linspace(1, 0, 200)])
    y = np.zeros(200, dtype=int)
    y[:3] = 1
    calibrator = Calibrator.fit(probs, y, ["a", "b"])
    assert not calibrator.calibrated("b")
    unchanged = calibrator.apply(probs, ["a", "b"])
    assert np.allclose(unchanged[:, 1], probs[:, 1])


def test_calibrator_persists_without_pickle(tmp_path):
    """A pickle is arbitrary code execution on load; not something to hand an
    enclave."""
    probs = np.column_stack([np.linspace(0, 1, 400), np.linspace(1, 0, 400)])
    y = (np.linspace(1, 0, 400) > 0.5).astype(int)
    calibrator = Calibrator.fit(probs, y, ["a", "b"])
    path = calibrator.save(tmp_path / "calibration.json")
    assert "pickle" not in path.read_text(encoding="utf-8")
    loaded = Calibrator.load(path)
    assert np.allclose(loaded.apply(probs, ["a", "b"]), calibrator.apply(probs, ["a", "b"]))


def test_reliability_bins_report_observed_against_predicted():
    probs = np.column_stack([np.zeros(100), np.linspace(0, 1, 100)])
    y = (np.linspace(0, 1, 100) > 0.5).astype(int)
    rows = reliability(probs, y, 1, bins=5)
    assert rows
    assert all({"mean_predicted", "observed_rate", "count"} <= set(r) for r in rows)


# -- training and inference -------------------------------------------------


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    ds = toy_dataset(rows_per_class=400, hosts_per_class=5)
    split = grouped_split(ds)
    path, manifest = train(ds, split, out_dir=tmp_path_factory.mktemp("models"), num_rounds=60)
    return ds, split, ModelBundle(path), manifest


def test_bundle_is_self_describing(trained):
    _ds, _split, bundle, manifest = trained
    assert bundle.classes == CLASSES
    assert bundle.feature_names == FEATURES
    assert manifest["leakage_check"]["shared_hosts_train_test"] == []
    assert "under_supported_classes" in manifest
    assert bundle.baselines


def test_registry_root_changes_when_the_model_does(trained):
    """The ledger anchors this, so a silent model swap has to break it."""
    _ds, _split, bundle, _m = trained
    before = bundle.registry_root
    assert len(before) == 64
    bundle.manifest["params"]["learning_rate"] = 0.99
    assert bundle.registry_root != before


def test_model_separates_the_classes(trained):
    ds, split, bundle, _m = trained
    report = evaluate(bundle, ds, split.test)
    assert report.macro_f1 > 0.9
    assert all(m.pr_auc > 0.9 for m in report.per_class if m.support)


def test_vectorise_follows_the_bundle_feature_order(trained):
    _ds, _split, bundle, _m = trained
    clf = Tier1Classifier(bundle)
    row = clf.vectorise({"f_ports": 9.0, "f_rate": 1.0}, unavailable={"f_volume"})
    assert row[FEATURES.index("f_ports")] == 9.0
    assert np.isnan(row[FEATURES.index("f_volume")]), "unavailable must be NaN"
    assert np.isnan(row[FEATURES.index("f_ratio")]), "absent must be NaN"


def test_prediction_is_batched_and_shaped(trained):
    ds, split, bundle, _m = trained
    clf = Tier1Classifier(bundle)
    indices, confidences = clf.predict(ds.masked_X()[split.test])
    assert len(indices) == len(split.test)
    assert ((confidences >= 0) & (confidences <= 1)).all()


def test_benign_predictions_never_emit_an_alert(trained):
    _ds, _split, bundle, _m = trained
    clf = Tier1Classifier(bundle)
    assert not clf.should_emit(CLASSES.index("benign"), 0.99)
    assert clf.should_emit(CLASSES.index("c2_beaconing"), 0.99)
    assert not clf.should_emit(CLASSES.index("c2_beaconing"), 0.1)


def test_evidence_names_real_features_with_baselines(trained):
    """The brief requires a supporting evidence feature on every alert, and it
    has to come from the model rather than be written afterwards."""
    ds, split, bundle, _m = trained
    clf = Tier1Classifier(bundle)
    row = ds.masked_X()[split.test][0]
    predicted, _ = clf.predict(row)
    evidence = clf.evidence(row, int(predicted[0]))
    assert evidence
    assert len(evidence) <= 4
    assert all(e.feature in FEATURES for e in evidence)
    assert all(-1.0 <= e.contribution <= 1.0 for e in evidence)
    assert any(e.baseline is not None for e in evidence)


def test_evidence_is_ordered_by_contribution(trained):
    ds, split, bundle, _m = trained
    clf = Tier1Classifier(bundle)
    row = ds.masked_X()[split.test][0]
    predicted, _ = clf.predict(row)
    evidence = clf.evidence(row, int(predicted[0]))
    magnitudes = [abs(e.contribution) for e in evidence]
    assert magnitudes == sorted(magnitudes, reverse=True)


def test_a_missing_model_degrades_rather_than_stops(tmp_path):
    """The rule tier is a complete detector on its own; a missing bundle must
    not take the system down with it."""
    assert load_bundle(None) is None
    assert load_bundle(tmp_path / "nope") is None
    assert latest_bundle(tmp_path) is None


def test_evaluate_counts_false_positives_per_hour(trained):
    """The first number an operator asks for."""
    ds, split, bundle, _m = trained
    report = evaluate(bundle, ds, split.test, capture_hours=0.5)
    assert report.false_positives_per_hour is not None
    assert report.benign_hours == 0.5


def test_split_sizes_add_up():
    ds = toy_dataset()
    split = grouped_split(ds)
    assert sum(split.sizes().values()) == len(ds)
    assert isinstance(split, Split)
