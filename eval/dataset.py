"""Builds labelled feature matrices and splits them honestly.

Two decisions here matter more than anything in the model.

Splitting. Flows from a single attack burst are not independent samples. Split
them at random and the same burst lands in train and test, the model memorises
that burst, and the reported F1 is fiction.

Groups are therefore keyed on the host, not on the episode. Keying on episode
looks right and is not: a host that both browses the web and runs a beacon has
its benign rows in one group and its attack rows in another, so the host itself
straddles the split and the model can learn it. Everything one host did moves
together.

Groups are then assigned so every class appears in every split. Ordering groups
by time instead sounds more principled and is worse here: background hosts all
start at t=0, so they all sort into training and the test set ends up with
almost no benign rows to measure precision against. Time ordering and host
grouping cannot both hold when hosts are active for the whole capture, so the
time overlap that remains is measured and reported rather than claimed away.

Balance. A spoofed flood is one flow per source, so a single 60-second flood
contributes more rows than every other class combined. Left alone, the model
learns to predict "flood" and scores well doing it. Rows are capped per class,
and the cap is recorded in the manifest so the number is not a secret.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from eval.vantage import VantageFilter
from synth.manifest import Manifest
from threatx.config import Config
from threatx.contracts.enums import CaptureMode, ThreatClass
from threatx.features.extractor import FeatureExtractor
from threatx.ingest.pcap_replay import PcapReplaySource
from threatx.pipeline import Pipeline

NS = 1_000_000_000


@dataclass
class Dataset:
    X: np.ndarray
    y: np.ndarray
    mask: np.ndarray  # True where the feature was actually computable
    groups: np.ndarray  # episode id, or the host for benign rows
    times: np.ndarray  # capture-relative seconds
    partial: np.ndarray  # window only partly overlapping its episode
    feature_names: list[str]
    classes: list[str]
    sources: np.ndarray = field(default_factory=lambda: np.array([]))

    def __len__(self) -> int:
        return len(self.y)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for idx, name in enumerate(self.classes):
            n = int((self.y == idx).sum())
            if n:
                out[name] = n
        return out

    def masked_X(self) -> np.ndarray:
        """Unavailable features as NaN rather than zero.

        LightGBM handles missing values natively and learns a default direction
        for them, which is exactly right here: "this capture mode cannot see the
        reverse direction" is genuinely missing information, and encoding it as
        0.0 would teach the model that an unobservable ratio equals a measured
        ratio of zero.
        """
        X = self.X.astype(np.float32, copy=True)
        X[~self.mask] = np.nan
        return X

    def subset(self, index: np.ndarray) -> Dataset:
        return Dataset(
            X=self.X[index],
            y=self.y[index],
            mask=self.mask[index],
            groups=self.groups[index],
            times=self.times[index],
            partial=self.partial[index],
            feature_names=self.feature_names,
            classes=self.classes,
            sources=self.sources[index] if len(self.sources) else self.sources,
        )


def extract_rows(
    pcap: str | Path,
    manifest: Manifest,
    config: Config,
    capture_mode: CaptureMode | None = None,
) -> tuple[
    list[list[float]], list[list[bool]], list[str], list[float], list[str], list[bool], list[str]
]:
    """Replay one capture and label every flow record it produces."""
    if capture_mode is not None and capture_mode is not config.capture.mode:
        # Both halves are needed. The filter decides which packets arrive; the
        # mode on the config is what the flow table stamps onto each record and
        # therefore what the availability mask keys on. Wrapping the source
        # alone would drop the packets and still label every feature available,
        # which is the opposite of the point.
        config = config.model_copy(deep=True)
        config.capture.mode = capture_mode
    extractor = FeatureExtractor(config)
    columns = extractor.column_names()

    rows: list[list[float]] = []
    masks: list[list[bool]] = []
    labels: list[str] = []
    times: list[float] = []
    groups: list[str] = []
    partials: list[bool] = []
    sources: list[str] = []

    class _Adapter:
        def observe(self, obs):
            extractor.observe(obs)
            return []

    source = PcapReplaySource(path=pcap, pace=False, fidelity=config.capture.fidelity)
    if capture_mode is not None and capture_mode is not CaptureMode.BIDIRECTIONAL:
        source = VantageFilter(source, capture_mode, config.capture_networks())
    with Pipeline(config, source, install_guards=False, extractor=_Adapter()) as pipe:
        for rec in pipe.records():
            row = extractor.on_flow(rec)
            start_s = rec.first_seen_ns / NS
            end_s = row.ts_ns / NS
            family, episode, partial = manifest.label(
                row.src_ip, row.dst_ip, row.dst_port, start_s, end_s
            )
            if episode is None:
                # The victim side of a spoofed flood is keyed on the destination.
                family2, episode2, partial2 = manifest.label(
                    row.dst_ip, row.src_ip, None, start_s, end_s
                )
                if episode2:
                    family, episode, partial = family2, episode2, partial2

            rows.append([row.values.get(c, 0.0) for c in columns])
            masks.append([c not in row.unavailable for c in columns])
            labels.append(family.value)
            times.append(end_s)
            # Grouped on the host, not the episode: everything one host did has
            # to move together or the host straddles the split.
            groups.append(row.src_ip)
            partials.append(partial)
            sources.append(row.src_ip)

    return rows, masks, labels, times, groups, partials, sources


def build(
    captures: Iterable[tuple[str | Path, str | Path]],
    config: Config,
    *,
    cap_per_class: int | None = 20_000,
    drop_partial: bool = True,
    seed: int = 17,
    vantages: tuple[CaptureMode, ...] = (
        CaptureMode.BIDIRECTIONAL,
        CaptureMode.EGRESS_ONLY,
        CaptureMode.INGRESS_ONLY,
    ),
) -> Dataset:
    """Build one dataset from (pcap, manifest) pairs."""
    extractor = FeatureExtractor(config)
    columns = extractor.column_names()

    all_rows: list[list[float]] = []
    all_masks: list[list[bool]] = []
    all_labels: list[str] = []
    all_times: list[float] = []
    all_groups: list[str] = []
    all_partial: list[bool] = []
    all_sources: list[str] = []
    offset = 0.0

    for pcap, manifest_path in captures:
        manifest = Manifest.read(manifest_path)
        # Each capture is extracted once per vantage. Trained on bidirectional
        # rows alone, the model never sees a feature marked unavailable, so
        # LightGBM's default branch for a missing value is whatever the fitting
        # happened to leave there. Deployed behind a one-way tap it then routes
        # confidently on inputs it has no basis for: measured on demo_full under
        # ingress_only, 159 false ddos_slow_http at 0.95 and 75 false dga_domain
        # at 1.00, indistinguishable by score from the true ones. Showing it the
        # degraded rows is what makes the missingness informative rather than
        # arbitrary.
        for vantage in vantages:
            rows, masks, labels, times, groups, partials, sources = extract_rows(
                pcap, manifest, config, vantage
            )
            all_rows.extend(rows)
            all_masks.extend(masks)
            all_labels.extend(labels)
            # Captures are laid end to end on one timeline so a time-ordered
            # split cannot accidentally interleave them.
            all_times.extend(t + offset for t in times)
            # Deliberately not prefixed with the capture or the vantage: the
            # same host address is the same simulated identity everywhere, and
            # letting it appear on both sides of the split would be the leak
            # this grouping exists to stop. The three vantage views of one host
            # must move together for the same reason.
            all_groups.extend(groups)
            all_partial.extend(partials)
            all_sources.extend(sources)
        offset += manifest.duration_s + 1.0

    classes = sorted(set(all_labels) | {ThreatClass.BENIGN.value})
    class_index = {name: i for i, name in enumerate(classes)}

    X = np.asarray(all_rows, dtype=np.float32)
    y = np.asarray([class_index[label] for label in all_labels], dtype=np.int32)
    mask = np.asarray(all_masks, dtype=bool)
    groups = np.asarray(all_groups)
    times = np.asarray(all_times, dtype=np.float64)
    partial = np.asarray(all_partial, dtype=bool)
    sources = np.asarray(all_sources)

    keep = np.ones(len(y), dtype=bool)
    if drop_partial:
        # A window that only half-overlaps its episode is a boundary artefact,
        # not a mislabelled sample. Excluding it from training is honest;
        # scoring against it would not be.
        keep &= ~partial
    if cap_per_class:
        rng = np.random.default_rng(seed)
        capped = np.zeros(len(y), dtype=bool)
        for idx in range(len(classes)):
            members = np.flatnonzero((y == idx) & keep)
            if len(members) > cap_per_class:
                members = rng.choice(members, size=cap_per_class, replace=False)
            capped[members] = True
        keep &= capped

    index = np.flatnonzero(keep)
    return Dataset(
        X=X[index],
        y=y[index],
        mask=mask[index],
        groups=groups[index],
        times=times[index],
        partial=partial[index],
        feature_names=columns,
        classes=classes,
        sources=sources[index],
    )


@dataclass
class Split:
    train: np.ndarray
    val: np.ndarray
    test: np.ndarray

    def sizes(self) -> dict[str, int]:
        return {"train": len(self.train), "val": len(self.val), "test": len(self.test)}


def grouped_split(
    dataset: Dataset, train_frac: float = 0.7, val_frac: float = 0.1, seed: int = 17
) -> Split:
    """Assign whole groups to splits, keeping every class represented.

    Whole hosts move together, so no host is ever on both sides. Within that
    constraint groups are placed to balance the rarest class each one carries,
    because a test set missing a class cannot measure that class at all.
    """
    n_classes = len(dataset.classes)
    members = {
        group: np.flatnonzero(dataset.groups == group) for group in np.unique(dataset.groups)
    }
    if len(members) < 3:
        raise ValueError(f"only {len(members)} groups; a grouped split needs more")

    global_counts = np.bincount(dataset.y, minlength=n_classes)
    rank = {int(c): i for i, c in enumerate(np.argsort(global_counts))}

    fractions = np.array([train_frac, val_frac, max(0.0, 1.0 - train_frac - val_frac)])
    targets = np.outer(fractions, global_counts)
    current = np.zeros((3, n_classes))
    assign: dict[str, int] = {}

    rng = np.random.default_rng(seed)

    # Most attack classes are carried by only a handful of hosts: one attacker
    # per family per capture. A greedy alone will happily put all three in the
    # same split and leave the class unmeasurable, so each class reserves one
    # group per split first. Largest group to training: a class with fewer rows
    # there than min_data_in_leaf can never form a leaf and is simply unlearnable,
    # which looks like a model failure and is really a split failure.
    class_groups: dict[int, list[str]] = {}
    for group, index in members.items():
        for cls in np.unique(dataset.y[index]):
            class_groups.setdefault(int(cls), []).append(group)
    for cls in sorted(class_groups, key=lambda c: rank[c]):
        available = sorted(class_groups[cls], key=lambda g: -len(members[g]))
        for bucket in (0, 2, 1):
            spare = next((g for g in available if g not in assign), None)
            if spare is None:
                break
            assign[spare] = bucket
            current[bucket] += np.bincount(dataset.y[members[spare]], minlength=n_classes)

    for group in sorted(members, key=lambda g: (-len(members[g]), g)):
        if group in assign:
            continue
        counts = np.bincount(dataset.y[members[group]], minlength=n_classes)
        present = np.flatnonzero(counts)
        # Placement is balanced on the rarest class the group carries, since
        # that is the one most likely to vanish from a split entirely.
        key = int(min(present, key=lambda c: rank[int(c)])) if len(present) else 0
        deficit = targets[:, key] - current[:, key]
        # Ties broken randomly but deterministically, so a run reproduces
        # without every large group landing in the same split.
        best = int(np.argmax(deficit + rng.random(3) * 1e-6))
        assign[group] = best
        current[best] += counts

    buckets = np.array([assign[g] for g in dataset.groups])
    return Split(
        train=np.flatnonzero(buckets == 0),
        val=np.flatnonzero(buckets == 1),
        test=np.flatnonzero(buckets == 2),
    )


def leakage_report(dataset: Dataset, split: Split) -> dict:
    """Prove the split did what it claims. Run this, do not assume it."""
    train_groups = set(dataset.groups[split.train])
    val_groups = set(dataset.groups[split.val])
    test_groups = set(dataset.groups[split.test])
    train_hosts = set(dataset.sources[split.train]) if len(dataset.sources) else set()
    test_hosts = set(dataset.sources[split.test]) if len(dataset.sources) else set()
    train_end = float(dataset.times[split.train].max()) if len(split.train) else 0.0
    test_start = float(dataset.times[split.test].min()) if len(split.test) else 0.0
    return {
        "group_overlap_train_test": sorted(train_groups & test_groups),
        "group_overlap_train_val": sorted(train_groups & val_groups),
        "shared_hosts_train_test": sorted(train_hosts & test_hosts),
        "train_ends_s": train_end,
        "test_starts_s": test_start,
        # Grouping by host cannot also guarantee a clean time boundary, because
        # a host active throughout the capture belongs to exactly one split.
        # Reported rather than hidden.
        "train_test_time_overlap_s": round(max(0.0, train_end - test_start), 1),
    }


def save_manifest(path: str | Path, dataset: Dataset, split: Split, extra: dict) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps(
            {
                "rows": len(dataset),
                "features": len(dataset.feature_names),
                "classes": dataset.classes,
                "class_counts": dataset.counts(),
                "split_sizes": split.sizes(),
                "leakage": leakage_report(dataset, split),
                **extra,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return p
