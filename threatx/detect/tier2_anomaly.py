"""Unsupervised anomaly detection over the flow vector.

This tier exists to answer one question, which every panel asks and which the
supervised tiers cannot: what happens when the traffic is an attack nobody
trained on. Half-Space Trees learn what this network normally looks like and
score departures from it, with no labels and no retraining pause.

Two design points decide whether it is useful or noise.

It learns only from traffic the other tiers did not flag. Learning from
everything means an attack that runs for ten minutes teaches the model that it
is normal, which is exactly backwards.

The threshold is a percentile of its own score distribution rather than a
constant. Half-Space Trees put ordinary traffic around 0.7 and outliers around
0.95, and those numbers shift with the network, so a fixed cut-off is either
silent or deafening depending on the site.

A percentile alone is still not enough, and this is the part that decides
whether the tier is usable. Flagging the top 0.5% of anything means the alert
count scales with traffic volume rather than with how unusual anything is: on a
busy link that is thousands of alerts an hour, all of them technically correct
and none of them actionable. So the tier runs on a budget, keeps only the
highest-scoring candidates within a rolling hour, and reports how many it held
back. An unnamed anomaly is a lead, and leads have to fit in an analyst's day.
"""

from __future__ import annotations

import math
from collections import deque
from typing import Any

from threatx.contracts.alert import Evidence
from threatx.contracts.enums import Fidelity, ThreatClass
from threatx.detect.base import ALL_MODES, DetectorBase, normalise_contributions
from threatx.detect.tier0_rules import RuleHit
from threatx.features.extractor import FeatureRow

#: A curated subset rather than all 142 features. Half-Space Trees split on
#: random ranges, so feeding them every column mostly adds dimensions that
#: dilute the ones carrying signal.
ANOMALY_FEATURES: tuple[str, ...] = (
    "duration_s",
    "packets",
    "bytes_total",
    "bytes_per_s",
    "pkts_per_s",
    "bytes_per_pkt_fwd",
    "iat_cv_fwd",
    "iat_mean_fwd",
    "small_pkt_frac_fwd",
    "src_distinct_dst_hosts_60s",
    "src_distinct_dst_ports_60s",
    "src_flows_per_s",
    "src_one_packet_flow_frac",
    "src_unanswered_flow_frac",
    "src_bytes_out_60s",
)

#: Heavy-tailed counts, compressed so one backup job does not define the range.
_LOG_SCALED = frozenset(
    {
        "bytes_total",
        "bytes_per_s",
        "packets",
        "src_bytes_out_60s",
        "src_distinct_dst_hosts_60s",
        "src_distinct_dst_ports_60s",
        "duration_s",
        "iat_mean_fwd",
    }
)


def to_vector(row: FeatureRow) -> dict[str, float]:
    out: dict[str, float] = {}
    for name in ANOMALY_FEATURES:
        value = row.values.get(name, 0.0)
        if name in row.unavailable:
            # An unobservable feature is not an anomalous one.
            value = 0.0
        if name in _LOG_SCALED:
            value = math.log1p(max(0.0, value))
        out[name] = float(value)
    return out


class ScoreWindow:
    """Recent scores, for a percentile threshold that follows the network."""

    def __init__(self, size: int = 4000) -> None:
        self._scores: deque[float] = deque(maxlen=size)

    def add(self, score: float) -> None:
        self._scores.append(score)

    def quantile(self, q: float) -> float:
        if not self._scores:
            return 1.0
        ordered = sorted(self._scores)
        index = min(len(ordered) - 1, int(q * len(ordered)))
        return ordered[index]

    def __len__(self) -> int:
        return len(self._scores)


class AnomalyDetector(DetectorBase):
    name = "tier2_half_space_trees"
    version = "0.1.0"
    tier = 2
    requires_modes = ALL_MODES
    min_fidelity = Fidelity.FLOW_RECORD

    def __init__(self, thresholds: dict[str, Any]) -> None:
        from river import anomaly, drift

        self.t = thresholds["anomaly_unclassified"]
        self.model = anomaly.HalfSpaceTrees(
            n_trees=int(self.t["trees"]),
            height=int(self.t["height"]),
            window_size=int(self.t["window_size"]),
            seed=17,
        )
        self.window = ScoreWindow(int(self.t["score_window"]))
        # Half-Space Trees score every input 0 until their first window fills,
        # so a warm-up shorter than that produces a detector that is silently
        # blind rather than merely cautious. Floor it rather than trust config.
        window_size = int(self.t["window_size"])
        self.warmup = max(int(self.t["warmup_samples"]), 2 * window_size)
        self.seen = 0
        self.learned = 0
        self.drift_detector = drift.ADWIN()
        self.drift_events = 0
        self.budget_per_hour = int(self.t["max_alerts_per_hour"])
        # An hourly cap alone is only half a budget. A percentile flags a fixed
        # fraction of whatever it sees, so on a busy link the hourly cap binds
        # and on a quiet one it never does -- the tier then emits the raw 0.1%
        # and looks noisiest exactly where least is happening. Measured on
        # CTU-13 scenario 6: 5,348 flows, five unnamed leads, against two real
        # detections. A lead has to be rare relative to what was observed too.
        self.budget_per_10k_flows = float(self.t["max_alerts_per_10k_flows"])
        self._emitted: deque[tuple[int, float]] = deque()
        self.withheld = 0

    @property
    def ready(self) -> bool:
        return self.seen >= self.warmup

    def observe(self, row: FeatureRow, flagged: bool = False) -> RuleHit | None:
        vector = to_vector(row)
        score = float(self.model.score_one(vector))
        self.seen += 1

        if not flagged:
            # Learning from flagged traffic teaches the model that an ongoing
            # attack is normal, which is the opposite of what this tier is for.
            self.model.learn_one(vector)
            self.learned += 1
            self.window.add(score)

        if self.drift_detector.update(score):
            self.drift_events += 1

        if not self.ready or flagged:
            return None

        cutoff = max(self.window.quantile(self.t["quantile"]), self.t["min_score"])
        if score < cutoff:
            return None
        if not self._within_budget(row.ts_ns, score):
            self.withheld += 1
            return None

        return RuleHit(
            threat_class=ThreatClass.ANOMALY_UNCLASSIFIED,
            entity_type="host",
            entity=row.src_ip,
            confidence=round(
                min(self.t["max_confidence"], self.t["base_confidence"] + (score - cutoff)), 4
            ),
            impact=0.3,
            detector=self.name,
            evidence=normalise_contributions(
                [
                    Evidence(
                        feature="anomaly_score",
                        value=round(score, 4),
                        baseline=round(cutoff, 4),
                        unit="ratio",
                        contribution=1.0,
                        note=(
                            "departs from what this network normally looks like; "
                            "no class is claimed because none was trained for it"
                        ),
                    ),
                    Evidence(
                        feature="anomaly_population",
                        value=float(len(self.window)),
                        baseline=float(self.warmup),
                        unit="count",
                        contribution=0.3,
                        note="flows the baseline was built from",
                    ),
                ]
            ),
        )

    def _within_budget(self, now_ns: int, score: float) -> bool:
        """Whether there is room left in the rolling hour.

        A hard cap, not a displacement: an emitted alert cannot be retracted
        once it has been written and hash-chained, so "replace the weakest"
        would just be a second alert wearing the first one's budget. The cost
        is that the first candidates of an hour win over possibly stronger
        later ones, which is the price of deciding in a stream rather than in
        hindsight. The withheld count says how much was passed over.
        """
        horizon = now_ns - 3_600_000_000_000
        while self._emitted and self._emitted[0][0] < horizon:
            self._emitted.popleft()
        if len(self._emitted) >= self.budget_per_hour:
            return False
        allowed_by_volume = self.budget_per_10k_flows * (self.seen / 10_000.0)
        if len(self._emitted) >= max(1.0, allowed_by_volume):
            return False
        self._emitted.append((now_ns, score))
        return True

    def stats(self) -> dict:
        return {
            "seen": self.seen,
            "learned": self.learned,
            "ready": self.ready,
            "population": len(self.window),
            "drift_events": self.drift_events,
            "withheld_over_budget": self.withheld,
            "budget_per_10k_flows": self.budget_per_10k_flows,
        }
