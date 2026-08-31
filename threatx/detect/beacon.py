"""Periodicity detection for command-and-control check-ins.

The flat classifier cannot do this. Periodicity is a property of the sequence of
connections between a pair, and a per-flow vector sees one connection at a time.
So this detector keeps its own state: the last N connection times and sizes per
(source, destination, port).

The interesting problem is not finding periodic traffic. It is that the most
periodic traffic on a critical-infrastructure network is entirely benign --
Modbus polls at exactly 1 Hz forever, NTP at exactly 64 s, monitoring agents on
the minute. An implant with jitter is *less* regular than any of them. Scoring
regularity alone would rank the PLC network above the malware.

What separates them is where the traffic goes and what it carries: benign
periodic services talk to internal infrastructure in tiny fixed-size exchanges,
while a check-in leaves the network and carries a payload. Destination locality
is scored rather than allowlisted, because an allowlist is a bypass and an
implant that beacons to an internal pivot is exactly what we want to catch.
"""

from __future__ import annotations

import math
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any

import numpy as np

from threatx.contracts.alert import Evidence
from threatx.contracts.enums import CaptureMode, Fidelity, ThreatClass
from threatx.contracts.flow import FlowRecord
from threatx.detect.base import ALL_MODES, DetectorBase, normalise_contributions
from threatx.detect.tier0_rules import RuleHit

NS = 1_000_000_000
MAX_HISTORY = 128


@dataclass
class PairHistory:
    """Connection times and sizes for one (source, destination, port)."""

    starts_ns: deque[int] = field(default_factory=lambda: deque(maxlen=MAX_HISTORY))
    sizes: deque[int] = field(default_factory=lambda: deque(maxlen=MAX_HISTORY))
    last_alert_ns: int = 0

    def add(self, ts_ns: int, size: int) -> None:
        self.starts_ns.append(ts_ns)
        self.sizes.append(size)

    @property
    def count(self) -> int:
        return len(self.starts_ns)

    def intervals_s(self) -> np.ndarray:
        if len(self.starts_ns) < 2:
            return np.array([])
        times = np.asarray(self.starts_ns, dtype=np.float64) / NS
        return np.diff(times)


def coefficient_of_variation(intervals: np.ndarray) -> float:
    """std/mean of the gaps. The workhorse scalar: implants are regular."""
    if len(intervals) < 2 or intervals.mean() <= 0:
        return 1.0
    return float(intervals.std() / intervals.mean())


def mad_ratio(values: np.ndarray) -> float:
    """Median absolute deviation over the median.

    Robust where the coefficient of variation is not: one missed check-in
    doubles a gap and wrecks the standard deviation, while the median barely
    moves.
    """
    if len(values) < 2:
        return 1.0
    median = float(np.median(values))
    if median <= 0:
        return 1.0
    return float(np.median(np.abs(values - median)) / median)


def _bin_count(events: int) -> int:
    """Bins scaled to the number of events.

    A fixed bin count spreads forty arrivals across a mostly empty vector, and
    the resulting spectrum is dominated by the sparsity rather than the period.
    """
    return int(max(32, min(512, 4 * events)))


def spectral_peak_ratio(starts_ns: np.ndarray, bins: int | None = None) -> tuple[float, float]:
    """Strongest spectral line against the mean, plus the period it implies.

    Measured range, on 40 arrivals at a 60 s period: 16.7 clean, 6.2 at 10%
    jitter, 2.9 at 20%, against 2.8 for Poisson arrivals. So it separates a
    beacon from noise only up to roughly 15% jitter, and above that it is
    reporting the sparsity of the histogram rather than the period.

    Binning a point process and taking an FFT is the wrong tool for the job --
    a Lomb-Scargle periodogram over uneven samples would do better. It stays
    because it is cheap and genuinely strong on low-jitter implants, but it is
    weighted for what it measures rather than what it was hoped to measure, and
    the interval dispersion carries the detection above that jitter.
    """
    if len(starts_ns) < 8:
        return 0.0, 0.0
    bins = bins or _bin_count(len(starts_ns))
    times = starts_ns.astype(np.float64) / NS
    span = times[-1] - times[0]
    if span <= 0:
        return 0.0, 0.0
    occupancy, _edges = np.histogram(times, bins=bins, range=(times[0], times[-1]))
    occupancy = occupancy - occupancy.mean()
    spectrum = np.abs(np.fft.rfft(occupancy))[1:]  # drop DC
    if not len(spectrum) or spectrum.mean() <= 0:
        return 0.0, 0.0
    peak = int(np.argmax(spectrum))
    ratio = float(spectrum[peak] / spectrum.mean())
    bin_width = span / bins
    period = float(span / (peak + 1)) if peak >= 0 else 0.0
    return ratio, period if period > bin_width else 0.0


def autocorrelation_peak(
    starts_ns: np.ndarray, bins: int | None = None, max_lag: int = 64
) -> float:
    """Highest normalised autocorrelation over lags 2..max_lag."""
    if len(starts_ns) < 8:
        return 0.0
    bins = bins or _bin_count(len(starts_ns))
    times = starts_ns.astype(np.float64) / NS
    span = times[-1] - times[0]
    if span <= 0:
        return 0.0
    occupancy, _ = np.histogram(times, bins=bins, range=(times[0], times[-1]))
    series = occupancy - occupancy.mean()
    denominator = float((series * series).sum())
    if denominator <= 0:
        return 0.0
    best = 0.0
    for lag in range(2, min(max_lag, len(series) // 2)):
        value = float((series[:-lag] * series[lag:]).sum() / denominator)
        best = max(best, value)
    return best


class BeaconDetector(DetectorBase):
    name = "beacon_periodicity"
    version = "0.1.0"
    tier = 1
    requires_modes = ALL_MODES
    # Sampled input destroys the arrival series outright. Running this on a
    # 1-in-1000 feed would produce confident nonsense, so it stays disabled.
    min_fidelity = Fidelity.FULL_PACKET

    def __init__(
        self, thresholds: dict[str, Any], internal_networks: list[str] | None = None
    ) -> None:
        self.t = thresholds["c2_beaconing"]
        self.min_observations = int(self.t["min_observations"])
        self.capacity = int(self.t.get("tracked_pairs", 200_000))
        self._pairs: OrderedDict[tuple[str, str, int], PairHistory] = OrderedDict()
        self._internal = [ip_network(c, strict=False) for c in (internal_networks or [])]
        self.evictions = 0
        self.withheld_degraded = 0

    def _is_internal(self, ip: str) -> bool:
        try:
            addr = ip_address(ip)
        except ValueError:
            return False
        if addr.is_private and not self._internal:
            return True
        return any(addr.version == net.version and addr in net for net in self._internal)

    def observe(self, rec: FlowRecord) -> RuleHit | None:
        # One entry per conversation, recorded at the first window so a long
        # flow does not register as many check-ins.
        if rec.window_index != 0:
            return None
        initiator_is_a = rec.initiator != "b"
        src = rec.key.ip_a if initiator_is_a else rec.key.ip_b
        dst = rec.key.ip_b if initiator_is_a else rec.key.ip_a
        dport = rec.key.port_b if initiator_is_a else rec.key.port_a
        payload = (rec.fwd if initiator_is_a else rec.rev).bytes_
        # A check-in carries data. Skipping empty conversations keeps a spoofed
        # flood, which is one connection per source, from evicting real
        # beacons out of a bounded table.
        if rec.packets < 2 or payload < self.t["min_mean_bytes"]:
            return None

        key = (src, dst, dport or 0)
        history = self._pairs.get(key)
        if history is None:
            if len(self._pairs) >= self.capacity:
                self._pairs.popitem(last=False)
                self.evictions += 1
            history = PairHistory()
            self._pairs[key] = history
        else:
            self._pairs.move_to_end(key)
        history.add(rec.flow_start_ns, payload)

        if history.count < self.min_observations:
            return None
        hit = self._score(src, dst, dport or 0, history)

        # The same floor the model path is held to on a degraded vantage, for
        # the same reason: without the reverse direction, a host polling on a
        # timer is not distinguishable from a check-in. The false positives
        # measured on demo_full came from tier 1 rather than from here, so this
        # gate is symmetry rather than a fix for those -- both paths that can
        # raise this class should answer to the same bar.
        if (
            hit is not None
            and rec.capture_mode is not CaptureMode.BIDIRECTIONAL
            and hit.confidence < self.t["min_confidence_degraded"]
        ):
            self.withheld_degraded += 1
            return None
        return hit

    def _score(self, src: str, dst: str, dport: int, history: PairHistory) -> RuleHit | None:
        intervals = history.intervals_s()
        starts = np.asarray(history.starts_ns, dtype=np.int64)
        sizes = np.asarray(history.sizes, dtype=np.float64)

        cv = coefficient_of_variation(intervals)
        mad = mad_ratio(intervals)
        peak_ratio, period = spectral_peak_ratio(starts)
        autocorr = autocorrelation_peak(starts)
        size_mad = mad_ratio(sizes)
        external = not self._is_internal(dst)
        mean_bytes = float(sizes.mean()) if len(sizes) else 0.0

        # A single loose condition is not enough. Taken as alternatives, any
        # one of these fires on traffic with 90% jitter, which is not periodic
        # by any useful definition. Combined, they separate cleanly.
        regularity = (
            0.50 * max(0.0, 1.0 - cv / self.t["max_iat_cv"])
            + 0.40 * max(0.0, 1.0 - mad / self.t["max_iat_mad"])
            + 0.10 * min(1.0, peak_ratio / self.t["min_spectral_peak"])
        )
        if regularity < self.t["min_regularity"]:
            return None
        # A benign poll loop is internal and carries almost nothing. Requiring
        # both an external destination and a real payload is what stops Modbus
        # and NTP, which are more regular than any implant, from ranking first.
        if not external or mean_bytes < self.t["min_mean_bytes"]:
            return None
        if size_mad > self.t["max_size_mad"]:
            return None

        confidence = min(self.t["max_confidence"], 0.55 + 0.30 * regularity + 0.10 * autocorr)

        evidence = normalise_contributions(
            [
                Evidence(
                    feature="iat_cv",
                    value=round(cv, 4),
                    baseline=self.t["max_iat_cv"],
                    unit="ratio",
                    contribution=max(0.05, 1.0 - cv),
                    note="inter-arrival variation far below the benign population",
                ),
                Evidence(
                    feature="spectral_peak_ratio",
                    value=round(peak_ratio, 2),
                    baseline=self.t["min_spectral_peak"],
                    unit="ratio",
                    contribution=min(1.0, peak_ratio / 20.0),
                    note=(
                        f"dominant spectral line near {period:.0f}s"
                        if period
                        else "dominant spectral line"
                    ),
                ),
                Evidence(
                    feature="bytes_consistency_mad",
                    value=round(size_mad, 4),
                    baseline=self.t["max_size_mad"],
                    unit="ratio",
                    contribution=max(0.05, 1.0 - size_mad),
                    note="check-ins are near-identical in size",
                ),
                Evidence(
                    feature="connection_count",
                    value=float(history.count),
                    baseline=float(self.min_observations),
                    unit="count",
                    contribution=min(1.0, history.count / 64.0),
                    note="repeated contacts with a single destination",
                ),
            ]
        )
        return RuleHit(
            threat_class=ThreatClass.C2_BEACONING,
            entity_type="host",
            entity=src,
            confidence=round(confidence, 4),
            impact=min(1.0, history.count / 100.0),
            detector=self.name,
            evidence=evidence,
        )

    def __len__(self) -> int:
        return len(self._pairs)


def mode_confidence_cap(mode: CaptureMode) -> float:
    """Beaconing survives an egress-only tap: check-ins are client-side.

    Ingress-only is the bad case, because the check-ins are exactly what such a
    vantage cannot see.

    Measured by eval/sweep.py on data/demo_full.pcap: egress-only holds beacon
    recall at 1.00, ingress-only drops it to 0.00 along with exfiltration and
    encrypted C2.

    These caps are close to inert. Nothing in a degraded mode scores near them
    -- the highest real beacon under egress_only is 0.835, well under the 0.93
    below it -- so lowering one removes no false positive and only starts
    costing true detections once it drops beneath the honest scores. Precision
    at a one-way vantage is handled by `min_confidence_degraded` instead, which
    is a floor and therefore actually binds.
    """
    if mode is CaptureMode.INGRESS_ONLY:
        return 0.60
    if mode is CaptureMode.EGRESS_ONLY:
        return 0.93
    return 1.0


def jitter_from_cv(cv: float) -> float:
    """Rough jitter percentage implied by a coefficient of variation.

    Uniform jitter of +/-j has cv = j/sqrt(3), so this inverts that. Used for
    the robustness sweep, where recall is plotted against generated jitter.
    """
    return float(min(1.0, cv * math.sqrt(3)))
