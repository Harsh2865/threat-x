"""Per-flow feature vector.

One row per flow record, which means one row per active window of a long flow
rather than one row when it finally closes. Features that need a direction we
never observed come back as None rather than zero, and the mask carries that
distinction forward: a measured zero and an unobservable value are different
things, and a model trained on one must never be fed the other.
"""

from __future__ import annotations

from threatx.contracts.enums import CaptureMode, Fidelity, ObservedDirections
from threatx.contracts.features import REGISTRY, FeatureSpec, FeatureVector
from threatx.contracts.flow import DirectionStats, FlowRecord

NS = 1_000_000_000

#: Shortest window a per-second rate is computed over. Below this the quotient
#: says more about clock resolution than about traffic.
MIN_RATE_WINDOW_S = 0.001
SPLT_N = 20

_BIDI_ONLY = frozenset({CaptureMode.BIDIRECTIONAL})


def _spec(name: str, dtype: str, desc: str, unit: str = "", **kw) -> str:
    REGISTRY.register(
        FeatureSpec(name=name, plane="A", dtype=dtype, description=desc, unit=unit, **kw)
    )
    return name


def _register() -> tuple[str, ...]:
    names: list[str] = []
    for side in ("fwd", "rev"):
        names += [
            _spec(
                f"pkts_{side}",
                "int",
                f"packets in the {side} direction",
                "count",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"bytes_{side}",
                "int",
                f"bytes in the {side} direction",
                "bytes",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"bytes_per_pkt_{side}",
                "float",
                f"mean packet size, {side}",
                "bytes",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"len_min_{side}",
                "int",
                f"smallest packet, {side}",
                "bytes",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"len_max_{side}",
                "int",
                f"largest packet, {side}",
                "bytes",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"len_std_{side}",
                "float",
                f"packet size spread, {side}",
                "bytes",
                min_fidelity=Fidelity.SAMPLED_1_IN_N,
            ),
            _spec(
                f"small_pkt_frac_{side}",
                "float",
                f"fraction under 100 B, {side}",
                "ratio",
                min_fidelity=Fidelity.SAMPLED_1_IN_N,
            ),
            _spec(
                f"mtu_pkt_frac_{side}",
                "float",
                f"fraction over 1400 B, {side}",
                "ratio",
                min_fidelity=Fidelity.SAMPLED_1_IN_N,
            ),
            _spec(f"iat_mean_{side}", "float", f"mean inter-arrival time, {side}", "s"),
            _spec(f"iat_std_{side}", "float", f"inter-arrival spread, {side}", "s"),
            _spec(
                f"iat_cv_{side}",
                "float",
                f"inter-arrival coefficient of variation, {side}; low means periodic",
                "ratio",
            ),
            _spec(f"iat_min_{side}", "float", f"shortest gap, {side}", "s"),
            _spec(f"iat_max_{side}", "float", f"longest gap, {side}", "s"),
            _spec(f"burstiness_{side}", "float", f"(std-mean)/(std+mean) of gaps, {side}", "ratio"),
            _spec(
                f"syn_{side}",
                "int",
                f"SYN count, {side}",
                "count",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"fin_{side}",
                "int",
                f"FIN count, {side}",
                "count",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"rst_{side}",
                "int",
                f"RST count, {side}",
                "count",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"psh_{side}",
                "int",
                f"PSH count, {side}",
                "count",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"ack_{side}",
                "int",
                f"ACK count, {side}",
                "count",
                min_fidelity=Fidelity.FLOW_RECORD,
            ),
            _spec(
                f"init_win_{side}",
                "int",
                f"initial TCP window, {side}",
                "bytes",
                min_fidelity=Fidelity.SAMPLED_1_IN_N,
            ),
            _spec(
                f"ttl_mean_{side}",
                "float",
                f"mean TTL, {side}",
                "hops",
                min_fidelity=Fidelity.SAMPLED_1_IN_N,
            ),
            _spec(
                f"ttl_std_{side}",
                "float",
                f"TTL spread, {side}; stable for one real host, wide for spoofed sources",
                "hops",
                min_fidelity=Fidelity.SAMPLED_1_IN_N,
            ),
        ]
    names += [
        _spec(
            "flow_age_s",
            "float",
            "how long the flow has been open across all windows",
            "s",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "duration_s",
            "float",
            "length of this flow window",
            "s",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "packets",
            "int",
            "packets in both directions",
            "count",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "bytes_total",
            "int",
            "bytes in both directions",
            "bytes",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "bytes_per_s",
            "float",
            "throughput over the window",
            "bytes/s",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "pkts_per_s",
            "float",
            "packet rate over the window",
            "pkt/s",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "bytes_ratio_out_in",
            "float",
            "outbound to inbound byte ratio; unavailable without the reverse direction",
            "ratio",
            valid_modes=_BIDI_ONLY,
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "pkts_ratio_out_in",
            "float",
            "outbound to inbound packet ratio",
            "ratio",
            valid_modes=_BIDI_ONLY,
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "handshake_completed",
            "bool",
            "SYN seen in both directions",
            "bool",
            valid_modes=_BIDI_ONLY,
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "window_index",
            "int",
            "which window of an ongoing flow this is",
            "count",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "is_final",
            "bool",
            "flow ended rather than rolled",
            "bool",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
        _spec(
            "both_directions",
            "bool",
            "reverse direction was observed at all",
            "bool",
            min_fidelity=Fidelity.FLOW_RECORD,
        ),
    ]
    for i in range(SPLT_N):
        names.append(
            _spec(
                f"splt_len_{i:02d}",
                "int",
                f"signed length of packet {i} in the flow; negative means reverse",
                "bytes",
                min_fidelity=Fidelity.FULL_PACKET,
            )
        )
        names.append(
            _spec(
                f"splt_iat_{i:02d}",
                "float",
                f"gap before packet {i}",
                "s",
                min_fidelity=Fidelity.FULL_PACKET,
            )
        )
    return tuple(names)


FLOW_FEATURE_NAMES: tuple[str, ...] = _register()


def _side(st: DirectionStats, prefix: str, out: dict[str, float]) -> None:
    pkts = st.packets
    out[f"pkts_{prefix}"] = pkts
    out[f"bytes_{prefix}"] = st.bytes_
    out[f"bytes_per_pkt_{prefix}"] = st.bytes_ / pkts if pkts else 0.0
    out[f"len_min_{prefix}"] = st.len_min
    out[f"len_max_{prefix}"] = st.len_max
    out[f"len_std_{prefix}"] = st.len_std
    out[f"small_pkt_frac_{prefix}"] = st.small_pkts / pkts if pkts else 0.0
    out[f"mtu_pkt_frac_{prefix}"] = st.mtu_pkts / pkts if pkts else 0.0
    mean = st.iat_mean_ns / NS
    std = st.iat_std_ns / NS
    out[f"iat_mean_{prefix}"] = mean
    out[f"iat_std_{prefix}"] = std
    out[f"iat_cv_{prefix}"] = st.iat_cv
    out[f"iat_min_{prefix}"] = st.iat_min_ns / NS
    out[f"iat_max_{prefix}"] = st.iat_max_ns / NS
    out[f"burstiness_{prefix}"] = (std - mean) / (std + mean) if (std + mean) > 0 else 0.0
    out[f"syn_{prefix}"] = st.syn
    out[f"fin_{prefix}"] = st.fin
    out[f"rst_{prefix}"] = st.rst
    out[f"psh_{prefix}"] = st.psh
    out[f"ack_{prefix}"] = st.ack
    out[f"init_win_{prefix}"] = st.init_win if st.init_win is not None else 0
    out[f"ttl_mean_{prefix}"] = st.ttl_mean
    out[f"ttl_std_{prefix}"] = st.ttl_std


def flow_features(rec: FlowRecord) -> dict[str, float]:
    """Named scalars for one flow record."""
    out: dict[str, float] = {}
    _side(rec.fwd, "fwd", out)
    _side(rec.rev, "rev", out)

    duration = rec.duration_ns / NS
    out["duration_s"] = duration
    # A rate needs a window long enough to have measured something. Two packets
    # a microsecond apart is not two million packets a second, it is one
    # inter-arrival gap extrapolated by a factor of a million -- and on real
    # traffic that reads as a vertical scan. Synthetic captures never produced
    # sub-millisecond flows, so this only appeared against a live capture.
    rate_window = max(duration, MIN_RATE_WINDOW_S)
    out["flow_age_s"] = rec.flow_age_ns / NS
    out["packets"] = rec.packets
    out["bytes_total"] = rec.bytes_total
    out["bytes_per_s"] = rec.bytes_total / rate_window if duration > 0 else 0.0
    out["pkts_per_s"] = rec.packets / rate_window if duration > 0 else 0.0

    ratio = rec.bytes_ratio_out_in
    out["bytes_ratio_out_in"] = ratio if ratio is not None else 0.0
    out["pkts_ratio_out_in"] = rec.fwd.packets / rec.rev.packets if rec.rev.packets else 0.0
    out["handshake_completed"] = float(rec.fwd.syn > 0 and rec.rev.syn > 0)
    out["window_index"] = rec.window_index
    out["is_final"] = float(rec.is_final)
    out["both_directions"] = float(rec.observed_directions is ObservedDirections.BOTH)

    for i in range(SPLT_N):
        if i < len(rec.splt):
            length, iat = rec.splt[i]
            out[f"splt_len_{i:02d}"] = float(length)
            out[f"splt_iat_{i:02d}"] = iat / NS
        else:
            out[f"splt_len_{i:02d}"] = 0.0
            out[f"splt_iat_{i:02d}"] = 0.0
    return out


#: Availability depends only on the capture mode, the fidelity, whether the
#: reverse direction was seen and whether SPLT is meaningful. That is a handful
#: of combinations across millions of rows, so it is computed once each.
_MASK_CACHE: dict[tuple, tuple[bool, ...]] = {}


def availability_mask(
    capture_mode: CaptureMode, fidelity: Fidelity, both_directions: bool, splt_valid: bool
) -> tuple[bool, ...]:
    key = (capture_mode, fidelity, both_directions, splt_valid)
    cached = _MASK_CACHE.get(key)
    if cached is not None:
        return cached
    mask: list[bool] = []
    for name in FLOW_FEATURE_NAMES:
        spec = REGISTRY.get(name)
        available = spec.available(capture_mode, fidelity)
        # Per-flow reality overrides the deployment setting: an asymmetrically
        # routed flow is one-sided even on a bidirectional tap.
        if available and spec.valid_modes == _BIDI_ONLY and not both_directions:
            available = False
        if available and name.startswith("splt_") and not splt_valid:
            available = False
        mask.append(available)
    result = tuple(mask)
    _MASK_CACHE[key] = result
    return result


def to_vector(rec: FlowRecord) -> FeatureVector:
    """Ordered vector plus the availability mask for this capture mode."""
    values = flow_features(rec)
    mask = availability_mask(
        rec.capture_mode,
        rec.fidelity,
        rec.observed_directions is ObservedDirections.BOTH,
        rec.splt_valid,
    )
    return FeatureVector(
        flow_id=rec.flow_id,
        ts_ns=rec.last_seen_ns,
        names=FLOW_FEATURE_NAMES,
        values=[values[n] for n in FLOW_FEATURE_NAMES],
        mask=list(mask),
    )
