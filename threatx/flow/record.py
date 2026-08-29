"""Per-flow accumulators.

Everything here is streaming: Welford for mean/variance so one pass suffices and
no packet is retained, a fixed-size SPLT ring, and integer counters. Nothing in
a ``FlowState`` grows with the number of packets in the flow, which is what
keeps the flow table's memory bounded by its entry count alone.

WINDOW SEMANTICS. On an active timeout we emit a *partial* record covering that
window and reset the per-window counters, IPFIX-style. Flow-level context
(first_seen, initiator, window_index, the SPLT prefix) persists across windows.
So a 10-minute flow yields 120 records that each describe 5 seconds, rather than
one record at the end -- which is what makes the pipeline streaming rather than
batch (brief constraint (c)).
"""

from __future__ import annotations

from threatx.contracts.enums import (
    TCP_ACK,
    TCP_CWR,
    TCP_ECE,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
    CaptureMode,
    Direction,
    Fidelity,
    ObservedDirections,
)
from threatx.contracts.flow import DirectionStats, FlowKey, FlowRecord
from threatx.contracts.observation import Observation


def _welford(count: int, mean: float, m2: float, value: float) -> tuple[float, float]:
    delta = value - mean
    mean += delta / count
    m2 += delta * (value - mean)
    return mean, m2


class FlowState:
    """Mutable accumulator for one flow. Emits immutable ``FlowRecord``s."""

    __slots__ = (
        "key",
        "flow_id",
        "first_seen_ns",
        "last_seen_ns",
        "window_start_ns",
        "window_index",
        "initiator",
        "capture_mode",
        "fidelity",
        "sample_rate",
        "vantage",
        "encap",
        "fwd",
        "rev",
        "_last_fwd_ns",
        "_last_rev_ns",
        "splt",
        "splt_n",
        "splt_valid",
        "_splt_last_ns",
        "saw_fin",
        "saw_rst",
        "total_packets",
        "table_gen",
    )

    def __init__(
        self,
        key: FlowKey,
        first_ts_ns: int,
        capture_mode: CaptureMode,
        fidelity: Fidelity,
        splt_n: int = 20,
        vantage: str = "",
        sample_rate: int = 1,
    ) -> None:
        self.key = key
        self.flow_id = key.flow_id()
        self.first_seen_ns = first_ts_ns
        self.last_seen_ns = first_ts_ns
        self.window_start_ns = first_ts_ns
        self.window_index = 0
        self.initiator: str | None = None
        self.capture_mode = capture_mode
        self.fidelity = fidelity
        self.sample_rate = sample_rate
        self.vantage = vantage
        self.encap: tuple[str, ...] = ()
        self.fwd = DirectionStats()
        self.rev = DirectionStats()
        self._last_fwd_ns = 0
        self._last_rev_ns = 0
        self.splt: list[tuple[int, int]] = []
        self.splt_n = splt_n
        self.splt_valid = fidelity is Fidelity.FULL_PACKET
        self._splt_last_ns = first_ts_ns
        self.saw_fin = False
        self.saw_rst = False
        self.total_packets = 0
        #: Monotonic id assigned by FlowTable. Used for lazy deletion in the
        #: active-timeout heap -- an address-based id would be unsafe because
        #: CPython reuses memory, so a stale heap entry could match a brand-new
        #: flow that happened to land at the same address.
        self.table_gen = 0

    # -- ingestion ----------------------------------------------------------

    def add(self, obs: Observation, direction: Direction) -> None:
        fwd = direction is Direction.FWD
        st = self.fwd if fwd else self.rev
        length = obs.l3_len or obs.wire_len

        st.packets += 1
        st.bytes_ += length
        if st.packets == 1:
            st.len_min = st.len_max = length
        elif length < st.len_min:
            st.len_min = length
        elif length > st.len_max:
            st.len_max = length
        st.len_mean, st.len_m2 = _welford(st.packets, st.len_mean, st.len_m2, length)
        if length < 100:
            st.small_pkts += 1
        elif length > 1400:
            st.mtu_pkts += 1

        # Inter-arrival times, per direction.
        last = self._last_fwd_ns if fwd else self._last_rev_ns
        if last:
            iat = obs.ts_ns - last
            if iat >= 0:
                st.iat_count += 1
                if st.iat_count == 1:
                    st.iat_min_ns = st.iat_max_ns = iat
                elif iat < st.iat_min_ns:
                    st.iat_min_ns = iat
                elif iat > st.iat_max_ns:
                    st.iat_max_ns = iat
                st.iat_mean_ns, st.iat_m2_ns = _welford(
                    st.iat_count, st.iat_mean_ns, st.iat_m2_ns, iat
                )
        if fwd:
            self._last_fwd_ns = obs.ts_ns
        else:
            self._last_rev_ns = obs.ts_ns

        # TTL variance is a cheap spoofing tell: a flood from one real host has
        # a stable TTL, spoofed sources usually do not.
        if obs.ttl is not None:
            st.ttl_count += 1
            st.ttl_mean, st.ttl_m2 = _welford(st.ttl_count, st.ttl_mean, st.ttl_m2, obs.ttl)

        flags = obs.tcp_flags
        if flags is not None:
            if flags & TCP_SYN:
                st.syn += 1
                # The side that sends SYN without ACK opened the conversation.
                if self.initiator is None and not (flags & TCP_ACK):
                    self.initiator = "a" if fwd else "b"
            if flags & TCP_FIN:
                st.fin += 1
                self.saw_fin = True
            if flags & TCP_RST:
                st.rst += 1
                self.saw_rst = True
            if flags & TCP_PSH:
                st.psh += 1
            if flags & TCP_ACK:
                st.ack += 1
            if flags & TCP_URG:
                st.urg += 1
            if flags & TCP_ECE:
                st.ece += 1
            if flags & TCP_CWR:
                st.cwr += 1
            if st.init_win is None and obs.tcp_window is not None:
                st.init_win = obs.tcp_window

        # SPLT covers the first N packets of the flow, not of the window: the
        # handshake shape is the discriminative part.
        if self.total_packets < self.splt_n:
            signed_len = length if fwd else -length
            self.splt.append((signed_len, obs.ts_ns - self._splt_last_ns))
            self._splt_last_ns = obs.ts_ns

        if self.initiator is None:
            self.initiator = "a" if fwd else "b"
        if obs.encap and not self.encap:
            self.encap = obs.encap
        self.last_seen_ns = obs.ts_ns
        self.total_packets += 1

    # -- emission -----------------------------------------------------------

    @property
    def window_packets(self) -> int:
        """Packets in the *current* window, not the flow's lifetime.

        Emission is gated on this: a window with no traffic would serialise as a
        row of zeros and distort every rate feature downstream.
        """
        return self.fwd.packets + self.rev.packets

    @property
    def observed_directions(self) -> ObservedDirections:
        if self.fwd.packets and self.rev.packets:
            return ObservedDirections.BOTH
        return ObservedDirections.FWD if self.fwd.packets else ObservedDirections.REV

    def emit(self, is_final: bool, close_reason: str) -> FlowRecord:
        return FlowRecord(
            flow_id=self.flow_id,
            key=self.key,
            initiator=self.initiator,
            first_seen_ns=self.window_start_ns,
            last_seen_ns=self.last_seen_ns,
            window_index=self.window_index,
            is_final=is_final,
            close_reason=close_reason,
            fwd=self.fwd,
            rev=self.rev,
            observed_directions=self.observed_directions,
            capture_mode=self.capture_mode,
            fidelity=self.fidelity,
            sample_rate=self.sample_rate,
            vantage=self.vantage,
            encap=self.encap,
            splt=list(self.splt),
            splt_valid=self.splt_valid,
        )

    def roll_window(self, now_ns: int) -> None:
        """Start a fresh measurement window, keeping flow-level context."""
        self.window_index += 1
        self.window_start_ns = now_ns
        self.fwd = DirectionStats()
        self.rev = DirectionStats()
        self._last_fwd_ns = 0
        self._last_rev_ns = 0
