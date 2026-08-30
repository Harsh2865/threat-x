"""Bounded LRU flow table with active and idle timeouts.

Records leave on active timeout (a partial, so long flows keep producing
features instead of one record at the end), on idle timeout or clean TCP close,
or on eviction under table pressure. Evictions are counted: a table that
silently forgets flows produces silently wrong features.

Idle expiry walks the LRU order, active timeouts use a lazy-deletion heap, so
neither sweep is O(table size) at 2^20 entries.

Sweeps run on the observation clock, not wall clock, so a paused or
fast-forwarded replay emits exactly what it would have emitted live.
"""

from __future__ import annotations

import heapq
from collections import OrderedDict
from collections.abc import Iterator

from threatx.contracts.enums import CaptureMode, Direction, Fidelity
from threatx.contracts.flow import FlowKey, FlowRecord
from threatx.contracts.observation import Observation
from threatx.flow.record import FlowState


class FlowTableStats:
    __slots__ = (
        "flows_created",
        "records_emitted",
        "evictions",
        "active_timeouts",
        "idle_timeouts",
        "closed_tcp",
        "post_close_packets",
    )

    def __init__(self) -> None:
        self.flows_created = 0
        self.records_emitted = 0
        self.evictions = 0
        self.active_timeouts = 0
        self.idle_timeouts = 0
        self.closed_tcp = 0
        self.post_close_packets = 0

    def to_dict(self) -> dict[str, int]:
        return {s: getattr(self, s) for s in self.__slots__}


class FlowTable:
    """Canonical flow assembly."""

    def __init__(
        self,
        capacity: int = 1 << 20,
        active_timeout_s: float = 5.0,
        idle_timeout_s: float = 15.0,
        sweep_interval_s: float = 0.1,
        splt_n: int = 20,
        close_on_fin: bool = True,
        fin_grace_s: float = 2.0,
        capture_mode: CaptureMode = CaptureMode.BIDIRECTIONAL,
        fidelity: Fidelity = Fidelity.FULL_PACKET,
        vantage: str = "",
    ) -> None:
        self.capacity = capacity
        self.active_ns = int(active_timeout_s * 1e9)
        self.idle_ns = int(idle_timeout_s * 1e9)
        self.sweep_ns = int(sweep_interval_s * 1e9)
        self.splt_n = splt_n
        self.close_on_fin = close_on_fin
        self.fin_grace_ns = int(fin_grace_s * 1e9)
        self.capture_mode = capture_mode
        self.fidelity = fidelity
        self.vantage = vantage

        self._flows: OrderedDict[FlowKey, FlowState] = OrderedDict()
        # Keys closed on FIN or RST, with the capture time they stop being
        # remembered. The final ACK of a close arrives after both FINs, and
        # without this it would open a brand-new flow whose arrival sits
        # milliseconds after the real one -- which wrecks every timing feature
        # and makes a periodic conversation look erratic.
        self._closing: dict[FlowKey, int] = {}
        self._active_heap: list[tuple[int, int, FlowKey]] = []
        self._gen = 0
        self._next_sweep_ns = 0
        self._now_ns = 0
        self.stats = FlowTableStats()

    # -- ingestion ----------------------------------------------------------

    def add(self, obs: Observation) -> list[FlowRecord]:
        """Feed one observation. Returns any records this advanced the clock past."""
        self._now_ns = obs.ts_ns
        out: list[FlowRecord] = []

        if obs.ts_ns >= self._next_sweep_ns:
            out.extend(self.sweep(obs.ts_ns))
            self._next_sweep_ns = obs.ts_ns + self.sweep_ns

        key, direction = FlowKey.from_packet(
            obs.src_ip, obs.src_port, obs.dst_ip, obs.dst_port, obs.proto, obs.ip_version
        )
        expiry = self._closing.get(key)
        if expiry is not None:
            if obs.ts_ns <= expiry:
                # Trailing teardown packet for a flow already reported.
                self.stats.post_close_packets += 1
                return out
            del self._closing[key]

        state = self._flows.get(key)
        if state is None:
            if len(self._flows) >= self.capacity:
                out.extend(self._evict_one())
            state = FlowState(
                key,
                obs.ts_ns,
                self.capture_mode,
                self.fidelity,
                splt_n=self.splt_n,
                vantage=self.vantage or obs.vantage,
                sample_rate=obs.sample_rate,
            )
            self._gen += 1
            state.table_gen = self._gen
            self._flows[key] = state
            self.stats.flows_created += 1
            self._schedule_active(key, obs.ts_ns)
        else:
            self._flows.move_to_end(key)

        state.add(obs, direction)

        # A clean close ends the flow now rather than 15 s from now, which
        # tightens detection latency on short-lived connections.
        if self.close_on_fin and (
            state.saw_rst or (state.saw_fin and state.fwd.fin and state.rev.fin)
        ):
            reason = "rst" if state.saw_rst else "fin"
            out.append(self._close(key, state, reason))
            self._closing[key] = obs.ts_ns + self.fin_grace_ns
            self.stats.closed_tcp += 1

        return out

    # -- timeouts -----------------------------------------------------------

    def sweep(self, now_ns: int) -> list[FlowRecord]:
        """Emit active-timeout partials and idle-timeout finals."""
        out: list[FlowRecord] = []
        self._now_ns = now_ns

        # Active timeouts, via lazy-deletion heap.
        heap = self._active_heap
        while heap and heap[0][0] <= now_ns:
            _deadline, gen, key = heapq.heappop(heap)
            state = self._flows.get(key)
            if state is None or gen != state.table_gen:
                continue  # stale entry for a flow that has since gone
            if state.last_seen_ns + self.idle_ns <= now_ns:
                continue  # will be handled as an idle expiry below
            # Only windows that actually saw traffic produce a record. A silent
            # window would be a row of zeros, which distorts every rate feature
            # downstream; the gap is still visible because window_index
            # advances either way.
            if state.window_packets:
                rec = state.emit(is_final=False, close_reason="active_timeout")
                self.stats.active_timeouts += 1
                self.stats.records_emitted += 1
                out.append(rec)
            state.roll_window(now_ns)
            self._schedule_active(key, now_ns)

        if self._closing:
            self._closing = {k: t for k, t in self._closing.items() if t > now_ns}

        # Idle timeouts: the LRU head is the least recently seen flow, so we
        # stop at the first one that is still fresh.
        cutoff = now_ns - self.idle_ns
        while self._flows:
            key, state = next(iter(self._flows.items()))
            if state.last_seen_ns > cutoff:
                break
            del self._flows[key]
            # Counted whether or not it yields a record: the flow really did
            # expire, and the health tile needs the true number.
            self.stats.idle_timeouts += 1
            if state.window_packets:
                rec = state.emit(is_final=True, close_reason="idle_timeout")
                self.stats.records_emitted += 1
                out.append(rec)
        return out

    def flush(self) -> list[FlowRecord]:
        """End of capture: emit every remaining flow as final."""
        out: list[FlowRecord] = []
        for key, state in list(self._flows.items()):
            del self._flows[key]
            if state.window_packets:
                out.append(state.emit(is_final=True, close_reason="flush"))
                self.stats.records_emitted += 1
        self._active_heap.clear()
        return out

    # -- internals ----------------------------------------------------------

    def _schedule_active(self, key: FlowKey, now_ns: int) -> None:
        state = self._flows.get(key)
        if state is None:
            return
        heapq.heappush(self._active_heap, (now_ns + self.active_ns, state.table_gen, key))

    def _close(self, key: FlowKey, state: FlowState, reason: str) -> FlowRecord:
        self._flows.pop(key, None)
        self.stats.records_emitted += 1
        return state.emit(is_final=True, close_reason=reason)

    def _evict_one(self) -> list[FlowRecord]:
        """Table pressure: drop the least recently seen flow, and count it."""
        key, state = self._flows.popitem(last=False)
        self.stats.evictions += 1
        if state.window_packets:
            self.stats.records_emitted += 1
            return [state.emit(is_final=True, close_reason="evicted")]
        return []

    # -- introspection ------------------------------------------------------

    def __len__(self) -> int:
        return len(self._flows)

    def __iter__(self) -> Iterator[FlowState]:
        return iter(self._flows.values())

    def direction_of(self, obs: Observation) -> Direction:
        _key, direction = FlowKey.from_packet(
            obs.src_ip, obs.src_port, obs.dst_ip, obs.dst_port, obs.proto, obs.ip_version
        )
        return direction
