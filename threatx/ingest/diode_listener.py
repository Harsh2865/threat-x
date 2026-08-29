"""The enclave end of Boundary A: a receive-only UDP socket.

This socket is bound and read. It is never connected, never written to, and the
sender is never acknowledged at any layer -- which is precisely the property a
hardware data diode enforces in silicon. ``diodesim/sender.py`` is the
transmit end and is structurally incapable of receiving; the pair is what makes
"unidirectional" a demonstrable property of the deployment rather than a claim
in a slide.

Loss is *measured, not assumed*: the 16-byte diode header carries a sequence
number, so gaps tell us exactly how much the tap dropped. That number goes to
``IngestStats.packets_dropped_source`` and onto the dashboard.
"""

from __future__ import annotations

import socket
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass, field

from threatx.contracts.enums import Fidelity
from threatx.contracts.observation import IngestStats, Observation
from threatx.guards import PayloadBudgetGuard
from threatx.ingest.decap import PacketParser

#: magic | version | flags | seq | original capture timestamp (ns)
DIODE_HEADER = struct.Struct("!HBBIQ")
DIODE_MAGIC = 0x7458  # "tX"
DIODE_VERSION = 1
DIODE_HEADER_SIZE = DIODE_HEADER.size  # 16


def pack_header(seq: int, orig_ts_ns: int, linktype: int) -> bytes:
    return DIODE_HEADER.pack(DIODE_MAGIC, DIODE_VERSION, linktype & 0xFF, seq, orig_ts_ns)


@dataclass
class DiodeListenerSource:
    """Receive-only ingest from the simulated diode."""

    host: str = "127.0.0.1"
    port: int = 9999
    recv_buffer_bytes: int = 8 * 1024 * 1024
    timeout_s: float = 1.0
    idle_exit_s: float | None = None  # stop after this long with no traffic
    vantage: str = ""
    fidelity: Fidelity = Fidelity.FULL_PACKET
    sample_rate: int = 1
    payload_guard: PayloadBudgetGuard | None = None

    stats: IngestStats = field(default_factory=IngestStats)
    _stop: bool = False

    def __post_init__(self) -> None:
        self._parser = PacketParser(self.payload_guard or PayloadBudgetGuard())
        self._sock: socket.socket | None = None
        self._expected_seq: int | None = None

    def _open(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.recv_buffer_bytes)
        sock.bind((self.host, self.port))
        sock.settimeout(self.timeout_s)
        return sock

    def stop(self) -> None:
        self._stop = True

    def observations(self) -> Iterator[Observation]:
        self._sock = self._open()
        buf = bytearray(65535)
        view = memoryview(buf)
        first_ts: int | None = None
        last_rx = time.monotonic()
        try:
            while not self._stop:
                try:
                    # recvfrom_into only. There is no send path on this socket.
                    nbytes, _addr = self._sock.recvfrom_into(view)
                except TimeoutError:
                    if self.idle_exit_s and (time.monotonic() - last_rx) > self.idle_exit_s:
                        return
                    continue
                except OSError:
                    return
                last_rx = time.monotonic()
                if nbytes <= DIODE_HEADER_SIZE:
                    self.stats.parse_errors += 1
                    continue
                magic, version, linktype, seq, orig_ts = DIODE_HEADER.unpack_from(view, 0)
                if magic != DIODE_MAGIC or version != DIODE_VERSION:
                    self.stats.parse_errors += 1
                    continue

                # Sequence gaps are tap loss, and we report them rather than
                # pretending the capture was complete.
                if self._expected_seq is not None and seq != self._expected_seq:
                    missing = (seq - self._expected_seq) & 0xFFFFFFFF
                    if 0 < missing < 1_000_000:
                        self.stats.packets_dropped_source += missing
                self._expected_seq = (seq + 1) & 0xFFFFFFFF

                if first_ts is None:
                    first_ts = orig_ts
                rel_ns = orig_ts - first_ts
                obs = self._parser.parse(
                    bytes(view[DIODE_HEADER_SIZE:nbytes]),
                    linktype,
                    ts_ns=rel_ns,
                    wall_ns=time.time_ns(),
                    stats=self.stats,
                    vantage=self.vantage,
                    fidelity=self.fidelity,
                    sample_rate=self.sample_rate,
                )
                if obs is not None:
                    yield obs
        finally:
            self.close()

    def close(self) -> None:
        self._stop = True
        if self._sock is not None:
            self._sock.close()
            self._sock = None
