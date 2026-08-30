"""Ingest source interface.

Everything downstream sees Observations and never learns whether they came from
a pcap, the diode socket, a NIC or an IPFIX datagram.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Protocol, runtime_checkable

from threatx.contracts.enums import Fidelity
from threatx.contracts.observation import IngestStats, Observation


@runtime_checkable
class Source(Protocol):
    """Anything that can produce observations."""

    stats: IngestStats
    fidelity: Fidelity

    def observations(self) -> Iterator[Observation]:
        """Yield observations until the source is exhausted or stopped."""
        ...

    def close(self) -> None: ...
