"""The ingest source interface.

One internal record type (``Observation``) means the rest of the pipeline never
knows whether traffic came from a pcap, a diode socket, a NIC, or an IPFIX
datagram -- which is what lets the collectors in later phases drop in without
touching detection code.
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
