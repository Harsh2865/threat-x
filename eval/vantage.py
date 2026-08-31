"""Simulating a one-way tap over a bidirectional capture.

Setting ``capture.mode`` alone does not do this. It gates detectors and caps
confidences, but every packet is still there, so a comparison run that way
scores identical data and reports that a degraded vantage costs nothing. This
removes the packets the vantage genuinely cannot see, which is the only way to
measure -- or train on -- what such a deployment would actually observe.

Lives under eval/ rather than in the shipped package: a real deployment gets its
one-way property from a tap or a diode, not from a filter applied afterwards.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator

from threatx.contracts.enums import CaptureMode


class VantageFilter:
    """Drops the half of the traffic the configured vantage cannot see."""

    def __init__(self, inner, mode: CaptureMode, networks: list) -> None:
        self.inner = inner
        self.mode = mode
        self.networks = networks
        self.filtered = 0

    @property
    def stats(self):
        return self.inner.stats

    @property
    def pacing(self):
        return getattr(self.inner, "pacing", None)

    def _internal(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in net for net in self.networks)

    def observations(self) -> Iterator:
        for obs in self.inner.observations():
            if self.mode is CaptureMode.EGRESS_ONLY and not self._internal(obs.src_ip):
                self.filtered += 1
                continue
            if self.mode is CaptureMode.INGRESS_ONLY and not self._internal(obs.dst_ip):
                self.filtered += 1
                continue
            yield obs
