"""Reconnaissance: fan-out across ports or hosts.

The shape is what distinguishes the three: many ports on one host, one port
across many hosts, or the same cardinality spread thin enough over time that a
60-second window never notices.
"""

from __future__ import annotations

import random

from synth.manifest import Episode
from synth.protocols import Frame
from threatx.contracts.enums import ThreatClass
from threatx.testing.pcapgen import ethernet, ipv4, tcp

S = 1_000_000_000

COMMON_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    502,
    993,
    995,
    1433,
    1521,
    2049,
    3306,
    3389,
    5432,
    5900,
    6379,
    8080,
    8443,
    9200,
    20000,
]


def _probe(src: str, dst: str, sport: int, dport: int, refused: bool) -> list[Frame]:
    """One connection attempt. Most scans get nothing back, some get a RST."""
    out = [
        ethernet(ipv4(tcp(sport=sport, dport=dport, flags=0x02, window=1024), src, dst, 6, ttl=48))
    ]
    if refused:
        out.append(
            ethernet(ipv4(tcp(sport=dport, dport=sport, flags=0x14, seq=0), dst, src, 6, ttl=61))
        )
    return out


def vertical_scan(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    src = params.get("src", "10.4.19.77")
    dst = params.get("dst", "10.4.20.10")
    ports = int(params.get("ports", 1000))
    rate = float(params.get("rate", 200))

    frames: list[Frame] = []
    t = start_s * S
    step = S / max(rate, 0.001)
    sport = rng.randint(40000, 50000)
    for i in range(ports):
        if t > end_s * S:
            break
        dport = i + 1
        for j, frame in enumerate(_probe(src, dst, sport + (i % 400), dport, rng.random() < 0.25)):
            frames.append((int(t) + j * 4_000_000, frame))
        t += step
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.RECON_VERTICAL_SCAN,
        src=src,
        dst=dst,
        start_s=start_s,
        end_s=end_s,
        params={"ports": ports, "rate": rate},
    )


def horizontal_scan(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    src = params.get("src", "10.4.19.78")
    subnet = params.get("subnet", "10.4.20")
    dport = int(params.get("dport", 445))
    hosts = int(params.get("hosts", 254))
    rate = float(params.get("rate", 120))

    frames: list[Frame] = []
    t = start_s * S
    step = S / max(rate, 0.001)
    sport = rng.randint(40000, 50000)
    for i in range(hosts):
        if t > end_s * S:
            break
        dst = f"{subnet}.{(i % 254) + 1}"
        for j, frame in enumerate(_probe(src, dst, sport + i, dport, rng.random() < 0.15)):
            frames.append((int(t) + j * 4_000_000, frame))
        t += step
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.RECON_HORIZONTAL_SCAN,
        src=src,
        dport=dport,
        start_s=start_s,
        end_s=end_s,
        params={"hosts": hosts, "rate": rate, "subnet": subnet},
    )


def slow_scan(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    """One probe every few seconds. Invisible to a 60 s window, obvious at 600 s."""
    src = params.get("src", "10.4.19.79")
    subnet = params.get("subnet", "10.4.20")
    rate = float(params.get("rate", 0.3))

    frames: list[Frame] = []
    t = start_s * S
    step = S / max(rate, 0.001)
    i = 0
    while t < end_s * S:
        dst = f"{subnet}.{(i % 254) + 1}"
        dport = COMMON_PORTS[i % len(COMMON_PORTS)]
        for j, frame in enumerate(
            _probe(src, dst, rng.randint(40000, 60000), dport, rng.random() < 0.2)
        ):
            frames.append((int(t) + j * 5_000_000, frame))
        t += step * rng.uniform(0.7, 1.3)
        i += 1
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.RECON_SLOW_SCAN,
        src=src,
        start_s=start_s,
        end_s=end_s,
        params={"rate": rate, "probes": i, "subnet": subnet},
    )
