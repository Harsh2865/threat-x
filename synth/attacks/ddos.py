"""Volumetric and protocol denial of service.

Three sub-types with genuinely different fingerprints, so they are generated
separately rather than as one "DDoS" blob: a spoofed SYN flood scatters source
entropy, a reflection attack concentrates it on a handful of real reflectors,
and slow HTTP does neither and is invisible to a rate threshold.
"""

from __future__ import annotations

import random

from synth.manifest import Episode
from synth.protocols import Frame, random_public_ip
from threatx.contracts.enums import ThreatClass
from threatx.testing.pcapgen import ethernet, ipv4, tcp, udp

S = 1_000_000_000
MAX_PACKETS = 400_000

#: Ports that reflect far more than they are sent. Byte:packet ratio is what
#: separates these from an ordinary UDP flood.
AMPLIFIERS = {53: 3000, 123: 440, 1900: 950, 11211: 9000, 389: 3200, 19: 1400}


def syn_flood(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    victim = params.get("dst", "10.4.20.80")
    dport = int(params.get("dport", 80))
    pps = float(params.get("pps", 4000))
    spoofed = bool(params.get("spoofed", True))

    frames: list[Frame] = []
    n = min(int(pps * (end_s - start_s)), MAX_PACKETS)
    step = int((end_s - start_s) * S / max(1, n))
    t = int(start_s * S)
    for _ in range(n):
        if spoofed:
            src = random_public_ip(rng)
            # Spoofed sources rarely share a TTL; a flood from one real host does.
            ttl = rng.randint(38, 250)
        else:
            src = params.get("src", "198.51.100.7")
            ttl = 52
        frames.append(
            (
                t,
                ethernet(
                    ipv4(
                        tcp(sport=rng.randint(1024, 65535), dport=dport, flags=0x02, window=1024),
                        src,
                        victim,
                        6,
                        ttl=ttl,
                    )
                ),
            )
        )
        t += step
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.DDOS_SYN_FLOOD,
        # A spoofed flood has no attacker address to key on; the victim is the
        # only stable identifier, so src stays None and matches any source.
        src=None if spoofed else params.get("src"),
        dst=victim,
        dport=dport,
        start_s=start_s,
        end_s=end_s,
        params={"pps": pps, "spoofed": spoofed, "packets": len(frames)},
    )


def udp_amplification(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    victim = params.get("dst", "10.4.20.80")
    service = int(params.get("service_port", 53))
    reflectors = int(params.get("reflectors", 12))
    pps = float(params.get("pps", 2500))
    size = AMPLIFIERS.get(service, 1200)

    pool = [random_public_ip(rng) for _ in range(reflectors)]
    frames: list[Frame] = []
    n = min(int(pps * (end_s - start_s)), MAX_PACKETS)
    step = int((end_s - start_s) * S / max(1, n))
    t = int(start_s * S)
    for _ in range(n):
        payload = bytes(min(size, 1400))
        frames.append(
            (
                t,
                ethernet(
                    ipv4(
                        udp(payload, sport=service, dport=rng.randint(1024, 65535)),
                        rng.choice(pool),
                        victim,
                        17,
                        ttl=rng.randint(45, 64),
                    )
                ),
            )
        )
        t += step
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.DDOS_UDP_AMPLIFICATION,
        # Reflection spreads across the whole reflector pool, so keying on one
        # of them would label a fourteenth of the attack.
        src=None,
        dst=victim,
        start_s=start_s,
        end_s=end_s,
        params={
            "pps": pps,
            "service_port": service,
            "reflectors": reflectors,
            "packets": len(frames),
        },
    )


def slow_http(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    """Slowloris: concurrency and duration, not rate.

    A rate threshold never fires on this. What gives it away is hundreds of
    simultaneous half-finished requests from one source, each dribbling a byte
    at a time.
    """
    attacker = params.get("src", "203.0.113.55")
    victim = params.get("dst", "10.4.20.80")
    dport = int(params.get("dport", 80))
    sockets = int(params.get("sockets", 180))
    write_interval_s = float(params.get("write_interval_s", 12))

    frames: list[Frame] = []
    for i in range(sockets):
        sport = 20000 + i
        t = int((start_s + rng.uniform(0, 3)) * S)
        seq = 1
        frames.append(
            (
                t,
                ethernet(
                    ipv4(tcp(sport=sport, dport=dport, flags=0x02, seq=seq), attacker, victim, 6)
                ),
            )
        )
        frames.append(
            (
                t + 9_000_000,
                ethernet(
                    ipv4(
                        tcp(sport=dport, dport=sport, flags=0x12, seq=1),
                        victim,
                        attacker,
                        6,
                        ttl=60,
                    )
                ),
            )
        )
        t += 18_000_000
        header = b"GET / HTTP/1.1\r\nHost: target\r\n"
        frames.append(
            (
                t,
                ethernet(
                    ipv4(
                        tcp(header, sport=sport, dport=dport, flags=0x18, seq=seq),
                        attacker,
                        victim,
                        6,
                    )
                ),
            )
        )
        seq += len(header)
        while t < end_s * S:
            t += int(write_interval_s * S * rng.uniform(0.85, 1.15))
            chunk = f"X-{rng.randint(1000, 9999)}: pad\r\n".encode()
            frames.append(
                (
                    t,
                    ethernet(
                        ipv4(
                            tcp(chunk, sport=sport, dport=dport, flags=0x18, seq=seq),
                            attacker,
                            victim,
                            6,
                        )
                    ),
                )
            )
            seq += len(chunk)
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.DDOS_SLOW_HTTP,
        src=attacker,
        dst=victim,
        dport=dport,
        start_s=start_s,
        end_s=end_s,
        params={"sockets": sockets, "write_interval_s": write_interval_s},
    )
