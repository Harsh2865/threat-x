"""DGA lookups and DNS tunnelling.

Two different problems that share a parser. A DGA host queries hundreds of
distinct registered domains that mostly do not resolve; a tunnel queries one
registered domain with hundreds of distinct long subdomains that all do.

Four DGA families are implemented so an entire family can be held out of
training and the model tested on an algorithm it has never seen. The wordlist
family exists to defeat entropy features on purpose, because dictionary DGAs do
that in the wild and pretending otherwise would make the evaluation dishonest.
"""

from __future__ import annotations

import base64
import random

from synth.manifest import Episode
from synth.protocols import Frame, dns_exchange
from threatx.contracts.enums import ThreatClass

S = 1_000_000_000

TLDS = ["com", "net", "info", "biz", "top", "xyz", "ru", "cc"]

WORDS = [
    "amber",
    "castle",
    "river",
    "silent",
    "copper",
    "meadow",
    "winter",
    "harbor",
    "falcon",
    "granite",
    "velvet",
    "orchid",
    "cobalt",
    "lantern",
    "willow",
    "quartz",
]


def _lcg(seed: int, n: int, length: int, alphabet: str) -> list[str]:
    out, state = [], seed
    for _ in range(n):
        name = []
        for _ in range(length):
            state = (state * 1103515245 + 12345) & 0x7FFFFFFF
            name.append(alphabet[state % len(alphabet)])
        out.append("".join(name))
        state = (state * 22695477 + 1) & 0x7FFFFFFF
    return out


def dga_names(family: str, n: int, rng: random.Random) -> list[str]:
    seed = rng.randint(1, 2**30)
    if family == "banjori":
        return [f"{s}.{rng.choice(TLDS)}" for s in _lcg(seed, n, 12, "abcdefghijklmnopqrstuvwxyz")]
    if family == "cryptolocker":
        return [f"{s}.{rng.choice(TLDS)}" for s in _lcg(seed, n, 16, "abcdefghijklmnopqrstuvwxyz")]
    if family == "ramnit":
        return [
            f"{s}.{rng.choice(TLDS)}"
            for s in _lcg(seed, n, 10, "abcdefghijklmnopqrstuvwxyz0123456789")
        ]
    if family == "suppobox":
        # Dictionary DGA: real words, low entropy, invisible to n-gram scoring.
        return [f"{rng.choice(WORDS)}{rng.choice(WORDS)}.{rng.choice(TLDS[:3])}" for _ in range(n)]
    raise ValueError(f"unknown DGA family: {family}")


def dga_domain(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    src = params.get("src", "10.4.19.55")
    resolver = params.get("resolver", "10.4.0.53")
    family = str(params.get("family", "cryptolocker"))
    count = int(params.get("count", 220))
    hit_rate = float(params.get("hit_rate", 0.02))

    names = dga_names(family, count, rng)
    frames: list[Frame] = []
    span = max(end_s - start_s, 0.001)
    for i, name in enumerate(names):
        t = int((start_s + span * i / count) * S)
        resolves = rng.random() < hit_rate
        frames.extend(
            dns_exchange(
                t,
                src,
                resolver,
                rng.randint(30000, 60000),
                name,
                rcode=0 if resolves else 3,
                answer=b"\x5d\xb8\xd8\x22" if resolves else b"",
            )
        )
        # A failed lookup is retried, which is the egress-only stand-in for the
        # NXDOMAIN we would otherwise never see.
        if not resolves and rng.random() < 0.4:
            frames.extend(
                dns_exchange(
                    t + rng.randint(800, 1600) * 1_000_000,
                    src,
                    resolver,
                    rng.randint(30000, 60000),
                    name,
                    rcode=3,
                    answer=b"",
                )
            )
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.DGA_DOMAIN,
        src=src,
        dst=resolver,
        dport=53,
        start_s=start_s,
        end_s=end_s,
        params={"dga_family": family, "count": count, "hit_rate": hit_rate},
    )


def dns_tunneling(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    """iodine/dnscat2 shape: fixed parent domain, data in the subdomains."""
    src = params.get("src", "10.4.19.61")
    resolver = params.get("resolver", "10.4.0.53")
    parent = str(params.get("parent", "t.exfil-dns.net"))
    qps = float(params.get("qps", 12))
    label_len = int(params.get("label_len", 48))
    qtype = int(params.get("qtype", 16))  # TXT

    frames: list[Frame] = []
    t = start_s * S
    step = S / max(qps, 0.001)
    queries = 0
    while t < end_s * S:
        raw = bytes(rng.getrandbits(8) for _ in range((label_len * 5) // 8))
        label = base64.b32encode(raw).decode().rstrip("=").lower()[:label_len]
        qname = f"{label}.{parent}"
        frames.extend(
            dns_exchange(
                int(t),
                src,
                resolver,
                rng.randint(30000, 60000),
                qname,
                qtype=qtype,
                answer=bytes(rng.getrandbits(8) for _ in range(rng.randint(90, 200))),
            )
        )
        queries += 1
        t += step * rng.uniform(0.8, 1.2)
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.DNS_TUNNELING,
        src=src,
        dst=resolver,
        dport=53,
        start_s=start_s,
        end_s=end_s,
        params={"parent": parent, "qps": qps, "label_len": label_len, "queries": queries},
    )
