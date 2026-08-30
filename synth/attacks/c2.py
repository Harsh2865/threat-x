"""Command and control check-ins.

Jitter widens the peak but does not remove it, which is the whole basis of
periodicity detection. The jitter parameter is what the robustness sweep walks
from 0 to 50% to find where detection actually falls over.
"""

from __future__ import annotations

import random

from synth.manifest import Episode
from synth.protocols import Frame, tcp_session, tls_session
from threatx.contracts.enums import ThreatClass

S = 1_000_000_000


def beaconing(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    """Plain periodic check-in with near-identical payload sizes."""
    src = params.get("src", "10.4.19.32")
    dst = params.get("dst", "185.203.116.44")
    dport = int(params.get("dport", 8080))
    period_s = float(params.get("period_s", 60))
    jitter = float(params.get("jitter_pct", 0.15))
    payload = int(params.get("payload_bytes", 512))
    reply = int(params.get("reply_bytes", 486))

    frames: list[Frame] = []
    t = start_s * S
    checkins = 0
    while t < end_s * S:
        frames.extend(
            tcp_session(
                int(t),
                src,
                dst,
                rng.randint(40000, 60000),
                dport,
                [
                    ("c", payload + rng.randint(-8, 8), 5_000_000),
                    ("s", reply + rng.randint(-6, 6), 40_000_000),
                ],
            )
        )
        checkins += 1
        t += period_s * S * (1.0 + rng.uniform(-jitter, jitter))
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.C2_BEACONING,
        src=src,
        dst=dst,
        dport=dport,
        start_s=start_s,
        end_s=end_s,
        params={
            "period_s": period_s,
            "jitter_pct": jitter,
            "payload_bytes": payload,
            "checkins": checkins,
        },
    )


def encrypted_c2(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    """The same check-in pattern wrapped in TLS with a non-browser stack.

    Two independent signals: a ClientHello no browser produces, and a packet
    size and timing sequence that looks nothing like page loading. The detector
    needs to survive losing either one, hence both are present.
    """
    src = params.get("src", "10.4.19.41")
    dst = params.get("dst", "45.147.230.19")
    sni = str(params.get("sni", "cdn-eu-metrics.net"))
    profile = str(params.get("tls_profile", "go_implant"))
    period_s = float(params.get("period_s", 45))
    jitter = float(params.get("jitter_pct", 0.2))
    payload = int(params.get("payload_bytes", 380))

    frames: list[Frame] = []
    t = start_s * S
    checkins = 0
    while t < end_s * S:
        frames.extend(
            tls_session(
                int(t),
                src,
                dst,
                rng.randint(40000, 60000),
                sni,
                [
                    ("c", payload + rng.randint(-10, 10), 8_000_000),
                    ("s", 240 + rng.randint(-8, 8), 55_000_000),
                ],
                profile=profile,
                rng=rng,
            )
        )
        checkins += 1
        t += period_s * S * (1.0 + rng.uniform(-jitter, jitter))
    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.ENCRYPTED_C2,
        src=src,
        dst=dst,
        dport=443,
        start_s=start_s,
        end_s=end_s,
        params={
            "period_s": period_s,
            "jitter_pct": jitter,
            "tls_profile": profile,
            "sni": sni,
            "checkins": checkins,
        },
    )
