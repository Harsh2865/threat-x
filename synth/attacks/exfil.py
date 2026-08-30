"""Data exfiltration.

Bulk transfer is easy. The low-and-slow variant is the one worth generating:
it sits under any fixed threshold and is only visible against the host's own
baseline, which is exactly the case that makes per-host EWMA worth the trouble.
"""

from __future__ import annotations

import random

from synth.manifest import Episode
from synth.protocols import Frame, tls_session
from threatx.contracts.enums import ThreatClass

S = 1_000_000_000


def data_exfiltration(
    rng: random.Random, ep_id: str, start_s: float, end_s: float, params: dict
) -> tuple[list[Frame], Episode]:
    src = params.get("src", "10.4.19.36")
    dst = params.get("dst", "91.219.236.14")
    sni = str(params.get("sni", "files-transfer-eu.net"))
    total_mb = float(params.get("total_mb", 240))
    mode = str(params.get("mode", "bulk"))  # bulk | slow

    total_bytes = int(total_mb * 1024 * 1024)
    frames: list[Frame] = []
    span = max(end_s - start_s, 0.001)

    if mode == "bulk":
        chunks = 400
        per_chunk = total_bytes // chunks
        exchanges = []
        for _ in range(chunks):
            exchanges.append(("c", per_chunk, int(span * S / chunks)))
            exchanges.append(("s", rng.randint(50, 120), 4_000_000))
        frames.extend(
            tls_session(
                int(start_s * S), src, dst, rng.randint(49152, 65535), sni, exchanges, rng=rng
            )
        )
        sessions = 1
    else:
        # Many small sessions spread thin: each one is unremarkable, the
        # aggregate is not.
        sessions = int(params.get("sessions", 60))
        per_session = total_bytes // sessions
        for i in range(sessions):
            t = start_s + span * i / sessions
            exchanges = []
            for _ in range(6):
                exchanges.append(("c", per_session // 6, rng.randint(200, 900) * 1_000_000))
                exchanges.append(("s", rng.randint(40, 90), 5_000_000))
            frames.extend(
                tls_session(
                    int(t * S), src, dst, rng.randint(49152, 65535), sni, exchanges, rng=rng
                )
            )

    return frames, Episode(
        episode_id=ep_id,
        family=ThreatClass.DATA_EXFILTRATION,
        src=src,
        dst=dst,
        dport=443,
        start_s=start_s,
        end_s=end_s,
        params={"total_mb": total_mb, "mode": mode, "sessions": sessions, "sni": sni},
    )
