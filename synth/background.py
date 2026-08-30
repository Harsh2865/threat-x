"""Benign background traffic.

The hard negatives are the point of this module. A beacon detector that has
never seen an NTP client or a Modbus poll is not a detector, and an exfiltration
detector that has never seen a backup job will alert on every backup job. Each
generator below that exists specifically to be mistaken for an attack is tagged
in the manifest's hard_negatives list, so the evaluation can say out loud what it
was tested against.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from synth.protocols import Frame, dns_exchange, tcp_session, tls_session
from threatx.testing.pcapgen import ethernet, ipv4, udp

S = 1_000_000_000

POPULAR_DOMAINS = [
    "google.com",
    "youtube.com",
    "microsoft.com",
    "windowsupdate.com",
    "office.com",
    "cloudflare.com",
    "amazonaws.com",
    "github.com",
    "stackoverflow.com",
    "wikipedia.org",
    "linkedin.com",
    "zoom.us",
    "slack.com",
    "adobe.com",
    "apple.com",
    "nic.in",
    "gov.in",
    "sbi.co.in",
    "irctc.co.in",
    "ndtv.com",
]

#: Random-looking but entirely legitimate. These are the hard negative for DGA:
#: high-entropy labels that an entropy threshold alone will flag.
CDN_HOSTS = [
    "d2k3f9x1qm.cloudfront.net",
    "a7f3b21c9e.akamaiedge.net",
    "x4m2v8kq1p.fastly.net",
    "e91c7fa32b.azureedge.net",
    "k8s7d2n4vq.googleusercontent.com",
]


@dataclass
class BackgroundConfig:
    clients: int = 24
    web_sessions_per_client_per_min: float = 6.0
    ntp_clients: int = 6
    modbus_pollers: int = 4
    telemetry_agents: int = 8
    update_checkers: int = 5
    backup_hosts: int = 1
    cdn_clients: int = 6
    resolver: str = "10.4.0.53"
    ntp_server: str = "10.4.0.123"
    plc_hosts: list[str] = field(default_factory=lambda: ["10.4.30.11", "10.4.30.12"])
    backup_target: str = "52.216.40.10"


def _client_ips(n: int, third: int = 19) -> list[str]:
    return [f"10.4.{third}.{20 + i}" for i in range(n)]


def _server_ip(rng: random.Random) -> str:
    return (
        f"{rng.choice([23, 93, 104, 142, 172])}.{rng.randint(1, 250)}."
        f"{rng.randint(1, 250)}.{rng.randint(1, 250)}"
    )


def web_browsing(rng: random.Random, duration_s: float, cfg: BackgroundConfig) -> list[Frame]:
    """Bursty TLS sessions with realistic size and timing spread."""
    frames: list[Frame] = []
    for client in _client_ips(cfg.clients):
        t = rng.uniform(0, 20) * S
        while t < duration_s * S:
            domain = rng.choice(POPULAR_DOMAINS)
            server = _server_ip(rng)
            sport = rng.randint(49152, 65535)
            frames.extend(
                dns_exchange(int(t), client, cfg.resolver, rng.randint(30000, 60000), domain)
            )
            # A page load: one request, a burst of responses, then keep-alive idle.
            exchanges = [("c", rng.randint(300, 900), 15_000_000)]
            for _ in range(rng.randint(3, 12)):
                exchanges.append(
                    ("s", int(rng.lognormvariate(7.5, 1.1)), rng.randint(2, 40) * 1_000_000)
                )
                if rng.random() < 0.3:
                    exchanges.append(("c", rng.randint(80, 400), rng.randint(5, 60) * 1_000_000))
            frames.extend(
                tls_session(
                    int(t) + 25_000_000,
                    client,
                    server,
                    sport,
                    domain,
                    exchanges,
                    profile=rng.choice(["chrome", "chrome", "firefox"]),
                    rng=rng,
                )
            )
            gap = rng.expovariate(cfg.web_sessions_per_client_per_min / 60.0)
            t += max(0.4, gap) * S
    return frames


def ntp_clients(rng: random.Random, duration_s: float, cfg: BackgroundConfig) -> list[Frame]:
    """Exactly periodic, tiny, single destination. The classic beacon lookalike."""
    frames: list[Frame] = []
    for client in _client_ips(cfg.ntp_clients, third=21):
        sport = rng.randint(30000, 60000)
        t = rng.uniform(0, 64) * S
        while t < duration_s * S:
            payload = bytes([0x1B]) + bytes(47)
            frames.append(
                (
                    int(t),
                    ethernet(
                        ipv4(udp(payload, sport=sport, dport=123), client, cfg.ntp_server, 17)
                    ),
                )
            )
            frames.append(
                (
                    int(t) + 3_000_000,
                    ethernet(
                        ipv4(
                            udp(bytes(48), sport=123, dport=sport),
                            cfg.ntp_server,
                            client,
                            17,
                            ttl=60,
                        )
                    ),
                )
            )
            t += 64 * S
    return frames


def modbus_polling(rng: random.Random, duration_s: float, cfg: BackgroundConfig) -> list[Frame]:
    """OT polling: one-second cadence, identical payload sizes, forever.

    More periodic than any implant and completely benign, which makes it the
    hardest negative we have for the beacon detector.
    """
    frames: list[Frame] = []
    for i in range(cfg.modbus_pollers):
        hmi = f"10.4.30.{100 + i}"
        plc = cfg.plc_hosts[i % len(cfg.plc_hosts)]
        sport = 40000 + i
        t = rng.uniform(0, 1) * S
        exchanges = []
        while t < duration_s * S:
            exchanges.append(("c", 12, S))
            exchanges.append(("s", 11, 4_000_000))
            t += S
        frames.extend(tcp_session(0, hmi, plc, sport, 502, exchanges, close=False))
    return frames


def telemetry_heartbeat(
    rng: random.Random, duration_s: float, cfg: BackgroundConfig
) -> list[Frame]:
    """Monitoring agents checking in every five minutes with slight jitter."""
    frames: list[Frame] = []
    collector = "10.4.0.90"
    for client in _client_ips(cfg.telemetry_agents, third=22):
        t = rng.uniform(0, 300) * S
        while t < duration_s * S:
            sport = rng.randint(49152, 65535)
            frames.extend(
                tcp_session(
                    int(t),
                    client,
                    collector,
                    sport,
                    8086,
                    [("c", rng.randint(700, 900), 5_000_000), ("s", 120, 8_000_000)],
                )
            )
            t += 300 * S * rng.uniform(0.97, 1.03)
    return frames


def update_checks(rng: random.Random, duration_s: float, cfg: BackgroundConfig) -> list[Frame]:
    """Software update polls: periodic, but hours apart and variable in size."""
    frames: list[Frame] = []
    for client in _client_ips(cfg.update_checkers, third=23):
        t = rng.uniform(0, 600) * S
        while t < duration_s * S:
            server = _server_ip(rng)
            frames.extend(
                dns_exchange(
                    int(t), client, cfg.resolver, rng.randint(30000, 60000), "windowsupdate.com"
                )
            )
            frames.extend(
                tls_session(
                    int(t) + 20_000_000,
                    client,
                    server,
                    rng.randint(49152, 65535),
                    "windowsupdate.com",
                    [("c", 400, 10_000_000), ("s", rng.randint(1200, 40000), 60_000_000)],
                    rng=rng,
                )
            )
            t += rng.uniform(1800, 3600) * S
    return frames


def backup_job(rng: random.Random, duration_s: float, cfg: BackgroundConfig) -> list[Frame]:
    """Large sustained outbound transfer to cloud storage.

    Byte-for-byte this looks exactly like exfiltration. The difference is that it
    goes to a known destination on a schedule, which is what the per-host
    baseline has to learn.
    """
    frames: list[Frame] = []
    if not cfg.backup_hosts:
        return frames
    start = duration_s * 0.45
    for i in range(cfg.backup_hosts):
        host = f"10.4.19.{200 + i}"
        exchanges = []
        for _ in range(220):
            exchanges.append(("c", rng.randint(40000, 120000), rng.randint(20, 90) * 1_000_000))
            exchanges.append(("s", rng.randint(60, 200), 6_000_000))
        frames.extend(
            tls_session(
                int(start * S),
                host,
                cfg.backup_target,
                rng.randint(49152, 65535),
                "s3.ap-south-1.amazonaws.com",
                exchanges,
                rng=rng,
            )
        )
    return frames


def cdn_churn(rng: random.Random, duration_s: float, cfg: BackgroundConfig) -> list[Frame]:
    """Many short flows to many destinations. The scan lookalike.

    Also emits high-entropy CDN hostnames, which is the DGA lookalike.
    """
    frames: list[Frame] = []
    for client in _client_ips(cfg.cdn_clients, third=24):
        t = rng.uniform(0, 10) * S
        while t < duration_s * S:
            host = rng.choice(CDN_HOSTS)
            frames.extend(
                dns_exchange(int(t), client, cfg.resolver, rng.randint(30000, 60000), host)
            )
            for _ in range(rng.randint(2, 6)):
                frames.extend(
                    tls_session(
                        int(t) + rng.randint(10, 200) * 1_000_000,
                        client,
                        _server_ip(rng),
                        rng.randint(49152, 65535),
                        host,
                        [("c", 350, 8_000_000), ("s", rng.randint(400, 9000), 25_000_000)],
                        rng=rng,
                    )
                )
            t += rng.uniform(3, 25) * S
    return frames


HARD_NEGATIVES = [
    "ntp_clients: exactly periodic 64 s, single destination",
    "modbus_polling: 1 s OT poll loop, identical payload sizes",
    "telemetry_heartbeat: 300 s check-in with jitter",
    "update_checks: periodic polls hours apart",
    "backup_job: large sustained outbound transfer to cloud storage",
    "cdn_churn: many short flows to many destinations",
    "cdn_hostnames: high-entropy labels that are entirely legitimate",
]

GENERATORS = {
    "web": web_browsing,
    "ntp": ntp_clients,
    "modbus": modbus_polling,
    "telemetry": telemetry_heartbeat,
    "updates": update_checks,
    "backup": backup_job,
    "cdn": cdn_churn,
}


def generate(
    rng: random.Random,
    duration_s: float,
    cfg: BackgroundConfig,
    enabled: list[str] | None = None,
) -> tuple[list[Frame], list[str]]:
    """Return (frames, benign_host_list)."""
    frames: list[Frame] = []
    for name, fn in GENERATORS.items():
        if enabled is not None and name not in enabled:
            continue
        frames.extend(fn(rng, duration_s, cfg))
    hosts = sorted(
        {
            *_client_ips(cfg.clients),
            *_client_ips(cfg.ntp_clients, 21),
            *_client_ips(cfg.telemetry_agents, 22),
            *_client_ips(cfg.update_checkers, 23),
            *_client_ips(cfg.cdn_clients, 24),
        }
    )
    return frames, hosts
