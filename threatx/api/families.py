"""What the dashboard is allowed to ask the synthesiser for.

The parameters here are the ones the attack builders in `synth/attacks/`
actually read; anything else would be accepted and silently ignored, which is
worse than refusing it. Ranges are what stays recognisable as the family: a
beacon with a two-hour period is not something a detector should be expected to
find inside a demo, and a flood at ten packets a second is not a flood.

Each entry also carries the kill-chain stage and the MITRE tactic the class maps
to, so the control that launches a thing and the incident view that explains it
are naming it the same way.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Param:
    name: str
    label: str
    kind: str  # "int" | "float" | "text" | "choice"
    default: float | int | str
    minimum: float | None = None
    maximum: float | None = None
    step: float | None = None
    choices: tuple[str, ...] = ()
    help: str = ""


@dataclass(frozen=True)
class Family:
    name: str
    label: str
    stage: str
    tactic: str
    blurb: str
    params: tuple[Param, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "label": self.label,
            "stage": self.stage,
            "tactic": self.tactic,
            "blurb": self.blurb,
            "params": [asdict(p) for p in self.params],
        }


_RATE = "How hard it is pushed. Higher is easier to see and easier to catch."

ATTACK_FAMILIES: tuple[Family, ...] = (
    Family(
        "recon_horizontal_scan",
        "Horizontal scan",
        "reconnaissance",
        "TA0043",
        "One port swept across a whole subnet, looking for anything answering.",
        (
            Param("hosts", "Hosts swept", "int", 254, 16, 254, 1, help="Addresses touched."),
            Param("rate", "Probes / sec", "float", 120, 10, 400, 10, help=_RATE),
            Param("dport", "Port", "int", 445, 1, 65535, 1, help="The service hunted for."),
        ),
    ),
    Family(
        "recon_vertical_scan",
        "Vertical scan",
        "reconnaissance",
        "TA0043",
        "Every port on a single host, mapping what it runs.",
        (
            Param("ports", "Ports probed", "int", 1000, 50, 4000, 50),
            Param("rate", "Probes / sec", "float", 200, 10, 600, 10, help=_RATE),
        ),
    ),
    Family(
        "recon_slow_scan",
        "Slow scan",
        "reconnaissance",
        "TA0043",
        "The same sweep, paced under a one-minute window to stay below rate rules.",
        (
            Param(
                "rate",
                "Probes / sec",
                "float",
                0.3,
                0.05,
                2.0,
                0.05,
                help="Deliberately low. This is the one a threshold misses.",
            ),
        ),
    ),
    Family(
        "c2_beaconing",
        "C2 beaconing",
        "command and control",
        "TA0011",
        "A periodic check-in to one destination, near-identical every time.",
        (
            Param("period_s", "Period (s)", "float", 30, 5, 300, 5, help="Time between check-ins."),
            Param(
                "jitter_pct",
                "Jitter",
                "float",
                0.18,
                0.0,
                0.6,
                0.02,
                help="Randomness added to the period. More jitter is harder to detect.",
            ),
            Param("payload_bytes", "Payload (B)", "int", 512, 64, 4096, 64),
        ),
    ),
    Family(
        "encrypted_c2",
        "Encrypted C2",
        "command and control",
        "TA0011",
        "TLS to an unremarkable-looking host, given away by the client stack, not the content.",
        (
            Param(
                "tls_profile",
                "Client stack",
                "choice",
                "go_implant",
                choices=("go_implant", "python_requests", "chrome"),
                help="Whose TLS fingerprint the client presents.",
            ),
            Param("sni", "SNI", "text", "cdn-eu-metrics.net"),
        ),
    ),
    Family(
        "dga_domain",
        "DGA lookups",
        "command and control",
        "TA0011",
        "A generated domain list queried until one resolves.",
        (
            Param("count", "Domains", "int", 220, 20, 800, 20),
            Param(
                "family",
                "Generator",
                "choice",
                "cryptolocker",
                choices=("cryptolocker", "suppobox", "necurs"),
                help="suppobox builds names from real words, so entropy will not find it.",
            ),
        ),
    ),
    Family(
        "dns_tunneling",
        "DNS tunnelling",
        "exfiltration",
        "TA0010",
        "Data carried out in subdomain labels under one parent.",
        (
            Param("qps", "Queries / sec", "float", 12, 1, 60, 1, help=_RATE),
            Param("label_len", "Label length", "int", 48, 10, 63, 1, help="Bytes per query."),
        ),
    ),
    Family(
        "data_exfiltration",
        "Data exfiltration",
        "exfiltration",
        "TA0010",
        "An unusual volume leaving for one outside destination.",
        (
            Param("total_mb", "Volume (MB)", "float", 240, 10, 2000, 10),
            Param(
                "mode",
                "Shape",
                "choice",
                "bulk",
                choices=("bulk", "slow"),
                help="bulk moves it at once; slow drips it to stay under a volume rule.",
            ),
        ),
    ),
    Family(
        "ddos_syn_flood",
        "SYN flood",
        "impact",
        "TA0040",
        "Half-open connections from spoofed sources until the table fills.",
        (
            Param("pps", "Packets / sec", "float", 4000, 200, 20000, 200, help=_RATE),
            Param("dport", "Target port", "int", 80, 1, 65535, 1),
        ),
    ),
    Family(
        "ddos_udp_amplification",
        "UDP amplification",
        "impact",
        "TA0040",
        "Small queries to reflectors, large answers aimed at the victim.",
        (
            Param("pps", "Packets / sec", "float", 2500, 200, 15000, 100, help=_RATE),
            Param("reflectors", "Reflectors", "int", 12, 2, 64, 1),
            Param(
                "service_port",
                "Reflected service",
                "int",
                53,
                1,
                65535,
                1,
                help="53 DNS, 123 NTP, 11211 memcached.",
            ),
        ),
    ),
    Family(
        "ddos_slow_http",
        "Slow HTTP",
        "impact",
        "TA0040",
        "Many sockets held open and fed a byte at a time.",
        (
            Param("sockets", "Sockets", "int", 180, 20, 800, 20),
            Param("write_interval_s", "Write every (s)", "float", 12, 1, 60, 1),
        ),
    ),
)

FAMILY_NAMES = frozenset(f.name for f in ATTACK_FAMILIES)
