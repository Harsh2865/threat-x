"""Attack generators, keyed by the threat class they produce."""

from __future__ import annotations

import random
from collections.abc import Callable

from synth.attacks.c2 import beaconing, encrypted_c2
from synth.attacks.ddos import slow_http, syn_flood, udp_amplification
from synth.attacks.dns_abuse import dga_domain, dns_tunneling
from synth.attacks.exfil import data_exfiltration
from synth.attacks.recon import horizontal_scan, slow_scan, vertical_scan
from synth.manifest import Episode
from synth.protocols import Frame

Generator = Callable[[random.Random, str, float, float, dict], tuple[list[Frame], Episode]]

ATTACKS: dict[str, Generator] = {
    "ddos_syn_flood": syn_flood,
    "ddos_udp_amplification": udp_amplification,
    "ddos_slow_http": slow_http,
    "recon_vertical_scan": vertical_scan,
    "recon_horizontal_scan": horizontal_scan,
    "recon_slow_scan": slow_scan,
    "c2_beaconing": beaconing,
    "encrypted_c2": encrypted_c2,
    "dga_domain": dga_domain,
    "dns_tunneling": dns_tunneling,
    "data_exfiltration": data_exfiltration,
}

__all__ = ["ATTACKS", "Generator"]
