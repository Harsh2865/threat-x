"""DNS question-section features.

The question section is cleartext by protocol design, so reading it is
observation rather than decryption, and PayloadBudgetGuard caps how much of it
ever reaches this module.

Two different problems are served from the same parse. A DGA host queries many
distinct registered domains that mostly fail; a tunnel queries one registered
domain with many long subdomains that all succeed. The per-query features below
feed the first, the per-client aggregates feed the second.
"""

from __future__ import annotations

import math
import zlib
from collections import defaultdict, deque
from dataclasses import dataclass, field

from threatx.contracts.enums import CaptureMode, Fidelity
from threatx.contracts.features import REGISTRY, FeatureSpec
from threatx.contracts.observation import Observation
from threatx.features.plane_c.ngram import bigram_model, trigram_model
from threatx.features.plane_c.suffixes import split_domain

NS = 1_000_000_000
VOWELS = frozenset("aeiou")
HEX = frozenset("0123456789abcdef")

#: Record types that carry more payload than a lookup needs. Tunnels favour them.
TUNNEL_QTYPES = frozenset({10, 16, 5, 15, 99})  # NULL, TXT, CNAME, MX, SPF
QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 10: "NULL", 33: "SRV"}


@dataclass(slots=True)
class DnsQuery:
    qname: str
    qtype: int
    subdomain: str
    registered_domain: str
    suffix: str
    is_response: bool
    rcode: int


def parse_question(obs: Observation) -> DnsQuery | None:
    """Read the question section out of an observation's payload slice."""
    if obs.payload_kind != "dns" or not obs.payload_slice:
        return None
    buf = obs.payload_slice
    if len(buf) < 13:
        return None
    flags = int.from_bytes(buf[2:4], "big")
    qdcount = int.from_bytes(buf[4:6], "big")
    if qdcount < 1:
        return None
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F

    labels: list[str] = []
    off = 12
    for _ in range(64):
        if off >= len(buf):
            return None
        length = buf[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0:  # compression pointer: never valid in a question
            return None
        off += 1
        if off + length > len(buf):
            return None
        labels.append(buf[off : off + length].decode("ascii", "replace"))
        off += length
    if not labels:
        return None
    qtype = int.from_bytes(buf[off : off + 2], "big") if off + 2 <= len(buf) else 0

    qname = ".".join(labels).lower()
    sub, registered, suffix = split_domain(qname)
    return DnsQuery(qname, qtype, sub, registered, suffix, is_response, rcode)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def longest_consonant_run(text: str) -> int:
    best = run = 0
    for ch in text:
        if ch.isalpha() and ch not in VOWELS:
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def lz_ratio(text: str) -> float:
    """Compressibility. Random strings compress badly, real words compress well."""
    if not text:
        return 0.0
    raw = text.encode()
    return len(zlib.compress(raw, 6)) / max(len(raw), 1)


def query_features(q: DnsQuery) -> dict[str, float]:
    """Per-query string features, computed over the label the attacker controls."""
    label = q.subdomain.replace(".", "") or q.registered_domain.split(".")[0]
    alpha = [c for c in label if c.isalpha()]
    return {
        "dns_qname_len": len(q.qname),
        "dns_label_count": q.qname.count(".") + 1,
        "dns_max_label_len": max((len(p) for p in q.qname.split(".")), default=0),
        "dns_subdomain_len": len(q.subdomain),
        "dns_qname_entropy": shannon_entropy(label),
        "dns_digit_ratio": sum(c.isdigit() for c in label) / max(len(label), 1),
        "dns_hex_ratio": sum(c in HEX for c in label) / max(len(label), 1),
        "dns_vowel_ratio": sum(c in VOWELS for c in alpha) / max(len(alpha), 1),
        "dns_consonant_run_max": longest_consonant_run(label),
        "dns_lz_ratio": lz_ratio(label),
        "dns_bigram_loglik": bigram_model().log_likelihood(label),
        "dns_trigram_loglik": trigram_model().log_likelihood(label),
        "dns_qtype": float(q.qtype),
        "dns_is_tunnel_qtype": float(q.qtype in TUNNEL_QTYPES),
    }


@dataclass
class ClientDnsState:
    """Per-client aggregates over a rolling history of queries."""

    queries: deque[tuple[int, str, str, int, int]] = field(
        default_factory=lambda: deque(maxlen=2048)
    )

    def add(self, ts_ns: int, q: DnsQuery) -> None:
        self.queries.append((ts_ns, q.qname, q.registered_domain, q.qtype, q.rcode))

    def features(self, now_ns: int, window_s: float = 60.0) -> dict[str, float]:
        cutoff = now_ns - int(window_s * NS)
        recent = [q for q in self.queries if q[0] >= cutoff]
        if not recent:
            return {
                "dns_queries_per_min": 0.0,
                "dns_unique_qnames_per_min": 0.0,
                "dns_unique_registered_domains": 0.0,
                "dns_max_subdomains_per_parent": 0.0,
                "dns_mean_subdomain_len_per_parent": 0.0,
                "dns_repeat_query_frac": 0.0,
                "dns_tunnel_qtype_share": 0.0,
                "dns_failure_frac": 0.0,
            }
        qnames = [q[1] for q in recent]
        parents: dict[str, set[str]] = defaultdict(set)
        for _, qname, parent, _, _ in recent:
            parents[parent].add(qname)
        busiest = max(parents.values(), key=len) if parents else set()
        sub_lens = [len(n) - len(p) for _, n, p, _, _ in recent if len(n) > len(p)]
        unique = len(set(qnames))
        return {
            "dns_queries_per_min": len(recent) * 60.0 / window_s,
            "dns_unique_qnames_per_min": unique * 60.0 / window_s,
            "dns_unique_registered_domains": float(len(parents)),
            "dns_max_subdomains_per_parent": float(len(busiest)),
            "dns_mean_subdomain_len_per_parent": (
                sum(sub_lens) / len(sub_lens) if sub_lens else 0.0
            ),
            # A client retrying the same name is telling us the lookup failed,
            # which is the egress-only stand-in for an NXDOMAIN we cannot see.
            "dns_repeat_query_frac": 1.0 - unique / len(recent),
            "dns_tunnel_qtype_share": sum(q[3] in TUNNEL_QTYPES for q in recent) / len(recent),
            "dns_failure_frac": sum(q[4] == 3 for q in recent) / len(recent),
        }


class DnsTracker:
    """Per-client DNS state, LRU-bounded.

    Also learns which hosts are resolvers, because a resolver looks exactly like
    the busiest DGA client on the network from a client-side view.
    """

    def __init__(
        self, capacity: int = 50_000, window_s: float = 60.0, resolver_min_clients: int = 8
    ) -> None:
        from collections import OrderedDict

        self.capacity = capacity
        self.window_s = window_s
        self._clients: OrderedDict[str, ClientDnsState] = OrderedDict()
        self.evictions = 0
        self.queries_seen = 0
        # A resolver relays the whole network's lookups, so by every per-client
        # measure it is the most prolific DGA client on the link. Measured on
        # CTU-13 scenario 9, where the CVUT resolver accounted for 75 of the 79
        # false positives. Hosts that answer queries for several distinct
        # clients are recorded here and excluded from client-side attribution:
        # the queries are real, they are simply not this host's.
        self.resolver_min_clients = resolver_min_clients
        self._served: dict[str, set[str]] = {}

    def is_resolver(self, host: str) -> bool:
        """Whether this host answers DNS for several distinct clients."""
        return len(self._served.get(host, ())) >= self.resolver_min_clients

    def observe(self, obs: Observation) -> tuple[DnsQuery, dict[str, float]] | None:
        q = parse_question(obs)
        if q is None or q.is_response:
            return None
        self.queries_seen += 1
        client = obs.src_ip
        # Whoever this query was sent to is answering for this client.
        if obs.dst_port == 53 and obs.dst_ip:
            served = self._served.setdefault(obs.dst_ip, set())
            if len(served) <= self.resolver_min_clients:
                served.add(client)
        st = self._clients.get(client)
        if st is None:
            if len(self._clients) >= self.capacity:
                self._clients.popitem(last=False)
                self.evictions += 1
            st = ClientDnsState()
            self._clients[client] = st
        else:
            self._clients.move_to_end(client)
        st.add(obs.ts_ns, q)
        feats = query_features(q)
        feats.update(st.features(obs.ts_ns, self.window_s))
        return q, feats

    def __len__(self) -> int:
        return len(self._clients)


_PER_QUERY = {
    "dns_qname_len": ("int", "length of the queried name", "chars"),
    "dns_label_count": ("int", "number of dot-separated labels", "count"),
    "dns_max_label_len": ("int", "longest label; tunnels run near the 63-byte limit", "chars"),
    "dns_subdomain_len": ("int", "length of the attacker-controlled part", "chars"),
    "dns_qname_entropy": ("float", "Shannon entropy of the controlled label", "bits"),
    "dns_digit_ratio": ("float", "digit fraction of the label", "ratio"),
    "dns_hex_ratio": ("float", "hex-character fraction", "ratio"),
    "dns_vowel_ratio": ("float", "vowel fraction; dictionary DGAs stay high", "ratio"),
    "dns_consonant_run_max": ("int", "longest consonant run", "chars"),
    "dns_lz_ratio": ("float", "compressed size over raw; random text compresses badly", "ratio"),
    "dns_bigram_loglik": ("float", "mean log2 bigram probability under a benign model", "log2"),
    "dns_trigram_loglik": ("float", "mean log2 trigram probability", "log2"),
    "dns_qtype": ("categorical", "query type", ""),
    "dns_is_tunnel_qtype": ("bool", "TXT, NULL, CNAME, MX or SPF", "bool"),
}

_PER_CLIENT = {
    "dns_queries_per_min": ("float", "query rate for this client", "1/min"),
    "dns_unique_qnames_per_min": ("float", "distinct names per minute; the DGA signal", "1/min"),
    "dns_unique_registered_domains": ("float", "distinct registered domains queried", "count"),
    "dns_max_subdomains_per_parent": (
        "float",
        "most subdomains under one registered domain; the tunnelling signal",
        "count",
    ),
    "dns_mean_subdomain_len_per_parent": ("float", "mean subdomain length", "chars"),
    "dns_repeat_query_frac": (
        "float",
        "repeated lookups, which imply failures we cannot see directly",
        "ratio",
    ),
    "dns_tunnel_qtype_share": ("float", "share of queries using tunnel-friendly types", "ratio"),
    "dns_failure_frac": (
        "float",
        "NXDOMAIN share; only observable when responses are captured",
        "ratio",
        frozenset({CaptureMode.BIDIRECTIONAL, CaptureMode.INGRESS_ONLY}),
    ),
}


def _register() -> None:
    for name, spec in _PER_QUERY.items():
        REGISTRY.register(
            FeatureSpec(
                name=name,
                plane="C",
                dtype=spec[0],
                description=spec[1],
                unit=spec[2],
                min_fidelity=Fidelity.FULL_PACKET,
            )
        )
    for name, spec in _PER_CLIENT.items():
        modes = spec[3] if len(spec) > 3 else frozenset(CaptureMode)
        REGISTRY.register(
            FeatureSpec(
                name=name,
                plane="C",
                dtype=spec[0],
                description=spec[1],
                unit=spec[2],
                valid_modes=modes,
                min_fidelity=Fidelity.FULL_PACKET,
            )
        )


_register()
DNS_FEATURE_NAMES: tuple[str, ...] = tuple(_PER_QUERY) + tuple(_PER_CLIENT)
