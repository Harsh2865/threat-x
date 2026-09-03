"""TLS ClientHello metadata and JA3 fingerprinting.

The ClientHello is sent in the clear before any key exchange, so reading it is
observation, not decryption: we see exactly what the client broadcasts to
anyone on the path. Nothing after the handshake is touched.

The value is that a TLS stack is a fingerprint. Malware built on Go, or on a
custom OpenSSL, offers a cipher list and extension ordering no browser produces.
That signal is copyable, which is why the packet size and timing sequence sits
alongside it rather than behind it.
"""

from __future__ import annotations

import ipaddress
import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from hashlib import md5, sha256

from threatx.contracts.enums import Fidelity
from threatx.contracts.features import REGISTRY, FeatureSpec
from threatx.contracts.observation import Observation

#: GREASE values, which browsers insert at random to keep middleboxes honest.
#: They must be stripped before fingerprinting or the hash changes per session.
_GREASE = frozenset(
    (i << 8) | i
    for i in (
        0x0A,
        0x1A,
        0x2A,
        0x3A,
        0x4A,
        0x5A,
        0x6A,
        0x7A,
        0x8A,
        0x9A,
        0xAA,
        0xBA,
        0xCA,
        0xDA,
        0xEA,
        0xFA,
    )
)

EXT_SNI = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_ALPN = 0x0010
EXT_SESSION_TICKET = 0x0023


@dataclass(slots=True)
class ClientHello:
    version: int
    ciphers: list[int]
    extensions: list[int]
    groups: list[int]
    ec_point_formats: list[int]
    sni: str
    alpn: list[str]
    has_grease: bool
    session_ticket: bool

    def ja3(self) -> str:
        """The JA3 string, as published: version,ciphers,extensions,groups,formats."""
        return ",".join(
            (
                str(self.version),
                "-".join(str(c) for c in self.ciphers),
                "-".join(str(e) for e in self.extensions),
                "-".join(str(g) for g in self.groups),
                "-".join(str(f) for f in self.ec_point_formats),
            )
        )

    def ja3_hash(self) -> str:
        return md5(self.ja3().encode(), usedforsecurity=False).hexdigest()

    def sorted_fingerprint(self) -> str:
        """Order-independent fingerprint.

        JA3 breaks when a client shuffles its extension order, which some stacks
        now do deliberately. Hashing the sorted lists survives that. Named for
        what it is rather than claimed as JA4, whose extended variants carry
        their own licence terms.
        """
        body = (
            f"{self.version}|{sorted(self.ciphers)}|{sorted(self.extensions)}|{sorted(self.groups)}"
        )
        return sha256(body.encode()).hexdigest()[:16]

    def extension_order_hash(self) -> str:
        return sha256(",".join(str(e) for e in self.extensions).encode()).hexdigest()[:12]


def _u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("!H", buf, off)[0]


def parse_client_hello(payload: bytes) -> ClientHello | None:
    """Parse a ClientHello out of a TLS record. Returns None if it is not one."""
    if len(payload) < 45 or payload[0] != 0x16:
        return None
    return parse_client_hello_handshake(payload[5:])  # drop the record header


def parse_client_hello_handshake(payload: bytes) -> ClientHello | None:
    """Parse a ClientHello from bare handshake bytes, with no record framing.

    QUIC carries the handshake in CRYPTO frames and has no TLS record layer at
    all (RFC 9001 s4), so the record-based entry point above cannot reach it.
    Both paths end up here, which is the point: a ClientHello is the same
    structure whichever transport carried it, and so is its fingerprint.
    """
    try:
        off = 0
        if len(payload) < 40 or payload[off] != 0x01:  # handshake type: client_hello
            return None
        off += 4  # handshake type + 3-byte length
        version = _u16(payload, off)
        off += 2 + 32  # version + random
        session_len = payload[off]
        off += 1 + session_len

        cipher_len = _u16(payload, off)
        off += 2
        ciphers = [
            c for c in struct.unpack_from(f"!{cipher_len // 2}H", payload, off) if c not in _GREASE
        ]
        has_grease = len(ciphers) * 2 != cipher_len
        off += cipher_len

        comp_len = payload[off]
        off += 1 + comp_len

        extensions: list[int] = []
        groups: list[int] = []
        formats: list[int] = []
        sni = ""
        alpn: list[str] = []
        session_ticket = False

        if off + 2 > len(payload):
            return ClientHello(version, ciphers, [], [], [], "", [], has_grease, False)
        ext_total = _u16(payload, off)
        off += 2
        end = min(off + ext_total, len(payload))

        while off + 4 <= end:
            ext_type = _u16(payload, off)
            ext_len = _u16(payload, off + 2)
            off += 4
            body = payload[off : off + ext_len]
            off += ext_len
            if ext_type in _GREASE:
                has_grease = True
                continue
            extensions.append(ext_type)
            if ext_type == EXT_SNI and len(body) >= 5:
                name_len = _u16(body, 3)
                sni = body[5 : 5 + name_len].decode("ascii", "replace")
            elif ext_type == EXT_SUPPORTED_GROUPS and len(body) >= 2:
                n = _u16(body, 0) // 2
                groups = [g for g in struct.unpack_from(f"!{n}H", body, 2) if g not in _GREASE]
            elif ext_type == EXT_EC_POINT_FORMATS and body:
                formats = list(body[1 : 1 + body[0]])
            elif ext_type == EXT_ALPN and len(body) >= 3:
                pos = 2
                while pos < len(body):
                    plen = body[pos]
                    alpn.append(body[pos + 1 : pos + 1 + plen].decode("ascii", "replace"))
                    pos += 1 + plen
            elif ext_type == EXT_SESSION_TICKET:
                session_ticket = True

        return ClientHello(
            version, ciphers, extensions, groups, formats, sni, alpn, has_grease, session_ticket
        )
    except (struct.error, IndexError, ValueError):
        return None


def _sni_entropy(sni: str) -> float:
    label = sni.split(".")[0] if sni else ""
    if not label:
        return 0.0
    counts = Counter(label)
    n = len(label)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_ip(sni: str) -> bool:
    try:
        ipaddress.ip_address(sni)
        return True
    except ValueError:
        return False


@dataclass
class FingerprintRarity:
    """How unusual a fingerprint is against everything seen so far.

    A ClientHello nobody else in the network produces is itself a signal, and it
    needs no labels to compute.
    """

    counts: Counter[str] = field(default_factory=Counter)
    total: int = 0
    #: Below this, the distribution is not yet worth an opinion. The first
    #: fingerprint in a capture is unique by construction, and calling it rare
    #: makes the opening minute of every run a stream of false positives.
    min_observations: int = 50

    def observe(self, fp: str) -> None:
        self.counts[fp] += 1
        self.total += 1

    def rarity(self, fp: str) -> float:
        """0 for a fingerprint pulling its weight, approaching 1 for an outlier.

        Measured against the share a fingerprint would hold if all of them were
        used equally, not against the total. `1 - seen/total` is a share, and on
        a real network -- where browsers, updaters, phones and every embedded
        TLS library each bring their own -- a perfectly ordinary fingerprint
        holds a small share and scores as rare. Against a live capture that put
        Cloudflare at 0.90 and fired encrypted_c2 on it. The synthesiser used
        few fingerprints, so the flaw never showed there.
        """
        if self.total < self.min_observations:
            return 0.0
        seen = self.counts.get(fp, 0)
        if seen == 0:
            # Never observed here at all, which is as rare as it gets. Checked
            # before the share arithmetic: a population holding one fingerprint
            # makes that one ordinary, not every other one ordinary too.
            return 1.0
        expected = self.total / len(self.counts)
        return max(0.0, 1.0 - (seen / expected))


class TlsTracker:
    def __init__(self) -> None:
        self.rarity = FingerprintRarity()
        self.hellos_seen = 0

    def observe(self, obs: Observation) -> tuple[ClientHello, dict[str, float | str]] | None:
        if obs.payload_kind != "tls" or not obs.payload_slice:
            return None
        hello = parse_client_hello(obs.payload_slice)
        if hello is None:
            return None
        self.hellos_seen += 1
        ja3h = hello.ja3_hash()
        self.rarity.observe(ja3h)
        return hello, {
            "tls_ja3_hash": ja3h,
            "tls_sorted_fp": hello.sorted_fingerprint(),
            "tls_ext_order_hash": hello.extension_order_hash(),
            "tls_version": float(hello.version),
            "tls_cipher_count": float(len(hello.ciphers)),
            "tls_ext_count": float(len(hello.extensions)),
            "tls_group_count": float(len(hello.groups)),
            "tls_has_grease": float(hello.has_grease),
            "tls_has_sni": float(bool(hello.sni)),
            "tls_sni": hello.sni,
            "tls_sni_len": float(len(hello.sni)),
            "tls_sni_entropy": _sni_entropy(hello.sni),
            "tls_sni_is_ip": float(_is_ip(hello.sni)),
            "tls_alpn_count": float(len(hello.alpn)),
            "tls_has_h2": float("h2" in hello.alpn),
            "tls_session_ticket": float(hello.session_ticket),
            "tls_ja3_rarity": self.rarity.rarity(ja3h),
        }


_SPECS = {
    "tls_version": ("categorical", "ClientHello version field", ""),
    "tls_cipher_count": ("int", "offered cipher suites after GREASE removal", "count"),
    "tls_ext_count": ("int", "offered extensions", "count"),
    "tls_group_count": ("int", "offered supported groups", "count"),
    "tls_has_grease": ("bool", "GREASE present; browsers do this, most malware does not", "bool"),
    "tls_has_sni": ("bool", "server name offered", "bool"),
    "tls_sni_len": ("int", "length of the offered server name", "chars"),
    "tls_sni_entropy": ("float", "entropy of the first SNI label", "bits"),
    "tls_sni_is_ip": ("bool", "SNI is a literal address rather than a name", "bool"),
    "tls_alpn_count": ("int", "advertised application protocols", "count"),
    "tls_has_h2": ("bool", "HTTP/2 advertised", "bool"),
    "tls_session_ticket": ("bool", "session ticket extension present", "bool"),
    "tls_ja3_rarity": ("float", "how rarely this JA3 appears in observed traffic", "ratio"),
}


def _register() -> None:
    for name, (dtype, desc, unit) in _SPECS.items():
        REGISTRY.register(
            FeatureSpec(
                name=name,
                plane="C",
                dtype=dtype,
                description=desc,
                unit=unit,
                min_fidelity=Fidelity.FULL_PACKET,
            )
        )


_register()
TLS_FEATURE_NAMES: tuple[str, ...] = tuple(_SPECS)
