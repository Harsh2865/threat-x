"""Protocol builders on top of the raw packet primitives.

Everything a scenario needs to look like real traffic rather than a stream of
identical frames: TCP sessions with handshakes and segmentation, DNS queries and
answers, and TLS ClientHellos whose cipher and extension lists differ enough to
produce distinct JA3 fingerprints later.
"""

from __future__ import annotations

import random
import struct

from threatx.testing.pcapgen import ethernet, ipv4, tcp, udp

MSS = 1460
Frame = tuple[int, bytes]


def random_public_ip(rng: random.Random) -> str:
    return (
        f"{rng.randint(1, 223)}.{rng.randint(0, 255)}."
        f"{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    )


def tcp_session(
    t0_ns: int,
    client: str,
    server: str,
    sport: int,
    dport: int,
    exchanges: list[tuple[str, int, int]],
    *,
    handshake: bool = True,
    close: bool = True,
    client_ttl: int = 64,
    server_ttl: int = 55,
    window: int = 64240,
) -> list[Frame]:
    """Build a TCP conversation.

    ``exchanges`` is [(side, payload_bytes, gap_ns_before), ...] where side is
    "c" or "s". Payloads larger than the MSS are segmented, so packet counts and
    size distributions come out looking like a real transfer instead of one
    giant frame.
    """
    frames: list[Frame] = []
    t = t0_ns
    cseq = ssee = 1

    def emit(side: str, flags: int, payload: bytes = b"") -> None:
        nonlocal t, cseq, ssee
        if side == "c":
            frame = ethernet(
                ipv4(
                    tcp(payload, sport=sport, dport=dport, flags=flags, seq=cseq, window=window),
                    client,
                    server,
                    6,
                    ttl=client_ttl,
                )
            )
            cseq += max(len(payload), 1 if flags & 0x03 else 0)
        else:
            frame = ethernet(
                ipv4(
                    tcp(payload, sport=dport, dport=sport, flags=flags, seq=ssee, window=window),
                    server,
                    client,
                    6,
                    ttl=server_ttl,
                )
            )
            ssee += max(len(payload), 1 if flags & 0x03 else 0)
        frames.append((t, frame))

    if handshake:
        emit("c", 0x02)
        t += 8_000_000
        emit("s", 0x12)
        t += 8_000_000
        emit("c", 0x10)

    for side, nbytes, gap in exchanges:
        t += gap
        remaining = nbytes
        while remaining > 0:
            chunk = min(remaining, MSS)
            remaining -= chunk
            emit(side, 0x18 if remaining == 0 else 0x10, bytes(chunk))
            if remaining:
                t += 200_000

    if close:
        t += 5_000_000
        emit("c", 0x11)
        t += 6_000_000
        emit("s", 0x11)
        t += 4_000_000
        emit("c", 0x10)
    return frames


def dns_name(qname: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"


def dns_query(qname: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    return (
        struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        + dns_name(qname)
        + struct.pack("!HH", qtype, 1)
    )


def dns_response(
    qname: str, qtype: int = 1, txid: int = 0x1234, answer: bytes = b"", rcode: int = 0
) -> bytes:
    ancount = 1 if answer else 0
    body = (
        struct.pack("!HHHHHH", txid, 0x8180 | rcode, 1, ancount, 0, 0)
        + dns_name(qname)
        + struct.pack("!HH", qtype, 1)
    )
    if answer:
        body += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 300, len(answer)) + answer
    return body


def dns_exchange(
    t_ns: int,
    client: str,
    resolver: str,
    sport: int,
    qname: str,
    *,
    qtype: int = 1,
    rcode: int = 0,
    answer: bytes | None = None,
    reply: bool = True,
    rtt_ns: int = 12_000_000,
) -> list[Frame]:
    txid = (hash(qname) & 0xFFFF) or 0x1234
    frames = [
        (
            t_ns,
            ethernet(
                ipv4(
                    udp(dns_query(qname, qtype, txid), sport=sport, dport=53), client, resolver, 17
                )
            ),
        )
    ]
    if reply:
        payload = dns_response(
            qname, qtype, txid, answer if answer is not None else b"\x5d\xb8\xd8\x22", rcode
        )
        frames.append(
            (
                t_ns + rtt_ns,
                ethernet(ipv4(udp(payload, sport=53, dport=sport), resolver, client, 17, ttl=57)),
            )
        )
    return frames


GREASE = (0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A)

#: Cipher and extension lists differ per profile, which is what makes the JA3
#: fingerprints distinguishable once the TLS parser lands. Malware built on Go
#: or a custom OpenSSL emits orderings no browser produces.
TLS_PROFILES: dict[str, dict] = {
    "chrome": {
        "ciphers": [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8],
        "extensions": [
            0x0000,
            0x0017,
            0xFF01,
            0x000A,
            0x000B,
            0x0023,
            0x0010,
            0x0005,
            0x000D,
            0x0012,
            0x0033,
            0x002D,
            0x002B,
            0x001B,
        ],
        "groups": [0x001D, 0x0017, 0x0018],
        "alpn": [b"h2", b"http/1.1"],
        "grease": True,
    },
    "firefox": {
        "ciphers": [0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC00A, 0xC009],
        "extensions": [
            0x0000,
            0x0017,
            0xFF01,
            0x000A,
            0x000B,
            0x0023,
            0x0010,
            0x0005,
            0x0022,
            0x0033,
            0x002B,
            0x000D,
            0x002D,
            0x001C,
        ],
        "groups": [0x001D, 0x0017, 0x0018, 0x0019, 0x0100],
        "alpn": [b"h2", b"http/1.1"],
        "grease": False,
    },
    "go_implant": {
        # Go's crypto/tls: short list, no GREASE, distinctive ordering.
        "ciphers": [0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0xC013, 0xC014],
        "extensions": [0x0000, 0x0005, 0x000A, 0x000B, 0x000D, 0x0010, 0x0012, 0x0017, 0x0023],
        "groups": [0x001D, 0x0017, 0x0018],
        "alpn": [b"h2", b"http/1.1"],
        "grease": False,
    },
    "custom_openssl": {
        "ciphers": [0xC030, 0xC02C, 0x009F, 0x006B, 0xC014, 0x0039, 0x009D, 0x003D, 0x0035],
        "extensions": [0x0000, 0x000B, 0x000A, 0x000D, 0x0016, 0x0017, 0x002B, 0x002D, 0x0033],
        "groups": [0x0017, 0x0018, 0x0019],
        "alpn": [],
        "grease": False,
    },
}


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def client_hello(sni: str, profile: str = "chrome", rng: random.Random | None = None) -> bytes:
    """A TLS 1.2/1.3 ClientHello, cleartext as the protocol intends."""
    rng = rng or random.Random(0)
    p = TLS_PROFILES[profile]
    ciphers = list(p["ciphers"])
    if p["grease"]:
        ciphers.insert(0, rng.choice(GREASE))

    exts = b""
    for ext_type in p["extensions"]:
        if ext_type == 0x0000 and sni:
            host = sni.encode()
            exts += _ext(0x0000, struct.pack("!HBH", len(host) + 3, 0, len(host)) + host)
        elif ext_type == 0x000A:
            groups = b"".join(struct.pack("!H", g) for g in p["groups"])
            exts += _ext(0x000A, struct.pack("!H", len(groups)) + groups)
        elif ext_type == 0x000B:
            exts += _ext(0x000B, b"\x01\x00")
        elif ext_type == 0x0010 and p["alpn"]:
            protos = b"".join(bytes([len(a)]) + a for a in p["alpn"])
            exts += _ext(0x0010, struct.pack("!H", len(protos)) + protos)
        elif ext_type == 0x002B:
            exts += _ext(0x002B, b"\x04\x03\x04\x03\x03")
        else:
            exts += _ext(ext_type, b"")

    body = (
        b"\x03\x03"
        + bytes(rng.getrandbits(8) for _ in range(32))
        + b"\x20"
        + bytes(rng.getrandbits(8) for _ in range(32))
        + struct.pack("!H", len(ciphers) * 2)
        + b"".join(struct.pack("!H", c) for c in ciphers)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_session(
    t0_ns: int,
    client: str,
    server: str,
    sport: int,
    sni: str,
    exchanges: list[tuple[str, int, int]],
    *,
    profile: str = "chrome",
    dport: int = 443,
    rng: random.Random | None = None,
) -> list[Frame]:
    """A TLS conversation: handshake, ClientHello, then encrypted record sizes."""
    hello = client_hello(sni, profile, rng)
    full = [("c", len(hello), 2_000_000), ("s", 2800, 20_000_000), ("c", 90, 4_000_000)]
    full.extend(exchanges)
    frames = tcp_session(t0_ns, client, server, sport, dport, full)
    # Replace the first data segment with the real ClientHello so the parser has
    # something to fingerprint; the rest stays opaque padding, as it would be.
    for i, (ts, frame) in enumerate(frames):
        if len(frame) > 60 and frame[47:48] == b"\x00":
            continue
        if i >= 3:
            frames[i] = (
                ts,
                ethernet(
                    ipv4(tcp(hello, sport=sport, dport=dport, flags=0x18, seq=1), client, server, 6)
                ),
            )
            break
    return frames


def http_request(host: str, path: str = "/", method: str = "GET", ua: str = "") -> bytes:
    ua = ua or "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
    return (
        f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n"
        f"Accept: */*\r\nConnection: keep-alive\r\n\r\n"
    ).encode()
