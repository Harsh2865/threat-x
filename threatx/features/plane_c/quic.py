"""QUIC Initial metadata and ClientHello fingerprinting.

The brief names TLS *and* QUIC, and the TLS plane next door only ever saw TCP.
A QUIC handshake carries the same ClientHello -- same ciphers, same extensions,
same ALPN, same SNI -- but wraps it in CRYPTO frames inside a packet whose
header and payload are both protected, so a parser that expects TLS record
framing on UDP/443 finds nothing and reports nothing. Everything the classifier
learned about TLS stacks was simply unavailable the moment a client spoke
HTTP/3.

**This is not decryption in the sense constraint (b) forbids.** The keys that
protect an Initial packet are derived from a salt published in RFC 9001 s5.2 and
the client's own connection ID, which is in the clear in the same packet. Every
router, middlebox and passive tap on the path can do this, and the design of
QUIC assumes they can: Initial protection exists to stop protocol ossification,
not to keep a secret. Nothing here touches a 1-RTT packet, where the real keys
come from the handshake we deliberately never complete. The payload budget --
1200 bytes, the minimum size a client must pad its Initial datagram to -- is
declared in guards.py alongside that reasoning and enforced before these bytes
ever arrive.

Limits worth knowing, both visible in what this returns rather than papered
over: only QUIC v1 (RFC 9000) is handled, because v2 uses a different salt and
different labels; and a ClientHello spanning more than one Initial datagram is
not reassembled across datagrams, so a client offering a post-quantum key share
large enough to need two packets is seen as a QUIC flow with no fingerprint
rather than as a wrong one.
"""

from __future__ import annotations

import hmac
import struct
from hashlib import sha256

from threatx.contracts.enums import Fidelity
from threatx.contracts.features import REGISTRY, FeatureSpec
from threatx.contracts.observation import Observation
from threatx.features.plane_c.tls import (
    ClientHello,
    FingerprintRarity,
    _is_ip,
    _sni_entropy,
    parse_client_hello_handshake,
)

#: QUIC version 1 (RFC 9000). Draft versions and v2 use different constants and
#: are deliberately not guessed at.
QUIC_V1 = 0x00000001

#: RFC 9001 s5.2. Published, fixed, and the whole reason an observer can read an
#: Initial packet at all.
INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

#: Long header, fixed bit set, type Initial, in the two type bits.
_LONG_HEADER = 0x80
_FIXED_BIT = 0x40
_TYPE_MASK = 0x30
_TYPE_INITIAL = 0x00

#: Frames an Initial packet is permitted to carry (RFC 9000 s17.2.2).
_FRAME_PADDING = 0x00
_FRAME_PING = 0x01
_FRAME_ACK = 0x02
_FRAME_ACK_ECN = 0x03
_FRAME_CRYPTO = 0x06
_FRAME_CONN_CLOSE = 0x1C


class QuicUnsupported(Exception):
    """Not a QUIC v1 Initial we can read. Expected, and not an error."""


# -- key schedule -----------------------------------------------------------


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, sha256).digest()


def _hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    """HKDF-Expand-Label from RFC 8446 s7.1, which QUIC reuses verbatim."""
    full = b"tls13 " + label.encode()
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), sha256).digest()
        out += block
        counter += 1
    return out[:length]


def client_initial_keys(dcid: bytes) -> tuple[bytes, bytes, bytes]:
    """(key, iv, hp) for the client's Initial packets. RFC 9001 s5.1-5.2."""
    initial_secret = _hkdf_extract(INITIAL_SALT_V1, dcid)
    client_secret = _hkdf_expand_label(initial_secret, "client in", 32)
    return (
        _hkdf_expand_label(client_secret, "quic key", 16),
        _hkdf_expand_label(client_secret, "quic iv", 12),
        _hkdf_expand_label(client_secret, "quic hp", 16),
    )


# -- wire format ------------------------------------------------------------


def _varint(buf: bytes, off: int) -> tuple[int, int]:
    """RFC 9000 s16. The top two bits give the width, the rest is the value."""
    if off >= len(buf):
        raise QuicUnsupported("truncated varint")
    first = buf[off]
    width = 1 << (first >> 6)
    if off + width > len(buf):
        raise QuicUnsupported("truncated varint")
    value = first & 0x3F
    for i in range(1, width):
        value = (value << 8) | buf[off + i]
    return value, off + width


def _aes_ecb_block(key: bytes, block: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # noqa: S305 - HP mask, RFC 9001
    return enc.update(block) + enc.finalize()


def crypto_stream(datagram: bytes) -> bytes:
    """Return the CRYPTO-frame bytes from a client Initial, or raise.

    The returned bytes are the start of the TLS handshake: a ClientHello with no
    record layer around it.
    """
    if len(datagram) < 7:
        raise QuicUnsupported("too short for a long header")
    first = datagram[0]
    if not (first & _LONG_HEADER) or not (first & _FIXED_BIT):
        raise QuicUnsupported("not a long header")
    if (first & _TYPE_MASK) != _TYPE_INITIAL:
        raise QuicUnsupported("long header, but not Initial")

    version = struct.unpack_from("!I", datagram, 1)[0]
    if version != QUIC_V1:
        raise QuicUnsupported(f"QUIC version {version:#010x} is not v1")

    off = 5
    dcid_len = datagram[off]
    off += 1
    dcid = datagram[off : off + dcid_len]
    off += dcid_len
    if off >= len(datagram):
        raise QuicUnsupported("truncated connection ids")
    scid_len = datagram[off]
    off += 1 + scid_len

    token_len, off = _varint(datagram, off)
    off += token_len
    length, off = _varint(datagram, off)
    pn_offset = off
    if pn_offset + length > len(datagram) or length < 20:
        # The budgeted slice can end mid-packet. That is a truncated capture,
        # not a malformed one, and it is not worth a guess.
        raise QuicUnsupported("packet extends past the retained slice")

    key, iv, hp = client_initial_keys(dcid)

    # Header protection: sample from four bytes past the packet number, which is
    # where it would end if the number were the maximum four bytes long.
    sample_offset = pn_offset + 4
    sample = datagram[sample_offset : sample_offset + 16]
    if len(sample) < 16:
        raise QuicUnsupported("no room for a header-protection sample")
    mask = _aes_ecb_block(hp, sample)

    first_byte = first ^ (mask[0] & 0x0F)
    pn_len = (first_byte & 0x03) + 1
    pn_bytes = bytes(
        b ^ m
        for b, m in zip(
            datagram[pn_offset : pn_offset + pn_len], mask[1 : 1 + pn_len], strict=True
        )
    )
    packet_number = int.from_bytes(pn_bytes, "big")

    header = bytearray(datagram[:pn_offset] + pn_bytes)
    header[0] = first_byte

    nonce = bytes(a ^ b for a, b in zip(iv, packet_number.to_bytes(12, "big"), strict=True))
    ciphertext = datagram[pn_offset + pn_len : pn_offset + length]

    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, bytes(header))
    except InvalidTag as exc:
        # Wrong keys, a retry, or a version we misread. Never a reason to stop.
        raise QuicUnsupported("AEAD tag did not verify") from exc

    return _reassemble_crypto(plaintext)


def _reassemble_crypto(payload: bytes) -> bytes:
    """Walk the frames and join the CRYPTO ones in offset order."""
    chunks: dict[int, bytes] = {}
    off = 0
    while off < len(payload):
        ftype = payload[off]
        off += 1
        if ftype in (_FRAME_PADDING, _FRAME_PING):
            continue
        if ftype in (_FRAME_ACK, _FRAME_ACK_ECN):
            _largest, off = _varint(payload, off)
            _delay, off = _varint(payload, off)
            count, off = _varint(payload, off)
            _first, off = _varint(payload, off)
            for _ in range(count):
                _gap, off = _varint(payload, off)
                _len, off = _varint(payload, off)
            if ftype == _FRAME_ACK_ECN:
                for _ in range(3):
                    _ecn, off = _varint(payload, off)
            continue
        if ftype == _FRAME_CRYPTO:
            c_off, off = _varint(payload, off)
            c_len, off = _varint(payload, off)
            chunks[c_off] = payload[off : off + c_len]
            off += c_len
            continue
        if ftype == _FRAME_CONN_CLOSE:
            break
        # Anything else does not belong in an Initial. Stop rather than
        # misparse the remainder into plausible-looking rubbish.
        break

    if not chunks or 0 not in chunks:
        # No opening chunk means the ClientHello began in a datagram we did not
        # keep, and a fingerprint over the tail of one would be wrong.
        raise QuicUnsupported("no CRYPTO frame at offset 0")

    out = bytearray()
    for start in sorted(chunks):
        if start != len(out):
            break  # a gap; everything after it is unusable
        out += chunks[start]
    return bytes(out)


# -- tracker ----------------------------------------------------------------


class QuicTracker:
    """Mirrors TlsTracker, over UDP instead of TCP."""

    def __init__(self) -> None:
        self.rarity = FingerprintRarity()
        self.initials_seen = 0
        self.unsupported = 0

    def observe(self, obs: Observation) -> tuple[ClientHello, dict[str, float | str]] | None:
        if obs.payload_kind != "quic" or not obs.payload_slice:
            return None
        try:
            handshake = crypto_stream(obs.payload_slice)
        except QuicUnsupported:
            self.unsupported += 1
            return None
        except Exception:
            # A parser fed hostile bytes must not be able to end the run.
            self.unsupported += 1
            return None

        hello = parse_client_hello_handshake(handshake)
        if hello is None:
            self.unsupported += 1
            return None

        self.initials_seen += 1
        fp = hello.ja3_hash()
        self.rarity.observe(fp)
        return hello, {
            "quic_ja3_hash": fp,
            "quic_sorted_fp": hello.sorted_fingerprint(),
            "quic_cipher_count": float(len(hello.ciphers)),
            "quic_ext_count": float(len(hello.extensions)),
            "quic_group_count": float(len(hello.groups)),
            "quic_has_grease": float(hello.has_grease),
            "quic_has_sni": float(bool(hello.sni)),
            "quic_sni": hello.sni,
            "quic_sni_len": float(len(hello.sni)),
            "quic_sni_entropy": _sni_entropy(hello.sni),
            "quic_sni_is_ip": float(_is_ip(hello.sni)),
            "quic_alpn_count": float(len(hello.alpn)),
            "quic_has_h3": float(any(p.startswith("h3") for p in hello.alpn)),
            "quic_ja3_rarity": self.rarity.rarity(fp),
        }


_SPECS = {
    "quic_cipher_count": ("int", "offered cipher suites after GREASE removal", "count"),
    "quic_ext_count": ("int", "offered extensions", "count"),
    "quic_group_count": ("int", "offered supported groups", "count"),
    "quic_has_grease": ("bool", "GREASE present; browsers do this, most malware does not", "bool"),
    "quic_has_sni": ("bool", "server name offered", "bool"),
    "quic_sni_len": ("int", "length of the offered server name", "chars"),
    "quic_sni_entropy": ("float", "entropy of the first SNI label", "bits"),
    "quic_sni_is_ip": ("bool", "SNI is a literal address rather than a name", "bool"),
    "quic_alpn_count": ("int", "advertised application protocols", "count"),
    "quic_has_h3": ("bool", "HTTP/3 advertised; its absence on UDP/443 is odd", "bool"),
    "quic_ja3_rarity": ("float", "how rarely this QUIC fingerprint appears", "ratio"),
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
