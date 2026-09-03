"""Building the QUIC Initial packets the plane-C parser reads back.

The parser next door in `threatx/features/plane_c/quic.py` has to be fed
something, and a hand-written hex blob would only ever test the one shape it was
copied from. This builds them properly: a real ClientHello, wrapped in a CRYPTO
frame, padded the way a client must pad an Initial datagram, then AEAD-sealed
and header-protected with the keys RFC 9001 derives from the connection ID.

The key schedule is deliberately *shared* with the parser rather than
reimplemented here, so a round trip through both proves the framing and nothing
about the derivation. The derivation is pinned separately against the published
Appendix A.1 vectors, which is the only way to check it that does not just
compare a mistake with itself.
"""

from __future__ import annotations

import random
import struct

from synth.protocols import client_hello
from threatx.features.plane_c.quic import QUIC_V1, client_initial_keys

#: The smallest datagram a client is allowed to send an Initial in (RFC 9000
#: s14.1). Real clients pad to exactly this, so the fixtures should too.
MIN_INITIAL_DATAGRAM = 1200


def _varint2(value: int) -> bytes:
    """Two-byte varint (RFC 9000 s16). Correct minimal encoding for 64..16383."""
    if not 64 <= value <= 16383:
        raise ValueError(f"{value} does not fit a two-byte varint")
    return struct.pack("!H", 0x4000 | value)


def quic_initial(
    sni: str,
    *,
    dcid: bytes = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08",
    scid: bytes = b"\xc8\xc0\xfb\xe9",
    profile: str = "chrome",
    packet_number: int = 0,
    rng: random.Random | None = None,
) -> bytes:
    """A complete, protected client Initial datagram carrying a ClientHello."""
    handshake = client_hello(sni, profile, rng)[5:]  # drop the TLS record header

    prefix = (
        bytes([0xC0])  # long header, fixed bit, Initial, 1-byte packet number
        + struct.pack("!I", QUIC_V1)
        + bytes([len(dcid)])
        + dcid
        + bytes([len(scid)])
        + scid
        + b"\x00"  # token length: none, this is not a Retry response
    )
    pn_len = 1
    pn_offset = len(prefix) + 2  # the length field below is always two bytes
    length = MIN_INITIAL_DATAGRAM - pn_offset
    payload_len = length - pn_len - 16  # 16 is the AEAD tag

    crypto = b"\x06" + b"\x00" + _varint2(len(handshake)) + handshake
    if len(crypto) > payload_len:
        raise ValueError("ClientHello does not fit one Initial datagram")
    payload = crypto + b"\x00" * (payload_len - len(crypto))  # PADDING frames

    header = prefix + _varint2(length) + bytes([packet_number])
    key, iv, hp = client_initial_keys(dcid)

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = bytes(a ^ b for a, b in zip(iv, packet_number.to_bytes(12, "big"), strict=True))
    sealed = AESGCM(key).encrypt(nonce, payload, header)

    # Header protection is applied last, over the already-sealed packet, and
    # samples from four bytes past the packet number regardless of its length.
    datagram = bytearray(header + sealed)
    sample = bytes(datagram[pn_offset + 4 : pn_offset + 20])
    from threatx.features.plane_c.quic import _aes_ecb_block

    mask = _aes_ecb_block(hp, sample)
    datagram[0] ^= mask[0] & 0x0F
    datagram[pn_offset] ^= mask[1]
    return bytes(datagram)
