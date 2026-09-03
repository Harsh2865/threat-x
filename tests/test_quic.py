"""QUIC Initial parsing, and the ClientHello fingerprint underneath it.

The brief names TLS and QUIC together. Until this existed the TLS plane only saw
TCP, so a client speaking HTTP/3 crossed the tap and contributed nothing: not a
wrong fingerprint, no fingerprint, on the transport that carries a growing share
of real traffic.
"""

from __future__ import annotations

import random

from synth.protocols import client_hello
from synth.quic import quic_initial
from threatx.contracts.observation import IngestStats
from threatx.features.plane_c.quic import (
    INITIAL_SALT_V1,
    QuicTracker,
    QuicUnsupported,
    _hkdf_expand_label,
    _hkdf_extract,
    client_initial_keys,
    crypto_stream,
)
from threatx.features.plane_c.tls import parse_client_hello, parse_client_hello_handshake
from threatx.ingest.decap import PacketParser
from threatx.testing import pcapgen

NS = 1_000_000_000


def _quic_obs(sni: str = "www.example.com", ts_s: float = 0.0, **kw):
    """A real UDP/443 frame through the real parser, not a hand-fed slice.

    Going through PacketParser is the point: it exercises the payload guard's
    port mapping too, so a test passing here means the bytes actually reach the
    QUIC plane in a run rather than merely being parseable if they did.
    """
    frame = pcapgen.udp_packet("10.4.19.50", "93.184.216.34", 51000, 443, quic_initial(sni, **kw))
    return PacketParser().parse(frame, 1, int(ts_s * NS), 0, IngestStats())


# -- the key schedule -------------------------------------------------------


def test_key_schedule_matches_rfc9001_appendix_a():
    """The published vectors, which are the only check that is not circular.

    The fixture builder shares this derivation, so a round trip proves framing
    and nothing about the keys. These four values come from RFC 9001 Appendix
    A.1 and pin the derivation against the standard instead of against us.
    """
    dcid = bytes.fromhex("8394c8f03e515708")

    secret = _hkdf_extract(INITIAL_SALT_V1, dcid)
    client_secret = _hkdf_expand_label(secret, "client in", 32)
    assert client_secret.hex() == (
        "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
    )

    key, iv, hp = client_initial_keys(dcid)
    assert key.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert hp.hex() == "9f50449e04a0e810283a1e9933adedd2"


# -- the wire format --------------------------------------------------------


def test_an_initial_round_trips_to_its_client_hello():
    datagram = quic_initial("cdn.example.net")
    assert len(datagram) == 1200, "a client must pad its Initial datagram"

    hello = parse_client_hello_handshake(crypto_stream(datagram))
    assert hello is not None
    assert hello.sni == "cdn.example.net"
    assert hello.ciphers
    assert hello.extensions


def test_the_fingerprint_is_the_one_the_tcp_path_would_have_produced():
    """A stack is a stack. The same ClientHello over QUIC and over TCP has to
    fingerprint identically, or the transport becomes an evasion."""
    rng_a, rng_b = random.Random(7), random.Random(7)

    over_quic = parse_client_hello_handshake(crypto_stream(quic_initial("a.example", rng=rng_a)))
    over_tcp = parse_client_hello(client_hello("a.example", rng=rng_b))

    assert over_quic is not None and over_tcp is not None
    assert over_quic.ja3_hash() == over_tcp.ja3_hash()
    assert over_quic.sorted_fingerprint() == over_tcp.sorted_fingerprint()


def test_a_different_stack_gives_a_different_fingerprint():
    a = parse_client_hello_handshake(crypto_stream(quic_initial("x.example", profile="chrome")))
    b = parse_client_hello_handshake(
        crypto_stream(quic_initial("x.example", profile="custom_openssl"))
    )
    assert a is not None and b is not None
    assert a.ja3_hash() != b.ja3_hash()


def test_a_short_connection_id_still_derives_correctly():
    """Connection IDs are 0-20 bytes and clients pick their own length."""
    datagram = quic_initial("short.example", dcid=b"\x01\x02\x03")
    hello = parse_client_hello_handshake(crypto_stream(datagram))
    assert hello is not None and hello.sni == "short.example"


# -- refusing what it cannot read -------------------------------------------


def test_a_version_it_does_not_know_is_declined_not_guessed():
    """QUIC v2 uses a different salt and different labels. Reading it with v1
    constants would produce a fingerprint that is confidently wrong."""
    datagram = bytearray(quic_initial("v2.example"))
    datagram[1:5] = (0x6B3343CF).to_bytes(4, "big")  # RFC 9369
    try:
        crypto_stream(bytes(datagram))
    except QuicUnsupported as exc:
        assert "not v1" in str(exc)
    else:
        raise AssertionError("a v2 packet must not be parsed with v1 keys")


def test_a_short_header_packet_is_declined():
    """1-RTT packets carry application data under keys from a handshake we
    deliberately never complete. Constraint (b) is the whole project."""
    try:
        crypto_stream(b"\x40" + b"\x00" * 64)
    except QuicUnsupported:
        pass
    else:
        raise AssertionError("a short-header packet must be refused")


def test_a_truncated_datagram_is_declined_rather_than_half_parsed():
    datagram = quic_initial("cut.example")[:400]
    try:
        crypto_stream(datagram)
    except QuicUnsupported:
        pass
    else:
        raise AssertionError("a packet past the retained slice must be refused")


def test_hostile_bytes_cannot_end_a_run():
    """The parser sits on a path fed by anyone who can reach the tap."""
    rng = random.Random(1337)
    tracker = QuicTracker()
    for _ in range(400):
        n = rng.randint(1, 1400)
        blob = bytes(rng.getrandbits(8) for _ in range(n))
        try:
            crypto_stream(blob)
        except QuicUnsupported:
            pass
        except Exception as exc:  # noqa: BLE001 - that is the thing being tested
            raise AssertionError(f"{type(exc).__name__} escaped the parser: {exc}") from exc
    assert tracker.initials_seen == 0


# -- the tracker, end to end ------------------------------------------------


def test_the_tracker_turns_a_real_frame_into_features():
    obs = _quic_obs("telemetry.example.org")
    assert obs is not None
    assert obs.payload_kind == "quic", "the guard must route UDP/443 to the QUIC budget"

    tracker = QuicTracker()
    result = tracker.observe(obs)
    assert result is not None
    hello, feats = result

    assert hello.sni == "telemetry.example.org"
    assert feats["quic_sni"] == "telemetry.example.org"
    assert feats["quic_cipher_count"] > 0
    assert feats["quic_ext_count"] > 0
    assert len(str(feats["quic_ja3_hash"])) == 32
    assert tracker.initials_seen == 1
    assert tracker.unsupported == 0


def test_what_it_could_not_read_is_counted_not_hidden():
    """A silently dropped packet looks exactly like a network with no QUIC on
    it. The counter is how anyone tells those apart."""
    tracker = QuicTracker()
    frame = pcapgen.udp_packet("10.4.19.50", "1.1.1.1", 51000, 443, b"\xc0" + b"\x00" * 300)
    obs = PacketParser().parse(frame, 1, 0, 0, IngestStats())
    assert obs is not None and obs.payload_kind == "quic"

    assert tracker.observe(obs) is None
    assert tracker.unsupported == 1
    assert tracker.initials_seen == 0


def test_rarity_needs_a_population_before_it_has_an_opinion():
    """The first fingerprint in a capture is unique by construction. Calling it
    rare makes the opening minute of every run a stream of false positives."""
    tracker = QuicTracker()
    result = tracker.observe(_quic_obs("first.example"))
    assert result is not None
    _hello, feats = result
    assert feats["quic_ja3_rarity"] == 0.0


# -- the refactor that made room for all this -------------------------------


def test_the_tcp_record_path_still_works():
    """parse_client_hello was split so QUIC could reach the handshake parser
    without a record header. The TCP path must be untouched by that."""
    hello = parse_client_hello(client_hello("regression.example"))
    assert hello is not None
    assert hello.sni == "regression.example"
    assert hello.ja3()
    assert parse_client_hello(b"not a tls record") is None
