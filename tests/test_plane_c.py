"""Protocol metadata: DNS question features and TLS ClientHello fingerprinting."""

from __future__ import annotations

import random

from synth.attacks.dns_abuse import dga_names
from synth.protocols import client_hello
from threatx.contracts.observation import IngestStats
from threatx.features.plane_c.dns import (
    DnsTracker,
    parse_question,
    query_features,
    shannon_entropy,
)
from threatx.features.plane_c.ngram import CharNGramModel, bigram_model
from threatx.features.plane_c.suffixes import split_domain
from threatx.features.plane_c.tls import TlsTracker, parse_client_hello
from threatx.ingest.decap import PacketParser
from threatx.testing import pcapgen

NS = 1_000_000_000


def _dns_obs(
    qname: str,
    ts_s: float = 0.0,
    client: str = "10.4.19.50",
    qtype: int = 1,
    server: str = "10.4.0.53",
):
    frame = pcapgen.udp_packet(client, server, 33000, 53, pcapgen.dns_query(qname, qtype))
    obs = PacketParser().parse(frame, 1, int(ts_s * NS), 0, IngestStats())
    return obs


# -- suffix handling --------------------------------------------------------


def test_multi_part_suffixes_split_correctly():
    assert split_domain("a.b.example.co.uk") == ("a.b", "example.co.uk", "co.uk")
    assert split_domain("irctc.co.in") == ("", "irctc.co.in", "co.in")
    assert split_domain("beacon.example.com") == ("beacon", "example.com", "com")


def test_hosting_suffixes_do_not_merge_separate_owners():
    """Two github.io sites are different owners; treating them as one registered
    domain would merge unrelated entities into a single tunnelling signal."""
    _, a, _ = split_domain("alice.github.io")
    _, b, _ = split_domain("bob.github.io")
    assert a != b


def test_tunnel_subdomains_share_one_registered_domain():
    """The tunnelling signal is many subdomains under one parent."""
    parents = {split_domain(f"{i:040x}.t.exfil-dns.net")[1] for i in range(20)}
    assert parents == {"exfil-dns.net"}


# -- DNS parsing ------------------------------------------------------------


def test_question_section_is_parsed_from_the_payload_slice():
    q = parse_question(_dns_obs("beacon.example.com"))
    assert q is not None
    assert q.qname == "beacon.example.com"
    assert q.registered_domain == "example.com"
    assert q.subdomain == "beacon"
    assert q.is_response is False


def test_non_dns_traffic_yields_nothing():
    frame = pcapgen.tcp_data("10.4.19.32", "1.2.3.4", 5000, 4444, b"not dns")
    obs = PacketParser().parse(frame, 1, 0, 0, IngestStats())
    assert parse_question(obs) is None


def test_compression_pointer_in_a_question_is_rejected():
    """A pointer is never valid in a question section; following one would let a
    crafted packet steer the parser."""
    obs = _dns_obs("example.com")
    payload = bytearray(obs.payload_slice)
    payload[12] = 0xC0
    obs.payload_slice = bytes(payload)
    assert parse_question(obs) is None


def test_truncated_query_does_not_crash():
    obs = _dns_obs("example.com")
    obs.payload_slice = obs.payload_slice[:14]
    assert parse_question(obs) is None


# -- DGA features -----------------------------------------------------------


def test_arithmetic_dga_scores_worse_than_a_real_domain():
    rng = random.Random(1)
    dga = query_features(parse_question(_dns_obs(dga_names("cryptolocker", 1, rng)[0])))
    real = query_features(parse_question(_dns_obs("cloudflare.com")))
    assert dga["dns_bigram_loglik"] < real["dns_bigram_loglik"]
    assert dga["dns_qname_entropy"] > real["dns_qname_entropy"]


def test_dictionary_dga_is_not_caught_by_the_string_features():
    """suppobox builds names from real words, so entropy and n-gram scoring miss
    it. Per-client cardinality is what has to carry that case, and stating the
    limit is more useful than pretending it does not exist.
    """
    rng = random.Random(2)
    word_dga = query_features(parse_question(_dns_obs(dga_names("suppobox", 1, rng)[0])))
    real = query_features(parse_question(_dns_obs("cloudflare.com")))
    assert abs(word_dga["dns_bigram_loglik"] - real["dns_bigram_loglik"]) < 3.0


def test_dga_host_shows_high_unique_qname_cardinality():
    """The feature that survives a dictionary DGA."""
    tracker = DnsTracker()
    rng = random.Random(3)
    feats = {}
    for i, name in enumerate(dga_names("suppobox", 150, rng)):
        result = tracker.observe(_dns_obs(name, ts_s=i * 0.2))
        if result:
            _, feats = result
    assert feats["dns_unique_qnames_per_min"] > 100
    assert feats["dns_unique_registered_domains"] > 50


def test_tunnel_shows_many_subdomains_under_one_parent():
    tracker = DnsTracker()
    feats = {}
    for i in range(120):
        name = f"{i:048x}.t.exfil-dns.net"
        result = tracker.observe(_dns_obs(name, ts_s=i * 0.1, qtype=16))
        if result:
            _, feats = result
    assert feats["dns_max_subdomains_per_parent"] > 100
    assert feats["dns_unique_registered_domains"] < 5
    assert feats["dns_tunnel_qtype_share"] == 1.0
    assert feats["dns_mean_subdomain_len_per_parent"] > 40


def test_normal_browsing_looks_nothing_like_either():
    tracker = DnsTracker()
    feats = {}
    for i, name in enumerate(["google.com", "youtube.com", "github.com", "google.com"] * 5):
        result = tracker.observe(_dns_obs(name, ts_s=i * 2.0))
        if result:
            _, feats = result
    assert feats["dns_unique_qnames_per_min"] < 30
    assert feats["dns_max_subdomains_per_parent"] <= 1
    assert feats["dns_repeat_query_frac"] > 0.5


def test_a_resolver_is_recognised_by_the_clients_it_serves():
    """A resolver relays the whole network's lookups, so every per-client
    measure makes it the busiest DGA client on the link. Knowing which hosts
    answer for other people is what lets the detectors leave them alone."""
    tracker = DnsTracker(resolver_min_clients=8)
    for i in range(12):
        tracker.observe(_dns_obs("example.com", ts_s=i, client=f"10.4.19.{i}", server="10.4.0.53"))
    assert tracker.is_resolver("10.4.0.53")


def test_one_host_talking_to_a_server_does_not_make_it_a_resolver():
    """Otherwise every DNS server a single infected machine queried would be
    excluded, and with it the evidence."""
    tracker = DnsTracker(resolver_min_clients=8)
    for i in range(200):
        tracker.observe(_dns_obs(f"n{i}.example.com", ts_s=i * 0.1, client="10.4.19.50"))
    assert not tracker.is_resolver("10.4.0.53")
    assert not tracker.is_resolver("10.4.19.50")


def test_entropy_helper():
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0


def test_ngram_model_prefers_the_corpus_it_was_fitted_on():
    model = CharNGramModel(2).fit(["alpha", "bravo", "charlie"])
    assert model.log_likelihood("alpha") > model.log_likelihood("xqzjw")


def test_bundled_ngram_model_is_available_without_network_access():
    """The enclave has no route out, so the model must ship with the code."""
    assert bigram_model().fitted


# -- TLS --------------------------------------------------------------------


def test_client_hello_parses_and_fingerprints():
    hello = parse_client_hello(client_hello("example.com", "chrome", random.Random(1)))
    assert hello is not None
    assert hello.sni == "example.com"
    assert hello.ciphers
    assert "h2" in hello.alpn
    assert len(hello.ja3_hash()) == 32


def test_grease_is_stripped_so_the_fingerprint_is_stable():
    """Browsers randomise GREASE values per connection. Leaving them in would
    give every session its own JA3 and make the feature useless."""
    a = parse_client_hello(client_hello("example.com", "chrome", random.Random(1)))
    b = parse_client_hello(client_hello("example.com", "chrome", random.Random(99)))
    assert a.has_grease and b.has_grease
    assert a.ja3_hash() == b.ja3_hash()


def test_different_tls_stacks_produce_different_fingerprints():
    """The whole basis of the encrypted-traffic detector."""
    hashes = {
        profile: parse_client_hello(
            client_hello("example.com", profile, random.Random(1))
        ).ja3_hash()
        for profile in ("chrome", "firefox", "go_implant", "custom_openssl")
    }
    assert len(set(hashes.values())) == 4


def test_implant_stack_lacks_grease_unlike_a_browser():
    browser = parse_client_hello(client_hello("x.com", "chrome", random.Random(1)))
    implant = parse_client_hello(client_hello("x.com", "go_implant", random.Random(1)))
    assert browser.has_grease
    assert not implant.has_grease


def test_sorted_fingerprint_survives_extension_reordering():
    """JA3 breaks when a stack shuffles extension order; this does not."""
    a = parse_client_hello(client_hello("example.com", "chrome", random.Random(1)))
    b = parse_client_hello(client_hello("example.com", "chrome", random.Random(1)))
    b.extensions = list(reversed(b.extensions))
    assert a.ja3_hash() != b.ja3_hash()
    assert a.sorted_fingerprint() == b.sorted_fingerprint()


def test_rarity_rises_for_a_fingerprint_nobody_else_uses():
    tracker = TlsTracker()
    rng = random.Random(1)
    feats = {}
    for _ in range(60):
        frame = pcapgen.tcp_data(
            "10.4.19.50", "93.184.216.34", 51000, 443, client_hello("example.com", "chrome", rng)
        )
        obs = PacketParser().parse(frame, 1, 0, 0, IngestStats())
        result = tracker.observe(obs)
        if result:
            _, feats = result
    common_rarity = feats["tls_ja3_rarity"]

    frame = pcapgen.tcp_data(
        "10.4.19.41", "45.147.230.19", 40000, 443, client_hello("cdn.net", "go_implant", rng)
    )
    obs = PacketParser().parse(frame, 1, 0, 0, IngestStats())
    _, rare = tracker.observe(obs)
    assert rare["tls_ja3_rarity"] > common_rarity


def test_malformed_hello_is_rejected_not_crashed():
    assert parse_client_hello(b"\x16\x03\x01\x00\x05not a hello") is None
    assert parse_client_hello(b"") is None
    assert parse_client_hello(bytes(200)) is None


def test_tls_features_never_include_payload_beyond_the_hello():
    """The ClientHello is the budget. Nothing past it reaches these features."""
    rng = random.Random(1)
    hello = client_hello("example.com", "chrome", rng)
    frame = pcapgen.tcp_data(
        "10.4.19.50", "93.184.216.34", 51000, 443, hello + b"APPLICATION-DATA-CANARY" * 50
    )
    obs = PacketParser().parse(frame, 1, 0, 0, IngestStats())
    _, feats = TlsTracker().observe(obs)
    assert b"CANARY" not in str(feats).encode()


def test_rarity_is_measured_against_even_use_not_total_share():
    """A real network carries many fingerprints and an ordinary one holds a
    small share of the total. Scoring share as rarity called Cloudflare rare on
    a live capture and fired encrypted_c2 on it."""
    from threatx.features.plane_c.tls import FingerprintRarity

    even = FingerprintRarity()
    for i in range(20):
        for _ in range(5):
            even.observe(f"fp{i}")
    assert even.rarity("fp0") == 0.0, "one of twenty in even use is not rare"

    lopsided = FingerprintRarity()
    for _ in range(99):
        lopsided.observe("common")
    lopsided.observe("oddity")
    assert lopsided.rarity("oddity") > 0.9
    assert lopsided.rarity("common") == 0.0


def test_rarity_says_nothing_before_it_has_seen_enough():
    from threatx.features.plane_c.tls import FingerprintRarity

    r = FingerprintRarity()
    for _ in range(10):
        r.observe("x")
    assert r.rarity("x") == 0.0
    assert r.rarity("never-seen") == 0.0
