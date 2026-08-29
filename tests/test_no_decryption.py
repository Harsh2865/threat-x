"""Brief constraint (b): no payload decryption.

"TLS/QUIC sessions must be analysed from metadata only, never from decrypted
content."

The strong form of this claim is not "we did not write a decryptor" -- it is
"payload bytes outside a declared cleartext allow-list never exist anywhere in
the system". These tests put a known secret in a packet body and then hunt for
it in everything the pipeline produces.
"""

from __future__ import annotations

import pytest

from threatx.contracts.observation import IngestStats
from threatx.guards import PAYLOAD_BUDGETS, PayloadBudgetGuard, PayloadPolicyViolation
from threatx.ingest.decap import PacketParser
from threatx.testing import pcapgen

SECRET = b"TOPSECRET-EXFIL-CANARY-8f21a3"


def _parse(frame: bytes):
    parser = PacketParser(PayloadBudgetGuard())
    return parser.parse(frame, 1, ts_ns=0, wall_ns=0, stats=IngestStats())


def test_secret_in_an_opaque_tcp_payload_never_survives():
    """Port 4444 is not on the cleartext allow-list, so nothing is retained."""
    frame = pcapgen.tcp_data("10.4.19.32", "185.203.116.44", 51422, 4444, SECRET * 20)
    obs = _parse(frame)
    assert obs is not None
    assert obs.payload_slice is None
    assert obs.payload_kind is None
    # ... and the length is still recorded, because length is metadata.
    assert obs.l4_payload_len == len(SECRET) * 20
    assert SECRET not in repr(obs).encode()
    assert SECRET not in str(obs.to_dict()).encode()


def test_secret_inside_a_tls_record_body_never_survives():
    """A TLS session on 443 retains at most the ClientHello budget.

    We put the canary well past the budget to prove the cut is real: the
    ClientHello is cleartext by protocol design (RFC 8446 5.1), everything after
    it is application data and is never touched.
    """
    body = bytes(PAYLOAD_BUDGETS["tls"].max_bytes + 500) + SECRET
    frame = pcapgen.tcp_data("10.4.19.32", "185.203.116.44", 51422, 443, body)
    obs = _parse(frame)
    assert obs is not None
    assert obs.payload_kind == "tls"
    assert len(obs.payload_slice) == PAYLOAD_BUDGETS["tls"].max_bytes
    assert SECRET not in obs.payload_slice


def test_dns_question_is_retained_but_capped():
    """DNS is on the allow-list: the question section is cleartext by design."""
    frame = pcapgen.udp_packet(
        "10.4.19.50", "10.4.0.53", 33000, 53, pcapgen.dns_query("beacon.example.com")
    )
    obs = _parse(frame)
    assert obs is not None
    assert obs.payload_kind == "dns"
    assert b"beacon" in obs.payload_slice
    assert len(obs.payload_slice) <= PAYLOAD_BUDGETS["dns"].max_bytes


def test_quic_budget_stops_at_the_initial_packet():
    body = bytes(PAYLOAD_BUDGETS["quic"].max_bytes + 200) + SECRET
    frame = pcapgen.udp_packet("10.4.19.32", "185.203.116.44", 51422, 443, body)
    obs = _parse(frame)
    assert obs is not None
    assert obs.payload_kind == "quic"
    assert len(obs.payload_slice) == PAYLOAD_BUDGETS["quic"].max_bytes
    assert SECRET not in obs.payload_slice


def test_every_budget_has_a_written_rationale():
    """A budget without a justification is an undefended hole in constraint (b).

    This is what the compliance panel on the dashboard renders, and what
    docs/NO_RETURN_PATH.md prints.
    """
    for kind, budget in PAYLOAD_BUDGETS.items():
        assert budget.rationale, f"payload budget {kind} has no rationale"
        assert budget.max_bytes > 0


def test_parser_cannot_read_outside_its_budget():
    guard = PayloadBudgetGuard()
    guard.assert_within_budget("dns", 512)
    with pytest.raises(PayloadPolicyViolation):
        guard.assert_within_budget("dns", 513)
    with pytest.raises(PayloadPolicyViolation):
        guard.assert_within_budget("smb", 100)  # undeclared protocol


def test_undeclared_kind_is_rejected_not_silently_allowed():
    guard = PayloadBudgetGuard()
    with pytest.raises(PayloadPolicyViolation, match="no declared payload budget"):
        guard.slice_for("smb", b"x" * 10)


def test_guard_accounting_is_visible():
    """Retained-byte accounting is reportable, so the claim is auditable."""
    guard = PayloadBudgetGuard()
    parser = PacketParser(guard)
    stats = IngestStats()
    for _ in range(5):
        frame = pcapgen.udp_packet(
            "10.4.19.50", "10.4.0.53", 33000, 53, pcapgen.dns_query("a.example.com")
        )
        parser.parse(frame, 1, ts_ns=0, wall_ns=0, stats=stats)
    assert guard.slices_taken == 5
    assert 0 < guard.bytes_retained <= 5 * PAYLOAD_BUDGETS["dns"].max_bytes
