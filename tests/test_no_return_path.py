"""Read-only ingest: the enclave cannot reach the network it observes.

Two halves. The enclave process is made incapable of transmitting into a capture
network, and the diode transmitter is made incapable of receiving.
"""

from __future__ import annotations

import ipaddress
import socket

import pytest

from threatx.config import load_config
from threatx.guards import EgressGuard, ReadOnlyViolation, scan_for_return_path

CAPTURE_NET = [ipaddress.ip_network("10.0.0.0/8")]


@pytest.fixture()
def guard():
    g = EgressGuard(networks=CAPTURE_NET, allow_hosts={"127.0.0.1"}).install()
    try:
        yield g
    finally:
        g.uninstall()


def test_connect_into_observed_network_is_denied(guard):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(ReadOnlyViolation, match="no return path"):
        s.connect(("10.4.19.32", 443))
    s.close()


def test_connect_ex_is_also_denied(guard):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(ReadOnlyViolation):
        s.connect_ex(("10.9.0.1", 80))
    s.close()


def test_udp_sendto_into_observed_network_is_denied(guard):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with pytest.raises(ReadOnlyViolation):
        s.sendto(b"probe", ("10.4.0.53", 53))
    s.close()


def test_raw_socket_creation_is_denied(guard):
    """Denying creation is stronger than filtering destinations: without raw
    sockets there is no way to inject a RST or a spoofed packet at all."""
    with pytest.raises(ReadOnlyViolation, match="raw socket"):
        socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)


def test_hostname_destinations_are_denied(guard):
    """Resolving a name is itself an outbound action the enclave may not take."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(ReadOnlyViolation, match="may not resolve names"):
        s.connect(("gateway.internal", 443))
    s.close()


def test_boundary_b_is_still_permitted(guard):
    """Publishing to the SOC and the ledger must still work. What's forbidden is
    a path back to the traffic source, not output as such."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.05)
    try:
        s.connect(("127.0.0.1", 1))  # nothing listening; that is fine
    except ReadOnlyViolation:  # pragma: no cover - this is the failure we test for
        pytest.fail("guard blocked Boundary B: the enclave could not publish alerts")
    except OSError:
        pass  # connection refused/timeout is the expected outcome
    finally:
        s.close()


def test_guard_records_violations(guard):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    for addr in (("10.1.1.1", 22), ("10.1.1.2", 23)):
        with pytest.raises(ReadOnlyViolation):
            s.connect(addr)
    s.close()
    assert len(guard.violations) == 2


def test_guard_is_built_correctly_from_config():
    cfg = load_config("config/threatx.yaml")
    g = EgressGuard.from_config(cfg)
    assert any(str(n) == "10.0.0.0/8" for n in g.networks)
    # Ledger peers and the dashboard bind address are Boundary B and allowed.
    assert "127.0.0.1" in g.allow_hosts


def test_diode_sender_cannot_receive():
    """AST scan: no receive path anywhere in the transmit side."""
    findings = scan_for_return_path(["diodesim/sender.py"])
    assert findings == [], f"diode sender has a receive path: {findings}"


def test_guard_uninstalls_cleanly():
    g = EgressGuard(networks=CAPTURE_NET).install()
    g.uninstall()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.05)
    try:
        s.connect_ex(("10.255.255.1", 9))  # must not raise ReadOnlyViolation
    finally:
        s.close()
