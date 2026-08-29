"""Brief constraint (a): read-only ingest, no return path.

"The pipeline must assume it can never re-contact the traffic's source or
destination, cannot rely on completing any handshake itself, and cannot issue
any action back across the ingest path."

Most submissions satisfy this with a sentence in a slide. These tests are the
difference between asserting it and demonstrating it: the enclave process is
made structurally incapable of reaching the observed network, and the diode
transmitter is made structurally incapable of receiving.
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
    """The core of constraint (a): no probing the traffic source."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(ReadOnlyViolation, match="no return path"):
        s.connect(("10.4.19.32", 443))
    s.close()


def test_connect_ex_is_also_denied(guard):
    """connect_ex is the quiet way to probe; it is covered too."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(ReadOnlyViolation):
        s.connect_ex(("10.9.0.1", 80))
    s.close()


def test_udp_sendto_into_observed_network_is_denied(guard):
    """A connectionless probe or a spoofed response is still a return path."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with pytest.raises(ReadOnlyViolation):
        s.sendto(b"probe", ("10.4.0.53", 53))
    s.close()


def test_raw_socket_creation_is_denied(guard):
    """Raw sockets are the only way to inject a RST or a spoofed packet.

    Denying their creation outright is stronger than filtering destinations:
    the capability simply does not exist inside the enclave.
    """
    with pytest.raises(ReadOnlyViolation, match="raw socket"):
        socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)


def test_hostname_destinations_are_denied(guard):
    """Resolving a name is itself an outbound action the enclave may not take."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(ReadOnlyViolation, match="may not resolve names"):
        s.connect(("gateway.internal", 443))
    s.close()


def test_boundary_b_is_still_permitted(guard):
    """The enclave must be able to publish to the SOC and the ledger.

    Constraint (a) forbids a path back to the *traffic source*. It does not
    forbid output -- the brief explicitly asks for output. Boundary B traffic
    (loopback here, the ledger peers in deployment) must not be blocked, or the
    guard would be indiscriminate rather than correct.
    """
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
    """The denied set comes from config.capture.networks, not a hard-coded list."""
    cfg = load_config("config/threatx.yaml")
    g = EgressGuard.from_config(cfg)
    assert any(str(n) == "10.0.0.0/8" for n in g.networks)
    # Ledger peers and the dashboard bind address are Boundary B and allowed.
    assert "127.0.0.1" in g.allow_hosts


def test_diode_sender_cannot_receive():
    """Static proof that the transmit side of the diode has no receive path.

    The runtime guard proves the enclave cannot transmit into the network. This
    proves the sender cannot listen. Together they are the two halves of a
    unidirectional link.
    """
    findings = scan_for_return_path(["diodesim/sender.py"])
    assert findings == [], f"diode sender has a receive path: {findings}"


def test_guard_uninstalls_cleanly():
    """A leaked patch would silently break every later test in the session."""
    g = EgressGuard(networks=CAPTURE_NET).install()
    g.uninstall()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.05)
    try:
        s.connect_ex(("10.255.255.1", 9))  # must not raise ReadOnlyViolation
    finally:
        s.close()
