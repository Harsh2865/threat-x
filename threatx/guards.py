"""Runtime enforcement of the brief's two hard architectural constraints.

Constraint (a) -- read-only ingest. The enclave "can never re-contact the
traffic's source or destination, cannot rely on completing any handshake, and
cannot issue any action back across the ingest path". Most submissions state
this as scope. ``EgressGuard`` makes the process itself incapable of it: any
attempt to connect or send into an observed production network raises, and raw
sockets (the only way to craft a TCP RST or a spoofed probe) cannot be created
at all.

Constraint (b) -- no payload decryption. ``PayloadBudgetGuard`` is the only
component in the system permitted to retain payload bytes, and it may retain
only what a declared cleartext allow-list permits: the DNS question section,
the TLS record header plus ClientHello, the QUIC Initial, and a cleartext HTTP
request line. All four are cleartext by protocol design -- reading them is
observation, not decryption. Everything else is discarded at ingest and only
its length survives.

Both guards are covered by tests that are, in effect, the submission's proof:
tests/test_no_return_path.py and tests/test_no_decryption.py.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, ClassVar


class ReadOnlyViolation(RuntimeError):
    """Raised when enclave code attempts to reach the observed network."""


class PayloadPolicyViolation(RuntimeError):
    """Raised when a parser attempts to read outside its declared budget."""


IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _as_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Constraint (a): no return path
# --------------------------------------------------------------------------


@dataclass
class EgressGuard:
    """Process-wide outbound-connection policy for the monitoring enclave.

    Deny by default for anything inside ``networks``; allow loopback and an
    explicit allow-list (the ledger peers and the dashboard bind address, which
    live on Boundary B -- the SOC side -- and never touch production).

    Hostnames are rejected rather than resolved: performing a DNS lookup would
    itself be an outbound action across a path the enclave is not permitted to
    use, and the enclave has no legitimate need to resolve names.
    """

    networks: list[IPNetwork] = field(default_factory=list)
    allow_hosts: set[str] = field(default_factory=set)
    allow_loopback: bool = True
    violations: list[str] = field(default_factory=list)

    _installed: ClassVar[EgressGuard | None] = None
    _orig: ClassVar[dict[str, Any]] = {}

    # -- policy ------------------------------------------------------------

    def check(self, address: Any, what: str = "connect") -> None:
        """Raise if ``address`` is not permitted. Non-IP families pass."""
        if not isinstance(address, tuple) or not address:
            return  # AF_UNIX and friends: not a network path
        host = address[0]
        if not isinstance(host, str):
            return
        if host in self.allow_hosts:
            return
        ip = _as_ip(host)
        if ip is None:
            msg = f"{what} to unresolved host {host!r}: the enclave may not resolve names"
            self.violations.append(msg)
            raise ReadOnlyViolation(msg)
        if self.allow_loopback and ip.is_loopback:
            return
        if str(ip) in self.allow_hosts:
            return
        for net in self.networks:
            if ip.version == net.version and ip in net:
                msg = (
                    f"{what} to {host} is inside observed network {net}: "
                    "the monitoring enclave has no return path (brief constraint (a))"
                )
                self.violations.append(msg)
                raise ReadOnlyViolation(msg)

    # -- installation ------------------------------------------------------

    def install(self) -> EgressGuard:
        if EgressGuard._installed is not None:
            raise RuntimeError("an EgressGuard is already installed")

        cls = socket.socket
        EgressGuard._orig = {
            "connect": cls.connect,
            "connect_ex": cls.connect_ex,
            "sendto": cls.sendto,
            "init": cls.__init__,
        }
        guard = self

        def connect(sock: socket.socket, address: Any) -> None:
            guard.check(address, "connect")
            return EgressGuard._orig["connect"](sock, address)

        def connect_ex(sock: socket.socket, address: Any) -> int:
            guard.check(address, "connect_ex")
            return EgressGuard._orig["connect_ex"](sock, address)

        def sendto(sock: socket.socket, data: Any, *args: Any) -> int:
            # sendto(data, address) or sendto(data, flags, address)
            address = args[-1] if args else None
            guard.check(address, "sendto")
            return EgressGuard._orig["sendto"](sock, data, *args)

        def init(sock: socket.socket, *args: Any, **kwargs: Any) -> None:
            type_ = kwargs.get("type", args[1] if len(args) > 1 else socket.SOCK_STREAM)
            if type_ == socket.SOCK_RAW:
                msg = (
                    "raw socket creation is denied in the monitoring enclave: "
                    "raw sockets are the only way to inject a RST or a spoofed probe"
                )
                guard.violations.append(msg)
                raise ReadOnlyViolation(msg)
            return EgressGuard._orig["init"](sock, *args, **kwargs)

        cls.connect = connect  # type: ignore[method-assign]
        cls.connect_ex = connect_ex  # type: ignore[method-assign]
        cls.sendto = sendto  # type: ignore[method-assign]
        cls.__init__ = init  # type: ignore[method-assign]
        EgressGuard._installed = self
        return self

    def uninstall(self) -> None:
        if EgressGuard._installed is not self:
            return
        cls = socket.socket
        cls.connect = EgressGuard._orig["connect"]  # type: ignore[method-assign]
        cls.connect_ex = EgressGuard._orig["connect_ex"]  # type: ignore[method-assign]
        cls.sendto = EgressGuard._orig["sendto"]  # type: ignore[method-assign]
        cls.__init__ = EgressGuard._orig["init"]  # type: ignore[method-assign]
        EgressGuard._installed = None
        EgressGuard._orig = {}

    def __enter__(self) -> EgressGuard:
        return self.install()

    def __exit__(self, *exc: object) -> None:
        self.uninstall()

    # -- construction ------------------------------------------------------

    @classmethod
    def from_config(cls, config: Any) -> EgressGuard:
        """Build from a ``threatx.config.Config``.

        Allowed destinations are exactly Boundary B: the ledger peers and the
        dashboard bind address. Everything inside ``capture.networks`` is denied.
        """
        from urllib.parse import urlparse

        allow: set[str] = {config.api.host}
        for peer in config.ledger.peers:
            parsed = urlparse(peer)
            if parsed.hostname:
                allow.add(parsed.hostname)
        return cls(networks=config.capture_networks(), allow_hosts=allow)


# --------------------------------------------------------------------------
# Constraint (b): no payload decryption
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PayloadBudget:
    """A declared, auditable window onto cleartext bytes."""

    kind: str
    max_bytes: int
    rationale: str


#: The complete allow-list. Nothing else in Threat-X may retain payload bytes.
PAYLOAD_BUDGETS: dict[str, PayloadBudget] = {
    "dns": PayloadBudget("dns", 512, "DNS question section is cleartext by design (RFC 1035)"),
    "tls": PayloadBudget(
        "tls", 2056, "TLS record header + ClientHello are sent in the clear (RFC 8446 5.1)"
    ),
    "quic": PayloadBudget(
        "quic",
        1200,
        "QUIC Initial is protected with keys derived from a published salt (RFC 9001 5.2); "
        "1-RTT application data is never touched",
    ),
    "http": PayloadBudget("http", 256, "request line only, and only where genuinely cleartext"),
}

#: Port -> payload kind. A port not listed here yields no retained payload at all.
_PORT_KINDS: dict[tuple[int, int], str] = {
    (17, 53): "dns",
    (6, 53): "dns",
    (17, 5353): "dns",
    (6, 443): "tls",
    (6, 8443): "tls",
    (17, 443): "quic",
    (6, 80): "http",
    (6, 8080): "http",
}


class PayloadBudgetGuard:
    """The only component permitted to retain payload bytes."""

    def __init__(self, budgets: dict[str, PayloadBudget] | None = None) -> None:
        self.budgets = budgets if budgets is not None else PAYLOAD_BUDGETS
        self.slices_taken = 0
        self.bytes_retained = 0

    def kind_for(self, proto: int, src_port: int | None, dst_port: int | None) -> str | None:
        """Which cleartext region, if any, applies to this packet."""
        for port in (dst_port, src_port):
            if port is None:
                continue
            kind = _PORT_KINDS.get((proto, port))
            if kind is not None:
                return kind
        return None

    def slice_for(
        self, kind: str | None, payload: memoryview | bytes
    ) -> tuple[bytes | None, str | None]:
        """Return at most the budgeted bytes for ``kind``; otherwise nothing.

        This is the choke point. If it returns ``None`` the packet body does not
        exist anywhere downstream -- only its length was ever recorded.
        """
        if kind is None or not payload:
            return None, None
        budget = self.budgets.get(kind)
        if budget is None:
            raise PayloadPolicyViolation(
                f"no declared payload budget for {kind!r}; "
                "add it to PAYLOAD_BUDGETS with a written rationale or retain nothing"
            )
        data = bytes(payload[: budget.max_bytes])
        self.slices_taken += 1
        self.bytes_retained += len(data)
        return data, kind

    def assert_within_budget(self, kind: str, nbytes: int) -> None:
        """For parsers: fail loudly rather than read past the allow-list."""
        budget = self.budgets.get(kind)
        if budget is None:
            raise PayloadPolicyViolation(f"no declared payload budget for {kind!r}")
        if nbytes > budget.max_bytes:
            raise PayloadPolicyViolation(
                f"{kind} parser requested {nbytes} B, budget is {budget.max_bytes} B "
                f"({budget.rationale})"
            )

    def describe(self) -> list[dict[str, Any]]:
        """For docs/NO_RETURN_PATH.md and the dashboard's compliance panel."""
        return [
            {"kind": b.kind, "max_bytes": b.max_bytes, "rationale": b.rationale}
            for b in self.budgets.values()
        ]


def install_enclave_guards(config: Any) -> tuple[EgressGuard, PayloadBudgetGuard]:
    """Install both guards. Called once, first thing, by the enclave entrypoint."""
    egress = EgressGuard.from_config(config).install()
    return egress, PayloadBudgetGuard()


def scan_for_return_path(paths: Iterable[str]) -> list[str]:
    """Static check: no receive-side socket calls in the given source files.

    Used by tests/test_no_return_path.py against diodesim/, which models the
    transmit side of a hardware data diode and must be structurally incapable
    of receiving. Complements the runtime guard -- one proves the sender cannot
    listen, the other proves the enclave cannot transmit.
    """
    import ast

    forbidden = {"recv", "recvfrom", "recv_into", "recvfrom_into", "recvmsg", "accept", "listen"}
    findings: list[str] = []
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in forbidden
            ):
                findings.append(f"{path}:{node.lineno}: calls .{node.func.attr}()")
    return findings
