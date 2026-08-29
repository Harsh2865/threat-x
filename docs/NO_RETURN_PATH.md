# The read-only proof

*Brief constraints (a) and (b), and how Threat-X enforces rather than asserts them.*

The problem statement is unusually specific about what the monitoring enclave may
not do:

> The pipeline must assume it can never re-contact the traffic's source or
> destination, cannot rely on completing any handshake itself, and cannot issue
> any action back across the ingest path.

and

> TLS/QUIC sessions must be analysed from metadata only, never from decrypted
> content.

Most designs satisfy these with a paragraph. Threat-X satisfies them with code
that raises and tests that fail, so the claim is checkable by anyone with the
repository.

---

## 1. Two boundaries, and why the ledger is not a violation

```
 PRODUCTION NETWORK          MONITORING ENCLAVE            SOC / PEER SITES
 ┌──────────────────┐  B-A   ┌────────────────────┐  B-B   ┌──────────────────┐
 │ gateway link     │ ═════▶ │ Threat-X pipeline  │ ─────▶ │ Evidence Ledger  │
 │ never receives   │ ONE    │ ingest → detect    │ write- │ SIEM, analysts   │
 │ anything         │ WAY    │ → alerts → ledger  │ only   │                  │
 └──────────────────┘        └────────────────────┘        └──────────────────┘
        ▲                                                            │
        └──── ✗ NO PATH. Mitigation is a human decision on a ────────┘
              separately-approved channel Threat-X never touches.
```

**Boundary A** is the tap or data diode. Unidirectional in hardware in a real
deployment; simulated here by `diodesim/sender.py`; enforced in software by
`EgressGuard`.

**Boundary B** is publication. It is also one-way, and it terminates in the
analyst domain — never in production. Constraint (a) forbids a path back to the
*traffic source*. It does not forbid the enclave producing output: the brief
explicitly asks for output ("its output is intelligence as labelled alerts…").

If a reviewer reads the ledger arrow as a return path, this diagram is the
answer.

---

## 2. Constraint (a): the enclave cannot reach the observed network

`threatx/guards.py` installs `EgressGuard` before a single packet is read
(`Pipeline.__enter__`). It wraps `socket.socket.connect`, `connect_ex`, `sendto`
and `__init__`, and denies:

| Attempt | Result |
|---|---|
| `connect()` to any address in `config.capture.networks` | `ReadOnlyViolation` |
| `connect_ex()` to the same — the quiet way to probe | `ReadOnlyViolation` |
| `sendto()` into the observed network — a connectionless probe or spoofed reply | `ReadOnlyViolation` |
| Creating a `SOCK_RAW` socket — the only way to inject a RST or a spoofed packet | `ReadOnlyViolation`, unconditionally |
| Connecting to a hostname | `ReadOnlyViolation` — resolving a name is itself an outbound action, and the enclave has no legitimate need to |

Permitted: loopback, the configured ledger peers, and the dashboard bind
address. That is Boundary B, and blocking it would make the guard
indiscriminate rather than correct.

The denied set is read from `config/threatx.yaml`, never hard-coded.
Run `threatx guards` to print the live policy.

### The transmit side

A guard proves the enclave cannot transmit. The other half is proving the
*sender* cannot receive. `diodesim/sender.py` contains no `recv`, `recvfrom`,
`accept` or `listen`, and `scan_for_return_path()` proves it by parsing the
file's AST rather than trusting a reviewer's eyes.

### The tests

`tests/test_no_return_path.py` — 9 tests covering every row above, plus:

* `test_boundary_b_is_still_permitted` — the guard must not block publication.
* `test_diode_sender_cannot_receive` — the AST scan.
* `test_guard_records_violations` — attempts are counted and reportable.

### The demo

Two terminals: `diodesim` transmitting on the left, the enclave receiving on the
right. Kill the enclave. The sender does not notice, because nothing ever comes
back. That is 20 seconds and it is more convincing than any slide.

---

## 3. Constraint (b): payload bytes outside a declared allow-list do not exist

The strong form of "we do not decrypt" is not "we did not write a decryptor" —
it is *payload bytes outside a declared cleartext allow-list are never retained
anywhere in the system*.

`PayloadBudgetGuard` is the only component permitted to keep payload. It holds a
complete, auditable allow-list:

| Region | Budget | Why this is observation, not decryption |
|---|---|---|
| DNS question section | 512 B | Cleartext by design (RFC 1035) |
| TLS record header + ClientHello | 2056 B | The ClientHello is sent in the clear (RFC 8446 §5.1) — JA3/JA4 read what the client broadcasts |
| QUIC Initial | 1200 B | Protected with keys derived from a **published** salt and the client's DCID (RFC 9001 §5.2); any observer can unprotect it. 1-RTT application data is never touched |
| HTTP request line | 256 B | Only where genuinely cleartext |

Everything else is discarded at ingest and **only its length survives**. A
protocol not on this list yields `payload_slice = None`.

Two enforcement points:
* `PacketParser._retain_payload` is the single call site that ever touches a
  packet body, and it goes through the guard.
* `assert_within_budget()` makes a parser reading past its window a loud failure
  rather than a silent one.

Every budget carries a written rationale, and a test fails if one does not — a
budget without a justification is an undefended hole.

### The tests

`tests/test_no_decryption.py` puts a known canary string in packet bodies and
hunts for it:

* in an opaque TCP payload (port 4444) — nothing retained, length still recorded;
* past the TLS budget — the cut is real, the canary never appears;
* past the QUIC budget — same;
* in a DNS question — retained, because it is on the allow-list, and capped.

Plus `test_observation_to_dict_never_leaks_payload_bytes`: serialising an
observation for a log renders `<11 bytes, dns>`, never the bytes.

---

## 4. What is deliberately out of scope

Threat-X produces **intelligence only**: alerts, confidence, evidence. It has no
mitigation path, no blocking, no RST injection, no SOAR trigger across the tap.
If a response is warranted, it is a human decision taken on a separately
approved channel that this system never touches and cannot reach.

That is not a limitation we are apologising for. It is the architecture the
brief asks for, and the reason the enclave cannot become a pivot into the core
network.
