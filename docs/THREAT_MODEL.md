# Threat model

What this system defends, what it assumes, and who can defeat it.

## What is being protected

Two distinct things, and conflating them is the usual mistake.

**The monitored network**, from the threats in the taxonomy: reconnaissance,
DDoS, command-and-control, DGA, DNS tunnelling, encrypted C2, exfiltration.

**The evidence**, from tampering — including tampering by whoever operates the
enclave. That second one is why the ledger exists.

## Assumptions

- The tap or diode delivers a faithful copy of what crossed the link. Anyone who
  controls the tap controls everything downstream; nothing here detects a lying
  tap.
- The authority set is pinned at genesis and a quorum is honest. Permissioned
  consensus relocates trust to that set; it does not eliminate it.
- Signing keys are not stolen. Key custody is out of scope.
- Payload is not decrypted, ever. This is a constraint, not a capability gap.

## Adversaries

### An attacker on the monitored network

Wants to act without being classified. Available to them:

- **Stay under the thresholds.** Slow scans, low-rate beacons, small transfers.
  Partly addressed — `recon_slow_scan` exists precisely for scans pitched under
  a one-minute window — but a sufficiently patient attacker wins. Every
  threshold is a line, and lines can be stayed under.
- **Jitter the beacon.** Effective above roughly 15%, where the spectral term
  stops discriminating. Measured and documented.
- **Look like a browser.** Copying a real TLS stack copies its JA3. The
  rarity gate has a 50-observation warm-up, so a fingerprint that is common on
  the network passes.
- **Use encrypted DNS.** DoH and DoT remove DNS visibility entirely.
- **Use dictionary DGAs.** Word-composing generators defeat entropy and n-gram
  features.
- **Flood from spoofed sources.** Handled: floods are keyed on the victim, so
  spoofing the source no longer multiplies alerts. This was a real bug — keying
  on the source produced 79,268 alerts for one flood.

### Someone trying to rewrite history

Wants an alert to have never existed, or to have said something else.

- **Edit the alert log.** Detected. Alerts are hash-chained, and verification
  names the broken invariant.
- **Edit a block.** Detected. Blocks link by `prev_block_hash` and commit to
  their batch by Merkle root.
- **Forge an inclusion proof.** Prevented by domain separation — leaves and
  internal nodes hash under different prefixes, closing the second-preimage
  attack.
- **Swap the model, then claim the old verdicts.** Detected.
  `model_registry_root` and `policy_hash` are in every block.
- **Collude at quorum.** **Not** detected. A quorum of authorities can sign
  anything. This is the trust boundary and it is where the design stops.

### A hostile input

Wants to break the enclave through the data itself, which is the one channel
guaranteed to reach it.

- **Malformed packets.** The parser is hand-rolled and bounds-checked; parse
  errors are counted, not fatal.
- **Encapsulation abuse.** Nested VLAN/MPLS/GRE/VXLAN chains are depth-limited.
- **Table exhaustion.** Flow table, entity tables and the suppressor are all
  capacity-bounded with LRU eviction, and evictions are counted.
- **Alert flooding to drown a real event.** Suppression folds repeats; the
  anomaly tier runs on a rolling hourly budget and reports what it withheld.
  Partial mitigation — a flood still consumes the budget.
- **Payload as an attack surface.** Payload is reached exactly once, through
  `PayloadBudgetGuard`, under a per-protocol byte budget. Never parsed as a
  document, never executed, never written to disk.

### The enclave itself

The adversary the architecture takes most seriously, because a compromised
monitor is a perfect vantage point on the network it watches.

- **Cannot call out.** `EgressGuard` patches `connect`, `connect_ex`, `sendto`
  and `socket.__init__`, raising on any destination inside the capture networks
  and refusing `SOCK_RAW` outright.
- **Cannot be given a return path by accident.** `tests/test_no_return_path.py`
  and an AST scan of the diode sender check that no code path opens one.
- **Cannot exfiltrate payload it never kept.** The budget guard is the only
  component permitted to retain bytes.
- **Cannot reach a public network in the demo topology.** The `production`
  Docker network is marked `internal`, so there is no route out to use.

What this does *not* cover: an attacker with code execution inside the enclave
can remove the guards. They are a correctness control against accident and
against a subverted dependency, not a sandbox.

## Deliberate non-goals

- **No blocking, no quarantine, no active response.** Constraint (a). A feature
  that broke this would break the system's central claim.
- **No payload decryption.** Constraint (b).
- **No external calls of any kind at runtime**, including to a language model.
  All inference is local. An enclave that phoned an API would contradict its own
  no-egress architecture, and the guard would refuse it.
