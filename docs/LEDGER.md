# The evidence ledger

## Why a ledger at all

The obvious objection first: a one-way monitoring system with a blockchain
bolted on is usually theme-chasing. Four things make this one load-bearing.

**1. The enclave cannot be asked to prove anything after the fact.** It has no
return path. Nobody can query it, challenge it, or ask it to re-derive a verdict.
Whatever it asserts has to be verifiable from the artefact alone, by someone who
was not there.

**2. An alert without provenance is an opinion.** The interesting question in an
incident review is not only "what did it say" but "what model and what
thresholds said it, and has anything changed since." Every block carries
`model_registry_root` (a hash of the model bundle manifest) and `policy_hash` (a
hash of the canonicalised config). Swap the model quietly afterwards and
verification fails. That is the property that makes the chain more than a log.

**3. Alerts are evidence, and evidence gets contested.** A hash chain over the
alert log makes any retroactive edit detectable, including one by whoever runs
the enclave.

**4. Multiple sites, no shared secrets.** Proof-of-authority with a pinned
authority set lets several deployments anchor to one chain without any of them
trusting the others' operators. HMAC IoC commitments let a site publish "I have
seen this indicator" without revealing which indicator.

## Structure

```
alert  --record_hash-->  batch  --Merkle-->  root  -->  block  -->  chain
```

Alerts are hash-chained in the JSONL sink as they are written (`prev_alert_hash`
→ `record_hash`). Batches of record hashes are committed into blocks. Each block
carries:

| Field | Purpose |
|---|---|
| `index`, `chain_id`, `prev_block_hash` | Chain position and linkage |
| `merkle_root` | Commits to every alert in the batch |
| `alert_count`, `window` | What the batch covers |
| `producer` | Which node proposed it |
| `model_registry_root` | Which model produced the verdicts |
| `policy_hash` | Which thresholds produced them |
| `capture_sha256` | Which capture they came from |
| `signatures` | Ed25519, one per endorsing authority |

### Merkle domain separation

Leaves are hashed as `SHA-256(0x00 || record_hash)` and internal nodes as
`SHA-256(0x01 || left || right)`.

Without different prefixes an attacker can present an internal node as a leaf
and forge an inclusion proof for data that was never in the tree. That is the
standard second-preimage attack on this structure, and it is cheap to prevent
and awkward to retrofit.

## Consensus

Proof of authority. The authority set is pinned at genesis rather than
negotiated — the whole point of a permissioned chain is that the parties are
known, so the question the ledger answers is whether they *agreed*, not who they
are.

Proposers rotate round-robin, ordered by sorted node id so every node computes
the same rotation independently. A block commits when it carries signatures from
a quorum of the authority set.

## What it does not do

**It is not on the detection path.** Block commit is asynchronous. Measured
commit latency on the demo run is ~31 ms, and none of it is charged to alert
latency. A ledger that could stall detection would be a liability, not a control.

**It does not prove the alert is correct.** It proves the alert has not changed,
and that a named model and policy produced it. A wrong verdict, faithfully
anchored, is still wrong.

**It does not prove the capture is genuine.** `capture_sha256` binds a block to
the bytes it saw. It says nothing about whether those bytes came off a real
network. Anyone who controls the tap controls the input.

**Quorum is trust, not physics.** If a quorum of authorities collude, they can
sign whatever they like. Permissioned consensus moves the trust problem to the
authority set; it does not remove it.

**It is not a public chain and does not want to be.** No token, no mining, no
external network. An enclave with no route out cannot reach a public chain, and
`EgressGuard` would refuse the attempt.

## Cross-site corroboration

Two sites watching the same C2 infrastructure cannot query each other. Both can
write one way to a shared feed, in the same direction their alerts already
travel, so this adds no return path to either enclave.

```bash
./.venv/Scripts/python -m threatx.cli federate --site-a alerts/demo.jsonl --site-b alerts/site_b.jsonl
```

Measured on `demo.yaml` and `site_b.yaml`, which share the destination
185.203.116.44 and nothing else: site alpha published 13 indicators and skipped
6 internal ones; site beta's three beaconing alerts on that destination rose
from 0.87-0.88 to 0.92-0.93 on one peer's corroboration, and its DNS-tunnelling
alerts, which no peer had seen, got nothing.

**Internal addresses are never published.** A DGA alert names the resolver it
queried through, so without that filter the first thing federation would share
is the inside of the network — and a peer's resolver is useless as an indicator
anyway. The 6 skipped above are exactly those.

**The uplift is capped at 0.10 and is deliberately small.** Another site seeing
the same address is evidence, not proof. Two sites running this same detector
can be wrong in the same way, and correlated error is the standing risk of
federating identical software — a generous uplift would compound it rather than
correct it. A site never corroborates itself.

## Verifying

```bash
./.venv/Scripts/python -m threatx.cli verify --chain alerts/demo.jsonl --ledger ledger
```

Checks the alert hash chain, every block link, every Merkle root, and every
signature against the pinned authority set. On tamper it names the specific
broken invariant rather than reporting a generic failure — an operator needs to
know *what* broke.

The dashboard exposes the same checks per alert (`/api/alerts/{id}/verify`,
returning the inclusion proof and the block) and for the whole chain
(`/api/ledger/verify`).
