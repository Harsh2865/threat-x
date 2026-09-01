# Architecture

## The two boundaries

Everything in this system follows from one distinction, and most of the design
questions answer themselves once it is drawn.

**Boundary A — production to enclave.** One way, by construction. Traffic
arrives from a tap or a data diode. Nothing crosses back. The enclave cannot
probe a host, cannot complete a handshake, cannot ask a question and wait for an
answer. This is the constraint the brief sets, and `threatx/guards.py` enforces
it in the process rather than asserting it in prose: `EgressGuard` patches
`socket.connect`, `connect_ex`, `sendto` and `socket.__init__`, raises
`ReadOnlyViolation` on any destination inside the configured capture networks,
and refuses `SOCK_RAW` outright.

**Boundary B — enclave to SOC.** Also one way, in the other direction. Alerts,
ledger blocks and the dashboard's data flow outward. Nothing flows back in.

The distinction matters because the obvious objection to putting a blockchain in
a one-way system is "that is a return path." It is not. The ledger lives past
Boundary B, writing outward, in the same direction as the alerts it anchors. The
enclave never reads from it.

`docker-compose.yml` encodes this as topology: `diodesim` sits on the
`production` network, the enclave bridges `production` and `soc` but only ever
receives on the first, and the dashboard and ledger sit on `soc` alone.
`production` is marked `internal`, so Docker gives it no route out at all.

Verified rather than asserted. A container attached to each network, asked to
reach 8.8.8.8:

```
production   ping: sendto: Network unreachable
soc          1 packets transmitted, 0 received
```

The two failures are not the same failure. On `soc` the packet was sent and
nothing came back. On `production` the kernel had no route to try, which is the
property the argument rests on: an enclave there cannot call home because there
is nowhere to send to. `EgressGuard` enforces the same rule inside the process,
so the constraint holds twice over -- and `guards` runs inside the image, so the
policy is enforced in the container as well.

## Capture modes and fidelity

A passive vantage is not one thing. The system carries what it can see as data,
not as an assumption.

| Capture mode | What it sees |
|---|---|
| `bidirectional` | Both directions of a conversation |
| `egress_only` | Traffic leaving the monitored network |
| `ingress_only` | Traffic entering it |

| Fidelity | What survives |
|---|---|
| `full_packet` | Every packet, headers and budgeted payload |
| `sampled_1_in_N` | One packet in N; timing features degrade |
| `flow_record` | Aggregates only; no per-packet timing |

Detectors declare `requires_modes` and `min_fidelity`. A detector whose inputs
are not available is disabled and says why, rather than running on data it
cannot interpret and reporting a confident answer. The dashboard's health screen
lists what stood down and for what reason.

Confidence is capped per mode. A vantage that cannot see the reverse direction
is not entitled to the certainty of one that can. What that costs is measured
rather than argued — see `docs/EVALUATION.md`.

## The pipeline

```
diode / tap
     |
     v
 ingest        pcap reader, diode listener, encapsulation decode
     |         VLAN, QinQ, MPLS, GRE, VXLAN, IPv6 ext headers, fragments
     v
 Observation   slotted dataclass, one per packet, never carries payload
     |
     +--> plane B   per-entity sketches: CountMinSketch, HyperLogLog,
     |              Misra-Gries, windowed entropy, EWMA baselines
     |
     v
 flow table    canonical keying, Welford accumulators, bounded LRU,
     |         active/idle timeouts, FIN grace period
     v
 FlowRecord
     |
     +--> plane A   per-flow feature vector
     +--> plane C   protocol metadata: DNS, TLS ClientHello, JA3
     |
     v
 detection     tier 0 rules -> tier 1 gradient boosting -> tier 2 anomaly
     |
     v
 fusion        severity scoring, suppression, kill-chain correlation
     |
     v
 sink          hash-chained JSONL, ECS/CEF export, evidence ledger
```

### Why a hand-rolled parser

dpkt materialises payload objects per layer. That would make the claim "the
enclave never held the payload" unprovable by inspection. Here payload is
reached exactly once, through `PayloadBudgetGuard`, which is the only component
permitted to retain bytes and does so under a per-protocol budget with a stated
reason for each.

### Why slotted dataclasses on the hot path

An `Observation` is constructed once per packet at roughly 180,000 packets a
second. Pydantic validation would cost several microseconds each and cap
throughput before any detection happens. Alerts are low-rate, so they get full
validation and JSON Schema export. Contract stability is enforced separately by
exporting field fingerprints and diffing them.

## The detection tiers

Each tier is allowed to say nothing, which is what makes stacking them useful
rather than merely additive.

**Tier 0 — streaming rules.** For what is definitional. A SYN flood is a SYN
flood: high packet rate at one destination, bare SYNs that never complete, source
entropy far wider than a real client population, packets too small to carry a
request. Rules emit the same `Evidence` structure the model does, so an operator
reads one format.

**Tier 1 — gradient boosting.** LightGBM, for what needs a learned boundary.
Chosen for microsecond CPU inference, native handling of missing features (the
capture-mode mask produces them constantly), and tree SHAP. That last point
decides it: the brief requires supporting evidence per alert, and a tree model
produces that from the model itself rather than as prose written afterwards.
Scored in batches — 297 µs per single-row call against 16 µs per row batched.

**Tier 2 — Half-Space Trees.** For the attack nobody trained on. It learns only
from flows the other tiers did not flag, because learning from everything
teaches it that an ongoing attack is normal. It is the only tier permitted to
say "this is strange" without naming a class, and it runs on a rolling hourly
alert budget: a percentile flags a fixed *fraction* of traffic, so without a cap
the alert count measures volume rather than strangeness.

**Tier 3 — correlation.** Groups alerts by entity within a rolling window and
orders them along the kill chain using the MITRE tactic each class maps to.
Reconnaissance followed by command-and-control followed by exfiltration is an
intrusion and outranks any of its parts. Summaries are templates: an enclave
with no route out cannot call a language model, and a forensic record wants a
deterministic sentence anyway.

## Suppression

A scan touching 4,000 ports is one event, not 4,000 alerts. Repeats fold into
the first alert's `repeat_count` rather than vanishing, so volume stays visible
without being unreadable, and a materially worse repeat escalates — otherwise
suppression would hide exactly the change worth seeing.

The key is `(entity, class, capture_mode)`, and choosing the entity correctly is
load-bearing. Floods are named for the host under attack; everything else names
the actor. Keying a spoofed flood on its source gives one alert per packet,
because the source is fresh every packet. On the demo capture that mistake
produced 79,268 alerts where the corrected version produces one.
