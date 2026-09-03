# Threat-X

**AI-based detection of cyber threats in unidirectional IP traffic**
Smart India Hackathon · Problem statement **26145** · National Technical Research
Organisation (NTRO) · Theme: **Blockchain & Cybersecurity**

A monitoring enclave sits behind a passive tap or a hardware data diode. It sees
everything crossing a gateway link and can reach nothing. Threat-X detects,
classifies and scores cyber threats from that one-way stream alone — no probes,
no handshakes, no payload decryption, no path back — and publishes tamper-evident
intelligence.

> **Status: Phases 0–10 complete, Phase 11 in progress.** Ingest, decapsulation,
> the simulated data diode, flow assembly and the constraint guards; the labelled
> traffic synthesiser, all three feature planes, and four detection tiers — rules,
> a calibrated gradient-boosted classifier with SHAP evidence, specialist
> detectors, unsupervised anomaly detection and kill-chain correlation; the signed
> evidence ledger with cross-enclave indicator sharing; a read-only dashboard; and
> the throughput and capture-mode measurement harnesses. Validated against real
> traffic: **eleven of the thirteen CTU-13 scenarios, seven botnet families,
> 3,309 detections against 34 false positives**, on a model trained on no real
> attack data at all -- below. Not done: CTU-13 scenarios 10 and 11, and the
> compose topology has not been driven end to end. See
> [`EXECUTION_PLAN_SIH26145.md`](EXECUTION_PLAN_SIH26145.md) and
> [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

---

## Measured

Windows 11, Python 3.13.15, 16 logical cores, `data/benign_600.pcap`
(119,115 packets over 599 s, **mean 895 B**), bidirectional capture at full
packet fidelity. Produced by `make bench`, not estimated:

| Stage | Measured | Includes | CPU |
|---|---|---|---|
| Ingest + parse | **182,000 pkt/s ≈ 1,303 Mbps** | pcap read, encapsulation decode, header parse | 1.00 |
| Flow assembly | **89,000 pkt/s ≈ 638 Mbps** | the above, plus canonical keying and per-flow accumulators | 0.98 |
| **End to end, detecting** | **9,900 pkt/s ≈ 71 Mbps** | the above, plus feature planes and every detector tier | 14.5 |
| **Sustained under paced load** | **5,992 pkt/s ≈ 43 Mbps** | full detection, replay ramped until it stopped keeping up | — |

Read that table downwards, not across. Parsing is an order of magnitude cheaper
than detecting, so the parse figure is the one worth quoting only if you say
what it excludes. The number that describes the system is the last one.

**Every rate names the packet size it assumed.** Mbps derived from a packet rate
without stating the mean packet size is the oldest trick in networking
benchmarks, and constraint (d) asks us to demonstrate a target rather than
assert one.

**"CPU" is cores' worth of CPU time per wall-clock second, not a percentage.**
Detection sits near 15 because LightGBM, river and NumPy each thread internally.
So this is a 16-core figure, not a single-core one, and it will not divide
evenly onto smaller hardware.

**These are benign-traffic figures, and attack traffic is heavier.** The same
harness on an attack-dense capture measures roughly two and a half times slower,
because attacks produce dense short flows and every one of them is scored. Quote
the benign number as the idle rate, not as the worst case.

Detection got *faster* between measurements — 7,300 to 9,900 — while gaining the
graph feature plane. Training on one-way vantages produced a model that stops at
62 boosting iterations instead of 500, and the inference saved more than the new
features cost.

**The sustained figure is a lag knee, not a drop knee.** Replaying from a file,
the pipeline never loses a packet when it falls behind — the reader simply
waits — so saturation shows up as growing replay lag instead of loss. On a live
tap the same point is where the ring buffer starts dropping. Quoting a
lag-derived rate as drop-free would be the same dishonesty as hiding the packet
size.

```bash
make bench
```

## What a one-way vantage costs

The brief is about unidirectional traffic, so the honest question is what the
system loses when it can only see one side. `make sweep-modes` runs the same
capture from all three vantages, actually dropping the packets each one cannot
see rather than relabelling the same data. On `data/demo_full.pcap`:

| Class | bidirectional | egress-only | ingress-only |
|---|---|---|---|
| c2_beaconing | 1.00 | 1.00 | **0.00** |
| data_exfiltration | 1.00 | 1.00 | **0.00** |
| encrypted_c2 | 1.00 | 1.00 | **0.00** |
| ddos_slow_http | 1.00 | **0.00** | 1.00 |
| ddos_udp_amplification | 1.00 | **0.00** | 1.00 |
| ddos_syn_flood, dga_domain, dns_tunneling, both recon classes | 1.00 | 1.00 | 1.00 |
| **benign false positives** | **0** | **0** | **0** |

The losses are the expected physics, which is the point of measuring rather than
asserting them: an egress-only tap cannot see inbound floods aimed at hosts
behind it, and an ingress-only tap cannot see a client checking in or moving
data out. Nothing recovers a class the vantage genuinely cannot observe.

That last row was 0, 117 and 234 before the model was trained on degraded
vantages as well as bidirectional ones. A model fitted only on complete
conversations has never seen a feature marked unavailable, so behind a one-way
tap it routes on a default branch it never learned and reports maximum
confidence on no signal. Showing it those rows during training removed every
false positive without costing a single class its recall.

The losses that remain are the ones the vantage genuinely causes.

## Against real traffic

Everything above measures our own synthesiser. This does not.

Trained purely on synthetic traffic, tested against **CTU-13** — botnet captures
recorded at CVUT in 2011, fourteen years before this code existed. Eleven of the
thirteen scenarios, seven botnet families:

| | Alerts on infected hosts | False positives | Hosts found |
|---|---|---|---|
| Neris (1, 2, 9) | 2,315 | 32 | 12 / 12 |
| Rbot (3, 4) | 470 | 0 | 3 / 3 |
| Virut (5, 13) | 283 | 1 | 2 / 2 |
| Murlo (8) | 110 | 0 | 1 / 1 |
| NSIS.ay (12) | 128 | 0 | **3 / 9** |
| Donbot (6), Sogou (7) | 3 | 1 | 2 / 2 |
| **total** | **3,309** | **34** | **23 / 29** |

**Host-level recall is 79%**, and it is **23 of 23** counting only hosts the
capture contains enough of for a behavioural detector to have said anything.
Both numbers are real and the difference is entirely scenario 12: its six missed
hosts are external peers of a peer-to-peer botnet, present as four or five flows
each. Every unfound host across all eleven scenarios has five flows or fewer;
every host with more than sixty was found.

We report the strict number first because the second is a reframing rather than
a detection improvement — nothing finds anything it did not find before.

Full table, caveats, and why flood victims are counted separately from false
positives, in [`docs/EVALUATION.md`](docs/EVALUATION.md).

**The other half of the real-traffic picture.** Ten minutes of ordinary
browsing, containing no attacks, produced **31 alerts** — about 186 an hour. The
zero reported on the synthetic benign capture does not survive contact with a
real workstation. Chasing that down found two incorrect feature computations and
a deeper problem: the model asserting classes whose defining evidence was absent,
because synthetic training data satisfied every precondition implicitly. A
plausibility gate, a concentration requirement on slow HTTP, and per-class dedupe
windows bring it to **5 alerts — about 30 an hour — with no class losing recall
on the demo capture or on any CTU-13 scenario.**

Improved, not solved, and 30 an hour is still more than a clean network should
produce.

## Quick start

The whole demo in one command — generate labelled traffic, detect over it with
the ledger on, verify the chain, then serve the dashboard:

```bash
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```

On Linux or macOS the same sequence is `make demo-full`. The PowerShell script
exists because `make` is not installed on a stock Windows box, and the machine
this has to work on is a laptop on a stage.

Everything below is the same steps run one at a time.

```bash
python -m venv .venv && ./.venv/Scripts/pip install -e ".[dev]"
```

```bash
./.venv/Scripts/python -m threatx.cli makepcap --out data/demo.pcap --seconds 30
```

```bash
./.venv/Scripts/python -m threatx.cli replay --pcap data/demo.pcap --show-records 10
```

Show the enforced read-only and no-decryption policy:

```bash
./.venv/Scripts/python -m threatx.cli guards
```

### The dashboard

Detection writes three files beside each other — the hash-chained alert log, the
correlated incidents, and the run's own account of itself. The dashboard reads
them; it never talks to the detector.

```bash
./.venv/Scripts/python -m threatx.cli serve --alerts alerts/demo.jsonl
```

Binds loopback. It sits on the SOC side of Boundary B, so it has no business
being reachable from the monitored network, and it holds no route back toward
it. Every asset is served locally: the enclave is air-gapped, and a CDN link
that fails on demo day is an avoidable death.

### The diode demo

Terminal 1 — the enclave, listening on a receive-only socket:

```bash
./.venv/Scripts/python -m threatx.cli diode-listen
```

Terminal 2 — a separate process transmitting one way, with 5 % simulated tap loss:

```bash
./.venv/Scripts/python -m diodesim.sender --pcap data/demo.pcap --drop-rate 0.05
```

Kill the enclave. The sender carries on regardless, because nothing ever comes
back. The enclave reports exactly how many packets the tap dropped, derived from
sequence gaps rather than assumed to be zero.

## The constraints, and how they are enforced

| Brief constraint | Enforcement | Proof |
|---|---|---|
| (a) Read-only ingest, no return path | `EgressGuard` denies connect/sendto into the observed network and blocks raw sockets outright | `tests/test_no_return_path.py` (9 tests) |
| (b) No payload decryption | `PayloadBudgetGuard` — the only component that may retain payload, limited to four declared cleartext regions | `tests/test_no_decryption.py` (8 tests) |
| (c) Streaming, not batch | 5 s active timeout emits partial records while flows are still running | `tests/test_flow_table.py::test_active_timeout_emits_partial_records` |
| (d) Defined throughput target | Measured and reported on every run, drops included | table above; Phase 10 bench harness |
| (e) Standardised alert schema | Alert v2.0.0, JSON Schema exported and diffed in CI | `tests/test_contracts.py` |

Detection currently produces **0 false positives** across ten minutes of benign
traffic that deliberately includes the hard negatives — NTP and Modbus poll
loops, telemetry heartbeats, nightly backups and CDN churn — while finding all
ten attack classes in the demo capture. The beacon detector is the one that
matters here: Modbus polls at exactly 1 Hz forever and is more regular than any
implant, so it is separated on destination locality and payload size rather than
on regularity.

Full argument: [`docs/NO_RETURN_PATH.md`](docs/NO_RETURN_PATH.md).

## What exists now

```
threatx/
  contracts/      frozen data contracts (Phase 0) — Observation, FlowRecord,
                  Alert v2.0.0, LedgerBlock, FeatureSpec
  guards.py       EgressGuard + PayloadBudgetGuard  ← constraints (a) and (b)
  ingest/         pcap reader/writer, wall-clock-accurate replay, diode
                  listener, encapsulation parser, ring buffer
  flow/           canonical keying, Welford accumulators, bounded LRU table
  testing/        hand-rolled packet builders for golden fixtures
  config.py       one YAML file, no magic numbers, unknown key = hard error
  features/       plane A per-flow vectors, plane B entity sketches,
                  plane C protocol metadata (DNS, TLS and QUIC ClientHello)
  detect/         Tier-0 streaming rules and specialists, Tier-1 gradient
                  boosting with tree SHAP, Tier-2 Half-Space Trees, the engine
  fusion/         severity scoring, alert suppression, calibration, and
                  kill-chain incident correlation
  sink/           hash-chained JSONL, in-memory ring, ECS and CEF export
  api/            read-only dashboard: REST, batched WebSocket push, and the
                  static page it serves (no build step, no CDN)
  ledger/         Merkle trees, Ed25519 signing, proof-of-authority, verification
  cli.py          threatx replay | synth | detect | serve | train | verify | keygen
eval/             dataset construction, grouped splits, training, metrics
diodesim/         the transmit side of a simulated data diode
synth/            scenario YAML -> pcap + ground-truth manifest
```

Encapsulation handled: VLAN, QinQ, MPLS, GRE (with optional key), VXLAN, IPv6
with extension-header chains, IPv4 fragments, raw-IP and Linux SLL link types.
A parser that assumes plain Ethernet/IPv4 silently misreads a real peering link.

## Design decisions worth knowing

**Slotted dataclasses on the hot path, pydantic on the cold path.** An
`Observation` is built once per packet at ~100k/s; pydantic validation would cost
3–6 µs each and cap throughput before any real work. Alerts are low-rate, so they
get full validation and JSON Schema export. Contract stability is still enforced
— field fingerprints are exported and diffed in CI.

**A hand-rolled parser instead of dpkt.** dpkt materialises payload objects per
layer, which would make "the enclave never held the payload" unprovable. Here,
payload is reached exactly once, through the budget guard.

**Three tiers, and each one is allowed to say nothing.** Tier-0 rules catch what
is definitional (a SYN flood is a SYN flood). Tier-1 gradient boosting handles
what needs a learned boundary, and every alert it raises carries the tree-SHAP
features that produced it. Tier-2 Half-Space Trees exist for the attack nobody
trained on, and are the only tier that may say "this is strange" without naming
a class. Tier-2 learns only from flows the other tiers did not flag — learning
from everything teaches it that an attack in progress is normal.

**The anomaly tier runs on an alert budget.** Flagging the top 0.1% of anything
means the alert count tracks traffic volume rather than strangeness: on a busy
link that is thousands of technically-correct, individually-useless alerts an
hour. The tier caps itself per rolling hour and reports what it withheld. A cap
rather than a displacement, because an alert that has been written and
hash-chained cannot be retracted to make room for a better one.

**Wall-clock-accurate replay by default.** Replaying a pcap as fast as it reads
collapses every inter-arrival gap and silently destroys every timing feature.
`--no-pace` exists for benchmarking and reports `timing_preserved: false` so a
number produced that way can never be mistaken for a live-rate claim.

## Tests

```bash
./.venv/Scripts/python -m pytest tests/ -q
```

300 tests. The four that matter most are the constraint tests in the table above:
they are the difference between claiming compliance and demonstrating it.

## Documentation

| File | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | The two boundaries, the pipeline, capture modes, the detection tiers |
| [`docs/NO_RETURN_PATH.md`](docs/NO_RETURN_PATH.md) | The read-only and no-decryption proof |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | What is defended, what is assumed, and who defeats it |
| [`docs/MODEL_CARD.md`](docs/MODEL_CARD.md) | The Tier-1 classifier: data, hyperparameters, metrics, failure modes |
| [`docs/EVALUATION.md`](docs/EVALUATION.md) | Splits, metrics, the capture-mode comparison, and what has not been run |
| [`docs/FEATURES.md`](docs/FEATURES.md) | Generated from the feature registry: every feature, its validity and unit |
| [`docs/LEDGER.md`](docs/LEDGER.md) | Ledger design, consensus, and its honest limits |
| [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) | Every known weakness, stated first by us |
| [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) | The eight-minute walkthrough, with commands |
| [`EXECUTION_PLAN_SIH26145.md`](EXECUTION_PLAN_SIH26145.md) | All 11 phases, the compliance audit, the ledger design, the timeline |
| `RESEARCH_SIH26145.md` | Detection science: features, models, threat playbooks |
