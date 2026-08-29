# EXECUTION PLAN — SIH 26145

**AI-Based Detection of Cyber Threats in Unidirectional IP Traffic**
Organisation: National Technical Research Organisation (NTRO) · Category: Software ·
Theme: **Blockchain & Cybersecurity**

Project name: **Threat-X** — passive threat intelligence for one-way links.

> **What this document is.** The buildable counterpart to `RESEARCH_SIH26145.md`.
> The research file fixed the vocabulary, the feature catalogue and the model
> choices. This file fixes **what gets written, in what order, by whom, and how
> we prove it works.** Every phase has exact file names, exact parameters, an
> acceptance checklist, and a demo checkpoint.
>
> **What changed from the research file.** Three things:
>
> 1. A full **audit against the problem statement, clause by clause** (Part I) —
>    the research file covers roughly 70% of what is actually being marked. The
>    misses are listed with fixes.
> 2. A **blockchain subsystem** (Part V). The research file has none, and the
>    theme is *Blockchain & Cybersecurity*. This is not a bolt-on: the brief's
>    own opening sentence asks for "a clean chain of custody for forensic use",
>    which is exactly what a signed, Merkle-anchored evidence ledger provides.
> 3. A **simulated data diode plus enforced no-return-path guards** (Phase 1).
>    The research file treats read-only ingest as a scope statement. We make it
>    something the code enforces and a test proves. That is a scoring line
>    almost nobody else will claim.

---

## Contents

**Part I — [Problem-statement compliance audit](#part-i--problem-statement-compliance-audit)**
**Part II — [Upgraded architecture](#part-ii--upgraded-architecture)**
**Part III — [Repository layout](#part-iii--repository-layout)**
**Part IV — [The phases](#part-iv--the-phases)**
&nbsp;&nbsp;· [Phase 0 — Foundations and contracts](#phase-0--foundations-and-contracts)
&nbsp;&nbsp;· [Phase 1 — Ingest, diode simulation, flow assembly, guards](#phase-1--ingest-diode-simulation-flow-assembly-guards)
&nbsp;&nbsp;· [Phase 2 — Labelled traffic synthesiser](#phase-2--labelled-traffic-synthesiser)
&nbsp;&nbsp;· [Phase 3 — Feature planes A / B / C](#phase-3--feature-planes-a--b--c)
&nbsp;&nbsp;· [Phase 4 — Tier-0 detectors and the alert sink](#phase-4--tier-0-detectors-and-the-alert-sink)
&nbsp;&nbsp;· [Phase 5 — Evidence Ledger, blockchain core](#phase-5--evidence-ledger-blockchain-core)
&nbsp;&nbsp;· [Phase 6 — Tier-1 classifier, SHAP evidence, calibration](#phase-6--tier-1-classifier-shap-evidence-calibration)
&nbsp;&nbsp;· [Phase 7 — Specialist detectors](#phase-7--specialist-detectors)
&nbsp;&nbsp;· [Phase 8 — Tier-2 anomaly and Tier-3 fusion](#phase-8--tier-2-anomaly-and-tier-3-fusion)
&nbsp;&nbsp;· [Phase 9 — Dashboard](#phase-9--dashboard)
&nbsp;&nbsp;· [Phase 10 — Benchmark, evaluation, packaging, docs](#phase-10--benchmark-evaluation-packaging-docs)
&nbsp;&nbsp;· [Phase 11 — Stretch](#phase-11--stretch)
**Part V — [Evidence Ledger design](#part-v--evidence-ledger-design)**
**Part VI — [Data, labels and training protocol](#part-vi--data-labels-and-training-protocol)**
**Part VII — [Performance engineering](#part-vii--performance-engineering)**
**Part VIII — [Dashboard and API specification](#part-viii--dashboard-and-api-specification)**
**Part IX — [Testing, CI and definition of done](#part-ix--testing-ci-and-definition-of-done)**
**Part X — [Documentation deliverables and judging map](#part-x--documentation-deliverables-and-judging-map)**
**Part XI — [Timeline, team tracks, cut list](#part-xi--timeline-team-tracks-cut-list)**
**Part XII — [Corrections and upgrades to the research file](#part-xii--corrections-and-upgrades-to-the-research-file)**
**Part XIII — [Risk register and open decisions](#part-xiii--risk-register-and-open-decisions)**
**Appendices — [schemas, config, CLI, taxonomy, dependencies](#appendix-a--alert-schema-v200)**

---

# Part I — Problem-statement compliance audit

Every sentence of the brief that could be scored, mapped to coverage.
**Verdict key:** ✅ research covers it · ⚠️ partial, needs upgrade · ❌ missing.

## I.1 Functional requirements

| # | Brief says | Verdict | Gap and fix | Phase |
|---|---|---|---|---|
| F1 | "ingests a one-directional stream of IP traffic **from a simulated IP data**" | ⚠️ | Research has a pcap replayer. The brief expects a *simulated source feeding the enclave*. Build `diodesim/` — a separate OS process transmitting over a **one-way UDP socket** into the enclave collector, with no listener on the sender side. Makes unidirectionality physical, not rhetorical. | 1 |
| F2 | "detects, classifies, and **scores**" | ⚠️ | The schema has a `severity` field but nothing in the research *computes* it. Define a severity function (Phase 4.6) combining class base-risk, calibrated confidence, blast radius, kill-chain stage. | 4, 8 |
| F3 | "in near real time" | ✅ | Two-plane streaming design; every alert stamps `detection_latency_ms`. | 1–4 |
| F4 | "can never re-contact … cannot rely on completing any handshake … cannot issue any action back" | ⚠️ | Stated as scope, not enforced. Add `threatx/guards.py`: an **egress guard** that wraps `socket.socket.connect/send/sendto` in the enclave process and raises on any destination inside the configured capture network, plus `tests/test_no_return_path.py` and an import-lint. **Converts a claim into evidence.** | 1 |
| F5 | "output is intelligence as labelled alerts, confidence scores, and supporting evidence" | ✅ | Alert schema + SHAP evidence. Upgrade: a uniform `Evidence` interface so Tier-0 *rule* alerts also emit `value`/`baseline`/`contribution` — SHAP only covers Tier-1. | 4, 6 |
| F6 | "displayed on visualisation dashboard" | ✅ | Part VIII. | 9 |
| F7a | Volumetric/protocol DDoS from "flow-level rate **and source-IP entropy** statistics" | ✅ | The brief names the exact two features. Make both appear *by name* in the evidence panel — free alignment marks. | 4 |
| F7b | C2 beaconing: "periodicity and inter-arrival analysis … toward a small set of destinations" | ✅ | `iat_cv` + spectral + autocorrelation + `dst_set_cardinality`. | 7 |
| F7c | DGA + DNS tunnelling: "entropy/n-gram analysis … query-length and record-type anomalies" | ✅ | Covered. Add the **DoH/DoT blind-spot** disclosure — Part XII.4. | 7 |
| F7d | Encrypted-session malware: "JA3/JA3S or JA4 … packet-size and timing sequences, without decrypting payload" | ⚠️ | Covered, but add the no-decryption guard (C-b) and handle the JA3S half honestly per capture mode. | 7 |
| F7e | Recon: "fan-out patterns … across many destination ports or hosts" | ✅ | HyperLogLog cardinality. | 4 |
| F7f | Exfiltration: "asymmetric flow-volume anomalies and unusual outbound-to-inbound byte ratios" | ✅ | Note the brief *requires* out:in ratio → confirms bidirectional is the intended primary capture mode. Demo bidirectional, flip to egress-only live. | 7 |

## I.2 Architectural constraints — the hard scoring lines

| # | Constraint | Verdict | Gap and fix | Phase |
|---|---|---|---|---|
| C-a | Read-only ingest, no return path, no inline block | ⚠️→✅ | Enforced by `guards.py` + diode sim + `docs/NO_RETURN_PATH.md`. Also: the enclave writes **outward** to the ledger/SOC — a *different boundary*, and it must be drawn as such or a judge will read it as a violation. See II.1. | 1, 5 |
| C-b | No payload decryption | ⚠️→✅ | `threatx/parse/payload_policy.py`: parsers request a **byte budget** from a declared allow-list of cleartext regions (DNS question section, TLS record header + ClientHello, QUIC Initial per RFC 9001, cleartext HTTP request line). Everything else is hashed and dropped at ingest. `tests/test_no_decryption.py` asserts no parser ever sees a byte outside its budget. | 1, 3 |
| C-c | Streaming, not batch | ✅ | 1 s sketch plane + 5 s active-timeout flow plane. Acceptance: alerts appear *while* the replay is still running, on screen. | 1–4 |
| C-d | **Defined throughput target — state and demonstrate** | ⚠️ | Make `bench/` a first-class deliverable whose number lands in the README, a dashboard tile, and slide 1. The most commonly skipped requirement in this class of problem. | 10 |
| C-e | Standardised alert schema | ⚠️ | Upgrade to `alert.schema.json` v2.0.0 with severity, ledger provenance, MITRE, capture mode, degraded flag; validated in CI; exported as ECS and CEF. | 0, 4 |
| C-θ | **Theme: Blockchain & Cybersecurity** | ❌ | Entirely absent from the research file. Part V. Non-negotiable — the theme is on the scorecard. | 5, 11 |

## I.3 Deliverables named in the brief

| Deliverable | Verdict | Action | Phase |
|---|---|---|---|
| "working prototype (source repository) implementing ingest, feature extraction, model inference, and alert output" | ⚠️ | Must run for a judge in one command: `make demo` or `docker compose up`. Reproducibility is a deliverable, not hygiene. | 0, 10 |
| "documentation of the model(s) used, features engineered, and the training/validation approach" | ⚠️ | Three concrete files: `docs/MODEL_CARD.md`, `docs/FEATURES.md`, `docs/EVALUATION.md`. Written as we go, not the night before. | ongoing |
| "simple dashboard of live **or replayed** detections with severity and confidence" | ⚠️ | "Replayed" implies transport controls: play / pause / seek / speed ×0.5–×10. Cheap to add, and it makes the demo controllable when nerves hit. | 9 |
| Dataset section names iperf3, Ostinato, TRex, hping3, Slowloris, dnscat2, iodine, DGArchive, C2 emulator | ⚠️ | Map **each named tool** to a synthesiser module or a captured pcap and put that table in the README. When the panel reads their own tool list back in our docs, credibility is immediate. | 2 |

**Bottom line:** the research is strong on detection science, weak on
*demonstrable compliance* and *theme fit*. This plan closes both.

---

# Part II — Upgraded architecture

## II.1 The two boundaries — put this on the first slide

The most likely way to lose the read-only mark is to draw the blockchain as an
arrow leaving the enclave and have a judge read it as a return path. Pre-empt it
by naming two distinct boundaries and showing that they never meet.

```
 ┌ PRODUCTION NETWORK ───────┐        ┌ MONITORING ENCLAVE ──────────┐        ┌ SOC / PEER SITES ──┐
 │                           │  B-A   │                              │  B-B   │                    │
 │ gateway / peering link    │ ═════▶ │ Threat-X pipeline            │ ─────▶ │ Evidence Ledger    │
 │                           │  ONE   │ ingest → features → detect   │ write- │ peers, SIEM, SOAR  │
 │ ✗ never receives anything │  WAY   │ → alerts → ledger client     │  only  │ human analysts     │
 └───────────────────────────┘        └──────────────────────────────┘        └────────────────────┘
      ▲                                                                                  │
      └───────── ✗ NO PATH EXISTS. Mitigation, if any, is a human decision on a ─────────┘
                 separately-approved out-of-band channel Threat-X never touches.

 Boundary A (tap / data diode) : production → enclave. Unidirectional in hardware in the real
   deployment; simulated by `diodesim` here; enforced in software by `threatx.guards.EgressGuard`.
 Boundary B (publication)      : enclave → ledger / SOC. Also one-way, and it terminates in the
   analyst domain, NOT in production. Constraint (a) forbids a path back to the traffic source.
   It does not forbid the enclave producing output — the brief explicitly asks for output.
```

Say this out loud in the demo. It turns the biggest available objection into a
demonstration of rigour.

## II.2 The nine stages

```
 ┌ STAGE 0 · TRAFFIC SOURCE (outside the enclave) ──────────────────────────────┐
 │ synth/ generator | pcap corpus | live NIC (optional)                         │
 │ → diodesim/sender.py : one-way UDP transport, no bind, no recv, no reply     │
 └──────────────────────────────────────┬──────────────────────────────────────┘
                                        ▼  Boundary A — one way, enforced
 ┌ 1 · INGEST ─────────────────────────────────────────────────────────────────┐
 │ sources: pcap replay (wall-clock accurate) | UDP diode listener | NIC        │
 │          | IPFIX / NetFlow v9 / v5 collector | sFlow collector               │
 │ decap: VLAN / QinQ, MPLS, GRE, VXLAN, IPv6 + ext headers, IP fragments       │
 │ → Observation records · payload budget applied · ring buffer + drop counter  │
 └──────────────────────────────────────┬──────────────────────────────────────┘
 ┌ 2 · FLOW ASSEMBLY ──────────────────────────────────────────────────────────┐
 │ canonical bidirectional key + initiator · bounded LRU (2^20)                 │
 │ active timeout 5 s → partial records with window_index · idle timeout 15 s   │
 └──────────────────────────────────────┬──────────────────────────────────────┘
 ┌ 3 · FEATURE EXTRACTION ─────────────────────────────────────────────────────┐
 │ A per-flow vector (~80)  ·  B entity sketches (CMS / HLL / MG / H / EWMA)    │
 │ C protocol metadata (DNS · TLS ClientHello · QUIC Initial · cleartext HTTP)  │
 └──────────────────────────────────────┬──────────────────────────────────────┘
 ┌ 4 · DETECTION ──────────────────────────────────────────────────────────────┐
 │ T0 streaming rules ∥ T1 LightGBM ∥ T2 Half-Space Trees ∥ specialists         │
 │ (beacon · DGA · dns-tunnel · encrypted-session)                              │
 └──────────────────────────────────────┬──────────────────────────────────────┘
 ┌ 5 · FUSION & SCORING ───────────────────────────────────────────────────────┐
 │ dedupe · isotonic calibration per class · severity function ·                │
 │ entity correlation → incidents · kill-chain escalation · suppression         │
 └──────────────────────────────────────┬──────────────────────────────────────┘
 ┌ 6 · ALERT SINK ─────────────────────────────────────────────────────────────┐
 │ canonical JSON (JCS) · per-record SHA-256 hash chain · append-only JSONL     │
 │ · in-memory ring for the UI · ECS + CEF syslog export                        │
 └───────────┬──────────────────────────────────────┬──────────────────────────┘
             ▼ async, off the hot path              ▼
 ┌ 7 · EVIDENCE LEDGER ────────────────────┐  ┌ 8 · DASHBOARD ─────────────────┐
 │ batch → Merkle tree → block header      │  │ FastAPI + WebSocket push       │
 │ → Ed25519 sign → PoA quorum across      │  │ tiles · alert stream · evidence│
 │   3 enclave peers → chain.jsonl         │  │ entity · incident · ledger     │
 │ optional: anchor root to an EVM devnet  │  │ pipeline health · replay ctl   │
 └───────────┬─────────────────────────────┘  └────────────────────────────────┘
             ▼
 ┌ 9 · VERIFICATION & EXPORT ──────────────────────────────────────────────────┐
 │ `threatx verify` CLI · Merkle inclusion proof per alert · live tamper demo     │
 │ · privacy-preserving IoC commitments for cross-site sharing                  │
 └─────────────────────────────────────────────────────────────────────────────┘
```

## II.3 Capture mode and ingest fidelity — four modes, not three

The research file has `capture_mode ∈ {bidirectional, egress_only, ingress_only}`
and treats fidelity separately. The brief names NetFlow/IPFIX/sFlow as first-class
inputs, and a flow-record-only feed has *no packets at all* — no SPLT, no TLS
ClientHello, no DNS qname. So fidelity must gate detectors as strictly as mode does:

```python
class CaptureMode(StrEnum):          # which directions we see
    BIDIRECTIONAL  = "bidirectional"
    EGRESS_ONLY    = "egress_only"
    INGRESS_ONLY   = "ingress_only"

class Fidelity(StrEnum):             # at what resolution
    FULL_PACKET    = "full_packet"       # everything works
    SAMPLED_1_IN_N = "sampled_1_in_n"    # timing detectors OFF
    FLOW_RECORD    = "flow_record"       # plane C OFF, SPLT OFF, plane A partial
```

Every detector declares `requires_modes` and `min_fidelity`. The orchestrator
**refuses to run** a detector whose requirements are unmet and surfaces that as a
dashboard badge — *"beacon detector: disabled, sampled input"*. Silently running a
timing model on 1:1000 sampled data is exactly the failure this prevents.

**Confidence ceilings** (defaults below; replace with measured values in Phase 10):

| Detector | bidirectional | egress_only | ingress_only | flow_record |
|---|---|---|---|---|
| `ddos_*` | 0.98 | 0.95 | 0.95 | 0.90 |
| `recon_*` | 0.97 | 0.95 | 0.70 | 0.90 |
| `c2_beaconing` | 0.95 | 0.93 | 0.60 | 0.75 |
| `dga_domain` / `dns_tunneling` | 0.95 | 0.85 | 0.55 | *disabled* |
| `encrypted_c2` | 0.92 | 0.78 | 0.50 | *disabled* |
| `data_exfiltration` | 0.94 | 0.70 | 0.40 | 0.80 |

A capped alert always carries `degraded: true` and a human-readable
`degraded_reason`.

---
# Part III — Repository layout

New repository, initialised in `C:\Users\harsh\SIH-WINNER-26` (currently empty —
this is the right home; keep it out of the AETHERGRID repo as the research file
says).

```
threat-x/
├─ README.md                     # what it is, one-command demo, the throughput number
├─ Makefile                      # make setup | synth | demo | bench | test | train
├─ docker-compose.yml            # enclave + 3 ledger peers + dashboard
├─ pyproject.toml                # deps pinned; python = ">=3.11,<3.13"
├─ config/
│  ├─ threatx.yaml                 # the single source of truth for every parameter
│  ├─ thresholds.yaml            # Tier-0 rule thresholds, per capture mode
│  └─ genesis.json               # ledger authority set (public keys), chain id
├─ threatx/
│  ├─ __init__.py
│  ├─ cli.py                     # typer app: run, replay, bench, verify, keygen, train
│  ├─ config.py                  # pydantic-settings loader + validation
│  ├─ guards.py                  # EgressGuard, PayloadBudgetGuard  ← constraint (a) and (b)
│  ├─ contracts/                 # Phase 0 — nothing else is built until these are frozen
│  │  ├─ observation.py          # Observation
│  │  ├─ flow.py                 # FlowKey, FlowRecord
│  │  ├─ features.py             # FeatureVector, FeatureSpec (name, mode, fidelity, dtype)
│  │  ├─ alert.py                # Alert v2.0.0, Evidence, Severity, ThreatClass
│  │  ├─ ledger.py               # LedgerBlock, MerkleProof, IoCCommitment
│  │  └─ schemas/                # generated JSON Schema, committed, diffed in CI
│  ├─ ingest/
│  │  ├─ base.py                 # Source protocol: iter_observations() -> Iterator[Observation]
│  │  ├─ pcap_replay.py          # wall-clock accurate, speed factor, seek
│  │  ├─ diode_listener.py       # UDP receive-only socket  ← Boundary A endpoint
│  │  ├─ live_nic.py             # optional, flagged off by default
│  │  ├─ ipfix.py                # NetFlow v5/v9 + IPFIX collector (RFC 7011)
│  │  ├─ sflow.py                # sFlow v5, sets Fidelity.SAMPLED_1_IN_N
│  │  ├─ decap.py                # VLAN/QinQ, MPLS, GRE, VXLAN, IPv6 ext hdrs, fragments
│  │  └─ ring.py                 # lock-free-ish ring buffer + drop counter
│  ├─ flow/
│  │  ├─ key.py                  # canonical key, initiator inference
│  │  ├─ table.py                # bounded LRU flow table, active/idle timeouts
│  │  └─ record.py               # accumulators (welford stats, SPLT buffer)
│  ├─ features/
│  │  ├─ plane_a.py              # per-flow vector
│  │  ├─ plane_b/
│  │  │  ├─ sketches.py          # CountMinSketch, HyperLogLog, MisraGries
│  │  │  ├─ entropy.py           # windowed empirical entropy over top-K + residual
│  │  │  ├─ ewma.py              # per-entity baselines, warm-up state
│  │  │  └─ windows.py           # 1s / 10s / 60s / 600s tumbling+sliding managers
│  │  ├─ plane_c/
│  │  │  ├─ dns.py               # qname features, PSL split, n-gram model
│  │  │  ├─ tls.py               # JA3 / JA4, extension ordering, SNI
│  │  │  ├─ quic.py              # RFC 9001 Initial unprotect, JA4Q-style
│  │  │  └─ http.py              # cleartext only
│  │  └─ registry.py             # FeatureSpec registry: name → validity, dtype, docs
│  ├─ detect/
│  │  ├─ base.py                 # Detector protocol + requires_modes / min_fidelity
│  │  ├─ tier0_rules.py          # deterministic streaming thresholds
│  │  ├─ tier1_lgbm.py           # multiclass LightGBM + SHAP evidence
│  │  ├─ tier2_anomaly.py        # river HalfSpaceTrees, benign-only
│  │  ├─ beacon.py               # periodicity specialist
│  │  ├─ dga.py                  # char/n-gram specialist
│  │  ├─ dns_tunnel.py           # per-client aggregate specialist
│  │  └─ encrypted.py            # JA3/JA4 + SPLT specialist
│  ├─ fusion/
│  │  ├─ calibrate.py            # isotonic per class, loaded from model bundle
│  │  ├─ severity.py             # the scoring function  ← requirement F2
│  │  ├─ dedupe.py               # suppression keys, repeat_count
│  │  └─ incidents.py            # entity correlation + kill-chain escalation
│  ├─ sink/
│  │  ├─ jsonl.py                # canonical JSON, hash chain, append-only
│  │  ├─ ring.py                 # in-memory ring for the UI
│  │  └─ exporters.py            # ECS JSON, CEF syslog
│  ├─ ledger/                    # ← the blockchain subsystem, Part V
│  │  ├─ canonical.py            # RFC 8785 JSON Canonicalisation
│  │  ├─ merkle.py               # tree, root, inclusion proof, verify
│  │  ├─ block.py                # header, hashing, serialisation
│  │  ├─ keys.py                 # Ed25519 keygen, sign, verify
│  │  ├─ node.py                 # PoA peer: propose, endorse, commit, gossip
│  │  ├─ client.py               # async writer from the alert sink
│  │  ├─ verify.py               # full-chain + single-alert verification
│  │  ├─ ioc.py                  # privacy-preserving IoC commitments
│  │  └─ anchor_evm.py           # optional: web3 anchor to a local devnet
│  ├─ api/
│  │  ├─ server.py               # FastAPI app
│  │  ├─ ws.py                   # WebSocket broadcast hub
│  │  └─ routes/                 # alerts, incidents, entities, health, ledger, replay
│  └─ pipeline.py                # the orchestrator: wires stages, owns the shards
├─ synth/
│  ├─ generate.py                # CLI: scenario yaml → pcap + manifest
│  ├─ background.py              # benign mix incl. the hard negatives
│  ├─ attacks/
│  │  ├─ ddos_syn.py  ddos_udp_amp.py  slowloris.py
│  │  ├─ scan.py      beacon.py        dga.py
│  │  ├─ dns_tunnel.py exfil.py        encrypted_c2.py
│  ├─ scenarios/                 # demo.yaml, eval_full.yaml, sweep_*.yaml
│  └─ manifest.py                # ground-truth sidecar writer
├─ diodesim/
│  ├─ sender.py                  # one-way transmitter, no socket bind, no recv
│  └─ README.md                  # why this models a hardware diode
├─ models/                       # bundles: lgbm/*.txt, calib/*.pkl, ngram/*.npz, MANIFEST.json
├─ bench/
│  ├─ bench.py                   # load ramp to the drop knee, latency percentiles
│  └─ results/                   # committed JSON + generated plots
├─ eval/
│  ├─ train.py  evaluate.py  ablate.py  sweep.py
│  └─ results/
├─ ui/                           # static, no build step
│  ├─ index.html  app.js  styles.css  uplot.min.js
├─ tests/
│  ├─ test_no_return_path.py     # constraint (a)
│  ├─ test_no_decryption.py      # constraint (b)
│  ├─ test_streaming_latency.py  # constraint (c)
│  ├─ test_alert_schema.py       # constraint (e)
│  ├─ test_ledger_*.py           # merkle, tamper, quorum
│  └─ ... unit + integration + golden-pcap tests
└─ docs/
   ├─ ARCHITECTURE.md  FEATURES.md  MODEL_CARD.md  EVALUATION.md
   ├─ LEDGER.md  NO_RETURN_PATH.md  THREAT_MODEL.md  LIMITATIONS.md
   └─ DEMO_SCRIPT.md
```

**Environment note (checked on this machine).** Python 3.13.15 and Node 24 are
installed; *none* of the required Python packages are. Several of them
(`nfstream`, some `shap`/`numba` paths, `torch`) still have rough edges on 3.13.
**Create the venv on Python 3.11 or 3.12.** Pin it in `pyproject.toml` and say so
in the README so a judge's machine reproduces.

---

# Part IV — The phases

Each phase is sequenced so that **something demoable exists at the end of it**.
Effort is given in person-days for a 5-person team; the parallel-track calendar
is in Part XI.

---

## Phase 0 — Foundations and contracts

**Goal.** Freeze every data structure the rest of the system passes around, so no
module is written twice.
**Effort.** 1 day · **Track.** whole team, together, once.

### 0.1 Repo and environment
- `git init`; `pyproject.toml` with pinned deps (Appendix E); `python -m venv .venv` on 3.11/3.12.
- `Makefile` targets: `setup`, `synth`, `demo`, `bench`, `test`, `train`, `verify`.
- Pre-commit: `ruff`, `black`, `mypy --strict` on `threatx/contracts` and `threatx/ledger` only (strict everywhere is a hackathon tax).

### 0.2 The contracts
Write these as pydantic v2 models and export JSON Schema into
`threatx/contracts/schemas/`. CI fails if a schema changes without a version bump.

```python
class Observation(BaseModel):        # the only thing ingest produces
    ts_ns: int                       # capture-relative nanoseconds (see XII.6)
    src_ip: str; dst_ip: str
    src_port: int | None; dst_port: int | None
    proto: int                       # IANA
    ip_version: Literal[4, 6]
    l3_len: int; l4_payload_len: int
    tcp_flags: int | None; ttl: int | None; ip_id: int | None
    tcp_window: int | None; tcp_opts_hash: int | None
    direction: Literal["fwd", "rev", "unknown"]
    fidelity: Fidelity
    sample_rate: int = 1             # N for sampled sources
    encap: list[str] = []            # ["vlan:100", "vxlan:5001"]
    payload_slice: bytes | None      # ONLY what payload_policy allows
    vantage: str                     # which tap/peer produced it
```

```python
class Alert(BaseModel):              # v2.0.0 — full example in Appendix A
    schema_version: Literal["2.0.0"]
    alert_id: UUID; detected_at: datetime; observed_window: Window
    flow_id: str; five_tuple: FiveTuple; entity: Entity
    threat_class: ThreatClass; severity: Severity; severity_score: float
    confidence: float; confidence_calibration: str
    detector: DetectorRef; model_bundle: str; feature_extractor_version: str
    evidence: list[Evidence]          # value + baseline + contribution + note
    mitre_attack: MitreRef
    capture_mode: CaptureMode; degraded: bool; degraded_reason: str | None
    ingest_fidelity: Fidelity; detection_latency_ms: int
    repeat_count: int; incident_id: str | None
    provenance: Provenance            # capture hash, prev_alert_hash, record_hash,
                                      # ledger_block_index, merkle_root, ledger_status
```

### 0.3 Config
One `config/threatx.yaml` (Appendix C) — *no magic numbers anywhere else in the
codebase.* Every threshold, window, timeout and cap lives there. A judge asking
"where does 0.85 come from?" gets a file, not a grep.

### ✅ Acceptance
- [ ] `make setup` works from a clean clone on a second machine.
- [ ] `pytest tests/test_contracts.py` — round-trip serialise/deserialise every model.
- [ ] `threatx schema export` regenerates JSON Schema; CI diff is clean.
- [ ] `config/threatx.yaml` loads and validates; an unknown key is a hard error.

### 🎬 Demo checkpoint
None yet — but every later phase depends on this being right.

---

## Phase 1 — Ingest, diode simulation, flow assembly, guards

**Goal.** Packets in, canonical flow records out, at a measured rate, with the
read-only and no-decryption constraints *enforced in code*.
**Effort.** 2 days · **Track.** Pipeline (2 people).

### 1.1 The diode simulator — `diodesim/sender.py`
A **separate process**, deliberately, so that the unidirectionality is a property
of the deployment and not of a function call:

- Reads a pcap (or generates live from `synth/`), and transmits each packet as a
  UDP datagram to `enclave_host:9999`.
- The sender socket is created, **never bound, never read from**. There is no
  `recv` anywhere in the file. A test asserts this by AST inspection.
- Paces transmission to the original inter-packet gaps × `speed_factor`
  (`time.perf_counter_ns` + a spin-then-sleep pacer; `time.sleep` alone is too
  coarse on Windows — this is the classic own-goal the research file warns about).
- Encapsulation header: 16 bytes carrying `seq`, `orig_ts_ns`, `sample_rate` so
  the enclave can compute loss and true inter-arrival times.
- `--drop-rate` and `--reorder-rate` flags to model a lossy tap. Being able to
  show the system degrading gracefully under tap loss is a strong answer to
  "what if the diode drops packets?".

`diodesim/README.md` explains, in five lines, why this models a hardware diode:
the enclave's socket is receive-only, the sender has no listener, and no
application-layer acknowledgement exists at any level.

### 1.2 Guards — `threatx/guards.py`  ← **this is the differentiator**

```python
class EgressGuard:
    """Installed at enclave start. Wraps socket.socket.connect/send/sendto.
    Raises ReadOnlyViolation if the destination falls inside any CIDR in
    config.capture_networks, or on any raw/AF_PACKET socket send.
    Allowed: loopback, the ledger peer set, the dashboard bind address."""
```

```python
class PayloadBudgetGuard:
    """Parsers declare (protocol, max_bytes, offset_range). Ingest slices
    exactly that much and nothing else; the rest of the packet body is
    SHA-256'd (for provenance) and discarded before the queue.
    Raises PayloadPolicyViolation on any out-of-budget read."""
```

Budgets: DNS 512 B of the question section; TLS 8 B record header + up to 2048 B
ClientHello; QUIC first 1200 B of the Initial; HTTP first 256 B of the request
line. Everything else: length only.

`docs/NO_RETURN_PATH.md` — one page: the two boundaries, the guard code, the
tests, and the statement that mitigation is out of scope by design.

### 1.3 Ingest sources
- `pcap_replay.py` — wall-clock accurate, `--speed`, `--loop`, `--seek`, and an
  assertion test that the replayed IAT distribution matches the source within 5 %.
- `diode_listener.py` — `SOCK_DGRAM`, `bind()` only, `recvfrom` only, 8 MB rcvbuf,
  loss computed from the `seq` gap.
- `ipfix.py` / `sflow.py` — collectors; set fidelity correctly and, for sFlow,
  stamp `sample_rate` so downstream can scale counts by N and widen intervals.
- `decap.py` — VLAN/QinQ, MPLS, GRE, VXLAN, IPv6 extension-header chains, and
  IPv4 fragment reassembly (first-fragment-only policy with a counter for the
  rest). **The research file omits all of this and it silently drops real traffic.**

### 1.4 Flow assembly
- Canonical key: sort `(ip, port)` endpoints lexicographically; `initiator` from
  first SYN, else first packet seen. Same code path in every capture mode.
- `flow/table.py`: dict + intrusive doubly-linked LRU, capacity `2**20`,
  active timeout 5 s, idle timeout 15 s, eviction under table pressure with a
  counter. Partial records carry `window_index`.
- Accumulators use Welford (mean/std in one pass) and a 20-slot SPLT ring.

### ✅ Acceptance
- [ ] `pytest tests/test_no_return_path.py` — guard raises on a connect to the capture CIDR; AST scan of `diodesim/` finds no `recv*`.
- [ ] `pytest tests/test_no_decryption.py` — a crafted packet with a secret in the body: assert the byte string never appears in any `Observation`, log, or alert.
- [ ] `pytest tests/test_replay_timing.py` — replay IAT distribution KS-test vs source, p > 0.05.
- [ ] `pytest tests/test_decap.py` — golden pcaps for VLAN, QinQ, GRE, VXLAN, IPv6-ext, fragments.
- [ ] `threatx replay --pcap demo.pcap --stats` prints packets/s, flow-records/s, drop %, and the drop count is **non-zero and reported** when overdriven.

### 🎬 Demo checkpoint
Two terminals: `diodesim` on the left pushing packets, enclave on the right
printing live flow records and a rate counter. Kill the enclave — the sender
carries on regardless, because there is no back-channel. That is a 20-second
visual proof of constraint (a).

---

## Phase 2 — Labelled traffic synthesiser

**Goal.** Traffic on demand, with ground truth, parameterised for the sweeps that
turn a demo into an evaluation.
**Effort.** 2 days · **Track.** Data (1–2 people), parallel with Phase 3.

### 2.1 Scenario file → pcap + manifest
`synth/scenarios/demo.yaml` describes a timeline; `threatx synth --scenario
demo.yaml --out data/demo.pcap` writes the pcap plus `data/demo.manifest.json`.
**Labels live only in the sidecar** so no detector can cheat.

### 2.2 Coverage of every tool the brief names
Put this table in the README:

| Brief names | Our module | What it produces |
|---|---|---|
| iperf3 / Ostinato / TRex (benign load) | `background.py` | bulk TCP transfers, mixed packet sizes, sustained rate |
| hping3 (SYN / UDP floods) | `attacks/ddos_syn.py`, `ddos_udp_amp.py` | spoofed-source SYN flood; DNS/NTP/memcached/SSDP reflection with real amplification ratios |
| Slowloris (slow HTTP) | `attacks/slowloris.py` | many concurrent long-lived flows, periodic 1-byte writes |
| dnscat2 / iodine (DNS tunnelling) | `attacks/dns_tunnel.py` | fixed parent domain, base32 subdomains near the 63-byte label limit, TXT/NULL/CNAME mix |
| DGA samples / DGArchive | `attacks/dga.py` | 8 arithmetic + 2 wordlist families, held-out family support |
| Sandboxed C2 emulator (beaconing) | `attacks/beacon.py`, `encrypted_c2.py` | period 15/60/300 s, jitter 0–50 %, consistent check-in sizes, non-browser JA3 |
| — (added by us) | `attacks/scan.py`, `exfil.py` | vertical/horizontal/block/slow scans; bulk and low-and-slow exfil |

### 2.3 Hard negatives — the part that decides whether the eval means anything
`background.py` must contain, deliberately, the benign things that *look like*
each attack:

- **NTP clients, software-update checkers, telemetry heartbeats, monitoring
  agents (SNMP polls, Prometheus scrapes), MQTT keepalives** — near-perfect
  periodicity. Without these the beacon detector is untested. In an OT/ICS
  context (which is what NTRO's "critical infrastructure" implies) add
  **Modbus/TCP and DNP3 polling loops**, which are the most periodic traffic that
  exists and are entirely benign.
- **Nightly backup to cloud storage** — the hard negative for exfiltration.
- **CDN and cloud-service churn** — many short flows to many IPs, the hard
  negative for scanning.
- **CRL/OCSP, DoH resolvers, CDN hostnames with random-looking labels**
  (`d2k3f9x1.cloudfront.net`) — the hard negative for DGA.
- **Web browsing with realistic SPLT**, DNS to Tranco top-1M names, mail, VoIP.

> Write these into `docs/EVALUATION.md` as a named list. "We included the hard
> negatives, here they are" is a sentence that ends a whole line of questioning.

### 2.4 Sweep scenarios
`sweep_beacon_jitter.yaml` (0→50 %), `sweep_scan_rate.yaml` (1000/s→1/min),
`sweep_exfil_volume.yaml`, `sweep_tunnel_len.yaml`, `sweep_dga_family.yaml`.
Each writes N pcaps + manifests for `eval/sweep.py`.

### ✅ Acceptance
- [ ] `threatx synth --scenario demo.yaml` produces a pcap that Wireshark opens without complaint.
- [ ] Manifest episode count matches the scenario; timestamps line up within 100 ms.
- [ ] Benign-only scenario contains ≥ 8 distinct hard-negative behaviours.
- [ ] A 10-minute scenario generates in under 60 s.

### 🎬 Demo checkpoint
`threatx synth` then open the pcap in Wireshark next to the manifest. "Here is the
attack, here is the ground truth, and the detector never sees the second file."

---

## Phase 3 — Feature planes A / B / C

**Goal.** The numbers the models eat, computed in a bounded amount of memory.
**Effort.** 2 days · **Track.** Pipeline + Data.

### 3.1 Plane A — per-flow (~80 features)
As catalogued in research §5: volume, packet-size distribution, timing, TCP
behaviour, header oddities, SPLT(20). Add:

- `iat_cv` computed on the flow *and* carried up to plane B for the beacon detector.
- `splt_valid` boolean — false when fidelity is not full-packet, so a model never
  trains on a zero-padded phantom.

### 3.2 Plane B — entity sketches
`CountMinSketch(w=2048, d=4)`, `HyperLogLog(p=12, ≈1.6 % error, 4 KB)`,
`MisraGries(k=256)`, windowed entropy over top-K=1024 exact counts plus a
residual bucket, `EWMA` per host with a warm-up flag.

Entities: `src_ip`, `dst_ip`, `(src,dst)`, `(src,dst,dport)`, `src_subnet/24`,
`dst_subnet/24` (the last one defeats carpet-bombing DDoS, which the research
file correctly identifies as an evasion).

Windows: 1 s tumbling (alerting), 10 s / 60 s / 600 s sliding (context).

> **Cold start.** EWMA baselines are meaningless for the first few minutes. Emit
> `baseline_state ∈ {warming, ready}`; suppress exfiltration and per-host anomaly
> alerts while warming and show a "baselines warming: 3:20 remaining" badge on the
> dashboard. The research file misses this and it would produce a wall of false
> positives in the first minute of every demo.

### 3.3 Plane C — protocol metadata
DNS (PSL split via `tldextract`, n-gram model trained on Tranco top-1M, stored as
`models/ngram/tranco_3gram.npz`), TLS (JA3 + JA4 + extension-order hash + SNI),
QUIC (RFC 9001 Initial unprotect — **timeboxed to one day, cut to
size/timing-only if it slips**), cleartext HTTP.

`features/registry.py` holds a `FeatureSpec` for every feature: name, dtype,
valid capture modes, minimum fidelity, one-line description, unit. This registry
**generates `docs/FEATURES.md`** — the brief asks for documentation of features
engineered, so generate it rather than writing it twice.

### ✅ Acceptance
- [ ] `pytest tests/test_sketches.py` — HLL within 3 % of exact on 10⁵ distinct keys; CMS overestimate bounded.
- [ ] `pytest tests/test_psl.py` — `a.b.co.uk`, `x.github.io`, `foo.s3.amazonaws.com` split correctly.
- [ ] `threatx features --pcap demo.pcap --out features.parquet` yields a matrix with no NaN in mode-valid columns.
- [ ] `docs/FEATURES.md` is generated, not hand-written.
- [ ] Memory ceiling: 100 k distinct source IPs → < 500 MB RSS.

### 🎬 Demo checkpoint
A feature matrix joined to ground truth, with a couple of plots: `iat_cv`
separating beacons from NTP, `src_ip_entropy` spiking during the SYN flood.

---

## Phase 4 — Tier-0 detectors and the alert sink

**Goal.** First end-to-end alerts, with severity, evidence and a hash chain.
**Effort.** 1.5 days · **Track.** Detection.

### 4.1 Detector protocol
```python
class Detector(Protocol):
    name: str; version: str; tier: int
    requires_modes: set[CaptureMode]; min_fidelity: Fidelity
    def update(self, unit: FlowRecord | WindowSnapshot) -> list[Alert]: ...
```

### 4.2 Tier-0 rules (`thresholds.yaml`, per capture mode)
| Rule | Condition (defaults) | Class |
|---|---|---|
| SYN flood | `syn_pps_to_dst > 5000` AND `syn_no_followup_ratio > 0.9` AND `src_ip_entropy_1s > 7.5` | `ddos_syn_flood` |
| UDP amplification | `bytes_pps_to_dst > 20 MB/s` AND `amplification_srcport_byte_share > 0.8` AND `bytes_per_pkt > 800` | `ddos_udp_amplification` |
| Slow HTTP | `concurrent_flows_per_src > 150` AND `bytes_per_flow < 2 KB` AND `median_flow_duration > 60 s` | `ddos_slow_http` |
| Vertical scan | `distinct_dports_per_(src,dst)_60s > 100` AND `one_packet_flow_frac > 0.8` | `recon_vertical_scan` |
| Horizontal scan | `distinct_dst_hosts_per_(src,dport)_60s > 50` AND same | `recon_horizontal_scan` |
| Slow scan | same cardinalities over the 600 s window at < 2 flows/s | `recon_slow_scan` |

Every rule emits `Evidence` entries with `value`, `baseline` (the configured
threshold or the host's EWMA), and a `contribution` computed as normalised
threshold exceedance — so **rule alerts and model alerts render identically** in
the UI. The research file only gets evidence from SHAP; this closes the gap.

### 4.3 Alert sink
Canonical JSON (Appendix B) → `sha256` → `prev_hash` chain → append-only
`alerts/alerts.jsonl`, plus an in-memory ring of 5 000 for the UI, plus ECS and
CEF exporters.

### 4.4 Deduplication
Suppression key `(entity, threat_class, capture_mode)` with a 60 s window;
repeats increment `repeat_count` and refresh `last_seen` rather than emitting a
new alert. Escalate to a fresh alert if `severity_score` rises by > 0.15.

### 4.5 Latency instrumentation
Stamp `t_first_observation_ns` on the originating unit and carry it to the alert:
`detection_latency_ms = alert_created - first_observation_of_evidence_window`.
This is the honest definition; write it down in `docs/EVALUATION.md` so nobody
can claim we measured something easier.

### 4.6 Severity — requirement F2, made concrete
```
severity_score = clamp01( 0.45·base[class]
                        + 0.30·calibrated_confidence
                        + 0.15·impact_norm            # log-scaled pps/bytes/fan-out percentile
                        + 0.10·asset_criticality      # config: CIDR → {0,0.5,1}
                        + killchain_bonus )           # +0.15 if part of a multi-stage incident

base = {exfil .95, c2_beaconing .90, encrypted_c2 .88, ddos_* .80,
        dns_tunneling .80, dga_domain .60, recon_* .40, anomaly .30}

severity = CRITICAL ≥ .85 | HIGH ≥ .65 | MEDIUM ≥ .45 | LOW otherwise
gate:      never CRITICAL when confidence < 0.70 or degraded == true
```
The gate is the interesting line: a degraded capture mode cannot produce a
CRITICAL. That is the honesty story from research §2, enforced in the scoring.

### ✅ Acceptance
- [ ] Replay `demo.pcap`: every DDoS and scan episode in the manifest produces ≥ 1 alert; time-to-detect p95 < 3 s.
- [ ] Benign-only 10-minute capture: **0 Tier-0 alerts** (tune thresholds until true; record the final numbers).
- [ ] `pytest tests/test_alert_schema.py` — every emitted alert validates against the JSON Schema.
- [ ] `threatx verify --chain alerts/alerts.jsonl` reports an intact hash chain; flipping one byte makes it fail.

### 🎬 Demo checkpoint
Replay running, alerts printing to console with class, severity, confidence and
two evidence lines each. This is the first moment the system looks real.

---
## Phase 5 — Evidence Ledger (blockchain core)

**Goal.** Make every alert independently verifiable, and make the theme real.
**Effort.** 2 days · **Track.** Ledger (1–2 people), fully parallel with Phases 6–7.
**Design rationale, threat model and the "why not just a database" answer:
Part V.** This section is the build steps only.

> **Scheduling note.** Build this *early*, right after the alert sink, not at the
> end. It is the theme requirement, so it must never land on the cut list, and it
> has zero dependency on the ML work — which makes it the ideal parallel track.

### 5.1 Canonicalisation — `ledger/canonical.py`
RFC 8785 JSON Canonicalisation Scheme: sorted keys, no insignificant whitespace,
fixed number formatting, UTF-8. Without this, two nodes hash the same alert
differently and the whole chain is theatre.
`canonical_hash(obj) -> bytes32 = sha256(jcs(obj))`.

### 5.2 Merkle tree — `ledger/merkle.py`
```python
def merkle_root(leaves: list[bytes32]) -> bytes32
def merkle_proof(leaves: list[bytes32], index: int) -> MerkleProof   # siblings + directions
def verify_proof(leaf: bytes32, proof: MerkleProof, root: bytes32) -> bool
```
Binary tree, SHA-256, odd node duplicated at each level (document the rule — it
matters for interop), domain separation: leaves hashed as `0x00||data`, internal
nodes as `0x01||left||right`, which blocks second-preimage attacks. That one
detail signals you have actually read how Merkle trees get broken.

### 5.3 Block — `ledger/block.py`
```jsonc
{
  "index": 412,
  "chain_id": "threat-x-testnet",
  "prev_block_hash": "b7f3…",
  "merkle_root": "9c41…",
  "alert_count": 37,
  "window": {"start": "…", "end": "…"},
  "producer": "enclave-node-01",
  "model_registry_root": "5a2e…",   // hash of the active model bundle manifest
  "capture_sha256": "9f2c…",        // integrity of the observed input
  "policy_hash": "d0b1…",           // hash of config/threatx.yaml + thresholds.yaml
  "created_at": "2026-08-30T09:14:22.418Z",
  "signatures": [ {"node": "enclave-node-01", "sig": "ed25519:…"},
                  {"node": "enclave-node-02", "sig": "ed25519:…"} ]
}
```
`block_hash = sha256(jcs(header_without_signatures))`. Sealing trigger:
**100 alerts or 5 seconds, whichever first** (configurable). Empty windows
produce a heartbeat block every 30 s so gaps in the chain are visible.

Including `model_registry_root` and `policy_hash` is what makes this more than a
log: the chain proves *which model and which thresholds* produced a verdict.
Swap the model silently after the fact and verification fails.

### 5.4 Keys — `ledger/keys.py`
Ed25519 via `cryptography`. `threatx keygen --node enclave-node-01` writes
`keys/enclave-node-01.key` (0600, gitignored) and prints the public key for
`config/genesis.json`. Genesis pins `chain_id`, the authority set, block time,
and the quorum rule.

### 5.5 PoA consensus — `ledger/node.py`
Deliberately small and legible:

- **Authority set** from genesis (3 nodes for the demo: two enclave peers + one
  SOC witness).
- **Proposer** = `authorities[block_index % len(authorities)]` — round-robin, no
  mining, no token, no wasted CPU. Say this on the slide: *a permissioned PoA
  chain, because proof-of-work in a monitoring enclave would be indefensible.*
- **Endorsement**: proposer broadcasts the sealed block over HTTP POST to peers;
  each peer independently recomputes the Merkle root from the alert digests it
  received, checks `prev_block_hash`, and returns a signature.
- **Commit** at `⌊N/2⌋ + 1` signatures. Append to `ledger/chain.jsonl`.
- **Fork rule**: with round-robin PoA and a small authority set, accept the
  highest-index chain that satisfies quorum at every block; on a tie, lowest
  `block_hash`. Document the limits honestly in `docs/LEDGER.md` — this is a
  hackathon PoA chain, not Tendermint, and saying so is stronger than implying
  Byzantine guarantees we did not implement.
- Peers gossip over the SOC network (Boundary B). **No peer can reach the
  production network**, and `EgressGuard` enforces that.

### 5.6 Client — `ledger/client.py`
An `asyncio.Queue` fed by the alert sink and drained by a background task.
**Never blocks alert emission**; if the queue is full, alerts still flow and a
`ledger_backlog` counter rises on the health tile. Alerts carry
`provenance.ledger_status ∈ {pending, committed, failed}`, which the UI shows as
a small chip that flips from grey to green.

### 5.7 Verification — `ledger/verify.py` + CLI
```bash
threatx verify --chain ledger/chain.jsonl                  # whole chain: links, sigs, quorum
threatx verify --alert <alert_id>                          # Merkle path → root → block → chain
threatx verify --tamper-demo                               # deliberately corrupt, show the failure
```
Output is a small report: links OK, signatures OK, quorum OK, N blocks,
M alerts, first/last timestamp, and for a single alert the recomputed root
alongside the on-chain root.

### 5.8 IoC commitments — `ledger/ioc.py`
Cross-site sharing without leaking the site's internals:
`commitment = HMAC-SHA256(site_key, "ipv4:" + address)`. Two enclaves that
independently observe the same C2 address produce the same commitment and can
therefore corroborate each other, while an outside reader learns nothing about
either network. Transaction body: commitment, threat class, first/last seen
(bucketed to the hour), confidence bucket, observation count. **Never raw IPs,
never raw qnames on the shared chain.** Note this explicitly — an NTRO panel
will care about it more than about the consensus algorithm.

### ✅ Acceptance
- [ ] `pytest tests/test_merkle.py` — proofs verify for every index in trees of size 1…1000; a wrong sibling fails.
- [ ] `pytest tests/test_ledger_tamper.py` — modify one byte of one alert, `verify` fails and names the alert.
- [ ] `pytest tests/test_ledger_quorum.py` — a block signed by 1 of 3 is rejected; 2 of 3 commits.
- [ ] 3 peers on localhost commit ≥ 50 blocks during a demo replay with no forks.
- [ ] Ledger adds **< 3 ms** to alert-path latency (measure with the client enabled and disabled; report both).

### 🎬 Demo checkpoint — *the theme moment, 45 seconds*
1. Dashboard: click an alert → **Verify** → green tick, Merkle path animates, block index shown.
2. In a terminal, edit one character of that alert in `alerts.jsonl`.
3. Click **Verify** again → red, "record hash mismatch at alert 412; chain root
   9c41… ≠ recomputed 3ba7…".
4. One line: *"the detection is AI; the evidence is tamper-evident. In a forensic
   context you need both."*

---

## Phase 6 — Tier-1 classifier, SHAP evidence, calibration

**Goal.** The AI answer, with evidence a human can read and a confidence number
that means something.
**Effort.** 2 days · **Track.** ML (2 people).

### 6.1 Training — `eval/train.py`
LightGBM multiclass over the 13-class taxonomy (Appendix D).
`num_leaves 63, learning_rate 0.05, n_estimators 600, early stopping 50,
min_data_in_leaf 50, feature_fraction 0.8, class_weight balanced`.
Grouped, time-ordered split by **episode and host** (never random — the research
file is right that a random split makes the F1 fiction).

### 6.2 Calibration — `fusion/calibrate.py`
Per-class one-vs-rest isotonic regression fitted on a held-out split, saved in
the model bundle. Report the reliability diagram and Expected Calibration Error
in `docs/EVALUATION.md`. Then `confidence: 0.83` means "83 % of alerts scored
this way were true", which is what the brief's `confidence score` field is *for*.

### 6.3 SHAP evidence — `detect/tier1_lgbm.py`
`TreeExplainer`, top-4 contributing features per alert, each rendered with
`value`, `baseline` (the class-conditional benign median, precomputed and
shipped in the bundle), `contribution` (the SHAP value), and a one-line note
pulled from the FeatureSpec registry. Precompute baselines — computing them at
alert time would blow the latency budget.

Performance: SHAP on a single row is ~1 ms; batch it, and only explain alerts
that pass the emission threshold, not every scored row.

### 6.4 Model bundle and registry
`models/lgbm_YYYY-MM-DD_<git-sha>/` containing `model.txt`, `calibration.pkl`,
`baselines.json`, `feature_order.json`, `MANIFEST.json` (training data hashes,
sweep config, metrics, feature-extractor version).
`sha256(jcs(MANIFEST.json))` → `model_registry_root` in the ledger block header.
**Every alert names the model that produced it, and the chain proves that model
was the one running.** That is a genuine AI-plus-blockchain link, not a
decoration.

### ✅ Acceptance
- [ ] Macro-F1 ≥ 0.90 on the grouped held-out split (report per-class PR-AUC too).
- [ ] ECE ≤ 0.05 after calibration; reliability diagram committed to `eval/results/`.
- [ ] Batched inference ≥ 20 k rows/s on 1 core.
- [ ] Every Tier-1 alert carries exactly 4 evidence entries with non-zero contributions.
- [ ] `docs/MODEL_CARD.md` generated from the bundle manifest.

### 🎬 Demo checkpoint
The evidence panel. Click an alert, see four bars with feature names, values,
benign baselines. *"The model didn't just say malicious — it says the
inter-arrival CV is 0.06 against a benign median of 0.94."*

---

## Phase 7 — Specialist detectors

**Goal.** The four families a flat per-flow classifier structurally cannot do.
**Effort.** 3 days · **Track.** ML + Detection, one detector each.

### 7.1 Beaconing — `detect/beacon.py`
Per `(src, dst, dport)`: ring buffer of the last 128 connection start times.
Scores: `iat_cv`, `iat_mad_norm`, FFT `peak_power/mean_power` over a fixed-Δ
occupancy vector, max normalised autocorrelation over lags 2…K,
`bytes_consistency_mad`, `dst_set_cardinality`, `duty_cycle`,
`off_hours_fraction` (site timezone from config — the research file uses
"off-hours" without ever defining the clock).
Emit at ≥ 12 observations; a calibrated logistic model over the six scalars.
`min_fidelity = FULL_PACKET` — **disabled under sFlow sampling, and it says so.**

### 7.2 DGA — `detect/dga.py`
LightGBM over hand features (entropy, 3-gram log-likelihood vs Tranco, length,
digit/vowel/consonant-run ratios, LZ ratio, TLD rarity) as primary.
Optional char-CNN as the deep showcase — **cut first if time is short**.
Hold out entire families from training and report per-family recall; report the
dictionary-DGA weakness openly and show that per-client `unique_qname`
cardinality still catches it.
Per-client aggregation: 1 odd domain is noise, 300 never-before-seen SLDs from
one host in a minute is a DGA host.

### 7.3 DNS tunnelling — `detect/dns_tunnel.py`
Per (client, registered-domain): queries/s, `unique_subdomains_per_parent`,
`mean_subdomain_len`, subdomain entropy, TXT/NULL/CNAME share, upstream:downstream
asymmetry, sustained duration. Threshold + small model. Barely degrades in
egress-only, which is worth stating.

### 7.4 Encrypted sessions — `detect/encrypted.py`
JA3/JA4 (categorical + a rarity score from a frequency table built over the
benign corpus), SNI presence/entropy, ALPN, cipher count, GREASE presence,
extension-order hash, plus the 40-dim SPLT vector. LightGBM; optional 1-D CNN
over SPLT.
State the fragility honestly in the model card: fingerprints are copyable, which
is precisely why the behavioural SPLT features sit alongside them.

### ✅ Acceptance
- [ ] Beacon recall ≥ 0.90 at jitter ≤ 30 %; the full recall-vs-jitter curve plotted, including where it fails.
- [ ] Beacon false positives on the NTP/Modbus/telemetry hard negatives ≤ 2 per hour.
- [ ] DGA held-out-family recall ≥ 0.80 on arithmetic families; wordlist families reported separately and honestly.
- [ ] Tunnelling detected within 30 s of a session start at ≥ 200 B/query.
- [ ] Encrypted-C2 F1 ≥ 0.85 with the JA3 feature **removed** (proves SPLT is doing real work — a strong ablation to have ready).

### 🎬 Demo checkpoint
Beacon evidence panel: the arrival-time strip with the detected period marked,
next to a benign NTP host that was correctly *not* alerted. Showing the true
negative next to the true positive is what separates a detector from a threshold.

---

## Phase 8 — Tier-2 anomaly and Tier-3 fusion

**Goal.** Answer "your model only finds what you trained it on", and turn a list
of alerts into incidents.
**Effort.** 1.5 days · **Track.** ML + Detection.

### 8.1 Tier-2 — `detect/tier2_anomaly.py`
`river.anomaly.HalfSpaceTrees` (true streaming, no retraining pause) fitted on
benign only, emitting `anomaly_unclassified` above the 99.5th percentile of its
own score distribution. Add `river.drift.ADWIN` on the score stream to raise a
`model_drift` health event when the traffic distribution shifts — a nice, cheap
answer to "what happens when the network changes?".

### 8.2 Tier-3 — `fusion/incidents.py`
- Group alerts by source entity into `Incident` objects with a 1-hour sliding window.
- **Kill-chain escalation**: `recon_*` → `c2_*` → `data_exfiltration` from the
  same host inside an hour → one CRITICAL incident whose severity exceeds any
  component. MITRE tactics ordered TA0043 → TA0011 → TA0010.
- Incident summary line generated from a template, not an LLM (deterministic,
  offline, defensible in an enclave).
- Incidents are ledger-anchored like alerts, with their component alert hashes as
  Merkle leaves — so an incident's composition is provable too.

### ✅ Acceptance
- [ ] A synthetic multi-stage scenario (scan → beacon → exfil from one host) produces exactly one CRITICAL incident containing ≥ 3 alerts.
- [ ] Tier-2 flags a held-out attack family that was never in training (build one scenario specifically for this — e.g. an ICMP tunnel).
- [ ] Alert volume on a noisy capture drops ≥ 70 % after dedupe, with no lost episodes.

### 🎬 Demo checkpoint
The incident view: one row, CRITICAL, "host 10.4.19.32 — reconnaissance,
then C2 beaconing, then 2.3 GB outbound to a never-before-seen ASN", expandable
to the component alerts, each independently verifiable on the ledger.

---

## Phase 9 — Dashboard

**Goal.** The thing the judges actually look at.
**Effort.** 2.5 days · **Track.** UI (1–2 people), starting at Phase 4.

FastAPI + WebSocket push + **static HTML/JS with no build step** (uPlot for
charts). Not Streamlit — it re-runs the script on every interaction, which fights
the live-streaming story. Not a Vite/React build either: on demo day, a build
step is a liability. Full API and screen spec in Part VIII.

Seven screens: Live tiles · Alert stream · **Evidence panel** · Entity view ·
Incident view · **Chain of custody** · Pipeline health (with the capture-mode
toggle and replay transport controls).

### ✅ Acceptance
- [ ] Sustains 200 alerts/s pushed to the UI without dropping frames (batch WS messages at 10 Hz).
- [ ] Works from a cold browser load with no internet access (all assets local — the enclave is air-gapped, and a CDN link that fails on demo day is an avoidable death).
- [ ] Every screen readable on a projector: severity encoded as stripe + pill + label, never colour alone.
- [ ] Replay transport: play/pause/seek/speed all functional.

### 🎬 Demo checkpoint
The whole demo runs from this screen.

---

## Phase 10 — Benchmark, evaluation, packaging, docs

**Goal.** Turn the prototype into a submission.
**Effort.** 2 days · **Track.** whole team.

### 10.1 `bench/bench.py` — requirement (d), the free marks
Ramps offered load until drop rate exceeds 0.1 %, reports the **knee**; emits
p50/p95/p99 alert latency; per-stage CPU breakdown; runs in CI so the number
cannot silently rot. Output JSON to `bench/results/`, plots to the README, and
one live tile on the dashboard.

**State separately:** ingest+parse throughput, detection throughput, and
end-to-end sustained rate with mean packet size — deriving Mbps from pps without
naming the packet size is the trick judges catch.

### 10.2 `eval/` — requirement "training/validation approach"
`evaluate.py` (per-class P/R/F1 + PR-AUC, alerts/hour at fixed recall,
**false positives per hour on a clean benign hour**, time-to-detect distributions,
calibration), `ablate.py` (drop each feature group, report ΔF1), `sweep.py` (the
five robustness curves plus the capture-mode ΔF1 chart, which is the single most
persuasive plot available to us).

Cross-corpus: train on synthetic, test on CIC-IDS2017 / CTU-13, **report the
drop**. There will be one. Explaining the sim-to-real gap beats hiding it, and a
research-organisation panel will probe exactly here.

### 10.3 Packaging
`docker-compose.yml`: `enclave`, `ledger-1/2/3`, `dashboard`, `diodesim`.
`make demo` = synth + replay + dashboard + ledger, one command, from clean.
Fallback: a recorded screen capture of the full demo, committed. Demo-day
networking failures are the most common cause of a good project scoring badly.

### ✅ Acceptance
- [ ] README's first screenful states the measured throughput, the capture mode, and the hardware.
- [ ] `make demo` works on a machine that has never seen the project.
- [ ] All eight docs in `docs/` exist and are current.
- [ ] Recorded demo video committed.

---

## Phase 11 — Stretch

Only if Phases 0–10 are green. In priority order:

1. **EVM anchoring** — `ledger/anchor_evm.py`: `AlertAnchor.sol` on a local Anvil
   devnet, `anchor(bytes32 merkleRoot, uint64 blockIndex, bytes32 modelHash)`,
   verified through `web3.py`. Costs half a day and lets us say "and it anchors
   to a smart contract" without the local chain being a dependency of the demo.
2. **Cross-enclave IoC federation demo** — two enclaves, two different pcaps, the
   same C2 destination; the second enclave's confidence rises because a peer
   independently committed the same IoC commitment. This is the most *interesting*
   blockchain use in the whole design.
3. **Graph features** — host communication graph, degree/clustering/betweenness as
   extra features for lateral-movement and distributed-scan detection.
4. **Live NIC capture** — flagged, demoed only if it works on the day.
5. **Federated learning across enclaves** with model-update hashes on chain.
   Genuinely interesting, genuinely a week of work. List it as future work in the
   deck rather than attempting it.

---
# Part V — Evidence Ledger design

## V.1 Why blockchain here, and why it is not decoration

The theme is *Blockchain & Cybersecurity*, so a ledger has to exist. But a judge's
first question will be **"why not just a database?"**, and a project that cannot
answer it scores worse than one with no blockchain at all. There are four honest
answers, and the first one comes from the brief itself.

**1. Chain of custody — the brief's own words.** The opening paragraph says the
unidirectional design *"preserves a clean chain of custody for forensic use."*
A database preserves data; it does not preserve *proof that the data was not
altered*. If an Threat-X alert is ever cited in an incident report, an audit, or a
legal proceeding, the question is not "what does the log say" but "can anyone
show the log was not edited afterwards". A hash-linked, Merkle-rooted,
multi-party-signed chain answers that. A Postgres table with an admin password
does not.

**2. Multi-party non-repudiation.** The enclave operator, the SOC and the auditor
are different parties with different incentives. Blocks countersigned by an
independent witness node mean no single party — including the enclave operator —
can rewrite history alone. That is exactly the property a distributed ledger
provides and a centralised log cannot, and it is the textbook justification for a
*permissioned* chain.

**3. Model and policy provenance.** Each block header binds the alerts inside it
to `model_registry_root` and `policy_hash`. Six months later you can prove *which
model version and which thresholds* produced a given verdict. For an AI system
producing security intelligence, "which model said this" is a real forensic
question, and the answer is otherwise unverifiable.

**4. Cross-site intelligence sharing without a return path.** Multiple monitoring
enclaves at different critical-infrastructure sites cannot query each other —
none of them may be reachable from the others' production networks. A shared
permissioned ledger is a natural fit: each enclave *publishes* signed IoC
commitments one-way; every peer reads the same append-only history; nobody has to
trust a central aggregator or open an inbound path. Privacy is preserved because
the shared records are HMAC commitments, not raw addresses.

## V.2 What the ledger explicitly does **not** do

Say these out loud before a judge says them for you:

- It is **not in the packet path**. Detection latency is unaffected; ledger
  commits are asynchronous and measured separately.
- It does **not decide detections**. Consensus is over *what was recorded*, never
  over *what is malicious*. Voting on ML output would be nonsense and we do not
  do it.
- There is **no cryptocurrency, no token, no mining, no gas**. PoA, round-robin
  proposer, three authorities. Proof-of-work in a monitoring enclave would be
  indefensible on both power and latency grounds.
- It is **not a public chain**. Permissioned, air-gapped from production,
  operating on the SOC side of Boundary B.
- It **cannot make a compromised sensor honest**. If the enclave is owned, it can
  sign false alerts. The ledger proves *integrity after recording*, not *truth at
  recording*. Mitigations we do implement: the input `capture_sha256` binds
  alerts to a specific observed capture, and independent peers re-derive Merkle
  roots from digests they received themselves.

That last bullet is the one that earns credibility. Overclaiming here is how
blockchain projects lose technical panels.

## V.3 The three layers, and what still works if a layer fails

| Layer | Mechanism | Fails how | Degradation |
|---|---|---|---|
| L1 · per-alert hash chain | `prev_hash` in each JSONL record | never (local, synchronous) | — |
| L2 · signed Merkle blocks | Ed25519 + PoA quorum across 3 peers | peer down / network partition | alerts keep flowing, `ledger_status: pending`, backlog drains on reconnect |
| L3 · EVM anchoring (optional) | `AlertAnchor.sol` on a local devnet | devnet absent | feature flag off, everything else unaffected |

**L1 always works, even single-node, even offline.** So the demo can never fail
because of the blockchain — an important property when the blockchain is the
theme.

## V.4 Data model

```python
class MerkleProof(BaseModel):
    leaf: str                 # hex sha256 of the canonical alert
    siblings: list[str]
    directions: list[Literal["L", "R"]]
    root: str

class LedgerBlock(BaseModel):
    index: int; chain_id: str
    prev_block_hash: str; merkle_root: str
    alert_count: int; window: Window
    producer: str
    model_registry_root: str; capture_sha256: str; policy_hash: str
    created_at: datetime
    signatures: list[NodeSignature]     # >= quorum

class IoCCommitment(BaseModel):
    commitment: str           # HMAC-SHA256(site_key, "ipv4:1.2.3.4")
    kind: Literal["ipv4", "ipv6", "domain", "ja3", "ja4"]
    threat_class: ThreatClass
    first_seen_hour: datetime; last_seen_hour: datetime
    confidence_bucket: Literal["low", "medium", "high"]
    observation_count: int
    site: str                 # pseudonymous site id, not a location
```

## V.5 Verification algorithm (what `threatx verify` runs)

```
for each block b in chain:
    assert b.prev_block_hash == sha256(jcs(previous_header_without_sigs))
    assert len(valid_signatures(b)) >= quorum
    assert b.producer == authorities[b.index % len(authorities)]
for a single alert a:
    leaf  = sha256(jcs(a_without_provenance.record_hash))
    root  = fold(leaf, proof.siblings, proof.directions)
    assert root == block[a.provenance.ledger_block_index].merkle_root
    assert a.provenance.prev_alert_hash == hash of the preceding alert in the JSONL
```
Three independent checks — record integrity, batch inclusion, chain continuity —
and the CLI reports which one failed. "It says PASS or FAIL" is a weak demo;
"it says *which* invariant broke and where" is a strong one.

## V.6 Performance budget

Alerts are low-rate by nature (tens per second at worst, after dedupe), so the
ledger is nowhere near a bottleneck. Budget: block sealing < 2 ms for 100 alerts
(SHA-256 over ~100 leaves is trivial), Ed25519 sign ~50 µs, peer round trip on
localhost < 5 ms. **Report the ledger commit latency as a separate metric on the
health tile** so it is visibly not on the detection path.

## V.7 What to put on the blockchain slide

One diagram (Boundary A / Boundary B), one table (the four justifications in
V.1), one bullet list (the five things it does *not* do, V.2), and the 45-second
tamper demo. Nothing about consensus theory unless asked — and if asked, the
honest description in Phase 5.5.

---

# Part VI — Data, labels and training protocol

## VI.1 Class taxonomy — 13 labels

`benign` · `ddos_syn_flood` · `ddos_udp_amplification` · `ddos_slow_http` ·
`recon_vertical_scan` · `recon_horizontal_scan` · `recon_slow_scan` ·
`c2_beaconing` · `encrypted_c2` · `dga_domain` · `dns_tunneling` ·
`data_exfiltration` · `anomaly_unclassified`

The brief lists six families; splitting DDoS into three and recon into three is
defensible because their *feature signatures genuinely differ* (see research §6a)
— and the deck should show the six-family mapping so nobody thinks we drifted
from the brief.

## VI.2 Ground truth
Sidecar manifest only (research §10 format), never on packets. Labelling at
feature-extraction time is an interval join on `(episode.src, episode.dst,
episode.dport, [start, end])`; anything not inside an episode is `benign`.
Watch the boundary: a flow that *straddles* an episode edge is labelled by
majority overlap and flagged `label_confidence: partial` so it can be excluded
from strict evaluation.

## VI.3 Splitting — the single most common way to fake a good F1
Group by `(episode_id, src_host)` **and** split time-ordered: train on the first
70 % of the timeline, validate on the next 15 %, test on the last 15 %, with no
episode or host crossing a boundary. `sklearn.model_selection.GroupShuffleSplit`
is not enough on its own; write `eval/splits.py` and unit-test that no group id
appears in two splits.

## VI.4 Metrics to report (all of them, in `docs/EVALUATION.md`)
1. Per-class precision / recall / F1 / **PR-AUC** (not ROC-AUC — the classes are
   wildly imbalanced and ROC will flatter us).
2. **False positives per hour on a clean benign hour.** The first number a real
   operator asks for. Very few teams report it.
3. **Alerts per hour at fixed recall** — an analyst can act on 5/hour, not 5000.
4. **Time-to-detect** distribution per family (median and p95 from episode onset).
5. **Calibration**: reliability diagram + ECE, before and after isotonic.
6. **Ablations**: ΔF1 dropping each feature group (timing / size / entropy / SPLT
   / fingerprint / cardinality).
7. **Robustness sweeps**: beacon jitter, scan rate, exfil volume, tunnel query
   size, held-out DGA family.
8. **Capture-mode ΔF1** per family, bidirectional → egress_only. *This is the
   chart nobody else will have.*
9. **Cross-corpus drop**: synthetic → CIC-IDS2017 / CTU-13.

## VI.5 Public corpora
CIC-IDS2017 / CSE-CIC-IDS2018 (DoS, DDoS, port scan), CTU-13 (real botnet — the
gold standard for beaconing), UNSW-NB15, MAWI/CAIDA (benign background),
DGArchive (request access early — it takes days), Tranco top-1M (n-gram model).
Use raw pcaps with our own extractor where possible and cite the documented
CIC-IDS label-quality and CICFlowMeter defects rather than being caught by them.

## VI.6 Model card contents (`docs/MODEL_CARD.md`)
Intended use · training data provenance and hashes · feature list with validity
per capture mode · architecture and hyperparameters · metrics table · calibration
· known failure modes (dictionary DGA, fingerprint mimicry, low-and-slow exfil
under baseline, sampled input) · out-of-scope uses (this is not a blocking
device) · retraining and drift policy.

---

# Part VII — Performance engineering

## VII.1 Targets to state (single 8-core laptop, no GPU)

Stated as targets **to be replaced with measured numbers in Phase 10.** The brief
rewards the demonstration, not the magnitude.

| Path | Target | How |
|---|---|---|
| Packet parse (1 core) | ≥ 100 k pps · **measured 152 k** (Phase 1) | hand-rolled `struct` parser, not Scapy |
| Packet parse (4 shards) | ≥ 300 k pps | shard by `hash(src_ip) % N` |
| Flow records through full detection | ≥ 20 k rec/s | batched LightGBM (512-row matrices) |
| Sustained line-rate equivalent | ≈ 1.4 Gbps @ 600 B mean | **always state the mean packet size** |
| p95 alert latency, sketch plane | < 2 s | 1 s tumbling windows |
| p95 alert latency, flow plane | < 6 s | 5 s active timeout + inference |
| Ledger commit latency (off path) | < 200 ms p95 | reported separately |
| Packet drop rate at target | < 0.1 % | and *reported*, never hidden |

## VII.2 The structural choices that make it possible
1. **A hand-rolled `struct`/`memoryview` parser on the hot path** (Phase 1 revised
   this from `dpkt`). Two reasons: dpkt materialises payload objects per layer,
   which makes constraint (b) unprovable, and we only need header fields, so
   avoiding its per-layer allocation is faster. Scapy is for generating traffic
   offline, never for parsing. *Measured: 152 k pps parse, 64.7 k pps end to end.*
2. **Shard by `hash(src_ip) % N`.** Almost every plane-B aggregate is per-source
   (scanning, beaconing, exfil), so source-sharding needs **zero cross-worker
   synchronisation**. Run a second, lighter destination-sharded plane only for
   victim-side DDoS entropy, which is the one family that needs it.
3. **Batch inference.** 512-row numpy matrices; per-row `predict()` will dominate
   runtime otherwise.
4. **Sketches, not exact counts.** Bounded memory is what lets throughput stay
   flat as cardinality grows.
5. **Ring buffer with an explicit drop counter** between reader and workers.
   Never block the reader — drop and count. A pipeline that admits 60 k pps beats
   one that silently discards 40 % and claims 100 k.
6. **Separate the two throughput numbers.** Pre-parse a pcap to columnar numpy
   once, then stream that, to measure *detection* throughput independently of
   *ingest* throughput. Report both — it is honest and more informative.
7. **Backpressure policy per stage**, written down: ingest drops (counted),
   feature stage never drops (it is downstream of a bounded queue), detection
   sheds Tier-2 first, then Tier-1, never Tier-0. So under overload the system
   degrades to high-precision rules rather than failing.

## VII.3 The bench harness (`bench/bench.py`)
Ramp offered load in steps until drop > 0.1 %; report the knee; emit
p50/p95/p99 latency histograms; per-stage CPU time; write JSON to
`bench/results/` and render plots into the README. Run it in CI.

> A latency histogram on the dashboard is worth more to a technical panel than
> three extra detectors.

---

# Part VIII — Dashboard and API specification

## VIII.1 Stack
FastAPI + `uvicorn`; WebSocket push; **static HTML/JS, no build step**; uPlot for
time series; all assets vendored locally (the enclave is air-gapped, and a CDN
that fails on demo day is an avoidable death).

## VIII.2 REST
```
GET  /api/health              → {pps, fps, drops, drop_pct, queue_depth, uptime,
                                 p50_latency_ms, p95_latency_ms, capture_mode,
                                 fidelity, baselines_state, ledger:{height,backlog,last_block_ms}}
GET  /api/alerts?since=&class=&severity=&entity=&limit=
GET  /api/alerts/{id}         → full alert incl. evidence + provenance
GET  /api/alerts/{id}/verify  → {record_ok, merkle_ok, chain_ok, proof, block}
GET  /api/incidents           → incidents with component alert ids
GET  /api/entities/{ip}       → timeline, baselines, alerts, top destinations
GET  /api/ledger/blocks?from=&to=
GET  /api/ledger/verify       → whole-chain report
GET  /api/detectors           → each detector's enabled/disabled state + reason
POST /api/replay/{play|pause|seek|speed}
POST /api/capture_mode        → live switch, for the degradation demo
```

## VIII.3 WebSocket `/ws`
Batched at 10 Hz to keep the UI smooth under load:
```jsonc
{"type":"alert",   "data": { …Alert… }}
{"type":"metrics", "data": {"pps":142000,"fps":18400,"drop_pct":0.02,"p95_ms":1840}}
{"type":"incident","data": { …Incident… }}
{"type":"ledger",  "data": {"height":412,"last_root":"9c41…","status":"committed"}}
{"type":"health",  "data": {"detector":"beacon","enabled":false,"reason":"sampled input"}}
```

## VIII.4 Screens
1. **Live tiles** — pps · flow-records/s · drop % · alerts/min · p95 latency ·
   active incidents by severity · **ledger height** · **measured throughput
   (requirement d, on screen at all times)**.
2. **Alert stream** — virtualised table; severity as stripe + pill + text label
   (never colour alone); columns: time, class, severity, confidence, entity,
   latency, ledger chip (grey→green).
3. **Evidence panel** — *the demo*. SHAP contribution bars, value vs baseline per
   feature, the flow's SPLT sketch, and for beaconing the arrival-time strip with
   the detected period marked. Plus a **Verify** button (Part V).
4. **Entity view** — one host: timeline, alerts, baselines, top destinations,
   fan-out sparkline.
5. **Incident view** — the kill chain, ordered by MITRE tactic, with components.
6. **Chain of custody** — block list, Merkle root, signature count, quorum state,
   a "verify chain" button, and the tamper demo control.
7. **Pipeline health** — per-stage latency and CPU, drop counters, detector
   enable/disable badges with reasons, the **capture-mode toggle** (watch
   confidences honestly downgrade live), and replay transport controls.

## VIII.5 Visual rules
Severity encoded redundantly (stripe + pill + label). Semantic colour kept
separate from interface accent. Everything legible at projector resolution —
14 px minimum, high contrast. Dark theme, because every SOC screen is dark and it
reads as domain-native.

---
# Part IX — Testing, CI and definition of done

## IX.1 The four constraint tests — write these first, they are the submission

| Test | Proves | Constraint |
|---|---|---|
| `test_no_return_path.py` | `EgressGuard` raises on any connect/send into `capture_networks`; AST scan finds no `recv*`/`bind` in `diodesim/sender.py`; the pipeline module imports no client-socket helper | (a) |
| `test_no_decryption.py` | A packet with a known secret in its body: the byte string appears in no `Observation`, no feature, no log line, no alert, no ledger record. Parsers cannot read outside their declared budget | (b) |
| `test_streaming_latency.py` | During a 60 s replay, alerts are emitted before the replay ends and p95 `detection_latency_ms` is under budget | (c) |
| `test_alert_schema.py` | Every alert from a full demo run validates against `alert.schema.json` v2.0.0; schema changes require a version bump | (e) |

Requirement (d) is covered by `bench/bench.py` running in CI with a regression
threshold.

## IX.2 Test layers
- **Unit**: sketches, Merkle, canonical JSON, PSL splitting, flow keying, decap, entropy, severity function.
- **Property** (`hypothesis`): canonical JSON is stable under key reordering; Merkle proofs verify for every index and tree size; flow key is symmetric.
- **Golden pcaps**: `tests/data/*.pcap` — one per encapsulation and one per attack family, with expected outputs committed.
- **Integration**: synth → replay → detect → alert → ledger → verify, asserted against the manifest.
- **Regression**: a fixed scenario whose per-class F1 must not drop by > 0.02.

## IX.3 CI (GitHub Actions)
`ruff` + `black --check` + `mypy` (contracts and ledger) → `pytest` → schema
diff → `bench --quick` with a floor → integration demo run.
Everything must pass on a clean checkout: judges may clone.

## IX.4 Definition of done for any phase
Code merged · unit tests · one integration path · docs updated · config
externalised (no magic numbers) · acceptance checklist ticked · demo checkpoint
rehearsed once.

---

# Part X — Documentation deliverables and judging map

## X.1 The eight documents
| File | Contents | Brief clause it satisfies |
|---|---|---|
| `README.md` | What, why, one-command demo, **the measured throughput number**, tool-coverage table | prototype, (d) |
| `docs/ARCHITECTURE.md` | Two boundaries, nine stages, capture modes, data flow | (a), (c) |
| `docs/FEATURES.md` | **Generated** from the FeatureSpec registry: every feature, validity, unit | "features engineered" |
| `docs/MODEL_CARD.md` | Models, hyperparameters, training data, metrics, failure modes | "model(s) used" |
| `docs/EVALUATION.md` | Splits, metrics, ablations, sweeps, cross-corpus, calibration, FP/hour | "training/validation approach" |
| `docs/LEDGER.md` | Ledger design, threat model, honest limits | theme |
| `docs/NO_RETURN_PATH.md` | The read-only proof: guards, tests, scope | (a) |
| `docs/LIMITATIONS.md` | Every known weakness, stated first by us | credibility |

`docs/DEMO_SCRIPT.md` and `docs/THREAT_MODEL.md` round it out.

## X.2 SIH judging map

| Criterion | Our strongest evidence | Where it lives |
|---|---|---|
| **Novelty / uniqueness** | Capture-mode degradation with honest confidence capping; tamper-evident evidence ledger binding alerts to model + policy hashes; enforced read-only guards | II.3, Part V, Phase 1.2 |
| **Technical feasibility** | Working prototype, one-command demo, CI, measured throughput | Phases 1–10 |
| **Theme fit (Blockchain & Cybersecurity)** | Four-justification ledger + 45-second tamper demo + cross-site IoC federation | Part V |
| **Completeness vs the problem statement** | The Part I compliance table, printed as a slide | Part I |
| **Impact / practicality** | FP/hour on a clean hour, alerts/hour at fixed recall, MITRE mapping, ECS/CEF export, kill-chain incidents | VI.4, Phase 8 |
| **Presentation** | Evidence panel and incident view; the honesty moments (capture-mode flip, tamper demo, disabled-detector badges) | Part VIII |

## X.3 Demo script — 8 minutes

| Time | Beat | What is on screen |
|---|---|---|
| 0:00–0:45 | **The constraint.** Two boundaries diagram. "We cannot probe, cannot handshake, cannot block. Everything from here is passive." | Slide 1 |
| 0:45–1:30 | **The diode is real.** Two terminals: sender pushing, enclave receiving. Kill the enclave; the sender never notices. | Terminals |
| 1:30–3:00 | **Live detection.** Replay running, alerts arriving with class, severity, confidence, latency. Point at the throughput tile: "*N* pps sustained, 0.02 % drop, measured, not claimed." | Dashboard 1–2 |
| 3:00–4:15 | **Why the AI says so.** Open a beacon alert: SHAP bars, `iat_cv` 0.06 vs benign median 0.94, the arrival strip with the period marked. Then show the NTP host it correctly did *not* alert. | Dashboard 3 |
| 4:15–5:00 | **The kill chain.** One CRITICAL incident: recon → beacon → exfil from one host. | Dashboard 5 |
| 5:00–5:45 | **Chain of custody.** Verify an alert → green. Edit one byte. Verify → red, naming the broken invariant. | Dashboard 6 |
| 5:45–6:30 | **Honesty under constraint.** Flip capture mode to `egress_only` live: exfiltration confidence drops, `degraded` badges appear, the beacon detector stays strong. "The system tells you what it can no longer see." | Dashboard 7 |
| 6:30–7:15 | **The evaluation.** Two charts: recall vs beacon jitter; ΔF1 bidirectional → egress_only, per family. Plus the FP/hour number. | Slides |
| 7:15–8:00 | **Limits and next steps.** Dictionary DGAs, fingerprint mimicry, sim-to-real gap, federation as future work. | Slide |

Beats 5:00, 5:45 and 7:15 are the ones that win technical panels. Rehearse those
three most.

---

# Part XI — Timeline, team tracks, cut list

## XI.1 Four parallel tracks

| Track | People | Owns |
|---|---|---|
| **P · Pipeline** | 2 | Phases 1, 3, 7 (perf), 10 (bench) |
| **M · ML** | 1–2 | Phases 2, 6, 7, 8 |
| **L · Ledger** | 1 | Phase 5, Phase 11.1–11.2 |
| **U · UI + Docs** | 1 | Phase 9, Part X, the deck |

Phase 0 is everyone together, once, on day 1. After that the tracks only touch
through `threatx/contracts/`, which is why freezing it first matters.

## XI.2 Fourteen-day calendar

| Day | P · Pipeline | M · ML | L · Ledger | U · UI + Docs |
|---|---|---|---|---|
| 1 | **Phase 0, whole team together** → | contracts, config | repo, CI | schema review |
| 2 | ingest + decap + replay | synth: background + hard negatives | keys, canonical JSON, Merkle | UI skeleton + WS plumbing |
| 3 | diode sim + guards + tests | synth: DDoS, scan, beacon | block, sign, chain, verify CLI | tiles + alert table |
| 4 | flow assembly + LRU | synth: DGA, tunnel, exfil, encrypted C2 | PoA node, 3 peers, quorum | evidence panel v1 |
| 5 | plane A + plane B sketches | feature/label join, first dataset | ledger client + async queue | health screen, replay controls |
| 6 | plane C: DNS + TLS | train LightGBM v1 | tamper demo + chain-of-custody API | chain-of-custody screen |
| 7 | **Integration day** — end-to-end replay → alert → ledger → UI. Everything else stops. | | | |
| 8 | plane C: QUIC (timeboxed) | calibration + SHAP evidence | IoC commitments | entity + incident screens |
| 9 | perf: sharding, batching | beacon + DGA specialists | EVM anchor (stretch) | docs: architecture, features |
| 10 | bench harness | tunnel + encrypted specialists | federation demo (stretch) | docs: model card |
| 11 | drop/backpressure policy | Tier-2 + Tier-3 fusion | ledger docs + threat model | polish, projector check |
| 12 | **Evaluation day** — sweeps, ablations, cross-corpus, FP/hour. Numbers into docs. | | | |
| 13 | packaging, docker, `make demo`, video | | | deck |
| 14 | **Rehearsal ×3**, freeze, buffer | | | |

Two hard checkpoints: **Day 7 integration** and **Day 12 evaluation**. If Day 7
slips, cut from the list below immediately rather than compressing Days 12–14 —
an unrehearsed demo of a better system loses to a rehearsed demo of a simpler one.

## XI.3 The 72-hour compressed path (if the internal round is imminent)

Day 1: Phase 0 + Phase 1 (pcap replay + guards; skip IPFIX/sFlow/QUIC/decap
beyond VLAN) + Phase 2 minimal (benign + DDoS + scan + beacon + DGA).
Day 2: Phase 3 (planes A/B, DNS + TLS only) + Phase 4 (Tier-0) + Phase 5
(**L1 + L2 single-node ledger — keep the tamper demo, drop multi-peer PoA**).
Day 3: Phase 6 (LightGBM + SHAP, skip isotonic if it slips) + Phase 9
(tiles, alert table, evidence panel, chain-of-custody) + rehearsal.

What survives even here: read-only guards, streaming alerts, a stated throughput
number, evidence-backed alerts, the tamper demo, the schema. That is a complete
answer to the brief, small.

## XI.4 Cut list, in strict order

Cut from the top when time runs out:
1. char-CNN DGA variant
2. QUIC Initial parsing → fall back to size/timing only, document it
3. EVM anchoring (Phase 11.1)
4. Live NIC capture
5. sFlow collector
6. Tier-2 anomaly
7. Kill-chain correlation
8. Multi-peer PoA → single-node signed chain (keep L1 + Merkle + tamper demo)

**Never cut:** the benchmark harness · the calibration · the FP-per-hour number ·
the capture-mode degradation chart · the ledger tamper demo · the four
constraint tests. Those six are what separate this submission from every other
one, and five of them cost less than a day each.

---

# Part XII — Corrections and upgrades to the research file

Things in `RESEARCH_SIH26145.md` that are wrong, missing, or would bite during
implementation. Fold these back into the research doc before it is submitted as
supporting material.

**1. No blockchain at all.** The theme is *Blockchain & Cybersecurity*. §4 stage 6
has a hash-chained JSONL log, which is the right seed, but it is never named as a
ledger, never signed, never multi-party, never verifiable by a third party, and
never mentioned in the deck plan. → Part V.

**2. Read-only is asserted, not enforced.** §3 says "output is intelligence only"
as a scope statement. Scope statements do not score; a guard plus a passing test
does. → Phase 1.2.

**3. No decapsulation or IPv6.** §5 assumes plain Ethernet/IPv4. A real gateway
or peering link carries VLAN/QinQ, MPLS, GRE, VXLAN, IPv6 with extension headers,
and fragments. Without `decap.py` the pipeline silently drops or misparses a
large fraction of realistic traffic — and a judge who knows peering links will ask.

**4. DNS detections assume plaintext DNS.** DoH and DoT are now common; a client
using DoH produces *no observable qname at all*, so the DGA and tunnelling
detectors go blind. Add: (i) detect DoH usage itself (known resolver IPs, SNI of
DoH providers, the characteristic small-POST size pattern to `/dns-query`), and
(ii) state the blind spot in `docs/LIMITATIONS.md`. Turning a blind spot into a
detection is a strong move.

**5. Evidence only exists for Tier-1.** §7 gets `contribution` from SHAP, but
Tier-0 rules and the specialist detectors produce most of the early alerts and
have no evidence path. Define one `Evidence` interface and make every detector
populate it (normalised threshold exceedance works fine for rules). → Phase 4.2.

**6. Time discipline is undefined.** In a diode enclave you cannot NTP-sync
against the production side, and pcap timestamps may not match wall clock. Fix a
policy: all internal timing is **capture-relative monotonic nanoseconds**;
wall-clock is attached once at ingest from the enclave's own clock and both are
carried on the alert. Also define the site timezone in config, because
`off_hours_fraction` (§6b) is meaningless without it.

**7. Asymmetric routing is not considered.** At a peering link it is normal to see
only one direction *of a given flow* even with a bidirectional tap. So
`bidirectional` mode must handle per-flow one-sidedness at runtime, not just as a
global config. Add `flow.observed_directions ∈ {fwd, rev, both}` and let the
degradation logic work per flow rather than per deployment.

**8. Cold start is not handled.** EWMA baselines (§5 plane B) are garbage for the
first minutes. Without a warm-up state the first minute of every demo is a false
positive storm. → Phase 3.2.

**9. No severity function.** The schema (§8) has `severity` but nothing computes
it, and the brief explicitly asks for scoring. → Phase 4.6.

**10. No backpressure policy.** §9 has a ring buffer and a drop counter but no
statement of *what* gets shed under load. Define it: drop at ingest (counted),
then shed Tier-2, then Tier-1, never Tier-0.

**11. Calibration is named but not specified for multiclass.** Isotonic is
one-dimensional; for 13 classes use per-class one-vs-rest isotonic and renormalise.

**12. No packaging or reproducibility plan.** The brief asks for a source
repository; a judge who cannot run it discounts it. `make demo`, docker-compose,
pinned deps, committed demo video.

**13. Python version.** This machine has 3.13, where several of the listed
libraries are still awkward. Pin 3.11/3.12 in `pyproject.toml`.

**14. Optional but strong additions**, in value order:
   - **OT/ICS protocol awareness** (Modbus/TCP, DNP3, IEC-104 port and periodicity
     profiles). The brief says *critical-infrastructure operators*. Even shallow
     support — recognising these as protocols and as the ultimate benign
     periodic traffic — signals that we understood the customer.
   - **Detect the DoH blind spot** as above.
   - **Graph features** over the host-communication graph for lateral movement.
   - **Alert triage feedback loop**: analyst marks true/false positive in the UI;
     the decision is itself ledger-committed (non-repudiable triage history) and
     feeds a retraining set. Cheap, and it closes the AI loop without a return path.

---

# Part XIII — Risk register and open decisions

## XIII.1 Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Live NIC capture fails on demo day (npcap/driver/permissions on Windows) | Demo dies | **Replay is the primary path.** Live NIC is a flag, shown only if it works on the day |
| Replay runs as fast as it reads, destroying all timing | Beaconing and SPLT silently become noise | Wall-clock-accurate pacer + a KS-test that asserts the IAT distribution is preserved |
| Python throughput embarrasses the throughput claim | Requirement (d) unmet | Shard by src-IP, zero-copy parser, batched inference; measure honestly and state the real number. **Phase 1 baseline: 152 k pps parse / 64.7 k pps end to end, single core, no sharding** |
| Synthetic traffic too clean → 0.99 F1 that means nothing | Panel sees through it instantly | Hard negatives (NTP, Modbus, backups, CDN churn); cross-corpus test; report the sim-to-real drop |
| Random train/test split leaks episodes | Inflated metrics, fatal if probed | Grouped split by episode + host + time, unit-tested |
| QUIC Initial parsing eats two days | Schedule | Timebox to one day; fall back to size/timing and document |
| eTLD+1 parsed wrongly | Tunnelling features wrong | Public Suffix List + unit tests on multi-part suffixes |
| Uncalibrated confidence | The schema's key field is meaningless | Isotonic + reliability diagram |
| Alert flood on a noisy capture | Dashboard unusable | Suppression and `repeat_count` from day one, not bolted on |
| **Judge reads the ledger as a return path** | Loses constraint (a) | The two-boundaries slide, first, every time |
| **Blockchain reads as bolted-on** | Loses the theme mark | The four justifications in V.1 and the tamper demo, not consensus theory |
| Ledger peer unreachable during the demo | Looks broken | L1 always works; `ledger_status: pending` is a designed state, shown in the UI |
| Team blocked on `contracts/` churn | Everyone stalls | Freeze on day 1; changes require a version bump and a group decision |

## XIII.2 Open decisions — settle these before writing code

1. **Headline capture mode.** Recommend: demo `bidirectional` as primary (it
   exercises every feature and matches detection (f) as the brief writes it),
   then flip to `egress_only` live. State the assumption in the README.
2. **Ingest fidelity to support.** Recommend: full-packet pcap primary,
   IPFIX/NetFlow second, sFlow accepted with timing detectors auto-disabled.
3. **Throughput number to commit to.** Recommend: do not commit yet. Build
   Phase 1, measure, then state the measured knee.
4. **Dashboard stack.** Recommend: FastAPI + WebSocket + static HTML/JS.
5. **Ledger depth for the internal round.** Recommend: L1 + L2 with 3 local peers.
   EVM anchoring only if Day 9 is green.
6. **Repository.** New repo at `C:\Users\harsh\SIH-WINNER-26` (currently empty,
   not yet a git repo — `git init` on day 1). Keep it out of AETHERGRID.
7. **Team size and track allocation.** Fill in Part XI.1 with real names before
   day 1; an unowned track is a track that does not happen.

---

# Appendix A — Alert schema v2.0.0

```jsonc
{
  "schema_version": "2.0.0",
  "alert_id": "a3f1c2e0-9b4d-4c7a-8f21-5e6d7c8b9a01",
  "detected_at": "2026-08-30T11:42:07.913Z",
  "observed_window": { "start": "2026-08-30T11:42:02.000Z",
                       "end":   "2026-08-30T11:42:07.000Z" },
  "capture_relative_ns": 412903000000,

  "flow_id": "f7c1a9d38b2e4a60",
  "five_tuple": { "src_ip": "10.4.19.32", "src_port": 51422,
                  "dst_ip": "185.203.116.44", "dst_port": 443,
                  "protocol": "TCP", "ip_version": 4 },
  "entity": { "type": "host", "value": "10.4.19.32" },
  "vantage": "gw-peering-01",

  "threat_class": "c2_beaconing",
  "severity": "high",
  "severity_score": 0.78,
  "confidence": 0.87,
  "confidence_calibration": "isotonic_ovr_v3",
  "confidence_ceiling_applied": 0.93,

  "detector": { "name": "beacon_periodicity", "version": "0.4.1", "tier": 1 },
  "model_bundle": "lgbm_2026-08-20_a91f3c",
  "feature_extractor_version": "1.2.0",

  "evidence": [
    { "feature": "iat_cv", "value": 0.061, "baseline": 0.94, "unit": "ratio",
      "contribution": 0.41, "note": "inter-arrival CV far below the benign population" },
    { "feature": "spectral_peak_ratio", "value": 12.4, "baseline": 1.8,
      "unit": "ratio", "contribution": 0.29, "note": "dominant 60 s spectral line" },
    { "feature": "bytes_consistency_mad", "value": 14, "baseline": 2100,
      "unit": "bytes", "contribution": 0.18, "note": "near-identical check-in sizes" },
    { "feature": "dst_set_cardinality", "value": 1, "baseline": 37,
      "unit": "count", "contribution": 0.12, "note": "single destination" }
  ],

  "mitre_attack": { "tactic": "TA0011", "technique": "T1071.001" },

  "capture_mode": "egress_only",
  "degraded": true,
  "degraded_reason": "no reverse channel: JA3S and in:out ratio unavailable",
  "ingest_fidelity": "full_packet",
  "observed_directions": "fwd",
  "baselines_state": "ready",

  "detection_latency_ms": 1840,
  "repeat_count": 3,
  "incident_id": "inc_2026-08-30_0007",

  "provenance": {
    "capture_sha256": "9f2c…",
    "policy_hash": "d0b1…",
    "model_registry_root": "5a2e…",
    "prev_alert_hash": "4b7e…",
    "record_hash": "c81a…",
    "ledger_status": "committed",
    "ledger_block_index": 412,
    "merkle_root": "9c41…"
  }
}
```

Also exported as **ECS** (`event.kind: alert`, `threat.technique.id`, …) and
**CEF** syslog, for the "would this plug into a real SOC?" question.

# Appendix B — Canonicalisation and hash-chain rules

1. Serialise with RFC 8785 JCS: keys sorted, no insignificant whitespace, UTF-8,
   fixed number formatting.
2. `record_hash = sha256(jcs(alert_without_provenance.record_hash))` — the field
   cannot cover itself.
3. `prev_alert_hash` = the previous record's `record_hash`; the genesis alert
   uses 32 zero bytes.
4. Merkle leaves are `sha256(0x00 || record_hash)`; internal nodes are
   `sha256(0x01 || left || right)`; an odd node is duplicated. Domain separation
   blocks second-preimage attacks.
5. `block_hash = sha256(jcs(header_without_signatures))`.
6. Everything hex-encoded lowercase in JSON, raw bytes internally.

# Appendix C — `config/threatx.yaml` (skeleton)

```yaml
site:        { id: "site-01", timezone: "Asia/Kolkata", asset_criticality: { "10.4.0.0/16": 1.0 } }
capture:     { mode: bidirectional, fidelity: full_packet, networks: ["10.0.0.0/8"], vantage: "gw-peering-01" }
ingest:      { source: pcap, path: data/demo.pcap, speed: 1.0, ring_size: 65536, workers: 4 }
diode:       { host: 127.0.0.1, port: 9999, drop_rate: 0.0, reorder_rate: 0.0 }
flow:        { table_size: 1048576, active_timeout_s: 5, idle_timeout_s: 15, splt_n: 20 }
sketches:    { cms: {w: 2048, d: 4}, hll: {p: 12}, misra_gries: {k: 256},
               entropy_topk: 1024, windows_s: [1, 10, 60, 600], ewma_alpha: 0.05,
               warmup_s: 300 }
detect:      { enabled: [tier0, tier1, tier2, beacon, dga, dns_tunnel, encrypted],
               emit_threshold: 0.55, beacon_min_observations: 12 }
fusion:      { dedupe_window_s: 60, incident_window_s: 3600, escalation_delta: 0.15,
               severity: { weights: {base: .45, conf: .30, impact: .15, asset: .10},
                           killchain_bonus: .15,
                           thresholds: {critical: .85, high: .65, medium: .45} } }
ledger:      { enabled: true, chain_id: "threat-x-testnet", block_alerts: 100,
               block_interval_s: 5, heartbeat_s: 30, quorum: 2,
               peers: ["http://127.0.0.1:7001","http://127.0.0.1:7002","http://127.0.0.1:7003"],
               key_file: "keys/enclave-node-01.key", evm_anchor: false }
api:         { host: 127.0.0.1, port: 8080, ws_batch_hz: 10, ring_size: 5000 }
bench:       { target_pps: 100000, max_drop_pct: 0.1 }
```

# Appendix D — Class taxonomy and MITRE map

| Class | Brief family | MITRE |
|---|---|---|
| `ddos_syn_flood` | (a) | T1499.001 |
| `ddos_udp_amplification` | (a) | T1498.002 |
| `ddos_slow_http` | (a) | T1499.003 |
| `c2_beaconing` | (b) | T1071.001 |
| `encrypted_c2` | (d) | T1573.002 |
| `dga_domain` | (c) | T1568.002 |
| `dns_tunneling` | (c) | T1071.004 / T1572 |
| `recon_vertical_scan` | (e) | T1046 |
| `recon_horizontal_scan` | (e) | T1595.001 |
| `recon_slow_scan` | (e) | T1595.001 |
| `data_exfiltration` | (f) | T1048 / T1041 |
| `anomaly_unclassified` | — | — |
| `benign` | — | — |

# Appendix E — Dependencies

```toml
[project]
requires-python = ">=3.11,<3.13"     # NOT 3.13: several wheels are still rough there
dependencies = [
  "scapy",                            # traffic construction, offline only (Phase 2)
  # NOTE: no dpkt. threatx/ingest/decap.py is a hand-rolled zero-copy parser --
  # see Phase 1 and the design note in that file.
  "numpy", "pandas", "pyarrow",
  "lightgbm", "scikit-learn", "shap", "river",
  "pydantic>=2", "pydantic-settings", "typer", "pyyaml", "jsonschema",
  "fastapi", "uvicorn[standard]", "websockets",
  "tldextract",                       # eTLD+1
  "cryptography",                     # Ed25519 for the ledger
  "orjson",                           # fast JSON on the alert path
]
[project.optional-dependencies]
dev  = ["pytest", "pytest-asyncio", "hypothesis", "ruff", "black", "mypy"]
evm  = ["web3"]                       # stretch only
```

Not required: `nfstream` (useful offline for cross-checking our extractor, but
it is nDPI-backed and heavy — keep it out of the runtime), `torch` (only if the
char-CNN survives the cut list).

# Appendix F — CLI surface

```bash
threatx synth   --scenario synth/scenarios/demo.yaml --out data/demo.pcap
threatx replay  --pcap data/demo.pcap --speed 1.0 --capture-mode bidirectional
threatx run     --source diode --config config/threatx.yaml       # enclave pipeline
threatx serve   --port 8080                                     # dashboard + API
threatx train   --features features.parquet --out models/
threatx eval    --bundle models/lgbm_... --scenario eval_full.yaml
threatx bench   --pcap data/bench.pcap --ramp 10000:400000:10000
threatx keygen  --node enclave-node-01
threatx ledger  --serve --port 7001                             # a PoA peer
threatx verify  --chain ledger/chain.jsonl [--alert <id>] [--tamper-demo]
```

---

*End of execution plan. Companion to `RESEARCH_SIH26145.md`. Freeze
`threatx/contracts/` on day 1; everything else is negotiable.*
