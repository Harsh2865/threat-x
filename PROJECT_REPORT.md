# Threat-X — Complete Project Report and AI Handover

**Project:** Threat-X  
**Smart India Hackathon problem:** 26145  
**Organisation/theme:** National Technical Research Organisation (NTRO), Blockchain & Cybersecurity  
**Repository status observed:** phases 0–10 complete; phase 11 in progress.

## 1. Executive summary

Threat-X is an **AI-assisted, passive cyber-threat detection and evidence system** for networks where traffic can be observed in only one direction. It is designed for a monitoring enclave placed behind a network tap or hardware data diode. The enclave receives a copy of network traffic, but it cannot send a packet back into the monitored environment, probe a host, decrypt application payloads, or ask external services for help.

The system transforms packets into network-flow and behavioural features, detects known and unknown threats through several complementary methods, correlates alerts into incidents, and writes them to a tamper-evident signed ledger. A separate, read-only SOC dashboard visualises the resulting evidence. The project therefore joins three concerns that are usually treated separately: **safe observation, explainable threat detection, and verifiable forensic evidence**.

In one sentence: **Threat-X detects and explains cyber-attacks from a read-only, potentially one-way traffic feed, then preserves the alert history so that it can be audited without trusting the detector operator.**

## 2. The problem being solved

Critical networks—such as government, defence, OT, or high-assurance environments—often cannot safely allow a monitoring tool to communicate back into the production network. A normal IDS/IPS assumes two-way access: it may query endpoints, enrich data from the internet, reset connections, or actively block a threat. Those actions are unacceptable when the monitoring environment must itself be isolated.

This creates four linked problems:

1. **Limited visibility:** a one-way sensor may see only ingress traffic, only egress traffic, or a partial capture. It cannot rely on full bidirectional sessions.
2. **No active response path:** the sensor cannot probe devices, request context, or terminate malicious connections.
3. **Privacy and security constraints:** encrypted payloads must not be decrypted merely to inspect them.
4. **Evidence trust:** alert records may be questioned after an incident. A plain database or editable log does not prove what the detector said at the time, which model produced it, or whether it was altered later.

Threat-X directly addresses these constraints instead of treating them as deployment details.

## 3. Solution overview

```text
Passive tap / hardware diode
        |
        v  (traffic only; no return path)
Ingestion + decapsulation + guarded payload access
        |
        v
Flow assembly + streaming feature extraction
        |
        v
Rules + ML classifier + specialist detectors + anomaly detection
        |
        v
Plausibility checks + suppression + severity + incident correlation
        |
        +--> Hash-chained alerts --> Merkle blocks --> Ed25519 signed ledger
        |
        v
Read-only REST/WebSocket dashboard on SOC side
```

The detector makes no outbound runtime calls to an LLM, a cloud service, or threat-intelligence APIs. All detection runs locally. This is essential: any external dependency could violate the system's no-egress design.

## 4. What the project does

### 4.1 Collects traffic safely

Threat-X can ingest packet captures, replay them at capture timing, receive packets from a simulated data diode, and provide live-capture backends. Its parser handles VLAN, QinQ, MPLS, GRE, VXLAN, IPv4 fragmentation, IPv6 extension-header chains, raw IP, and Linux SLL captures.

Two runtime guards enforce the main safety promises:

- `EgressGuard` blocks connections and datagrams to the monitored networks, refuses hostname resolution, and prohibits raw sockets that could inject resets or spoofed probes.
- `PayloadBudgetGuard` permits only explicitly declared, limited cleartext slices: DNS, TLS ClientHello, QUIC Initial, and an HTTP request line. Other payload bytes are not retained downstream.

The Docker demonstration reinforces the same separation: the production network is Docker-internal, while the dashboard and ledger operate only on the SOC-side network.

### 4.2 Builds useful network context without full payload inspection

Packets are assembled into bounded flow records using canonical flow keys, active timeouts, idle timeouts, and an LRU-bounded flow table. A five-second active timeout emits partial records from long-running flows, making the system streaming rather than batch-only.

The system extracts three feature planes:

| Plane | Purpose | Examples |
|---|---|---|
| A: flow features | Characteristics of one flow | packets, bytes, TCP flags, durations, packet-size statistics, inter-arrival timing |
| B: entity/graph features | Behaviour of hosts over time | distinct destinations/ports, fan-out, graph degree, peer reuse, entropy, rolling baselines |
| C: protocol metadata | Safe cleartext protocol signals | DNS query structure, TLS/QUIC ClientHello properties, JA3 rarity, SNI characteristics |

Features unavailable at a limited capture vantage are marked `NaN`, not falsely represented as zero. Detectors declare what capture mode and fidelity they need; when inputs are unavailable, they are disabled with a reason instead of emitting overconfident conclusions.

### 4.3 Detects multiple attack categories

Threat-X handles these primary threat classes:

- horizontal, vertical, and slow reconnaissance scans;
- SYN-flood, UDP-amplification, and slow-HTTP DDoS;
- command-and-control beaconing;
- encrypted command-and-control;
- domain-generation-algorithm (DGA) activity;
- DNS tunnelling; and
- data exfiltration.

It uses several detection tiers because no single method is reliable for every kind of malicious behaviour:

| Tier | Method | Role |
|---|---|---|
| Tier 0 | deterministic streaming rules and protocol specialists | catches attacks with definitional network signatures, such as floods and scans |
| Tier 1 | calibrated LightGBM multiclass classifier | identifies learned patterns across the full feature vector and returns Tree SHAP evidence |
| Tier 2 | Half-Space Trees anomaly detection | identifies novel or unclassified behaviour, subject to an alert budget |
| Specialists | beacon, DGA, DNS tunnel, encrypted-C2 detectors | preserve patterns that a general flow vector cannot represent well |

Tier 1 assigns one of twelve labels and supplies calibrated confidence plus its top contributing SHAP features. Tier 2 is deliberately permitted to say only “unclassified anomaly,” rather than pretending it knows a threat category. It learns only from traffic not already flagged by other tiers, reducing the risk of teaching the anomaly model that an ongoing attack is normal.

### 4.4 Reduces noise and creates analyst-ready incidents

Raw alerts pass through plausibility checks that ensure an ML verdict meets the physical prerequisites of the claimed attack. For example, a data-exfiltration claim must have supporting outbound-volume evidence. This prevents a high-confidence model score from contradicting observable network reality.

The fusion layer then:

- suppresses duplicate alerts within configurable windows;
- scores severity using confidence, impact, asset criticality, and kill-chain context;
- caps confidence when visibility is degraded;
- maps detections to MITRE ATT&CK tactics/techniques; and
- correlates multi-stage activity into host-level incidents such as reconnaissance → C2 → exfiltration.

### 4.5 Produces tamper-evident evidence

Alerts are written to hash-chained JSONL. Their record hashes are batched into Merkle trees, and batches become blocks linked to preceding blocks. Blocks include the model-bundle registry root, configuration/policy hash, capture hash, and Ed25519 signatures from a permissioned proof-of-authority quorum.

This ledger does **not** establish that a detection is correct or that a capture is authentic. It establishes that the recorded evidence has not silently changed and ties it to the exact model and policy that produced it. This distinction is important and is a strength of the project’s design.

The optional federation mechanism lets sites corroborate external indicators without publishing internal addresses. Independent sightings can slightly increase confidence, with the uplift capped at 0.10 to avoid treating agreement as proof.

## 5. Architecture and trust boundaries

### Boundary A: production network to enclave

Traffic travels one way from the production network to the monitoring enclave. The enclave receives; it does not query, scan, block, reset, or otherwise communicate back.

### Boundary B: enclave to SOC

Alerts, signed ledger blocks, and dashboard data travel outward to the SOC side. The dashboard is a reader of detector output; it is not on the detection control path and cannot stall the detector.

This split is fundamental to the solution. It allows threat intelligence to leave the monitored environment while preserving the no-return-path guarantee.

## 6. Tech stack

| Layer | Technologies used |
|---|---|
| Primary language/runtime | Python 3.11+ (validated in the repository on Python 3.13) |
| Configuration and CLI | YAML, Pydantic v2, Typer |
| ML/data science | LightGBM, scikit-learn, NumPy, pandas, SHAP, River |
| Detection methods | deterministic rules, gradient-boosted trees, isotonic calibration, Tree SHAP, Half-Space Trees |
| Packet synthesis | Scapy |
| API/dashboard | FastAPI, Uvicorn, WebSockets, static HTML/CSS/JavaScript |
| Evidence security | `cryptography`, Ed25519 signatures, SHA-256 hash chains, Merkle trees, permissioned PoA ledger |
| Storage/exports | JSONL alert chain, in-memory alert ring, optional ECS and CEF export |
| Containers | Docker and Docker Compose |
| Quality tooling | pytest, pytest-asyncio, Hypothesis, Ruff, Black, mypy, HTTPX |
| Optional future integration | Web3 dependency is declared for a stretch EVM anchor; it is not central to the current offline design |

## 7. Data flow and major modules

| Location | Responsibility |
|---|---|
| `threatx/ingest/` | PCAP/live/diode input, replay pacing, decapsulation, ring buffer |
| `threatx/flow/` | flow keys, flow records, bounded streaming table |
| `threatx/features/` | flow, graph/entity, DNS, TLS, and QUIC feature extraction |
| `threatx/detect/` | rules, ML classifier, anomaly tier, specialist detectors, plausibility gate, engine |
| `threatx/fusion/` | deduplication, severity, calibration, incident correlation |
| `threatx/sink/` | hash-chained JSONL, alert ring, ECS/CEF exporters |
| `threatx/ledger/` | keys, Merkle proofs, blocks, consensus, verification, federation |
| `threatx/api/` | read-only dashboard API and static interface |
| `threatx/contracts/` | versioned data models and JSON schemas for observations, flows, alerts, and ledger blocks |
| `synth/` | labelled synthetic traffic scenarios and attack generators |
| `eval/` | model training, evaluation, capture-mode sweeps, cross-corpus testing |
| `diodesim/` | one-way sender used to demonstrate a hardware data-diode scenario |
| `tests/` | unit/integration tests, including no-return-path and no-decryption constraints |

## 8. AI-agent working context

Use this section as the compact operating model when assigning work to an AI agent.

### Project invariants — do not break these

1. The monitored network is read-only: no code path may create a return channel into it.
2. No general payload retention or payload decryption is allowed. New payload use must go through `PayloadBudgetGuard` with a small explicit budget and written rationale.
3. Detection must remain streaming; do not turn live flow processing into a batch-only pipeline.
4. Every alert must conform to the versioned alert contract and preserve provenance.
5. The ledger must remain asynchronous to detection—ledger unavailability must not block threat detection.
6. Capture mode and fidelity are real inputs, not labels. Any detector or model change must preserve safe degradation for bidirectional, egress-only, and ingress-only visibility.
7. Configuration is the source of truth. Do not add hidden threshold values; use `config/threatx.yaml` and `config/thresholds.yaml`.

### Safe extension sequence

1. Read the relevant contract in `threatx/contracts/` before changing a producer or consumer.
2. If adding a feature, record its plane, units, required capture mode/fidelity, and missing-data behaviour.
3. If adding a detector, declare its supported modes/fidelity and add both positive and benign regression coverage.
4. Update or add synthetic scenario data in `synth/` if training/evaluation requires it.
5. Run tests and the capture-mode sweep. A result that works only with bidirectional data is not adequate for this project.
6. For ML work, retrain through the provided CLI, preserve the model manifest, then test on CTU-13 and real benign traffic before claiming improvement.
7. Preserve provenance fields (`model_registry_root`, `policy_hash`, `capture_sha256`) so evidence remains verifiable.

### Important design choices to preserve

- `NaN` means unavailable; `0.0` is a real measurement. Never replace missing vantage-dependent features with zero.
- Alert entity differs by attack class: DDoS alerts are victim-oriented, while actor-style detections are source-oriented.
- Replay is paced by default because accelerated replay destroys timing features. Benchmark-only runs must disclose that timing was not preserved.
- The model bundle may be missing, in which case the system intentionally degrades to rule-based detection. The health/status output must make this visible.
- The dashboard must read output only, not call directly into a detection control path.

## 9. Validation and measured outcomes

The repository documents both strengths and limits of its measurements.

### Synthetic held-out evaluation

- Macro F1: **0.9807**
- Weighted F1: **0.9916**
- Maximum expected calibration error: **0.0094**

These metrics evaluate data generated by the project’s own synthesiser, so they demonstrate pipeline/model consistency—not production-grade real-world accuracy.

### Cross-corpus evaluation on CTU-13

The model was trained on no real attack data and tested on eleven of thirteen CTU-13 scenarios across seven botnet families.

- 3,309 detections on infected hosts
- 34 false positives in the reported curated-benign comparison
- 23 of 29 labelled botnet hosts found (**79% strict host recall**)
- 23 of 23 observable hosts found, where “observable” means the capture had enough traffic for behavioural detection

Scenarios 10 and 11 remain unrun.

### One-way-vantage evaluation

The project explicitly tests bidirectional, egress-only, and ingress-only traffic by actually removing unobservable packets. It correctly documents irrecoverable visibility losses:

- ingress-only cannot observe egress C2 beaconing, exfiltration, or encrypted C2;
- egress-only cannot observe inbound DDoS against protected hosts;
- DGA, DNS tunnelling, and reconnaissance remain detectable in the demonstrated sweep.

Training with degraded-vantage examples reduced demonstrated synthetic benign false positives in the mode comparison to zero. This is a valid engineering improvement, but it should not be read as proof of zero false positives in production.

### Throughput

On the documented Windows 11 / 16-logical-core setup and a benign PCAP with mean packet size 895 bytes:

| Stage | Measured rate |
|---|---|
| Ingest and parse | 182,000 packets/s (~1,303 Mbps) |
| Flow assembly | 89,000 packets/s (~638 Mbps) |
| Full detection | 9,900 packets/s (~71 Mbps) |
| Sustained paced full detection | 5,992 packets/s (~43 Mbps) |

The sustained paced figure is the most representative deployment number. It is a replay-lag knee, not a live-network packet-drop guarantee, and attack-heavy traffic is reported to be slower.

## 10. Honest limitations and risks

This project is unusually clear about its limitations; they should remain in any presentation or future work plan.

- **Real traffic false positives remain too high:** a ten-minute ordinary-browsing capture produced five alerts, approximately 30 per hour. This is improved from 186 per hour but is not deployable as-is for an analyst workflow.
- **Synthetic-data bias:** the main model is trained and initially evaluated on project-generated traffic. Synthetic exfiltration and DGA patterns are not yet sufficiently distinct from ordinary browsing.
- **Incomplete external validation:** only eleven of thirteen CTU-13 scenarios are complete; CTU-13 is also an older botnet dataset and does not represent all modern enterprise traffic.
- **One-way observability is physically limited:** attacks whose evidence occurs entirely in the unseen direction cannot be recovered by a better model.
- **Encrypted DNS blind spot:** DoH and DoT remove the DNS signals used for DGA and DNS-tunnel detection.
- **Evasion remains possible:** patient low-rate scans, heavily jittered beacons, browser-fingerprint mimicry, and dictionary-word DGAs may evade or weaken detection.
- **Runtime guard scope:** `EgressGuard` protects against accidental or dependency-induced paths inside the Python process; code execution inside the enclave could remove those guards. Container/network isolation and host hardening remain necessary.
- **Ledger trust boundary:** the ledger detects alteration, not correctness; a colluding proof-of-authority quorum can sign false records.
- **Demonstration topology:** the Docker Compose topology is implemented but is noted as not fully driven end to end in the repository status.
- **Detection only:** Threat-X intentionally does not block, quarantine, reset, or remediate traffic. Adding active response would violate its central SIH constraint.

## 11. Key takeaways

1. **Threat-X is not a generic IDS dashboard.** Its distinguishing contribution is threat detection designed around a provable one-way, read-only monitoring boundary.
2. **The solution uses AI responsibly rather than exclusively.** ML is combined with explainable features, deterministic rules, specialist detectors, plausibility constraints, and anomaly detection.
3. **It treats missing data honestly.** Capture direction and fidelity alter detection availability and confidence rather than being ignored.
4. **Its blockchain component has a specific forensic role.** It makes the alert history and model/policy provenance tamper-evident; it is not used as a buzzword or as part of the detection hot path.
5. **It is demonstrable and testable.** The repository includes a one-command demo, synthetic attack generation, a simulated diode, benchmark harnesses, contracts, and focused security tests.
6. **It is a strong prototype with known production gaps.** The clearest next priority is reducing real-traffic false positives using representative, carefully labelled benign and attack data without collapsing detection recall.

## 12. How to run and verify

Create an environment and install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -e ".[dev]"
```

Run the end-to-end demonstration on Windows:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
```

Run tests:

```powershell
.\.venv\Scripts\python -m pytest tests\ -q
```

Useful checks:

```powershell
# Demonstrate read-only/no-decryption policy
.\.venv\Scripts\python -m threatx.cli guards

# Compare capture modes
.\.venv\Scripts\python -m eval.sweep modes --pcap data/demo_full.pcap

# Verify alert and evidence chain integrity
.\.venv\Scripts\python -m threatx.cli verify --chain alerts/demo.jsonl --ledger ledger
```

## 13. Recommended roadmap

1. Collect ethically approved, representative benign enterprise/OT traffic and labelled attack data.
2. Redesign synthetic DGA and exfiltration scenarios so they differ from ordinary browser/CDN patterns for defensible reasons, not just model tuning.
3. Establish a false-positive-per-hour target and measure it on longer clean-network captures.
4. Complete CTU-13 scenarios 10 and 11, then evaluate on additional modern public corpora where licensing permits.
5. Complete an end-to-end Docker topology run and add it to automated integration testing.
6. Operationalise key storage, key rotation, authority governance, and host/container hardening before real deployment.
7. Add deployment-specific observability for ring-buffer drops, disabled detectors, model-bundle absence, and ledger health.

## 14. Bottom line

Threat-X is a technically thoughtful SIH cybersecurity prototype for **passive, one-way-network threat detection**. It is valuable because it makes security constraints first-class: it can observe but not interfere, uses only controlled cleartext metadata rather than decryption, explains ML alerts, adapts to incomplete visibility, and preserves forensic integrity through signed, tamper-evident records. Its next challenge is not adding more features; it is validating and calibrating the existing system on realistic traffic until alert volume is operationally manageable.
