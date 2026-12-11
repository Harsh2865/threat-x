# Threat-X

Threat-X is a self-hosted network threat detection service for security operations teams monitoring a gateway through a passive tap or data diode. It turns a copy of IP traffic into alerts that identify the affected host, explain what triggered detection, and link related activity into an incident. Detection runs locally and requires no cloud account or endpoint agent.

Built for Smart India Hackathon problem statement **26145**, *AI-based detection of cyber threats in unidirectional IP traffic*, from the National Technical Research Organisation (NTRO).

## What a security team gets

| Analyst question | What Threat-X provides |
| --- | --- |
| Which host needs attention? | Alerts identify suspected scans, floods, command-and-control activity, DNS abuse, and data exfiltration. Severity accounts for confidence, impact, and asset criticality. |
| Why did the service flag it? | Rule evidence and model feature contributions explain individual verdicts. Alerts carry capture context so analysts can judge how much of the conversation was visible. |
| Are these alerts related? | Incident correlation groups activity on a host over time. In the bundled demo, an analyst can follow one host from reconnaissance through command and control to suspected exfiltration. |
| Can I verify the evidence later? | The verifier checks the alert hash chain, Merkle commitments, and authority signatures. An analyst can check an individual alert against its block from the dashboard. |

## Service architecture

```text
Passive traffic copy → Monitoring enclave → Alert and incident files → SOC dashboard / read-only API
                              │                      │
                     Local detection models          └→ Signed evidence ledger → Verification
```

The enclave builds short flow records and combines packet timing, host behaviour, and limited DNS and handshake metadata. Streaming rules, a LightGBM classifier, specialist detectors, and an anomaly detector contribute findings. The service suppresses repeated alerts and groups related findings before the analyst reviews them. The dashboard reads the output files independently of the detector.

A **one-way feed** describes how traffic reaches the enclave. The copy itself may contain both directions of a conversation, ingress only, or egress only. This matters when interpreting silence. In the demo, an ingress-only view misses outbound beaconing and exfiltration. Threat-X reports reduced visibility and applies confidence limits. Its role is passive observation, with response decisions left to the security team.

## Try the service locally

From the repository root on Windows, use Python 3.11 or later and PowerShell. On a fresh checkout, these commands install the demo dependencies, generate a labelled capture and local signing keys, run detection, verify the ledger, and start the dashboard.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[ml,ledger,api,synth]"
powershell -ExecutionPolicy Bypass -File .\scripts\demo.ps1
```

Open [the local dashboard](http://127.0.0.1:8080), inspect a correlated incident, then open a contributing alert to review its evidence. To run through verification and exit before starting the dashboard, pass `-NoServe` to the script.

| Read-only endpoint | Use |
| --- | --- |
| `GET /api/health` | Inspect run health and detection coverage |
| `GET /api/alerts` | Read individual findings |
| `GET /api/incidents` | Review correlated activity |
| `GET /api/alerts/{alert_id}/verify` | Check an alert's inclusion in the ledger |

## Evaluation and deployment scope

Threat-X is a prototype with measurements from replay and labelled captures. Three results describe its current operating envelope.

| Measurement | Repository-reported result |
| --- | --- |
| Detection on historical botnet traffic | **23 of 29 labelled hosts found** across 11 CTU-13 scenarios and seven botnet families. The classifier was trained on synthetic traffic. |
| Alert burden on ordinary browsing | **5 alerts in 10 minutes** on one clean workstation capture. Longer clean-network runs are needed to establish an operational false-positive rate. |
| Sustained full detection | **5,992 packets/s**, about **43 Mbps**, on paced benign replay with 895-byte mean packets and 16 logical cores. The benchmark identifies where replay lag starts growing. |

The integrity checks establish whether recorded evidence was altered. Analysts still need to assess the verdict and the trustworthiness of the traffic source. Deployment on a protected network also requires a properly isolated capture path. The simulated diode demonstrates the workflow in software.

## Technology and documentation

The detection service uses Python, LightGBM and River. FastAPI serves the read-only API and local HTML/CSS/JavaScript dashboard. The evidence layer uses SHA-256, Merkle trees and Ed25519 signatures. The included trained model supports offline inference.

- [Architecture and capture modes](docs/ARCHITECTURE.md)
- [One-way monitoring and payload controls](docs/NO_RETURN_PATH.md)
- [Evidence ledger and verification](docs/LEDGER.md)
- [Evaluation results](docs/EVALUATION.md), [model card](docs/MODEL_CARD.md), and [known limitations](docs/LIMITATIONS.md)
- [Project report and contributor handover](PROJECT_REPORT.md)
