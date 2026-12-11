# Threat-X

Threat-X is a self-hosted service that helps security teams spot suspicious activity from a copy of network traffic. It identifies the host involved, explains which behaviour triggered an alert, and groups related alerts into incidents that an analyst can investigate.

## The monitoring problem

Consider a factory where some machines must run continuously. The security team can observe traffic at the factory gateway, but the monitoring system cannot connect back to the machines to ask what they are doing. Much of their traffic is encrypted. Even when something looks unusual, a legitimate backup can resemble data theft, and routine equipment checks can look like a device repeatedly calling a remote controller.

Threat-X uses what the gateway can actually see. A passive tap copies packets to the monitor. A data diode can enforce one-way delivery of that copy. From it, the service measures who contacted whom, how often, how much data moved, and which protocol details were visible. It can raise an alert without installing an agent on each device or decrypting application content.

## From traffic to an incident

1. **Observe the connection.** The monitor groups packets into flows. A flow describes a conversation between two endpoints over time. Long connections produce updates while they are still active, so the service can detect a change before a transfer ends.
2. **Recognise patterns.** Rules identify patterns such as a burst of connections to many ports. A local LightGBM model scores combinations of signals, including timing, volume and peer activity. Specialist detectors examine signals such as repeated check-ins and unusual DNS queries. An anomaly detector can flag unfamiliar behaviour for review.
3. **Give the analyst context.** Threat-X suppresses repeated alerts and links related activity involving the same host. The dashboard shows the suspected threat, its severity, the available evidence, and the capture conditions. Model-generated alerts include the features that influenced the score.
4. **Preserve the record.** Alerts are linked by hashes. A signed ledger records batches of alert hashes alongside references to the model and policy used. An investigator can later check whether an alert still matches the signed record. Deciding whether the activity was malicious remains an analyst’s judgment.

**An example investigation.** In the included scenario, a host first scans the network, then repeatedly contacts an external destination, and later shows signs of an unusual outbound transfer. The dashboard links these observations into one incident. An analyst can open the individual alerts, examine the evidence for each stage, and decide whether the host warrants investigation.

## What the sensor can see

| Activity | Evidence available at the gateway |
| --- | --- |
| Reconnaissance | One host contacting many destinations or ports over a short or extended period |
| Denial of service | Traffic from many sources converging on a victim, or sustained connections concentrated on one service |
| Command and control | Recurring contacts with an external destination, sometimes accompanied by unusual handshake metadata |
| DNS abuse | Repeated unusual domain lookups or long, changing subdomains under a common parent |
| Possible data exfiltration | Outbound volume that departs from a host’s baseline, interpreted alongside its flow behaviour |

The direction of the **monitoring link** and the direction of the **copied traffic** are separate. A one-way link can deliver a copy of both sides of a conversation. If the gateway copies only incoming packets, the monitor loses evidence of outbound transfers. Threat-X records the capture mode, limits confidence when visibility is reduced, and reports detectors that lack the inputs they need.

## Run a local evaluation

On Windows, start in the repository root with Python 3.11 or later and PowerShell. The bundled scenario generates labelled sample traffic locally. The script creates demo signing keys, runs detection, verifies the evidence, and starts the dashboard.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[ml,ledger,api,synth]"
powershell -ExecutionPolicy Bypass -File .\scripts\demo.ps1
```

Open the [local dashboard](http://127.0.0.1:8080). Start with an incident and follow it to a contributing alert. The alert log is written to `alerts/demo.jsonl` and the correlated incidents to `alerts/demo.incidents.jsonl`. The dashboard reads these files independently of the detector. Its read-only API exposes findings at `GET /api/alerts`, incidents at `GET /api/incidents`, and run health at `GET /api/health`.

## Measured performance and limits

| Evaluation | Observed result |
| --- | --- |
| Historical botnet traffic | The service found **23 of 29 labelled infected hosts** across 11 CTU-13 scenarios covering seven families. The classifier had been trained on synthetic traffic. |
| Ordinary browsing | One clean workstation produced **5 false alerts in 10 minutes**. Reducing that burden is an open deployment requirement. |
| Sustained detection | On a 16-logical-core machine, paced replay of benign traffic reached **5,992 packets/s (about 43 Mbps)** at a mean packet size of 895 bytes before replay lag grew. Live throughput depends on the traffic mix and hardware. |

## Technical reference

The service runs locally in Python. LightGBM and River support detection, FastAPI serves the dashboard and API, and the ledger uses SHA-256 and Ed25519 signatures. The trained model ships with the repository.

- [System architecture and capture modes](docs/ARCHITECTURE.md)
- [Monitoring boundaries and payload handling](docs/NO_RETURN_PATH.md)
- [Evidence ledger and verification](docs/LEDGER.md)
- [Evaluation methodology](docs/EVALUATION.md), [model card](docs/MODEL_CARD.md), and [known limitations](docs/LIMITATIONS.md)
