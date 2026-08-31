# Demo script — 8 minutes

Beat sheet and the exact commands. Narration here is a skeleton, not a script to
read aloud — it needs rewriting in the presenter's own voice.

## Before the room

```bash
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1 -NoServe
```

Run this **before** presenting, not during. It generates the capture, keys,
alerts and ledger, and takes several minutes. Then start the dashboard alone:

```bash
./.venv/Scripts/python -m threatx.cli serve --alerts alerts/demo.jsonl --ledger-dir ledger
```

Checklist:

- [ ] `alerts/demo.jsonl` exists and the run reported 37 alerts
- [ ] `alerts/demo.incidents.jsonl` has one multi-stage incident
- [ ] Dashboard loads at `http://127.0.0.1:8080` with tiles populated
- [ ] `bench/results/` has a recent run for the throughput tile
- [ ] Second terminal open and ready for the diode and tamper beats
- [ ] Browser zoom set so 14px text is readable from the back of the room

## 0:00–0:45 — The constraint

Two-boundaries diagram.

> Passive monitoring on a one-way feed. We cannot probe a host, cannot complete
> a handshake, cannot block anything. Everything that follows is built on that,
> and it is enforced in the process, not promised in a slide.

```bash
./.venv/Scripts/python -m threatx.cli guards
```

## 0:45–1:30 — The diode is real

Two terminals: sender pushing, enclave receiving. Then kill the enclave.

> The sender does not notice. There is no acknowledgement to lose, because
> there is no return path to carry one.

## 1:30–3:00 — Live detection

Dashboard, Live and Alerts tabs.

> Twelve classes, each alert carrying severity, calibrated confidence and
> detection latency. Ten thousand alerts about one flood is not detection, so
> repeats fold: 37 alerts here, 282,093 repeats suppressed and counted rather
> than hidden.

Point at throughput: **184,000 packets/second parsing, 7,300 detecting, 5,861
sustained under paced load at 895-byte mean packets.** Say the packet size out
loud — it is what makes the megabit figure mean anything.

## 3:00–4:15 — Why the model says so

Open a `c2_beaconing` alert. SHAP bars, value against benign baseline.

> This is not a confidence score with a story attached afterwards. These are the
> features that moved the decision, taken from the model itself.

Then show a benign host it did **not** alert on. The negative is the more
persuasive half.

## 4:15–5:00 — The kill chain

Incidents tab.

> One CRITICAL incident, not ten alerts: 10.4.19.32 swept a subnet, scanned
> slowly enough to stay under a one-minute window, checked in on a fixed
> schedule, then moved data out — over 265 seconds. Reconnaissance to command
> and control to exfiltration, ordered by MITRE tactic. That ordering is what
> makes it outrank any of its parts.

## 5:00–5:45 — Chain of custody

Chain of custody tab. Verify an alert — green.

Then edit one byte of `alerts/demo.jsonl` in the second terminal and verify
again.

> Red, and it names which invariant broke. Every block also carries the model
> hash and the policy hash, so swapping the model afterwards and claiming these
> verdicts fails the same check.

## 5:45–6:30 — Honesty under constraint

```bash
./.venv/Scripts/python -m eval.sweep modes --pcap data/demo_full.pcap
```

Pre-run this; show the stored table rather than waiting on it.

> Same capture, three vantages, packets actually removed. Ingress-only loses
> beaconing, exfiltration and encrypted C2 outright. Egress-only loses inbound
> floods. Those classes are gone because the evidence is not at that vantage,
> and nothing recovers them.
>
> False positives stay at zero in all three. They did not used to: a model
> trained only on complete conversations was raising 117 and 234, at maximum
> confidence, because it had never seen a feature marked unavailable. We train
> on one-way traffic now.
>
> We are showing you the losses because a system that cannot tell you what it
> can no longer see is worse than one that sees less.

This is the beat that wins technical panels. Rehearse it most.

## 6:30–7:15 — Evaluation, honestly

> Macro F1 0.9737 — and that number measures our synthesiser, not your network.
> It used to be 0.9933, and it went down on purpose: we added one-way vantage
> data to training, which is harder and which took degraded-mode false positives
> from 351 to zero. Three classes have fewer than sixty test rows, so their
> scores mean nothing. We have not run cross-corpus validation. There will be a
> drop when we do.

## 7:15–8:00 — Limits and next steps

Dictionary DGAs, TLS fingerprint mimicry, encrypted DNS, jitter above ~15%, the
sim-to-real gap. Then federation and sharding as future work.

## If something breaks

- **Dashboard blank** — check the server terminal; it reads `alerts/demo.jsonl`
  and needs the run to have completed.
- **No alerts** — confirm `alerts/demo.jsonl` is non-empty; re-run `detect`.
- **Tiles show `—`** — `alerts/demo.run.json` is missing; that file is written
  by `detect` at the end of a run.
- **Model tier silent** — no bundle in `models/`. Bundles are gitignored, so a
  fresh clone needs `threatx train` first. The health screen shows this.
- **Everything is broken** — the recorded walkthrough is the fallback. Demo-day
  networking and laptop failures are the most common way a good project scores
  badly.

---

*Draft. The narration is placeholder — it needs rewriting in your own voice
before it is presented, and the recorded fallback still needs to be made.*
