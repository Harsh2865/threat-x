# Design system brief — Threat-X dashboard

*Input for design work. Every token, class and endpoint below is read from the
running code, not remembered. Where something is wrong today it says so.*

---

## 1. The product, and the one idea behind it

Threat-X watches network traffic that travels **one way only** — a passive tap
or a hardware data diode — and classifies cyber threats from that stream alone.
It cannot probe a host, complete a handshake, or block anything. Ever.

That is not a caveat. It is the thesis. The interface should make a viewer feel
the constraint rather than be told about it: this is a system that *only
watches*, and is unusually careful about what it claims as a result.

The tone that follows from it: **an instrument, not a security console.**
Measured, precise, quietly confident. Nothing alarmist, no fake urgency, no red
that does not mean something. Closer to an oscilloscope than to a SOC product
with a spinning globe.

## 2. Who sees it, and how

A hackathon panel, on a projector, from the back of a room, for eight minutes,
while someone talks over it. Mixed expertise — some know networking, some do
not, both must get something from every screen.

And one more, who matters more than they sound: **the judge who walks up to the
laptop between presentations, alone, with nobody to explain it.** If a screen
needs narration to make sense, it has failed that person.

Consequences for design:

- 14px is the floor for body text; 13px only for dense tabular data
- Contrast over subtlety — a projector eats mid-tones
- Nothing conveyed by hover alone; a room cannot hover
- Nothing conveyed by colour alone; carry it with a label or shape too

## 3. Voice and terminology

Every label is an opportunity to be precise. Some traps, learned the hard way:

| Word | Rule |
|---|---|
| **Bidirectional** | Describes what the *tap can see*, never what the system can send. On a page headed "unidirectional traffic monitor" this reads as a contradiction unless the surface makes the distinction explicit. |
| **Block / quarantine / isolate / respond** | Never appears, not even disabled. The system is physically incapable of it. |
| **Suppressed** | Repeat detections folded into an existing alert. Not "ignored", not "dropped". |
| **Vetoed** | A model verdict thrown out because the evidence could not support the class. Not an error — a safeguard. |
| **Stood down** | A detector that cannot work in the current capture mode and says so. This is honesty, and should read as strength. |

Numbers are always attributable. If a figure is on screen, a reader should be
able to find out what produced it without asking anyone.

## 4. Tokens

### Colour — already defined, keep these

```css
--bg: #0b0f14;            /* page */
--panel: #131a22;         /* card */
--panel-2: #1a232d;       /* raised within a card */
--panel-3: #212c38;       /* pressed / track */
--line: #26323f;          /* border */
--line-bright: #35455699; /* emphasis border */

--ink: #e8eef5;           /* primary text */
--ink-dim: #91a1b3;       /* secondary */
--ink-faint: #61717f;     /* tertiary, disabled */

--accent: #4c9aff;        /* interactive, focus, selection */
--accent-dim: #4c9aff22;  /* accent wash */

--sev-critical: #ff5c5c;
--sev-high:     #ff9f43;
--sev-medium:   #f2cc60;
--sev-low:      #6ec7a8;
--ok:  #6ec7a8;
--bad: #ff5c5c;

--mono: ui-monospace, "Cascadia Code", "SF Mono", Consolas, monospace;
```

Severity colours are load-bearing and consistent everywhere. Do not repurpose
them for decoration.

### Type — **needs designing; there is no scale today**

Currently in use, ad hoc: `9, 11, 12, 13, 14, 15, 21, 22, 27px`. No ratio, no
names, no tokens. This is the clearest gap in the system.

Wanted: a named scale with tokens, roughly six steps, projector-legible at the
bottom, with the large end reserved for the tile figures that carry a room.
Monospace with `font-variant-numeric: tabular-nums` for anything that changes in
place, so digits do not jitter.

### Spacing, radius, motion — **not tokenised today**

Spacing is hand-written per rule. Radii vary between 6, 7 and 12px with no
reason. There is no motion vocabulary at all, which is why new data appears
abruptly. All three want defining.

Motion has one hard requirement: **a value that updates must not distract from a
value that does not.** Numbers change constantly here; a heavy animation per
change would make the page unreadable. Something brief and small.

## 5. Component inventory

What exists, by its real class name, with the variants and states it needs.

| Component | Class | Variants today | States needed |
|---|---|---|---|
| Stat tile | `.tile` | neutral, `.critical`, `.high`, `.good` | **has no loading or empty state** |
| Info affordance | `.info` | one | hover, focus-visible; **currently `title=` only, invisible to a projector** |
| Card | `.card` | one | — |
| Tab | `.tab` | `.active` | hover, focus-visible; **no keyboard roving focus** |
| Bar row | `.chart .bar` + `.track` + `.fill` | severity-tinted | zero/empty |
| Alert row | table row | severity via badge | hover, selected, **new-arrival** |
| Severity badge | `.badge` | four severities | — |
| Incident | `.incident` | multi-stage vs single | expanded/collapsed |
| Stage chip | `.stage` | four kill-chain stages | — |
| Evidence row | `.ev` + `.evbar` | contribution bar | — |
| Family card | `.famcard` | `.on` | hover, focus, disabled |
| Parameter control | `.param` | range, select, text | disabled, invalid |
| Run button | `.run` | primary | hover, active, disabled, **in-flight** |
| Ghost button | `.ghost` | secondary | hover, focus |
| Launch record | `.launch` | `.waiting`, `.caught` | **needs a "not detected" state — currently waits for ever** |
| Status pill | `.pill`, `.chip`, `.dot` | live / connecting / reconnecting | — |
| Modal | `.modal` + `.modal-box` | one | — |
| Key-value list | `.kv` | one | — |
| Empty state | `.empty` | one | — |

**Missing entirely, and wanted:** sparkline or rate indicator, timeline, toast
or inline notice, skeleton loader, pagination, tooltip that survives a
projector.

## 6. Page templates

Seven panes, in nav order.

1. **Live** — 9 stat tiles, two bar charts, multi-stage incident list.
   *The weakest screen and the first one anyone sees.* Should answer at a
   glance: what is happening now, what is worst, where should I look.
2. **Attack console** — three columns: choose a behaviour (grouped by kill-chain
   stage), tune it, launch it, watch the result. The strongest interaction.
3. **Alerts** — filter bar plus table; a row opens its evidence.
4. **Incidents** — grouped by host, ordered along the kill chain, each with a
   plain-English summary sentence.
5. **Entities** — one host's whole story. **Opens as a bare input with no hint.**
6. **Chain of custody** — ledger blocks, and a verify button that recomputes the
   chain live and prints `ok: true, broken_at: null`.
7. **Pipeline health** — capture mode, latency, suppression, anomaly baseline,
   detectors stood down.

## 7. The data contract

**Never invent a field.** If a design needs something not here, derive it from
these or add the endpoint properly.

| Endpoint | Returns |
|---|---|
| `GET /api/summary` | `alerts, entities, incidents, multi_stage_incidents, by_class, by_severity, capture_mode, degraded, chain_head, malformed_lines, stats` |
| `GET /api/health` | `capture_mode, degraded, chain_head, alerts, clients, malformed_lines, latency_p50_ms, latency_p95_ms, latency_p99_ms, latency_last_ms, latency_samples, alerts_suppressed, disabled_detectors, anomaly` |
| `GET /api/alerts` | filters `threat_class, severity, entity, since, limit` |
| `GET /api/alerts/{id}` · `/verify` | one alert; its ledger inclusion proof |
| `GET /api/incidents` | `?multi_stage=true` |
| `GET /api/entities/{ip}` | one host |
| `GET /api/families` · `POST /api/inject` | launchable families; launch one |
| `GET /api/ledger/verify` · `/blocks` | recompute chain; list blocks |
| `WS /ws` | batched 10 Hz — `{type:"batch", events:[{type:"alert"\|"summary", data}]}` |

**Alert:** `alert_id, threat_class, severity, severity_score, confidence,
confidence_calibration, confidence_ceiling_applied, entity, five_tuple, flow_id,
detector, evidence, mitre_attack, detected_at, capture_relative_ns,
detection_latency_ms, repeat_count, incident_id, observed_window,
observed_directions, capture_mode, ingest_fidelity, vantage, degraded,
degraded_reason, baselines_state, model_bundle, feature_extractor_version,
schema_version, provenance`

**Incident:** `incident_id, entity, classes, stages, tactics, severity,
severity_score, multi_stage, alerts, first_seen, last_seen, summary`

`evidence` is per-feature contributions with a plain-English note on each. It is
the answer to *"why should I believe this?"* and is the most under-used asset in
the system.

## 8. What to fix, in value order

1. **Nothing conveys rate.** Every tile is a running total. A reader cannot tell
   whether the system is busy, and slow-climbing totals read as a frozen screen
   — this has been mistaken for a bug twice. Totals poll every second, so deltas
   are free.
2. **No time axis anywhere.** The whole story is *"this host did this, then
   this, then this"*, and nothing is placed in time. An incident timeline would
   carry the narrative better than any table here.
3. **Evidence is buried** behind a click on one tab.
4. **The Live tab underperforms** — tiles and two bar charts, as the first
   impression.
5. **Tile layout wraps badly**; "Capture mode" clips its own value at some
   widths. Needs a real grid.
6. **No loading or empty states** in several panes, so the first seconds of a
   demo look broken.
7. **No keyboard path** — no roving focus, no shortcuts, no focus-ring
   discipline.
8. **Entities opens empty** with no suggestion of what to type.

## 9. Hard constraints

1. **Never fabricate data.** Every number traces to an endpoint above. No
   placeholder series, no smoothed-in points, no example rows. The project's
   entire value is that its numbers are real.
2. **No external assets.** No CDN, no web fonts, no remote images. This presents
   an air-gapped enclave; a page that phones out contradicts its own argument.
   System fonts and inline SVG only.
3. **No build step, no framework, no dependencies.** Must run from a fresh clone
   with `threatx serve`. Plain `.html`, `.css`, `.js`.
4. **Never imply the system can act on the network.**
5. **Keep both latency figures.** `latency_p95_ms` is the statistic;
   `latency_last_ms` is the one that visibly moves. A percentile over hundreds
   of samples does not shift when three alerts arrive — dropping the second
   figure makes the screen look frozen again.
6. **Dark theme only.** It is presented in a dim room, and severity colours are
   tuned for this background.

## 10. Running it, to see real data

```bash
# terminal 1 — the dashboard
./.venv/Scripts/python -m threatx.cli serve --alerts alerts/demo.jsonl --ledger-dir ledger

# terminal 2 — real botnet traffic, looping
./.venv/Scripts/python -m threatx.cli detect \
  --pcap "C:/Users/harsh/ctu13/CTU-13-Dataset/9/botnet-capture-20110817-bot.pcap" \
  --out alerts/demo.jsonl --speed 25 --live --ledger
```

CTU-13 scenario 9 — a real Neris botnet capture recorded at CVUT in 2011.
Yields ~500 alerts across eight classes within a few minutes, with multi-stage
incidents, so every pane has real data in it. Then open the Attack console,
launch something, and watch it get caught.

Before calling it done:

- [ ] Every value on screen traces to an endpoint in §7
- [ ] No network request leaves the origin
- [ ] Legible at 1280×720 scaled to a projector
- [ ] Correct from a cold start with an empty alert log, and while data streams
- [ ] Keyboard-navigable, with a visible focus ring
- [ ] `pytest tests/test_api.py` passes
- [ ] Nothing implies the system can act on the network
