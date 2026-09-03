"use strict";

const $ = (s) => document.querySelector(s);
const el = (t, cls, text) => {
  const n = document.createElement(t);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const fmt = (n) => (n === null || n === undefined ? "—" : Number(n).toLocaleString());

// Alerts and blocks carry UTC timestamps. Slicing the ISO string put UTC on
// screen, which is not the clock anyone in the room is reading -- an alert at
// 13:04 IST showed as 07:34 and looked like it came from a different run.
// Fixed to IST rather than the viewer's locale so a screenshot means the same
// thing to whoever it is later shown to; the column header carries the zone.
const DISPLAY_TZ = "Asia/Kolkata";
const clock = new Intl.DateTimeFormat("en-GB", {
  timeZone: DISPLAY_TZ,
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});
const shortTime = (iso) => {
  if (!iso) return "—";
  const at = new Date(iso);
  // A timestamp we cannot parse is shown as it arrived rather than as an error.
  if (Number.isNaN(at.getTime())) return String(iso).slice(11, 23);
  return `${clock.format(at)}.${String(at.getMilliseconds()).padStart(3, "0")}`;
};
const titleCase = (s) => String(s || "").replace(/_/g, " ");

// The tap's vantage, said in words that cannot be mistaken for a claim about
// what the system can transmit -- which is nothing, ever.
const VANTAGE = {
  bidirectional: "both directions",
  egress_only: "outbound only",
  ingress_only: "inbound only",
};
const vantage = (mode) => VANTAGE[mode] || titleCase(mode) || "unknown";

let summary = { by_class: {}, by_severity: {} };
let currentAlerts = [];

async function api(path) {
  const r = await fetch(path);
  if (!r.ok) throw new Error(`${path} -> ${r.status}`);
  return r.json();
}

/* -- tabs ---------------------------------------------------------------- */

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".screen").forEach((s) => s.classList.remove("active"));
    tab.classList.add("active");
    $("#" + tab.dataset.screen).classList.add("active");
    if (tab.dataset.screen === "alerts") loadAlerts();
    if (tab.dataset.screen === "entities") suggestEntities();
    if (tab.dataset.screen === "incidents") loadIncidents();
    if (tab.dataset.screen === "chain") loadChain();
    if (tab.dataset.screen === "health") loadHealth();
  });
});

/* -- live ---------------------------------------------------------------- */

const TILE_HELP = {
  Alerts: "Detections raised in this run. One host can raise several.",
  Critical:
    "Highest severity band. Reserved for a host showing more than one stage of a kill chain.",
  High: "Serious enough to act on, but a single behaviour rather than a sequence.",
  Incidents:
    "Alerts grouped by host and ordered along the kill chain. Multi-stage ones are the point: a host that only scanned is noise, a host that scanned and then called home is not.",
  "Tap vantage":
    "Which halves of a conversation the tap can see. Both directions means request and reply are visible. It says nothing about what this system can send: it cannot transmit at all, in any mode, which is what unidirectional means.",
  Suppressed:
    "Repeat detections folded into an existing alert instead of raising a new one. Without this a single flood would emit tens of thousands.",
  "p95 latency":
    "Time from the packets arriving to the alert existing, for the slowest one in twenty of the last few hundred alerts. A percentile barely moves when a few alerts arrive, so the latest one is shown beside it.",
  "Ledger height": "Blocks committed to the evidence chain. Each is Merkle-rooted and signed by three nodes.",
  Vetoed:
    "Model verdicts thrown out because the evidence could not support the class claimed -- an amplification attack over TCP, say. The classifier is allowed to be sensitive, not to contradict what a class means.",
};

function renderTiles(s) {
  const sev = s.by_severity || {};
  const st = s.stats || {};
  const ledger = st.ledger || {};
  const tiles = [
    ["Alerts", fmt(s.alerts), `${fmt(s.entities)} distinct entities`, ""],
    [
      "Critical",
      fmt(sev.critical || 0),
      sev.critical ? "highest severity band" : "none so far",
      sev.critical ? "critical" : "",
      true,
    ],
    ["High", fmt(sev.high || 0), "", "high", true],
    [
      "Incidents",
      fmt(s.incidents),
      `${fmt(s.multi_stage_incidents)} multi-stage`,
      s.multi_stage_incidents ? "high" : "",
    ],
    [
      "Tap vantage",
      vantage(s.capture_mode),
      s.degraded ? "degraded — half the conversation" : "sees both halves · sends nothing",
      "accent",
    ],
    ["Suppressed", fmt(st.alerts_suppressed), "folded into repeats", ""],
    [
      "p95 latency",
      (st.latency_p95_ms ?? "—") + " ms",
      st.latency_last_ms !== undefined && st.latency_last_ms !== null
        ? `latest ${fmt(st.latency_last_ms)} ms · over ${fmt(st.latency_samples)} alerts`
        : "detection to alert",
      "",
    ],
  ];
  // Requirement (d) wants the measured rate on screen at all times, and the
  // ledger height is what makes the chain visible without leaving this tab.
  if (ledger.height !== undefined) {
    tiles.push(["Ledger height", fmt(ledger.height), `${fmt(ledger.backlog)} pending`, ""]);
  }
  if (st.implausible_verdicts) {
    tiles.push(["Vetoed", fmt(st.implausible_verdicts), "", ""]);
  }
  const box = $("#tiles");
  box.replaceChildren();
  for (const [k, v, n, cls, chip] of tiles) {
    const t = el("div", "tile" + (cls ? " " + cls : ""));
    const key = el("div", "k");
    // Severity tiles wear their band as a chip rather than a plain label, so
    // the worst number on the screen is findable by colour alone.
    key.append(chip ? el("span", "chiplabel", k) : document.createTextNode(k));
    // Every number explains itself. A judge who does not know what a suppressed
    // alert is should be able to find out without asking the presenter, and the
    // presenter should not have to spend the slot defining terms.
    if (TILE_HELP[k]) {
      const info = el("span", "info", "i");
      info.title = TILE_HELP[k];
      info.setAttribute("aria-label", TILE_HELP[k]);
      info.tabIndex = 0;
      key.append(info);
    }
    const value = el("div", "v", String(v));
    if (String(v).length > 9) value.classList.add("long");
    t.append(key, value, el("div", "n", n));
    box.append(t);
  }
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

function barChart(target, counts, bySeverity = false) {
  const node = $(target);
  node.replaceChildren();
  let entries = Object.entries(counts || {});
  if (!entries.length) {
    node.append(el("div", "empty", "Nothing yet."));
    return;
  }
  // Severity reads in its own order, not by count: a reader looks for
  // CRITICAL first and should not have to hunt for it.
  entries = bySeverity
    ? SEVERITY_ORDER.filter((k) => k in counts).map((k) => [k, counts[k]])
    : entries.sort((a, b) => b[1] - a[1]);
  const max = Math.max(...entries.map((e) => e[1]), 1);
  entries.forEach(([name, count], i) => {
    const row = el("div", "bar");
    row.append(el("div", null, titleCase(name)));
    const track = el("div", "track");
    // Severity keeps its own palette. Class bars are ranked by volume so the
    // busiest reads loudest without borrowing a severity colour it has not
    // earned -- red in particular is critical's and nothing else's.
    const tint = bySeverity ? name : "rank" + Math.min(3, i + 1);
    const fill = el("div", "fill " + tint);
    fill.style.width = Math.max(2, (count / max) * 100) + "%";
    track.append(fill);
    row.append(track, el("div", "num", fmt(count)));
    node.append(row);
  });
}

function applySummary(s) {
  summary = s;
  renderTiles(s);
  barChart("#classChart", s.by_class);
  barChart("#sevChart", s.by_severity, true);
  $("#mode").textContent = vantage(s.capture_mode).toUpperCase();
  fillFilter("#fClass", s.by_class);
  fillFilter("#fSeverity", s.by_severity);
}

function fillFilter(sel, counts) {
  const node = $(sel);
  const keep = node.value;
  node.replaceChildren(el("option", null, "any"));
  node.firstChild.value = "";
  for (const name of Object.keys(counts || {}).sort()) {
    const o = el("option", null, titleCase(name));
    o.value = name;
    node.append(o);
  }
  node.value = keep;
}

/* -- alerts -------------------------------------------------------------- */

async function loadAlerts() {
  const q = new URLSearchParams();
  if ($("#fClass").value) q.set("threat_class", $("#fClass").value);
  if ($("#fSeverity").value) q.set("severity", $("#fSeverity").value);
  if ($("#fEntity").value.trim()) q.set("entity", $("#fEntity").value.trim());
  q.set("limit", "300");
  currentAlerts = await api("/api/alerts?" + q.toString());
  renderAlerts(currentAlerts);
}

function renderAlerts(rows) {
  const body = $("#alertTable tbody");
  body.replaceChildren();
  $("#alertCount").textContent = `${rows.length} shown`;
  if (!rows.length) {
    const tr = el("tr");
    const td = el("td", "empty", "No alerts match.");
    td.colSpan = 7;
    tr.append(td);
    body.append(tr);
    return;
  }
  for (const a of rows) {
    const sev = a.severity || "low";
    const tr = el("tr", `sev sev-${sev}`);
    const anchored = a.ledger_state === "committed";
    tr.append(
      el("td", "mono", shortTime(a.detected_at)),
      el("td", null, titleCase(a.threat_class)),
      cell(pill(sev)),
      el("td", "mono", (a.confidence ?? 0).toFixed(2)),
      el("td", "mono", (a.entity || {}).value || "—"),
      el("td", "mono", (a.detection_latency_ms ?? "—") + " ms"),
      cell(badge(anchored ? "committed" : "pending", anchored))
    );
    tr.addEventListener("click", () => {
      body.querySelectorAll("tr.on").forEach((n) => n.classList.remove("on"));
      tr.classList.add("on");
      showEvidence(a);
    });
    body.append(tr);
  }
}

function cell(child) {
  const td = el("td");
  td.append(child);
  return td;
}
function pill(sev) {
  return el("span", `badge ${sev}`, sev.toUpperCase());
}
// Ledger state is a status, never a control. "pending" or "committed" -- the
// enclave has no return path, so there is no allow/block to offer.
function badge(text, ok) {
  return el("span", "chip" + (ok ? " committed" : ""), text);
}

function showEvidence(a) {
  const card = $("#evidenceCard");
  card.hidden = false;
  $("#evTitle").textContent =
    `${titleCase(a.threat_class)} · ${(a.entity || {}).value} · confidence ${(a.confidence ?? 0).toFixed(2)}`;
  const box = $("#evidence");
  box.replaceChildren();

  const ev = a.evidence || [];
  if (!ev.length) box.append(el("div", "empty", "This alert carries no evidence features."));
  const max = Math.max(1e-9, ...ev.map((e) => Math.abs(e.contribution || 0)));
  for (const e of ev) {
    const wrap = el("div", "ev");
    const row = el("div", "row");
    row.append(
      el("span", "name", e.feature),
      el(
        "span",
        "mono",
        `${Number(e.value).toPrecision(4)}${e.unit ? " " + e.unit : ""}` +
          (e.baseline === null || e.baseline === undefined
            ? ""
            : ` vs ${Number(e.baseline).toPrecision(4)} baseline`)
      )
    );
    wrap.append(row);
    const bar = el("div", "evbar");
    const fill = el("span");
    const contribution = e.contribution || 0;
    const frac = Math.abs(contribution) / max;
    fill.style.width = Math.max(2, frac * 50) + "%";
    fill.style.left = contribution >= 0 ? "50%" : Math.max(0, 50 - frac * 50) + "%";
    if (contribution < 0) fill.classList.add("negative");
    bar.append(fill);
    wrap.append(bar);
    if (e.note) wrap.append(el("div", "note", e.note));
    box.append(wrap);
  }

  const meta = el("div", "kv");
  const prov = a.provenance || {};
  const pairs = [
    ["Detector", `${(a.detector || {}).name} (tier ${(a.detector || {}).tier})`],
    ["Capture mode", titleCase(a.capture_mode) + (a.degraded ? " — degraded" : "")],
    ["Ingest fidelity", titleCase(a.ingest_fidelity)],
    ["Calibration", a.confidence_calibration],
    ["Incident", a.incident_id || "—"],
    ["Record hash", prov.record_hash || "—"],
    ["Ledger status", prov.ledger_status || "—"],
  ];
  for (const [k, v] of pairs) {
    meta.append(el("div", "k", k), el("div", "mono", String(v)));
  }
  box.append(meta);

  const verify = el("button", null, "Verify against ledger");
  const result = el("div");
  verify.addEventListener("click", async () => {
    result.replaceChildren(el("div", "hint", "Verifying…"));
    try {
      const r = await api(`/api/alerts/${a.alert_id}/verify`);
      result.replaceChildren(renderVerify(r));
    } catch (err) {
      result.replaceChildren(el("div", "fail", String(err)));
    }
  });
  box.append(el("div", null, " "), verify, result);
}

// The report was dumped field by field, which meant a clean chain displayed a
// null "broken at" and an empty "reason" -- the two fields that only carry
// anything when verification fails. Blank rows under a button that just did the
// most important thing in the product read as a failure to do it. It states a
// verdict now, and only explains itself when there is something to explain.
function renderVerify(r) {
  const box = el("div", "verdict" + (r.ok ? " ok" : " fail"));

  const head = el("div", "verdict-head");
  head.append(
    el("span", "verdict-mark", r.ok ? "✓" : "✗"),
    el("span", null, r.ok ? "Chain verified" : "Chain broken")
  );
  box.append(head);

  if (r.ok) {
    // Recomputed, not looked up: that is the whole claim, so say it.
    const signers = r.min_signers ? `${fmt(r.min_signers)} signatures on every block` : null;
    box.append(
      el(
        "p",
        "verdict-line",
        [
          `${fmt(r.blocks)} blocks`,
          `${fmt(r.alerts_anchored)} alerts anchored`,
          signers,
          "no breaks",
        ]
          .filter(Boolean)
          .join(" · ")
      )
    );
    box.append(
      el("p", "verdict-note", "Every Merkle root recomputed and every link re-walked just now.")
    );
  } else {
    box.append(
      el(
        "p",
        "verdict-line",
        r.broken_at === null || r.broken_at === undefined
          ? r.reason || "verification failed"
          : `Failed at block ${r.broken_at}: ${r.reason || "no reason given"}`
      )
    );
    box.append(el("p", "verdict-note", `${fmt(r.blocks)} blocks read before the break.`));
  }

  const kv = el("div", "kv");
  kv.append(el("div", "k", "Head"), el("div", "val", r.head || "—"));
  box.append(kv);
  return box;
}

$("#fApply").addEventListener("click", loadAlerts);

/* -- incidents ----------------------------------------------------------- */

//: The end of a kill chain. Reaching one of these is what separates a host
//: worth waking someone for from a host that was merely noisy.
const TERMINAL_STAGES = new Set(["exfiltration", "impact"]);

function incidentCard(i) {
  const severity = i.severity || "low";
  const node = el("div", "incident" + (severity === "critical" ? " critical" : ""));
  const head = el("div", "row");
  head.append(pill(severity), el("span", "who", i.entity));
  node.append(head);

  // The trail reads left to right along the kill chain. The accent marks a
  // chain that reached its end -- data leaving, or damage done -- and not
  // merely the rightmost chip: a host that got as far as calling home is
  // serious, but red is the colour of the worst thing on the screen and it
  // has to keep meaning that.
  const trail = el("div", "trail");
  const stages = i.stages || [];
  stages.forEach((name, idx) => {
    if (idx) trail.append(el("span", "arrow", "→"));
    const terminal =
      TERMINAL_STAGES.has(String(name).toLowerCase()) &&
      idx === stages.length - 1 &&
      stages.length > 1;
    // A chain that reached its end is emphasised. It goes red only when the
    // incident is critical, because red is that band's colour and borrowing it
    // for a medium-severity chain would make the worst thing on the screen
    // harder to find, not easier.
    const cls = terminal ? (severity === "critical" ? " last critical" : " last") : "";
    trail.append(el("span", "stage" + cls, name));
  });
  node.append(trail);

  node.append(el("div", "summary", i.summary || ""));
  node.append(
    el("div", "meta", `${i.alerts} alerts · ${(i.tactics || []).join(", ")} · ${i.incident_id}`)
  );
  return node;
}

async function loadIncidents() {
  const list = await api("/api/incidents");
  const box = $("#incidentList");
  box.replaceChildren();
  if (!list.length) box.append(el("div", "empty", "No incidents correlated."));
  list.forEach((i) => box.append(incidentCard(i)));
}

async function refreshLiveIncidents() {
  try {
    const list = await api("/api/incidents?multi_stage=true");
    const box = $("#liveIncidents");
    box.replaceChildren();
    if (!list.length) {
      box.append(el("div", "empty", "None yet. Single-stage activity is on the Incidents tab."));
      return;
    }
    list.slice(0, 6).forEach((i) => box.append(incidentCard(i)));
  } catch (e) {
    /* the summary poll will retry */
  }
}

/* -- entities ------------------------------------------------------------ */

// The field used to carry a hardcoded example address from the synthetic demo
// capture. Pointed at a real corpus it names a host that does not exist, so the
// first thing anyone tried returned "nothing recorded" -- the tab inviting a
// question it could not answer. It offers the hosts actually in this run now.
async function suggestEntities() {
  const box = $("#entitySuggest");
  if (!box) return;
  try {
    const rows = await api("/api/alerts?limit=400");
    const counts = new Map();
    for (const a of rows) {
      const who = (a.entity || {}).value;
      if (who) counts.set(who, (counts.get(who) || 0) + 1);
    }
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
    box.replaceChildren();
    if (!top.length) {
      box.append(el("p", "hint", "No hosts have raised an alert yet."));
      return;
    }
    $("#entityInput").placeholder = top[0][0];
    box.append(el("div", "stage-head", "Busiest hosts in this run"));
    const row = el("div", "trail");
    for (const [who, count] of top) {
      const chip = el("button", "stage");
      chip.textContent = `${who}  ·  ${count}`;
      chip.addEventListener("click", () => {
        $("#entityInput").value = who;
        loadEntity();
      });
      row.append(chip);
    }
    box.append(row);
  } catch {
    box.replaceChildren();
  }
}

async function loadEntity() {
  const ip = $("#entityInput").value.trim();
  const box = $("#entityView");
  if (!ip) return;
  box.replaceChildren(el("div", "hint", "Loading…"));
  const v = await api("/api/entities/" + encodeURIComponent(ip));
  box.replaceChildren();
  if (!v.alert_count) {
    box.append(
      el("div", "empty", `No alerts recorded for ${ip} in this run. Try one of the hosts above.`)
    );
    return;
  }
  const kv = el("div", "kv");
  kv.append(
    el("div", "k", "Alerts"), el("div", "val", fmt(v.alert_count)),
    el("div", "k", "First seen"), el("div", "val", shortTime(v.first_seen)),
    el("div", "k", "Last seen"), el("div", "val", shortTime(v.last_seen))
  );
  box.append(kv);
  box.append(el("h2", null, "Classes"));
  const chart = el("div", "chart");
  chart.id = "entityChart";
  box.append(chart);
  barChart("#entityChart", v.classes);
  if (v.top_destinations && v.top_destinations.length) {
    box.append(el("h2", null, "Top destinations"));
    const dl = el("div", "chart");
    const peak = Math.max(...v.top_destinations.map(([, count]) => count), 1);
    for (const [dst, count] of v.top_destinations) {
      const row = el("div", "bar");
      const track = el("div", "track");
      const fill = el("div", "fill rank1");
      fill.style.width = Math.max(2, (count / peak) * 100) + "%";
      track.append(fill);
      row.append(el("div", "mono", dst), track, el("div", "num", fmt(count)));
      dl.append(row);
    }
    box.append(dl);
  }
  const incidents = v.incidents || [];
  if (incidents.length) {
    // Labelled, so the cards below read as this host's incidents rather than
    // as a list that started without saying what it was.
    box.append(el("h2", null, "Incidents"));
    incidents.forEach((i) => box.append(incidentCard(i)));
  }
}

$("#entityGo").addEventListener("click", loadEntity);
$("#entityInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") loadEntity();
});

/* -- chain of custody ---------------------------------------------------- */

async function loadChain() {
  const blocks = await api("/api/ledger/blocks");
  const body = $("#blockTable tbody");
  body.replaceChildren();
  if (!blocks.length) {
    const tr = el("tr");
    const td = el("td", "empty", "No ledger. Run detection with --ledger.");
    td.colSpan = 5;
    tr.append(td);
    body.append(tr);
    return;
  }
  for (const b of blocks) {
    const tr = el("tr");
    tr.append(
      el("td", "mono", String(b.index ?? "—")),
      el("td", "mono", String(b.merkle_root || "").slice(0, 24) + "…"),
      el("td", "mono", fmt((b.record_hashes || []).length || b.alert_count)),
      el("td", "mono", fmt(Object.keys(b.signatures || {}).length)),
      el("td", "mono", shortTime(b.created_at || (b.window || {}).end))
    );
    body.append(tr);
  }
}

$("#verifyChain").addEventListener("click", async () => {
  const box = $("#chainReport");
  box.replaceChildren(el("div", "hint", "Verifying every block, signature and Merkle root…"));
  try {
    box.replaceChildren(renderVerify(await api("/api/ledger/verify")));
  } catch (e) {
    box.replaceChildren(el("div", "fail", String(e)));
  }
});

/* -- health -------------------------------------------------------------- */

async function loadHealth() {
  const h = await api("/api/health");
  const anomaly = h.anomaly || {};

  // Sixteen rows in one flat column is a wall. Grouped, a reader can find the
  // part they came for: what the tap sees, what the pipeline is doing with it,
  // what the ledger holds, and how the anomaly tier is faring.
  const groups = [
    [
      "Capture",
      [
        ["Tap vantage", `${vantage(h.capture_mode)} (${h.capture_mode})`],
        ["Degraded", String(h.degraded)],
        ["Packets ingested", fmt(h.packets_in)],
        [
          "Packet rate",
          h.packets_per_s === null || h.packets_per_s === undefined
            ? "—"
            : `${fmt(h.packets_per_s)} pkt/s`,
        ],
        // Reported rather than swallowed: a throughput figure that hides a
        // discard rate is worse than a lower honest one.
        [
          "Dropped",
          h.drop_pct === null || h.drop_pct === undefined ? "—" : `${h.drop_pct} %`,
        ],
      ],
    ],
    [
      "Detection",
      [
        ["Alerts held", fmt(h.alerts)],
        ["Alerts suppressed", fmt(h.alerts_suppressed)],
        [
          "Latency p50 / p95 / p99",
          `${h.latency_p50_ms ?? "—"} / ${h.latency_p95_ms ?? "—"} / ${h.latency_p99_ms ?? "—"} ms`,
        ],
        ["Malformed alert lines", fmt(h.malformed_lines)],
      ],
    ],
    [
      "Evidence ledger",
      [
        ["Chain head", h.chain_head || "—"],
        // The chain's own lifetime count, which spans previous runs and so is
        // not the number of alerts this dashboard is holding.
        ["Record hashes in chain", fmt(h.alerts_anchored)],
      ],
    ],
    [
      "Anomaly tier",
      [
        ["Ready", String(anomaly.ready ?? "—")],
        ["Baseline population", fmt(anomaly.population)],
        ["Withheld over budget", fmt(anomaly.withheld_over_budget)],
        ["Drift events", fmt(anomaly.drift_events)],
      ],
    ],
    ["Dashboard", [["Connected clients", fmt(h.clients)]]],
  ];

  const box = $("#healthView");
  box.replaceChildren();
  for (const [title, rows] of groups) {
    box.append(el("div", "stage-head", title));
    const kv = el("div", "kv");
    for (const [k, v] of rows) kv.append(el("div", "k", k), el("div", "val", String(v)));
    box.append(kv);
  }

  const disabled = h.disabled_detectors || {};
  const list = el("div", "kv");
  if (!Object.keys(disabled).length) {
    // Nothing standing down is the good state, so it reads as a value rather
    // than as an absence under a bare heading.
    list.append(el("div", "k", "Standing down"), el("div", "val ok", "none — all detectors active"));
  } else {
    for (const [name, reason] of Object.entries(disabled)) {
      list.append(el("div", "k", titleCase(name)), el("div", "val", reason));
    }
  }
  $("#detectorsView").replaceChildren(list);
}

/* -- live stream --------------------------------------------------------- */

function connect() {
  const link = $("#link");
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws`);

  ws.onopen = () => {
    link.className = "hcard live";
    $("#linkState").textContent = "live";
  };
  ws.onclose = () => {
    link.className = "hcard down";
    $("#linkState").textContent = "reconnecting";
    setTimeout(connect, 2000);
  };
  ws.onmessage = (msg) => {
    let payload;
    try {
      payload = JSON.parse(msg.data);
    } catch {
      return;
    }
    const events = payload.type === "batch" ? payload.events : [payload];
    let touched = false;
    for (const ev of events) {
      if (ev.type === "summary") {
        applySummary(ev.data);
        touched = true;
      } else if (ev.type === "alert") {
        noteAlert(ev.data);
        noteTraffic(ev.data);
      }
    }
    if (touched) refreshLiveIncidents();
  };
}

/* -- live traffic --------------------------------------------------------- */

// The graph is drawn from packet rates the detector actually measured, sampled
// once a second. Nothing here is synthesised: if the run is not producing
// packets the line is flat at zero and the pill says idle, which is the honest
// thing to show rather than a decorative wave.
const TRAFFIC_POINTS = 60;

// A reload emptied the trace and left a stub in the corner for a full minute
// while the window refilled. These are real measurements, so keeping them
// across a reload is memory rather than invention -- but only briefly: a
// window reopened later must not draw a line out of an hour-old run.
const TRAFFIC_KEY = "threatx.rates";
const TRAFFIC_MAX_AGE_MS = 120000;

function restoreRates() {
  try {
    const raw = sessionStorage.getItem(TRAFFIC_KEY);
    if (!raw) return [];
    const saved = JSON.parse(raw);
    if (!saved || !Array.isArray(saved.rates)) return [];
    if (Date.now() - (saved.at || 0) > TRAFFIC_MAX_AGE_MS) return [];
    return saved.rates.filter((r) => typeof r === "number").slice(-TRAFFIC_POINTS);
  } catch {
    return []; // private window, or storage blocked
  }
}

function rememberRates() {
  try {
    sessionStorage.setItem(TRAFFIC_KEY, JSON.stringify({ at: Date.now(), rates }));
  } catch {
    /* nothing to do; the trace simply rebuilds next time */
  }
}

const rates = restoreRates();
let feedRows = [];
let lastPackets = null;
let packetsMovedAt = 0;

// The run republishes its counters about once a second and this polls about
// once a second, so two consecutive polls often read the same file and the
// count looks stuck when it is not. Streaming is judged over a few seconds
// rather than between two samples; a run that has genuinely stopped falls out
// of the window and the pill goes idle on its own.
const STREAM_GRACE_MS = 5000;

function drawTraffic() {
  const area = $("#trafficArea");
  const line = $("#trafficLine");
  if (!area || !line) return;
  if (!rates.length) {
    area.setAttribute("d", "");
    line.setAttribute("d", "");
    return;
  }
  const W = 976;
  const H = 110;
  const peak = Math.max(...rates, 1);
  const step = W / Math.max(1, TRAFFIC_POINTS - 1);
  // Newest sample on the right, history trailing off to the left. A part-filled
  // window starts at the right edge rather than being stretched to fit, so the
  // graph never implies more history than it has.
  const offset = W - (rates.length - 1) * step;
  const pts = rates.map((r, i) => {
    const x = Math.max(0, offset + i * step);
    const y = H - 6 - (r / peak) * (H - 16);
    return [Math.round(x * 10) / 10, Math.round(y * 10) / 10];
  });
  const path = pts.map(([x, y], i) => `${i ? "L" : "M"}${x},${y}`).join(" ");
  line.setAttribute("d", path);
  const firstX = pts[0][0];
  const lastX = pts[pts.length - 1][0];
  area.setAttribute("d", `${path} L${lastX},${H} L${firstX},${H} Z`);
}

function renderFeed() {
  const box = $("#feed");
  if (!box) return;
  box.replaceChildren();
  if (!feedRows.length) {
    box.append(el("div", "empty", "Waiting for the first detection."));
    return;
  }
  for (const a of feedRows) {
    const tuple = a.five_tuple || {};
    const row = el("div", "feedrow" + (a._fresh ? " fresh" : ""));
    const anchored = a.ledger_state === "committed";
    row.append(
      el("div", "t", shortTime(a.detected_at)),
      el("div", "ip", tuple.src_ip || (a.entity || {}).value || "—"),
      el("div", "ip", tuple.dst_ip || "enclave-collector"),
      el("div", "cls", titleCase(a.threat_class)),
      cell2(badge(anchored ? "committed" : "pending", anchored))
    );
    box.append(row);
    a._fresh = false;
  }
}

function cell2(child) {
  const d = el("div");
  d.append(child);
  return d;
}

function noteTraffic(alert) {
  alert._fresh = true;
  feedRows.unshift(alert);
  feedRows = feedRows.slice(0, 6);
  renderFeed();
}

async function pollTraffic() {
  try {
    const h = await api("/api/health");
    const pps = h.packets_per_s;
    if (h.packets_in !== null && h.packets_in !== undefined && h.packets_in !== lastPackets) {
      packetsMovedAt = Date.now();
      lastPackets = h.packets_in;
    }
    const moving = packetsMovedAt > 0 && Date.now() - packetsMovedAt < STREAM_GRACE_MS;

    if (pps !== null && pps !== undefined) {
      rates.push(Math.max(0, pps));
      while (rates.length > TRAFFIC_POINTS) rates.shift();
      rememberRates();
      $("#pps").textContent = pps >= 1000 ? (pps / 1000).toFixed(1) + "k" : fmt(Math.round(pps));
    } else {
      $("#pps").textContent = "—";
    }
    drawTraffic();

    const pill = $("#streamPill");
    const scan = $("#scan");
    if (moving) {
      pill.className = "pill";
      $("#streamState").textContent = "streaming";
      scan.hidden = false;
    } else {
      pill.className = "pill idle";
      $("#streamState").textContent = "idle";
      scan.hidden = true;
    }
  } catch {
    // A failed poll is not worth a visible error; the next one usually works.
  }
}

/* -- attack console ------------------------------------------------------- */

const STAGE_ORDER = ["reconnaissance", "command and control", "exfiltration", "impact"];
let families = [];
let chosen = null;
let launches = [];

function paramValue(p) {
  const node = document.querySelector(`[data-param="${p.name}"]`);
  if (!node) return p.default;
  if (p.kind === "int") return parseInt(node.value, 10);
  if (p.kind === "float") return parseFloat(node.value);
  return node.value;
}

function renderParams() {
  const box = $("#paramList");
  box.replaceChildren();
  $("#familyBlurb").textContent = chosen ? chosen.blurb : "Pick a behaviour on the left.";
  if (!chosen) {
    $("#runAttack").disabled = true;
    return;
  }
  for (const p of chosen.params) {
    const row = el("div", "param");
    const lab = el("label");
    lab.append(document.createTextNode(p.label));
    if (p.help) {
      const i = el("span", "info", "i");
      i.title = p.help;
      i.setAttribute("aria-label", p.help);
      i.tabIndex = 0;
      lab.append(i);
    }
    row.append(lab);

    let input;
    if (p.kind === "choice") {
      input = el("select");
      for (const c of p.choices) {
        const o = el("option", null, c);
        o.value = c;
        if (c === p.default) o.selected = true;
        input.append(o);
      }
    } else if (p.kind === "text") {
      input = el("input");
      input.type = "text";
      input.value = p.default;
      input.spellcheck = false;
    } else {
      input = el("input");
      input.type = "range";
      input.min = p.minimum;
      input.max = p.maximum;
      input.step = p.step || 1;
      input.value = p.default;
      const out = el("span", "pval", String(p.default));
      input.addEventListener("input", () => (out.textContent = input.value));
      row.append(input, out);
      input.dataset.param = p.name;
      box.append(row);
      continue;
    }
    input.dataset.param = p.name;
    row.append(input);
    box.append(row);
  }

  const dur = el("div", "param");
  const dlab = el("label");
  dlab.append(document.createTextNode("Duration (s)"));
  const di = el("span", "info", "i");
  di.title = "How long the behaviour runs for. Short is enough -- detectors need evidence, not patience.";
  di.tabIndex = 0;
  dlab.append(di);
  const dinput = el("input");
  dinput.type = "range";
  dinput.min = 5;
  dinput.max = 90;
  dinput.step = 5;
  dinput.value = 20;
  dinput.id = "durationInput";
  const dout = el("span", "pval", "20");
  dinput.addEventListener("input", () => (dout.textContent = dinput.value));
  dur.append(dlab, dinput, dout);
  box.append(dur);

  $("#runAttack").disabled = false;
}

function renderFamilies() {
  const box = $("#familyList");
  box.replaceChildren();
  const byStage = new Map();
  for (const f of families) {
    if (!byStage.has(f.stage)) byStage.set(f.stage, []);
    byStage.get(f.stage).push(f);
  }
  const stages = [...byStage.keys()].sort(
    (a, b) => STAGE_ORDER.indexOf(a) - STAGE_ORDER.indexOf(b)
  );
  for (const stage of stages) {
    box.append(el("div", "stage-head", titleCase(stage)));
    for (const f of byStage.get(stage)) {
      const b = el("button", "famcard" + (chosen && chosen.name === f.name ? " on" : ""));
      b.append(el("span", "famname", f.label), el("span", "famtac", f.tactic));
      b.addEventListener("click", () => {
        chosen = f;
        renderFamilies();
        renderParams();
      });
      box.append(b);
    }
  }
}

//: How long a launch waits before the console stops calling it pending.
//:
//: Ninety seconds was wrong: the flow has to close and the evidence has to
//: accumulate, and measured on a live run DGA took two minutes and slow HTTP
//: four. The console was calling those misses while they were still coming,
//: including on classes that had in fact fired four times. Six minutes, and the
//: wait is counted on screen so nothing looks stuck while it is working.
const LAUNCH_VERDICT_MS = 360000;

function renderLaunches() {
  const box = $("#launches");
  box.replaceChildren();
  if (!launches.length) {
    box.append(el("p", "hint", "Nothing launched yet."));
    return;
  }
  for (const l of launches) {
    const row = el("div", "launch");
    const head = el("div", "launch-head");
    head.append(el("strong", null, l.label), el("span", "hint", l.at));
    row.append(head);
    const state = el("div", "launch-state " + (l.caught ? "caught" : l.missed ? "missed" : "waiting"));
    if (l.caught) {
      state.textContent = `detected — ${l.caught}`;
    } else if (l.missed) {
      state.textContent = l.missReason;
    } else {
      const waited = Math.round((Date.now() - l.startedAt) / 1000);
      state.textContent = `waiting for the detector · ${waited}s`;
    }
    row.append(state);
    box.append(row);
  }
}

async function loadFamilies() {
  try {
    families = await api("/api/families");
    renderFamilies();
  } catch (e) {
    $("#familyList").replaceChildren(el("p", "hint", "Could not load families: " + e.message));
  }
}

async function settleLaunches() {
  const pending = launches.filter((l) => !l.caught && !l.missed);
  if (!pending.length) return;
  const due = pending.filter((l) => Date.now() - l.startedAt > LAUNCH_VERDICT_MS);
  if (!due.length) return;
  try {
    // One look at what actually landed, rather than trusting that every alert
    // reached us over the socket.
    const recent = await api("/api/alerts?limit=400");
    for (const l of due) {
      const sameClass = recent.filter((a) => a.threat_class === l.family);
      const hit = sameClass.find((a) => new Date(a.detected_at).getTime() >= l.startedAt - 5000);
      if (hit) {
        l.caught = `${titleCase(hit.threat_class)} on ${(hit.entity || {}).value || "?"}`;
        continue;
      }
      l.missed = true;
      // Which of the two it was is knowable, so say which. An earlier alert of
      // the same class means repeat suppression folded this one into it --
      // correct behaviour, and a different statement from a detector that
      // looked and found nothing.
      l.missReason = sameClass.length
        ? "folded into an earlier alert of this class — repeat suppression"
        : "not detected — the evidence did not reach a threshold";
    }
  } catch {
    for (const l of due) l.missed = true;
  }
  renderLaunches();
}

async function runAttack() {
  if (!chosen) return;
  const btn = $("#runAttack");
  btn.disabled = true;
  const params = {};
  for (const p of chosen.params) params[p.name] = paramValue(p);
  const durNode = $("#durationInput");
  const duration = durNode ? parseFloat(durNode.value) : 20;
  try {
    const res = await fetch("/api/inject", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ family: chosen.name, params, duration_s: duration }),
    });
    if (!res.ok) {
      const detail = await res.text();
      $("#runNote").textContent = "refused: " + detail;
    } else {
      const at = new Date();
      launches.unshift({
        family: chosen.name,
        label: `${chosen.label} · ${duration}s`,
        at: clock.format(at),
        startedAt: at.getTime(),
        caught: null,
        missed: false,
        missReason: "",
      });
      launches = launches.slice(0, 8);
      renderLaunches();
      $("#runNote").textContent =
        "queued. It has to be detected on its own merits — watch the Live tab.";
    }
  } catch (e) {
    $("#runNote").textContent = "could not reach the server: " + e.message;
  }
  btn.disabled = false;
}

// An alert whose class matches something launched recently is almost certainly
// the consequence of it. "Almost certainly" is the honest word: the background
// capture is real traffic and can raise the same class on its own.
function noteAlert(alert) {
  const cls = alert && alert.threat_class;
  if (!cls) return;
  for (const l of launches) {
    if (!l.caught && l.family === cls) {
      l.caught = `${titleCase(cls)} on ${(alert.entity || {}).value || "?"}`;
      renderLaunches();
      return;
    }
  }
}

/* -- first run ------------------------------------------------------------ */

const SEEN_KEY = "threatx.welcomed";

function showWelcome() {
  const box = $("#welcome");
  if (!box) return;
  let seen = false;
  try {
    seen = localStorage.getItem(SEEN_KEY) === "1";
  } catch {
    seen = false; // private window, or storage blocked
  }
  if (seen) return;
  box.hidden = false;
  const close = () => {
    box.hidden = true;
    try {
      localStorage.setItem(SEEN_KEY, "1");
    } catch {
      /* nothing to do; it reappears next time, which is harmless */
    }
  };
  $("#welcomeSkip").addEventListener("click", close);
  $("#welcomeGo").addEventListener("click", () => {
    close();
    document.querySelector('[data-screen="console"]').click();
  });
}

(async function boot() {
  try {
    applySummary(await api("/api/summary"));
    await refreshLiveIncidents();
    await loadFamilies();
  } catch (e) {
    console.error(e);
  }
  $("#runAttack").addEventListener("click", runAttack);
  renderFeed();
  pollTraffic();
  setInterval(pollTraffic, 1000);
  setInterval(settleLaunches, 5000);
  setInterval(() => {
    if (launches.some((l) => !l.caught && !l.missed)) renderLaunches();
  }, 1000);
  setInterval(() => {
    $("#clock").textContent = clock.format(new Date());
  }, 1000);
  $("#clock").textContent = clock.format(new Date());
  showWelcome();
  connect();
})();
