# Demo commands

Everything needed to start, stop and reset the demo. PowerShell, Windows.

**Every terminal must start with this. Nothing below works without it.**

```powershell
cd C:\Users\harsh\SIH-WINNER-26
```

---

## The main demo — two terminals

### Terminal 1 — the detector

Loops CTU-13 scenario 9 as a live feed, with the evidence ledger on and the
attack console enabled.

```powershell
./.venv/Scripts/python -m threatx.cli detect --pcap C:\Users\harsh\ctu13\CTU-13-Dataset\9\botnet-capture-20110817-bot.pcap --out alerts/demo.jsonl --incidents alerts/demo.incidents.jsonl --ledger --live --speed 45 --show 12
```

Wait until alerts start printing. That takes a few seconds.

`--show 12` prints the first 12 alerts so you can see it working. Use `--show 0`
for a silent run — but then the terminal stays blank by design, which looks
broken and is not.

### Terminal 2 — the dashboard

**Open a new tab and `cd` again first.** Then:

```powershell
./.venv/Scripts/python -m threatx.cli serve --alerts alerts/demo.jsonl --incidents alerts/demo.incidents.jsonl --ledger-dir ledger
```

Open **http://127.0.0.1:8080**

---

## Stopping

`Ctrl+C` in each terminal. Stop the dashboard first, then the detector — the
detector releases its ledger lock on the way out, and killing it rudely is what
leaves the stale lock behind.

If a terminal will not respond to `Ctrl+C`, close the tab and then clear the
lock (see Troubleshooting).

---

## Between runs

Alerts append. A second run on top of a first leaves both in the file and the
dashboard shows the mixture, which is confusing on stage.

```powershell
./.venv/Scripts/python -m threatx.cli demo-reset --yes
```

This clears alerts, incidents, the ledger and the run report. Captures are kept
by default, because regenerating one takes minutes and the scenario is
deterministic.

---

## The tamper demo (chain of custody)

The most convincing fifteen seconds in the presentation. Run it **after**
stopping a detection run, so the ledger is closed.

**1. Verify the chain is intact:**

```powershell
./.venv/Scripts/python -m threatx.cli verify --chain alerts/demo.jsonl --ledger ledger
```

**2. Tamper with one alert:**

```powershell
$f = "alerts\demo.jsonl"; $lines = Get-Content $f; $lines[0] = $lines[0] -replace '"severity_score":0\.', '"severity_score":9.'; Set-Content $f $lines -Encoding utf8
```

**3. Verify again — it now fails, and names the block:**

```powershell
./.venv/Scripts/python -m threatx.cli verify --chain alerts/demo.jsonl --ledger ledger
```

**4. Put it back:**

```powershell
./.venv/Scripts/python -m threatx.cli demo-reset --yes
```

---

## Short demo, no external dataset

If the CTU-13 drive is not attached, this runs the whole sequence — synthesise
traffic, detect, verify, serve — in one command.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```

---

## Useful extras

Show the enforced read-only and no-decryption policy (constraints a and b):

```powershell
./.venv/Scripts/python -m threatx.cli guards
```

The two-terminal data diode demo — enclave side:

```powershell
./.venv/Scripts/python -m threatx.cli diode-listen
```

Sender side, in another terminal, with 5% simulated tap loss:

```powershell
./.venv/Scripts/python -m diodesim.sender --pcap data/demo.pcap --drop-rate 0.05
```

Kill the enclave while the sender runs. The sender carries on regardless,
because nothing ever comes back.

Run the tests:

```powershell
./.venv/Scripts/python -m pytest -q
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `'./.venv/Scripts/python' is not recognized` | Wrong directory — you are in `C:\Users\harsh` | `cd C:\Users\harsh\SIH-WINNER-26` |
| Terminal 1 prints nothing at all | `--show 0` was used | Normal. Check `alerts/demo.run.json` for the real counts, or re-run with `--show 12` |
| "ledger is already being committed to by process N" | A previous run did not shut down cleanly | `Remove-Item ledger\.writer.lock` |
| Dashboard shows no alerts | Started before the detector wrote anything | Wait for Terminal 1 to print alerts, then reload the browser |
| `MemoryError`, or Windows apps failing to launch | Paging file exhausted | Confirm the paging file is enabled: `sysdm.cpl` → Advanced → Performance Settings → Advanced → Virtual memory. Must be system-managed, not None |
| Alerts from an old run mixed with new ones | Alert log appends | `./.venv/Scripts/python -m threatx.cli demo-reset --yes` |
| Port 8080 already in use | An old dashboard is still running | Add `--port 8081` to the serve command |

---

## How to check it is actually working

The detector writes three files beside each other. This is the fastest proof
that a silent terminal is still doing its job:

```powershell
Get-Content alerts\demo.run.json | Select-Object -First 12
```

`alerts_emitted` climbing means it is running.
