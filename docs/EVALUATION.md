# Evaluation

How the system is measured, what the numbers are, and where they stop meaning
anything.

## Splitting

Grouped and stratified by **host**. The group key is the host, not the episode —
an earlier version keyed on the episode and leaked 27 hosts across the split
boundary, which flattered every result.

A reservation pass runs first: for each class, one group is placed in each split
before the remainder is distributed. Without it, a rare class can land entirely
in one split and become either untrainable or unmeasurable. The largest group of
each class goes to training, because a class with fewer rows than
`min_data_in_leaf` can never form a leaf and is simply unlearnable.

Unavailable features are passed as `NaN`, never `0.0`. Zero is a value; absence
is not, and LightGBM handles the distinction natively.

**Time is not part of the split.** The manifest's leakage check reports zero
shared hosts and zero shared groups between train and test, but also
`train_test_time_overlap_s: 1257.9`. This is a real limitation and is stated
rather than corrected, because the synthesiser produces overlapping scenario
time by construction.

## Classifier metrics

Macro F1 0.9807, weighted F1 0.9916, max ECE 0.0094. Full per-class table in
`docs/MODEL_CARD.md`.

**These are worse than the pre-augmentation model's, and that is the point.**
Before training on degraded vantages the same figures were 0.9933, 0.9990 and
0.0007.
The test set now contains ingress-only and egress-only rows, where half of each
conversation is genuinely missing, and many of those rows are not classifiable
from what survives. `dga_domain` per-row recall falls hardest, 1.0000 to 0.6721,
because a DGA campaign seen from one side is often just a handful of queries.

Per-row F1 fell while the system got strictly better. Episode recall for
`dga_domain` is 1.00 in all three vantages, and every false positive at a
degraded vantage went to zero. An operator asks whether the campaign was caught,
not what fraction of its flows scored above a threshold — which is why
`eval/sweep.py` exists and why the headline number here is the less useful of
the two.

These still measure the synthesiser. Every row on both sides came from the same
generator, so the model has learned how this project writes attacks. Three
classes — `encrypted_c2` (10 test rows), `c2_beaconing` (24),
`data_exfiltration` (58) — have too little support for their scores to mean
anything.

## Episode-level detection

`eval/sweep.py` scores whole episodes rather than flows. The operational
question is whether the beacon was caught, and a per-flow figure can look
healthy while every individual attack is missed.

```bash
./.venv/Scripts/python -m eval.sweep modes --pcap data/demo_full.pcap
```

## What a one-way vantage costs

The brief is about unidirectional traffic, so this is the measurement that
matters most. The sweep runs one capture from all three vantages, **actually
dropping the packets each cannot see** rather than relabelling the same data.

An earlier version of this comparison set `capture.mode` and nothing else. That
only gates detectors and caps confidence — every packet was still present — so
it scored identical data three times and reported that degradation costs
nothing. The result below is from the corrected version.

On `data/demo_full.pcap`:

| Class | bidirectional | egress-only | ingress-only |
|---|---|---|---|
| c2_beaconing | 1.00 | 1.00 | **0.00** |
| data_exfiltration | 1.00 | 1.00 | **0.00** |
| encrypted_c2 | 1.00 | 1.00 | **0.00** |
| ddos_slow_http | 1.00 | **0.00** | 1.00 |
| ddos_udp_amplification | 1.00 | **0.00** | 1.00 |
| ddos_syn_flood | 1.00 | 1.00 | 1.00 |
| dga_domain | 1.00 | 1.00 | 1.00 |
| dns_tunneling | 1.00 | 1.00 | 1.00 |
| recon_horizontal_scan | 1.00 | 1.00 | 1.00 |
| recon_vertical_scan | 1.00 | 1.00 | 1.00 |
| **alerts raised** | 37 | 29 | 25 |
| **benign false positives** | **0** | **0** | **0** |
| packets not visible | 0 | 318,760 | 156,216 |

Those false-positive numbers were 0, 117 and 234 until the model was trained on
degraded vantages. Feature masking had always been correct -- an unavailable
feature reaches the model as NaN -- but the model had only ever been fitted on
bidirectional captures, so it had never seen one. LightGBM sends a missing value
down whichever default branch fitting happened to leave, and behind a one-way
tap that produced maximum confidence on no signal: 159 false `ddos_slow_http` at
0.95 and 75 false `dga_domain` at 1.00 under ingress-only, scoring at or above
the true detections and therefore unreachable by any threshold.

Extraction now runs each capture once per vantage, so missingness is something
the model has learned rather than something it improvises. Every false positive
in the table above went to zero and no class lost recall.

**What that zero counts.** The row counts alerts on hosts the manifest lists as
benign or as hard negatives. Counted more broadly -- any alert on a host that is
not an attacker -- there are 4 bidirectional, 4 egress-only and 5 ingress-only,
every one of them `anomaly_unclassified` on a background host the manifest names
neither way. That count is the same with a full vantage as with a degraded one,
so it is not something a one-way tap causes: it is the unsupervised tier doing
what it exists to do, within its hourly budget, on traffic no label was written
for. The named classes are at zero under both definitions.

The `detect.degraded_emit_threshold` floor of 0.70 predates that retrain and is
kept as defence in depth. It costs no recall here, but the augmented model is
what is doing the work.

The losses are the expected physics, which is the point of measuring rather than
asserting them. An egress-only tap cannot see inbound floods aimed at hosts
behind it. An ingress-only tap cannot see a client checking in or moving data
out. Nothing recovers a class the vantage genuinely cannot observe.

**Read the false-positive row with the recall rows.** It used to be the harder
half: a vantage seeing one side of a conversation did not merely miss things, it
invented beacons out of ordinary periodic traffic. Training on degraded rows
closed that. What no amount of training recovers is a class whose evidence is
simply not present at the vantage, which is what the zeros above are.

## Detection on the demo capture

`data/demo_full.pcap`, bidirectional, full fidelity:

- **37 alerts** across all twelve classes
- **282,093 suppressed** and reported, not hidden
- **1 multi-stage incident**, CRITICAL: `10.4.19.32` reconnaissance → command
  and control → exfiltration, 10 alerts, TA0043 → TA0011 → TA0010
- latency p50 116 ms, p95 4,960 ms

On a clean benign capture (`data/benign_600.pcap`, 600 seconds): **zero
alerts**, with the anomaly tier warm at 6,126 flows and correctly silent.

That zero was not free. Backup hosts had to be added to the training scenarios
as hard negatives first — before that, nightly backups were classified as
`data_exfiltration` at 0.99 confidence.

## Throughput

See the README table. Stated per stage, each rate beside the mean packet size it
assumed, with the sustained figure labelled as a lag knee rather than a drop
knee. Reproduce with:

```bash
./.venv/Scripts/python -m bench.bench --pcap data/benign_600.pcap --speeds 1,5,10,25,50,100 --ramp-seconds 12
```

## Ablations

`eval/evaluate.py` carries an `ablate` path that drops each feature group and
reports ΔF1. Given how close to ceiling every class sits on synthetic data, the
deltas are small and not currently informative. They would become meaningful on
a corpus the model has not effectively memorised.

## Cross-corpus: CTU-13

Every figure above measures our own synthesiser. These do not.

The model is trained purely on synthetic traffic and tested against CTU-13,
recorded at CVUT in 2011 -- fourteen years before any of this code existed.
Eleven of the thirteen scenarios have been run, covering seven botnet families.
Nothing about any of them was seen in training.

```bash
./.venv/Scripts/python -m eval.crosscorpus   --pcap  <ctu13>/CTU-13-Dataset/1/botnet-capture-20110810-neris.pcap   --binetflow <ctu13>/CTU-13-Dataset/1/capture20110810.binetflow
```

| Scenario | Family | On infected hosts | False positives | Flood victims | Hosts found | Of those observable |
|---|---|---|---|---|---|---|
| 1 | Neris | 266 | 2 | 0 | 1 / 1 | 1 / 1 |
| 2 | Neris | 77 | 0 | 0 | 1 / 1 | 1 / 1 |
| 3 | Rbot | 466 | 0 | 5 | 2 / 2 | 2 / 2 |
| 4 | Rbot-DoS | 4 | 0 | 20 | 1 / 1 | 1 / 1 |
| 5 | Virut | 5 | 0 | 0 | 1 / 1 | 1 / 1 |
| 6 | Donbot | 2 | 1 | 0 | 1 / 1 | 1 / 1 |
| 7 | Sogou | 1 | 0 | 0 | 1 / 1 | 1 / 1 |
| 8 | Murlo | 110 | 0 | 0 | 1 / 1 | 1 / 1 |
| 9 | Neris | 1,972 | 30 | 0 | 10 / 10 | 10 / 10 |
| 12 | NSIS.ay | 128 | 0 | 1 | **3 / 9** | 3 / 3 |
| 13 | Virut | 278 | 1 | 0 | 1 / 1 | 1 / 1 |
| | **total** | **3,309** | **34** | **26** | **23 / 29** | **23 / 23** |

**Two host-recall numbers, and both belong here.**

**23 of 29, 79%** counts every host CTU-13 labels as a botnet source. It is the
number to quote if you are quoting one.

**23 of 23** counts only hosts the capture contains enough of for a behavioural
detector to have said anything. The floor is ten flows, and the beacon detector
alone wants eight contacts before it forms an opinion.

The entire gap between them is scenario 12. Its nine labelled hosts are three
internal machines with 570 to 807 flows each -- all found -- and six external
addresses with four or five flows each, none found. NSIS.ay is a peer-to-peer
botnet, and those six are remote peers seen only as the far end of the local
bot's connections. Every unfound host across all eleven scenarios has five flows
or fewer; every host with more than sixty was found, including scenario 3's
`38.229.70.20` at sixty-three.

That split is a reframing and not a detection improvement. Nothing here finds
anything it did not find before. What changed is that a host the capture
contains four packets of is no longer scored as a detection failure, because
that measures the capture rather than the detector. A reader who disagrees has
the raw column to use instead.

### A resolver is not a DGA client

Scenario 9 produced 79 of the run's 83 false positives, and 75 of those 79 were
one address: `147.32.80.9`, the CVUT resolver. They were spread across three
detectors -- 49 from the DGA rule, 28 from the classifier, 2 from the anomaly
tier -- which is why no single threshold would have removed them.

Nothing was wrong with the evidence. A resolver forwards every client's lookups,
so on any link it serves it really does emit thousands of unique names under
hundreds of parents with poor n-gram scores. That is the DGA signature, observed
correctly, on the wrong host: the queries belong to the clients behind it.

The DNS tracker now records which hosts receive queries from several distinct
clients -- eight is the threshold -- and the DGA and tunnelling detectors return
nothing for those, counting what they skipped.

That alone made things worse in one respect: the classifier's false positives on
the resolver rose from 28 to 46, firing on the same features the rule had just
stopped trusting, and the scenario only fell to 49. A necessary condition that
binds one tier and not the other does not remove a verdict, it relocates it. The
same condition now sits in the plausibility gate, which is where conditions that
must hold across tiers belong. Scenario 9 fell from 79 false positives to 30 and
the corpus total from 83 to 34.

The regression across all eleven scenarios is unchanged on every other axis:
3,309 detections on infected hosts, 23 of 29 hosts, 23 of 23 observable, 26
flood victims. The same check was run before the change was believed, because a
previous false-positive fix had silently removed a real flood detection.

The blind spot this leaves is real and is recorded in `docs/LIMITATIONS.md`: an
infected client that resolves only through an internal server is invisible to
client-side DGA attribution, because the tap never sees its queries.

### Flood victims are counted apart

The DDoS classes are keyed on the host under attack rather than the host
attacking, which is the point of naming a victim. An alert on a host CTU-13
labels Normal is therefore what a correct flood detection looks like, and
scoring it the simple way charged 19 correct detections of the DoS in scenario 4
against the detector as false positives on its victim.

They are a separate column now. That is not a free pass: a flood alert on a host
nobody attacked is still wrong, and this metric cannot tell the difference. The
count is reported rather than folded into either side.

### What this does and does not establish

Scoring is per host. Our alerts name an entity and CTU-13 labels flows; aligning
them exactly would need each alert's five-tuple matched against a binetflow row
on time as well as address, and the two clocks come from different capture
points.

**Background hosts are unlabelled, not confirmed clean.** CTU-13 makes no claim
about them, so alerts there are reported and left unscored.

**The captures are bot-side.** They hold the infected host's traffic rather than
the whole network, so the millions of background flows in each binetflow are not
in them. A gateway vantage faces a harder problem than this measures.

**Two scenarios remain unrun**, 10 and 11, whose pcaps are 70 GB and 4 GB.

What it establishes is that a detector trained entirely on traffic we generated
ourselves finds real botnets it has never seen, across seven families, four
fifths of the time -- and that where it fails, it fails for a reason that can be
named.

## Against real benign traffic

A ten-minute capture of ordinary browsing from a single workstation, taken with
`scripts/capture.ps1`. No attacks in it. Every alert is therefore a false
positive by construction, which is what makes an unlabelled capture worth
having.

**5 alerts in ten minutes**, down from 31 before the work described below --
roughly 30 an hour against 186. Still more than a clean network should produce,
and the honest reading is that this is improved rather than solved.

| Class | Alerts |
|---|---|
| data_exfiltration | 2 |
| c2_beaconing | 1 |
| encrypted_c2 | 1 |
| recon_vertical_scan | 1 |

The zero on `benign_600.pcap` was measured against our own synthetic benign
traffic, which is far cleaner than a real workstation. The original 31 broke down
as a VPN concentrating every flow onto one endpoint reading as exfiltration, a
browser holding forty concurrent TLS connections reading as slow HTTP, push
notifications on fixed timers reading as beaconing, and servers sending RST to a
closed port reading as scan probes.

### What was wrong, and what fixed it

Two feature computations were simply incorrect, and neither could have shown up
on synthetic traffic. `pkts_per_s` divided by a window that could be a
microsecond, so two adjacent packets reported two million packets per second and
read as a vertical scan; the synthesiser never produced sub-millisecond flows.
JA3 rarity was `1 - seen/total`, which is a share rather than a rarity: on a
network carrying twenty fingerprints in ordinary use every one scored 0.95,
which put Cloudflare at 0.90 and fired `encrypted_c2`.

Fixing both moved 31 alerts to 30, and that near-zero result was the useful
finding. The alerts were coming from **tier 1**, and the model had never seen the
distribution -- the same failure as the one-way vantage problem, in a new place.

`threatx/detect/plausibility.py` is the answer. The rule tier already encodes
what each class physically *is*: amplification is UDP from a reflector port, a
scan has fan-out, exfiltration moves an unusual volume outward. The model was
never told any of that, because synthetic positives satisfied every precondition
implicitly. Each class now carries a necessary condition drawn from the same
physics, deliberately looser than the rule's own threshold -- the model may be
more sensitive than a rule, but not contradict what the class means. Failing it
vetoes the verdict rather than lowering its score, because no confidence is
appropriate for a claim the evidence cannot support. **16 verdicts vetoed.**

Two rules were also wrong for real traffic. Slow HTTP required many concurrent
long flows but not **concentration** -- a slowloris holds its connections against
one server while a browser holds just as many spread across a page, measured at
40 and 44 flows over 28 destinations. And the dedupe window was 60 s for every
class, so a ten-minute transfer reported itself six times; classes describing a
sustained activity now get a longer window.

### What it cost

Nothing measurable, and that was checked rather than assumed. On
`data/demo_full.pcap` all ten classes hold 1.00 recall at every vantage with
zero benign false positives. On CTU-13 the infected host is still found, 1 of 1,
with the same 2 false positives on curated-benign hosts.

The first version of the gate did break a detection. It required a minimum
packet count for a flood, and under an egress-only vantage a real flood is
visible only as single-packet flows, so `ddos_syn_flood` fell from 1.00 to 0.00.
The regression sweep caught it. The condition is now an ephemeral-port test
instead: every flood and scan false positive on real browsing arrived at a port
above 49152, which is a server answering something this host opened, while the
real flood targeted port 80.

CTU-13's `ddos_udp_amplification` count fell from 8 to 0 in the same change.
Those were misclassifications that happened to land on the infected host and so
counted as detections; Neris does not run amplification attacks. Removing them
lowers a number that looked good and is the correct outcome.

### Training on it made things worse, not better

The obvious next step -- fold the real capture in as benign hard negatives, the
same move that fixed the backup-host false positives -- was tried and reverted.

| | synthetic only | with real benign |
|---|---|---|
| macro F1 | 0.9807 | 0.8219 |
| `data_exfiltration` | P 0.88 / R 1.00 | **P 0.00 / R 0.00** |
| `dga_domain` recall | 0.7792 | **0.0032** |
| `benign` precision | 0.9429 | 0.7984 |

Two classes were destroyed outright. Real browsing occupies the same region of
feature space as our synthetic exfiltration and DGA -- a browser uploading to a
CDN is an asymmetric outbound transfer, and a page pulling from thirty domains is
a burst of unique lookups -- so told that both are benign, the model stopped
predicting those classes at all.

The finding is not about the retrain. It is that **our synthetic exfiltration and
DGA are not distinguishable from ordinary browsing**, and the synthetic metrics
never revealed that because there was no ordinary browsing in the data. Making
those two classes separable is a synthesiser problem before it is a model
problem, and it is not solved.

## Not done

**Fixing the real-traffic false positive rate.** 30 an hour would exhaust an
analyst. Nothing here is close to deployable on that number.

**The remaining two CTU-13 scenarios.** Eleven of the thirteen have been run
and are tabled above; scenarios 10 and 11 have not.

**FP per hour on a clean production hour.** The benign figure above is a
synthetic ten-minute capture, not a real network hour.
