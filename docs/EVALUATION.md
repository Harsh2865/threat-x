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

Macro F1 0.9933, weighted F1 0.9990, max ECE 0.0007. Full per-class table in
`docs/MODEL_CARD.md`.

These measure the synthesiser. Every row on both sides came from the same
generator, so the model has learned how this project writes attacks. Three
classes — `encrypted_c2` (5 test rows), `c2_beaconing` (12),
`data_exfiltration` (29) — have too little support for their scores to mean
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
| **alerts raised** | 36 | 152 | 266 |
| **benign false positives** | **0** | **117** | **234** |
| packets not visible | 0 | 318,760 | 156,216 |

The losses are the expected physics, which is the point of measuring rather than
asserting them. An egress-only tap cannot see inbound floods aimed at hosts
behind it. An ingress-only tap cannot see a client checking in or moving data
out. Nothing recovers a class the vantage genuinely cannot observe.

**Read the false-positive row with the recall rows.** It is the harder half. A
vantage that sees one side of a conversation does not merely miss things — it
invents beacons out of ordinary periodic traffic. Confidence caps bound how sure
the system claims to be; they do nothing about alert volume, and suppression has
to carry that.

## Detection on the demo capture

`data/demo_full.pcap`, bidirectional, full fidelity:

- **36 alerts** across all twelve classes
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

## Not done

**Cross-corpus validation.** The plan calls for training on synthetic and
testing on CIC-IDS2017 or CTU-13, and reporting the drop. That has not been run:
the datasets are not present and this environment has no network access to fetch
them. Until it is, no claim about real-world performance is supported by
anything here. There will be a drop, and explaining it beats hiding it.

**FP per hour on a clean production hour.** The benign figure above is a
synthetic ten-minute capture, not a real network hour.
