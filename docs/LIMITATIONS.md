# Limitations

Stated by us, first, because a panel will find these anyway and the only thing
worse than a weakness is a weakness someone else points out.

## The evaluation measures a synthesiser

This is the big one and everything else is smaller.

Every row of training and test data came from `synth/`. The model has learned to
recognise how this project writes attacks. Macro F1 0.9737 is evidence that the
pipeline is wired correctly end to end — features reach the model, labels line
up, splits do not leak — and it is **not** evidence of real-world accuracy.

**No cross-corpus validation has been run.** The plan calls for testing against
CIC-IDS2017 or CTU-13 and reporting the drop. The datasets are not present and
the build environment has no network access to fetch them. There will be a drop.
Until it is measured, nothing here supports a claim about real traffic.

## Three classes have no meaningful measurement

| Class | Test rows |
|---|---|
| `encrypted_c2` | 10 |
| `c2_beaconing` | 24 |
| `data_exfiltration` | 58 |

`encrypted_c2` also has only 16 training rows and is flagged as under-supported
in the bundle manifest. An F1 of 1.0000 on ten samples is noise. In practice the
specialist detectors carry these classes, not the Tier-1 model.

Two weak points among classes that *were* measured: `data_exfiltration`
precision at 0.8788, roughly one verdict in eight wrong, and `dga_domain` recall
at 0.6721. The second is the price of training on one-way vantages, where a DGA
campaign is often only a handful of visible queries. Episode-level recall for it
stays 1.00 at every vantage, so the campaign is still caught — but a third of
its individual flows are not.

## Train and test overlap in time

The leakage check reports zero shared hosts and zero shared groups, which is the
property that matters most. It also reports `train_test_time_overlap_s: 1258.8`.
The splits are grouped, not time-ordered. A model that has seen the same hour
from a different host has an advantage a deployed model would not.

## What the detectors are blind to

- **Encrypted DNS.** DoH and DoT remove the visibility the DGA and tunnelling
  detectors depend on entirely. Not degraded — blind.
- **Dictionary DGAs.** Entropy and n-gram features do not fire on generators
  that compose real words.
- **TLS fingerprint mimicry.** JA3 hashes a ClientHello. An implant that copies
  a browser's TLS stack copies its fingerprint and looks like a browser.
- **Beacon jitter above roughly 15%.** The spectral term stops discriminating.
  Measured: peak ratio 16.7 clean, 6.2 at 10% jitter, 2.9 at 20%, against 2.8
  for Poisson arrivals. It is weighted at 0.10 in the regularity score for that
  reason, and the test records the limit rather than hiding it.
- **Graph features under a spoofed flood.** The communication graph is keyed on
  host identity, and a spoofed flood invents a source address per packet. On
  `demo_full` that evicted 132,917 nodes against a 50,000 working set, pushing
  real hosts out. Raising the cap spends memory on addresses that never existed
  rather than fixing it. `stats()["node_evictions"]` reports the pressure.
- **Four of the eight graph features are inert on current captures.**
  `in_degree`, `degree_ratio` and `mutual_frac` are attributed to the flow
  initiator, which is almost never itself initiated to; `clustering` measures
  whether a host's peers talk to each other, which is an east-west property the
  client-to-server demo traffic does not contain. `bridging` then reduces to a
  rescaled `out_degree`. They measure real phenomena that this capture lacks —
  which is not the same as being shown to work.
- **Anything below the alert budget.** The anomaly tier caps itself per rolling
  hour. On the demo capture it withheld 324 candidates. Those are not examined;
  the count is reported so the omission is visible.

## What a one-way vantage costs

Measured, in `docs/EVALUATION.md`. Summary: `ingress_only` loses beaconing,
exfiltration and encrypted C2 outright; `egress_only` loses inbound floods.
Neither is recoverable — the packets are not there.

False positives at a degraded vantage used to be far worse than the recall loss
— 117 egress-only and 234 ingress-only against 0 bidirectional — because a model
trained only on complete conversations routes missing features down a default
branch it never learned. Training on one-way rows took all of those to zero.
What remains is the recall loss, which nothing recovers.

## Performance

- **Detection is ~9,900 packets/second** on benign traffic, and roughly two and
  a half times slower on attack-dense traffic, on a 16-core machine. The parse
  stage does 182,000. The
  gap is the honest cost of running detectors, and the low number is the one
  that describes the system.
- **"CPU" in the bench table is cores' worth of CPU time per wall-second, not a
  percentage.** Detection sits near 15 because LightGBM, river and NumPy thread
  internally. This will not divide evenly onto smaller hardware.
- **The sustained figure is a lag knee, not a drop knee.** A file source cannot
  drop packets when the pipeline falls behind — the reader waits. On a live tap
  the equivalent point is where the ring buffer starts dropping, and that has
  not been measured because there is no live tap here.
- **No sharding.** Single process.

## Operational

- **A missing model bundle is silent.** `load_bundle` returns `None` and the
  system degrades to rules by design. Bundles are gitignored, so a fresh clone
  runs on rules alone and looks like it is working. The health screen is the
  only place this shows.
- **The Docker image is untested.** `docker-compose.yml` validates, but the
  daemon was not running in the build environment, so the image has never been
  built and `make docker-demo` has never run.
- **The dashboard polls a file.** Up to one poll interval of latency, and it
  reads a completed or in-progress run rather than being pushed to by the
  engine. That is deliberate — a dashboard must not be able to stall the
  detector — but it means the dashboard is not a live view of engine internals.
- **Replay is not a live tap.** Everything measured here comes from pcap replay.
  Real capture brings NIC drops, clock skew and tap loss that this cannot model.

## Scope

The system detects and reports. It cannot block, quarantine, reset a connection,
or query a host. That is not a limitation to be fixed later — it is constraint
(a) of the brief, enforced by `EgressGuard`, and any feature that removed it
would break the system's central claim.

---

*Draft. This is the document most likely to be read adversarially, so the
framing and emphasis need your edit pass before it is final.*
