# Limitations

Stated by us, first, because a panel will find these anyway and the only thing
worse than a weakness is a weakness someone else points out.

## The evaluation measures a synthesiser

This is the big one and everything else is smaller.

Every row of training and test data came from `synth/`. The model has learned to
recognise how this project writes attacks. Macro F1 0.9807 is evidence that the
pipeline is wired correctly end to end — features reach the model, labels line
up, splits do not leak — and it is **not** evidence of real-world accuracy.

**Eleven of thirteen CTU-13 scenarios have been run**, across seven botnet
families: **23 infected hosts found of 29**, with 34 false positives on
curated-benign hosts against 3,309 detections. Details in `docs/EVALUATION.md`.

Host-level recall is 79% on the raw count and 23 of 23 counting only hosts the
capture contains enough of to judge. An earlier version of this file claimed
every host found on a smaller sample of the easy scenarios, and then explained
the NSIS.ay miss as a class-coverage gap. Both were wrong. The six missed hosts
are external peers of a peer-to-peer botnet, present as four or five flows each,
and there is no behaviour in four flows to detect. The strict number is the one
to quote; the second is a reframing, not an improvement.

Scenario 9 produces 30 of the 34 false positives. It is the largest capture, so
volume is part of it, but most of the count was one host: the CVUT resolver
147.32.80.9 alone accounted for 75 of the 79 it produced before this was fixed.

The captures are bot-side rather than gateway-side and scoring is per host
rather than per flow, so this is easier than a real deployment. Two scenarios
remain unrun, at 70 GB and 4 GB.

## DGA cannot be attributed through a resolver

A resolver carries every client's lookups, so from a client-side view it is the
most prolific DGA host on the link -- thousands of unique names under hundreds
of parents. The queries are real. They are simply not its own.

The DNS tracker now learns which hosts answer for several distinct clients and
excludes them from client-side attribution in both the rule tier and the
plausibility gate, which took scenario 9 from 79 false positives to 30 without
costing a detection anywhere in the eleven scenarios.

**What it does not do is find the infected client behind the resolver.** On
CTU-13 we still catch the bots because the capture also carries their own
traffic. On a network where every client resolves through an internal server and
the tap sees only the server's onward queries, the client attribution is gone
and no amount of packet analysis recovers it -- that deployment needs the
resolver's query logs, which are outside what a unidirectional tap can see.

The threshold is eight distinct clients. A resolver serving fewer than eight
hosts is still scored as a client, and an attacker who knows this could hide DGA
traffic behind one.

## The false positive rate on real traffic is improved, not solved

Five alerts in ten minutes of ordinary browsing containing no attacks -- around
30 an hour, down from 186. Better, and still more than a clean network should
produce.

The zero we report on `benign_600.pcap` is measured against our own synthetic
benign traffic, which is far cleaner than a real workstation. The real number is
the one that describes deployability, and it is in `docs/EVALUATION.md` along
with what was wrong and what fixed it: two incorrect feature computations, a
plausibility gate that vetoes model verdicts whose defining evidence is absent,
a concentration requirement on slow HTTP, and per-class dedupe windows.

None of that cost a detection. All ten classes hold 1.00 recall on the demo
capture at every vantage, and every CTU-13 scenario finds the same infected
hosts it found before. That was verified rather than assumed -- an earlier version
of the gate removed a real flood detection under an egress-only vantage, and the
regression sweep is what caught it.

Worse, the obvious fix does not work. Training on the real capture as benign
hard negatives destroyed `data_exfiltration` and `dga_domain` outright, because
real browsing occupies the same feature space as our synthetic versions of both.
That is a statement about the synthesiser, not about the retrain: those two
attack classes are not distinguishable from ordinary traffic, and the synthetic
metrics could never have shown it.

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
  which is not the same as being shown to work. The trained booster puts the
  whole plane at 3.86% of total gain, of which `out_degree` is 3.27% and
  `new_peer_frac` 0.40%; `clustering` was split on zero times.
- **Anything below the alert budget.** The anomaly tier caps itself per rolling
  hour. On the demo capture it withheld 324 candidates. Those are not examined;
  the count is reported so the omission is visible.

## Where the brief's protocol list is only partly covered

**QUIC is read, with two edges.** `threatx/features/plane_c/quic.py` strips the
header protection and AEAD from a client Initial using keys derived from the salt
published in RFC 9001 s5.2 -- which every router and passive tap on the path can
do, and which is why this is observation rather than the decryption constraint
(b) forbids. Nothing touches a 1-RTT packet, where the keys come from a handshake
we deliberately never complete. The edges: only QUIC v1 is handled, because v2
(RFC 9369) changes both the salt and the labels and guessing at them would
produce a confidently wrong fingerprint; and a ClientHello spanning more than one
Initial datagram is not reassembled across datagrams, so a client offering a
large post-quantum key share is seen as a QUIC flow with no fingerprint rather
than as one with a wrong fingerprint. Both are counted in
`QuicTracker.unsupported` rather than passed off as an absence of QUIC.

**No JA3S.** The brief asks for "JA3/JA3S or JA4"; this implements JA3, over both
TCP and QUIC. JA3S fingerprints the *ServerHello*, and the deployment this is
built for frequently cannot see one: under `egress_only` -- a tap that copies the
outbound side only -- the server's half of the handshake never crosses the
boundary at all. A feature present on one capture mode out of three is one the
model has to be taught to distrust, and the vantage work in `docs/EVALUATION.md`
is a long demonstration of what happens when it is not.

**No JA4, deliberately.** Not a gap in fingerprinting:
`ClientHello.sorted_fingerprint()` is an order-independent hash that survives the
extension shuffling JA3 does not, which is the problem JA4 exists to solve. It is
named for what it is rather than claimed as JA4, whose extended variants carry
their own licence terms. Nothing publishes a `ja4` indicator kind either -- a
kind the pipeline can never emit would invite a peer enclave to share
commitments this one could never corroborate.

**No NetFlow/IPFIX/sFlow collector.** The brief's background names exported flow
records among the things a monitoring enclave may be given. What exists here is
the *fidelity* they imply, not the transport: `Fidelity.FLOW_RECORD` models what
a flow-record feed leaves a detector holding, detectors declare a `min_fidelity`
and stand down rather than run on input that cannot support them, and the
capture-mode sweep measures what that costs. What is absent is the socket and the
template decoder. `IngestConfig.source` used to advertise `ipfix` and `sflow`
among its accepted values, which was worse than not having them -- a config
naming one loaded cleanly and then did nothing, because nothing reads the field
-- and is now constrained to the sources that exist.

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
  system degrades to rules by design, so an absent bundle looks like normal
  operation and only the health screen shows otherwise. The current bundle is
  committed for exactly this reason; the failure mode still applies to anyone
  who deletes or replaces it.
- **The compose topology runs, but not every service has been driven at once.**
  `setup`, `keys`, `diodesim` and `enclave` were brought up together and the
  one-way path carried traffic end to end; `dashboard` and `verify` have been
  built but not exercised in that arrangement.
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
