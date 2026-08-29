# diodesim — a simulated hardware data diode

The brief describes operators who mirror traffic into a monitoring enclave
"in one direction only", using "passive mirroring or hardware data diodes", and
requires that the analysis pipeline "cannot issue any action back across the
ingest path".

That is a property of the *deployment*, not of a function call. If replay and
detection lived in the same process, "unidirectional" would be an assertion in a
docstring. So the traffic source runs as its own OS process and talks to the
enclave over a socket it can only write to.

## What makes this a diode

* The sender's socket is **created and written to, never bound**.
* There is no `recv`, `recvfrom`, `accept` or `listen` anywhere in `sender.py`.
  `tests/test_no_return_path.py::test_diode_sender_cannot_receive` proves this by
  parsing the file's AST — not by trusting a reviewer to read carefully.
* The enclave's socket (`threatx/ingest/diode_listener.py`) is **bound and read,
  never connected or written**.
* Nothing acknowledges anything at any layer. UDP carries no delivery guarantee,
  and we add none on top.
* Loss is therefore real and one-way — exactly how a tap or diode behaves.

## Wire format

A 16-byte header precedes each mirrored frame:

```
 magic (2) | version (1) | linktype (1) | seq (4) | original capture ts_ns (8)
```

`seq` is what makes tap loss **measurable rather than assumed**: the enclave
computes the gap and reports it as `packets_dropped_source`. A monitoring system
that silently loses 20 % of the traffic and reports a clean run is worse than one
that admits the loss.

`ts_ns` carries the capture's own clock across the boundary, so inter-arrival
timing survives the hop — without it every beaconing and SPLT feature downstream
would be measuring the network between these two processes.

## Usage

```bash
python -m diodesim.sender --pcap data/demo.pcap --speed 1.0
```

| Flag | Effect |
|---|---|
| `--speed` | replay speed factor; gaps are reproduced, not collapsed |
| `--drop-rate` | simulated tap loss, 0..1 — for demonstrating honest degradation |
| `--reorder-rate` | simulated reordering |
| `--loop` | replay continuously, for a long-running demo |
| `--seed` | deterministic impairment, so a demo is reproducible |

## The demo beat

Start the enclave, start the sender, then kill the enclave. The sender does not
notice — there is no channel on which it could. Twenty seconds, and it settles
the read-only question more convincingly than any diagram.
