# Threat-X — SIH 26145
# A judge must be able to run this project in one command. That is a
# deliverable, not hygiene.

PY := ./.venv/Scripts/python
PCAP := data/demo.pcap

.PHONY: setup test lint demo pcap replay detect ledger-demo diode guards schema bench serve sweep-modes sweep-jitter federate demo-full docker-demo docker-down clean

setup:
	python -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest tests/ -q

lint:
	$(PY) -m ruff check threatx diodesim tests
	$(PY) -m black --check threatx diodesim tests

pcap:
	$(PY) -m threatx.cli makepcap --out $(PCAP) --seconds 30

replay: pcap
	$(PY) -m threatx.cli replay --pcap $(PCAP) --show-records 10

# Phase 1 demo: replay at true capture speed, showing flow records stream out
# while the capture is still playing (brief constraint (c)).
demo: pcap
	$(PY) -m threatx.cli replay --pcap $(PCAP) --speed 5 --show-records 20

# The diode demo needs two terminals; this is the enclave half.
diode:
	$(PY) -m threatx.cli diode-listen

detect: pcap
	$(PY) -m threatx.cli detect --pcap $(PCAP) --out alerts/alerts.jsonl

# Detection anchored to a three-node signed ledger, then verified end to end.
ledger-demo: pcap
	$(PY) -m threatx.cli keygen
	$(PY) -m threatx.cli detect --pcap $(PCAP) --out alerts/alerts.jsonl --ledger
	$(PY) -m threatx.cli verify --chain alerts/alerts.jsonl --ledger ledger

# The whole story in one command, from a clean checkout: generate labelled
# traffic, detect over it with the ledger on, verify the chain, then serve the
# dashboard. This is what a judge should be able to run without reading a
# single line of documentation first.
# Everything the demo writes, removed. The demo path reuses whatever it finds,
# which is right for iterating and wrong on stage: a stale alert log or a
# half-written ledger from an earlier run is the demo-day failure that looks
# like a code bug. Run this first if anything looks off.
demo-reset:
	$(PY) -m threatx.cli demo-reset --yes

demo-full: demo-reset
	$(PY) -m threatx.cli synth --scenario synth/scenarios/demo.yaml --out data/demo_full.pcap
	$(PY) -m threatx.cli keygen
	$(PY) -m threatx.cli detect --pcap data/demo_full.pcap --out alerts/demo.jsonl --ledger --show 6
	$(PY) -m threatx.cli verify --chain alerts/demo.jsonl --ledger ledger
	$(PY) -m threatx.cli serve --alerts alerts/demo.jsonl --ledger-dir ledger

# The same thing in containers, on separated networks. `production` is an
# internal Docker network with no route out, so the enclave's one-way property
# is enforced by topology as well as by EgressGuard.
docker-demo:
	docker compose up --build

docker-down:
	docker compose down -v

# Two enclaves, two captures, one shared C2 destination. The second site's
# confidence rises because a peer independently committed the same indicator,
# and neither site publishes an address the other could read.
federate:
	$(PY) -m threatx.cli synth --scenario synth/scenarios/site_b.yaml --out data/site_b.pcap
	$(PY) -m threatx.cli detect --pcap data/site_b.pcap --out alerts/site_b.jsonl --show 0
	$(PY) -m threatx.cli federate --site-a alerts/demo.jsonl --site-b alerts/site_b.jsonl

guards:
	$(PY) -m threatx.cli guards

schema:
	$(PY) -m threatx.cli schema export

clean:
	rm -rf .pytest_cache .ruff_cache .mypy_cache
	find . -name __pycache__ -type d -exec rm -rf {} +

# Requirement (d): measured throughput and latency, stage by stage, on a
# capture long enough for the ramp to mean something.
bench:
	$(PY) -m bench.bench --pcap data/benign_600.pcap --speeds 1,5,10,25,50,100 --ramp-seconds 12

serve:
	$(PY) -m threatx.cli serve --alerts alerts/demo.jsonl

# The capture-mode comparison: one capture, three vantages, recall and false
# positives side by side.
sweep-modes:
	$(PY) -m eval.sweep modes --pcap data/demo_full.pcap

# Robustness curve: recall against beacon jitter.
sweep-jitter:
	$(PY) -m eval.sweep parameter --scenario synth/scenarios/demo.yaml \
	  --family c2_beaconing --param jitter --values 0.0,0.1,0.2,0.4,0.8
