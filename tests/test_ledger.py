"""Evidence ledger: Merkle proofs, signing, proof-of-authority, verification."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from threatx.contracts.alert import Alert, DetectorRef, Entity, Evidence, Window
from threatx.contracts.enums import CaptureMode, Fidelity, Severity, ThreatClass
from threatx.ledger import ioc
from threatx.ledger.block import BlockBuilder, LedgerChain, block_hash, seal
from threatx.ledger.client import BatchIndex, LedgerClient
from threatx.ledger.keys import Genesis, NodeKey, verify_signature
from threatx.ledger.merkle import (
    hash_leaf,
    hash_node,
    merkle_proof,
    merkle_root,
    verify_proof,
)
from threatx.ledger.node import LedgerNode, new_cluster
from threatx.ledger.verify import verify_alert, verify_ledger
from threatx.sink.jsonl import AlertSink

DIGESTS = [f"{i:064x}" for i in range(1, 12)]


def make_alert(**kw) -> Alert:
    now = datetime.now(UTC)
    base = dict(
        alert_id=uuid4(),
        detected_at=now,
        observed_window=Window(start=now, end=now),
        capture_relative_ns=1,
        entity=Entity(type="host", value="10.4.19.32"),
        threat_class=ThreatClass.C2_BEACONING,
        severity=Severity.HIGH,
        severity_score=0.7,
        confidence=0.9,
        detector=DetectorRef(name="t", version="1", tier=0),
        feature_extractor_version="0.1.0",
        capture_mode=CaptureMode.BIDIRECTIONAL,
        ingest_fidelity=Fidelity.FULL_PACKET,
        detection_latency_ms=10,
        evidence=[Evidence(feature="iat_cv", value=0.06, baseline=0.9, contribution=1.0)],
    )
    base.update(kw)
    return Alert(**base)


# -- merkle -----------------------------------------------------------------


def test_root_is_deterministic_and_order_sensitive():
    assert merkle_root(DIGESTS) == merkle_root(DIGESTS)
    assert merkle_root(DIGESTS) != merkle_root(list(reversed(DIGESTS)))


def test_every_index_proves_inclusion():
    for size in (1, 2, 3, 4, 5, 8, 11):
        batch = DIGESTS[:size]
        root = merkle_root(batch)
        for i in range(size):
            assert verify_proof(merkle_proof(batch, i), root), f"size {size} index {i}"


def test_proof_fails_against_the_wrong_root():
    proof = merkle_proof(DIGESTS, 3)
    assert verify_proof(proof) is True
    assert verify_proof(proof, merkle_root(DIGESTS[:5])) is False


def test_tampering_with_a_sibling_breaks_the_proof():
    proof = merkle_proof(DIGESTS, 2)
    proof.siblings[0] = f"{99:064x}"
    assert verify_proof(proof, merkle_root(DIGESTS)) is False


def test_leaves_and_internal_nodes_are_domain_separated():
    """Without distinct prefixes an internal node can be passed off as a leaf,
    which forges a proof for data that was never in the tree."""
    left, right = hash_leaf(DIGESTS[0]), hash_leaf(DIGESTS[1])
    internal = hash_node(left, right)
    assert hash_leaf(internal.hex()) != internal


def test_out_of_range_index_is_an_error():
    with pytest.raises(IndexError):
        merkle_proof(DIGESTS, 99)


# -- keys and genesis -------------------------------------------------------


def test_signatures_verify_only_against_their_own_key():
    a, b = NodeKey.generate("a"), NodeKey.generate("b")
    sig = a.sign(b"block")
    assert verify_signature(a.public_key_hex(), b"block", sig)
    assert not verify_signature(b.public_key_hex(), b"block", sig)
    assert not verify_signature(a.public_key_hex(), b"other", sig)


def test_keys_round_trip_through_disk(tmp_path):
    key = NodeKey.generate("enclave-node-01")
    path = key.save(tmp_path / "n.key.json")
    loaded = NodeKey.load(path)
    assert loaded.public_key_hex() == key.public_key_hex()
    assert loaded.node_id == "enclave-node-01"


def test_genesis_rejects_an_impossible_quorum():
    with pytest.raises(ValueError, match="quorum"):
        Genesis("c", {"a": "00", "b": "11"}, quorum=3)


def test_proposer_rotates_and_every_node_agrees():
    g = Genesis("c", {"c-node": "00", "a-node": "11", "b-node": "22"}, quorum=2)
    proposers = [g.proposer_for(i) for i in range(6)]
    assert proposers == ["a-node", "b-node", "c-node"] * 2


def test_genesis_round_trips(tmp_path):
    g = Genesis("chain-x", {"a": "00", "b": "11"}, quorum=2)
    assert Genesis.read(g.write(tmp_path / "genesis.json")).to_dict() == g.to_dict()


# -- blocks -----------------------------------------------------------------


def test_block_hash_excludes_signatures():
    """Signatures cannot cover the value they sign, and every endorser has to
    reach the same hash independently."""
    block = seal(0, "c", "00" * 32, DIGESTS[:4], "node-a")
    before = block_hash(block)
    block.signatures.append(
        __import__("threatx.contracts.ledger", fromlist=["NodeSignature"]).NodeSignature(
            node="node-a", sig="ed25519:ab"
        )
    )
    assert block_hash(block) == before


def test_block_header_binds_model_and_policy():
    """Six months later, which model and which thresholds produced the verdict."""
    block = seal(
        0,
        "c",
        "00" * 32,
        DIGESTS[:2],
        "node-a",
        model_registry_root="5a" * 32,
        policy_hash="d0" * 32,
    )
    with_model = block_hash(block)
    block.model_registry_root = "ff" * 32
    assert block_hash(block) != with_model


def test_builder_seals_on_count_or_interval():
    b = BlockBuilder(max_alerts=3, interval_s=10)
    b.add("a" * 64, 0)
    assert not b.due(0)
    b.add("b" * 64, 1)
    b.add("c" * 64, 2)
    assert b.due(2)

    b2 = BlockBuilder(max_alerts=1000, interval_s=1)
    b2.add("a" * 64, 0)
    assert not b2.due(0)
    assert b2.due(2_000_000_000)


def test_chain_tracks_head_across_reopen(tmp_path):
    path = tmp_path / "chain.jsonl"
    chain = LedgerChain(path)
    block = seal(0, "c", chain.head, DIGESTS[:2], "node-a")
    chain.append(block)
    assert LedgerChain(path).height == 1
    assert LedgerChain(path).head == block_hash(block)


# -- consensus --------------------------------------------------------------


def test_quorum_of_authorities_commits_a_block(tmp_path):
    _g, _keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    block = cluster.round(DIGESTS[:5])
    assert block is not None
    assert len(block.signatures) == 3
    assert all(n.chain.height == 1 for n in cluster.nodes)


def test_chain_advances_over_many_rounds(tmp_path):
    _g, _keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    for i in range(12):
        assert cluster.round([f"{i:064x}"]) is not None
    assert cluster.height() == 12
    heads = {n.chain.head for n in cluster.nodes}
    assert len(heads) == 1, "nodes diverged"


def test_proposership_rotates_across_blocks(tmp_path):
    genesis, _keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    producers = []
    for i in range(6):
        block = cluster.round([f"{i:064x}"])
        producers.append(block.producer)
    assert len(set(producers)) == 3
    assert producers == [genesis.proposer_for(i) for i in range(6)]


def test_a_lone_node_cannot_commit_when_quorum_is_two(tmp_path):
    """The point of a multi-party chain: one operator cannot move history."""
    genesis, keys, _ = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    solo = LedgerNode(genesis, keys[0], tmp_path / "solo.jsonl")
    proposer_id = genesis.proposer_for(0)
    proposer = (
        solo
        if solo.node_id == proposer_id
        else LedgerNode(
            genesis, next(k for k in keys if k.node_id == proposer_id), tmp_path / "p.jsonl"
        )
    )
    proposal = proposer.propose(DIGESTS[:3])
    assert proposer.commit(proposal.block) is False


def test_peers_recompute_the_merkle_root_rather_than_trusting_it(tmp_path):
    """A peer that only checked the header would be rubber-stamping."""
    genesis, keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    proposer = cluster.node(genesis.proposer_for(0))
    proposal = proposer.propose(DIGESTS[:4])
    proposal.record_hashes = DIGESTS[4:8]  # digests no longer match the header

    peer = next(n for n in cluster.nodes if n.node_id != proposer.node_id)
    result = peer.endorse(proposal)
    assert not result.accepted
    assert "merkle root" in result.reason


def test_a_block_from_the_wrong_proposer_is_rejected(tmp_path):
    genesis, _keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    wrong = next(n for n in cluster.nodes if n.node_id != genesis.proposer_for(0))
    proposal = wrong.propose(DIGESTS[:2])
    peer = next(n for n in cluster.nodes if n.node_id not in (wrong.node_id,))
    assert "is not the proposer" in peer.endorse(proposal).reason


def test_a_block_that_does_not_follow_our_head_is_rejected(tmp_path):
    genesis, _keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    proposer = cluster.node(genesis.proposer_for(0))
    proposal = proposer.propose(DIGESTS[:2])
    proposal.block.prev_block_hash = "ff" * 32
    peer = next(n for n in cluster.nodes if n.node_id != proposer.node_id)
    assert "does not match our head" in peer.endorse(proposal).reason


def test_a_block_for_another_chain_is_rejected(tmp_path):
    genesis, _keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    proposer = cluster.node(genesis.proposer_for(0))
    proposal = proposer.propose(DIGESTS[:2])
    proposal.block.chain_id = "someone-elses-chain"
    peer = next(n for n in cluster.nodes if n.node_id != proposer.node_id)
    assert "wrong chain" in peer.endorse(proposal).reason


def test_a_forged_proposer_signature_is_rejected(tmp_path):
    genesis, _keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    proposer = cluster.node(genesis.proposer_for(0))
    proposal = proposer.propose(DIGESTS[:2])
    proposal.block.signatures[0].sig = "ed25519:" + "00" * 64
    peer = next(n for n in cluster.nodes if n.node_id != proposer.node_id)
    assert "invalid signature" in peer.endorse(proposal).reason


def test_a_node_outside_the_authority_set_cannot_join(tmp_path):
    genesis, _keys, _ = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    with pytest.raises(ValueError, match="not in the authority set"):
        LedgerNode(genesis, NodeKey.generate("intruder"), tmp_path / "x.jsonl")


# -- client -----------------------------------------------------------------


def test_client_anchors_alerts_without_blocking(tmp_path):
    _g, _k, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path / "chains")
    index = BatchIndex(tmp_path / "batches.jsonl")
    with (
        AlertSink(tmp_path / "alerts.jsonl") as sink,
        LedgerClient(cluster, index, max_alerts=5, interval_s=0.05) as client,
    ):
        for _ in range(23):
            client.submit(sink.write(make_alert()))
        client.flush()

    assert client.stats.submitted == 23
    assert client.stats.dropped == 0
    assert sum(len(v) for v in index.batches().values()) == 23


def test_a_full_queue_drops_and_counts_rather_than_stalling(tmp_path):
    """A monitor that stalls because its audit trail is busy has the priorities
    backwards."""
    _g, _k, cluster = new_cluster("c", ["n1"], tmp_path / "chains", quorum=1)
    client = LedgerClient(cluster, BatchIndex(tmp_path / "b.jsonl"), queue_size=4, background=False)
    alerts = [make_alert() for _ in range(50)]
    with AlertSink(tmp_path / "a.jsonl") as sink:
        accepted = sum(1 for a in alerts if client.submit(sink.write(a)))
    assert accepted == 4
    assert client.stats.dropped == 46


def test_batch_index_locates_an_alert(tmp_path):
    index = BatchIndex(tmp_path / "b.jsonl")
    index.append(0, DIGESTS[:4])
    index.append(1, DIGESTS[4:8])
    assert index.find(DIGESTS[5]) == (1, DIGESTS[4:8], 1)
    assert index.find("ff" * 32) is None


# -- indicator sharing ------------------------------------------------------


def test_commitments_match_across_sites_sharing_a_key():
    key = b"shared-site-key"
    assert ioc.commit(key, "ipv4", "185.203.116.44") == ioc.commit(key, "ipv4", "185.203.116.44")
    assert ioc.matches(key, ioc.commit(key, "ipv4", "1.2.3.4"), "ipv4", "1.2.3.4")


def test_a_commitment_reveals_nothing_without_the_key():
    a = ioc.commit(b"site-a-key", "ipv4", "185.203.116.44")
    b = ioc.commit(b"site-b-key", "ipv4", "185.203.116.44")
    assert a != b
    assert "185.203.116.44" not in a
    assert not ioc.matches(b"wrong-key", a, "ipv4", "185.203.116.44")


def test_unkeyed_commitments_are_refused():
    """An unkeyed hash of an address space this small is trivially enumerable."""
    with pytest.raises(ValueError, match="site key"):
        ioc.commit(b"", "ipv4", "1.2.3.4")


def test_published_indicators_carry_no_raw_values():
    entry = ioc.build(
        b"k",
        "site-01",
        "domain",
        "evil.example.com",
        ThreatClass.C2_BEACONING,
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        confidence=0.9,
    )
    assert "evil" not in entry.model_dump_json()
    assert entry.confidence_bucket == "high"
    assert entry.first_seen_hour.minute == 0


def test_corroboration_across_sites_raises_confidence_modestly():
    key = b"k"
    ledger = ioc.IoCLedger()
    now = datetime.now(UTC)
    for site in ("site-01", "site-02", "site-03"):
        ledger.publish(
            ioc.build(
                key,
                site,
                "ipv4",
                "185.203.116.44",
                ThreatClass.C2_BEACONING,
                first_seen=now,
                last_seen=now + timedelta(minutes=5),
                confidence=0.8,
            )
        )
    commitment = ioc.commit(key, "ipv4", "185.203.116.44")
    assert ledger.corroboration(commitment) == 3
    # Evidence, not proof: two sites running the same detector can be wrong
    # together, so the uplift is capped.
    assert 0 < ledger.confidence_uplift(commitment) <= 0.10


# -- verification -----------------------------------------------------------


def _committed(tmp_path, rounds=3, per_block=4):
    genesis, _keys, cluster = new_cluster("c", ["n1", "n2", "n3"], tmp_path)
    index = BatchIndex(tmp_path / "batches.jsonl")
    for r in range(rounds):
        batch = [f"{r:032x}{i:032x}" for i in range(per_block)]
        block = cluster.round(batch)
        index.append(block.index, batch)
    return genesis, cluster, index


def test_a_healthy_ledger_verifies(tmp_path):
    genesis, cluster, _index = _committed(tmp_path)
    report = verify_ledger(cluster.nodes[0].chain.path, genesis)
    assert report.ok
    assert report.blocks == 3
    assert report.alerts == 12


def test_editing_a_block_breaks_verification(tmp_path):
    genesis, cluster, _index = _committed(tmp_path)
    path = cluster.nodes[0].chain.path
    lines = path.read_text(encoding="utf-8").splitlines()
    block = json.loads(lines[1])
    block["alert_count"] = 999
    lines[1] = json.dumps(block)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = verify_ledger(path, genesis)
    assert not report.ok
    assert report.broken_at == 1


def test_stripping_signatures_below_quorum_breaks_verification(tmp_path):
    genesis, cluster, _index = _committed(tmp_path)
    path = cluster.nodes[0].chain.path
    lines = path.read_text(encoding="utf-8").splitlines()
    block = json.loads(lines[0])
    block["signatures"] = block["signatures"][:1]
    lines[0] = json.dumps(block)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = verify_ledger(path, genesis)
    assert not report.ok
    assert "quorum" in report.reason


def test_an_anchored_alert_proves_its_inclusion(tmp_path):
    genesis, cluster, index = _committed(tmp_path)
    target = index.batches()[1][2]
    report = verify_alert(target, cluster.nodes[0].chain.path, index.path, genesis)
    assert report.ok
    assert report.block_index == 1
    assert report.merkle_root == report.recomputed_root
    assert len(report.signers) == 3


def test_an_unanchored_alert_reports_that_it_was_never_anchored(tmp_path):
    genesis, cluster, index = _committed(tmp_path)
    report = verify_alert("ab" * 32, cluster.nodes[0].chain.path, index.path, genesis)
    assert not report.ok
    assert "never anchored" in report.reason


def test_swapping_a_digest_in_the_batch_breaks_inclusion(tmp_path):
    """The batch index cannot be edited to smuggle an alert into a sealed block."""
    genesis, cluster, index = _committed(tmp_path)
    batches = index.batches()
    batches[1][2] = "cc" * 32
    index.path.write_text(
        "\n".join(json.dumps({"index": i, "records": r}) for i, r in batches.items()) + "\n",
        encoding="utf-8",
    )
    report = verify_alert("cc" * 32, cluster.nodes[0].chain.path, index.path, genesis)
    assert not report.ok
    assert "Merkle root" in report.reason or "merkle" in report.reason.lower()


def test_two_runs_cannot_write_one_chain(tmp_path):
    """A chain is a single sequence and cannot have two authors.

    Two detection runs pointed at one ledger directory interleave their block
    heights, and the result fails verification -- which is the single claim the
    whole component exists to support. Observed on a ledger written by two
    overlapping runs: 348 discontinuities, heights reading 601, 594, 602, 595.
    Nothing warned at the time; it simply stopped verifying.
    """
    import os

    import pytest

    from threatx.ledger.node import LOCK_NAME, LedgerBusy, _claim, release_ledger

    ledger = tmp_path / "ledger"
    ledger.mkdir()

    _claim(ledger)
    assert (ledger / LOCK_NAME).exists()

    # A second run, while the first still holds it.
    (ledger / LOCK_NAME).write_text(f"{os.getpid()} holder", encoding="utf-8")
    with pytest.raises(LedgerBusy):
        _claim(ledger)

    release_ledger(ledger)
    assert not (ledger / LOCK_NAME).exists()


def test_a_lock_left_by_a_dead_run_does_not_block_the_next(tmp_path):
    """A run killed with Ctrl-C or the task manager leaves its lock behind. The
    next run must not be refused for ever because of it."""
    from threatx.ledger.node import LOCK_NAME, _claim, release_ledger

    ledger = tmp_path / "ledger"
    ledger.mkdir()
    # A pid that is not running.
    (ledger / LOCK_NAME).write_text("999999 a run that died", encoding="utf-8")

    _claim(ledger)  # must not raise
    assert (ledger / LOCK_NAME).exists()
    release_ledger(ledger)


def test_releasing_a_lock_never_held_is_harmless(tmp_path):
    from threatx.ledger.node import release_ledger

    release_ledger(tmp_path)  # must not raise
