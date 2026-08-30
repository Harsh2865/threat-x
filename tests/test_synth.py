"""Labelled traffic generation and its ground truth."""

from __future__ import annotations

import pytest

from synth.attacks import ATTACKS
from synth.attacks.dns_abuse import dga_names
from synth.generate import Scenario, build, load_scenario, sweep, write
from synth.manifest import Manifest
from threatx.config import load_config
from threatx.contracts.enums import ThreatClass
from threatx.ingest.pcap import PcapReader, capture_sha256
from threatx.ingest.pcap_replay import PcapReplaySource
from threatx.pipeline import Pipeline


def small_scenario(**kw) -> Scenario:
    base = dict(
        name="unit",
        seed=7,
        duration_s=60.0,
        background={"enabled": ["ntp", "modbus"], "ntp_clients": 2, "modbus_pollers": 1},
        episodes=[
            {
                "family": "c2_beaconing",
                "start_s": 10,
                "end_s": 50,
                "params": {"src": "10.4.19.32", "period_s": 5, "jitter_pct": 0.1},
            }
        ],
    )
    base.update(kw)
    return Scenario.model_validate(base)


def test_shipped_scenarios_load():
    for name in ("demo", "benign_only", "eval_full"):
        spec = load_scenario(f"synth/scenarios/{name}.yaml")
        assert spec.duration_s > 0


def test_demo_scenario_covers_all_six_families():
    """The problem statement names six families; the demo has to show all six."""
    spec = load_scenario("synth/scenarios/demo.yaml")
    families = {e.family for e in spec.episodes}
    assert any(f.startswith("ddos_") for f in families)
    assert "c2_beaconing" in families
    assert {"dga_domain", "dns_tunneling"} <= families
    assert "encrypted_c2" in families
    assert any(f.startswith("recon_") for f in families)
    assert "data_exfiltration" in families


def test_demo_contains_a_multi_stage_incident():
    """One host doing recon, then C2, then exfiltration, in that order."""
    spec = load_scenario("synth/scenarios/demo.yaml")
    host = "10.4.19.32"
    staged = [e for e in spec.episodes if e.params.get("src") == host]
    assert len(staged) >= 3
    order = [e.family for e in sorted(staged, key=lambda e: e.start_s)]
    assert order[0].startswith("recon_")
    assert "c2_beaconing" in order
    assert order[-1] == "data_exfiltration"


def test_unknown_family_is_rejected():
    with pytest.raises(ValueError, match="unknown attack family"):
        small_scenario(
            episodes=[{"family": "mystery", "start_s": 1, "end_s": 2}]
        ).validate_families()


def test_episode_past_capture_end_is_rejected():
    with pytest.raises(ValueError, match="past the"):
        small_scenario(
            episodes=[{"family": "c2_beaconing", "start_s": 10, "end_s": 999}]
        ).validate_families()


def test_episode_ending_before_it_starts_is_rejected():
    with pytest.raises(ValueError, match="ends before it starts"):
        small_scenario(
            episodes=[{"family": "c2_beaconing", "start_s": 30, "end_s": 20}]
        ).validate_families()


def test_generation_is_deterministic(tmp_path):
    """Same seed, same bytes. An evaluation that cannot be reproduced is not one."""
    a, _ = write(small_scenario(), tmp_path / "a.pcap")
    b, _ = write(small_scenario(), tmp_path / "b.pcap")
    assert capture_sha256(a) == capture_sha256(b)


def test_different_seeds_produce_different_captures(tmp_path):
    a, _ = write(small_scenario(seed=1), tmp_path / "a.pcap")
    b, _ = write(small_scenario(seed=2), tmp_path / "b.pcap")
    assert capture_sha256(a) != capture_sha256(b)


def test_frames_are_time_ordered():
    frames, _ = build(small_scenario())
    stamps = [t for t, _ in frames]
    assert stamps == sorted(stamps)


def test_manifest_labels_attack_and_benign_correctly():
    _, manifest = build(small_scenario())
    family, ep_id, partial = manifest.label("10.4.19.32", "185.203.116.44", 8080, 20.0, 25.0)
    assert family is ThreatClass.C2_BEACONING
    assert ep_id == "ep_000"
    assert partial is False

    family, ep_id, _ = manifest.label("10.4.21.20", "8.8.8.8", 443, 20.0, 25.0)
    assert family is ThreatClass.BENIGN
    assert ep_id is None


def test_window_outside_the_episode_is_benign():
    _, manifest = build(small_scenario())
    family, _, _ = manifest.label("10.4.19.32", "185.203.116.44", 8080, 0.0, 5.0)
    assert family is ThreatClass.BENIGN


def test_boundary_windows_are_marked_partial():
    """A flow straddling an episode edge should not be scored as a clean miss."""
    _, manifest = build(small_scenario())
    _, _, partial = manifest.label("10.4.19.32", "185.203.116.44", 8080, 5.0, 15.0)
    assert partial is True


def test_manifest_round_trips(tmp_path):
    _, manifest = build(small_scenario())
    path = manifest.write(tmp_path / "m.json")
    assert Manifest.read(path) == manifest


def test_hard_negatives_are_recorded():
    """Naming what the benign set contains is what makes the evaluation credible."""
    _, manifest = build(small_scenario())
    assert manifest.hard_negatives
    assert any("modbus" in h for h in manifest.hard_negatives)


def test_benign_only_scenario_has_no_episodes():
    spec = load_scenario("synth/scenarios/benign_only.yaml")
    assert spec.episodes == []
    assert spec.duration_s == 3600


def test_every_attack_family_generates_traffic():
    """Each generator has to produce frames and a matching episode."""
    import random

    for name, fn in ATTACKS.items():
        frames, episode = fn(random.Random(3), "ep_x", 5.0, 35.0, {})
        assert frames, f"{name} produced no frames"
        assert episode.family.value == name
        assert episode.start_s == 5.0 and episode.end_s == 35.0
        stamps = [t for t, _ in frames]
        assert min(stamps) >= 0


def test_dga_families_are_distinct_and_reproducible():
    """Held-out-family evaluation needs families that genuinely differ."""
    import random

    a = dga_names("cryptolocker", 50, random.Random(1))
    b = dga_names("banjori", 50, random.Random(1))
    assert set(a).isdisjoint(b)
    assert a == dga_names("cryptolocker", 50, random.Random(1))


def test_dictionary_dga_defeats_entropy_on_purpose():
    """suppobox builds names from real words, so an entropy threshold misses it.

    Generating the weakness deliberately is what lets us measure it instead of
    claiming it does not exist.
    """
    import random

    words = dga_names("suppobox", 40, random.Random(5))
    arithmetic = dga_names("cryptolocker", 40, random.Random(5))
    vowels = "aeiou"

    def vowel_ratio(names):
        labels = [n.split(".")[0] for n in names]
        return sum(c in vowels for lb in labels for c in lb) / sum(len(lb) for lb in labels)

    assert vowel_ratio(words) > vowel_ratio(arithmetic)


def test_sweep_clones_one_scenario_per_value():
    spec = small_scenario()
    clones = sweep(spec, "c2_beaconing", "jitter_pct", [0.0, 0.2, 0.4])
    assert len(clones) == 3
    assert [c.episodes[0].params["jitter_pct"] for _, c in clones] == [0.0, 0.2, 0.4]
    assert spec.episodes[0].params["jitter_pct"] == 0.1, "sweep mutated the original"


def test_sweep_on_a_missing_family_is_an_error():
    with pytest.raises(ValueError, match="no ddos_syn_flood episode"):
        sweep(small_scenario(), "ddos_syn_flood", "pps", [100])


def test_generated_capture_replays_through_the_pipeline(tmp_path):
    """End to end: the synthesiser feeds the real ingest path."""
    pcap, manifest = write(small_scenario(), tmp_path / "s.pcap")
    with PcapReader(pcap) as reader:
        assert reader.linktype == 1

    cfg = load_config("config/threatx.yaml")
    src = PcapReplaySource(path=pcap, pace=False)
    with Pipeline(cfg, src, install_guards=False) as pipe:
        records = list(pipe.records())

    assert pipe.stats.ingest.parse_errors == 0
    assert pipe.stats.ingest.packets_parsed == manifest.packets
    assert records

    beacon_flows = [
        r for r in records if "10.4.19.32" in (r.key.ip_a, r.key.ip_b) and r.key.proto == 6
    ]
    assert beacon_flows, "beacon episode produced no flow records"


def test_single_packet_flow_is_labellable():
    """A scan probe is one packet, so its flow window has zero duration.

    Treating that as zero overlap silently left the whole recon family
    unlabelled, which is worse than a crash: training data that looks fine.
    """
    _, manifest = build(small_scenario())
    fam, ep, partial = manifest.label("10.4.19.32", "185.203.116.44", 8080, 20.0, 20.0)
    assert fam is ThreatClass.C2_BEACONING
    assert ep == "ep_000"
    assert partial is False

    fam, ep, _ = manifest.label("10.4.19.32", "185.203.116.44", 8080, 5.0, 5.0)
    assert fam is ThreatClass.BENIGN


def test_spoofed_flood_is_keyed_on_the_victim():
    """A spoofed flood has no attacker address, so the victim identifies it.

    Keying on a sentinel source matched nothing and left 269k flood records
    labelled benign.
    """
    import random

    from synth.attacks.ddos import syn_flood, udp_amplification

    _, ep = syn_flood(random.Random(1), "ep_f", 10.0, 20.0, {"dst": "10.4.20.80", "pps": 50})
    assert ep.src is None
    assert ep.dst == "10.4.20.80"

    _, amp = udp_amplification(random.Random(1), "ep_a", 30.0, 40.0, {"dst": "10.4.20.80"})
    assert amp.src is None

    m = Manifest(scenario="t", seed=1, duration_s=60, episodes=[ep, amp])
    fam, ep_id, _ = m.label("203.0.113.9", "10.4.20.80", 80, 12.0, 13.0)
    assert fam is ThreatClass.DDOS_SYN_FLOOD and ep_id == "ep_f"
    fam, _, _ = m.label("198.51.100.4", "10.4.20.80", 80, 12.0, 13.0)
    assert fam is ThreatClass.DDOS_SYN_FLOOD, "a different spoofed source must label the same"


def test_non_spoofed_flood_keeps_its_source():
    import random

    from synth.attacks.ddos import syn_flood

    _, ep = syn_flood(
        random.Random(1), "ep_f", 1.0, 5.0, {"spoofed": False, "src": "198.51.100.7", "pps": 20}
    )
    assert ep.src == "198.51.100.7"


def test_every_episode_yields_labelled_flow_records(tmp_path):
    """The invariant that matters: no episode may be silently unlabellable.

    Both labelling bugs produced traffic that replayed cleanly and scored as
    benign. Only an end-to-end count catches that.
    """
    scenario = Scenario.model_validate(
        {
            "name": "coverage",
            "seed": 11,
            "duration_s": 120.0,
            "background": {"enabled": ["ntp"], "ntp_clients": 1},
            "episodes": [
                {
                    "family": "ddos_syn_flood",
                    "start_s": 10,
                    "end_s": 30,
                    "params": {"dst": "10.4.20.80", "pps": 200},
                },
                {
                    "family": "ddos_udp_amplification",
                    "start_s": 35,
                    "end_s": 50,
                    "params": {"dst": "10.4.20.90", "pps": 150},
                },
                {
                    "family": "ddos_slow_http",
                    "start_s": 10,
                    "end_s": 110,
                    "params": {"dst": "10.4.20.81", "sockets": 20},
                },
                {
                    "family": "recon_vertical_scan",
                    "start_s": 15,
                    "end_s": 40,
                    "params": {"ports": 150, "rate": 40},
                },
                {
                    "family": "recon_horizontal_scan",
                    "start_s": 45,
                    "end_s": 70,
                    "params": {"hosts": 80, "rate": 40},
                },
                {"family": "recon_slow_scan", "start_s": 20, "end_s": 110, "params": {"rate": 0.5}},
                {"family": "c2_beaconing", "start_s": 20, "end_s": 100, "params": {"period_s": 10}},
                {"family": "encrypted_c2", "start_s": 25, "end_s": 105, "params": {"period_s": 15}},
                {"family": "dga_domain", "start_s": 30, "end_s": 80, "params": {"count": 60}},
                {"family": "dns_tunneling", "start_s": 40, "end_s": 100, "params": {"qps": 5}},
                {
                    "family": "data_exfiltration",
                    "start_s": 60,
                    "end_s": 110,
                    "params": {"total_mb": 8},
                },
            ],
        }
    )
    pcap, manifest = write(scenario, tmp_path / "coverage.pcap")

    cfg = load_config("config/threatx.yaml")
    src = PcapReplaySource(path=pcap, pace=False)
    seen: dict[str, int] = {}
    with Pipeline(cfg, src, install_guards=False) as pipe:
        for r in pipe.records():
            for s, d, dp in (
                (r.key.ip_a, r.key.ip_b, r.key.port_b),
                (r.key.ip_b, r.key.ip_a, r.key.port_a),
            ):
                _, ep_id, _ = manifest.label(s, d, dp, r.first_seen_ns / 1e9, r.last_seen_ns / 1e9)
                if ep_id:
                    seen[ep_id] = seen.get(ep_id, 0) + 1
                    break

    missing = [e.episode_id for e in manifest.episodes if e.episode_id not in seen]
    assert not missing, f"episodes generated traffic that cannot be labelled: {missing}"
    assert len(seen) == len(manifest.episodes)


def test_labels_survive_a_capture_that_does_not_start_at_zero(tmp_path):
    """Replay rebases to the first packet; the manifest counts from zero.

    When the two disagree, every label silently shifts. Here the background is a
    single NTP client whose first packet lands well after t=0, which is exactly
    the case that produced correct-looking but wrong labels.
    """
    scenario = Scenario.model_validate(
        {
            "name": "offset",
            "seed": 11,
            "duration_s": 120.0,
            "background": {"enabled": ["ntp"], "ntp_clients": 1},
            "episodes": [
                {
                    "family": "recon_vertical_scan",
                    "start_s": 60,
                    "end_s": 90,
                    "params": {"ports": 120, "rate": 40},
                }
            ],
        }
    )
    pcap, manifest = write(scenario, tmp_path / "offset.pcap")
    assert manifest.capture_offset_s > 0, "scenario did not exercise a non-zero offset"

    cfg = load_config("config/threatx.yaml")
    src = PcapReplaySource(path=pcap, pace=False)
    labelled = 0
    with Pipeline(cfg, src, install_guards=False) as pipe:
        for r in pipe.records():
            fam, ep, _ = manifest.label(
                r.key.ip_a, r.key.ip_b, r.key.port_b, r.first_seen_ns / 1e9, r.last_seen_ns / 1e9
            )
            if ep:
                labelled += 1
                assert fam is ThreatClass.RECON_VERTICAL_SCAN
    assert labelled >= 100, f"only {labelled} of ~120 probes labelled"


def test_scenario_time_conversion_is_explicit():
    _, manifest = build(small_scenario())
    manifest.capture_offset_s = 12.5
    assert manifest.scenario_time(0.0) == 12.5
    assert manifest.scenario_time(7.5) == 20.0
