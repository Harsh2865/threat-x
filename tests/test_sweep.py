from __future__ import annotations

from dataclasses import dataclass

from eval.sweep import (
    DETECTION_GRACE_S,
    EpisodeOutcome,
    RunScore,
    _matches,
    _VantageFilter,
    format_modes,
)
from threatx.contracts.enums import CaptureMode, ThreatClass


@dataclass
class FakeEntity:
    value: str


@dataclass
class FakeAlert:
    threat_class: ThreatClass
    entity: FakeEntity
    capture_relative_ns: int
    confidence: float = 0.9


@dataclass
class FakeEpisode:
    family: ThreatClass
    src: str | None
    dst: str | None


@dataclass
class FakeObs:
    src_ip: str
    dst_ip: str


class FakeSource:
    def __init__(self, observations):
        self._observations = observations
        self.stats = object()

    def observations(self):
        yield from self._observations


NETS = [__import__("ipaddress").ip_network("10.4.0.0/16")]


def test_egress_only_keeps_outbound_and_drops_the_rest():
    obs = [
        FakeObs("10.4.19.32", "8.8.8.8"),
        FakeObs("8.8.8.8", "10.4.19.32"),
        FakeObs("10.4.19.40", "1.1.1.1"),
    ]
    src = _VantageFilter(FakeSource(obs), CaptureMode.EGRESS_ONLY, NETS)
    kept = list(src.observations())
    assert [o.src_ip for o in kept] == ["10.4.19.32", "10.4.19.40"]
    assert src.filtered == 1


def test_ingress_only_keeps_inbound():
    obs = [FakeObs("10.4.19.32", "8.8.8.8"), FakeObs("8.8.8.8", "10.4.19.32")]
    src = _VantageFilter(FakeSource(obs), CaptureMode.INGRESS_ONLY, NETS)
    kept = list(src.observations())
    assert [o.dst_ip for o in kept] == ["10.4.19.32"]
    assert src.filtered == 1


def test_bidirectional_filters_nothing():
    obs = [FakeObs("10.4.19.32", "8.8.8.8"), FakeObs("8.8.8.8", "10.4.19.32")]
    src = _VantageFilter(FakeSource(obs), CaptureMode.BIDIRECTIONAL, NETS)
    assert len(list(src.observations())) == 2
    assert src.filtered == 0


def test_a_mode_that_removes_no_packets_would_be_measuring_nothing():
    """Setting capture.mode alone leaves every packet in place, so a comparison
    run that way scores the same data three times."""
    obs = [FakeObs("10.4.19.32", "8.8.8.8"), FakeObs("8.8.8.8", "10.4.19.32")]
    egress = _VantageFilter(FakeSource(obs), CaptureMode.EGRESS_ONLY, NETS)
    list(egress.observations())
    assert egress.filtered > 0, "a one-way vantage must actually lose packets"


def test_episode_matches_on_either_endpoint():
    """Floods name the victim, everything else names the actor."""
    flood = FakeEpisode(ThreatClass.DDOS_SYN_FLOOD, None, "10.4.20.80")
    alert = FakeAlert(ThreatClass.DDOS_SYN_FLOOD, FakeEntity("10.4.20.80"), 241 * 10**9)
    assert _matches(alert, flood, 240.0, 300.0 + DETECTION_GRACE_S)

    beacon = FakeEpisode(ThreatClass.C2_BEACONING, "10.4.19.32", "185.203.116.44")
    hit = FakeAlert(ThreatClass.C2_BEACONING, FakeEntity("10.4.19.32"), 20 * 10**9)
    assert _matches(hit, beacon, 20.0, 115.0 + DETECTION_GRACE_S)


def test_the_right_class_on_the_wrong_host_is_not_a_detection():
    beacon = FakeEpisode(ThreatClass.C2_BEACONING, "10.4.19.32", "185.203.116.44")
    other = FakeAlert(ThreatClass.C2_BEACONING, FakeEntity("10.4.19.42"), 30 * 10**9)
    assert not _matches(other, beacon, 20.0, 235.0)


def test_an_alert_outside_the_episode_window_is_not_a_detection():
    beacon = FakeEpisode(ThreatClass.C2_BEACONING, "10.4.19.32", None)
    late = FakeAlert(ThreatClass.C2_BEACONING, FakeEntity("10.4.19.32"), 9000 * 10**9)
    assert not _matches(late, beacon, 20.0, 235.0)


def test_mode_table_reports_false_positives_beside_recall():
    """Recall lost is half the cost; a one-way vantage also invents beacons."""
    runs = [
        RunScore(
            label="bidirectional",
            capture="x",
            capture_mode="bidirectional",
            episodes=[EpisodeOutcome("ep_001", "c2_beaconing", True, 2, 0.95)],
            benign_false_positives=0,
            alerts_total=6,
        ),
        RunScore(
            label="egress_only",
            capture="x",
            capture_mode="egress_only",
            episodes=[EpisodeOutcome("ep_001", "c2_beaconing", False, 0, 0.0)],
            benign_false_positives=42,
            alerts_total=48,
            packets_filtered=8818,
        ),
    ]
    text = format_modes(runs)
    assert "benign false positives" in text
    assert "42" in text
    assert "-1.00" in text


def test_a_host_the_capture_barely_contains_is_not_scored_as_a_miss():
    """Every unfound host across eleven CTU-13 scenarios had five flows or
    fewer, and every host with more than sixty was found. A behavioural
    detector needs observations -- the beacon detector alone wants eight
    contacts before it forms an opinion -- so counting a host seen four times
    as a detection failure measures the capture rather than the detector.
    """
    from eval.crosscorpus import MIN_OBSERVABLE_FLOWS, LabelSets

    labels = LabelSets()
    labels.botnet = {"10.0.0.1", "203.0.113.9"}
    labels.botnet_flows_by_host["10.0.0.1"] = 5_000
    labels.botnet_flows_by_host["203.0.113.9"] = 4

    assert labels.observable() == {"10.0.0.1"}
    assert MIN_OBSERVABLE_FLOWS > 4, "the floor has to exclude a four-flow host"


def test_the_raw_host_set_is_still_reported():
    """Both numbers ship. A reader who prefers the strict one must be able to
    find it without taking our framing on trust."""
    from eval.crosscorpus import LabelSets

    labels = LabelSets()
    labels.botnet = {"10.0.0.1", "203.0.113.9"}
    labels.botnet_flows_by_host["10.0.0.1"] = 5_000
    labels.botnet_flows_by_host["203.0.113.9"] = 4

    assert len(labels.botnet) == 2
    assert len(labels.observable()) == 1
