from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from eval.vantage import VantageFilter
from threatx.contracts.enums import CaptureMode

NETS = [ipaddress.ip_network("10.4.0.0/16")]


@dataclass
class Obs:
    src_ip: str
    dst_ip: str


class Source:
    def __init__(self, observations):
        self._observations = observations
        self.stats = object()

    def observations(self):
        yield from self._observations


PAIR = [Obs("10.4.19.32", "8.8.8.8"), Obs("8.8.8.8", "10.4.19.32")]


def test_egress_keeps_outbound_only():
    src = VantageFilter(Source(PAIR), CaptureMode.EGRESS_ONLY, NETS)
    assert [o.src_ip for o in src.observations()] == ["10.4.19.32"]
    assert src.filtered == 1


def test_ingress_keeps_inbound_only():
    src = VantageFilter(Source(PAIR), CaptureMode.INGRESS_ONLY, NETS)
    assert [o.dst_ip for o in src.observations()] == ["10.4.19.32"]
    assert src.filtered == 1


def test_bidirectional_keeps_everything():
    src = VantageFilter(Source(PAIR), CaptureMode.BIDIRECTIONAL, NETS)
    assert len(list(src.observations())) == 2
    assert src.filtered == 0


def test_extraction_marks_features_unavailable_on_a_one_way_vantage(tmp_path):
    """The regression guard for vantage augmentation.

    Filtering packets is only half of it. The availability mask keys on the mode
    the flow table stamps onto each record, which comes from the config -- so
    extracting with the filter but without the mode would drop the packets and
    still label every feature available, producing degraded rows containing no
    NaN at all. That silently returns the model to being trained on complete
    conversations only, which is what produced 234 confident false positives at
    a one-way vantage.
    """
    from eval.dataset import extract_rows
    from synth.manifest import Manifest
    from threatx.config import load_config
    from threatx.testing import pcapgen

    cfg = load_config("config/threatx.yaml")
    pcap = pcapgen.make_demo_capture(tmp_path / "vantage.pcap", seconds=20)
    manifest = Manifest(scenario="t", seed=1, duration_s=20.0)

    _rows, both, *_ = extract_rows(pcap, manifest, cfg, CaptureMode.BIDIRECTIONAL)
    _rows, one_way, *_ = extract_rows(pcap, manifest, cfg, CaptureMode.INGRESS_ONLY)
    assert both and one_way

    # Per row, not in total: a one-way vantage also produces fewer flow records,
    # so comparing absolute counts compares two different denominators.
    rate_both = sum(m.count(False) for m in both) / len(both)
    rate_one_way = sum(m.count(False) for m in one_way) / len(one_way)
    assert rate_one_way > rate_both, (
        f"a one-way vantage must mark more features unavailable per row "
        f"({rate_one_way:.2f} vs {rate_both:.2f}); if these are equal the mode "
        "never reached the flow table and the degraded rows carry no NaN"
    )


def test_extraction_does_not_mutate_the_caller_config():
    """The build loop reuses one config across three vantages."""
    import tempfile
    from pathlib import Path

    from eval.dataset import extract_rows
    from synth.manifest import Manifest
    from threatx.config import load_config
    from threatx.testing import pcapgen

    cfg = load_config("config/threatx.yaml")
    before = cfg.capture.mode
    with tempfile.TemporaryDirectory() as d:
        pcap = pcapgen.make_demo_capture(Path(d) / "v.pcap", seconds=5)
        extract_rows(
            pcap, Manifest(scenario="t", seed=1, duration_s=5.0), cfg, CaptureMode.EGRESS_ONLY
        )
    assert cfg.capture.mode is before
