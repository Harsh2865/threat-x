"""Config: one file, no magic numbers, and a typo is a hard error."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from threatx.config import Config, load_config


def test_shipped_config_loads():
    cfg = load_config("config/threatx.yaml")
    assert cfg.capture.mode.value == "bidirectional"
    assert cfg.flow.active_timeout_s == 5.0
    assert cfg.ledger.chain_id == "threat-x-testnet"


def test_unknown_key_is_rejected(tmp_path):
    """A silently ignored setting is worse than a crash: the demo would run
    with a threshold nobody set."""
    p = tmp_path / "bad.yaml"
    p.write_text("flow:\n  activetimeout_s: 5\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(p)


def test_malformed_cidr_is_rejected(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text('capture:\n  networks: ["10.0.0.0/99"]\n', encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(p)


def test_missing_file_yields_defaults():
    cfg = load_config("does/not/exist.yaml")
    assert cfg.capture.mode.value == "bidirectional"


def test_policy_hash_changes_when_a_threshold_changes():
    """The ledger stamps this into every block, so a silent threshold change
    must be detectable after the fact."""
    a = Config()
    b = Config()
    assert a.policy_hash() == b.policy_hash()
    b.fusion.severity.thresholds["critical"] = 0.9
    assert a.policy_hash() != b.policy_hash()


def test_severity_gate_defaults_forbid_critical_when_degraded():
    """The honesty rule from the capture-mode design, enforced in config."""
    cfg = Config()
    assert cfg.fusion.severity.critical_requires_not_degraded is True
    assert cfg.fusion.severity.critical_min_confidence == 0.70


def test_capture_networks_parse_to_networks():
    cfg = load_config("config/threatx.yaml")
    nets = cfg.capture_networks()
    assert str(nets[0]) == "10.0.0.0/8"
