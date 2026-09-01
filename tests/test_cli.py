"""Command-line behaviour that has to survive a demo going slightly wrong."""

from __future__ import annotations

import json
import sys

import pytest
from typer.testing import CliRunner

from threatx.cli import app

runner = CliRunner()


def _payload(output: str) -> dict:
    """The commands print one JSON object; Rich may wrap other text around it."""
    start = output.index("{")
    return json.loads(output[start : output.rindex("}") + 1])


def test_demo_reset_clears_the_state_a_stale_run_leaves_behind(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "alerts").mkdir()
    (tmp_path / "ledger").mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / "alerts" / "demo.jsonl").write_text("{}\n", encoding="utf-8")
    (tmp_path / "ledger" / "chain.jsonl").write_text("{}\n", encoding="utf-8")
    (tmp_path / "config" / "genesis.json").write_text("{}\n", encoding="utf-8")

    result = runner.invoke(app, ["demo-reset", "--yes"])

    assert result.exit_code == 0
    assert not (tmp_path / "ledger").exists()
    assert not (tmp_path / "config" / "genesis.json").exists()
    # Recreated empty, because the next run writes into it.
    assert (tmp_path / "alerts").is_dir()


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="POSIX unlinks an open file happily; only Windows locks it, and the "
    "demo runs on Windows",
)
def test_a_file_still_open_is_reported_rather_than_raised(tmp_path, monkeypatch):
    """On Windows a dashboard or detect run still holding the alert log makes
    the delete fail. Raising there prints a traceback minutes before a demo,
    which is the exact failure this command exists to prevent -- so it names
    what is locked, clears the rest, and exits non-zero.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "alerts").mkdir()
    (tmp_path / "ledger").mkdir()
    (tmp_path / "alerts" / "demo.jsonl").write_text("{}\n", encoding="utf-8")
    (tmp_path / "ledger" / "chain.jsonl").write_text("{}\n", encoding="utf-8")

    held = (tmp_path / "alerts" / "demo.jsonl").open("a")
    try:
        result = runner.invoke(app, ["demo-reset", "--yes"])
    finally:
        held.close()

    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Traceback" not in result.output
    assert result.exit_code == 1

    body = _payload(result.output)
    assert any("demo.jsonl" in entry for entry in body["locked"])
    assert "note" in body
    # Everything not locked still went, so a rerun has less to do.
    assert not (tmp_path / "ledger").exists()
