"""A manual scan reports a pending result, and a damaged cache file breaks nothing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hook_runner import load_script, run


@pytest.mark.parametrize(
    ("action", "icon", "code"),
    [
        ("block", "BLOCK", 2),
        ("ask", "ASK", 1),
        ("allow", "ALLOW", 0),
        ("pending", "PENDING", 3),
    ],
)
def test_manual_scan_reports_every_action(action: str, icon: str, code: int) -> None:
    vss = load_script()
    line, exit_code = vss.manual_report(
        {"action": action, "skill": "pdf", "verdict": action}
    )
    assert icon in line and "pdf" in line
    assert exit_code == code


def test_session_start_survives_a_damaged_cache(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".claude" / "skills").mkdir(parents=True)
    state = tmp_path / "state"
    state.mkdir()
    (state / "verdicts.json").write_text("{not json")

    proc = run("--session-start", {"hook_event_name": "SessionStart"}, state, home)

    assert proc.returncode == 0, proc.stderr
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "alerts",
    [
        {"x": {"skill": "pdf", "verdict": "clean"}},  # no action
        {"x": {"skill": "pdf", "verdict": "clean", "action": "run"}},
        {"x": "pdf is clean", "summary": {"summary": "1 skill checked"}},
        [{"skill": "pdf", "verdict": "clean", "action": "allow"}],
    ],
    ids=["no-action", "unknown-action", "not-a-dict", "list"],
)
def test_alerts_from_an_older_version_are_read(tmp_path: Path, alerts: object) -> None:
    """An alerts.json left by the preview never stops the prompt hook."""
    home = tmp_path / "home"
    (home / ".claude" / "skills").mkdir(parents=True)
    state = tmp_path / "state"
    state.mkdir()
    (state / "alerts.json").write_text(json.dumps(alerts))

    proc = run("--prompt", {"prompt": "hello"}, state, home)

    assert proc.returncode == 0, proc.stderr
    assert "Traceback" not in proc.stderr
    assert not (state / "alerts.json").exists()
