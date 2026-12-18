"""A manual scan reports a pending result, and a damaged cache file breaks nothing."""

from __future__ import annotations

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
