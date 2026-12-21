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
    ("name", "content"),
    [
        ("alerts.json", {"x": {"skill": "pdf", "verdict": "clean"}}),  # no action
        ("alerts.json", {"x": {"skill": "pdf", "verdict": "clean", "action": "run"}}),
        ("alerts.json", {"x": "pdf is clean", "summary": {"summary": "1 checked"}}),
        ("alerts.json", [{"skill": "pdf", "verdict": "clean", "action": "allow"}]),
        ("pending.json", {"x": {"skill": "pdf", "aid": "a1"}}),  # no start time
        ("pending.json", {"x": {"skill": "pdf", "aid": "a1", "t": "noon"}}),
        ("pending.json", {"x": "pdf"}),
        ("pending.json", ["pdf"]),
        ("verdicts.json", {"x": {"verdict": "harmless"}}),  # a verdict 0.3.0 lacks
        ("verdicts.json", ["pdf"]),
    ],
    ids=[
        "alerts-no-action",
        "alerts-unknown-action",
        "alerts-not-a-dict",
        "alerts-list",
        "pending-no-time",
        "pending-text-time",
        "pending-not-a-dict",
        "pending-list",
        "verdicts-unknown-verdict",
        "verdicts-list",
    ],
)
@pytest.mark.parametrize(
    ("mode", "event"),
    [
        ("--prompt", {"prompt": "hello"}),
        ("--session-start", {"hook_event_name": "SessionStart"}),
    ],
    ids=["prompt", "session-start"],
)
def test_state_from_an_older_version_breaks_nothing(
    tmp_path: Path, name: str, content: object, mode: str, event: dict[str, str]
) -> None:
    """State files left by the preview, in shapes 0.3.0 never writes, crash no hook."""
    home = tmp_path / "home"
    (home / ".claude" / "skills").mkdir(parents=True)
    state = tmp_path / "state"
    state.mkdir()
    (state / name).write_text(json.dumps(content))

    proc = run(mode, event, state, home)

    assert proc.returncode == 0, proc.stderr
    assert "Traceback" not in proc.stderr
    assert "could not check" not in proc.stdout


@pytest.mark.parametrize("action", [None, "run"], ids=["no-action", "unknown-action"])
def test_an_older_result_without_a_known_action_is_one_to_ask_about(
    tmp_path: Path, action: str | None
) -> None:
    home = tmp_path / "home"
    (home / ".claude" / "skills").mkdir(parents=True)
    state = tmp_path / "state"
    state.mkdir()
    result = {"skill": "pdf", "verdict": "clean", "action": action}
    (state / "alerts.json").write_text(json.dumps({"x": result}))

    proc = run("--prompt", {"prompt": "hello"}, state, home)

    assert proc.returncode == 0, proc.stderr
    assert "ask before using it again" in proc.stdout
    assert not (state / "alerts.json").exists()


def test_a_pending_entry_in_another_shape_is_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An entry under the skill hash that is not a dict is reset, as on Windows."""
    vss = load_script()
    pending = tmp_path / "pending.json"
    pending.write_text(json.dumps({"abc": "pdf"}))
    monkeypatch.setattr(vss, "PENDING", str(pending))

    vss._pending("abc", aid="a1", t=1.0)

    assert json.loads(pending.read_text()) == {"abc": {"aid": "a1", "t": 1.0}}
