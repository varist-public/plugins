"""A background result is told in the session that started the check, and a summary is a
status line for the user rather than something Claude is asked to repeat."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from hook_runner import load_script, run

CLEAN = {"skill": "pdf", "verdict": "clean", "confidence": "high", "action": "allow"}
BAD = {"skill": "pdf", "verdict": "malicious", "confidence": "high", "action": "block"}


@pytest.fixture(scope="module")
def vss() -> ModuleType:
    return load_script()


def prompt(
    tmp_path: Path, alerts: dict[str, Any], session: str | None = "B"
) -> tuple[dict[str, Any], Path]:
    """Runs the prompt hook in a session with these queued results. Returns its reply
    (empty if none) and the results file."""
    home = tmp_path / "home"
    (home / ".claude" / "skills").mkdir(parents=True, exist_ok=True)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    (state / "alerts.json").write_text(json.dumps(alerts))
    event: dict[str, str] = {"prompt": "hello"}
    if session:
        event["session_id"] = session
    proc = run("--prompt", event, state, home)
    assert proc.returncode == 0, proc.stderr
    return (
        json.loads(proc.stdout) if proc.stdout.strip() else {}
    ), state / "alerts.json"


def context(out: dict[str, Any]) -> str:
    return str(out.get("hookSpecificOutput", {}).get("additionalContext", ""))


def test_another_sessions_clean_result_waits_for_it(tmp_path: Path) -> None:
    out, alerts = prompt(tmp_path, {"x": {**CLEAN, "session": "A", "t": time.time()}})

    assert out == {}
    assert json.loads(alerts.read_text())["x"]["session"] == "A"


def test_a_sessions_own_clean_result_is_told_there(tmp_path: Path) -> None:
    out, alerts = prompt(tmp_path, {"x": {**CLEAN, "session": "B", "t": time.time()}})

    assert "'pdf' is clean" in out["systemMessage"]
    assert not alerts.exists()


def test_a_result_that_needs_action_is_told_in_any_session(tmp_path: Path) -> None:
    out, alerts = prompt(tmp_path, {"x": {**BAD, "session": "A", "t": time.time()}})

    assert "It is now blocked" in context(out)
    assert not alerts.exists()


@pytest.mark.parametrize("session", [None, "B"], ids=["no-session", "session"])
def test_a_result_naming_no_session_is_told_anywhere(
    tmp_path: Path, session: str | None
) -> None:
    out, alerts = prompt(tmp_path, {"x": CLEAN}, session)

    assert "'pdf' is clean" in out["systemMessage"]
    assert not alerts.exists()


def test_another_sessions_old_result_is_dropped(tmp_path: Path) -> None:
    old = time.time() - 2 * 86400
    out, alerts = prompt(
        tmp_path,
        {
            "old": {**CLEAN, "session": "A", "t": old},
            "odd": {**CLEAN, "session": "A", "t": "noon"},
            "new": {**CLEAN, "session": "A", "t": time.time()},
        },
    )

    assert out == {}
    assert list(json.loads(alerts.read_text())) == ["new"]


def test_a_summary_is_shown_but_claude_is_not_asked_to_repeat_it(
    tmp_path: Path,
) -> None:
    summary = "Varist checked 3 skill(s)/plugin(s) in the background: 1 clean"
    out, _ = prompt(tmp_path, {"summary:B": {"summary": summary, "session": "B"}})

    assert summary in out["systemMessage"]
    assert summary not in context(out)


def test_the_session_passes_to_workers(
    vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VARIST_SKILL_SCAN_SESSION", raising=False)
    monkeypatch.setattr(vss, "SESSION", "")

    vss.set_session({"session_id": "../../etc"})
    assert vss.SESSION == ""

    vss.set_session({"session_id": "0b1c-2d3e"})
    assert vss.SESSION == "0b1c-2d3e"
    assert os.environ["VARIST_SKILL_SCAN_SESSION"] == "0b1c-2d3e"


def test_a_queued_result_names_its_session(
    tmp_path: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vss, "ALERTS", str(tmp_path / "alerts.json"))
    monkeypatch.setattr(vss, "SESSION", "A")
    monkeypatch.setattr(vss, "toast", lambda *a, **k: None)

    vss.alert({**CLEAN, "sha256": "x"})

    assert json.loads((tmp_path / "alerts.json").read_text())["x"]["session"] == "A"
