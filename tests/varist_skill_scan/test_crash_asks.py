"""An unexpected error in a hook asks instead of letting the skill run (issue 7)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from hook_runner import cache_verdict, reply, run


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """An empty home folder, so no real skill or cache is touched."""
    path = tmp_path / "home"
    path.mkdir()
    return path


@pytest.mark.parametrize(
    "event",
    [
        # A byte-order mark makes the event invalid JSON: it must not count as empty.
        '\ufeff{"tool_name": "Skill", "tool_input": {"skill": "x"}}',
        "",
        "[]",
        "null",
    ],
    ids=["bom", "empty", "list", "null"],
)
def test_unreadable_event_asks(tmp_path: Path, home: Path, event: str) -> None:
    assert (
        reply(run("--hook", event, tmp_path, home), "PreToolUse")["permissionDecision"]
        == "ask"
    )


def test_pre_tool_use_crash_asks(tmp_path: Path, home: Path) -> None:
    # tool_input is a list, so reading the skill name fails before the scan.
    proc = run("--hook", {"tool_name": "Skill", "tool_input": ["x"]}, tmp_path, home)

    out = reply(proc, "PreToolUse")
    assert out["permissionDecision"] == "ask"
    assert "could not check" in out["permissionDecisionReason"]
    assert "AttributeError" in proc.stderr


def test_crash_while_loading_settings_asks(tmp_path: Path, home: Path) -> None:
    # The wait setting is read when the script loads, before any hook runs.
    event = {"tool_name": "Skill", "tool_input": {"skill": "x"}}
    proc = run("--hook", event, tmp_path, home, VARIST_SKILL_SCAN_WAIT="10m")

    assert reply(proc, "PreToolUse")["permissionDecision"] == "ask"


@pytest.mark.parametrize(
    ("mode", "event", "event_name", "says"),
    [
        ("--prompt", {"prompt": 5}, "UserPromptSubmit", "it was not checked"),
        (
            "--post",
            {"tool_name": "Skill", "tool_input": ["x"]},
            "PostToolUse",
            "may not have been reported",
        ),
    ],
)
def test_prompt_and_post_crash_tell_claude(
    mode: str,
    event: dict[str, Any],
    event_name: str,
    says: str,
    tmp_path: Path,
    home: Path,
) -> None:
    context = reply(run(mode, event, tmp_path, home), event_name)["additionalContext"]

    assert says in context
    # The error's message can carry a skill name; only its type is passed on.
    assert "(AttributeError)" in context
    assert "has no attribute" not in context


def test_session_start_crash_reports_and_does_not_block(
    tmp_path: Path, home: Path
) -> None:
    # The state folder sits under a regular file, so creating it fails.
    blocker = tmp_path / "file"
    blocker.write_text("")
    proc = run("--session-start", {}, blocker / "state", home)

    context = reply(proc, "SessionStart")["additionalContext"]
    assert "could not check installed skills" in context


def test_crash_after_ask_still_gives_one_reply(tmp_path: Path, home: Path) -> None:
    # A cached "suspicious" verdict leads to the ask reply; told.json is a folder, so
    # remembering the verdict for PostToolUse fails in the same branch.
    skill = home / ".claude" / "skills" / "foo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: foo\n---\n")
    verdict = {"verdict": "suspicious", "confidence": "low", "status": "succeeded"}
    cache_verdict(tmp_path, skill, verdict)
    (tmp_path / "told.json").mkdir()

    event = {"tool_name": "Skill", "tool_input": {"skill": "foo"}}
    out = reply(run("--hook", event, tmp_path, home), "PreToolUse")

    assert out["permissionDecision"] == "ask"


def test_manual_scan_errors_are_not_turned_into_replies(
    tmp_path: Path, home: Path
) -> None:
    proc = run(str(tmp_path / "missing"), {}, tmp_path, home)

    assert proc.returncode == 1
    assert "hookSpecificOutput" not in proc.stdout
