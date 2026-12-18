"""run.sh answers every hook itself when it finds no usable Python, so a skill asks
instead of running unchecked."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

RUN_SH = (
    Path(__file__).resolve().parents[2]
    / "plugins"
    / "varist-skill-scan"
    / "scripts"
    / "run.sh"
)
SKILL_EVENT = {"tool_name": "Skill", "tool_input": {"skill": "pdf"}}

pytestmark = pytest.mark.skipif(os.name != "posix", reason="run.sh is the macOS path")


def bin_dir(tmp_path: Path, python: str | None) -> Path:
    """A PATH folder with only the tools run.sh needs, and python3 as given: None for
    none, 'stub' for one that fails as the macOS stub does, 'real' for this Python."""
    path = tmp_path / "bin"
    path.mkdir()
    for tool in ("cat", "dirname", "grep", "uname"):
        found = shutil.which(tool)
        assert found
        (path / tool).symlink_to(found)
    if python == "stub":
        stub = path / "python3"
        stub.write_text("#!/bin/sh\necho 'no developer tools' >&2\nexit 1\n")
        stub.chmod(0o755)
    elif python == "real":
        (path / "python3").symlink_to(sys.executable)
    return path


def run_sh(
    mode: str, event: dict[str, Any] | str, tmp_path: Path, python: str | None
) -> subprocess.CompletedProcess[str]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return subprocess.run(
        ["/bin/sh", str(RUN_SH), mode],
        input=event if isinstance(event, str) else json.dumps(event),
        capture_output=True,
        text=True,
        env={
            "PATH": str(bin_dir(tmp_path, python)),
            "HOME": str(home),
            "VARIST_SKILL_SCAN_DIR": str(tmp_path / "state"),
        },
        timeout=60,
    )


def reply(proc: subprocess.CompletedProcess[str], event_name: str) -> dict[str, Any]:
    assert proc.returncode == 0, proc.stderr
    out: dict[str, Any] = json.loads(proc.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == event_name
    return out


@pytest.mark.parametrize("python", [None, "stub"])
def test_a_skill_asks_without_a_usable_python(
    tmp_path: Path, python: str | None
) -> None:
    out = reply(run_sh("--hook", SKILL_EVENT, tmp_path, python), "PreToolUse")

    assert out["permissionDecision"] == "ask"
    assert "Python 3.9 or later is not installed" in out["permissionDecisionReason"]


@pytest.mark.parametrize("python", [None, "stub"])
@pytest.mark.parametrize(
    "event",
    [
        '{"prompt":"/pdf now"}',
        '{"prompt": "/pdf now"}',
        '{"prompt":" /pdf now"}',
        '{"prompt":"\\n\\t/pdf now"}',
    ],
)
def test_a_typed_skill_is_flagged_without_a_usable_python(
    tmp_path: Path, python: str | None, event: str
) -> None:
    proc = run_sh("--prompt", event, tmp_path, python)

    assert "was not checked" in reply(proc, "UserPromptSubmit")["additionalContext"]


def test_a_prompt_that_starts_no_skill_is_left_alone(tmp_path: Path) -> None:
    proc = run_sh("--prompt", {"prompt": "fix the build"}, tmp_path, None)

    assert proc.returncode == 0
    assert proc.stdout == ""


def test_session_start_says_checks_are_off(tmp_path: Path) -> None:
    proc = run_sh("--session-start", {}, tmp_path, None)

    assert "not checking skills" in reply(proc, "SessionStart")["additionalContext"]


def test_a_usable_python_runs_the_script(tmp_path: Path) -> None:
    # No skill holds 'pdf' in the empty home, so the script allows it silently.
    proc = run_sh("--hook", SKILL_EVENT, tmp_path, "real")

    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""
