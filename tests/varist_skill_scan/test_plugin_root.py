"""The hook skips only the plugin itself, not folders named like it (issue 6)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from hook_runner import SCRIPT, reply, run


@pytest.fixture
def skills(tmp_path: Path) -> Path:
    """A home whose skills hold the plugin as skill 'vss' and a skill 'vss-extra'."""
    root = tmp_path / "home" / ".claude" / "skills"
    for name in ("vss", "vss-extra"):
        (root / name).mkdir(parents=True)
        (root / name / "SKILL.md").write_text(f"---\nname: {name}\n---\n")
    (root / "vss" / "scripts").mkdir()
    shutil.copy(SCRIPT, root / "vss" / "scripts" / SCRIPT.name)
    return root


def run_hook(skills: Path, skill: str) -> subprocess.CompletedProcess[str]:
    """Run the copied plugin's PreToolUse hook for one skill, with no API key set."""
    return run(
        "--hook",
        {"tool_name": "Skill", "tool_input": {"skill": skill}},
        skills.parents[2] / "state",
        skills.parents[1],
        script=skills / "vss" / "scripts" / SCRIPT.name,
    )


def test_the_plugin_itself_is_not_scanned(skills: Path) -> None:
    proc = run_hook(skills, "vss")

    assert (proc.returncode, proc.stdout) == (0, ""), proc.stderr


def test_a_sibling_named_like_the_plugin_is_scanned(skills: Path) -> None:
    # With no API key the scan cannot run, so a scanned skill gets an ask.
    out = reply(run_hook(skills, "vss-extra"), "PreToolUse")

    assert out["permissionDecision"] == "ask"
    assert "vss-extra" in out["permissionDecisionReason"]
