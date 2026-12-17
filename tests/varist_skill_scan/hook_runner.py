"""Runs the macOS build's hooks as run.sh does, for the tests in this folder."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "plugins"
    / "varist-skill-scan"
    / "scripts"
    / "varist_skill_scan.py"
)


def run(
    mode: str,
    event: dict[str, Any] | str,
    state_dir: Path,
    home: Path,
    script: Path = SCRIPT,
    **env: str,
) -> subprocess.CompletedProcess[str]:
    """Run one hook as run.sh does. A str event is sent as it is."""
    return subprocess.run(
        [sys.executable, "-I", str(script), mode],
        input=event if isinstance(event, str) else json.dumps(event),
        capture_output=True,
        text=True,
        env={"HOME": str(home), "VARIST_SKILL_SCAN_DIR": str(state_dir), **env},
        timeout=60,
    )


def reply(proc: subprocess.CompletedProcess[str], event_name: str) -> dict[str, Any]:
    """Check the hook exited 0 for the given event and return its hookSpecificOutput."""
    assert proc.returncode == 0, proc.stderr
    out: dict[str, Any] = json.loads(proc.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == event_name
    return out
