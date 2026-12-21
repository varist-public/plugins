"""Runs the macOS build's hooks as run.sh does, for the tests in this folder."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "plugins"
    / "varist-skill-scan"
    / "scripts"
    / "varist_skill_scan.py"
)

# Loads the script as a module named vss, from the path in sys.argv[1].
LOAD = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location("vss", sys.argv[1])
vss = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vss)
"""
# Prints the SHA-256 of a skill as the script packs it (the key of its verdict cache).
SHA_OF_PACK = LOAD + "print(vss.fingerprint(sys.argv[2]))\n"


def load_script() -> ModuleType:
    """The script, loaded in this process so its functions can be called directly.
    Its top-level code runs here too: it sets sys.excepthook to its crash reply, which
    only answers when sys.argv names a hook mode, and pytest's never does."""
    spec = importlib.util.spec_from_file_location("vss", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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


def cache_verdict(state_dir: Path, skill: Path, verdict: dict[str, Any]) -> None:
    """Store a verdict for the skill's current contents, as a finished scan would."""
    sha = subprocess.run(
        [sys.executable, "-I", "-c", SHA_OF_PACK, str(SCRIPT), str(skill)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    cache = state_dir / "verdicts.json"
    verdicts = json.loads(cache.read_text()) if cache.exists() else {}
    verdicts[sha] = verdict
    cache.write_text(json.dumps(verdicts))
