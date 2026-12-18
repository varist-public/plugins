"""A hook answers before its timeout, however long the API takes (issue 11)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from hook_runner import LOAD, SCRIPT, load_script, reply, run


class SilentApi(BaseHTTPRequestHandler):
    """Takes every request and never answers it."""

    def do_POST(self) -> None:
        time.sleep(30)

    do_GET = do_POST

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def api() -> Iterator[str]:
    """A stand-in for the Varist API that hangs; yields its base URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), SilentApi)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def new_skill(home: Path) -> None:
    skill = home / ".claude" / "skills" / "slow"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: slow\n---\nHello.\n")


def settings(api: str) -> dict[str, str]:
    """Strict mode, set to wait 900 s for a verdict, with a 3 s hook deadline."""
    return {
        "VARIST_BASE_URL": api,
        "VARIST_SKILL_SCAN_KEY": "test-key",
        "VARIST_SKILL_SCAN_STRICT": "1",
        "VARIST_SKILL_SCAN_WAIT": "900",
        "VARIST_SKILL_SCAN_DEADLINE": "3",
    }


def test_pretooluse_asks_when_its_deadline_comes(tmp_path: Path, api: str) -> None:
    home = tmp_path / "home"
    new_skill(home)
    event = {"tool_name": "Skill", "tool_input": {"skill": "slow"}}

    started = time.monotonic()
    proc = run(
        "--hook", event, tmp_path / "state", home, script=SCRIPT, **settings(api)
    )
    took = time.monotonic() - started

    out = reply(proc, "PreToolUse")
    assert out["permissionDecision"] == "ask"
    assert "could not check 'slow' (out of time)" in out["permissionDecisionReason"]
    assert took < 10


def test_a_typed_skill_is_reported_unchecked_when_the_deadline_comes(
    tmp_path: Path, api: str
) -> None:
    # A background result taken for this reply is still delivered.
    home, state = tmp_path / "home", tmp_path / "state"
    new_skill(home)
    state.mkdir()
    alert = {"skill": "older", "verdict": "malicious", "action": "block"}
    (state / "alerts.json").write_text(json.dumps({"x": alert}))

    proc = run(
        "--prompt",
        {"prompt": "/slow"},
        state,
        home,
        script=SCRIPT,
        **settings(api),
    )

    context = reply(proc, "UserPromptSubmit")["additionalContext"]
    assert "could not check skill 'slow' (out of time)" in context
    assert "skill 'older' in the background: malicious" in context


# Runs a hook body that never ends, with the hook's own limit cut to 1 s.
SLOW_BODY = (
    LOAD
    + """
import time
sys.argv = [sys.argv[0], "--post"]
vss.LIMIT["--post"] = 1
vss.run_hook("--post", lambda: time.sleep(30))
"""
)


def test_the_deadline_cannot_be_set_past_the_hooks_own_limit() -> None:
    proc = subprocess.run(
        [sys.executable, "-I", "-c", SLOW_BODY, str(SCRIPT)],
        capture_output=True,
        text=True,
        env={"VARIST_SKILL_SCAN_DEADLINE": "5000"},
        timeout=20,
    )

    assert "could not deliver its background results here (out of time)" in (
        proc.stdout
    )


@pytest.mark.parametrize(
    ("build", "script", "pattern"),
    [
        ("varist-skill-scan", "varist_skill_scan.py", r'"--(\S+?)": (\d+)'),
        ("varist-skill-scan-windows", "varist_skill_scan.ps1", r"'(\S+?)' = (\d+)"),
    ],
)
def test_each_hook_limit_is_inside_its_timeout(
    build: str, script: str, pattern: str
) -> None:
    plugin = SCRIPT.parents[2] / build
    events = {
        "hook": "PreToolUse",
        "prompt": "UserPromptSubmit",
        "session-start": "SessionStart",
        "post": "PostToolUse",
    }
    hooks = json.loads((plugin / "hooks" / "hooks.json").read_text())["hooks"]
    line = next(
        x
        for x in (plugin / "scripts" / script).read_text().splitlines()
        if x.lstrip("$").startswith("LIMIT =")
    )
    limits = dict(re.findall(pattern, line))

    assert sorted(limits) == sorted(events)
    for mode, event in events.items():
        timeout = hooks[event][0]["hooks"][0]["timeout"]
        assert int(limits[mode]) <= timeout - 5, (build, mode)


def test_state_files_survive_writes_from_several_threads(tmp_path: Path) -> None:
    # The background worker scans several skills at once in one process.
    vss = load_script()
    target = tmp_path / "pending.json"
    errors: list[BaseException] = []

    def write(n: int) -> None:
        try:
            for i in range(100):
                vss._save(str(target), {"thread": n, "i": i})
        except BaseException as e:
            errors.append(e)

    threads = [threading.Thread(target=write, args=(n,)) for n in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    assert errors == []
    assert set(json.loads(target.read_text())) == {"thread", "i"}
    assert list(tmp_path.glob("*.tmp")) == []
