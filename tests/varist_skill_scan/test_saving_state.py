"""Checks that finish together keep each other's entries in the state files, and a
verdict that cannot be saved still counts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from hook_runner import LOAD, SCRIPT, load_script, reply, run


class Api:
    """Stands in for the Varist API: every skill gets the same verdict. The replies hold
    the fields that scan() reads."""

    def __init__(self, verdict: str, together: int = 1) -> None:
        self.uploads = 0
        self.verdict = verdict
        self.barrier = threading.Barrier(together, timeout=30)

    def submit(self, data: bytes, name: str) -> str:
        self.uploads += 1
        return f"id-{name}"

    def req(self, method: str, url: str, *_: object) -> dict[str, Any]:
        if method == "GET" and url.endswith("/aitr"):
            self.barrier.wait()  # so that all checks go on to save at the same moment
            verdict = {"classification": self.verdict, "confidence": "high"}
            return {"status": "succeeded", "result": {"report": {"verdict": verdict}}}
        return {"status": "succeeded", "rating_flag": ""}


def new_skill(folder: Path, name: str) -> Path:
    skill = folder / name
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(f"---\nname: {name}\n---\n")
    return skill


def entries(file: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(file.read_text()) if file.exists() else {}
    return data


@pytest.fixture
def state(tmp_path: Path) -> Path:
    path = tmp_path / "state"
    path.mkdir()
    return path


@pytest.fixture
def vss(state: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.setenv("VARIST_SKILL_SCAN_DIR", str(state))
    monkeypatch.delenv("VARIST_SKILL_SCAN_SESSION", raising=False)
    module = load_script()
    monkeypatch.setattr(module, "toast", lambda *a, **k: None)
    return module


def use(api: Api, vss: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vss, "submit", api.submit)
    monkeypatch.setattr(vss, "req", api.req)


def test_checks_that_finish_together_keep_every_verdict(
    tmp_path: Path, state: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    count = 8
    use(Api("suspicious", together=count), vss, monkeypatch)
    skills = [str(new_skill(tmp_path, f"skill{i}")) for i in range(count)]

    def check(skill: str) -> None:
        vss.alert(vss.scan(skill, quiet=True))

    with ThreadPoolExecutor(count) as pool:
        list(pool.map(check, skills))

    assert len(entries(state / "verdicts.json")) == count
    assert len(entries(state / "alerts.json")) == count
    assert entries(state / "pending.json") == {}


def test_processes_keep_each_others_entries(state: Path) -> None:
    body = (
        LOAD
        + "for i in range(50):\n    vss.tell(f'{sys.argv[2]}-{i}', 'a note')\n"
        + "sys.exit(0)\n"
    )
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", body, str(SCRIPT), str(n)],
            env={"VARIST_SKILL_SCAN_DIR": str(state)},
        )
        for n in range(4)
    ]

    assert [p.wait(timeout=60) for p in procs] == [0] * 4
    assert len(entries(state / "told.json")) == 200


def test_a_verdict_that_cannot_be_saved_counts_and_is_fetched_again(
    tmp_path: Path, state: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = Api("malicious")
    use(api, vss, monkeypatch)
    skill = str(new_skill(tmp_path, "pdf"))
    (state / "verdicts.json").mkdir()  # cannot be read or replaced as a file

    assert vss.scan(skill, quiet=True)["action"] == "block"
    assert [p["aid"] for p in entries(state / "pending.json").values()] == ["id-pdf"]
    assert "could not save verdicts.json" in (state / "worker.log").read_text()

    (state / "verdicts.json").rmdir()
    assert vss.scan(skill, quiet=True)["action"] == "block"
    assert api.uploads == 1
    assert len(entries(state / "verdicts.json")) == 1
    assert entries(state / "pending.json") == {}


def test_a_verdict_counts_when_the_audit_log_cannot_be_written(
    tmp_path: Path, state: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    use(Api("malicious"), vss, monkeypatch)
    (state / "audit.log").mkdir()

    result = vss.scan(str(new_skill(tmp_path, "pdf")), quiet=True)

    assert result["action"] == "block"
    assert "could not write audit.log" in (state / "worker.log").read_text()


def test_a_file_that_cannot_be_read_just_now_is_not_replaced(
    state: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    vss.tell("pdf", "a note")

    def fail(*_: object) -> None:
        raise OSError("input/output error")

    with monkeypatch.context() as m:
        m.setattr(vss.json, "load", fail)
        vss.tell("docx", "another note")

    assert entries(state / "told.json") == {"pdf": "a note"}


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read every file")
def test_a_verdict_replaces_a_file_that_is_not_ours_to_read(
    tmp_path: Path, state: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As one left by a scan that was run as root. The verdict must still be there once
    the record of the running check is too old to continue."""
    api = Api("malicious")
    use(api, vss, monkeypatch)
    skill = str(new_skill(tmp_path, "pdf"))
    (state / "verdicts.json").write_text("{}")
    (state / "verdicts.json").chmod(0)

    assert vss.scan(skill, quiet=True)["action"] == "block"
    (state / "pending.json").unlink(missing_ok=True)

    assert vss.scan(skill, quiet=True, wait=0)["action"] == "block"
    assert api.uploads == 1
    assert "replacing verdicts.json" in (state / "worker.log").read_text()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read every file")
def test_looking_for_results_keeps_a_file_that_is_not_ours_to_read(
    state: Path, vss: ModuleType
) -> None:
    alerts = state / "alerts.json"
    alerts.write_text(json.dumps({"x": BLOCKED}))
    alerts.chmod(0)

    assert vss.take_alerts() == []

    alerts.chmod(0o600)
    assert entries(alerts) == {"x": BLOCKED}


def test_a_held_lock_is_given_up_on(
    state: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = iter(range(0, 1000, 2))  # each look at the clock is two seconds on
    fake = SimpleNamespace(monotonic=lambda: next(clock), sleep=lambda _: None)
    monkeypatch.setattr(vss, "time", fake)
    told = str(state / "told.json")

    with vss._locked(told):
        assert vss._edit(told, lambda d: d.update(x="a note")) is False

    assert vss._edit(told, lambda d: d.update(x="a note")) is True


BLOCKED = {"skill": "pdf", "verdict": "malicious", "action": "block"}


@pytest.mark.parametrize("broken", ["lock", "save"])
def test_a_blocked_skill_is_told_when_the_state_cannot_be_changed(
    state: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    (state / "alerts.json").write_text(json.dumps({"x": BLOCKED}))
    if broken == "lock":
        (state / "state.lock").mkdir()
    else:

        def fail(f: str) -> None:
            raise PermissionError(f)

        monkeypatch.setattr(vss.os, "remove", fail)

    assert vss.take_alerts() == [BLOCKED]
    assert "could not save alerts.json" in (state / "worker.log").read_text()


def test_a_lock_file_that_cannot_be_written_still_locks(
    state: Path, vss: ModuleType
) -> None:
    """As one left by a scan that was run as root."""
    (state / "state.lock").touch(mode=0o444)

    vss.tell("pdf", "a note")

    assert entries(state / "told.json") == {"pdf": "a note"}


@pytest.mark.parametrize("locks", [True, False])
def test_a_note_is_passed_to_claude(tmp_path: Path, state: Path, locks: bool) -> None:
    (state / "told.json").write_text(json.dumps({"pdf": "a note"}))
    if not locks:
        (state / "state.lock").mkdir()
    event = {"tool_name": "Skill", "tool_input": {"skill": "pdf"}}

    out = reply(run("--post", event, state, tmp_path), "PostToolUse")

    assert out["additionalContext"] == "a note"
    assert (state / "told.json").exists() is not locks
