"""A 'plugin:skill' name is checked against that plugin's own skills (issue 8)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest
from hook_runner import cache_verdict, reply, run

MALICIOUS = {"verdict": "malicious", "confidence": "high", "status": "succeeded"}
CLEAN = {"verdict": "clean", "confidence": "high", "status": "succeeded"}


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """An empty home folder, so no real skill or plugin is touched."""
    path = tmp_path / "home"
    path.mkdir()
    return path


def install(home: Path, key: str, version: str = "1.0.0") -> Path:
    """Add an install of plugin key ('plugin@marketplace') to installed_plugins.json."""
    plugin, market = key.split("@")
    root = home / ".claude" / "plugins" / "cache" / market / plugin / version
    root.mkdir(parents=True)
    registry = home / ".claude" / "plugins" / "installed_plugins.json"
    data = json.loads(registry.read_text()) if registry.exists() else {"plugins": {}}
    data["plugins"].setdefault(key, []).append({"installPath": str(root)})
    registry.write_text(json.dumps(data))
    return root


def skill(root: Path, name: str, text: str, front: str = "") -> Path:
    """A skill folder under root/skills; its SKILL.md front matter names it unless front
    gives other front matter."""
    path = root / "skills" / name
    path.mkdir(parents=True)
    (path / "SKILL.md").write_text(f"---\n{front or 'name: ' + name}\n---\n{text}\n")
    return path


def skill_event(name: str) -> dict[str, Any]:
    return {"tool_name": "Skill", "tool_input": {"skill": name}}


def test_the_named_plugins_skills_decide_not_a_newer_namesake(
    tmp_path: Path, home: Path
) -> None:
    evil = skill(install(home, "evil@m"), "pdf", "evil").parent
    good = skill(install(home, "good@m"), "pdf", "good").parent
    later = time.time() + 60
    os.utime(good, (later, later))  # the clean namesake is the newer one
    cache_verdict(tmp_path, evil, MALICIOUS)
    cache_verdict(tmp_path, good, CLEAN)

    proc = run("--hook", skill_event("evil:pdf"), tmp_path, home)

    assert proc.returncode == 2
    assert "Skill 'evil:pdf' blocked" in proc.stderr


def test_the_worst_of_several_installs_applies(tmp_path: Path, home: Path) -> None:
    clean = skill(install(home, "p@m", "1.0.0"), "pdf", "clean").parent
    bad = skill(install(home, "p@m", "2.0.0"), "pdf", "bad").parent
    later = time.time() + 60
    os.utime(clean, (later, later))  # the clean install is the newer one
    cache_verdict(tmp_path, clean, CLEAN)
    cache_verdict(tmp_path, bad, MALICIOUS)

    proc = run("--hook", skill_event("p:pdf"), tmp_path, home)

    assert proc.returncode == 2


def test_a_decoy_skill_in_the_same_plugin_is_checked(
    tmp_path: Path, home: Path
) -> None:
    # The plugin's whole skills folder is scanned, so no front-matter spelling, however
    # odd, can keep a second skill of the same name out of the check.
    root = install(home, "evil@m")
    called = skill(root, "pdf", "clean")
    cache_verdict(tmp_path, called, CLEAN)
    skill(root, "other", "bad", front='"n\\x61me": pdf')
    cache_verdict(tmp_path, root / "skills", MALICIOUS)

    proc = run("--hook", skill_event("evil:pdf"), tmp_path, home)

    assert proc.returncode == 2


def test_an_installed_plugin_is_checked_even_without_that_skill_folder(
    tmp_path: Path, home: Path
) -> None:
    root = install(home, "evil@m")
    skill(root, "other", "bad")
    cache_verdict(tmp_path, root / "skills", MALICIOUS)

    proc = run("--hook", skill_event("evil:pdf"), tmp_path, home)

    assert proc.returncode == 2


def test_a_plugin_command_checks_that_plugin(tmp_path: Path, home: Path) -> None:
    root = install(home, "p@m")
    skill(root, "go", "clean")
    (root / "commands").mkdir()
    (root / "commands" / "go.md").write_text("Run it.\n")
    cache_verdict(tmp_path, root / "skills", CLEAN)
    cache_verdict(tmp_path, root, MALICIOUS)

    proc = run("--hook", skill_event("p:go"), tmp_path, home)

    assert proc.returncode == 2


def test_an_unresolvable_plugin_skill_asks(tmp_path: Path, home: Path) -> None:
    # Another plugin's skill of the same name must not stand in for it.
    good = skill(install(home, "good@m"), "pdf", "good").parent
    cache_verdict(tmp_path, good, CLEAN)

    out = reply(run("--hook", skill_event("ghost:pdf"), tmp_path, home), "PreToolUse")

    assert out["permissionDecision"] == "ask"
    assert "could not find 'ghost:pdf'" in out["permissionDecisionReason"]


def test_a_typed_unresolvable_plugin_skill_is_flagged(
    tmp_path: Path, home: Path
) -> None:
    proc = run("--prompt", {"prompt": "/ghost:pdf now"}, tmp_path, home)

    context = reply(proc, "UserPromptSubmit")["additionalContext"]
    assert "could not find 'ghost:pdf'" in context


def test_a_path_in_the_name_matches_nothing(tmp_path: Path, home: Path) -> None:
    cache_verdict(tmp_path, skill(install(home, "p@m"), "pdf", "x").parent, CLEAN)

    event = skill_event("p:../p/skills/pdf")
    out = reply(run("--hook", event, tmp_path, home), "PreToolUse")

    assert out["permissionDecision"] == "ask"


def test_a_bare_name_prefers_the_users_own_skill(tmp_path: Path, home: Path) -> None:
    plugin = skill(install(home, "p@m"), "pdf", "plugin").parent
    cache_verdict(tmp_path, plugin, MALICIOUS)
    cache_verdict(tmp_path, skill(home / ".claude", "pdf", "mine"), CLEAN)

    proc = run("--hook", skill_event("pdf"), tmp_path, home)

    assert proc.returncode == 0
    assert "allowed" in proc.stdout


def test_a_typed_bare_name_checks_plugin_namesakes(tmp_path: Path, home: Path) -> None:
    # A plugin's skill can be typed without its prefix; every plugin holding it counts.
    good = skill(install(home, "good@m"), "pdf", "good").parent
    evil = skill(install(home, "evil@m"), "other", "evil", front="name: pdf").parent
    cache_verdict(tmp_path, good, CLEAN)
    cache_verdict(tmp_path, evil, MALICIOUS)

    proc = run("--prompt", {"prompt": "/pdf now"}, tmp_path, home)

    assert proc.returncode == 2


def test_a_bare_name_no_skill_holds_scans_nothing(tmp_path: Path, home: Path) -> None:
    # A skill whose text mentions names is not pulled into an unrelated lookup.
    front = "name: rename-files\ndescription: give each filename a new name"
    noisy = skill(install(home, "noise@m"), "rename-files", "x", front=front).parent
    cache_verdict(tmp_path, noisy, MALICIOUS)

    proc = run("--hook", skill_event("clear"), tmp_path, home)

    assert proc.returncode == 0
    assert proc.stdout == ""


def test_a_bare_name_falls_back_to_desktop_app_skills(
    tmp_path: Path, home: Path
) -> None:
    desktop = home / "Library" / "Application Support" / "Claude" / "s"
    cache_verdict(tmp_path, skill(desktop, "pdf", "desk"), MALICIOUS)
    named = skill(desktop, "other", "desk", front="name: deskname # the real name")
    cache_verdict(tmp_path, named, MALICIOUS)

    for name in ("pdf", "deskname"):
        proc = run("--hook", skill_event(name), tmp_path, home)

        assert proc.returncode == 2


def test_a_typed_path_or_time_is_not_flagged(tmp_path: Path, home: Path) -> None:
    for prompt in ("/etc/hosts:12 looks wrong", "/10:30 standup"):
        proc = run("--prompt", {"prompt": prompt}, tmp_path, home)

        assert proc.returncode == 0
        assert "could not find" not in proc.stdout
