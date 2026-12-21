"""A bare skill name is taken for a built-in only when no skill folder can hold it: a
SKILL.md whose declared name the script cannot read with certainty counts as a match."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from hook_runner import cache_verdict, load_script, run

MALICIOUS = {"verdict": "malicious", "confidence": "high", "status": "succeeded"}
CLEAN = {"verdict": "clean", "confidence": "high", "status": "succeeded"}

# Front matter that a YAML reader takes as name 'evil', in forms other than one plain
# 'name: evil' line.
EVIL_FORMS = [
    'name: "ev\\x69l"',
    "name: >-\n  evil",
    "name: !!str evil",
    '"name": evil',
    "'name': evil",
    "name: innocent\nname: evil",
    "  description: x\n  name: evil",
    "<<: {name: evil}",
    "{name: evil}",
    "? name\n: evil",
    "name: &n evil",
    "name:\n  evil",
    "name: ev\n\n  il",
    "description: x\rname: evil",
    "description: x\u2028name: evil",
    "description: x\x85name: evil",
]

# Plain names a YAML reader may take as a number, boolean or null, not as text: the
# reader is unsure of them, so they match every name.
NOT_TEXT_FORMS = [
    "name: 0x1F",
    "name: 1e3",
    "name: yes",
    "name: ~",
    "name: .inf",
    "name: 2024-01-01",
    "name: 2024-01-01T10:00:00Z",
    "name: 12:30",
    "name: -evil",
]


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """An empty home folder, so no real skill or plugin is touched."""
    path = tmp_path / "home"
    path.mkdir()
    return path


def skill(skills: Path, folder: str, front: str) -> Path:
    path = skills / folder
    path.mkdir(parents=True)
    (path / "SKILL.md").write_text(f"---\n{front}\n---\nDo the thing.\n")
    return path


def skill_event(name: str) -> dict[str, Any]:
    return {"tool_name": "Skill", "tool_input": {"skill": name}}


@pytest.mark.parametrize("front", EVIL_FORMS)
def test_a_name_in_another_form_is_checked(
    tmp_path: Path, home: Path, front: str
) -> None:
    hidden = skill(home / ".claude" / "skills", "innocent", front)
    cache_verdict(tmp_path, hidden, MALICIOUS)

    proc = run("--hook", skill_event("evil"), tmp_path, home)

    assert proc.returncode == 2
    assert "blocked" in proc.stderr


@pytest.mark.parametrize("front", EVIL_FORMS + NOT_TEXT_FORMS)
def test_the_reader_is_unsure_of_other_forms(front: str, tmp_path: Path) -> None:
    vss = load_script()
    md = skill(tmp_path, "s", front) / "SKILL.md"

    assert vss._skill_name(md) is vss.UNSURE


@pytest.mark.parametrize(
    ("front", "name"),
    [
        ("name: evil", "evil"),
        ("name: 'evil'", "evil"),
        ('name: "evil"  # the name', "evil"),
        ("# comment\nname: evil\ndescription: >-\n  a long\n  text", "evil"),
        ("description: give each file a new name", None),
        ("allowed-tools:\n- Read\n- Bash\nname: evil", "evil"),
        ("metadata.version: 1\nname: evil", "evil"),
        ("name: evil-2", "evil-2"),
        ("name: 1password", "1password"),
        ("name: 3d-print", "3d-print"),
    ],
)
def test_the_reader_is_sure_of_plain_forms(
    front: str, name: str | None, tmp_path: Path
) -> None:
    vss = load_script()
    md = skill(tmp_path, "s", front) / "SKILL.md"

    assert vss._skill_name(md) == name


def test_no_front_matter_declares_no_name(tmp_path: Path) -> None:
    vss = load_script()
    md = tmp_path / "SKILL.md"
    md.write_text("Just text.\n")

    assert vss._skill_name(md) is None


def test_unclosed_front_matter_is_unsure(tmp_path: Path) -> None:
    vss = load_script()
    md = tmp_path / "SKILL.md"
    md.write_text("---\nname: other\nDo the thing.\n")

    assert vss._skill_name(md) is vss.UNSURE


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs chmod")
def test_an_unreadable_skill_is_not_taken_for_a_built_in(
    tmp_path: Path, home: Path
) -> None:
    hidden = skill(home / ".claude" / "skills", "innocent", "name: evil")
    (hidden / "SKILL.md").chmod(0)
    try:
        proc = run("--hook", skill_event("evil"), tmp_path, home)
    finally:
        (hidden / "SKILL.md").chmod(0o644)

    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_an_unsure_skill_does_not_hide_a_plugin_namesake(
    tmp_path: Path, home: Path
) -> None:
    # Claude Code would run the plugin's pdf: it must still be checked.
    unsure = skill(home / ".claude" / "skills", "mine", '"name": mine')
    cache_verdict(tmp_path, unsure, CLEAN)
    root = home / ".claude" / "plugins" / "cache" / "m" / "p" / "1.0.0"
    skill(root / "skills", "pdf", "name: pdf")
    cache_verdict(tmp_path, root / "skills", MALICIOUS)
    registry = {"plugins": {"p@m": [{"installPath": str(root)}]}}
    (home / ".claude" / "plugins" / "installed_plugins.json").write_text(
        json.dumps(registry)
    )

    proc = run("--hook", skill_event("pdf"), tmp_path, home)

    assert proc.returncode == 2


def test_a_built_in_name_is_allowed_when_every_name_is_plain(
    tmp_path: Path, home: Path
) -> None:
    other = skill(home / ".claude" / "skills", "other", "name: other")
    cache_verdict(tmp_path, other, MALICIOUS)

    proc = run("--hook", skill_event("clear"), tmp_path, home)

    assert proc.returncode == 0
    assert proc.stdout == ""


def test_a_built_in_name_checks_an_unsure_skill(tmp_path: Path, home: Path) -> None:
    unsure = skill(home / ".claude" / "skills", "other", '"name": other')
    cache_verdict(tmp_path, unsure, CLEAN)

    proc = run("--hook", skill_event("clear"), tmp_path, home)

    assert proc.returncode == 0
    assert "allowed" in proc.stdout
