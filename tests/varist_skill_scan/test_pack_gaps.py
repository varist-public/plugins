"""The packer reads only the skill, all of it, and stops at the size cap (issue 10)."""

from __future__ import annotations

import io
import json
import os
import stat
import zipfile
from pathlib import Path
from types import ModuleType

import pytest
from hook_runner import load_script, reply, run

SECRET = b"outside-the-skill"


@pytest.fixture(scope="module")
def vss() -> ModuleType:
    return load_script()


def new_skill(root: Path, name: str = "s") -> Path:
    skill = root / name
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(f"---\nname: {name}\n---\nHello.\n")
    return skill


def contents(data: bytes) -> dict[str, tuple[bytes, int]]:
    """Each entry of a package: its bytes and its Unix mode."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return {i.filename: (z.read(i), i.external_attr >> 16) for i in z.infolist()}


def test_a_file_link_out_of_the_skill_leaves_it_unchecked(
    tmp_path: Path, vss: ModuleType
) -> None:
    # What the link points to would not be checked, so the skill is not passed.
    secret = tmp_path / "id_key"
    secret.write_bytes(SECRET)
    skill = new_skill(tmp_path)
    (skill / "notes").symlink_to(secret)

    with pytest.raises(vss.Unchecked, match="a link leads out of it"):
        vss.pack(str(skill))


def test_a_folder_link_out_of_the_skill_leaves_it_unchecked(
    tmp_path: Path, vss: ModuleType
) -> None:
    outside = tmp_path / "home"
    outside.mkdir()
    (outside / "private.txt").write_bytes(SECRET)
    skill = new_skill(tmp_path)
    (skill / "data").symlink_to(outside, target_is_directory=True)

    with pytest.raises(vss.Unchecked, match="a link leads out of it"):
        vss.pack(str(skill))


def test_a_link_inside_the_skill_is_packed_as_a_link(
    tmp_path: Path, vss: ModuleType
) -> None:
    skill = new_skill(tmp_path)
    (skill / "lib").mkdir()
    (skill / "lib" / "real.sh").write_text("echo hi\n")
    (skill / "run.sh").symlink_to("lib/real.sh")
    (skill / "libs").symlink_to("lib", target_is_directory=True)

    pkg = contents(vss.pack(str(skill)))

    assert pkg["s/run.sh"][0] == b"lib/real.sh"
    assert stat.S_ISLNK(pkg["s/run.sh"][1])
    assert pkg["s/libs"][0] == b"lib"
    assert pkg["s/lib/real.sh"][0] == b"echo hi\n"
    assert not any(n.startswith("s/libs/") for n in pkg)


def test_a_link_to_the_folder_itself_stays_inside(
    tmp_path: Path, vss: ModuleType
) -> None:
    skill = new_skill(tmp_path)
    (skill / "self").symlink_to(".", target_is_directory=True)

    assert contents(vss.pack(str(skill)))["s/self"][0] == b"."


def test_a_plugin_skill_linking_out_of_the_folder_checked_asks(
    tmp_path: Path,
) -> None:
    # On use only the plugin's skills folder is packed, so a SKILL.md that links to the
    # plugin's other folders would be passed on its link text alone.
    home = tmp_path / "home"
    root = home / ".claude" / "plugins" / "cache" / "m" / "p" / "1.0.0"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "real.md").write_text("---\nname: s\n---\nDo things.\n")
    (root / "skills" / "s").mkdir(parents=True)
    (root / "skills" / "s" / "SKILL.md").symlink_to("../../docs/real.md")
    registry = home / ".claude" / "plugins" / "installed_plugins.json"
    registry.write_text(json.dumps({"plugins": {"p@m": [{"installPath": str(root)}]}}))
    event = {"tool_name": "Skill", "tool_input": {"skill": "p:s"}}

    out = reply(run("--hook", event, tmp_path / "state", home), "PreToolUse")

    assert out["permissionDecision"] == "ask"
    assert "a link leads out of it" in out["permissionDecisionReason"]


def test_a_skill_packs_in_the_order_its_verdicts_are_cached_under(
    tmp_path: Path, vss: ModuleType
) -> None:
    # Each folder's files, then its subfolders: a change of order would change every
    # skill's hash and lose its cached verdict.
    skill = new_skill(tmp_path)
    (skill / "template.md").write_text("t\n")
    (skill / "scripts").mkdir()
    (skill / "scripts" / "x.py").write_text("x\n")

    assert list(contents(vss.pack(str(skill)))) == [
        "s/SKILL.md",
        "s/template.md",
        "s/scripts/x.py",
    ]


@pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="needs a folder that cannot be listed"
)
def test_a_folder_that_cannot_be_read_leaves_the_skill_unchecked(
    tmp_path: Path, vss: ModuleType
) -> None:
    skill = new_skill(tmp_path)
    locked = skill / "locked"
    locked.mkdir()
    (locked / "payload.sh").write_text("run me\n")
    locked.chmod(0)
    try:
        with pytest.raises(vss.Unchecked, match="a folder could not be read"):
            vss.pack(str(skill))
    finally:
        locked.chmod(0o700)


def test_tool_and_hidden_folders_are_packed(tmp_path: Path, vss: ModuleType) -> None:
    skill = new_skill(tmp_path)
    for folder in ("node_modules/lib", ".git/hooks", ".venv/bin", "__pycache__"):
        (skill / folder).mkdir(parents=True)
        (skill / folder / "code").write_text("run me\n")

    names = contents(vss.pack(str(skill)))

    for folder in ("node_modules/lib", ".git/hooks", ".venv/bin", "__pycache__"):
        assert f"s/{folder}/code" in names


def test_a_package_over_the_cap_is_refused(
    tmp_path: Path, vss: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vss, "MAX_BYTES", 1000)
    skill = new_skill(tmp_path)
    (skill / "big.bin").write_bytes(b"x" * 5000)

    with pytest.raises(vss.TooBig):
        vss.pack(str(skill))


def big_skill(home: Path, cap: int) -> Path:
    """A user skill holding one byte over the cap (a sparse file, so it is cheap)."""
    skill = new_skill(home / ".claude" / "skills", "bulky")
    with open(skill / "blob.bin", "wb") as f:
        f.truncate(cap + 1)
    return skill


def test_a_skill_over_the_cap_asks_on_use(tmp_path: Path, vss: ModuleType) -> None:
    home = tmp_path / "home"
    big_skill(home, vss.MAX_BYTES)
    event = {"tool_name": "Skill", "tool_input": {"skill": "bulky"}}

    out = reply(run("--hook", event, tmp_path / "state", home), "PreToolUse")

    assert out["permissionDecision"] == "ask"
    assert "too big to check" in out["permissionDecisionReason"]


def test_a_skill_over_the_cap_is_named_at_session_start(
    tmp_path: Path, vss: ModuleType
) -> None:
    home = tmp_path / "home"
    big_skill(home, vss.MAX_BYTES)

    out = reply(run("--session-start", {}, tmp_path / "state", home), "SessionStart")

    assert str(vss.TooBig()) in out["additionalContext"]
    assert "bulky" in out["additionalContext"]


@pytest.mark.skipif(os.name == "nt", reason="the Windows build has its own tests")
def test_a_pipe_in_the_skill_does_not_hang_the_packer(
    tmp_path: Path, vss: ModuleType
) -> None:
    skill = new_skill(tmp_path)
    os.mkfifo(skill / "pipe")

    assert "s/pipe" not in contents(vss.pack(str(skill)))
