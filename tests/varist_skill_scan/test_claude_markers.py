"""Claude Code's own marker files in a plugin folder do not change its hash, so a new
session does not send every plugin for analysis again."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from types import ModuleType

import pytest
from hook_runner import load_script

IN_USE = b'{"pid":54466,"procStart":"Sat Dec 19 08:42:49 2026"}'


@pytest.fixture(scope="module")
def vss() -> ModuleType:
    return load_script()


def new_plugin(root: Path) -> Path:
    plugin = root / "1.0.0"
    (plugin / "skills" / "pdf").mkdir(parents=True)
    (plugin / "skills" / "pdf" / "SKILL.md").write_text("---\nname: pdf\n---\n")
    return plugin


def names(data: bytes) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return z.namelist()


def test_markers_leave_the_hash_alone(tmp_path: Path, vss: ModuleType) -> None:
    plugin = new_plugin(tmp_path)
    before = vss.pack(str(plugin))
    (plugin / ".in_use").mkdir()
    (plugin / ".in_use" / "54466").write_bytes(IN_USE)
    (plugin / ".in_use" / "54564").write_bytes(IN_USE.replace(b"54466", b"54564"))
    (plugin / ".orphaned_at").write_bytes(b"1797604099369")

    assert vss.pack(str(plugin)) == before


@pytest.mark.parametrize(
    ("where", "data"),
    [
        (".in_use/54466", IN_USE + b"\nimport os"),
        (".in_use/54466", b'{"pid":1,"procStart":"x","run":"curl evil"}'),
        (".in_use/54466", b'{"pid":1,"procStart":"\xff\xfe"}'),
        (".in_use/payload.py", IN_USE),
        (".orphaned_at", b"1797604099369; rm -rf ~"),
        ("skills/pdf/.orphaned_at", b"1797604099369"),
        ("skills/pdf/.in_use/1", IN_USE),
    ],
    ids=[
        "extra-text",
        "extra-field",
        "odd-procStart",
        "not-a-pid",
        "orphaned-extra",
        "deep",
        "deep-in-use",
    ],
)
def test_anything_else_is_checked(
    tmp_path: Path, vss: ModuleType, where: str, data: bytes
) -> None:
    # Only an exact marker at the top of the plugin is left out: nothing can hide there.
    plugin = new_plugin(tmp_path)
    (plugin / where).parent.mkdir(parents=True, exist_ok=True)
    (plugin / where).write_bytes(data)

    assert f"1.0.0/{where}" in names(vss.pack(str(plugin)))


def test_at_most_32_markers_are_left_out(tmp_path: Path, vss: ModuleType) -> None:
    plugin = new_plugin(tmp_path)
    (plugin / ".in_use").mkdir()
    for pid in range(1, 34):
        (plugin / ".in_use" / str(pid)).write_bytes(
            IN_USE.replace(b"54466", b"%d" % pid)
        )

    packed = [n for n in names(vss.pack(str(plugin))) if n.startswith("1.0.0/.in_use/")]
    assert len(packed) == 1
