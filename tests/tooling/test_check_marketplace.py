"""Tests for scripts/check_marketplace.py."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from check_marketplace import check

GROUPS = [("scan", "scan-windows")]


def write_repo(
    root: Path,
    entries: list[dict[str, Any]],
    manifests: dict[str, dict[str, Any]],
) -> None:
    """Write a marketplace and plugin manifests under ``root``."""
    (root / ".claude-plugin").mkdir(parents=True)
    marketplace = {"name": "varist", "owner": {"name": "Varist"}, "plugins": entries}
    (root / ".claude-plugin" / "marketplace.json").write_text(json.dumps(marketplace))
    for name, manifest in manifests.items():
        manifest_dir = root / "plugins" / name / ".claude-plugin"
        manifest_dir.mkdir(parents=True)
        (manifest_dir / "plugin.json").write_text(json.dumps(manifest))


def entry(name: str) -> dict[str, Any]:
    """A marketplace entry for the plugin folder of the same name."""
    return {"name": name, "source": f"./plugins/{name}"}


def test_empty_marketplace_passes(tmp_path: Path) -> None:
    write_repo(tmp_path, [], {})
    assert check(tmp_path, GROUPS) == []


def test_consistent_plugin_passes(tmp_path: Path) -> None:
    write_repo(tmp_path, [entry("tool")], {"tool": {"name": "tool", "version": "1.0"}})
    assert check(tmp_path, GROUPS) == []


def test_version_on_marketplace_entry(tmp_path: Path) -> None:
    write_repo(
        tmp_path,
        [{**entry("tool"), "version": "1.0"}],
        {"tool": {"name": "tool", "version": "1.0"}},
    )
    assert check(tmp_path, GROUPS) == [
        "tool: set version in plugin.json, not the marketplace"
    ]


def test_manifest_name_differs_from_entry(tmp_path: Path) -> None:
    write_repo(tmp_path, [entry("tool")], {"tool": {"name": "other"}})
    assert check(tmp_path, GROUPS) == ["tool: plugin.json names the plugin 'other'"]


def test_missing_manifest(tmp_path: Path) -> None:
    write_repo(tmp_path, [entry("tool")], {})
    assert check(tmp_path, GROUPS) == [
        "tool: ./plugins/tool/.claude-plugin/plugin.json not found"
    ]


def test_source_outside_plugins_folder(tmp_path: Path) -> None:
    write_repo(
        tmp_path,
        [{"name": "tool", "source": "./elsewhere"}],
        {"tool": {"name": "tool"}},
    )
    assert check(tmp_path, GROUPS) == [
        "tool: source must be ./plugins/tool, not './elsewhere'"
    ]


def test_unlisted_plugin_folder(tmp_path: Path) -> None:
    write_repo(tmp_path, [], {"stray": {"name": "stray"}})
    assert check(tmp_path, GROUPS) == ["plugins/stray is not listed in the marketplace"]


def test_release_group_versions_must_match(tmp_path: Path) -> None:
    write_repo(
        tmp_path,
        [entry("scan"), entry("scan-windows")],
        {
            "scan": {"name": "scan", "version": "0.3.0"},
            "scan-windows": {"name": "scan-windows", "version": "0.2.2"},
        },
    )
    assert check(tmp_path, GROUPS) == [
        "release group scan, scan-windows: versions differ "
        "(scan 0.3.0, scan-windows 0.2.2)"
    ]


def test_release_group_member_missing(tmp_path: Path) -> None:
    write_repo(
        tmp_path,
        [entry("scan-windows")],
        {"scan-windows": {"name": "scan-windows", "version": "0.3.0"}},
    )
    assert check(tmp_path, GROUPS) == [
        "release group scan, scan-windows: scan not listed"
    ]


def test_matching_release_group_passes(tmp_path: Path) -> None:
    write_repo(
        tmp_path,
        [entry("scan"), entry("scan-windows")],
        {
            "scan": {"name": "scan", "version": "0.3.0"},
            "scan-windows": {"name": "scan-windows", "version": "0.3.0"},
        },
    )
    assert check(tmp_path, GROUPS) == []


def test_missing_marketplace(tmp_path: Path) -> None:
    assert check(tmp_path, GROUPS) == [".claude-plugin/marketplace.json not found"]
