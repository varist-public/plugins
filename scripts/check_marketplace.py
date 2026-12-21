"""Check the marketplace for the rules that ``claude plugin validate`` does not.

- Every marketplace entry points at ``./plugins/<name>`` and that folder holds a
  ``.claude-plugin/plugin.json`` with the same ``name``.
- ``version`` is set in ``plugin.json``, never on the marketplace entry.
- Every folder under ``plugins/`` is listed in the marketplace.
- The plugins of one release group (``RELEASE_GROUPS``) are listed together and
  carry the same version, because they are one product released together.

Run it after ``claude plugin validate .``, which reports malformed JSON, from the
repository root: ``uv run python scripts/check_marketplace.py``. Exits 1 and
prints one line per problem if any rule is broken.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path

MARKETPLACE = Path(".claude-plugin") / "marketplace.json"
MANIFEST = Path(".claude-plugin") / "plugin.json"

# Plugins that are one product: listed together, same version, tagged together.
# None today: the macOS and Windows builds of Varist Skill Scan are released
# separately, so the Windows build can wait for Windows testing (see RELEASING.md).
RELEASE_GROUPS: list[tuple[str, ...]] = []


def check(
    root: Path, release_groups: Sequence[Sequence[str]] = RELEASE_GROUPS
) -> list[str]:
    """Return every rule broken by the repository at ``root``, in a stable order."""
    marketplace_path = root / MARKETPLACE
    if not marketplace_path.is_file():
        return [f"{MARKETPLACE.as_posix()} not found"]
    marketplace = json.loads(marketplace_path.read_text(encoding="utf-8"))

    problems: list[str] = []
    listed: set[str] = set()
    versions: dict[str, str] = {}  # only plugins whose plugin.json loaded

    for entry in marketplace.get("plugins", []):
        name = entry["name"]
        listed.add(name)
        if "version" in entry:
            problems.append(f"{name}: set version in plugin.json, not the marketplace")
        expected_source = f"./plugins/{name}"
        if entry.get("source") != expected_source:
            problems.append(
                f"{name}: source must be {expected_source}, not {entry.get('source')!r}"
            )
            continue
        manifest_path = root / "plugins" / name / MANIFEST
        if not manifest_path.is_file():
            problems.append(
                f"{name}: {expected_source}/{MANIFEST.as_posix()} not found"
            )
            continue
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("name") != name:
            problems.append(
                f"{name}: plugin.json names the plugin {manifest.get('name')!r}"
            )
        version = manifest.get("version")
        if not isinstance(version, str) or not version:
            problems.append(f"{name}: plugin.json has no version")
        else:
            versions[name] = version

    for group in release_groups:
        if not any(name in listed for name in group):
            continue
        missing = [name for name in group if name not in listed]
        if missing:
            problems.append(
                f"release group {', '.join(group)}: {', '.join(missing)} not listed"
            )
        loaded = [name for name in group if name in versions]
        if len({versions[name] for name in loaded}) > 1:
            found = ", ".join(f"{name} {versions[name]}" for name in loaded)
            problems.append(
                f"release group {', '.join(group)}: versions differ ({found})"
            )

    plugins_dir = root / "plugins"
    if plugins_dir.is_dir():
        for folder in sorted(p for p in plugins_dir.iterdir() if p.is_dir()):
            if folder.name not in listed:
                problems.append(
                    f"plugins/{folder.name} is not listed in the marketplace"
                )

    return problems


def main() -> int:
    """Check the repository in the current directory and report to stderr."""
    problems = check(Path.cwd())
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
