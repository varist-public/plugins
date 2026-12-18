# Releasing Varist plugins

How a change in this repo reaches its users. Written to be read by people and by
release tooling, so keep the section names and keys stable.

A Claude Code marketplace on GitHub installs from the default branch and uses each
plugin's `version` in `plugin.json` to offer updates. So a version bump reaches users
as soon as the release PR is merged; the tags only mark the release for maintainers.

## Scheme

- Tag: `{plugin}--v{version}` (for example `varist-skill-scan--v0.3.0`), one per
  plugin, on the release PR's merge commit on `main`. Tags trigger no workflow.
  Plugins of one release group carry the same version and are tagged together on the
  same commit. Release groups are listed in `RELEASE_GROUPS` in
  `scripts/check_marketplace.py`; today the only one is Varist Skill Scan
  (`varist-skill-scan` and `varist-skill-scan-windows`).
- Version files: `plugins/<name>/.claude-plugin/plugin.json`, every plugin of the
  release group. Never the marketplace entry. No lockfile holds a plugin version.
- Changelog: `plugins/<name>/CHANGELOG.md`, every plugin of the release group. Entries
  collect under `## Unreleased`; the release PR renames it to
  `## <version> - <YYYY-MM-DD>`. No `## Unreleased` section means nothing to release.
  (0.3.0, the first release, is the exception: its version came with the import and
  its entry was rewritten in place.)
- Bump: while below 1.0, minor for a change in what is checked or how users install
  or configure it, patch for fixes and docs.

## Release PR

One PR, titled `chore: release <group> <version>`, containing:

- `plugins/<name>/.claude-plugin/plugin.json`: `version`, for every plugin of the group.
- `plugins/<name>/CHANGELOG.md`: the version heading (docs only).

Local gate before pushing: the commands listed under "Changes" in `CONTRIBUTING.md`
(ruff, mypy, pytest, `claude plugin validate .`, `scripts/check_marketplace.py`).

## Before releasing

- macOS: install from a local clone of the release branch
  (`/plugin marketplace add <path>`), then use a skill and check the result.
- Windows: the same on a real Windows install, through each of the four hooks.
- Nothing is shared or announced before the tags exist.

## Artifacts

| Artifact | Published by | Verify |
|---|---|---|
| Tag `<plugin>--v<version>` for each plugin of the group | `claude plugin tag plugins/<name> --push`, **human** | `git ls-remote --tags origin '<plugin>--v<version>'` prints one line per tag |

## Deploy targets

| Target | Type | How | Gate |
|---|---|---|---|
| Marketplace (`main`) | none | Users get the version from `main` once the release PR is merged. | The merge itself |

## Consumers

None.

## Rollback

Never move or delete a tag. Revert the change on `main` and release it as the next
patch version, so installed copies are offered the update.

## Gotchas

- The merge, not the tag, is what users receive. Do not merge a version bump that is
  not ready to ship.
