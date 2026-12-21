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
  `scripts/check_marketplace.py`; there is none today.
- Version files: `plugins/<name>/.claude-plugin/plugin.json` of each plugin released.
  Never the marketplace entry. No lockfile holds a plugin version.
- Changelog: `plugins/<name>/CHANGELOG.md` of each plugin released. Entries
  collect under `## Unreleased`; the release PR renames it to
  `## <version> - <YYYY-MM-DD>`. No `## Unreleased` section means nothing to release.
  (0.3.0, the first release, is the exception: its version came with the import and
  its entry was rewritten in place.)
- Bump: while below 1.0, minor for a change in what is checked or how users install
  or configure it, patch for fixes and docs.

## Release PR

One PR, titled `chore: release <plugin> <version>` (for several plugins, each with its
version: `chore: release <plugin> <version>, <plugin> <version>`), containing:

- `plugins/<name>/.claude-plugin/plugin.json`: `version`, for each plugin released.
- `plugins/<name>/CHANGELOG.md`: the version heading (docs only).

Local gate before pushing: the commands listed under "Changes" in `CONTRIBUTING.md`
(ruff, mypy, pytest, `claude plugin validate .`, `scripts/check_marketplace.py`,
`scripts/check_identities.py`).

## Varist Skill Scan builds

`varist-skill-scan` (macOS) and `varist-skill-scan-windows` are one product but are
versioned, released and tagged separately, so the macOS build can move ahead while the
Windows build waits for testing on Windows.

- A release of one build bumps only that build's `version` and `CHANGELOG.md`.
- A change to one build that the other should also get is tracked in an issue in this
  repository until both have it. Its changelog entry says the other build does not
  have it as of this release, so it stays true; when the other build gets it, that
  build's entry names the version of the first build that had it. Released changelog
  sections are not edited afterwards.
- Both builds use the same analysis service, so a change there reaches both at once.

## Before releasing

- macOS build: install from a local clone of the release branch
  (`/plugin marketplace add <path>`), then use a skill and check the result.
- Windows build: the same on a real Windows install, through each of the four hooks.
  A Windows release waits for this test.
- Nothing is shared or announced before the tags exist.

## Artifacts

| Artifact | Published by | Verify |
|---|---|---|
| Tag `<plugin>--v<version>` for each plugin released | `claude plugin tag plugins/<name> --push`, **human** | `git ls-remote --tags origin '<plugin>--v<version>'` prints one line per tag |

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
