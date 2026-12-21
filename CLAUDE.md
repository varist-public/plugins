# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this repo is

`varist-public/plugins`: Varist's public Claude Code plugin marketplace, named
`varist` in `.claude-plugin/marketplace.json`. Everything here is public. Never
commit credentials, internal hostnames, customer data, or links to private Varist
systems, and never commit malware samples or their content.

## Layout

- `.claude-plugin/marketplace.json`: one entry per plugin, `"source": "./plugins/<name>"`.
- `plugins/<name>/`: `.claude-plugin/plugin.json`, `hooks/`, `skills/`, `scripts/`,
  `README.md`, `CHANGELOG.md`.
- Varist Skill Scan ships as two plugins, `varist-skill-scan` (macOS; Linux untested;
  Python, stdlib only, Python 3.9+) and `varist-skill-scan-windows` (Windows
  PowerShell 5.1, nothing to install). They are one product, but versioned and
  released separately: the Windows build may lag the macOS one until it is tested
  on Windows. See "Varist Skill Scan builds" in `RELEASING.md`.

## Rules

- Branch and PR flow, merge strategy and release tags: `CONTRIBUTING.md`.
- Run the local gate in `CONTRIBUTING.md` before opening a PR. Dev tooling
  (`pyproject.toml`, `scripts/`, `tests/`) is never shipped in a plugin; plugin
  runtimes stay stdlib-only Python and Windows PowerShell 5.1.
- Manifests: `author` and marketplace `owner` name Varist, never a person or a
  personal email address. `license` is `Apache-2.0`.
- Release tags are `{plugin}--v{version}`, created with `claude plugin tag --push`.
