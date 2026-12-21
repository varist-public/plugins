# Contributing

## Layout

Each plugin lives in its own folder under `plugins/<name>/` with its manifest in
`plugins/<name>/.claude-plugin/plugin.json`. The marketplace at
`.claude-plugin/marketplace.json` lists every plugin with `"source": "./plugins/<name>"`.
A plugin's `README.md` and `CHANGELOG.md` sit in its folder.

## Changes

The repository uses OneFlow on `main`:

- `main` is the only long-lived branch and always releasable.
- Work happens on short-lived branches cut from `main`: `feat/`, `fix/`, `chore/` or
  `docs/` followed by a short description.
- Every change reaches `main` through a pull request that passes CI and is approved
  by a code owner (see `.github/CODEOWNERS`). Pull requests are squash-merged, and
  the branch is deleted after the merge.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
- This repository is public, so commits use your GitHub no-reply address
  (`git config user.email "<id>+<login>@users.noreply.github.com"`; GitHub shows yours
  under Settings, Emails), and so does a merge. CI fails on any other address in a
  commit's author, committer or message, or in a file.
  The check also runs after each merge to `main`, where GitHub writes the squash
  commit. If it fails there, the address is already public: tell a maintainer, who
  decides whether to rewrite `main` (a force-push, so never on your own).

Before opening a pull request, run the same checks as CI (CI also runs the tests
on Python 3.9 and on macOS):

```
uv sync --locked
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
claude plugin validate .
uv run python scripts/check_marketplace.py
uv run python scripts/check_identities.py --commits origin/main..HEAD
```

Tests for the Windows build are Pester 5 tests in `tests/powershell/`. CI runs them under
Windows PowerShell 5.1; on Windows, run them locally with
`Invoke-Pester -Path tests/powershell`.

`scripts/check_marketplace.py` adds rules that `claude plugin validate` does not
have: each entry points at `./plugins/<name>` with a matching `plugin.json`,
`version` is set in `plugin.json` only, every plugin folder is listed, and the
plugins of one release group (listed in the script) carry the same version.

## Releases

The full procedure is in [RELEASING.md](RELEASING.md). In short: users get a new
version as soon as its pull request is merged, because the marketplace serves `main`.
Each release is then marked with one tag per plugin, in the form
`{plugin}--v{version}` (for example `varist-skill-scan--v0.3.0`). A release:

1. Sets the new `version` in the plugin's `plugin.json` (never in the marketplace
   entry) and adds a `CHANGELOG.md` entry, in a pull request.
2. After the merge, tags the merge commit from `main`:

   ```
   claude plugin tag plugins/<name> --push
   ```

Plugins that must ship together can form a release group: they carry the same
version and are tagged together on the same commit, one `claude plugin tag` per
plugin. There is none today. The macOS and Windows builds of Varist Skill Scan are
released separately, and the Windows build may lag behind; see "Varist Skill Scan
builds" in [RELEASING.md](RELEASING.md).

## Licence

By contributing you agree that your contribution is licensed under the
[Apache-2.0](LICENSE) licence of this repository.
