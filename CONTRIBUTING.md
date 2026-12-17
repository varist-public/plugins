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

Before opening a pull request, run:

```
claude plugin validate .
```

## Releases

Releases are tag-driven, one tag per plugin, in the form `{plugin}--v{version}`
(for example `varist-skill-scan--v0.3.0`). A release:

1. Sets the new `version` in the plugin's `plugin.json` and its marketplace entry,
   and adds a `CHANGELOG.md` entry, in a pull request.
2. After the merge, tags the merge commit from `main`:

   ```
   claude plugin tag plugins/<name> --push
   ```

   The command checks that `plugin.json` and the marketplace entry agree before it
   tags.

Plugins that make up one product (such as the macOS/Linux and Windows builds of
Varist Skill Scan) carry the same version and are tagged together on the same
commit.

## Licence

By contributing you agree that your contribution is licensed under the
[Apache-2.0](LICENSE) licence of this repository.
