# Changelog

All notable changes to `varist-skill-scan` are recorded here. Varist Skill Scan
ships as two plugins, `varist-skill-scan` (macOS) and
`varist-skill-scan-windows`, versioned and released separately: the Windows build
may lag behind the macOS one.

## 0.3.1 - 2026-12-23

The Windows build does not have these fixes as of this release.

- **Background results stay in their own session.** A finished background check is
  reported in the session that started it, as a status line, and Claude is no longer
  asked to repeat it in the middle of other work. A skill found unsafe is still
  reported at once, in whichever session is active. A summary with skills that could
  not be checked says how to try again.
- **Plugin skills get the full analysis.** The uploaded file is named without the colon
  in `plugin:skill` (and other characters Windows does not allow in file names), which
  the full analysis refused, so plugin skills came back "unknown" instead of a verdict.
- **A new session does not send every plugin again.** Claude Code's own marker files in
  a plugin folder (`.in_use/` and `.orphaned_at`) are left out of the check, so they no
  longer change a plugin's fingerprint. Only exact markers are left out, at most 32
  per plugin. A plugin whose folder held markers at its last check is
  analysed once more after the upgrade.
- **Checks running at the same time keep each other's results.** Two that finished
  together could lose a verdict, so that skill was sent again, or a result waiting to be
  told.
- **A verdict that cannot be saved** still applies to the skill being checked.

## 0.3.0 - 2026-12-18

First release in the Varist plugin marketplace, for macOS. It replaces the zip
preview 0.2.1; see "Moving from the zip preview" in the README.

- Install from the `varist` marketplace (`/plugin install varist-skill-scan@varist`).
  Licensed under Apache-2.0.
- **Errors ask.** An unexpected error, or a hook running out of time, asks before the
  skill runs instead of letting it run.
- **The whole skill is checked.** Tool folders such as `.git`, `node_modules`, `.venv`
  and `__pycache__` are now packed with the skill, within a size cap. Skills that hold
  them get a new fingerprint and are checked once more after the upgrade.
- **Nothing outside the skill is read.** A skill with a link that leads out of it
  is not uploaded; Claude Code asks before using it.
- **The right skill is checked.** A `plugin:skill` name is checked against that plugin's
  own install. A skill whose declared name cannot be read with certainty is checked for
  every bare skill name, so it cannot pass for a built-in.
- **Text from a skill reaches Claude quoted**, as data: the analysis summary and skill
  names.
- **A manual scan reports a result that is still pending**: it prints `PENDING` and
  exits 3.
- **Python 3.9 or later.** Without it, the plugin says so at startup and asks before
  Claude loads a skill, instead of failing silently.
- **Verdicts and the state of background checks** in `~/.cache/varist-skill-scan/` are
  written readable only by you (they were readable by others on most Macs), and a
  damaged `verdicts.json` no longer stops the startup check.
- **Moving from the preview works.** Background results the preview left behind no
  longer break the next prompt.
