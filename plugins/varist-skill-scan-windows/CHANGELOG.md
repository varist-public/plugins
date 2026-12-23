# Changelog

All notable changes to `varist-skill-scan-windows` are recorded here. Varist Skill Scan
ships as two plugins, `varist-skill-scan` (macOS) and
`varist-skill-scan-windows`, versioned and released separately: the Windows build
may lag behind the macOS one.

## 0.3.1 - 2026-12-23

The macOS build has the same fixes from its version 0.3.1, apart from two that only
this build needed: "Verdicts are kept" and "Claude is told a skill's result once".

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
  per plugin. Each plugin is analysed once more after the upgrade.
- **Verdicts are kept.** They were saved to a stray file and never read, so every use of
  a skill sent it again and a finished check was not remembered. The record of checks
  still running had the same fault. Each skill is analysed once more after the upgrade.
  You can delete any file named `System.Collections.Hashtable` left in
  `%LOCALAPPDATA%\varist-skill-scan\` or in a project folder.
- **Checks running at the same time no longer fail** or lose each other's verdicts,
  or results waiting to be told, when they save.
- **A verdict that cannot be saved** still applies to the skill being checked.
- **Claude is told a skill's result once**, not again at every later use of that skill.

## 0.3.0 - 2026-12-18

First release in the Varist plugin marketplace, for Windows (Windows PowerShell 5.1).
It replaces the zip preview 0.2.2; see "Moving from the zip preview" in the README.

- Install from the `varist` marketplace
  (`/plugin install varist-skill-scan-windows@varist`). Renamed from
  `varist-skill-scan` to `varist-skill-scan-windows`; the setup messages use the new
  name. Licensed under Apache-2.0.
- **Errors ask.** An unexpected error, or a hook running out of time, asks before the
  skill runs instead of letting it run.
- **The whole skill is checked.** Tool folders such as `.git`, `node_modules`, `.venv`
  and `__pycache__` are now packed with the skill, within a size cap. Skills that hold
  them get a new fingerprint and are checked once more after the upgrade.
- **Nothing outside the skill is read.** A skill with a link or junction that leads out of it
  is not uploaded; Claude Code asks before using it.
- **The right skill is checked.** A `plugin:skill` name is checked against that plugin's
  own install. A skill whose declared name cannot be read with certainty is checked for
  every bare skill name, so it cannot pass for a built-in.
- **Text from a skill reaches Claude quoted**, as data: the analysis summary and skill
  names.
- **A manual scan reports a result that is still pending**: it prints `PENDING` and
  exits 3.
- **State files** in `%LOCALAPPDATA%\varist-skill-scan\` are written whole, so a hook
  cut short cannot leave a damaged file.
