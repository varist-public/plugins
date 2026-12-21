# Varist plugins

Public plugins from [Varist](https://varist.com) for Claude Code.

## Install

Add the marketplace once:

```
/plugin marketplace add varist-public/plugins
```

Then install a plugin from it with `/plugin install <plugin>@varist`.

## Plugins

| Plugin | What it does | Platforms |
|---|---|---|
| [`varist-skill-scan`](plugins/varist-skill-scan) | Checks agent skills and plugins for malware before Claude Code uses them. | macOS |
| [`varist-skill-scan-windows`](plugins/varist-skill-scan-windows) | The same, built on the PowerShell that comes with Windows. | Windows |

Install the one for your system. The two Skill Scan plugins use the same analysis and aim to check skills the same way, but they are released separately: a change can reach the macOS build before the Windows build has it. Each plugin's `CHANGELOG.md` says what it has. Another difference: on Mac a verdict that finishes in the background reaches Claude at its next step, even mid-task; on Windows it arrives at the next skill use or prompt.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for how changes and releases work, and
[SECURITY.md](SECURITY.md) to report a vulnerability.

## Licence

[Apache-2.0](LICENSE).
