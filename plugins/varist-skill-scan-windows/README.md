# Varist Skill Scan for Claude Code on Windows (early preview)

Every agent skill and plugin is checked by Varist Skill Scan when Claude Code first uses it.

- **Malicious**: blocked, with the reason.
- **Suspicious**: Claude Code asks you first.
- **Clean**: runs as normal.

The skill is never run during the check. Only the zipped skill is sent to Varist (console.varist.io).

**This is the Windows version** (Windows 10 or 11). It uses the PowerShell built into Windows, so there is nothing else to install. A separate Mac version is available.

## Before you start

- **A Varist API key.** Self-service, about two minutes; it starts a time-limited trial:
  1. Create an account at [console.varist.io/register](https://console.varist.io/register).
  2. In the console, open **Settings**, then **API keys**, and create a key.
  3. Give it **files:read** and **files:write** access (the URL options are not needed).
  4. Copy the key. You paste it into Claude Code during the install below.

## Install (2 minutes)

1. In Claude Code, add the Varist marketplace:
   ```
   /plugin marketplace add varist-public/plugins
   ```
2. Then run:
   ```
   /plugin install varist-skill-scan-windows@varist
   ```
   Claude Code asks for your **Varist API key**. Paste it into that dialog (never into the chat) and confirm.
3. Restart Claude Code.

To change the key or settings later: run `/plugin`, open `varist-skill-scan-windows` under Installed, and choose Configure.

## What it does

| When | What happens |
|---|---|
| Claude Code starts | New or changed skills and plugins are checked in the background. Startup is not delayed. |
| Claude uses a skill | Checked when it loads. Known threats are blocked in seconds. |
| You type `/skill-name` | Checked before your prompt goes through. |
| A background check finishes | Claude is told at its next step, even in the middle of a long task, and you see the result. |
| You say "scan my skills" | Every installed skill is checked in the background. |

Known threats are stopped in seconds. By default you never wait: a new skill runs while the full analysis finishes in the background (usually about a minute). If it turns out malicious, you get a Windows notification, Claude is told, and the skill is blocked from then on. An unchanged skill is not checked again.

**Strict mode** closes that gap: the first use of a new skill waits for the full verdict, so nothing runs before it is checked. Skills already checked stay instant. To turn it on: run `/plugin`, open `varist-skill-scan-windows` under Installed, choose Configure and set Strict mode to on. Recommended where security matters more than speed.

Skills you already had are checked the first time they are used. To check them all now, say **"scan my skills"** to Claude. It runs in the background and never blocks you.

## Security

- **Your API key** goes into Claude Code's own install dialog and is kept in Claude Code's own secure store. The plugin never writes it to disk, never logs it and never shows it to Claude.
- **What is sent:** only the zipped skill, over HTTPS, to console.varist.io. Nothing else from your machine or your conversations.
- **Nothing is run:** Varist analyses the skill without executing it.
- **Stored on your PC** in `%LOCALAPPDATA%\varist-skill-scan\`: verdicts, an audit log of every check, and the state of background checks. No secrets.

## Known limits (preview)

- A skill's one-line description is read by Claude Code at startup, before the check.
- Unless strict mode is on, the first use of a brand-new skill is not held back while the full analysis runs. If it then turns out malicious, Claude is told to stop following it.
- Code a skill downloads while it runs (for example with `npx`) is not checked.
- Skills built into Claude Code are not checked.
- If Varist can't be reached, you are asked instead of blocked.

## Early preview: please report

This Windows version is new. If something looks wrong, send us:
- what you did and what Claude Code showed,
- the files `worker.log` and `audit.log` from `%LOCALAPPDATA%\varist-skill-scan\` (they contain no secrets).

If your company blocks PowerShell scripts with a group policy, the checks cannot run; you are then not protected, so tell us.

## Remove

```
/plugin uninstall varist-skill-scan-windows@varist
```
