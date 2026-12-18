#!/bin/sh
# Start the Varist Skill Scan script with a real Python 3 (Mac and Windows/Git Bash).
# Skips the Microsoft Store placeholders in WindowsApps, which only open the Store.
# After each tool call (--post) there is usually nothing to deliver: skip Python then.
if [ "$1" = "--post" ]; then
  d="${VARIST_SKILL_SCAN_DIR:-$HOME/.cache/varist-skill-scan}"
  [ -s "$d/alerts.json" ] || [ -s "$d/told.json" ] || { cat >/dev/null; exit 0; }
fi
for p in python3 python py; do
  c=$(command -v "$p" 2>/dev/null) || continue
  case "$c" in *WindowsApps*) continue ;; esac
  exec "$c" -I "$(dirname "$0")/varist_skill_scan.py" "$@"
done
msg="Varist Skill Scan is not checking skills: Python 3 is not installed. Install it from https://www.python.org/downloads/ (Windows: winget install Python.Python.3.12), then restart Claude Code."
if [ "$1" = "--session-start" ]; then
  printf '{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"%s Tell the user this once."}}\n' "$msg"
else
  echo "$msg" >&2
fi
exit 0
