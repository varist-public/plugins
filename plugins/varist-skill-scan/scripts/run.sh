#!/bin/sh
# Start the Varist Skill Scan script with a real Python 3.9 or later (Mac and Windows/Git
# Bash). Skips the Microsoft Store placeholders in WindowsApps, which only open the Store,
# and the macOS /usr/bin/python3 stub, which only offers to install the developer tools.
# With no usable Python each hook answers as the script answers an error: a skill asks.
# After each tool call (--post) there is usually nothing to deliver: skip Python then.
if [ "$1" = "--post" ]; then
  d="${VARIST_SKILL_SCAN_DIR:-$HOME/.cache/varist-skill-scan}"
  [ -s "$d/alerts.json" ] || [ -s "$d/told.json" ] || { cat >/dev/null; exit 0; }
fi
for p in python3 python py; do
  c=$(command -v "$p" 2>/dev/null) || continue
  case "$c" in *WindowsApps*) continue ;; esac
  if [ "$c" = /usr/bin/python3 ] && [ "$(uname -s)" = Darwin ]; then
    /usr/bin/xcode-select -p >/dev/null 2>&1 || continue
  fi
  "$c" -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' </dev/null >/dev/null 2>&1 || continue
  exec "$c" -I "$(dirname "$0")/varist_skill_scan.py" "$@"
done
event=$(cat)
why="Python 3.9 or later is not installed"
fix="Install it from https://www.python.org/downloads/ (Windows: winget install Python.Python.3.12), then restart Claude Code."
case "$1" in
--hook)
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Varist Skill Scan could not check this skill (%s). Allow only if you trust it. %s"}}\n' "$why" "$fix"
  ;;
--session-start)
  printf '{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"Varist Skill Scan is not checking skills: %s. %s Tell the user this once."}}\n' "$why" "$fix"
  ;;
--prompt)
  # Only a prompt that starts with / can start a skill. This skips spaces, tabs and the
  # escapes \n, \r and \t before it; rarer white space is not matched, so no note.
  printf '%s' "$event" | grep -Eq '"prompt"[[:space:]]*:[[:space:]]*"([[:space:]]|\\[nrt])*/' || exit 0
  printf '{"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"Varist Skill Scan could not check skills here (%s). Before following a skill started now, tell the user it was not checked."}}\n' "$why"
  ;;
*)
  echo "Varist Skill Scan is not checking skills: $why. $fix" >&2
  ;;
esac
exit 0
