"""Check that no personal email address reaches this public repository.

- Every commit in the range given with ``--commits`` has a no-reply author and
  committer address.
- Every email address in those commits' messages (``Co-Authored-By`` lines and
  the like) is on the allowlist.
- Every email address in the tracked files is on the allowlist.

The allowlist holds GitHub's no-reply addresses, ``noreply@anthropic.com`` for
Claude's co-author line, ``git@github.com`` for SSH remotes, and the reserved
example domains. Add a real address only on purpose, in a reviewed change.

Run it from the repository root: ``uv run python scripts/check_identities.py
--commits origin/main..HEAD``. Without ``--commits`` only the files are checked.
Exits 1 and prints one line per problem, with each address masked, if any is
found.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")

ALLOWED_ADDRESSES = frozenset(
    {"noreply@github.com", "noreply@anthropic.com", "git@github.com"}
)
ALLOWED_DOMAINS = (
    "users.noreply.github.com",
    "example.com",
    "example.org",
    "example.net",
    # Reserved top-level domains (RFC 2606), never a real mailbox.
    "test",
    "example",
    "invalid",
    "localhost",
)
# A match whose last part is one of these is a file name such as logo@2x.png.
FILE_EXTENSIONS = frozenset(
    {"png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "pdf", "md", "txt", "json"}
)


def allowed(address: str) -> bool:
    """Is ``address`` on the allowlist? Case is ignored."""
    address = address.lower()
    if address in ALLOWED_ADDRESSES:
        return True
    if "@" not in address:
        return False
    domain = address.rsplit("@", 1)[1]
    return any(domain == d or domain.endswith("." + d) for d in ALLOWED_DOMAINS)


def masked(address: str) -> str:
    """``address`` with all but the first letter of its local part hidden, so the
    report does not publish it again."""
    if "@" not in address:
        return "(no address)"
    local, domain = address.rsplit("@", 1)
    return f"{local[:1]}***@{domain}"


@dataclass(frozen=True)
class Problem:
    """An address that is not allowed, and where it was found."""

    where: str
    address: str

    def __str__(self) -> str:
        return f"{self.where}: {masked(self.address)} is not a no-reply address"


def check_text(text: str, where: str) -> list[Problem]:
    """Every address in ``text`` that is not allowed, by line."""
    return [
        Problem(f"{where}:{number}", match.group())
        for number, line in enumerate(text.splitlines(), start=1)
        for match in EMAIL.finditer(line)
        if match.group().rsplit(".", 1)[1].lower() not in FILE_EXTENSIONS
        and not allowed(match.group())
    ]


def git(root: Path, *args: str) -> str:
    """The output of a git command run in ``root``. Raises SystemExit with git's own
    message on failure, such as a range that is not in the clone."""
    result = subprocess.run(["git", *args], cwd=root, capture_output=True)
    if result.returncode != 0:
        error = result.stderr.decode("utf-8", errors="replace").strip()
        raise SystemExit(f"git {' '.join(args)} failed: {error}")
    return result.stdout.decode("utf-8", errors="replace")


def check_files(root: Path) -> list[Problem]:
    """Every address that is not allowed in the files git tracks under ``root``.
    Binary files (any NUL byte) and links are skipped."""
    problems: list[Problem] = []
    for name in sorted(filter(None, git(root, "ls-files", "-z").split("\0"))):
        path = root / name
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        problems += check_text(data.decode("utf-8", errors="replace"), name)
    return problems


def check_commits(root: Path, revisions: str) -> list[Problem]:
    """Every author, committer or message address that is not allowed in the
    commits that ``git log revisions`` lists."""
    log = git(root, "log", "--format=%H%x00%ae%x00%ce%x00%B%x1e", revisions)
    problems: list[Problem] = []
    for record in log.split("\x1e"):
        record = record.lstrip("\n")
        if not record:
            continue
        sha, author, committer, message = record.split("\0", 3)
        commit = f"commit {sha[:7]}"
        for role, address in (("author", author), ("committer", committer)):
            if not allowed(address):
                problems.append(Problem(f"{commit} {role}", address))
        problems += check_text(message, f"{commit} message")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    """Check the repository in the current directory and report to stderr."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--commits",
        metavar="RANGE",
        help="commits to check, as git log takes them (BASE..HEAD, or SHA^! for one)",
    )
    args = parser.parse_args(argv)
    root = Path.cwd()
    problems = check_files(root)
    if args.commits:
        problems += check_commits(root, args.commits)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
