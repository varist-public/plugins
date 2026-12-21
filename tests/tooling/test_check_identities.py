"""Tests for scripts/check_identities.py."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from check_identities import (
    allowed,
    check_commits,
    check_files,
    check_text,
    main,
    masked,
)

NOREPLY = "12345+someone@users.noreply.github.com"
# Built with AT so that this file holds no personal-looking address itself.
AT = "@"


def git(root: Path, *args: str, author: str = NOREPLY, committer: str = NOREPLY) -> str:
    """Run git in ``root`` with the given author and committer addresses."""
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Someone",
        "GIT_AUTHOR_EMAIL": author,
        "GIT_COMMITTER_NAME": "Someone",
        "GIT_COMMITTER_EMAIL": committer,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    result = subprocess.run(
        ["git", *args], cwd=root, env=env, check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository with one clean commit."""
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "README.md").write_text("Hello\n")
    git(tmp_path, "add", "README.md")
    git(tmp_path, "commit", "-q", "-m", "Initial commit")
    return tmp_path


def commit(
    root: Path, message: str, author: str = NOREPLY, committer: str = NOREPLY
) -> str:
    """Add an empty commit and return its id."""
    git(
        root,
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        message,
        author=author,
        committer=committer,
    )
    return git(root, "rev-parse", "HEAD")


@pytest.mark.parametrize(
    "address",
    [
        NOREPLY,
        "someone@users.noreply.github.com",
        "noreply@github.com",
        "noreply@anthropic.com",
        "Noreply@Anthropic.com",
        "git@github.com",
        "dev@example.com",
        "dev@mail.example.org",
        "dev@host.test",
        "dev@nowhere.invalid",
    ],
)
def test_allowed(address: str) -> None:
    assert allowed(address)


@pytest.mark.parametrize(
    "address",
    [
        f"someone{AT}gmail.com",
        f"someone{AT}varist.com",
        f"noreply{AT}users.noreply.github.com.evil.com",
        f"someone{AT}notexample.com",
        "",
    ],
)
def test_not_allowed(address: str) -> None:
    assert not allowed(address)


def test_masked_hides_the_local_part() -> None:
    assert masked(f"someone{AT}gmail.com") == "s***@gmail.com"
    assert masked("") == "(no address)"


def test_clean_repository_passes(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "Change\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
    assert check_files(repo) == []
    assert check_commits(repo, f"{base}..HEAD") == []


def test_personal_author_and_committer_fail(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    sha = commit(repo, "Change", author=f"a{AT}gmail.com", committer=f"c{AT}varist.com")
    problems = [str(p) for p in check_commits(repo, f"{base}..HEAD")]
    assert problems == [
        f"commit {sha[:7]} author: a***@gmail.com is not a no-reply address",
        f"commit {sha[:7]} committer: c***@varist.com is not a no-reply address",
    ]


def test_address_in_message_fails(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    sha = commit(repo, f"Change\n\nCo-Authored-By: Someone <someone{AT}varist.com>")
    problems = [str(p) for p in check_commits(repo, f"{base}..HEAD")]
    assert problems == [
        f"commit {sha[:7]} message:3: s***@varist.com is not a no-reply address"
    ]


def test_only_the_range_is_checked(repo: Path) -> None:
    commit(repo, "Old", author=f"old{AT}gmail.com")
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "New")
    assert check_commits(repo, f"{base}..HEAD") == []


def test_single_commit_range(repo: Path) -> None:
    sha = commit(repo, "Merged", author=f"a{AT}gmail.com")
    assert len(check_commits(repo, f"{sha}^!")) == 1


def test_address_in_file_fails(repo: Path) -> None:
    (repo / "docs.md").write_text(f"Line\nWrite to someone{AT}gmail.com for help.\n")
    git(repo, "add", "docs.md")
    assert [str(p) for p in check_files(repo)] == [
        "docs.md:2: s***@gmail.com is not a no-reply address"
    ]


def test_untracked_and_binary_files_are_skipped(repo: Path) -> None:
    (repo / "untracked.md").write_text(f"someone{AT}gmail.com\n")
    (repo / "blob.bin").write_bytes(b"\0someone" + AT.encode() + b"gmail.com")
    git(repo, "add", "blob.bin")
    assert check_files(repo) == []


@pytest.mark.parametrize(
    "text",
    [
        "uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "npx @anthropic-ai/claude-code@2.1.351 plugin validate .",
        "@pytest.fixture",
        "![logo](img/logo@2x.png)",
        "icon@1.5x.SVG",
    ],
)
def test_lookalikes_are_not_addresses(repo: Path, text: str) -> None:
    (repo / "ci.yml").write_text(text + "\n")
    git(repo, "add", "ci.yml")
    assert check_files(repo) == []


def test_main_reports_and_exits_1(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "Change", author=f"a{AT}gmail.com")
    monkeypatch.chdir(repo)
    assert main(["--commits", f"{base}..HEAD"]) == 1
    assert "a***@gmail.com" in capsys.readouterr().err
    assert main([]) == 0


def test_git_failure_names_the_cause(repo: Path) -> None:
    with pytest.raises(SystemExit, match="git log .* failed: .*unknown"):
        check_commits(repo, "0123456789abcdef..HEAD")


@pytest.mark.parametrize(
    "address", [f"someone{AT}company.md", f"someone{AT}2x.png.com", f"a{AT}2x.pngs"]
)
def test_only_image_names_are_skipped(address: str) -> None:
    # Only a scale suffix like @2x.png is a file name; a real domain is still checked.
    assert len(check_text(f"Mail {address} today", "f")) == 1
