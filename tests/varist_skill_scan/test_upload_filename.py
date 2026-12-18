"""A skill folder name cannot break the upload's multipart header."""

from __future__ import annotations

import io
import json
import threading
import zipfile
from collections.abc import Iterator
from email import message_from_bytes, policy
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from hook_runner import run


class FakeApi(BaseHTTPRequestHandler):
    """Records the upload and reports it as a known threat, so the hook ends at once."""

    uploads: list[tuple[str, bytes]] = []

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        FakeApi.uploads.append((self.headers["Content-Type"], body))
        self._answer(b'{"id": "a1"}')

    def do_GET(self) -> None:
        self._answer(b'{"status": "succeeded", "rating_flag": "CRITICAL"}')

    def _answer(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def api() -> Iterator[str]:
    """A local stand-in for the Varist API; yields its base URL."""
    FakeApi.uploads = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeApi)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize(
    ("folder", "filename"),
    [
        ('say "hi"', "say _hi_.zip"),
        ("two\r\nlines", "two__lines.zip"),
        ('evil"; name="x', "evil_; name=_x.zip"),
        ("þýðing", "þýðing.zip"),
        ("a<b>c|d?e*f", "a_b_c_d_e_f.zip"),
    ],
    ids=["quote", "crlf", "param", "non-ascii", "windows-reserved"],
)
def test_folder_name_cannot_break_the_upload(
    tmp_path: Path, api: str, folder: str, filename: str
) -> None:
    home = tmp_path / "home"
    skill = home / ".claude" / "skills" / folder
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: test\n---\n")

    proc = run(
        "--hook",
        {"tool_name": "Skill", "tool_input": {"skill": folder}},
        tmp_path / "state",
        home,
        VARIST_BASE_URL=api,
        VARIST_SKILL_SCAN_KEY="test-key",
    )

    # The stand-in reports a known threat, so the hook got through and blocks.
    assert proc.returncode == 2, proc.stderr

    [(ctype, body)] = FakeApi.uploads
    form = message_from_bytes(
        f"Content-Type: {ctype}\r\n\r\n".encode() + body, policy=policy.HTTP
    )
    assert isinstance(form, EmailMessage)
    [part] = form.iter_parts()
    assert part.get_param("name", header="content-disposition") == "file"
    assert part.get_filename() == filename
    payload = part.get_payload(decode=True)
    assert isinstance(payload, bytes)
    [entry] = zipfile.ZipFile(io.BytesIO(payload)).namelist()
    assert entry.endswith("/SKILL.md")


def test_a_plugin_skill_is_uploaded_without_the_colon(tmp_path: Path, api: str) -> None:
    """The analysis refuses a colon in a file name, as in 'plugin:skill'."""
    home = tmp_path / "home"
    root = home / ".claude" / "plugins" / "cache" / "m" / "tools" / "1.0.0"
    skill = root / "skills" / "pdf"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: pdf\n---\n")
    registry = home / ".claude" / "plugins" / "installed_plugins.json"
    registry.write_text(
        json.dumps({"plugins": {"tools@m": [{"installPath": str(root)}]}})
    )

    proc = run(
        "--hook",
        {"tool_name": "Skill", "tool_input": {"skill": "tools:pdf"}},
        tmp_path / "state",
        home,
        VARIST_BASE_URL=api,
        VARIST_SKILL_SCAN_KEY="test-key",
    )

    assert proc.returncode == 2, proc.stderr
    [(ctype, body)] = FakeApi.uploads
    form = message_from_bytes(
        f"Content-Type: {ctype}\r\n\r\n".encode() + body, policy=policy.HTTP
    )
    assert isinstance(form, EmailMessage)
    [part] = form.iter_parts()
    # A plugin skill is checked with its whole skills folder, labelled tools:skills.
    assert part.get_filename() == "tools_skills.zip"
