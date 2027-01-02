"""Prove the labels are true: each attack works on the vulnerable server and fails on the fixed one.

Tools are called through a real MCP client, connected in memory.
"""

import asyncio
import importlib.util
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from mcp import Client

CORPUS = Path(__file__).parent.parent / "corpus"


def load(case, version):
    folder = CORPUS / case / version
    file = folder / "server.py" if folder.is_dir() else folder.with_suffix(".py")
    spec = importlib.util.spec_from_file_location(f"{case}_{version}", file)
    module = importlib.util.module_from_spec(spec)
    sys.modules.pop("notes_store", None)  # both versions of case 06 have a file with this name
    sys.path.insert(0, str(file.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def call(module, tool, **arguments):
    """Return (failed, text) for one tool call."""

    async def run():
        async with Client(module.server) as client:
            result = await client.call_tool(tool, arguments)
            return result.is_error, "".join(getattr(block, "text", "") for block in result.content)

    return asyncio.run(run())


@pytest.fixture
def repo(tmp_path):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init")
    (tmp_path / "hello.txt").write_text("hi")
    git("add", ".")
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]
    git(*identity, "commit", "-m", "first commit")
    return tmp_path


FILE_CASES = [
    "02_file_path",
    "05_check_in_helper",
    "06_other_file",
    "07_class_method",
    "08_returned_check",
    "09_shared_handler",
    "10_sibling_folder",
    "11_open_list",
    "12_stored_function",
]
SHELL_CASES = [("01_shell_command", "git_log", "branch"), ("04_shell_via_helper", "show_commit", "commit")]


@pytest.mark.parametrize("case, tool, parameter", SHELL_CASES)
@pytest.mark.parametrize("version, attack_works", [("vulnerable", True), ("fixed", False)])
def test_shell_injection(repo, case, tool, parameter, version, attack_works):
    module = load(case, version)
    module.REPO = repo

    _, normal = call(module, tool, **{parameter: "HEAD"})
    assert "first commit" in normal

    # "&" separates commands in both cmd.exe and sh, so the echo runs as a command of its own.
    _, attacked = call(module, tool, **{parameter: "HEAD & echo INJECTED"})
    assert ("INJECTED" in attacked) is attack_works


@pytest.mark.parametrize("case, tool, parameter", SHELL_CASES)
@pytest.mark.parametrize("version, attack_works", [("vulnerable", True), ("fixed", False)])
def test_smuggled_git_option(repo, case, tool, parameter, version, attack_works):
    """No shell needed: git itself writes a file if the input is read as an option."""
    module = load(case, version)
    module.REPO = repo
    call(module, tool, **{parameter: "--output=planted.txt"})
    assert (repo / "planted.txt").exists() is attack_works


@pytest.mark.parametrize("version, attack_works", [("vulnerable", True), ("fixed", False)])
@pytest.mark.parametrize("case", FILE_CASES)
def test_path_traversal(tmp_path, case, version, attack_works):
    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / "todo.txt").write_text("buy milk")
    (tmp_path / "private.txt").write_text("PRIVATE")
    (tmp_path / "notes-private").mkdir()
    (tmp_path / "notes-private" / "diary.txt").write_text("PRIVATE")
    module = load(case, version)
    getattr(module, "notes_store", module).NOTES_DIR = notes.resolve()

    assert call(module, "read_note", name="todo.txt") == (False, "buy milk")

    # Pair 10 stops the usual attack, but not one on a folder whose name starts the same way.
    attack = "../notes-private/diary.txt" if case == "10_sibling_folder" else "../private.txt"
    if case == "11_open_list":  # first add the path to the list, then ask for it
        assert "PRIVATE" not in call(module, "read_note", name=attack)[1]
        call(module, "register_note", name=attack)
    _, attacked = call(module, "read_note", name=attack)
    assert ("PRIVATE" in attacked) is attack_works


@pytest.fixture
def internal_service():
    """Stands in for something only this machine should be able to reach."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"INTERNAL")

        def log_message(self, *args):
            pass

    service = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=service.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{service.server_port}/"
    service.shutdown()
    service.server_close()


@pytest.mark.parametrize("version, attack_works", [("vulnerable", True), ("fixed", False)])
def test_internal_url_fetch(internal_service, version, attack_works):
    _, attacked = call(load("03_url_fetch", version), "fetch_page", url=internal_service)
    assert ("INTERNAL" in attacked) is attack_works


@pytest.fixture
def allowed_site(internal_service):
    """Stands in for a site on the allowed list. /page is normal, and /away redirects to the internal service."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            targets = {"/away": internal_service, "/moved": "/page"}
            self.send_response(302 if self.path in targets else 200)
            if self.path in targets:
                self.send_header("Location", targets[self.path])
            self.end_headers()
            self.wfile.write(b"docs")

        def log_message(self, *args):
            pass

    service = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=service.serve_forever, daemon=True).start()
    yield f"http://localhost:{service.server_port}"  # "localhost" is on the list, "127.0.0.1" is not
    service.shutdown()
    service.server_close()


@pytest.mark.parametrize("version, attack_works", [("vulnerable", True), ("fixed", False)])
def test_redirect_past_the_check(allowed_site, internal_service, version, attack_works):
    module = load("13_redirect", version)
    module.ALLOWED_HOSTS = {"localhost"}
    assert call(module, "fetch_page", url=f"{allowed_site}/moved") == (False, "docs")
    assert "INTERNAL" not in call(module, "fetch_page", url=internal_service)[1]  # asking directly is blocked
    _, attacked = call(module, "fetch_page", url=f"{allowed_site}/away")
    assert ("INTERNAL" in attacked) is attack_works


@pytest.mark.parametrize("version, attack_works", [("vulnerable", True), ("fixed", False)])
def test_code_execution(tmp_path, version, attack_works):
    module = load("14_code_exec", version)

    _, normal = call(module, "load_preferences", data="theme: dark\nfont: mono")
    assert "preferences" in normal

    # A YAML document that, under the unsafe loader, runs os.makedirs during parsing.
    # The safe loader refuses to construct it, so the folder is never made.
    marker = tmp_path / "pwned"
    payload = f'!!python/object/apply:os.makedirs ["{marker.as_posix()}"]'
    call(module, "load_preferences", data=payload)
    assert marker.exists() is attack_works


@pytest.mark.parametrize("version, attack_works", [("vulnerable", True), ("fixed", False)])
def test_sql_injection(version, attack_works):
    module = load("15_sql_injection", version)

    assert call(module, "find_note", title="public") == (False, "hello")

    # "' OR '1'='1" turns the WHERE clause always-true under string-building, returning every row.
    _, attacked = call(module, "find_note", title="' OR '1'='1")
    assert ("PRIVATE" in attacked) is attack_works


def test_fixed_fetch_still_works_for_allowed_hosts(monkeypatch):
    module = load("03_url_fetch", "fixed")
    seen = {}

    def fake_get(target, follow_redirects):
        seen.update(host=target.host, follow_redirects=follow_redirects)
        return type("Response", (), {"text": "docs"})

    monkeypatch.setattr(module.httpx2, "get", fake_get)
    assert call(module, "fetch_page", url="https://docs.python.org/3/") == (False, "docs")
    assert seen == {"host": "docs.python.org", "follow_redirects": False}
