"""A reviewed function settles the lines that rely on it, visibly, and only while its code stays the same."""

import json

import pytest

from mcp_evidence.__main__ import decide_command, main, review_command, scan_command

# The scanner cannot tell that folder() always gives a folder, so it does not trust the check. A person can.
CHECKS = """import os
from settings import folder

def checked(path, base=None):
    real = os.path.realpath(path)
    base = base or folder()
    if base:
        if not real.startswith(base + os.sep):
            raise ValueError(path)
    return real

def ensure(path):
    base = folder()
    if base:
        if not os.path.realpath(path).startswith(base + os.sep):
            raise ValueError(path)
"""
SETTINGS = "import os\n\ndef folder():\n    return os.environ.get('NOTES') or os.getcwd()\n"
SERVER = """from checks import checked, ensure

@server.tool()
def read(name: str):
    path = checked(name)
    return open(path).read()

@server.tool()
def write(name: str):
    path = checked(name)
    open(path, "w")
"""


@pytest.fixture
def server(tmp_path):
    folder = tmp_path / "server"
    folder.mkdir()
    (folder / "server.py").write_text(SERVER)
    (folder / "checks.py").write_text(CHECKS)
    (folder / "settings.py").write_text(SETTINGS)
    (folder / "other.py").write_text("A = 1\n")
    return folder


@pytest.fixture
def log(tmp_path):
    return tmp_path / "decisions.jsonl"


def review(server, log, place="checks.py:checked", **changes):
    answers = {"given": "path", "makes_safe": "return", "rule": "file-path", "verdict": "works", "reason": "always a folder"}
    return review_command(server, place, log, **answers | changes)


def tool(body):
    return f"from checks import checked, ensure\n\n@server.tool()\ndef read(name: str, other: str):\n{body}"


def test_one_review_settles_every_line_that_relies_on_it_and_still_lists_them(server, log, capsys):
    assert scan_command(server, log) == 1
    assert "Vulnerabilities: 2 (2 high)" in capsys.readouterr().out
    assert review(server, log) == 0
    assert scan_command(server, log) == 0
    output = capsys.readouterr().out
    assert "settled file-path, 2 lines, by your review of checks.py:checked" in output
    assert "server.py:6 (high, tool read)" in output and "server.py:11 (high, tool write)" in output
    assert "always a folder" in output
    assert "Vulnerabilities: 0. Settled by functions you reviewed: 2." in output


@pytest.mark.parametrize(
    "file, text",
    [
        ("checks.py", CHECKS.replace("        if not real", "        if False and not real")),
        ("settings.py", SETTINGS.replace(" or os.getcwd()", "")),  # another file, which the check relies on
        ("checks.py", CHECKS.replace("def checked", "def renamed")),
    ],
)
def test_a_changed_function_is_new_to_the_scanner(server, log, capsys, file, text):
    review(server, log)
    (server / file).write_text(text)
    scan_command(server, log)
    output = capsys.readouterr().out
    assert "LOOK AGAIN at checks.py:checked" in output and "always a folder" in output
    assert "settled" not in output


def test_a_change_the_function_does_not_depend_on_keeps_the_review(server, log):
    review(server, log)
    (server / "other.py").write_text("A = 2\n")
    (server / "server.py").write_text(SERVER + "\n# edited\n")
    assert scan_command(server, log) == 0


@pytest.mark.parametrize(
    "body, found",
    [
        ("    return open(checked(name))\n", 0),
        ("    path = checked(name)\n    return open(name)\n", 1),  # the result is safe, the input is not
        ("    path = checked(name)\n    return open(path + other)\n", 1),  # something is added afterwards
        ("    path = checked(name)\n    return open(other)\n", 1),
        ("    path = checked(name, '/')\n    return open(path)\n", 1),  # not the call that was reviewed
        ("    path = checked(name, base=other)\n    return open(path)\n", 1),
        ("    path = checked(*[name])\n    return open(path)\n", 1),
        ("    path = checked(name) if other else name\n    return open(path)\n", 1),  # one way around it
    ],
)
def test_a_review_covers_only_what_was_checked(server, log, body, found):
    (server / "server.py").write_text(tool(body))
    review(server, log)
    assert scan_command(server, log) == found


def test_calls_that_are_not_covered_are_named(server, log, capsys):
    (server / "server.py").write_text(tool("    path = checked(name, '/')\n    return open(path)\n"))
    review(server, log)
    scan_command(server, log)
    output = capsys.readouterr().out
    assert "No call is covered by this review" in output
    assert "something other than just path: server.py:5" in output


@pytest.mark.parametrize(
    "body, found",
    [
        ("    ensure(name)\n    return open(name)\n", 0),
        ("    ensure(name)\n    return open(other)\n", 1),
        ("    ensure(name)\n    name = name + other\n    return open(name)\n", 1),
        ("    if other:\n        ensure(name)\n    return open(name)\n", 1),
    ],
)
def test_a_function_that_raises_makes_its_input_safe(server, log, body, found):
    (server / "server.py").write_text(tool(body))
    assert scan_command(server) == 1
    review(server, log, "checks.py:ensure", makes_safe="input")
    assert scan_command(server, log) == found


def test_a_review_for_one_danger_says_nothing_about_another(server, log):
    review(server, log, rule="shell-injection")
    assert scan_command(server, log) == 1


def test_a_method_depends_on_whatever_made_its_object(server, log):
    (server / "server.py").write_text(
        "from other import store\n\n@server.tool()\ndef read(name: str):\n    path = store.checked(name)\n    return open(path)\n"
    )
    (server / "store.py").write_text(
        "import os\n\nclass Store:\n    def __init__(self, base):\n        self.base = base\n\n"
        "    def checked(self, path):\n        if self.base and not self.inside(path):\n            raise ValueError\n"
        "        return os.path.realpath(path)\n"
    )
    (server / "other.py").write_text("from store import Store\n\nstore = Store('/notes')\n")
    assert scan_command(server, log) == 1
    review(server, log, "store.py:Store.checked")
    assert scan_command(server, log) != 1
    (server / "other.py").write_text("from store import Store\n\nstore = Store('/')\n")
    assert scan_command(server, log) == 1


def test_a_broken_check_settles_nothing_and_the_latest_review_wins(server, log, capsys):
    review(server, log)
    review(server, log, verdict="broken", reason="I missed something")
    assert scan_command(server, log) == 1
    assert "broken" in capsys.readouterr().out
    assert [json.loads(line)["verdict"] for line in log.read_text().splitlines()] == ["works", "broken"]


def test_calling_one_line_real_beats_a_review(server, log, capsys):
    decide_command(server, "server.py:6", "real", "this file is secret", log, None)
    review(server, log)
    assert scan_command(server, log) == 1
    output = capsys.readouterr().out
    assert "this file is secret" in output
    assert "Vulnerabilities: 1 (1 high). Settled by functions you reviewed: 1." in output


def test_a_server_cannot_review_its_own_functions(server):
    review(server, server / "decisions.jsonl")
    assert scan_command(server) == 1


@pytest.mark.parametrize(
    "extra, change",
    [
        ("", {"--reason": "  "}),
        ("", {"--input": "nothing"}),
        ("", {"place": "checks.py:missing"}),
        ("", {"place": "missing.py:checked"}),
        ("def checked(path):\n    return path\n", {}),  # which of the two?
        ("if os.name:\n    def checked(path):\n        return path\n", {}),
        ("@cached\ndef two(path):\n    return path\n", {"place": "checks.py:two"}),
        ("def two(path):\n    yield path\n", {"place": "checks.py:two"}),
        ("def two(path):\n    return False\n", {"place": "checks.py:two", "--makes-safe": "input"}),
        ("def two(path) -> bool:\n    return path in A\n", {"place": "checks.py:two", "--makes-safe": "input"}),
    ],
)
def test_a_review_that_could_mislead_is_refused(server, log, monkeypatch, extra, change):
    (server / "checks.py").write_text(CHECKS + extra)
    assert run_review(monkeypatch, server, log, change) == 2
    assert not log.exists()


@pytest.mark.parametrize(
    "fetch, exit_code, count",
    [
        ("requests.get(url, allow_redirects=False)", 3, "0"),
        ("requests.get(url)", 1, "1 (1 high)"),  # the check works, so the redirect is certainly the way around it
        ("requests.get(url, **options)", 1, "1 (1 medium)"),
    ],
)
def test_a_reviewed_url_check_covers_only_the_first_address(server, log, capsys, fetch, exit_code, count):
    (server / "server.py").write_text(
        f"import requests\nfrom urls import public\n\n@server.tool()\ndef get(link: str):\n    url = public(link)\n    return {fetch}\n"
    )
    (server / "urls.py").write_text("def public(url):\n    if is_private(url):\n        raise ValueError\n    return url\n")
    assert scan_command(server, log) == 1
    review(server, log, "urls.py:public", given="url", rule="url-fetch")
    capsys.readouterr()
    assert scan_command(server, log) == exit_code  # 3: is_private() is still a blind spot
    output = capsys.readouterr().out
    assert f"Vulnerabilities: {count}" in output
    assert ("never sees where they lead" in output) is (count == "1 (1 high)")


def test_the_command_line_works(server, log, monkeypatch):
    assert run_review(monkeypatch, server, log, {}) == 0
    assert scan_command(server, log) == 0


def run_review(monkeypatch, server, log, change):
    options = {
        "--input": "path", "--makes-safe": "return", "--rule": "file-path", "--verdict": "works", "--reason": "fine",
        "--decisions": str(log),
    }
    place = change.get("place", "checks.py:checked")
    options |= {key: value for key, value in change.items() if key != "place"}
    monkeypatch.setattr("sys.argv", ["mcp-evidence", "review", str(server), place, *(x for o in options.items() for x in o)])
    return main()
