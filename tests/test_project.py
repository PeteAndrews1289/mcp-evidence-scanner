"""Following input across files, and admitting what could not be followed."""

import pytest

from mcp_evidence.__main__ import scan_command
from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project

UNSAFE = "def load(name):\n    return (ROOT / name).read_text()\n"
SAFE = (
    "def load(name):\n    p = (ROOT / name).resolve()\n"
    "    if not p.is_relative_to(ROOT):\n        raise ValueError\n    return p.read_text()\n"
)


def tool(body, imports=""):
    return f"{imports}\n@server.tool()\ndef t(x: str):\n    {body}\n"


def scan(files):
    return scan_project(Project(files))


def vulnerabilities(files):
    return [r for r in scan(files).reports if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "server, imports, call",
    [
        ("server.py", "from store import load", "load(x)"),
        ("server.py", "from store import load as get_note", "get_note(x)"),
        ("server.py", "import store", "store.load(x)"),
        ("app/server.py", "from .store import load", "load(x)"),
        ("app/server.py", "from . import store", "store.load(x)"),
        ("app/tools/server.py", "from ..store import load", "load(x)"),
        ("src/app/server.py", "from app.store import load", "load(x)"),
        ("src/app/server.py", "import app.store", "app.store.load(x)"),
    ],
)
def test_follows_imports(server, imports, call):
    folder = server.rsplit("/", 1)[0] + "/" if "/" in server else ""
    store = folder.replace("tools/", "") + "store.py"
    source = tool(f"return {call}", imports)
    assert len(vulnerabilities({server: source, store: UNSAFE})) == 1
    assert vulnerabilities({server: source, store: SAFE}) == []


def test_follows_a_name_passed_along_by_a_package():
    files = {
        "app/__init__.py": "",
        "app/notes/__init__.py": "from .store import load",
        "app/notes/store.py": UNSAFE,
        "app/server.py": tool("return load(x)", "from .notes import load"),
    }
    assert len(vulnerabilities(files)) == 1


def test_a_check_in_another_file_protects_the_tool():
    check = "def check(p):\n    if not p.is_relative_to(ROOT):\n        raise ValueError\n"
    body = "p = (ROOT / x).resolve()\n    check(p)\n    return p.read_text()"
    assert vulnerabilities({"server.py": tool(body, "from checks import check"), "checks.py": check}) == []


def test_functions_with_the_same_name_are_not_mixed_up():
    files = {"server.py": tool("return load(x)", "from good import load"), "good.py": SAFE, "bad.py": UNSAFE}
    assert vulnerabilities(files) == []


def test_each_file_uses_its_own_imports():
    files = {
        "server.py": tool("go(x)", "import json as runner\nfrom shell import go"),
        "shell.py": "import os as runner\ndef go(c):\n    runner.system(c)\n",
    }
    assert len(vulnerabilities(files)) == 1


def test_files_that_import_each_other_do_not_loop():
    files = {
        "server.py": tool("return a(x)", "from one import a"),
        "one.py": "from two import b\ndef a(v):\n    return b(v)\n",
        "two.py": "from one import a\ndef b(v):\n    open(v)\n    return a(v)\n",
    }
    assert len(vulnerabilities(files)) == 1


def test_evidence_names_the_other_file():
    [report] = vulnerabilities({"server.py": tool("return load(x)", "from store import load"), "store.py": UNSAFE})
    assert (report.file, report.line) == ("store.py", 2)
    assert report.steps[0] == "tool input x (line 3)"
    assert report.steps[1] == "load(name) (store.py line 1)"


@pytest.mark.parametrize(
    "call",
    ["service.run(x)", "client.get(x)", "load_workbook(x)", "eval(x)", "shutil.copy(x, 'b')", "Thing(path=x)"],
)
def test_input_we_cannot_follow_is_a_blind_spot(call):
    result = scan({"server.py": tool(f"return {call}", "import shutil\nfrom openpyxl import load_workbook")})
    assert [spot.code for spot in result.unknown_calls] == [call.split("(")[0] + "()"]


@pytest.mark.parametrize(
    "call",
    ["len(x)", "json.dumps(x)", "logger.info(x)", "', '.join(x)", "service.run('fixed')", "NoteError(x)"],
)
def test_harmless_calls_are_not_blind_spots(call):
    result = scan({"server.py": tool(f"return {call}", "import json")})
    assert not result.has_blind_spots


@pytest.mark.parametrize(
    "source",
    [
        "server.tool()(go)",
        "server.add_tool(go)",
        "@server.call_tool()\nasync def handle(name, arguments): pass",
    ],
)
def test_unknown_ways_to_register_tools_are_blind_spots(source):
    result = scan({"server.py": source})
    assert result.tools == 0
    assert len(result.unknown_tools) == 1


@pytest.mark.parametrize(
    "source, code, incomplete",
    [
        (tool("return x.upper()"), 0, False),
        (tool("return open(x).read()"), 1, False),
        ("def broken(:", 2, True),
        (tool("return service.run(x)"), 3, True),
        ("print('no tools here')", 3, True),
    ],
)
def test_exit_code_and_message(tmp_path, capsys, source, code, incomplete):
    (tmp_path / "server.py").write_text(source)
    assert scan_command(tmp_path) == code
    assert ("INCOMPLETE" in capsys.readouterr().out) is incomplete


def test_one_unsafe_line_is_shown_once_however_many_tools_reach_it(tmp_path, capsys):
    tools = "".join(f"@server.tool()\ndef t{i}(x: str):\n    return load(x)\n" for i in range(3))
    (tmp_path / "server.py").write_text(f"from store import load\n{tools}")
    (tmp_path / "store.py").write_text(UNSAFE)
    scan_command(tmp_path)
    output = capsys.readouterr().out
    assert output.count("VULNERABLE") == 1
    assert "tool t0 and 2 more" in output
    assert "Vulnerabilities: 1." in output
