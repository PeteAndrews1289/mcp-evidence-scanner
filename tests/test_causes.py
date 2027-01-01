"""Findings are listed together only when the same value, put together in the same place, reaches all of them."""

import pytest

from mcp_evidence.__main__ import decide_command, scan_command
from mcp_evidence.decisions import by_cause, group
from mcp_evidence.scanner import scan_source

IMPORTS = "import os\nimport shutil\nfrom pathlib import Path\nNOTES = Path('notes')\nLOGS = Path('logs')\n"


def causes(source):
    """The code on each line, for each cause."""
    findings = [f for f in group(scan_source(IMPORTS + source)) if f.kind == "vulnerability"]
    return sorted(sorted(f.best.code for f in cause) for cause in by_cause(findings))


SHARED = {
    "one helper chooses the path for two tools": """
def where(name):
    if os.path.isabs(name):
        return name
    return os.path.join('notes', name)
@server.tool()
def read(name: str):
    path = where(name)
    open(path)
@server.tool()
def remove(file: str):
    target = where(file)
    os.unlink(target)
""",
    "one variable is used twice": """
@server.tool()
def move(name: str):
    path = NOTES / name
    open(path)
    path.unlink()
""",
    "the same input is used twice": """
@server.tool()
def move(path: str):
    open(path)
    os.unlink(path)
""",
    "converting a path does not change where it points": """
@server.tool()
def move(name: str):
    path = NOTES / name
    open(str(path))
    Path(path).resolve().unlink()
""",
    "two tools share a helper that opens and deletes": """
def drop(path):
    open(path)
    os.unlink(path)
@server.tool()
def one(a: str):
    drop(a)
@server.tool()
def two(b: str):
    drop(b)
""",
    "either branch could have set the path": """
@server.tool()
def move(name: str, log: bool):
    if log:
        path = LOGS / name
    else:
        path = NOTES / name
    open(path)
    os.unlink(path)
""",
    "a helper that calls itself": """
def drop(path, again):
    open(path)
    os.unlink(path)
    if again:
        drop(path, False)
@server.tool()
def one(name: str, again: bool):
    drop(name, again)
""",
    "the same field of what a helper returned": """
def parse(text):
    return Request(text)
@server.tool()
def one(a: str):
    request = parse(a)
    open(request.path)
    os.unlink(request.path)
""",
}

SEPARATE = {
    "different folders": """
@server.tool()
def both(name: str):
    open(NOTES / name)
    os.unlink(LOGS / name)
""",
    "a shared helper cleans the name, but the path is made later": """
def clean(name):
    return name.strip()
@server.tool()
def read(name: str):
    open(NOTES / clean(name))
@server.tool()
def remove(name: str):
    os.unlink(LOGS / clean(name))
""",
    "one tool goes around the helper": """
def where(name):
    return os.path.join('notes', name)
def load(path):
    open(path)
@server.tool()
def read(name: str):
    load(where(name))
@server.tool()
def raw(name: str):
    load(name)
@server.tool()
def remove(name: str):
    os.unlink(where(name))
""",
    "one tool uses the helper and also goes around it": """
def where(name):
    return os.path.join('notes', name)
def load(path):
    open(path)
@server.tool()
def read(name: str):
    load(where(name))
    load(name)
@server.tool()
def remove(name: str):
    os.unlink(where(name))
""",
    "the path may have been replaced": """
def where(name):
    return os.path.join('notes', name)
@server.tool()
def read(name: str, other: str, raw: bool):
    path = where(name)
    open(path)
    if raw:
        path = other
    os.unlink(path)
""",
    "different fields": """
def parse(text):
    return Request(text)
@server.tool()
def one(a: str):
    request = parse(a)
    open(request.source)
    os.unlink(request.target)
""",
    "different fields, inside a helper": """
def move(request):
    open(request.source)
    os.unlink(request.target)
@server.tool()
def one(a: str):
    move(Request(a))
""",
    "a helper that is called again with another path": """
def load(path):
    open(path)
@server.tool()
def one(a: str, b: str):
    path = NOTES / a
    load(path)
    load(LOGS / a)
    os.unlink(path)
""",
    "in one place the input only picks the path": """
def where(name):
    return os.path.join('notes', name)
@server.tool()
def one(name: str):
    open(where(name))
@server.tool()
def two(name: str):
    os.unlink(where(KNOWN[name]))
""",
    "different entries": """
@server.tool()
def one(arguments: dict):
    open(arguments['source'])
    os.unlink(arguments['target'])
""",
    "a helper that fetches different entries": """
def get(arguments, key):
    return arguments[key]
@server.tool()
def one(arguments: dict):
    open(get(arguments, 'source'))
    os.unlink(get(arguments, 'target'))
""",
    "a helper that returns two values": """
def split(text):
    return text.split(',')
@server.tool()
def one(text: str):
    source, target = split(text)
    open(source)
    os.unlink(target)
""",
    "two objects of one class": """
class Request:
    def __init__(self, path):
        self.path = path
@server.tool()
def one(a: str):
    first = Request(a)
    open(first.path)
@server.tool()
def two(a: str):
    second = Request(a)
    os.unlink(second.path)
""",
    "the path was extended": """
@server.tool()
def one(name: str):
    path = NOTES / name
    open(path)
    path /= 'more'
    os.unlink(path)
""",
    "copying to one path from another": """
@server.tool()
def one(source: str, target: str):
    open(source)
    shutil.copy(source, target)
""",
}


@pytest.mark.parametrize("source", SHARED.values(), ids=SHARED)
def test_same_cause(source):
    [lines] = causes(source)
    assert len(lines) == 2


@pytest.mark.parametrize("source", SEPARATE.values(), ids=SEPARATE)
def test_not_the_same_cause(source):
    assert [len(lines) for lines in causes(source)] == [1, 1]


def test_different_dangers_are_kept_apart():
    source = "import requests\n@server.tool()\ndef one(x: str):\n    open(x)\n    requests.get(x)\n"
    assert len(causes(source)) == 2


SERVER = """import os
def where(name):
    if name.startswith('-'):
        raise ValueError
    return name
@server.tool()
def one(name: str):
    open(where(name))
@server.tool()
def two(name: str):
    path = where(name)
    os.unlink(path)
@server.tool()
def three(name: str):
    path = where(name)
    os.remove(path)
"""


@pytest.fixture
def server(tmp_path):
    folder = tmp_path / "server"
    folder.mkdir()
    (folder / "server.py").write_text(SERVER)
    return folder


def test_every_line_is_still_shown_and_counted(server, capsys):
    assert scan_command(server) == 1
    output = capsys.readouterr().out
    assert output.count("VULNERABLE") == 1
    assert "same cause, 2 more: the value comes from where() (server.py:2)" in output
    for line in (8, 12, 16):
        assert f"server.py:{line}" in output
    assert "Vulnerabilities: 3 (" in output and "Separate causes: 1." in output


def test_a_decision_covers_one_line_of_the_group(server, tmp_path, capsys):
    log = tmp_path / "log.jsonl"
    decide_command(server, "server.py:8", "false-alarm", "never registered", log, None)
    capsys.readouterr()
    assert scan_command(server, log) == 1
    output = capsys.readouterr().out
    assert "same cause, 1 more" in output
    assert "Vulnerabilities: 2 (" in output and "Dismissed by you: 1." in output


def test_an_earlier_decision_is_shown_next_to_its_own_line(server, tmp_path, capsys):
    log = tmp_path / "log.jsonl"
    decide_command(server, "server.py:16", "false-alarm", "never registered", log, None)
    (server / "server.py").write_text(SERVER + "# edited\n")
    capsys.readouterr()
    assert scan_command(server, log) == 1
    lines = capsys.readouterr().out.splitlines()
    [place] = [i for i, line in enumerate(lines) if line.startswith("    server.py:16")]
    assert "LOOK AGAIN" in lines[place + 1]


def test_the_most_worrying_line_comes_first(tmp_path, capsys):
    source = """import os
@server.tool()
def one(name: str):
    if name.startswith('-'):
        print('odd')
    os.unlink(name)
    helper(name)
def helper(name):
    if odd(name):
        raise ValueError
    open(name)
"""
    (tmp_path / "server.py").write_text(source)
    scan_command(tmp_path)
    output = capsys.readouterr().out
    first_finding = next(line for line in output.splitlines() if line.startswith("VULNERABLE"))
    assert "(confidence: high)" in first_finding
    assert "server.py:11 (medium, tool one)" in output
