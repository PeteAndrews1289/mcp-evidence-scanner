"""Input that only picks from a list is shown with low confidence. Input that becomes the value is not."""

import pytest

from mcp_evidence.scanner import scan_source


def levels(body, top="", params="x: str"):
    lines = "\n".join("    " + line for line in body.splitlines())
    source = f"import os\nfrom pathlib import Path\n{top}\n@server.tool()\ndef t({params}):\n{lines}\n"
    return [r.confidence for r in scan_source(source) if r.kind == "vulnerability"]


FIND = "def find(name):\n    for note in load_notes():\n        if note.title == name:\n            return note.path\n"


@pytest.mark.parametrize(
    "top, body",
    [
        ("", "open(FILES[x])"),
        ("", "open(load_files().get(x))"),
        ("", "open(load_files().get(x, 'todo.txt'))"),
        ("", "open([path for name, path in load_files() if name == x][0])"),
        ("", "open(next((note.path for note in load_notes() if x in note.tags), None))"),
        ("", "open('a.txt' if x == 'a' else DEFAULT)"),
        ("", "p = ROOT / FILES[x]\np.read_text()"),
        (FIND, "open(find(x))"),
        (FIND + "def outer(n):\n    return ROOT / find(n)\n", "open(outer(x))"),
    ],
)
def test_input_that_only_picks_has_low_confidence(top, body):
    assert levels(body, top) == ["low"]


@pytest.mark.parametrize(
    "top, body",
    [
        # The input is in the result as well.
        ("", "open(FILES[x] + x)"),
        ("", "open(FILES.get(x, x))"),
        ("", "open([x for note in load_notes() if note.title == x][0])"),
        ("", "open([part for part in x.split() if part in KNOWN][0])"),
        ("", "open(x if x else DEFAULT)"),
        ("", "p = FILES[x]\nif not p:\n    p = x\nopen(p)"),
        (FIND + "    return name\n", "open(find(x))"),
        # Put into something, then taken out again.
        ("", "files = []\nfiles.append(x)\nopen(files[0])"),
        ("", "files = {}\nfiles['a'] = x\nopen(files['a'])"),
        ("", "files = {}\nfiles['a']['b'] = x\nopen(files['a'])"),
        ("", "note.path = x\nopen(note.path)"),
        ("", "note.path = ROOT / x\nopen(note.path.parent)"),
        ("def make(name):\n    out = []\n    out.append(name)\n    return out[0]\n", "open(make(x))"),
        ("def make(name):\n    note = Note()\n    note.path = name\n    return note\n", "open(make(x).path)"),
        ("", "if p := x:\n    open(p)"),
        ("", "open(max(p for name in NAMES if (p := x)))"),
    ],
)
def test_input_that_becomes_the_value_does_not(top, body):
    assert len(levels(body, top)) == 1
    assert "low" not in levels(body, top)


@pytest.mark.parametrize(
    "body",
    [
        "note.path = x\nnote.path = 'a.txt'\nopen(note.path)",
        "note.path = x\nnote = other\nopen(note.path)",
        "note.title = x\nopen(note.path)",
        "files = [x]\nfiles = []\nopen(files[0])",
    ],
)
def test_input_that_was_replaced_or_is_somewhere_else(body):
    assert levels(body) == []


@pytest.mark.parametrize(
    "top, body",
    [
        ("", "if x not in ('a', 'b'):\n    raise ValueError\nopen(ROOT / x)"),
        ("KINDS = ('a', 'b')", "if x not in KINDS:\n    raise ValueError\nopen(ROOT / x)"),
        ("KINDS = frozenset({'a', 'b'})", "if x in KINDS:\n    os.system(x)"),
        ("KINDS = {'a': 1, 'b': 2}", "if x not in KINDS:\n    raise ValueError\nopen(ROOT / x)"),
        ("", "if x != 'a' and x != 'b':\n    raise ValueError\nopen(x)"),
    ],
)
def test_a_list_written_in_the_code_is_proof(top, body):
    assert levels(body, top) == []


STOP = "if x not in KINDS:\n    raise ValueError\nopen(ROOT / x)"


@pytest.mark.parametrize(
    "top, body",
    [
        # Something can change the list, or it was never fixed.
        ("KINDS = {'a'}\ndef add(k):\n    KINDS.add(k)", STOP),
        ("KINDS = {'a': 1}\ndef add(k):\n    KINDS[k] = 1", STOP),
        ("KINDS = ['a']\nKINDS += load()", STOP),
        ("KINDS = ['a']\nif more:\n    KINDS = load()", STOP),
        ("KINDS = ['a']\ndef add(k):\n    global KINDS\n    KINDS = [k]", STOP),
        ("KINDS = load()", STOP),
        ("KINDS = ['a', load()]", STOP),
        ("KINDS = {'a': 1, **load()}", STOP),
        # Another variable with the same name.
        ("KINDS = ['a']", "KINDS = load()\n" + STOP),
        # Text, not a list: "." is in "a.txt".
        ("KINDS = 'a.txt'", STOP),
        ("", STOP.replace("KINDS", "'a.txt'")),
        # The wrong way round.
        ("KINDS = ['a']", STOP.replace("not in", "in")),
        ("", "if x == 'a':\n    raise ValueError\nopen(x)"),
        ("", "if x != 'a' and strict:\n    raise ValueError\nopen(x)"),
    ],
)
def test_a_list_that_is_not_proof(top, body):
    assert len(levels(body, top)) == 1
    assert "low" not in levels(body, top)


def test_the_reason_says_where_the_choice_was_made():
    source = "@server.tool()\ndef t(x: str):\n    p = FILES[x]\n    open(p)"
    [report] = [r for r in scan_source(source) if r.kind == "vulnerability"]
    assert "chooses this value at line 3" in report.why
    assert "if an attacker can add to" in report.why


@pytest.mark.parametrize(
    "body, count",
    [
        ("a, b = x, 'b'\nopen(b)", 0),
        ("a, b = x, 'b'\nopen(a)", 1),
        ("a, b = 'a', x\na, b = b, a\nopen(a)", 1),
        ("a, *b = 'a', x\nopen(b[0])", 1),
        ("a, b = split(x)\nopen(b)", 1),
        ("a, (b, c) = 'a', ('b', x)\nopen(c)", 1),
        ("folder = ROOT\nif old:\n    x, folder = x[4:], OLD\np = (folder / x).resolve()\n"
         "if not p.is_relative_to(folder):\n    raise ValueError\nopen(p)", 0),
        ("folder = ROOT\nif old:\n    folder, x = x, 'a'\np = (folder / x).resolve()\n"
         "if not p.is_relative_to(folder):\n    raise ValueError\nopen(p)", 1),
    ],
)
def test_setting_several_variables_at_once(body, count):
    assert len(levels(body)) == count
