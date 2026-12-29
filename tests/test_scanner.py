"""Small snippets that pin down what the scanner does and does not report."""

from pathlib import Path
from textwrap import dedent, indent

import pytest

from mcp_evidence.evaluate import evaluate
from mcp_evidence.scanner import scan_source

CORPUS = Path(__file__).parent.parent / "corpus"


def scan_tool(body, params="x: str", top="", kind="vulnerability"):
    source = f"{dedent(top)}\n@server.tool()\nasync def tool({params}):\n{indent(dedent(body), '    ')}\n"
    return [report for report in scan_source(source) if report.kind == kind]


def test_score_on_the_corpus():
    """If a change moves these numbers, that should be a decision and not an accident."""
    score = evaluate(CORPUS)
    assert len(score.correct) == 10
    assert score.false_alarms == set()
    assert score.missed == set()


def test_evidence_shows_the_whole_path():
    [report] = scan_tool("import os\ncommand = 'ls ' + x\nos.system(command)")
    assert report.steps == ["tool input x (line 3)", "command (line 5)", "os.system() (line 6)"]
    assert report.code == "os.system(command)"
    assert report.confidence == "high"


@pytest.mark.parametrize(
    "body",
    [
        "from subprocess import run as go\ngo(x, shell=True)",
        "import subprocess as sp\nsp.check_output(args=f'ls {x}', shell=True)",
        "import os\ncmd = 'ls '\ncmd += x\nos.system(cmd)",
        "import os\ntry:\n    y = x\nexcept ValueError:\n    y = ''\nos.system(y)",
        "import os\nfor part in x.split():\n    os.system(part)",
        "with open(x) as f:\n    return f.read()",
        "import httpx\nasync with httpx.AsyncClient() as client:\n    await client.get(x)",
        "import httpx\nhttpx.get(f'https://{x}/status')",
        "import httpx\nhttpx.get('https://example.com' + x)",  # x could be "@evil.com"
    ],
)
def test_reports(body):
    assert len(scan_tool(body)) == 1


@pytest.mark.parametrize(
    "body",
    [
        "import subprocess\nsubprocess.run(['ls', x])",
        "import subprocess\nsubprocess.run('git status', shell=True)",
        "import os\nx = 'fixed'\nos.system(x)",
        "import httpx\nhttpx.get(f'https://api.example.com/cities/{x}')",
        "import httpx\nurl = 'https://api.example.com/cities/' + x\nhttpx.get(url)",
        "import httpx\nhttpx.get('https://api.example.com/search', params={'q': x})",
        "p = (ROOT / x).resolve()\nif p.is_relative_to(ROOT):\n    return p.read_text()",
    ],
)
def test_safe_code_is_a_capability_not_a_vulnerability(body):
    assert scan_tool(body) == []
    assert len(scan_tool(body, kind="capability")) == 1


def test_host_from_a_module_constant():
    body = "import httpx\nhttpx.get(f'{API}/alerts/{x}')"
    assert scan_tool(body, top="API = 'https://api.weather.gov'") == []
    # A constant built from other constants is still fixed...
    assert scan_tool(body, top="V = 'v2'\nAPI = f'https://api.weather.gov/{V}'") == []
    # ...but not one that comes from somewhere we cannot see.
    assert len(scan_tool(body, top="API = f'https://{load_host()}'")) == 1


@pytest.mark.parametrize("annotation", ["int", "float | None", "Literal['a', 'b']", "Context"])
def test_types_that_cannot_carry_an_attack(annotation):
    assert scan_tool("import os\nos.system(f'head -n {x}')", params=f"x: {annotation}") == []


@pytest.mark.parametrize(
    "body",
    [
        # No resolve(): "notes/../secret" still counts as being "inside" notes.
        "p = ROOT / x\nif not p.is_relative_to(ROOT):\n    raise ValueError\nreturn p.read_text()",
        # "and" needs both parts to fail, so an attacker only has to satisfy one of them.
        "p = (ROOT / x).resolve()\nif not p.is_relative_to(ROOT) and strict:\n    raise ValueError\nreturn p.read_text()",
        # The checked variable is not the one being opened.
        "p = (ROOT / x).resolve()\nif not p.is_relative_to(ROOT):\n    raise ValueError\nreturn open(x).read()",
    ],
)
def test_broken_checks_are_still_reported_with_lower_confidence(body):
    [report] = scan_tool(body)
    assert report.confidence == "medium"
    assert "may already block this" in report.why


def test_a_check_that_only_logs_protects_nothing():
    body = "p = (ROOT / x).resolve()\nif not p.is_relative_to(ROOT):\n    print('bad')\nreturn p.read_text()"
    [report] = scan_tool(body)
    assert report.confidence == "high"


def test_functions_no_tool_calls_are_ignored():
    assert scan_source("import os\ndef helper(x):\n    os.system(x)") == []


def test_evidence_follows_input_into_a_helper():
    [report] = scan_tool("return go(f'ls {x}')", top="import os\ndef go(command):\n    os.system(command)")
    assert report.tool == "tool"
    assert report.steps == ["tool input x (line 5)", "go(command) (line 2)", "os.system() (line 3)"]


@pytest.mark.parametrize(
    "top, body",
    [
        ("def go(folder, command):\n    os.system(command)", "go(ROOT, x)"),
        ("def go(folder, command):\n    os.system(command)", "go(command=x, folder=ROOT)"),
        ("def go(*parts):\n    os.system(' '.join(parts))", "go('ls', '-l', x)"),
        ("def go(**options):\n    os.system(options['command'])", "go(command=x)"),
        ("async def go(command):\n    os.system(command)", "await go(x)"),
        ("def outer(a):\n    inner(a)\ndef inner(b):\n    os.system(b)", "outer(x)"),
        ("def go(command, tries):\n    os.system(command)\n    go(command, tries - 1)", "go(x, 3)"),  # recursive
    ],
)
def test_reports_through_helpers(top, body):
    assert len(scan_tool(body, top="import os\n" + top)) == 1


@pytest.mark.parametrize(
    "top, body",
    [
        # The input lands in `folder`, which never reaches the shell.
        ("def go(folder, command):\n    print(folder)\n    os.system(command)", "go(x, 'ls')"),
        # A check made by the tool still counts inside the helper...
        (
            "def load(p):\n    return p.read_text()",
            "p = (ROOT / x).resolve()\nif not p.is_relative_to(ROOT):\n    raise ValueError\nreturn load(p)",
        ),
        # ...and so does one made by the helper itself.
        (
            "def load(name):\n    p = (ROOT / name).resolve()\n    if p.is_relative_to(ROOT):\n        return p.read_text()",
            "return load(x)",
        ),
        ("import httpx\ndef fetch(url):\n    return httpx.get(url)", "fetch(f'https://api.example.com/{x}')"),
    ],
)
def test_safe_use_of_a_helper_is_a_capability(top, body):
    top = "import os\n" + top
    assert scan_tool(body, top=top) == []
    assert len(scan_tool(body, top=top, kind="capability")) == 1


def test_scanning_never_runs_the_code(tmp_path):
    marker = tmp_path / "ran"
    scan_source(f"open({str(marker)!r}, 'w').close()\n@server.tool()\ndef t(x): pass")
    assert not marker.exists()

CHECK = "def check(p):\n    if not p.is_relative_to(ROOT):\n        raise ValueError"
RESOLVE = "p = (ROOT / x).resolve()\n"


@pytest.mark.parametrize(
    "top, body",
    [
        (CHECK, "check(p)\nreturn p.read_text()"),
        (CHECK, "check(p=p)\nreturn p.read_text()"),
        ("async " + CHECK, "await check(p)\nreturn p.read_text()"),
        (CHECK + "\n    return True", "ok = check(p)\nreturn p.read_text()"),
        ("def outer(q):\n    check(q)\n" + CHECK, "outer(p)\nreturn p.read_text()"),
    ],
)
def test_a_check_in_a_helper_protects_the_tool(top, body):
    assert scan_tool(RESOLVE + body, top=top) == []


@pytest.mark.parametrize(
    "top, body",
    [
        # Only logs, so the tool carries on.
        (CHECK.replace("raise ValueError", "print('bad')"), "check(p)\nreturn p.read_text()"),
        # Can return before it gets to the check.
        (CHECK.replace("(p):", "(p, strict):\n    if not strict:\n        return"), "check(p, x)\nreturn p.read_text()"),
        (CHECK.replace("(p):", "(p, m):\n    match m:\n        case 'fast':\n            return"), "check(p, x)\nreturn p.read_text()"),
        # Checks a different path from the one the tool opens.
        (CHECK.replace("(p):", "(p):\n    p = (ROOT / p.name).resolve()"), "check(p)\nreturn p.read_text()"),
        # Never runs: a coroutine that is not awaited.
        ("async " + CHECK, "check(p)\nreturn p.read_text()"),
        # Might not run.
        (CHECK, "strict and check(p)\nreturn p.read_text()"),
        # Runs, but the tool swallows the error.
        (CHECK, "try:\n    check(p)\nexcept ValueError:\n    pass\nreturn p.read_text()"),
        (CHECK, "from contextlib import suppress\nwith suppress(ValueError):\n    check(p)\nreturn p.read_text()"),
        # Runs too late.
        (CHECK, "text = p.read_text()\ncheck(p)\nreturn text"),
    ],
)
def test_a_helper_check_that_does_not_protect_the_tool(top, body):
    assert len(scan_tool(RESOLVE + body, top=top)) == 1


def test_a_helper_check_we_cannot_interpret_lowers_confidence():
    top = "def check(p):\n    if not looks_fine(p):\n        raise ValueError"
    [report] = scan_tool(RESOLVE + "check(p)\nreturn p.read_text()", top=top)
    assert report.confidence == "medium"
    assert "The check on line 2" in report.why
