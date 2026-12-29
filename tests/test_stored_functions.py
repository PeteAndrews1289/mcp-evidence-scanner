"""Functions stored in objects, functions that never return, and hosts that input cannot change."""

import pytest

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project, scan_source

START = """
import dataclasses
from dataclasses import dataclass
def bad(n):
    return ROOT / n
def good(n):
    p = (ROOT / n).resolve()
    if not p.is_relative_to(ROOT):
        raise ValueError
    return p
"""
PLAIN = "class S:\n    def __init__(self, find):\n        self.find = find\n    def read(self, n):\n        open(self.find(n))\n"
DATA = "@dataclass\nclass S:\n    root: str\n    find: object\n    def read(self, n):\n        open(self.find(n))\n"
TOOL = "\n@server.tool()\ndef t(x: str):\n    s.read(x)\n"


def scan(body):
    return scan_project(Project({"server.py": START + body + TOOL}))


def vulnerabilities(body):
    return [r for r in scan(body).reports if r.kind == "vulnerability"]


WAYS = [
    PLAIN + "s = S(FIND)",
    PLAIN + "s = S(find=FIND)",
    PLAIN + "s = S(lambda n: FIND(n))",
    DATA + "s = S('a', FIND)",
    DATA + "s = S(root='a', find=FIND)",
    PLAIN.replace("find):", "find=FIND):") + "s = S()",
    DATA.replace("find: object", "find: object = FIND") + "s = S('a')",
    PLAIN.replace("self, find", "self, *, find") + "s = S(find=FIND)",
    PLAIN.replace("self, find", "self").replace("= find", "= FIND") + "s = S()",
    PLAIN + "class T(S):\n    pass\ns = T(FIND)",
]


@pytest.mark.parametrize("way", WAYS)
def test_a_stored_function_is_followed(way):
    assert len(vulnerabilities(way.replace("FIND", "bad"))) == 1
    assert vulnerabilities(way.replace("FIND", "good")) == []


@pytest.mark.parametrize(
    "body",
    [
        # Somebody else can put another function there.
        PLAIN + "s = S(good)\nother = S(bad)",
        PLAIN + "s = S(good)\ns.find = bad",
        PLAIN + "s = S(good)\nsetattr(s, 'find', bad)",
        PLAIN + "    def swap(self, f):\n        self.find = f\ns = S(good)",
        PLAIN + "    @classmethod\n    def make(cls):\n        return cls(bad)\ns = S(good)",
        PLAIN + "def make(good):\n    return S(good)\ns = S(good)",
        PLAIN + "def outer(good):\n    def inner():\n        return S(good)\ns = S(good)",
        PLAIN + "s = S(good)\nother = S(*things)",
        PLAIN + "s = S(good)\nother = S(**things)",
        PLAIN.replace("find):", "find=bad):") + "s = S(good)\nother = S()",
        DATA + "s = S('a', good)\nother = dataclasses.replace(s, find=bad)",
        # What is stored is not quite what was passed in.
        PLAIN.replace("self.find = find", "find = wrap(find)\n        self.find = find") + "s = S(good)",
        PLAIN.replace("= find\n", "= wrap(find)\n") + "s = S(good)",
        PLAIN.replace("= find\n", "= find or bad\n") + "s = S(good)",
        # A class that inherits from it does things its own way.
        PLAIN + "class T(S):\n    def __init__(self, a, b):\n        super().__init__(b)\ns = S(good)\nother = T(good, bad)",
        PLAIN + "class T(S):\n    def find(self, n):\n        return n\ns = S(good)",
        PLAIN + "class T(S):\n    def setup(self):\n        self.find = bad\ns = S(good)",
        # The positions are not what they look like.
        DATA.replace("root: str", "root: ClassVar[str] = 'a'") + "s = S(bad, good)",
    ],
)
def test_when_unsure_which_function_is_stored_nothing_is_trusted(body):
    assert len(vulnerabilities(body)) == 1


FAIL = "def fail(m):\n    raise ValueError(m)\n"
CHECK = "p = (ROOT / x).resolve()\n    if not p.is_relative_to(ROOT):\n        fail('no')\n    open(p)"


def confidences(body, top=""):
    source = f"import sys\nimport asyncio\nimport httpx\n{top}\n@server.tool()\nasync def t(x: str):\n    {body}\n"
    return [r.confidence for r in scan_source(source) if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "top, body",
    [
        (FAIL, CHECK),
        (FAIL + "def outer(m):\n    fail(m)\n", CHECK.replace("fail(", "outer(")),
        ("async def fail(m):\n    raise ValueError(m)\n", CHECK.replace("fail(", "await fail(")),
        ("", CHECK.replace("fail(", "sys.exit(")),
    ],
)
def test_a_helper_that_always_raises_stops_the_tool(top, body):
    assert confidences(body, top) == []


@pytest.mark.parametrize(
    "top, body",
    [
        ("def fail(m):\n    if strict:\n        raise ValueError(m)\n", CHECK),
        ("def fail(m):\n    try:\n        raise ValueError(m)\n    except ValueError:\n        log(m)\n", CHECK),
        ("def fail(m):\n    raise ValueError(m)\n    yield\n", CHECK),
        ("async def fail(m):\n    raise ValueError(m)\n", CHECK),  # not awaited, so it never runs
        ("@quiet\n" + FAIL, CHECK),
        ("class fail:\n    def __init__(self, m):\n        raise NotImplementedError\n", CHECK),
        ("", CHECK),  # we have never seen fail()
    ],
)
def test_a_helper_that_may_carry_on_does_not(top, body):
    assert len(confidences(body, top)) == 1


@pytest.mark.parametrize(
    "body",
    ["httpx.get(f'{BASE}/notes/{x}')", "httpx.get(BASE + '/notes/' + x)", "httpx.get(f'{settings.url}?q={x}')"],
)
def test_input_after_an_unknown_host_has_low_confidence(body):
    assert confidences(body) == ["low"]


@pytest.mark.parametrize(
    "body",
    [
        "httpx.get(f'{BASE}{x}')",
        "httpx.get(f'{SCHEME}://{x}')",
        "httpx.get(f'{SCHEME}//{x}')",
        "httpx.get(f'{x}/notes')",
        "httpx.get(f'{BASE}{x}/notes/{x}')",
        "httpx.get(f'{BASE}.{x}/notes')",
        "open(f'{BASE}/notes/{x}')",
    ],
)
def test_input_that_can_change_the_host_does_not(body):
    assert confidences(body) == ["high"]
