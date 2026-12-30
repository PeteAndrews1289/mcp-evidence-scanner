"""Input can be inside an object, as in make(path).save(). If we cannot follow that call, we have to say so."""

import pytest

from mcp_evidence.__main__ import print_assumptions
from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project

W = "class W:\n    def __init__(self, p):\n        self.p = p\n    def save(self):\n        open(self.p)\n    def get(self):\n        open(self.p)\n"


def scan(top, body):
    return scan_project(Project({"server.py": f"{W}{top}@server.tool()\ndef t(x: str):\n    {body}\n"}))


def confidences(result):
    return [r.confidence for r in result.reports if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "top",
    [
        "def make(t):\n    w = W(t)\n    return w\n",
        "def make(t):\n    return W(t) if t else W('a')\n",
        "def make(t):\n    if not t:\n        return None\n    return W(t)\n",
        "def make(t):\n    w = None\n    w = W(t)\n    return w\n",
    ],
)
def test_works_out_what_a_helper_returns(top):
    assert confidences(scan(top, "make(x).save()"))


@pytest.mark.parametrize(
    "top, body, listed",
    [
        ("def make(t):\n    return [W(t)]\n", "for w in make(x):\n        w.save()", "w.save()"),
        ("def make(t):\n    return {'a': W(t)}\n", "make(x)['a'].save()", "make(x)['a'].save()"),
        ("def make(t) -> object:\n    return W(t)\n", "make(x).save()", "make(x).save()"),
        # Two classes that both fit, so it must not pick one.
        ("class V(W):\n    pass\ndef make(t):\n    if t:\n        return W(t)\n    return V(t)\n", "make(x).save()", "make(x).save()"),
        ("class V(W):\n    pass\ndef make(t):\n    w = V(t)\n    w = W(t)\n    return w\n", "make(x).save()", "make(x).save()"),
        ("def make(t):\n    for w in [W(t)]:\n        pass\n    return w\n", "make(x).save()", "make(x).save()"),
        # The value depends on itself.
        ("saved = None\ndef make(t):\n    global saved\n    saved = saved or W(t)\n    return saved\n", "make(x).save()", "make(x).save()"),
        # Only a class that inherits from A has run_it().
        (
            "class A:\n    def __init__(self, p):\n        self.p = p\n    def go(self):\n        self.run_it()\n"
            "class B(A):\n    def run_it(self):\n        open(self.p)\n",
            "a = A(x)\n    a.go()",
            "self.run_it()",
        ),
    ],
)
def test_says_so_when_it_cannot_follow(top, body, listed):
    result = scan(top, body)
    assert confidences(result) == []
    assert [spot.code for spot in result.unknown_calls] == [listed]
    assert result.has_blind_spots


def test_functions_that_use_each_other_do_not_loop():
    scan("def a(t):\n    w = b(t).save()\n    return w\ndef b(t):\n    w = a(t).save()\n    return w\n", "a(x).save()")


@pytest.mark.parametrize("body", ["x.strip()", "import_me(1).save()", "W('a').save()"])
def test_does_not_list_calls_that_input_never_reaches(body):
    result = scan("", body)
    assert not result.unknown_calls and not result.assumed_harmless


def test_everyday_names_are_counted(capsys):
    result = scan("def make(t):\n    return [W(t)]\n", "make(x)[0].get()\n    make(x)[1].get()")
    assert not result.unknown_calls
    assert len(result.assumed_harmless) == 2
    print_assumptions(result.assumed_harmless)
    assert "2 calls" in capsys.readouterr().out


def test_input_given_to_an_everyday_name_is_still_listed():
    assert [spot.code for spot in scan("", "client.get(x)").unknown_calls] == ["client.get()"]
