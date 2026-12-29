"""Following input into class methods, and admitting it when we cannot tell which class is involved."""

import pytest

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project

STORE = "class Store:\n    def load(self, name):\n        return open(name).read()\n"


def scan(body, top=STORE, params="x: str", **files):
    lines = "\n".join("    " + line for line in body.splitlines())
    sources = {"server.py": f"{top}\n@server.tool()\nasync def t({params}):\n{lines}\n"}
    sources |= {f"{name}.py": source for name, source in files.items()}
    return scan_project(Project(sources))


def found(result):
    return [r for r in result.reports if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "top, body",
    [
        ("", "s = Store()\nreturn s.load(x)"),
        ("", "return Store().load(x)"),
        ("", "return Store().load(name=x)"),
        ("", "with Store() as s:\n    return s.load(x)"),
        ("s = Store()", "return s.load(x)"),
        ("def get() -> Store: ...", "return get().load(x)"),
        ("async def get() -> 'Store | None': ...", "s = await get()\nreturn s.load(x)"),
        ("def get():\n    return Store()", "return get().load(x)"),
        ("class Child(Store): pass", "return Child().load(x)"),
        ("class App:\n    def __init__(self):\n        self.s = Store()\napp = App()", "return app.s.load(x)"),
        ("class App:\n    s: Store\napp = App()", "return app.s.load(x)"),
        ("class App:\n    def __init__(self, s: Store):\n        self.s = s\napp = App(1)", "return app.s.load(x)"),
        ("class App:\n    def go(self, n):\n        return Store().load(n)", "return App().go(x)"),
        ("def go(s, n):\n    return s.load(n)", "return go(Store(), x)"),
        ("def go(s: Store, n):\n    return s.load(n)", "return go(unknown, x)"),
    ],
)
def test_follows_methods(top, body):
    assert len(found(scan(body, top=STORE + top))) == 1


def test_follows_a_typed_tool_parameter():
    assert len(found(scan("return s.load(x)", params="x: str, s: Store"))) == 1


@pytest.mark.parametrize(
    "method, call",
    [
        ("@staticmethod\n    def go(name):", "Store.go(x)"),
        ("@staticmethod\n    def go(name):", "Store().go(x)"),
        ("@classmethod\n    def go(cls, name):", "Store.go(x)"),
        ("def go(self, name):", "Store.go(Store(), x)"),
    ],
)
def test_input_lands_in_the_right_parameter(method, call):
    top = f"class Store:\n    {method}\n        open(name)\n"
    [report] = found(scan(f"return {call}", top=top))
    assert report.steps[1].startswith("Store.go(name)")


def test_inherited_method_calls_back_into_the_child_class():
    top = (
        "class Base:\n    def go(self, name):\n        return self.load(name)\n"
        "class Child(Base):\n    def load(self, name):\n        return open(name)\n"
    )
    assert len(found(scan("return Child().go(x)", top=top))) == 1


def test_input_stored_when_the_object_is_created():
    top = "class Note:\n    def __init__(self, p):\n        self.p = p\n    def read(self):\n        return open(self.p)\n"
    assert len(found(scan("note = Note(x)\nreturn note.read()", top=top))) == 1


def test_follows_a_class_from_another_file():
    top = "from app import get"
    app = "from store import Store\ndef get() -> Store:\n    return Store()\n"
    assert len(found(scan("return get().load(x)", top=top, app=app, store=STORE))) == 1


def test_a_check_in_a_method_protects_the_tool():
    top = "class Guard:\n    def check(self, p):\n        if not p.is_relative_to(ROOT):\n            raise ValueError\n"
    body = "p = (ROOT / x).resolve()\nGuard().check(p)\nreturn p.read_text()"
    assert found(scan(body, top=top)) == []
    assert len(found(scan(body, top=top.replace("raise ValueError", "print(p)")))) == 1


def test_same_method_name_on_another_class_is_not_mixed_up():
    top = STORE + "class Safe:\n    def load(self, name):\n        return name.upper()\n"
    result = scan("return Safe().load(x)", top=top)
    assert found(result) == []
    assert not result.has_blind_spots


@pytest.mark.parametrize(
    "top, body",
    [
        ("", "return mystery.load(x)"),
        # Could be either class, so do not pretend to know.
        ("class Other:\n    def load(self, n): pass", "s = Other()\nif flag:\n    s = Store()\nreturn s.load(x)"),
        ("class Other:\n    def load(self, n): pass", "s = Store()\nif flag:\n    s = Other()\nreturn s.load(x)"),
        # A list of stores is not a store.
        ("def get() -> list[Store]: ...", "return get().load(x)"),
        ("", "for s in Store():\n    s.load(x)"),
        # The real code is in a class we have not found.
        ("class Shape:\n    def load(self, n): ...", "return Shape().load(x)"),
        ("class Shape:\n    def load(self, n):\n        '''Doc.'''\n        raise NotImplementedError", "return Shape().load(x)"),
        ("class Child(external.Thing): pass", "return Child().load(x)"),
    ],
)
def test_admits_it_cannot_tell(top, body):
    result = scan(body, top=STORE + top)
    assert found(result) == []
    assert result.unknown_calls


def test_classes_that_use_each_other_do_not_loop():
    top = (
        "class A:\n    def __init__(self):\n        self.b = B()\n    def go(self, n):\n        self.b.go(n)\n"
        "class B:\n    def __init__(self):\n        self.a = A()\n    def go(self, n):\n        open(n)\n        self.a.go(n)\n"
    )
    assert len(found(scan("A().go(x)", top=top))) == 1
