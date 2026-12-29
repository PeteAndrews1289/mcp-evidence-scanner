"""Helpers that check a value and return it, as in `path = checked_path(name)`."""

import pytest

from mcp_evidence.scanner import scan_source

GOOD = """
def safe(name):
    p = (ROOT / name).resolve()
    if not p.is_relative_to(ROOT):
        raise ValueError
    return p
"""
READ = "p = safe(x)\nreturn p.read_text()"


def found(top, body, params="x: str"):
    lines = "\n".join("    " + line for line in body.splitlines())
    reports = scan_source(f"{top}\n@server.tool()\nasync def t({params}):\n{lines}\n")
    return [r for r in reports if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "top, body",
    [
        (GOOD, READ),
        (GOOD, "return safe(x).read_text()"),
        (GOOD, "return safe(name=x).read_text()"),
        (GOOD, "return open(str(safe(x))).read()"),
        (GOOD, "x = str(safe(x))\nreturn open(x).read()"),
        (GOOD.replace("return p", "return str(p)"), "return open(safe(x)).read()"),
        (GOOD.replace("return p", "return p, True"), "p, ok = safe(x)\nreturn p.read_text()"),
        (GOOD.replace("def", "async def"), "p = await safe(x)\nreturn p.read_text()"),
        (GOOD + "def outer(n):\n    return safe(n)\n", "return outer(x).read_text()"),
        (GOOD + "def load(q):\n    return q.read_text()\n", "return load(safe(x))"),
        # The other ways out give fixed values, which an attacker does not control.
        (GOOD.replace("    p =", "    if not name:\n        return None\n    p =", 1), READ),
        (GOOD.replace("    p =", "    if not name:\n        return ROOT\n    p =", 1), READ),
        (GOOD.replace("raise ValueError", "return None"), READ),
        # The helper resolves the path and the tool checks it.
        (
            "def full(name):\n    return (ROOT / name).resolve()",
            "p = full(x)\nif not p.is_relative_to(ROOT):\n    raise ValueError\nreturn p.read_text()",
        ),
        (
            "class Store:\n    def safe(self, name):\n        p = (ROOT / name).resolve()\n"
            "        if not p.is_relative_to(ROOT):\n            raise ValueError\n        return p\n",
            "return Store().safe(x).read_text()",
        ),
    ],
)
def test_a_returned_check_protects_the_tool(top, body):
    assert found(top, body) == []


@pytest.mark.parametrize(
    "top, body",
    [
        # One way out skips the check.
        (GOOD.replace("    if not p", "    if p.is_file():\n        return p\n    if not p"), READ),
        # Checks one value but returns another.
        (GOOD.replace("return p", "return ROOT / name"), READ),
        (GOOD.replace("return p", "return p, name"), "p, n = safe(x)\nreturn open(n).read()"),
        # Only logs.
        (GOOD.replace("raise ValueError", "print('bad')"), READ),
        # The tool ignores what the helper returned.
        (GOOD, "p = safe(x)\nreturn open(x).read()"),
        # Input is added after the check.
        (GOOD, "p = safe(x) / x\nreturn p.read_text()"),
        # The helper swallows its own error.
        (
            "def safe(name):\n    p = (ROOT / name).resolve()\n    try:\n        if not p.is_relative_to(ROOT):\n"
            "            raise ValueError\n    except ValueError:\n        pass\n    return p\n",
            READ,
        ),
        # We lose sight of what is in `out`, so we must not assume that it is safe.
        (GOOD.replace("    p =", "    out = []\n    out.append(name)\n    if fast:\n        return out[0]\n    p =", 1), READ),
        # A decorator could change what comes back.
        ("@undo\n" + GOOD.strip(), READ),
        # A generator returns something else entirely.
        (GOOD.replace("    p =", "    yield name\n    p =", 1), "for p in safe(x):\n    open(p)"),
        # Calls itself.
        ("def safe(name):\n    return safe(name)", "return open(safe(x)).read()"),
    ],
)
def test_a_returned_check_that_does_not_protect_the_tool(top, body):
    assert len(found(top, body)) == 1


@pytest.mark.parametrize(
    "body",
    [
        "p = (Path(folder) / x).resolve()\nif not p.is_relative_to(folder):\n    raise ValueError\nreturn p.read_text()",
        "return safe(x, folder).read_text()",
    ],
)
def test_a_check_against_a_folder_the_caller_chose_proves_nothing(body):
    top = GOOD.replace("(name)", "(name, root)").replace("ROOT", "root")
    assert len(found(top, body, params="x: str, folder: str")) == 1


def test_hosts_the_caller_chose_prove_nothing():
    body = "u = httpx.URL(x)\nif u.host not in allowed:\n    raise ValueError\nreturn httpx.get(u)"
    assert len(found("import httpx", body, params="x: str, allowed: list[str]")) == 1


def test_a_returned_check_we_cannot_fully_confirm_lowers_confidence():
    top = GOOD.replace("    p =", "    if ROOT is None:\n        return name\n    p =", 1)
    [report] = found(top, READ)
    assert report.confidence == "medium"
    assert "The check on line 6" in report.why
