"""The different ways of asking "is this path inside that folder?", and the ways to get it wrong."""

import pytest

from mcp_evidence.scanner import scan_source

IMPORTS = "import os\nfrom pathlib import Path\n"
STOP = ":\n    raise ValueError\n"


def found(body, top="", params="x: str"):
    lines = "\n".join("    " + line for line in body.splitlines())
    reports = scan_source(f"{IMPORTS}{top}\n@server.tool()\ndef t({params}):\n{lines}\n")
    return [r for r in reports if r.kind == "vulnerability"]


REAL = "p = os.path.realpath(os.path.join(ROOT, x))\n"
OPEN = "return open(p).read()"


@pytest.mark.parametrize(
    "test",
    [
        "not p.startswith(ROOT + os.sep)",
        "not p.startswith(ROOT + '/')",
        "not p.startswith(f'{ROOT}/')",
        "not p.startswith(f'{ROOT}{os.sep}')",
        "not p.startswith(os.path.join(ROOT, ''))",
        "not str(p).startswith(str(ROOT) + os.sep)",
        "not (p == ROOT or p.startswith(ROOT + os.sep))",
        "p != ROOT and not p.startswith(ROOT + os.sep)",
        "not p.startswith(str(ROOT) + os.sep) and p != ROOT",
        "os.path.commonpath([p, ROOT]) != ROOT",
        "ROOT != os.path.commonpath((ROOT, p))",
        "ROOT not in Path(p).parents",
        "ROOT not in Path(p).parents and Path(p) != ROOT",
        "not any(p.startswith(root + os.sep) for root in ROOTS)",
        "not any(Path(p).is_relative_to(root) for root in ROOTS)",
    ],
)
def test_ways_to_check_a_folder(test):
    assert found(f"{REAL}if {test}{STOP}{OPEN}") == []


@pytest.mark.parametrize(
    "test",
    [
        # Without a separator, /notes-private also starts with /notes.
        "not p.startswith(ROOT)",
        "not p.startswith(f'{ROOT}')",
        "not p.startswith(ROOT + '-')",
        # The wrong way round, or the wrong answer.
        "p.startswith(ROOT + os.sep)",
        "not ROOT.startswith(p + os.sep)",
        "os.path.commonpath([p, ROOT]) == ROOT",
        "ROOT in Path(p).parents",
        # Compared with something other than the folder.
        "os.path.commonpath([p, ROOT]) != OTHER",
        "os.path.commonpath([p, ROOT]) != p",
        "p != OTHER and not p.startswith(ROOT + os.sep)",
        "p != ROOT",
        # Only one part of the "or" is a real check.
        "not (p.startswith(ROOT + os.sep) or p.endswith('.txt'))",
        "not any(p.endswith(end) for end in ENDINGS)",
        "not all(p.startswith(root + os.sep) for root in ROOTS)",  # true when ROOTS is empty
        # The caller chose the folder.
        "not p.startswith(x + os.sep)",
        "not any(p.startswith(root + os.sep) for root in x)",
    ],
)
def test_checks_that_do_not_work(test):
    assert len(found(f"{REAL}if {test}{STOP}{OPEN}")) == 1


@pytest.mark.parametrize("first", ["os.path.join(ROOT, x)", "os.path.normcase(x)"])
def test_a_check_without_resolving_proves_nothing(first):
    assert len(found(f"p = {first}\nif not p.startswith(ROOT + os.sep){STOP}{OPEN}")) == 1


MAKE = "p = ROOT / x\n"
CHECK = "if not real.is_relative_to(ROOT):\n    raise ValueError\n"
READ = "return p.read_text()"


@pytest.mark.parametrize(
    "body",
    [
        f"{MAKE}real = p.resolve()\n{CHECK}{READ}",
        f"{MAKE}real = Path(p).resolve()\n{CHECK}return open(str(p))",
        f"{MAKE}q = p\nreal = q.resolve()\n{CHECK}{READ}",
        f"{MAKE}p.resolve().relative_to(ROOT)\n{READ}",
        "if not Path(x).resolve().is_relative_to(ROOT):\n    raise ValueError\nreturn open(x)",
        # A resolved path has no "~" to expand, and is still safe when a file name is added.
        f"p = (ROOT / x).resolve()\nreal = p.expanduser().resolve()\n{CHECK}return (p / 'a.txt').read_text()",
    ],
)
def test_checking_a_copy_protects_the_original(body):
    assert found(body) == []


X_IS_INSIDE = "if not Path(x).resolve().is_relative_to(ROOT):\n    raise ValueError\n"


@pytest.mark.parametrize(
    "body",
    [
        # The original changed after the copy was made.
        f"{MAKE}real = p.resolve()\np = OTHER / x\n{CHECK}{READ}",
        f"{MAKE}real = p.resolve()\nif fast:\n    p = OTHER / x\n{CHECK}{READ}",
        f"{MAKE}real = p.resolve()\np += x\n{CHECK}{READ}",
        # The copy was only made on one branch.
        f"{MAKE}real = ROOT\nif fast:\n    real = p.resolve()\n{CHECK}{READ}",
        # Not a copy: something was added, taken away or expanded.
        f"{MAKE}real = Path(p.name).resolve()\n{CHECK}{READ}",
        f"{MAKE}real = (p / FOLDER).resolve()\n{CHECK}{READ}",
        f"p = Path(x)\nreal = p.expanduser().resolve()\n{CHECK}{READ}",
        # Safe as it was, but not when it is joined to another folder or taken apart.
        X_IS_INSIDE + "return open(os.path.join(OTHER, x))",
        X_IS_INSIDE + "for part in x:\n    open(part)",
        X_IS_INSIDE + "a, b = x\nreturn open(a)",
        # Checks one input and opens another.
        f"{MAKE}real = p.resolve()\n{CHECK}return open(y)",
    ],
)
def test_checking_something_else_does_not(body):
    assert len(found(body, params="x: str, y: str")) == 1


INSIDE = "def inside(path, root):\n    real = os.path.realpath(path)\n    return real.startswith(root + os.sep)\n"
LOOP = """
def inside(path, roots):
    real = os.path.realpath(path)
    for root in roots:
        if not root:
            continue
        base = os.path.realpath(str(root))
        try:
            if os.path.commonpath([real, base]) == base:
                return True
        except ValueError:
            continue
    return False
"""
OUTSIDE = "def outside(p):\n    return not Path(p).resolve().is_relative_to(ROOT)\n"
ASK = "p = os.path.join(ROOT, x)\nif not inside(p, ROOT):\n    raise ValueError\nreturn open(p)"


@pytest.mark.parametrize(
    "top, body",
    [
        (INSIDE, ASK),
        (INSIDE, ASK.replace("not inside(p, ROOT)", "not (os.path.isfile(p) and inside(p, ROOT))")),
        (INSIDE, "p = os.path.join(ROOT, x)\nif inside(p, ROOT):\n    return open(p)"),
        (INSIDE.replace("    return real", "    if not path:\n        return False\n    return real"), ASK),
        (INSIDE + "def outer(q):\n    return inside(q, ROOT)\n", ASK.replace("inside(p, ROOT)", "outer(p)")),
        (LOOP, ASK),
        (OUTSIDE, ASK.replace("not inside(p, ROOT)", "outside(p)")),
        (
            "import httpx\ndef ok(u):\n    return u.host in HOSTS\n",
            "u = httpx.URL(x)\nif not ok(u):\n    raise ValueError\nhttpx.get(u)",
        ),
    ],
)
def test_helpers_that_answer_yes_or_no(top, body):
    assert found(body, top) == []


@pytest.mark.parametrize(
    "top, body",
    [
        (INSIDE.replace(" + os.sep", ""), ASK),
        # One way to get a "yes" skips the check.
        (INSIDE.replace("    return real", "    if path.endswith('.txt'):\n        return True\n    return real"), ASK),
        (LOOP.replace("return False", "return True"), ASK),
        (LOOP.replace("ValueError:\n            continue", "ValueError:\n            return True"), ASK),
        # The tool gets the answer backwards, ignores it, or only logs.
        (INSIDE, ASK.replace("not inside", "inside")),
        (OUTSIDE, ASK.replace("inside(p, ROOT)", "outside(p)")),
        (INSIDE, ASK.replace("if not inside(p, ROOT):\n    raise ValueError", "inside(p, ROOT)")),
        (INSIDE, ASK.replace("raise ValueError", "print('bad')")),
        # Asks about one path and opens another.
        (INSIDE, ASK.replace("inside(p", "inside(p + '.txt'")),
        (INSIDE, ASK.replace("open(p)", "open(x)")),
        # The caller chose the folder.
        (INSIDE, ASK.replace("inside(p, ROOT)", "inside(p, y)")),
        # The helper checks a different path, never runs, or does not simply return its answer.
        (INSIDE.replace("    real =", "    path = os.path.basename(path)\n    real ="), ASK),
        ("async " + INSIDE, ASK),
        ("@undo\n" + INSIDE, ASK),
        (INSIDE.replace("return real", "yield real"), ASK),
        ("def inside(p, root):\n    return inside(p, root)\n", ASK),
    ],
)
def test_answers_that_prove_nothing(top, body):
    assert len(found(body, top, params="x: str, y: str")) == 1


DJANGO = "from django.template.loader import get_template"


def test_django_only_finds_templates_in_its_own_folders():
    body = "t = get_template(x)\nreturn open(t.origin.name)"
    assert found(body, DJANGO) == []
    assert len(found(body, DJANGO.replace("django", "somewhere"))) == 1
    assert len(found(body.replace("t.origin.name", "t.origin.name + x"), DJANGO)) == 1
