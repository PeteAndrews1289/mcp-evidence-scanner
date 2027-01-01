"""Ways of writing a server that hid real bugs from the scanner in the second fresh test."""

import pytest

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project

READ = "def read(x: str):\n    return open(x).read()\n"


def scan(source, **files):
    return scan_project(Project({"server.py": source} | {f"{k}.py": v for k, v in files.items()}))


def found(result):
    return [(r.tool, r.line, r.confidence) for r in result.reports if r.kind == "vulnerability"]


def tool(body, params="x: str"):
    return f"import os, glob, copy, subprocess\n@server.tool()\ndef t({params}):\n" + "".join(f"    {line}\n" for line in body)


# --- Finding the tools


@pytest.mark.parametrize(
    "source",
    [
        "@register_tool('get')\n" + READ,
        "@registry.register_tool('get')\n" + READ,
        READ + "register_tool('get', read)",
        READ + "registry.register_tool('get', read)",
        "def setup():\n    @register_tool('get')\n    def read(x):\n        return open(x).read()\n",
    ],
)
def test_a_registration_the_project_wrote_itself(source):
    result = scan(source)
    assert [name for name, _, _ in found(result)] == ["get"]
    assert (result.tools, result.unknown_tools) == (1, [])


OWN_WAY = """
def answer(message):
    if message["method"] == "tools/call":
        name = message.get("name")
        arguments = message.get("arguments")
        if name == "read":
            return open(arguments["path"]).read()
"""


@pytest.mark.parametrize(
    "source",
    [
        OWN_WAY,
        OWN_WAY.replace('if message["method"] == "tools/call":', 'match message["method"]:\n      case "tools/call":'),
        OWN_WAY.replace('if message["method"] == "tools/call":', "if True:") + "\nHANDLERS = {'tools/call': answer}",
    ],
)
def test_a_project_that_answers_messages_itself(source):
    result = scan(source)
    assert [name for name, _, _ in found(result)] == ["read"]
    assert result.tools == 1


def test_code_that_only_mentions_the_message_is_ignored_when_there_are_real_tools():
    result = scan(OWN_WAY + "@server.tool()\ndef t(x): pass")
    assert (result.tools, found(result)) == (1, [])


RUNS_MODULES = """
def answer(message):
    if message["method"] == "tools/call":
        module = MODULES.get(message["module"])
        return module(message)
"""


def test_functions_the_project_marks_for_its_own_handler():
    result = scan(RUNS_MODULES + "@register_module(module_id='file.read')\n" + READ)
    assert [name for name, _, _ in found(result)] == ["file.read"]


def test_a_marked_class_is_a_blind_spot():
    result = scan(RUNS_MODULES + "@register_module(module_id='file.copy')\nclass Copy:\n    pass")
    assert [spot.code for spot in result.unknown_tools] == ["class Copy"]


def test_marked_functions_are_not_tools_when_nothing_looks_them_up():
    result = scan("@register_module('file.read')\n" + READ + "@server.tool()\ndef t(x): pass")
    assert (result.tools, found(result)) == (1, [])


PAIRS = "def tools():\n    return [('get', read)]\ndef setup():\n    for name, f in tools():\n        server.add_tool(f)\n"


def test_tools_in_a_list_of_pairs():
    result = scan(READ + PAIRS)
    assert [name for name, _, _ in found(result)] == ["get"]
    assert len(result.unknown_tools) == 1  # we guessed, so still say that we could not follow it


def test_a_list_of_pairs_is_ignored_when_every_registration_is_understood():
    assert found(scan(READ + "ROUTES = [('get', read)]\n@server.tool()\ndef t(x): pass")) == []


# --- Second names


STORE = "class Store:\n    def read(self, x):\n        return open(x).read()\n"


@pytest.mark.parametrize(
    "source, files",
    [
        (STORE + "s = Store()\nget = s.read\nserver.add_tool(get)", {}),
        (STORE + "Notes = Store\n@server.tool()\ndef t(x):\n    return Notes().read(x)", {}),
        ("from store import Notes\n@server.tool()\ndef t(x, s: Notes):\n    return s.read(x)", {"store": STORE + "Notes = Store"}),
        ("import store\nget = store.read\n@server.tool()\ndef t(x):\n    return get(x)", {"store": READ}),
        ("import subprocess\ngo = subprocess.getoutput\n@server.tool()\ndef t(x):\n    return go(x)", {}),
    ],
)
def test_a_second_name_for_the_same_thing(source, files):
    assert len(found(scan(source, **files))) == 1


@pytest.mark.parametrize("source", ["a = b\nb = a\nserver.add_tool(a)", STORE + "Notes = Store\nNotes = Other\nserver.add_tool(Notes().read)"])
def test_a_second_name_that_leads_nowhere_or_changes(source):
    result = scan(source)
    assert (result.tools, len(result.unknown_tools)) == (0, 1)


# --- Functions inside functions


def nested(check):
    return (
        "def setup():\n    def safe(name):\n        p = (ROOT / name).resolve()\n"
        f"        {check}\n        return p\n"
        "    @server.tool()\n    def t(x: str):\n        p = safe(x)\n        return p.read_text()\n"
    )


def test_a_check_in_a_function_next_to_the_tool():
    assert found(scan(nested("p.relative_to(ROOT)"))) == []
    assert len(found(scan(nested("pass")))) == 1


def test_a_danger_in_a_function_next_to_the_tool():
    source = "def setup():\n    def load(p):\n        return open(p)\n    @server.tool()\n    def t(x: str):\n        return load(x)\n"
    assert found(scan(source)) == [("t", 3, "high")]


# --- Dangerous calls


@pytest.mark.parametrize(
    "line",
    [
        "os.makedirs(x)", "os.mkdir(x)", "os.rmdir(x)", "Path(x).mkdir()", "Path(x).rmdir()", "Path(x).touch()",
        "list(Path(x).iterdir())", "(ROOT / x).rglob('*.md')", "glob.glob(x)", "archive.extractall(x)", "archive.extractall(path=x)",
        "(ROOT / x).parent.mkdir()", "os.makedirs(os.path.dirname(x))",
    ],
)
def test_folder_calls(line):
    assert len(found(scan(tool([line])))) == 1


@pytest.mark.parametrize("line", ["os.makedirs(HOME)", "ROOT.mkdir()", "ROOT.iterdir()", "archive.extractall(HOME)", "tree.glob(x)"])
def test_folder_calls_without_input_are_not_worth_mentioning(line):
    assert scan(tool([line])).reports == []


@pytest.mark.parametrize("line", ["p.parent.mkdir()", "os.makedirs(os.path.dirname(p))"])
def test_making_room_for_a_checked_path_is_fine(line):
    assert found(scan(tool(["p = ROOT / x", "p.resolve().relative_to(ROOT)", line]))) == []


def test_a_copied_object_is_still_the_same_kind_of_object():
    assert len(found(scan(STORE + tool(["s = copy.deepcopy(Store())", "return s.read(x)"])))) == 1


# --- assert


CHECKED = ["p = (ROOT / x).resolve()", "assert p.is_relative_to(ROOT)", "return p.read_text()"]


def test_an_assert_lowers_confidence_but_does_not_hide_the_finding():
    result = scan(tool(CHECKED))
    assert found(result) == [("t", 6, "low")]
    assert "-O" in result.reports[0].why


@pytest.mark.parametrize("check", ["assert p.exists()", "assert x", "assert not p.is_relative_to(ROOT)", "assert p.is_relative_to(x)"])
def test_an_assert_that_proves_nothing_changes_nothing(check):
    assert [level for _, _, level in found(scan(tool([CHECKED[0], check, CHECKED[2]])))] == ["high"]


OWN_SERVER = """
class Server:
    call_tool: object

async def answer(server, message):
    if message["method"] == "tools/call":
        return await server.call_tool(message["params"])

async def run(params):
    name = params["name"]
    if name == "read":
        return open(params["path"]).read()

def main():
    return Server(call_tool=run)
"""


def test_a_handler_passed_to_the_projects_own_server_class():
    assert [name for name, _, _ in found(scan(OWN_SERVER))] == ["read"]


def test_a_handler_for_the_projects_own_class_does_not_count_when_there_are_real_tools():
    result = scan(OWN_SERVER + "@server.tool()\ndef t(x): pass")
    assert (result.tools, found(result)) == (1, [])


def test_marked_functions_that_are_never_reached_are_a_blind_spot():
    """A new version of a real server went from 291 tools to 1, and the scanner printed 0 vulnerabilities."""
    source = OWN_SERVER.replace("Server(call_tool=run)", "Server(run)") + "@register_module(module_id='file.read')\n" + READ
    result = scan(source)
    assert found(result) == []
    assert ["file.read" in spot.code for spot in result.unknown_tools] == [True]
