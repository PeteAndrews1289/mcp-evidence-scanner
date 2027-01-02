"""Finding tools, however they were registered."""

import pytest

from mcp_evidence.project import Project
from mcp_evidence.scanner import scan_project

READ = "def read(x: str):\n    return open(x).read()\n"
STORE = "class Store:\n    def read(self, x: str):\n        return open(x).read()\n"


def scan(source, **files):
    return scan_project(Project({"server.py": source} | {f"{k}.py": v for k, v in files.items()}))


def found(result):
    return [(r.tool, r.rule) for r in result.reports if r.kind == "vulnerability"]


@pytest.mark.parametrize(
    "source, name",
    [
        (READ + "server.tool()(read)", "read"),
        (READ + "read = server.tool()(read)", "read"),
        (READ + "server.tool(name='get')(read)", "get"),
        (READ + "server.add_tool(read)", "read"),
        (READ + "server.add_tool(fn=read, name='get')", "get"),
        (READ + "server.add_tool(Tool.from_function(read))", "read"),
        (READ + "for f in [read]:\n    server.add_tool(f)", "read"),
        (READ + "TOOLS = (read,)\ndef setup():\n    for f in TOOLS:\n        server.tool()(f)", "read"),
        ("def setup(server):\n" + "".join(f"    {line}\n" for line in READ.splitlines()) + "    server.tool()(read)", "read"),
        (STORE + "server.add_tool(Store().read)", "read"),
        (STORE + "s = Store()\nserver.add_tool(s.read)", "read"),
        (STORE + "def setup():\n    s = Store()\n    server.add_tool(s.read)", "read"),
        (STORE + "    def setup(self):\n        server.add_tool(self.read)", "read"),
        (STORE.replace("    def", "    @server.tool()\n    def"), "read"),
    ],
)
def test_finds_a_registered_function(source, name):
    result = scan(source)
    assert found(result) == [(name, "file-path")]
    assert (result.tools, result.unknown_tools) == (1, [])


def test_finds_a_function_registered_from_another_file():
    assert found(scan("from store import read\nserver.tool()(read)", store=READ)) == [("read", "file-path")]


def test_a_function_registered_twice_is_one_tool():
    assert scan(READ + "if a:\n    server.tool()(read)\nelse:\n    server.tool()(read)").tools == 1


HANDLER = """
async def handle(name, arguments):
    if name == "read":
        return open(arguments["path"]).read()
    elif name == "run":
        return run(arguments.get("command"))
    return "unknown"
def run(command):
    os.system(command)
"""


@pytest.mark.parametrize(
    "source",
    [
        HANDLER.replace("async", "@server.call_tool()\nasync"),
        HANDLER + "server.call_tool()(handle)",
        HANDLER.replace("(name, arguments)", "(ctx, params)")
        .replace("name ==", "params.name ==")
        .replace("arguments", "params.arguments")
        + "server = Server('x', on_call_tool=handle)",
        HANDLER.replace("(name, arguments)", "(ctx, params)").replace(
            "    if", "    name, arguments = params.name, params.arguments\n    if", 1
        )
        + "server.add_request_handler('tools/call', Params, handle)",
        HANDLER.replace('    if name == "read":', '    match name:\n      case "read":')
        .replace('    elif name == "run":', '      case "run":')
        .replace("async", "@server.call_tool()\nasync"),
    ],
)
def test_one_handler_for_every_tool(source):
    result = scan("import os\n" + source)
    assert sorted(found(result)) == [("read", "file-path"), ("run", "shell-command")]
    assert result.tools == 2


def test_a_shared_helper_is_reported_for_each_tool_that_uses_it():
    source = (
        "@server.call_tool()\nasync def handle(name, arguments):\n"
        "    if name == 'a':\n        return read(arguments)\n    if name == 'b':\n        return read(arguments)\n"
    )
    assert found(scan(READ + source)) == [("a", "file-path"), ("b", "file-path")]


LOOKUP = "@server.call_tool()\nasync def handle(name, arguments):\n    "


@pytest.mark.parametrize(
    "source, name",
    [
        (READ + "TOOLS = {'get': read}\n" + LOOKUP + "return TOOLS[name](**arguments)", "get"),
        (READ + "TOOLS = {'get': read}\n" + LOOKUP + "f = TOOLS.get(name)\n    return f(**arguments)", "get"),
        (READ + "TOOLS = {'get': (read, SCHEMA)}\n" + LOOKUP + "return TOOLS[name][0](arguments)", "get"),
        (READ + "TOOLS = [Info(name=Names.GET, handler=read)]\n" + LOOKUP + "return find(name)(**arguments)", "GET"),
        (
            STORE + "    def __init__(self):\n        self.tools = {'get': self.read}\n"
            "    def find(self, name):\n        return self.tools[name]\ns = Store()\n"
            + LOOKUP + "f = s.find(name)\n    return f(**arguments)",
            "get",
        ),
    ],
)
def test_tools_listed_in_a_table(source, name):
    result = scan(source)
    assert found(result) == [(name, "file-path")]
    assert result.tools == 1


def test_a_table_is_ignored_when_no_handler_looks_anything_up():
    assert scan(READ + "ROUTES = {'get': read}\n@server.tool()\ndef t(x): pass").tools == 1


def test_a_nameless_handler_keyword_is_not_a_tool():
    # argparse's set_defaults(handler=fn) dispatches a CLI command; it does not name an MCP tool.
    source = READ + "sub.add_parser('get').set_defaults(handler=read)\n"
    result = scan(source)
    assert result.tools == 0 and found(result) == []


# A decorator the project wrote itself: @_tool stamps a tool identity onto the function it wraps,
# the way memorydb's real decorator does. The handler takes an untyped `args` dict as its input.
CUSTOM = (
    "import subprocess\n"
    "def mcp_tool(name):\n"
    "    def decorator(fn):\n"
    "        fn._tool_name = name\n"
    "        return fn\n"
    "    return decorator\n"
    "class Server:\n"
    "    @mcp_tool('run_cmd')\n"
    "    def _run(self, args):\n"
    "        subprocess.run(args['cmd'], shell=True)\n"
)


def test_finds_a_tool_behind_a_custom_decorator():
    result = scan(CUSTOM)
    assert found(result) == [("run_cmd", "shell-command")]
    assert (result.tools, result.unknown_tools) == (1, [])


def test_a_plain_decorator_does_not_make_a_tool():
    # @timed stamps an unrelated attribute, so its function is not a tool and its sink is not reached.
    source = CUSTOM.replace("def mcp_tool(name):\n    def decorator(fn):\n        fn._tool_name = name\n        return fn\n    return decorator", "def timed(fn):\n    fn._elapsed = 0\n    return fn").replace("@mcp_tool('run_cmd')", "@timed")
    result = scan(source)
    assert result.tools == 0 and found(result) == []


def test_an_unpacked_dictionary_reaches_every_parameter():
    source = LOOKUP + "return go('ls', **arguments)\ndef go(first, x, y=1):\n    open(first)\n    open(y)\n"
    assert len(found(scan(source))) == 1  # y, but not first


def test_a_check_inside_does_not_clear_the_whole_dictionary():
    source = (
        "def check(p, **rest):\n    if not p.is_relative_to(ROOT):\n        raise ValueError\n"
        + LOOKUP + "check(**arguments)\n    return open(arguments['p'])"
    )
    assert len(found(scan(source))) == 1


@pytest.mark.parametrize("source", ["server.add_tool(spec.handler)", "server.tool()(make())", "Server('x', on_call_tool=h)"])
def test_admits_it_cannot_find_the_function(source):
    result = scan(source)
    assert result.tools == 0
    assert len(result.unknown_tools) == 1


RELATIVE = "@server.tool()\ndef t(x: str):\n    p = (ROOT / x).resolve()\n    {}\n    return p.read_text()"


@pytest.mark.parametrize(
    "check, safe",
    [
        ("p.relative_to(ROOT)", True),
        ("short = p.relative_to(ROOT)", True),
        ("try:\n        p.relative_to(ROOT)\n    except ValueError:\n        return 'no'", True),
        ("try:\n        p.relative_to(ROOT)\n    except ValueError:\n        pass", False),
        ("p.relative_to(ROOT, walk_up=True)", False),
        ("p.relative_to(x)", False),
        ("fast or p.relative_to(ROOT)", False),
    ],
)
def test_relative_to_is_a_check_because_it_raises(check, safe):
    assert (found(scan(RELATIVE.format(check))) == []) is safe


def test_relative_to_needs_resolve_first():
    assert len(found(scan(RELATIVE.format("p.relative_to(ROOT)").replace(".resolve()", "")))) == 1
