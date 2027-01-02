"""Find a server's tools, however they were registered.

    @server.tool()                          a decorator
    server.tool()(function)                 the same thing, written as a call
    server.add_tool(function)               a method
    @server.call_tool()                     one handler that runs every tool
    Server("name", on_call_tool=handler)    the same thing in version 2 of the SDK
    @register_tool("read_note")             a decorator the project wrote itself
    @_tool("read_note")                     any decorator the project wrote that stamps a tool name onto it
    if method == "tools/call":              a project that answers MCP messages itself
    McpServer(call_tool=handler)            the same, with the handler passed to the project's own server class
    @server.resource("note://{name}")       a resource; its URI template fills the function's parameters
    @server.prompt()                        a prompt; the client fills its arguments
    @server.read_resource()                 one handler that reads every resource (like call_tool for tools)

Resources and prompts take client-controlled input just as tools do, so they are found the same way.

A handler often looks tools up in a table such as {"read_note": read_note}, a list of ("read_note", read_note) pairs, or
functions marked @register("read_note"), so we can read those too.
Anything that looks like a registration but that we cannot work out is reported as a blind spot.
"""

import ast
from dataclasses import dataclass, field

from .classes import MIXED, Classes, ClassRef
from .project import FUNCTION, Module

LOOP = (ast.For, ast.AsyncFor)
CALL_MESSAGE = "tools/call"  # what a client sends to run a tool


@dataclass(frozen=True)
class BlindSpot:
    """Something the scanner noticed but could not check."""

    file: str
    line: int
    code: str


@dataclass
class Tool:
    module: Module
    function: ast.FunctionDef | ast.AsyncFunctionDef
    name: str
    owner: ClassRef | None = None  # the class, if the tool is a method
    types: dict = field(default_factory=dict)  # classes of variables from the functions around this one
    handles_all: bool = False  # one function that runs every tool
    checked_types: bool = True  # the SDK rejects input that does not match the type hints
    skip_first: bool = False  # the first parameter is supplied by the SDK
    last_resort: bool = False  # only counts if the project has no tools that are easier to recognize
    nearby: dict = field(default_factory=dict)  # functions defined in the functions around this one, by name


class ToolFinder:
    def __init__(self, classes: Classes):
        self.classes = classes
        self.known_types = {}  # answers already worked out by _types_around()

    def find(self, module) -> tuple[list[Tool], list[BlindSpot]]:
        tools, unknown = [], []
        for node, scopes in _walk(module.tree):
            if isinstance(node, FUNCTION):
                kinds = {_method_called(d.func if isinstance(d, ast.Call) else d) for d in node.decorator_list}
                # tool/resource/prompt each register one handler whose own parameters carry input
                # (a resource's come from its URI template, a prompt's from the client). read_resource
                # and get_prompt are the low-level catch-all handlers, like call_tool.
                one_each = {"tool", "resource", "prompt"}
                catch_all = {"call_tool", "read_resource", "get_prompt"}
                if kinds & (one_each | catch_all):
                    owner = _class_around(module, scopes)
                    tools.append(self._tool(module, node, owner, scopes, all_tools=bool(kinds & catch_all)))
                elif any(_plain_name(d) == "register_tool" for d in node.decorator_list):
                    label = next(_label(d) for d in node.decorator_list if _plain_name(d) == "register_tool")
                    tools.append(self._tool(module, node, _class_around(module, scopes), scopes, label))
                elif custom := _custom_tool(module, node):
                    # A decorator the project wrote itself. We do not know it validates types, so checked=False.
                    tools.append(self._tool(module, node, _class_around(module, scopes), scopes, custom[1], checked=False))
                elif _answers_messages(node):
                    owner = _class_around(module, scopes)
                    tools.append(self._tool(module, node, owner, scopes, all_tools=True, last_resort=True))
            elif isinstance(node, ast.Dict):  # {"tools/call": self.run_tool}
                for key, value in zip(node.keys, node.values):
                    if _text(key) == CALL_MESSAGE:
                        for target in self._functions(module, value, scopes) or []:
                            tools.append(
                                self._tool(target.module, target.function, target.owner, (), all_tools=True, last_resort=True)
                            )
            elif isinstance(node, ast.Call):
                registered = _registration(node)
                if not registered:
                    continue
                expr, name, options = registered
                found = self._functions(module, expr, scopes)
                for target in found or []:
                    around = scopes if target.module is module else ()
                    tools.append(self._tool(target.module, target.function, target.owner, around, name, **options))
                if not found:
                    unknown.append(BlindSpot(module.path, node.lineno, ast.unparse(node)[:80]))
        return tools, unknown

    def tables(self, module) -> list[Tool]:
        """Functions listed by name, for a handler that looks up which one to run."""
        tools = []
        for node, scopes in _walk(module.tree):
            entries = []
            if isinstance(node, ast.Dict):  # {"read_note": read_note} or {"read_note": (read_note, schema)}
                for key, value in zip(node.keys, node.values):
                    options = value.elts if isinstance(value, ast.Tuple) else [value]
                    found = next(filter(None, (self._functions(module, o, scopes) for o in options)), None)
                    entries.append((key, found))
                if not all(found and isinstance(key, (ast.Constant, ast.Attribute)) for key, found in entries):
                    continue  # some other kind of dictionary
            elif isinstance(node, ast.Call):  # ToolInfo(name="read_note", handler=read_note)
                given = {k.arg: k.value for k in node.keywords}
                # A tool-table entry names the tool. Without a name this is something else that happens to
                # take a handler=, e.g. argparse's set_defaults(handler=...) for CLI command dispatch.
                if "handler" in given and _text(given.get("name")):
                    entries.append((given["name"], self._functions(module, given["handler"], scopes)))
            for key, found in entries:
                for target in found or []:
                    around = scopes if target.module is module else ()
                    tools.append(
                        self._tool(target.module, target.function, target.owner, around, _text(key), checked=False)
                    )
        return tools

    def pairs(self, module) -> list[Tool]:
        """Functions in a list such as [("read_note", read_note), ...], for a registration that loops over one."""
        tools = []
        for node, scopes in _walk(module.tree):
            items = node.elts if isinstance(node, ast.List) else []
            if not items or not all(isinstance(i, ast.Tuple) and len(i.elts) == 2 and _text(i.elts[0]) for i in items):
                continue
            entries = [(_text(item.elts[0]), self._functions(module, item.elts[1], scopes)) for item in items]
            if all(found for _, found in entries):
                for name, found in entries:
                    for target in found:
                        around = scopes if target.module is module else ()
                        tools.append(self._tool(target.module, target.function, target.owner, around, name))
        return tools

    def marked(self, module) -> tuple[list[Tool], list[BlindSpot]]:
        """Functions marked @register_module("file.copy"), for a project that has its own way of running them."""
        tools, unknown = [], []
        for node, scopes in _walk(module.tree):
            if isinstance(node, (*FUNCTION, ast.ClassDef)):
                name = next((_label(d) for d in node.decorator_list if _registers(d) and _label(d)), None)
                if name and isinstance(node, ast.ClassDef):
                    unknown.append(BlindSpot(module.path, node.lineno, f"class {node.name}"))
                elif name:
                    tools.append(self._tool(module, node, _class_around(module, scopes), scopes, name, checked=False))
        return tools, unknown

    def _tool(self, module, function, owner, scopes, name=None, all_tools=False, checked=True, skip_first=False, last_resort=False):
        types = self._types_around(module, scopes)
        checked = checked and not all_tools
        nearby = {
            node.name: node
            for scope in (*scopes, function)
            if isinstance(scope, FUNCTION)
            for node, inside in _walk(scope)
            if isinstance(node, FUNCTION) and not any(isinstance(s, (*FUNCTION, ast.ClassDef)) for s in inside[1:])
            if node is not scope and node is not function
        }
        return Tool(module, function, name or function.name, owner, types, all_tools, checked, skip_first, last_resort, nearby)

    def _functions(self, module, expr, scopes):
        """The project functions that this expression refers to, or None if we cannot tell."""
        if isinstance(expr, ast.Call):  # Tool(function) or Tool.from_function(function)
            if (_method_called(expr.func) or getattr(expr.func, "id", "")).endswith(("Tool", "from_function")):
                inner = _first(expr, "fn", "func", "function")
                return self._functions(module, inner, scopes) if inner else None
            return None
        if isinstance(expr, ast.Name):
            for depth in range(len(scopes) - 1, -1, -1):
                scope = scopes[depth]
                if isinstance(scope, LOOP) and getattr(scope.target, "id", None) == expr.id:
                    return self._all(module, _items(module, scope.iter, scopes[:depth]), scopes[:depth])
                if isinstance(scope, FUNCTION):
                    for node, inside in _walk(scope):
                        nested = isinstance(node, FUNCTION) and node.name == expr.id
                        if nested and not any(isinstance(s, (*FUNCTION, ast.ClassDef)) for s in inside[1:]):
                            return [_Found(module, node)]
        if not isinstance(expr, (ast.Name, ast.Attribute)) or self.classes.named(module, expr):
            return None
        target = self.classes.target(module, expr, self._types_around(module, scopes))
        return [target] if target and target.function else None

    def _all(self, module, items, scopes):
        found = [self._functions(module, item, scopes) for item in items]
        return [target for targets in found for target in targets] if found and all(found) else None

    def _types_around(self, module, scopes):
        """The classes of variables that belong to the functions around this one."""
        functions = [scope for scope in scopes if isinstance(scope, FUNCTION)]
        if not functions:
            return {}
        key = id(functions[-1])
        if key not in self.known_types:
            self.known_types[key] = {}  # stops loops
            names = {}
            for function in functions:
                owner = _class_around(module, scopes[: scopes.index(function)])
                names |= self.classes.parameter_types(module, function, owner)
                for node in ast.walk(function):
                    if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                        name, found = node.targets[0].id, self.classes.type_of(module, node.value, names)
                        names[name] = found if names.get(name) in (None, found) else MIXED
            self.known_types[key] = names
        return self.known_types[key]


@dataclass(frozen=True)
class _Found:
    """A function defined inside another function."""

    module: Module
    function: ast.FunctionDef | ast.AsyncFunctionDef
    owner: None = None


def _registration(call):
    """If this call registers a tool, return (the function, the tool's name, options for _tool)."""
    kind = _method_called(call.func)
    name = _text(next((k.value for k in call.keywords if k.arg == "name"), None))
    if kind == "add_tool":
        function = _first(call, "fn", "func", "function", "tool")
        return (function, name, {}) if function else None
    if (kind or getattr(call.func, "id", None)) == "register_tool" and len(call.args) > 1:
        return call.args[1], _text(call.args[0]), {}
    if kind == "add_request_handler" and len(call.args) == 3 and _text(call.args[0]) == "tools/call":
        return call.args[2], None, {"all_tools": True, "skip_first": True}
    if isinstance(call.func, ast.Call) and call.args:  # server.tool(name="read")(function)
        inner = _method_called(call.func.func)
        if inner == "tool":
            name = _text(_first(call.func, "name"))
            return call.args[0], name, {}
        if inner == "call_tool":
            return call.args[0], None, {"all_tools": True}
    for keyword in call.keywords:
        if isinstance(keyword.value, ast.Constant):
            continue
        if keyword.arg == "on_call_tool":
            return keyword.value, None, {"all_tools": True, "skip_first": True}
        if keyword.arg == "call_tool":  # not the SDK, so nothing is known about its parameters
            return keyword.value, None, {"all_tools": True, "last_resort": True}
    return None


def _plain_name(decorator):
    """ "register_tool" for @register_tool("x"), and for @registry.register_tool("x")."""
    func = decorator.func if isinstance(decorator, ast.Call) else decorator
    return _method_called(func) or getattr(func, "id", "")


def _registers(decorator):
    return isinstance(decorator, ast.Call) and _plain_name(decorator).startswith("register")


def _custom_tool(module, node):
    """A tool registered with a decorator the project wrote itself, e.g. @_tool("save_fact", ...).

    We trust only a decorator whose definition we can see in this file, and only when that definition
    stamps a tool identity onto the function it wraps -- an attribute whose name mentions "tool", as a
    tool decorator does to carry the tool's name and schema. That keeps an ordinary @timed or @cached
    from being mistaken for a tool. Returns (the decorator, the tool's name or None), or None.
    """
    for decorator in node.decorator_list:
        name = _plain_name(decorator)
        if not name or name == "register_tool":
            continue
        definition = next((d for d in module.tree.body if isinstance(d, FUNCTION) and d.name == name), None)
        if definition and _stamps_a_tool(definition):
            return decorator, _label(decorator)
    return None


def _stamps_a_tool(function):
    """True if this decorator marks what it wraps as a tool: it sets an attribute whose name mentions "tool"."""
    for node in ast.walk(function):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if any(isinstance(target, ast.Attribute) and "tool" in target.attr.lower() for target in targets):
            return True
    return False


def _label(decorator):
    """The name given in @register_tool("read_note") or @register_module(module_id="file.copy")."""
    if not isinstance(decorator, ast.Call):
        return None
    options = decorator.args[:1] + [k.value for k in decorator.keywords if k.arg in {"name", "id"} or (k.arg or "").endswith("_id")]
    return next((o.value for o in options if isinstance(o, ast.Constant) and isinstance(o.value, str)), None)


def _answers_messages(function):
    """True for a function with `if method == "tools/call":` or `case "tools/call":` in it."""
    for node, inside in _walk(function):
        if any(isinstance(scope, FUNCTION) for scope in inside[1:]):
            continue  # that belongs to a function defined inside this one
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
            if any(getattr(side, "value", None) == CALL_MESSAGE for side in (node.left, node.comparators[0])):
                return True
        if isinstance(node, ast.MatchValue) and getattr(node.value, "value", None) == CALL_MESSAGE:
            return True
    return False


def _walk(node, scopes=()):
    """Like ast.walk, but also gives the functions, classes and loops around each node."""
    yield node, scopes
    inside = (*scopes, node) if isinstance(node, (*FUNCTION, ast.ClassDef, *LOOP)) else scopes
    for child in ast.iter_child_nodes(node):
        yield from _walk(child, inside)


def _class_around(module, scopes):
    return ClassRef(module, scopes[-1]) if scopes and isinstance(scopes[-1], ast.ClassDef) else None


def _items(module, expr, scopes):
    """The items of a list written out in the code, either right here or under a name."""
    if isinstance(expr, ast.Name):
        for place in [*reversed([s for s in scopes if isinstance(s, FUNCTION)]), module.tree]:
            values = [
                node.value
                for node in place.body
                if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == expr.id for t in node.targets)
            ]
            if values:
                expr = values[0] if len(values) == 1 else None
                break
    return expr.elts if isinstance(expr, (ast.List, ast.Tuple, ast.Set)) else []


def _method_called(func):
    return func.attr if isinstance(func, ast.Attribute) else ""


def _first(call, *keywords):
    if call.args:
        return call.args[0]
    return next((k.value for k in call.keywords if k.arg in keywords), None)


def _text(expr):
    """The tool name in "read_note" or ToolName.READ_NOTE."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    return expr.attr if isinstance(expr, ast.Attribute) else None
