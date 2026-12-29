"""Find a server's tools, however they were registered.

    @server.tool()                          a decorator
    server.tool()(function)                 the same thing, written as a call
    server.add_tool(function)               a method
    @server.call_tool()                     one handler that runs every tool
    Server("name", on_call_tool=handler)    the same thing in version 2 of the SDK

A handler often looks tools up in a table such as {"read_note": read_note}, so we can read those too.
Anything that looks like a registration but that we cannot work out is reported as a blind spot.
"""

import ast
from dataclasses import dataclass, field

from .classes import MIXED, Classes, ClassRef
from .project import FUNCTION, Module

LOOP = (ast.For, ast.AsyncFor)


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


class ToolFinder:
    def __init__(self, classes: Classes):
        self.classes = classes
        self.known_types = {}  # answers already worked out by _types_around()

    def find(self, module) -> tuple[list[Tool], list[BlindSpot]]:
        tools, unknown = [], []
        for node, scopes in _walk(module.tree):
            if isinstance(node, FUNCTION):
                kinds = {_method_called(d.func if isinstance(d, ast.Call) else d) for d in node.decorator_list}
                if kinds & {"tool", "call_tool"}:
                    owner = _class_around(module, scopes)
                    tools.append(self._tool(module, node, owner, scopes, all_tools="call_tool" in kinds))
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
                if "handler" in given:
                    entries.append((given.get("name"), self._functions(module, given["handler"], scopes)))
            for key, found in entries:
                for target in found or []:
                    around = scopes if target.module is module else ()
                    tools.append(
                        self._tool(target.module, target.function, target.owner, around, _text(key), checked=False)
                    )
        return tools

    def _tool(self, module, function, owner, scopes, name=None, all_tools=False, checked=True, skip_first=False):
        types = self._types_around(module, scopes)
        checked = checked and not all_tools
        return Tool(module, function, name or function.name, owner, types, all_tools, checked, skip_first)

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
        if keyword.arg == "on_call_tool" and not (isinstance(keyword.value, ast.Constant)):
            return keyword.value, None, {"all_tools": True, "skip_first": True}
    return None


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
