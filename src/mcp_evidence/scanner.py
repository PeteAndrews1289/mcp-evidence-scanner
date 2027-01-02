"""Find tool input that reaches a dangerous call, by reading code without running it.

This is "taint tracking". Every tool parameter starts out tainted (an attacker may control it).
We walk the tool's statements in order, note which variables the taint spreads to, and report
when a tainted value reaches a "sink": a call that runs a shell, opens a file or fetches a URL.
When the tool calls another function or method in the project, we follow the taint into it too.
When tool input goes somewhere we cannot follow, we record a blind spot instead of staying silent.
"""

import ast
import builtins
import re
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import reduce
from pathlib import Path
from typing import NamedTuple

from .checks import SAME_PATH, equal_sides, folder_question, same_path, without_not
from .classes import MIXED, Classes, Target
from .project import ADDS_TO, Project, base_name, full_name, is_fixed_list, is_test_path, leading_text
from .redirects import follows_redirects
from .sinks import (
    ALWAYS_SHELL, CODE_EXEC, CODE_EXEC_FUNCTIONS, CREATES, FILE, FILE_FUNCTIONS, FILE_WRITERS, FOLDER_FUNCTIONS,
    HTTP_ANY_VERB, HTTP_LIBRARIES, HTTP_VERBS, MAKES_FOLDER, MEMORY_FILES, NEVER_RETURNS, OPENS_FILE, PATH_METHODS,
    PATH_METHODS_IF_INPUT, RUNS_IN_THREAD, SAFE_YAML_LOADERS, SHELL, SHELL_IF_ASKED, SQL, SQL_EXECUTE, URL,
)
from .tools import BlindSpot, ToolFinder

# A weaker fact than FILE: this exact text is a safe path, but joining it to another folder may not be.
AS_IS = "file-path, used exactly as it is"
# Weaker facts than URL: the first address was checked, but a redirect can lead somewhere else.
HOST_CHECKED = "url-fetch, first address only"
HOST_LISTED = "url-fetch, first address only, and it is on a list"  # so an attacker needs help from a listed site
FIXED_ADDRESS = {URL, HOST_CHECKED, HOST_LISTED}  # the address is written in the code, so there is no check to get past

WHY = {
    SHELL: "A shell reads this text, so input containing & or ; can start extra commands.",
    FILE: "Input such as ../ or an absolute path can point outside the intended folder.",
    URL: "Input chooses the host, so it can reach internal services this machine can see.",
    CODE_EXEC: "The server runs this input as code, or rebuilds objects from it, so it can run anything.",
    SQL: "Input is built into the SQL text, so it can change the query. Pass it as a bound parameter instead.",
}
CAPABILITY = {
    SHELL: "runs programs", FILE: "accesses files", URL: "makes web requests",
    CODE_EXEC: "runs code", SQL: "runs database queries",
}

# The MCP SDK validates arguments against these types, so they cannot carry an attack string.
# Context is supplied by the SDK, not by the caller.
SAFE_TYPES = {"int", "float", "bool", "Literal", "Context", "None"}

# "https://api.example.com/..." or, for clients with a base_url, "/cities/...".
FIXED_HOST = re.compile(r"https?://[^/?#]+[/?#]|/[^/]")

# Calls that cannot do harm with the text they are given, so not following them is not a blind spot.
HARMLESS_MODULES = (
    "base64 collections copy datetime functools hashlib html itertools json logging math os.path pathlib re string "
    "textwrap time typing urllib.parse uuid"
).split()
HARMLESS_FUNCTIONS = set(dir(builtins)) - {"eval", "exec", "compile", "__import__"}
# Methods of text and containers. "get" stays out: it could be client.get(url).
HARMLESS_METHODS = {name for kind in (str, bytes, list, dict, set) for name in dir(kind)} - {"get"}
# Everyday objects have these too, so `x.get()` alone does not tell us that x is one of the project's own objects.
EVERYDAY_METHODS = {name for kind in (dict, Path, re.Match, datetime) for name in dir(kind)}
# These find a file by name in folders from the server's settings, and refuse names that lead anywhere else.
SAFE_FILE_LOOKUPS = {"django.template.loader.get_template"}
MAX_CALL_DEPTH = 40  # how many helpers deep we follow before admitting a blind spot
LOGGING_METHODS = {"debug", "info", "warning", "error", "exception", "critical"}


class Origin(NamedTuple):
    """Where a value was put together. Dangerous calls that use a value from the same place share a cause."""

    file: str
    line: int
    name: str
    entry: tuple[int, str] | None = None  # "whatever callers pass as this parameter", filled in by _resolve()


@dataclass(frozen=True)
class Taint:
    """What we know about a variable that holds tool input."""

    param: str
    steps: tuple[tuple[str, str], ...]  # (where, variable) for each hop so far
    safe_for: frozenset[str] = frozenset()  # rules a check has already ruled out
    resolved: bool = False  # Path.resolve() or os.path.realpath() was called, so ".." is gone
    same_as: str | None = None  # another variable that leads to the same file, as in `real = path.resolve()`
    checked_at: str | None = None  # where we saw a check but could not interpret it
    unlikely_for: frozenset[str] = frozenset()  # rules where the input has some say, but probably not enough
    unlikely_why: str | None = None
    origins: frozenset[Origin] = frozenset()  # more than one if, say, two branches each set it
    clean_fields: frozenset[str] = frozenset()  # for an object: fields that we saw get something other than input


@dataclass
class Report:
    kind: str  # "vulnerability" or "capability"
    rule: str
    tool: str
    file: str
    line: int
    code: str
    why: str
    confidence: str = ""
    steps: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)  # every file we read to follow this tool's input
    origins: frozenset[Origin] = frozenset()  # every place that puts together the value used here


@dataclass
class ScanResult:
    tools: int = 0
    reports: list[Report] = field(default_factory=list)
    unknown_tools: list[BlindSpot] = field(default_factory=list)  # tools registered in a way we do not know
    unknown_calls: list[BlindSpot] = field(default_factory=list)  # calls that took tool input out of sight
    assumed_harmless: list[BlindSpot] = field(default_factory=list)  # x.get(): a dict, or the project's own get()?
    trusted: dict[str, set[tuple[str, str]]] = field(default_factory=dict)  # reviewed functions that each tool relied on
    not_covered: dict[tuple[str, str], set[BlindSpot]] = field(default_factory=dict)  # calls that a review says nothing about
    tool_nodes: list = field(default_factory=list)  # (path, tool name, function node) for each tool found, for the description check

    @property
    def has_blind_spots(self):
        return not self.tools or bool(self.unknown_tools or self.unknown_calls)


def scan_project(project: Project, reviewed=None) -> ScanResult:
    """`reviewed` maps functions to what a person said about them. See reviews.py."""
    result, classes = ScanResult(), Classes(project)
    finder, seen, unknown_calls, assumed_harmless = ToolFinder(classes), set(), set(), set()
    # Test files are loaded (so calls into them resolve) but never themselves the attack surface: a tool
    # rooted in a test fixture is noise, not a finding. Discover tools only in the real modules.
    scan_modules = [module for module in project.modules.values() if not is_test_path(module.path)]

    def scan(tool):
        key = (tool.module.name, tool.function.lineno)
        if key in seen:
            return None
        seen.add(key)
        walk = _ToolScan(classes, tool, reviewed or {}, result)
        walk.run()
        for report in walk.reports:
            report.files = sorted(walk.files)
        result.reports.extend(walk.reports)
        unknown_calls.update(walk.unknown_calls)
        assumed_harmless.update(walk.assumed_harmless)
        return walk

    handlers, found = [], []
    for module in scan_modules:
        tools, unknown = finder.find(module)
        found += tools
        result.unknown_tools += unknown
    own_way = all(tool.last_resort for tool in found)  # the project answers MCP messages without the SDK
    for tool in found:
        walk = scan(tool) if own_way or not tool.last_resort else None
        if walk and tool.handles_all:
            handlers.append(walk)
        elif walk:
            result.tools += 1

    # A handler that looks up which function to run: find the functions it could be choosing from.
    listed, options = 0, []
    looks_up = any(walk.looks_up_functions for walk in handlers)
    if looks_up:
        if own_way:
            for module in scan_modules:
                tools, unknown = finder.marked(module)
                options += tools
                result.unknown_tools += unknown
        if not options:
            options = [tool for module in scan_modules for tool in finder.tables(module)]
    if result.unknown_tools:  # a registration may take its functions from a list
        options += [tool for module in scan_modules for tool in finder.pairs(module)]
    listed += sum(scan(tool) is not None for tool in options)
    # Functions marked @register_module("file.copy") are probably tools too. If we never got to them, say so.
    if own_way and not looks_up:
        for module in scan_modules:
            tools, unknown = finder.marked(module)
            result.unknown_tools += unknown
            for tool in tools:
                result.unknown_tools.append(BlindSpot(tool.module.path, tool.function.lineno, f"{tool.name} (marked, never reached)"))
    result.tools += listed + sum(len(walk.names_seen) or (0 if listed else 1) for walk in handlers)

    described = {}
    for tool in found + options:
        described.setdefault((tool.module.path, tool.function.lineno), (tool.module.path, tool.name, tool.function))
    result.tool_nodes = list(described.values())

    result.reports.sort(key=lambda report: (report.file, report.line, report.tool))
    result.unknown_calls = sorted(unknown_calls, key=lambda spot: (spot.file, spot.line, spot.code))
    result.assumed_harmless = sorted(assumed_harmless, key=lambda spot: (spot.file, spot.line, spot.code))
    return result


def scan_source(source: str) -> list[Report]:
    """Scan a single file given as text."""
    return scan_project(Project({"server.py": source})).reports


class _ToolScan:
    """Walks one tool. `state` maps variable names to Taint; a missing name is untainted."""

    def __init__(self, classes, tool, reviewed, result):
        self.classes, self.tool = classes, tool
        self.reviewed, self.result = reviewed, result
        self.name = tool.name  # changes inside `if name == "read_note":` in a handler for every tool
        self.names_seen = set()
        self.looks_up_functions = False  # it runs a function that it picked at runtime
        self.home = module = tool.module  # the file the tool is in
        self.module = module  # the file being walked right now, which changes when we follow a helper
        self.files = {module.path}
        self.aliases = dict(module.aliases)
        self.clients = {}  # the call that created each web client, e.g. {"client": the call AsyncClient()}
        # The class of each variable, if known.
        self.types = tool.types | classes.parameter_types(module, tool.function, tool.owner)
        self.depth = 0
        self.followed = {}  # helper calls already walked, and what each one proved
        self.numbers = {}  # a short number for each of those calls
        self.passed_in = {}  # {(helper call, parameter): the origins of every value passed in}
        self.exits = []  # the state at each `return` in the function being walked
        self.returned = []  # (the value, its taint) at each of those returns
        self.answers = []  # what a true answer and a false answer would prove at each of those returns
        self.reports = []
        self.unknown_calls = set()
        self.assumed_harmless = set()
        self.speculative = 0  # >0 while following one of several possible implementations of an abstract method

    def run(self):
        args = self.tool.function.args
        params = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
        if self.tool.owner and params and params[0].arg in {"self", "cls"}:
            params = params[1:]
        if self.tool.skip_first:
            params = params[1:]
        if self.tool.checked_types:
            params = [p for p in params if not _is_safe_type(p.annotation)]
        state = {
            p.arg: Taint(
                p.arg,
                ((self._where(p.lineno), p.arg),),
                origins=frozenset({Origin(self.module.path, p.lineno, f"tool input {p.arg}")}),
            )
            for p in params
        }
        self._block(self.tool.function.body, state)
        for report in self.reports:
            report.origins = self._resolve(report.origins)

    def _resolve(self, origins):
        """Replace "whatever callers pass as this parameter" with where those values were put together."""
        found, seen, waiting = set(), set(), list(origins)
        while waiting:
            origin = waiting.pop()
            if not origin.entry:
                found.add(origin)
            elif origin.entry not in seen:  # a recursive helper leads back here
                seen.add(origin.entry)
                waiting += [o._replace(name=o.name + origin.name) for o in self.passed_in[origin.entry]]
        return frozenset(found)

    def _where(self, line, module=None):
        module = module or self.module
        return f"line {line}" if module is self.home else f"{module.path} line {line}"

    # --- Walking statements. Each method returns the new state, or None if the code never continues.

    def _block(self, statements, state):
        state = dict(state)
        for stmt in statements:
            state = self._statement(stmt, state)
            if state is None:
                return None
        return state

    def _statement(self, stmt, state):
        if isinstance(stmt, ast.If):
            return self._if(stmt, state)

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._check_calls(stmt.iter, state)
            inside = dict(state)
            self._assign(stmt.target, stmt.iter, inside, same_object=False)
            return _merge(state, self._block(stmt.body, inside))

        if isinstance(stmt, ast.While):
            self._check_calls(stmt.test, state)
            return _merge(state, self._block(stmt.body, state))

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._check_calls(item.context_expr, state)
                if item.optional_vars:
                    self._assign(item.optional_vars, item.context_expr, state)
            after = self._block(stmt.body, state)
            # suppress() hides errors, so the code after it can run even if a check inside failed.
            calls = [item.context_expr for item in stmt.items if isinstance(item.context_expr, ast.Call)]
            hides_errors = any(self._full_name(call.func) == "contextlib.suppress" for call in calls)
            return _merge(state, after) if hides_errors else after

        if isinstance(stmt, ast.Match):
            self._check_calls(stmt.subject, state)
            ends = []
            for case in stmt.cases:
                value = getattr(case.pattern, "value", None)
                ends.append(self._block_for(self._tool_name(stmt.subject, value, state), case.body, state))
            return reduce(_merge, ends, state)

        if isinstance(stmt, (ast.Try, ast.TryStar)):
            after = self._block(stmt.body, state)
            if after is not None:
                after = self._block(stmt.orelse, after)
            for handler in stmt.handlers:
                after = _merge(after, self._block(handler.body, state))
            finished = self._block(stmt.finalbody, after if after is not None else state)
            return finished if after is not None else None

        self._check_calls(stmt, state)
        if isinstance(stmt, ast.Assert):
            return self._assert(stmt, state)
        self._add_to_collections(stmt, state)
        if self._never_returns(stmt, state):
            return None
        proven = self._proven_by_helper(stmt, state) | self._proven_by_relative_to(stmt, state)
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                self._assign(target, stmt.value, state)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value:
            self._assign(stmt.target, stmt.value, state)
        elif isinstance(stmt, ast.AugAssign):
            self._assign(stmt.target, ast.copy_location(ast.BinOp(stmt.target, stmt.op, stmt.value), stmt), state)
        elif isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
            if isinstance(stmt, ast.Return):
                self.exits.append(state)
                self.returned.append((stmt.value, self._taint(stmt.value, state) if stmt.value else None))
                self.answers.append({answer: self._known_if(stmt.value, answer, state) for answer in (True, False)})
            return None
        for name, (before, safe_for, checked_at) in proven.items():
            if state.get(name) is before:  # skip a variable this same line has just replaced
                state[name] = replace(before, checked_at=checked_at)
                for rule in safe_for:
                    _mark_safe(state, name, rule)
        call = getattr(stmt, "value", None)
        if isinstance(call, ast.Call) and getattr(call.func, "attr", None) == "relative_to":
            self._note_check(call.func.value, stmt.lineno, state)  # it can stop the tool, whether or not we trust it
        return state

    def _assert(self, stmt, state):
        """An assert does stop bad input, but only until someone runs Python with -O. So report it, with low confidence."""
        why = (
            f"The assert at {self._where(stmt.lineno)} blocks this, but Python skips every assert when it runs with -O. "
            "Raising an error instead would always work."
        )
        for name, after in self._learn(stmt.test, True, state).items():
            proven = after.safe_for - state[name].safe_for
            if proven:
                rules = proven | ({FILE} if AS_IS in proven else set()) | ({URL} if HOST_CHECKED in proven else set())
                state[name] = replace(_unlikely(state[name], rules & WHY.keys(), why), unlikely_why=why)
        return state

    def _never_returns(self, stmt, state):
        """True for `fail("bad path")` if fail() always raises an error."""
        value = stmt.value if isinstance(stmt, ast.Expr) else None
        call, awaited = (value.value, True) if isinstance(value, ast.Await) else (value, False)
        if not isinstance(call, ast.Call):
            return False
        sink, target = self._destination(call, state)
        if sink or not target:
            return not sink and self._full_name(call.func) in NEVER_RETURNS
        if not _is_simple_call(target, awaited) or _is_generator(target.function):
            return False
        _, (_, _, _, returns, _) = self._follow(target, call, state)
        return not returns

    def _note_check(self, tested, line, state):
        """Remember a check that can stop the tool, as evidence for whoever reads the report."""
        checked = {state[name].param for name in _names(tested) if name in state}
        for name, taint in state.items():
            if taint.param in checked and taint.checked_at is None:
                state[name] = replace(taint, checked_at=self._where(line))

    def _forget(self, name, state):
        """`name` is being replaced, so what we knew about `name` and `name.anything` is out of date."""
        for key in [key for key in state if key == name or key.startswith(name + ".")]:
            del state[key]

    def _add_to_collections(self, stmt, state):
        """After `items.append(x)`, `items["a"] = x` or `item.path = x`, those hold tool input too."""
        added = []
        for node in ast.walk(stmt):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ADDS_TO:
                if not self.classes.target(self.module, node.func, self.types):
                    added += [(node.func.value, value) for value in node.args + [k.value for k in node.keywords]]
            elif isinstance(node, ast.Assign) or (isinstance(node, ast.AnnAssign) and node.value):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                added += [(target, node.value) for target in targets if isinstance(target, ast.Subscript)]
                for target in targets:
                    if isinstance(target, ast.Attribute) and _dotted(target):  # request.path = x
                        taint = self._taint(node.value, state)
                        self._forget(_dotted(target), state)
                        if taint:
                            step = (self._where(target.lineno), _dotted(target))
                            taint = replace(_no_longer_as_is(taint), steps=taint.steps + (step,), same_as=None)
                            state[_dotted(target)] = taint
        for collection, value in added:
            while isinstance(collection, ast.Subscript):
                collection = collection.value
            taint = self._taint(value, state)
            if taint and isinstance(collection, ast.Name):
                name = collection.id
                step = (self._where(collection.lineno), name)
                origins = frozenset({Origin(self.module.path, collection.lineno, name)})
                taint = replace(
                    _no_longer_as_is(taint), steps=taint.steps + (step,), same_as=None, origins=origins, clean_fields=frozenset()
                )
                state[name] = _riskier(state[name], taint) if name in state else taint

    def _if(self, stmt, state):
        self._check_calls(stmt.test, state)
        test = stmt.test
        is_equal = isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
        name = self._tool_name(test.left, test.comparators[0], state) if is_equal else None
        then = self._block_for(name, stmt.body, self._learn(test, True, state))
        other = self._block(stmt.orelse, self._learn(stmt.test, False, state))
        after = _merge(then, other)
        if after is not None and (then is None or other is None):
            # This `if` can stop the tool, so it may be a safety check.
            after = dict(after)
            for name in _names(stmt.test):
                if name in state and name not in after:
                    after[name] = state[name]
            self._note_check(stmt.test, stmt.lineno, after)
        return after

    def _tool_name(self, variable, value, state):
        """In a handler for every tool, `name == "read_note"` tells us which tool the next lines belong to."""
        if not self.tool.handles_all or self.name != self.tool.name:
            return None
        variable_name = getattr(variable, "attr", None) or getattr(variable, "id", None)
        if variable_name not in {"name", "tool_name", "tool"} or not self._taint(variable, state):
            return None
        return value.value if isinstance(value, ast.Constant) else getattr(value, "attr", None)

    def _block_for(self, name, statements, state):
        """Walk a block that belongs to one named tool (or to no particular tool, if name is None)."""
        if not name:
            return self._block(statements, state)
        before, self.name = self.name, str(name)
        self.names_seen.add(self.name)
        after = self._block(statements, state)
        self.name = before
        return after

    # --- Safety checks: what does an `if` prove about a variable?

    def _learn(self, test, outcome, state):
        state = dict(state)
        for name, rule in self._proves(test, outcome, state):
            _mark_safe(state, name, rule)
        return state

    def _proves(self, test, outcome, state):
        """Return the (variable, rule) pairs that are safe once `test` has turned out to be `outcome`."""
        test, outcome = without_not(test, outcome)

        if isinstance(test, ast.BoolOp):
            # "a or b" was False: both were False. "a and b" was True: both were True.
            if outcome == isinstance(test.op, ast.And):
                return set().union(*(self._proves(value, outcome, state) for value in test.values))
            return self._proves_either_way(test.values, outcome, state)

        call, awaited = (test.value, True) if isinstance(test, ast.Await) else (test, False)
        if isinstance(call, ast.Call):
            sink, target = self._destination(call, state)
            if not sink and _is_simple_call(target, awaited):
                return self._proven_by_answer(target, call, outcome, state)
            if outcome and self._full_name(call.func) == "any" and len(call.args) == 1:
                return self._proven_by_any(call.args[0], state)

        inside = self._folder_check(test, outcome, state)
        if inside:
            return inside[1]

        # name in ("a", "b") or name == "a": the input can only be one of the values written in the code
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name):
            op, other = test.ops[0], test.comparators[0]
            is_member = isinstance(op, ast.In if outcome else ast.NotIn) and self._is_fixed_list(other)
            is_equal = isinstance(op, ast.Eq if outcome else ast.NotEq) and isinstance(other, ast.Constant)
            if test.left.id in state and (is_member or is_equal):
                return {(test.left.id, rule) for rule in {SHELL, FILE, AS_IS} | FIXED_ADDRESS}

        # target.host in ALLOWED_HOSTS, unless the caller also chose the list
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Attribute):
            name = getattr(test.left.value, "id", None)
            if test.left.attr in {"host", "hostname"} and name in state:
                if isinstance(test.ops[0], ast.In if outcome else ast.NotIn):
                    if not self._taint(test.comparators[0], state):
                        return {(name, HOST_CHECKED), (name, HOST_LISTED)}
        return set()

    def _is_fixed_list(self, expr):
        if is_fixed_list(expr):
            return True
        name = self._full_name(expr)
        if name is None or getattr(expr, "id", None) in self.types:  # a local variable, not the one in the file
            return False
        if name in self.module.fixed_lists:
            return True
        found = self.classes.project.find(name, "fixed_lists")
        if found:
            self.files.add(found[0].path)
        return found is not None

    def _proves_either_way(self, tests, outcome, state):
        """We know one of these was `outcome` but not which, so keep only what all of them would prove."""
        checks = [self._folder_check(*without_not(test, outcome), state) for test in tests]
        proven = []
        for test in tests:
            # In `path == folder or path.startswith(folder + os.sep)`, the first part is safe too.
            sides = equal_sides(*without_not(test, outcome))
            if sides and any(self._is_the_folder(sides, check, state) for check in checks if check):
                continue
            proven.append(self._proves(test, outcome, state))
        return set.intersection(*proven) if proven else set()

    def _is_the_folder(self, sides, check, state):
        folder, facts = check
        names = {name for name, _ in facts}
        return any(
            self._stands_for(path, state)[0] in names and same_path(other, folder, self._full_name)
            for path, other in (sides, sides[::-1])
        )

    def _folder_check(self, test, outcome, state):
        """If this proves that a path is inside a folder, return (the folder, what it proves)."""
        found = folder_question(test, outcome, self._full_name)
        if not found:
            return None
        path, folder = found
        name, resolved = self._stands_for(path, state)
        # It only means something after resolve(), and a folder that the caller chose proves nothing.
        if not name or not resolved or self._taint(folder, state):
            return None
        return folder, _path_facts(name, state)

    def _proven_by_any(self, generator, state):
        """any(path.is_relative_to(folder) for folder in FOLDERS)"""
        if not isinstance(generator, ast.GeneratorExp):
            return set()
        for part in generator.generators:
            if self._taint(part.iter, state) or state.keys() & set(_names(part.target)):
                return set()
        return self._proves(generator.elt, True, state)

    def _proven_by_answer(self, target, call, outcome, state):
        """`if is_inside(path)`: what does this answer from the helper prove about what we passed in?"""
        _, (_, _, answers, _, _) = self._follow(target, call, state)
        proven = set()
        for param, value in _pair_arguments(target, call):
            name, _ = self._stands_for(value, state)
            for rule in answers.get(outcome, {}).get(param.arg if param else None, ()):
                if name and rule in {FILE, AS_IS}:
                    proven |= _path_facts(name, state)
                elif isinstance(value, ast.Name) and name:
                    proven.add((name, rule))
        return proven

    def _known_if(self, value, answer, state):
        """What is safe if the helper returns this value and it counts as `answer`. None if it never can."""
        if value is None or isinstance(value, ast.Constant):
            if bool(value and value.value) != answer:
                return None
        else:
            state = self._learn(value, answer, state)
        return {name: taint.safe_for for name, taint in state.items()}

    # --- Taint: does this expression contain tool input?

    def _taint(self, expr, state):
        taint = self._facts(expr, state)
        return replace(taint, origins=self._origins(expr, state)) if taint else None

    def _origins(self, expr, state):
        """Where the value of this expression was put together. Handing it on unchanged does not count."""
        if isinstance(expr, ast.Await):
            return self._origins(expr.value, state)
        name = _dotted(expr)
        while name:
            if name in state:
                return _piece(state[name].origins, _dotted(expr)[len(name) :])  # "" or, for request.path, ".path"
            name = name.rpartition(".")[0]
        here = frozenset({Origin(self.module.path, expr.lineno, ast.unparse(expr))})
        if not isinstance(expr, ast.Call):
            return here
        expr = self._call_in_thread(expr)
        sink, target = self._destination(expr, state)
        if sink:
            return here
        if target:
            if not target.function or target.function.name == "__init__":
                return here  # a new object, which is not the same as any other object of that class
            # get(arguments, "path") and get(arguments, "url") give different values, so keep them apart.
            fixed = [ast.unparse(v) for v in expr.args + [k.value for k in expr.keywords] if isinstance(v, ast.Constant)]
            label = f"{target.owner.node.name}.{target.function.name}" if target.owner else target.function.name
            return frozenset({Origin(target.module.path, target.function.lineno, f"{label}({', '.join(fixed)})")})
        name, method = self._full_name(expr.func), getattr(expr.func, "attr", None)
        if name in SAME_PATH | {"os.path.realpath", "os.path.abspath", "os.path.expanduser"} and len(expr.args) == 1:
            return self._origins(expr.args[0], state)
        if method in {"resolve", "absolute", "expanduser"} and not expr.args:
            return self._origins(expr.func.value, state)
        return here

    def _facts(self, expr, state):
        found = self._parts(expr, state)
        if not found:
            return None
        taint = reduce(_riskier, found)
        if not _dotted(expr):  # anything but the object itself could be a different object
            taint = replace(taint, clean_fields=self._clean_fields(expr, state, taint))
        if FIXED_HOST.match(leading_text(expr, self.module.constants)[0]):
            taint = replace(taint, safe_for=taint.safe_for | FIXED_ADDRESS)
        host = self._host_before_input(expr, state)
        if host:
            taint = _unlikely(
                taint, {URL}, f"Input comes after the host, which comes from {host}. "
                "That is only a problem if an attacker can change where that points."
            )
        call = expr.value if isinstance(expr, ast.Await) else expr
        if isinstance(call, ast.Call):
            if self._full_name(call.func) in SAFE_FILE_LOOKUPS:
                return replace(taint, safe_for=taint.safe_for | {FILE}, resolved=False)
            opens_path = getattr(call.func, "attr", None) == "open" and (self._sink(call, state) or [None])[0] == FILE
            if self._full_name(call.func) in MEMORY_FILES | OPENS_FILE or opens_path:
                return replace(taint, safe_for=taint.safe_for | {AS_IS}, resolved=False)
        if isinstance(call, ast.Call) and self._destination(call, state)[1]:
            return taint  # one of the project's own functions, so _parts() has worked out what it returns
        if not isinstance(expr, ast.Name):
            same_as, resolved = self._stands_for(expr, state)
            taint = replace(taint, resolved=resolved)
            if not same_as:
                taint = _no_longer_as_is(taint)
        return taint

    def _clean_fields(self, expr, state, taint):
        """In Writer(topic, "out.yaml"), input goes into one field of the new object. Which ones did not get any?"""
        call = expr.value if isinstance(expr, ast.Await) else expr
        if not isinstance(call, ast.Call) or getattr(call.func, "attr", None) == "__init__":
            return frozenset()
        sink, target = self._destination(call, state)
        if sink or not target or not target.function:
            return frozenset()
        if target.function.name == "__init__":
            return self._follow(target, call, state)[1][4]
        return taint.clean_fields  # what the helper returned, as worked out by _parts()

    def _fields_without_input(self, target, exits):
        """After walking an __init__: the fields that certainly did not get tool input."""
        if target.function.name != "__init__" or not target.owner:
            return frozenset()
        values = self.classes.settled_fields(target.owner, target.function)
        holds_input = {key for state in exits for key in state}
        clean = {name for name in values if not any(f"{key}.".startswith(f"self.{name}.") for key in holds_input)}
        # We lose track of input that comes back out of `self`, as in `self.path = self.make_path()`.
        unsure = {key for key in holds_input if "." not in key}

        def is_unsure(node):
            if isinstance(node, ast.Attribute) and getattr(node.value, "id", None) == "self":
                return node.attr not in clean
            if isinstance(node, ast.Name):
                return node.id == "self" or node.id in unsure
            return any(is_unsure(child) for child in ast.iter_child_nodes(node))

        before = None
        while before != (len(clean), len(unsure)):
            before = len(clean), len(unsure)
            for names, value in _local_values(target.function):
                if is_unsure(value):
                    unsure |= names
            clean -= {name for name in clean if any(is_unsure(value) for value in values[name])}
        return frozenset(clean)

    def _host_before_input(self, expr, state):
        """In f"{BASE}/notes/{x}", input cannot change the host. Return the code that chooses it, here "BASE"."""
        host, parts = None, _text_parts(expr)
        if len(parts) < 2:
            return None
        for part in parts:
            text = part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else None
            if host and text and text[0] in "/?#" and not text.startswith("//"):
                return host
            if text is not None or self._taint(part, state):
                return None  # fixed text first is handled by FIXED_HOST
            host = ast.unparse(part)
        return None

    def _stands_for(self, expr, state):
        """Return (the variable that leads to the same file as this expression, whether ".." is gone)."""
        if isinstance(expr, ast.Name):
            return (expr.id, state[expr.id].resolved) if expr.id in state else (None, False)
        if not isinstance(expr, ast.Call) or self.classes.target(self.module, expr.func, self.types):
            return None, False
        name, method = self._full_name(expr.func), getattr(expr.func, "attr", None)
        if name in SAME_PATH and len(expr.args) == 1 and not expr.keywords:
            return self._stands_for(expr.args[0], state)
        if name == "os.path.realpath" and expr.args:
            return self._stands_for(expr.args[0], state)[0], True
        if method == "resolve":
            return self._stands_for(expr.func.value, state)[0], True
        if method == "expanduser":
            # This changes a path that starts with "~", which a resolved path never does.
            inner = expr.args[0] if name == "os.path.expanduser" and expr.args else expr.func.value
            variable, resolved = self._stands_for(inner, state)
            return (variable, True) if resolved else (None, False)
        return None, False

    def _parts(self, node, state, awaited=False):
        """The taint of each piece of tool input inside this expression."""
        if isinstance(node, ast.Name):
            if node.id in state or node.id in {"self", "cls"}:
                return [state[node.id]] if node.id in state else []
            return [taint for name, taint in state.items() if name.startswith(node.id + ".")]
        if isinstance(node, ast.Attribute) and _dotted(node):
            # For request.path.name, look for request.path.name, then request.path, then request.
            name = _dotted(node)
            while name:
                if name in state:
                    rest = _dotted(node)[len(name) + 1 :].split(".")[0]
                    return [_field(state[name], name, rest) if rest else state[name]]
                name = name.rpartition(".")[0]
            return [taint for name, taint in state.items() if name.startswith(_dotted(node) + ".")]
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):  # Writer(topic).out
            taint = self._facts(node.value, state)
            if taint and node.attr in taint.clean_fields:
                return [_field(taint, ast.unparse(node.value), node.attr)]
        if isinstance(node, ast.Call):
            in_thread = self._call_in_thread(node)
            if in_thread is not node:
                return self._parts(in_thread, state)
            taint = self._returned_by_helper(node, state, awaited)
            if taint:
                return [taint]
            # We do not know what comes back, so assume it contains whatever went in, with nothing proven.
            sink, target = self._destination(node, state)
            if not target and not sink and getattr(node.func, "attr", None) == "get" and node.args:
                # table.get(name, default)
                contents = [node.func, *node.args[1:], *node.keywords]
                return [part for child in contents for part in self._parts(child, state)] + [
                    _only_picks(part, self._where(node.lineno)) for part in self._parts(node.args[0], state)
                ]
            if target and not sink:
                parts = [part for child in ast.iter_child_nodes(node) for part in self._parts(child, state)]
                return [replace(part, resolved=False, clean_fields=frozenset()) for part in parts]
        if isinstance(node, ast.Await):
            return self._parts(node.value, state, awaited=True)
        choice = _choice(node)
        if choice:
            contents, choosers = choice
            where = self._where(node.lineno)
            return [part for child in contents for part in self._parts(child, state)] + [
                _only_picks(part, where) for child in choosers for part in self._parts(child, state)
            ]
        return [part for child in ast.iter_child_nodes(node) for part in self._parts(child, state)]

    def _assign(self, target, value, state, same_object=True):
        if same_object and isinstance(target, ast.Tuple) and isinstance(value, ast.Tuple):
            pairs = list(zip(target.elts, value.elts))
            # In `a, b = x, y`, each name gets its own value. Leave out swaps such as `a, b = b, a`.
            is_swap = any(set(_names(t)) & set(_names(v)) for i, (t, _) in enumerate(pairs) for _, v in pairs[i + 1 :])
            has_star = any(isinstance(item, ast.Starred) for item in target.elts + value.elts)
            if len(target.elts) == len(value.elts) and not is_swap and not has_star:
                for name, item in pairs:
                    self._assign(name, item, state)
                return
        taint = self._taint(value, state)
        whole = same_object and isinstance(target, ast.Name)
        new_type = self._type(value) if whole else None
        same_as = self._stands_for(value, state)[0] if whole else None
        if taint and not whole:
            # One piece of a safe path is not a safe path, and one piece of an object is not that object.
            taint = replace(_no_longer_as_is(taint), clean_fields=frozenset())
        names = [node for node in ast.walk(target) if isinstance(node, ast.Name)]
        for node in ast.walk(target):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                for name, other in state.items():
                    if other.same_as == node.id:  # it matched the old value, not the new one
                        state[name] = replace(other, same_as=None)
                self._forget(node.id, state)
                if taint:
                    steps = taint.steps + ((self._where(node.lineno), node.id),)
                    # In `path, url = both`, these are different values.
                    origins = taint.origins if node is target else _piece(taint.origins, f"[{names.index(node)}]")
                    same_as_now = same_as if same_as != node.id else None
                    state[node.id] = replace(taint, steps=steps, same_as=same_as_now, origins=origins)
                known = self.types.get(node.id)
                self.types[node.id] = new_type if known in (None, new_type) else MIXED
        # After `client = httpx.AsyncClient()`, treat client.get(...) like httpx.get(...).
        if isinstance(target, ast.Name) and isinstance(value, ast.Call):
            created = CREATES.get(self._full_name(value.func))
            if created:
                self.aliases[target.id] = created
                self.clients[target.id] = value

    # --- Sinks

    def _check_calls(self, node, state):
        for named in ast.walk(node):
            if isinstance(named, ast.NamedExpr):  # (path := folder / name)
                self._assign(named.target, named.value, state)
        for call in ast.walk(node):
            if not isinstance(call, ast.Call):
                continue
            call = self._call_in_thread(call)
            sink, target = self._destination(call, state)
            if sink:
                self._report(call, *sink, state)
            elif target and target.function:
                self._follow(target, call, state)
            elif target:
                pass  # a class with no __init__ of its own, so there is nothing to walk
            else:
                self._note_unknown_call(call, state)

    def _call_in_thread(self, call):
        """asyncio.to_thread(load, name) runs load(name), so look at it that way."""
        name = self._full_name(call.func) or ""
        position = 1 if name.endswith(".run_in_executor") else RUNS_IN_THREAD.get(name)
        if position is None or len(call.args) <= position:
            return call
        function, args, keywords = call.args[position], call.args[position + 1 :], call.keywords
        if name.startswith("anyio."):
            keywords = []  # these are settings for anyio, not for the function
        if isinstance(function, ast.Call) and self._full_name(function.func) == "functools.partial" and function.args:
            args, keywords = function.args[1:] + args, function.keywords + keywords
            function = function.args[0]
        if isinstance(function, (ast.Name, ast.Attribute)):
            return ast.copy_location(ast.Call(function, args, keywords), call)
        return call

    def _destination(self, call, state):
        """Return (sink, target): what a call does, or which function in the project it goes to."""
        nearby = self.tool.nearby.get(getattr(call.func, "id", None)) if self.module is self.home else None
        target = Target(self.home, nearby) if nearby else self.classes.target(self.module, call.func, self.types)
        # Our own store.write_text(x) is a method to follow, not Path.write_text.
        if target and target.receiver:
            return None, target
        return self._sink(call, state), target

    def _type(self, expr):
        return self.classes.type_of(self.module, expr, self.types)

    def _note_unknown_call(self, call, state):
        """If tool input goes into a call we know nothing about, say so."""
        values = call.args + [k.value for k in call.keywords]
        given = any(self._taint(value, state) for value in values)
        # In make(path).save(), the input is inside the object. That matters if save() is the project's own code.
        is_ours = isinstance(call.func, ast.Attribute) and call.func.attr in self.classes.method_names
        if not given and not (is_ours and self._taint(call.func.value, state)):
            return
        name = self._full_name(call.func) or ast.unparse(call.func)
        method = call.func.attr if isinstance(call.func, ast.Attribute) else None
        # items.copy() is a harmless list method, but shutil.copy() is not: shutil is an import.
        imported = _names(call.func)[:1] and _names(call.func)[0] in self.module.aliases
        if name in HARMLESS_FUNCTIONS or method in LOGGING_METHODS or name.endswith(("Error", "Exception")):
            return
        spot = BlindSpot(self.module.path, call.lineno, f"{ast.unparse(call.func)}()")
        if (method in HARMLESS_METHODS or (not given and method in EVERYDAY_METHODS)) and not imported:
            if is_ours:
                self.assumed_harmless.add(spot)
            return
        if any(name.startswith(module + ".") for module in HARMLESS_MODULES):
            return
        if isinstance(call.func, (ast.Subscript, ast.Call)) or getattr(call.func, "id", None) in self.types:
            self.looks_up_functions = True
        self.unknown_calls.add(spot)

    # --- Helpers: carry the taint from the call into the function being called

    def _follow(self, target, call, state):
        """Walk the helper. Return (the taint that went in, what the helper proved about it).

        The proof has five parts: {parameter: (safe_for, checked_at)} for when the helper returns normally,
        what is known about the value it returns, or None if we cannot tell,
        {answer: {parameter: safe_for}} for a helper whose answer is used as a yes or no,
        whether it can return at all,
        and, for an __init__, the fields that did not get any input.
        """
        module, helper = target.module, target.function
        nothing = ({}, None, {}, True, frozenset())
        if _is_placeholder(helper):
            # An abstract method: the real code is in the subclasses. Follow each one we can find,
            # at reduced confidence, rather than going blind -- but still blind if there are none.
            extras = self._override_targets(target, helper)
            if not extras:
                self._note_unknown_call(call, state)
                return {}, nothing
            self.speculative += 1
            for extra in extras:
                self._follow(extra, call, state)
            self.speculative -= 1
            return {}, nothing
        if self.depth >= MAX_CALL_DEPTH:
            self._note_unknown_call(call, state)
            return {}, nothing
        inside, types = self._arguments(target, call, state)
        # The same helper with the same kind of input gives the same answer, so walk it only once.
        facts = frozenset(
            (name, t.param, t.safe_for, t.resolved, t.checked_at, t.unlikely_for, t.unlikely_why, t.clean_fields)
            for name, t in inside.items()
        )
        classes = frozenset((name, t.module.name, t.node.name) for name, t in types.items() if t)
        key = (self.name, module.name, helper.lineno, helper.col_offset, facts, classes, bool(self.speculative))
        self.files.add(module.path)
        number = self.numbers.setdefault(key, len(self.numbers))
        for name, taint in inside.items():
            self.passed_in[number, name] = self.passed_in.get((number, name), frozenset()) | taint.origins
            inside[name] = replace(taint, origins=frozenset({Origin(module.path, helper.lineno, "", (number, name))}))
        if key not in self.followed:
            self.followed[key] = {}, None, {}, True, frozenset()  # a recursive call finds this, and so proves nothing
            caller = self.module, self.aliases, self.clients, self.types, self.exits, self.returned, self.answers
            self.module, self.aliases, self.clients, self.types = module, dict(module.aliases), {}, types
            self.exits, self.returned, self.answers = [], [], []
            self.depth += 1
            end = self._block(helper.body, inside)
            exits = self.exits + ([end] if end is not None else [])
            picked = _only_picks(reduce(_riskier, inside.values()), self._where(helper.lineno)) if inside else None
            returned = _proven_about_result(helper, self.returned, picked)
            if end is not None:  # falling off the end returns None, which counts as "no"
                self.answers.append({answer: self._known_if(None, answer, end) for answer in (True, False)})
            answers = _proven_by_each_answer(helper, inside, self.answers)
            clean = self._fields_without_input(target, exits)
            self.module, self.aliases, self.clients, self.types, self.exits, self.returned, self.answers = caller
            self.depth -= 1
            self.followed[key] = _proven_on_every_exit(helper, inside, exits), returned, answers, bool(exits), clean
        proof = self.followed[key]
        for review in self.reviewed.get(helper, ()) if inside else ():
            proof = self._trust(review, target, call, inside, proof)
        return inside, proof

    def _override_targets(self, target, helper):
        """When `helper` is an abstract method, the concrete implementations in the owner's subclasses."""
        if not target.owner:
            return []
        targets = []
        for sub, module, method in self.classes.concrete_overrides(target.owner, helper.name):
            if method is not helper and not _is_placeholder(method):
                targets.append(target._replace(module=module, function=method, owner=sub))
        return targets

    def _trust(self, review, target, call, inside, proof):
        """Add what a person said about this helper, but only if the call is the kind they were asked about."""
        given = {param.arg if param else None for param, value in _pair_arguments(target, call) if value is not target.receiver}
        unpacked = any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords)
        name, function = review["input"], (review["file"], review["function"])
        if given != {name} or inside.keys() != {name} or unpacked:
            # check(path, folder) depends on the folder too, and nobody has said that this folder is a good one.
            spot = BlindSpot(self.module.path, call.lineno, f"{ast.unparse(call.func)}()")
            self.result.not_covered.setdefault(function, set()).add(spot)
            return proof
        self.result.trusted.setdefault(self.name, set()).add(function)
        proven, returned, *rest = proof

        def safe(resolved):
            if review["rule"] == FILE:
                return {FILE, AS_IS} if resolved else {AS_IS}
            return {HOST_CHECKED} if review["rule"] == URL else {review["rule"]}

        if review["makes_safe"] == "input":
            safe_for, checked_at = proven.get(name, (inside[name].safe_for, inside[name].checked_at))
            proven = proven | {name: (safe_for | safe(inside[name].resolved), checked_at)}
        else:
            nothing = {
                "safe_for": frozenset(), "resolved": False, "checked_at": None, "unlikely_for": frozenset(),
                "unlikely_why": None, "clean_fields": frozenset(),
            }
            returned = returned or nothing
            returned = returned | {"safe_for": returned["safe_for"] | safe(returned["resolved"])}
        return proven, returned, *rest

    def _returned_by_helper(self, call, state, awaited):
        """For `checked_path(name)`: the taint of what comes back, or None if we cannot tell."""
        sink, target = self._destination(call, state)
        if sink or not _is_simple_call(target, awaited):
            return None
        inside, (_, returned, _, _, _) = self._follow(target, call, state)
        if not inside or not returned:
            return None
        return replace(reduce(_riskier, inside.values()), **returned)

    def _proven_by_helper(self, stmt, state):
        """If this whole statement is `helper(x)`, return what we now know about the variables passed."""
        value = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
        awaited = isinstance(value, ast.Await)
        call = value.value if awaited else value
        sink, target = self._destination(call, state) if isinstance(call, ast.Call) else (None, None)
        if sink or not _is_simple_call(target, awaited):
            return {}
        _, (proven, _, _, _, _) = self._follow(target, call, state)
        return {
            value.id: (state[value.id], *proven[param.arg])
            for param, value in _pair_arguments(target, call)
            if param and param.arg in proven and isinstance(value, ast.Name) and value.id in state
        }

    def _proven_by_relative_to(self, stmt, state):
        """`path.relative_to(folder)` raises an error if the path is outside, so carrying on proves it is inside."""
        call = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign)) else None
        if not (isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "relative_to"):
            return {}
        name, resolved = self._stands_for(call.func.value, state)
        # With walk_up=True it does not raise. A folder that the caller chose proves nothing.
        if not name or not resolved or call.keywords or any(self._taint(a, state) for a in call.args):
            return {}
        proven = {rule for _, rule in _path_facts(name, state)}
        return {name: (state[name], state[name].safe_for | proven, state[name].checked_at)}

    def _arguments(self, target, call, state):
        """Return the helper's starting point: which parameters hold tool input, and their classes."""
        module, helper, owner = target.module, target.function, target.owner
        label = f"{owner.node.name}.{helper.name}" if owner else helper.name
        inside, types = {}, self.classes.parameter_types(module, helper, owner)
        for param, value in _pair_arguments(target, call) + _unpacked_arguments(target, call):
            if param and param.arg != "self":
                types[param.arg] = self._type(value) or types.get(param.arg)
            taint = self._taint(value, state)
            if param and taint:
                step = (self._where(param.lineno, module), f"{label}({param.arg})")
                taint = replace(taint, steps=taint.steps + (step,), same_as=None)  # names differ in the helper
                inside[param.arg] = _riskier(inside[param.arg], taint) if param.arg in inside else taint
        return inside, types

    def _sink(self, call, state):
        """Return (rule, the values that matter, whether they could be an attack), or None."""
        name = self._full_name(call.func) or ""
        library, _, member = name.rpartition(".")
        if name in ALWAYS_SHELL:
            return SHELL, _arguments(call, [(0, "args"), (0, "cmd")]), True
        if name in SHELL_IF_ASKED:
            return SHELL, _arguments(call, [(0, "args")]), _asks_for_shell(call)
        if name in CODE_EXEC_FUNCTIONS:
            return CODE_EXEC, _arguments(call, CODE_EXEC_FUNCTIONS[name]), True
        if name == "yaml.load" and _unsafe_yaml(call):
            return CODE_EXEC, _arguments(call, [(0, "stream")]), True
        if name in FILE_FUNCTIONS:
            return FILE, _arguments(call, FILE_FUNCTIONS[name]), True
        if name in FOLDER_FUNCTIONS:
            values = _arguments(call, [(0, FOLDER_FUNCTIONS[name])])
            if name in MAKES_FOLDER:
                values = [self._made_for(value) for value in values]
            return (FILE, values, True) if any(self._taint(value, state) for value in values) else None
        if name in {"urllib.request.urlopen", "urllib.request.urlretrieve"}:
            return URL, _arguments(call, [(0, "url")]), True
        if library in HTTP_LIBRARIES and member in HTTP_VERBS | HTTP_ANY_VERB:
            return URL, _arguments(call, [(1 if member in HTTP_ANY_VERB else 0, "url")]), True
        if isinstance(call.func, ast.Attribute):
            receiver = call.func.value
            method = call.func.attr
            if method == "mkdir":
                receiver = self._made_for(receiver)
            if method in PATH_METHODS_IF_INPUT and self._taint(receiver, state):
                return FILE, [receiver], True
            if method in PATH_METHODS - PATH_METHODS_IF_INPUT:
                return FILE, [receiver], True
            if method in FILE_WRITERS:
                values = _arguments(call, [(0, FILE_WRITERS[method])])
                if any(self._taint(value, state) for value in values):
                    return FILE, values, True
            if method in SQL_EXECUTE:
                # Only the query string matters. A parameterized call keeps it constant (untainted),
                # so this fires exactly on the dangerous "build the SQL from input" pattern.
                values = _arguments(call, [(0, "sql")])
                if any(self._taint(value, state) for value in values):
                    return SQL, values, True
        return None

    def _made_for(self, folder):
        """`path.parent.mkdir()` makes room for `path`, so it is `path` that has to be safe."""
        if isinstance(folder, ast.Attribute) and folder.attr == "parent":
            return folder.value
        if isinstance(folder, ast.Call) and self._full_name(folder.func) == "os.path.dirname" and folder.args:
            return folder.args[0]
        return folder

    def _report(self, call, rule, values, can_attack, state):
        taints = [self._taint(value, state) for value in values] if can_attack else []
        redirects = self._follows_redirects(call) if rule == URL else False
        enough = {rule} | ({AS_IS} if rule == FILE else set()) | ({HOST_CHECKED} if rule == URL and redirects is False else set())
        taints = [t for t in taints if t and not enough & t.safe_for]
        # copy(source, target) has two paths, so explain the more worrying one.
        taint = min(taints, key=lambda t: (rule in t.unlikely_for, t.checked_at is not None), default=None)
        place = (self.module.path, call.lineno, self.module.lines[call.lineno - 1].strip())
        if taint is None:
            self.reports.append(
                Report("capability", rule, self.name, *place, f"This tool {CAPABILITY[rule]}.")
            )
            return
        why, confidence = WHY[rule], "high"
        if rule == URL and HOST_CHECKED in taint.safe_for:
            on_list = HOST_LISTED in taint.safe_for
            why = "The first address is checked, but " + (
                "this follows redirects, and the check never sees where they lead."
                if redirects else "the scanner cannot tell whether redirects are followed or checked."
            )
            if on_list:
                why += " An attacker needs a site on the list that redirects to an address they choose."
                confidence = "medium" if redirects else "low"
            else:  # any site will do, so an attacker can use their own
                confidence = "high" if redirects else "medium"
        elif taint.checked_at:
            confidence = "medium"
            why += f" The check on {taint.checked_at} may already block this; confirm by hand."
            if redirects:
                why += " Even if it does, this follows redirects, and the check never sees where they lead."
            elif redirects is None:
                why += " It would not see redirects, and the scanner cannot tell whether this follows them."
        if rule in taint.unlikely_for:
            confidence, why = "low", taint.unlikely_why
        if self.speculative and confidence == "high":
            confidence = "medium"
            why += " Reached through one of several possible implementations; the scanner cannot tell which one runs."
        steps = [f"{name} ({where})" for where, name in taint.steps]
        steps[0] = f"tool input {steps[0]}"
        steps.append(f"{ast.unparse(call.func)}() ({self._where(call.lineno)})")
        origins = frozenset().union(*(t.origins for t in taints))
        self.reports.append(Report("vulnerability", rule, self.name, *place, why, confidence, steps, origins=origins))

    def _follows_redirects(self, call):
        client = self.clients.get(getattr(getattr(call.func, "value", None), "id", None))
        return follows_redirects(self._full_name(call.func), call, client)

    def _full_name(self, node):
        return full_name(node, self.aliases)


def _path_facts(name, state):
    """What we know about a variable once the place it leads to is known to be inside the folder."""
    return {(name, AS_IS), (name, FILE)} if state[name].resolved else {(name, AS_IS)}


def _mark_safe(state, name, rule):
    """Record that a variable is safe, and with it any variable that leads to the same file."""
    state[name] = replace(state[name], safe_for=state[name].safe_for | {rule})
    other = state[name].same_as
    if rule in {FILE, AS_IS} and other in state:
        for fact in _path_facts(other, state):
            if fact[1] not in state[other].safe_for:
                _mark_safe(state, *fact)


def _dotted(node):
    """ "request.path" for that expression, or None if it is anything but names and dots."""
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return node.id if isinstance(node, ast.Name) else None


def _choice(node):
    """For code that chooses between values, return (the values, what does the choosing)."""
    if isinstance(node, ast.IfExp):
        return [node.body, node.orelse], [node.test]
    if isinstance(node, ast.Subscript):
        return [node.value], [node.slice]
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        results = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        tests = [test for part in node.generators for test in part.ifs]
        return results + [part.iter for part in node.generators], tests
    return None


def _unlikely(taint, rules, why):
    return replace(taint, unlikely_for=taint.unlikely_for | frozenset(rules), unlikely_why=taint.unlikely_why or why)


def _only_picks(taint, where):
    why = (
        f"Input chooses this value at {where}, but does not seem to be part of it. "
        "That is only a problem if an attacker can add to what it chooses from."
    )
    return _unlikely(taint, {SHELL, FILE, URL}, why)


def _field(taint, name, field):
    """What we know about name.field, when `name` is an object that holds input somewhere."""
    if field in taint.clean_fields:
        why = (
            f"Input goes into {name}, but as far as the scanner can see not into {name}.{field}. "
            "That is only a problem if something it could not follow puts input there."
        )
        taint = replace(_unlikely(taint, WHY.keys(), why), unlikely_why=why)
    return replace(taint, clean_fields=frozenset())


def _local_values(function):
    """Every (names, value) where the value is stored in those local variables."""
    found = []
    for node in ast.walk(function):
        target = getattr(node, "target", None) or getattr(node, "optional_vars", None)
        targets = node.targets if isinstance(node, ast.Assign) else [target] if isinstance(target, ast.AST) else []
        value = getattr(node, "value", None) or getattr(node, "iter", None) or getattr(node, "context_expr", None)
        if targets and value:
            found.append(({n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)} - {"self"}, value))
    return found


def _text_parts(expr):
    """The pieces of text that are joined together, in order."""
    if isinstance(expr, ast.JoinedStr):
        return [part.value if isinstance(part, ast.FormattedValue) else part for part in expr.values]
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _text_parts(expr.left) + _text_parts(expr.right)
    return [expr]


def _piece(origins, piece):
    return frozenset(origin._replace(name=origin.name + piece) for origin in origins)


def _no_longer_as_is(taint):
    return replace(taint, safe_for=taint.safe_for - {AS_IS})


def _riskier(a, b):
    """Combine two taints, keeping only the safety facts that hold for both."""
    def fine(taint):  # a checked address is at least as good as one that input probably cannot change
        return taint.unlikely_for | taint.safe_for | ({URL} if HOST_CHECKED in taint.safe_for else set())

    base = min(a, b, key=lambda taint: len(taint.safe_for | taint.unlikely_for))
    return replace(
        base,
        safe_for=a.safe_for & b.safe_for,
        unlikely_for=fine(a) & fine(b) & (a.unlikely_for | b.unlikely_for),
        unlikely_why=base.unlikely_why or a.unlikely_why or b.unlikely_why,
        resolved=a.resolved and b.resolved,
        same_as=a.same_as if a.same_as == b.same_as else None,
        clean_fields=a.clean_fields & b.clean_fields,
        origins=a.origins | b.origins,
    )


def _merge(a, b):
    """Combine the states of two branches. A branch that stopped (None) contributes nothing."""
    if a is None or b is None:
        return b if a is None else a
    return {
        # If only one branch set it, we cannot say what it matches after the branches meet.
        name: _riskier(a[name], b[name]) if name in a and name in b else replace(a.get(name) or b[name], same_as=None)
        for name in a.keys() | b.keys()
    }


def _is_placeholder(function):
    """True if the body does nothing, so the real code must be in some other class."""
    for stmt in function.body:
        is_text = isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)  # a docstring or ...
        not_implemented = isinstance(stmt, ast.Raise) and "NotImplementedError" in ast.unparse(stmt)
        if not (is_text or not_implemented or isinstance(stmt, ast.Pass)):
            return False
    return True


def _pair_arguments(target, call):
    """Match each value in a call to the parameter it lands in (None if it does not fit)."""
    args = target.function.args
    positional = args.posonlyargs + args.args
    first = []
    if target.fills_first and positional:
        first = [(positional[0], target.receiver)] if target.receiver else []
        positional = positional[1:]
    named = {p.arg: p for p in positional + args.kwonlyargs}
    pairs = [(positional[i] if i < len(positional) else args.vararg, v) for i, v in enumerate(call.args)]
    return first + pairs + [(named.get(k.arg, args.kwarg), k.value) for k in call.keywords]


def _unpacked_arguments(target, call):
    """In helper(*items, **options) we cannot see what goes where, so it could be any remaining parameter."""
    args = target.function.args
    positional = (args.posonlyargs + args.args)[1 if target.fills_first else 0 :]
    pairs = []
    for i, value in enumerate(call.args):
        if isinstance(value, ast.Starred):
            pairs += [(param, value) for param in positional[i:] + [args.vararg]]
    given = {k.arg for k in call.keywords} | {p.arg for p in positional[: len(call.args)]}
    for keyword in call.keywords:
        if keyword.arg is None:
            pairs += [(p, keyword.value) for p in positional + args.kwonlyargs if p.arg not in given]
    return pairs


def _is_simple_call(target, awaited):
    """True if calling this function simply runs it and gives back what it returns."""
    if not target or not target.function:
        return False
    # An async helper that is not awaited never runs, and a decorator could change what a call does.
    helper = target.function
    return not helper.decorator_list and awaited == isinstance(helper, ast.AsyncFunctionDef)


def _proven_about_result(helper, returned, picked):
    """What is true of the returned value, whichever `return` was used. None if we cannot tell.

    `picked` stands in for a value that we saw no input in. The input may still have chosen it.
    """
    if _is_generator(helper):
        return None
    own_names = {n.id for n in ast.walk(helper) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    own_names |= {n.arg for n in ast.walk(helper) if isinstance(n, ast.arg)}
    taints = [taint for _, taint in returned if taint]
    for value, taint in returned:
        # No taint here can mean "a fixed value" or "we lost track". Only a fixed value is known to be safe.
        if value and not taint and (own_names & set(_names(value)) or not taints) and picked:
            taints.append(picked)
    if not taints:
        return None
    taint = reduce(_riskier, taints)
    return {
        "safe_for": taint.safe_for,
        "resolved": taint.resolved,
        # If only some exits are checked it is still reported, but point the reader to the check.
        "checked_at": next((t.checked_at for t in taints if t.checked_at), None),
        "unlikely_for": taint.unlikely_for,
        "unlikely_why": taint.unlikely_why,
        "clean_fields": taint.clean_fields,
    }


def _is_generator(helper):
    return any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in ast.walk(helper))


def _untouched(helper, inside):
    """If the helper reassigns a parameter, what it checked is no longer what the caller passed in."""
    return inside.keys() - {n.id for n in ast.walk(helper) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}


def _proven_by_each_answer(helper, inside, returns):
    """What a yes or a no proves about each parameter, whichever `return` gave that answer."""
    if _is_generator(helper):
        return {}
    proven = {}
    for answer in (True, False):
        possible = [known[answer] for known in returns if known[answer] is not None]
        if possible:
            proven[answer] = {
                name: frozenset.intersection(*(known.get(name, frozenset()) for known in possible))
                for name in _untouched(helper, inside)
            }
    return proven


def _proven_on_every_exit(helper, inside, exits):
    """A check only counts if there is no way out of the helper that avoids it."""
    proven = {}
    for name in _untouched(helper, inside):
        taints = [state[name] for state in exits]
        if taints:
            safe_for = frozenset.intersection(*(t.safe_for for t in taints))
            checked_at = taints[0].checked_at if all(t.checked_at for t in taints) else inside[name].checked_at
            proven[name] = (safe_for, checked_at)
    return proven


def _names(expr):
    return [node.id for node in ast.walk(expr) if isinstance(node, ast.Name)]


def _arguments(call, places):
    """The values given for these arguments, each described as (position, name)."""
    found = []
    for position, name in places:
        given = call.args[position : position + 1] or [k.value for k in call.keywords if k.arg == name]
        # In run(*args, **options) we cannot see which value goes where, so it could be any of them.
        unpacked = [a for a in call.args if isinstance(a, ast.Starred)] + [k.value for k in call.keywords if k.arg is None]
        found += given or unpacked
    return found


def _asks_for_shell(call):
    return any(
        k.arg == "shell" and not (isinstance(k.value, ast.Constant) and not k.value.value) for k in call.keywords
    )


def _unsafe_yaml(call):
    """yaml.load(x) runs arbitrary objects unless a safe Loader is named (as Loader= or the second argument)."""
    loader = next((k.value for k in call.keywords if k.arg == "Loader"), None)
    if loader is None and len(call.args) >= 2:
        loader = call.args[1]
    if loader is None:  # the classic bare yaml.load(x)
        return True
    return (getattr(loader, "attr", None) or getattr(loader, "id", None)) not in SAFE_YAML_LOADERS


def _is_safe_type(annotation):
    if annotation is None:
        return False
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _is_safe_type(annotation.left) and _is_safe_type(annotation.right)
    base = annotation.value if isinstance(annotation, ast.Subscript) else annotation
    return ast.unparse(base) in SAFE_TYPES

