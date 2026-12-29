"""Find tool input that reaches a dangerous call, by reading code without running it.

This is "taint tracking". Every tool parameter starts out tainted (an attacker may control it).
We walk the tool's statements in order, note which variables the taint spreads to, and report
when a tainted value reaches a "sink": a call that runs a shell, opens a file or fetches a URL.
When the tool calls another function in the project, we follow the taint into that function too.
When tool input goes somewhere we cannot follow, we record a blind spot instead of staying silent.
"""

import ast
import builtins
import re
from dataclasses import dataclass, field, replace
from functools import reduce

from .project import FUNCTION, Project, leading_text

SHELL, FILE, URL = "shell-command", "file-path", "url-fetch"

WHY = {
    SHELL: "A shell reads this text, so input containing & or ; can start extra commands.",
    FILE: "Input such as ../ or an absolute path can point outside the intended folder.",
    URL: "Input chooses the host, so it can reach internal services this machine can see.",
}
CAPABILITY = {SHELL: "runs programs", FILE: "accesses files", URL: "makes web requests"}

ALWAYS_SHELL = {"os.system", "os.popen", "subprocess.getoutput", "asyncio.create_subprocess_shell"}
SHELL_IF_ASKED = {f"subprocess.{name}" for name in ("run", "call", "check_call", "check_output", "Popen")}
FILE_FUNCTIONS = {"open", "os.remove", "os.unlink", "shutil.rmtree"}
FILE_METHODS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink"}
HTTP_LIBRARIES = {"requests", "httpx", "httpx2", "aiohttp"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head"}
HTTP_CLIENTS = {"Client", "AsyncClient", "Session", "ClientSession"}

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
LOGGING_METHODS = {"debug", "info", "warning", "error", "exception", "critical"}


@dataclass(frozen=True)
class Taint:
    """What we know about a variable that holds tool input."""

    param: str
    steps: tuple[tuple[str, str], ...]  # (where, variable) for each hop so far
    safe_for: frozenset[str] = frozenset()  # rules a check has already ruled out
    resolved: bool = False  # Path.resolve() was called, so ".." is gone
    checked_at: str | None = None  # where we saw a check but could not interpret it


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


@dataclass(frozen=True)
class BlindSpot:
    """Something the scanner noticed but could not check."""

    file: str
    line: int
    code: str


@dataclass
class ScanResult:
    tools: int = 0
    reports: list[Report] = field(default_factory=list)
    unknown_tools: list[BlindSpot] = field(default_factory=list)  # tools registered in a way we do not know
    unknown_calls: list[BlindSpot] = field(default_factory=list)  # calls that took tool input out of sight

    @property
    def has_blind_spots(self):
        return not self.tools or bool(self.unknown_tools or self.unknown_calls)


def scan_project(project: Project) -> ScanResult:
    result, unknown_calls = ScanResult(), set()
    for module in project.modules.values():
        result.unknown_tools += _unknown_tools(module)
        for node in ast.walk(module.tree):
            if isinstance(node, FUNCTION) and _is_tool(node):
                result.tools += 1
                scan = _ToolScan(project, module, node)
                scan.run()
                result.reports += scan.reports
                unknown_calls |= scan.unknown_calls
    result.reports.sort(key=lambda report: (report.file, report.line))
    result.unknown_calls = sorted(unknown_calls, key=lambda spot: (spot.file, spot.line, spot.code))
    return result


def scan_source(source: str) -> list[Report]:
    """Scan a single file given as text."""
    return scan_project(Project({"server.py": source})).reports


class _ToolScan:
    """Walks one tool. `state` maps variable names to Taint; a missing name is untainted."""

    def __init__(self, project, module, tool):
        self.project, self.tool = project, tool
        self.home = module  # the file the tool is in
        self.module = module  # the file being walked right now, which changes when we follow a helper
        self.aliases = dict(module.aliases)
        self.followed = {}  # helper calls already walked, and what each one proved
        self.exits = []  # the state at each `return` in the function being walked
        self.reports = []
        self.unknown_calls = set()

    def run(self):
        args = self.tool.args
        params = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
        state = {p.arg: Taint(p.arg, ((self._where(p.lineno), p.arg),)) for p in params if not _is_safe_type(p.annotation)}
        self._block(self.tool.body, state)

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
            self._assign(stmt.target, stmt.iter, inside)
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
            return reduce(_merge, [self._block(case.body, state) for case in stmt.cases], state)

        if isinstance(stmt, (ast.Try, ast.TryStar)):
            after = self._block(stmt.body, state)
            if after is not None:
                after = self._block(stmt.orelse, after)
            for handler in stmt.handlers:
                after = _merge(after, self._block(handler.body, state))
            finished = self._block(stmt.finalbody, after if after is not None else state)
            return finished if after is not None else None

        self._check_calls(stmt, state)
        proven = self._proven_by_helper(stmt, state)
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                self._assign(target, stmt.value, state)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value:
            self._assign(stmt.target, stmt.value, state)
        elif isinstance(stmt, ast.AugAssign):
            self._assign(stmt.target, ast.BinOp(stmt.target, stmt.op, stmt.value), state)
        elif isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
            if isinstance(stmt, ast.Return):
                self.exits.append(state)
            return None
        for name, (before, safe_for, checked_at) in proven.items():
            if state.get(name) is before:  # skip a variable this same line has just replaced
                state[name] = replace(before, safe_for=safe_for, checked_at=checked_at)
        return state

    def _if(self, stmt, state):
        self._check_calls(stmt.test, state)
        then = self._block(stmt.body, self._learn(stmt.test, True, state))
        other = self._block(stmt.orelse, self._learn(stmt.test, False, state))
        after = _merge(then, other)
        if after is not None and (then is None or other is None):
            # This `if` can stop the tool, so it may be a safety check. Remember it as evidence.
            checked = {state[name].param for name in _names(stmt.test) if name in state}
            for name, taint in after.items():
                if taint.param in checked and taint.checked_at is None:
                    after[name] = replace(taint, checked_at=self._where(stmt.lineno))
        return after

    # --- Safety checks: what does an `if` prove about a variable?

    def _learn(self, test, outcome, state):
        state = dict(state)
        for name, rule in self._proves(test, outcome, state):
            state[name] = replace(state[name], safe_for=state[name].safe_for | {rule})
        return state

    def _proves(self, test, outcome, state):
        """Return (variable, rule) pairs that are safe once `test` has turned out to be `outcome`."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._proves(test.operand, not outcome, state)

        if isinstance(test, ast.BoolOp):
            # "a or b" was False: both were False. "a and b" was True: both were True.
            # Any other result does not say which part decided it, so it proves nothing.
            if outcome == isinstance(test.op, ast.And):
                return [fact for value in test.values for fact in self._proves(value, outcome, state)]
            return []

        # path.is_relative_to(folder), which only means something after resolve()
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and outcome:
            name = getattr(test.func.value, "id", None)
            if test.func.attr == "is_relative_to" and name in state and state[name].resolved:
                return [(name, FILE)]

        # target.host in ALLOWED_HOSTS
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Attribute):
            name = getattr(test.left.value, "id", None)
            if test.left.attr in {"host", "hostname"} and name in state:
                if isinstance(test.ops[0], ast.In if outcome else ast.NotIn):
                    return [(name, URL)]
        return []

    # --- Taint: does this expression contain tool input?

    def _taint(self, expr, state):
        found = [state[name] for name in _names(expr) if name in state]
        if not found:
            return None
        taint = reduce(_riskier, found)
        if FIXED_HOST.match(leading_text(expr, self.module.constants)[0]):
            taint = replace(taint, safe_for=taint.safe_for | {URL})
        if not isinstance(expr, ast.Name):
            is_resolve = isinstance(expr, ast.Call) and getattr(expr.func, "attr", "") == "resolve"
            taint = replace(taint, resolved=is_resolve)
        return taint

    def _assign(self, target, value, state):
        taint = self._taint(value, state)
        for node in ast.walk(target):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                if taint:
                    state[node.id] = replace(taint, steps=taint.steps + ((self._where(node.lineno), node.id),))
                else:
                    state.pop(node.id, None)
        # After `client = httpx.AsyncClient()`, treat client.get(...) like httpx.get(...).
        if isinstance(target, ast.Name) and isinstance(value, ast.Call):
            library, _, member = (self._full_name(value.func) or "").rpartition(".")
            if library in HTTP_LIBRARIES and member in HTTP_CLIENTS:
                self.aliases[target.id] = library

    # --- Sinks

    def _check_calls(self, node, state):
        for call in ast.walk(node):
            if not isinstance(call, ast.Call):
                continue
            sink = self._sink(call, state)
            target = self._find_function(call.func)
            if sink:
                self._report(call, *sink, state)
            elif target:
                self._follow(*target, call, state)
            else:
                self._note_unknown_call(call, state)

    def _note_unknown_call(self, call, state):
        """If tool input goes into a call we know nothing about, say so."""
        values = call.args + [k.value for k in call.keywords]
        if not any(self._taint(value, state) for value in values):
            return
        name = self._full_name(call.func) or ast.unparse(call.func)
        method = call.func.attr if isinstance(call.func, ast.Attribute) else None
        # items.copy() is a harmless list method, but shutil.copy() is not: shutil is an import.
        imported = _names(call.func)[:1] and _names(call.func)[0] in self.module.aliases
        if name in HARMLESS_FUNCTIONS or method in LOGGING_METHODS or name.endswith(("Error", "Exception")):
            return
        if method in HARMLESS_METHODS and not imported:
            return
        if any(name.startswith(module + ".") for module in HARMLESS_MODULES):
            return
        self.unknown_calls.add(BlindSpot(self.module.path, call.lineno, f"{ast.unparse(call.func)}()"))

    # --- Helpers: carry the taint from the call into the function being called

    def _find_function(self, func):
        """Return (module, function) if this call goes to a function in the project."""
        name = self._full_name(func)
        if not name:
            return None
        if name in self.module.functions:
            return self.module, self.module.functions[name]
        return self.project.find_function(name)

    def _follow(self, module, helper, call, state):
        """Walk the helper. Return {parameter: (safe_for, checked_at)} for when it returns normally."""
        inside = self._arguments(module, helper, call, state)
        # The same helper with the same kind of input gives the same answer, so walk it only once.
        facts = frozenset((name, t.param, t.safe_for, t.resolved, t.checked_at) for name, t in inside.items())
        key = (module.name, helper.name, facts)
        if key not in self.followed:
            self.followed[key] = {}  # a recursive call finds this, and so proves nothing
            caller = self.module, self.aliases, self.exits
            self.module, self.aliases, self.exits = module, dict(module.aliases), []
            end = self._block(helper.body, inside)
            exits = self.exits + ([end] if end is not None else [])
            self.module, self.aliases, self.exits = caller
            self.followed[key] = _proven_on_every_exit(helper, inside, exits)
        return self.followed[key]

    def _proven_by_helper(self, stmt, state):
        """If this whole statement is `helper(x)`, return what we now know about the variables passed."""
        value = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
        awaited = isinstance(value, ast.Await)
        call = value.value if awaited else value
        target = self._find_function(call.func) if isinstance(call, ast.Call) else None
        if not target or self._sink(call, state):
            return {}
        module, helper = target
        # An async helper that is not awaited never runs, and a decorator could change what a call does.
        if helper.decorator_list or awaited != isinstance(helper, ast.AsyncFunctionDef):
            return {}
        proven = self._follow(module, helper, call, state)
        return {
            value.id: (state[value.id], *proven[param.arg])
            for param, value in _pair_arguments(helper, call)
            if param and param.arg in proven and isinstance(value, ast.Name) and value.id in state
        }

    def _arguments(self, module, helper, call, state):
        """Return the helper's starting state: which of its parameters receive tool input."""
        inside = {}
        for param, value in _pair_arguments(helper, call):
            taint = self._taint(value, state)
            if param and taint:
                step = (self._where(param.lineno, module), f"{helper.name}({param.arg})")
                taint = replace(taint, steps=taint.steps + (step,))
                inside[param.arg] = _riskier(inside[param.arg], taint) if param.arg in inside else taint
        return inside

    def _sink(self, call, state):
        """Return (rule, the value that matters, whether that value could be an attack), or None."""
        name = self._full_name(call.func) or ""
        library, _, member = name.rpartition(".")
        if name in ALWAYS_SHELL:
            return SHELL, _argument(call, "args"), True
        if name in SHELL_IF_ASKED:
            return SHELL, _argument(call, "args"), _asks_for_shell(call)
        if name in FILE_FUNCTIONS:
            return FILE, _argument(call, "file"), True
        if name == "urllib.request.urlopen" or (library in HTTP_LIBRARIES and member in HTTP_VERBS):
            return URL, _argument(call, "url"), True
        if isinstance(call.func, ast.Attribute) and call.func.attr in FILE_METHODS:
            receiver = call.func.value
            # Many unrelated objects have .open(), so only count it when tool input is involved.
            if call.func.attr != "open" or self._taint(receiver, state):
                return FILE, receiver, True
        return None

    def _report(self, call, rule, value, can_attack, state):
        taint = self._taint(value, state) if value is not None and can_attack else None
        place = (self.module.path, call.lineno, self.module.lines[call.lineno - 1].strip())
        if taint is None or rule in taint.safe_for:
            self.reports.append(
                Report("capability", rule, self.tool.name, *place, f"This tool {CAPABILITY[rule]}.")
            )
            return
        why, confidence = WHY[rule], "high"
        if taint.checked_at:
            confidence = "medium"
            why += f" The check on {taint.checked_at} may already block this; confirm by hand."
        steps = [f"{name} ({where})" for where, name in taint.steps]
        steps[0] = f"tool input {steps[0]}"
        steps.append(f"{ast.unparse(call.func)}() ({self._where(call.lineno)})")
        self.reports.append(Report("vulnerability", rule, self.tool.name, *place, why, confidence, steps))

    def _full_name(self, node):
        """Turn `sp.run` into "subprocess.run", following imports."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._full_name(node.value)
            return f"{base}.{node.attr}" if base else None
        return None


def _riskier(a, b):
    """Combine two taints, keeping only the safety facts that hold for both."""
    base = a if len(a.safe_for) <= len(b.safe_for) else b
    return replace(base, safe_for=a.safe_for & b.safe_for, resolved=a.resolved and b.resolved)


def _merge(a, b):
    """Combine the states of two branches. A branch that stopped (None) contributes nothing."""
    if a is None or b is None:
        return b if a is None else a
    return {
        name: _riskier(a[name], b[name]) if name in a and name in b else a.get(name) or b[name]
        for name in a.keys() | b.keys()
    }


def _pair_arguments(helper, call):
    """Match each value in a call to the parameter it lands in (None if it does not fit)."""
    args = helper.args
    positional = args.posonlyargs + args.args
    named = {p.arg: p for p in positional + args.kwonlyargs}
    pairs = [(positional[i] if i < len(positional) else args.vararg, v) for i, v in enumerate(call.args)]
    return pairs + [(named.get(k.arg, args.kwarg), k.value) for k in call.keywords]


def _proven_on_every_exit(helper, inside, exits):
    """A check only counts if there is no way out of the helper that avoids it."""
    # If the helper reassigns a parameter, what it checked is no longer what the caller passed in.
    reassigned = {n.id for n in ast.walk(helper) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    proven = {}
    for name in inside.keys() - reassigned:
        taints = [state[name] for state in exits]
        if taints:
            safe_for = frozenset.intersection(*(t.safe_for for t in taints))
            checked_at = taints[0].checked_at if all(t.checked_at for t in taints) else inside[name].checked_at
            proven[name] = (safe_for, checked_at)
    return proven


def _names(expr):
    return [node.id for node in ast.walk(expr) if isinstance(node, ast.Name)]


def _argument(call, keyword):
    if call.args:
        return call.args[0]
    return next((k.value for k in call.keywords if k.arg == keyword), None)


def _asks_for_shell(call):
    return any(
        k.arg == "shell" and not (isinstance(k.value, ast.Constant) and not k.value.value) for k in call.keywords
    )


def _is_tool(function):
    """True for @server.tool and @server.tool(...), whatever the server variable is called."""
    decorators = [d.func if isinstance(d, ast.Call) else d for d in function.decorator_list]
    return any(isinstance(d, ast.Attribute) and d.attr == "tool" for d in decorators)


def _unknown_tools(module):
    """Find tools registered in ways we do not understand yet, so we can say we skipped them."""
    spots = []
    for node in ast.walk(module.tree):
        if isinstance(node, FUNCTION):  # the SDK's low-level server: one handler for every tool
            decorators = [d.func if isinstance(d, ast.Call) else d for d in node.decorator_list]
            found = any(getattr(d, "attr", "") == "call_tool" for d in decorators)
        elif isinstance(node, ast.Call):  # server.add_tool(function) or server.tool()(function)
            inner = node.func.func if isinstance(node.func, ast.Call) else None
            found = getattr(node.func, "attr", "") == "add_tool" or getattr(inner, "attr", "") == "tool"
        else:
            found = False
        if found:
            code = f"call_tool handler {node.name}" if isinstance(node, FUNCTION) else ast.unparse(node)[:80]
            spots.append(BlindSpot(module.path, node.lineno, code))
    return spots


def _is_safe_type(annotation):
    if annotation is None:
        return False
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _is_safe_type(annotation.left) and _is_safe_type(annotation.right)
    base = annotation.value if isinstance(annotation, ast.Subscript) else annotation
    return ast.unparse(base) in SAFE_TYPES

