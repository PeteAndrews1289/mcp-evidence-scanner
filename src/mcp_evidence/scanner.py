"""Find tool input that reaches a dangerous call, by reading code without running it.

This is "taint tracking". Every tool parameter starts out tainted (an attacker may control it).
We walk the tool's statements in order, note which variables the taint spreads to, and report
when a tainted value reaches a "sink": a call that runs a shell, opens a file or fetches a URL.
When the tool calls another function in the same file, we follow the taint into that function too.
"""

import ast
import re
from dataclasses import dataclass, field, replace
from functools import reduce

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

FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class Taint:
    """What we know about a variable that holds tool input."""

    param: str
    steps: tuple[tuple[int, str], ...]  # (line, variable) for each hop so far
    safe_for: frozenset[str] = frozenset()  # rules a check has already ruled out
    resolved: bool = False  # Path.resolve() was called, so ".." is gone
    checked_at: int | None = None  # a check we saw but could not interpret


@dataclass
class Report:
    kind: str  # "vulnerability" or "capability"
    rule: str
    tool: str
    line: int
    code: str
    why: str
    confidence: str = ""
    steps: list[str] = field(default_factory=list)


def scan_source(source: str) -> list[Report]:
    tree = ast.parse(source)
    aliases, constants = _imports(tree), _string_constants(tree)
    functions = {node.name: node for node in tree.body if isinstance(node, FUNCTION)}
    reports = []
    for node in ast.walk(tree):
        if isinstance(node, FUNCTION) and _is_tool(node):
            reports += _ToolScan(node, source.splitlines(), dict(aliases), constants, functions).run()
    return sorted(reports, key=lambda report: report.line)


class _ToolScan:
    """Walks one tool. `state` maps variable names to Taint; a missing name is untainted."""

    def __init__(self, tool, lines, aliases, constants, functions):
        self.tool, self.lines = tool, lines
        self.aliases, self.constants = aliases, constants
        self.functions = functions  # the file's top-level functions, by name
        self.followed = {}  # helper calls already walked, and what each one proved
        self.exits = []  # the state at each `return` in the function being walked
        self.reports = []

    def run(self):
        args = self.tool.args
        params = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
        state = {p.arg: Taint(p.arg, ((p.lineno, p.arg),)) for p in params if not _is_safe_type(p.annotation)}
        self._block(self.tool.body, state)
        return self.reports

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
                    after[name] = replace(taint, checked_at=stmt.lineno)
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
        if FIXED_HOST.match(self._leading_text(expr)[0]):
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
                    state[node.id] = replace(taint, steps=taint.steps + ((node.lineno, node.id),))
                else:
                    state.pop(node.id, None)
        # After `client = httpx.AsyncClient()`, treat client.get(...) like httpx.get(...).
        if isinstance(target, ast.Name) and isinstance(value, ast.Call):
            library, _, member = (self._full_name(value.func) or "").rpartition(".")
            if library in HTTP_LIBRARIES and member in HTTP_CLIENTS:
                self.aliases[target.id] = library

    def _leading_text(self, node):
        """Return (the fixed text a string starts with, whether the whole string is fixed)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value, True
        if isinstance(node, ast.Name) and node.id in self.constants:
            return self.constants[node.id], True
        if isinstance(node, ast.FormattedValue):
            return self._leading_text(node.value)
        if isinstance(node, ast.JoinedStr):
            parts = node.values
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = [node.left, node.right]
        else:
            return "", False
        text = ""
        for part in parts:
            piece, complete = self._leading_text(part)
            text += piece
            if not complete:
                return text, False
        return text, True

    # --- Sinks

    def _check_calls(self, node, state):
        for call in ast.walk(node):
            if not isinstance(call, ast.Call):
                continue
            sink = self._sink(call, state)
            if sink:
                self._report(call, *sink, state)
            elif isinstance(call.func, ast.Name) and call.func.id in self.functions:
                self._follow(self.functions[call.func.id], call, state)

    # --- Helpers: carry the taint from the call into the function being called

    def _follow(self, helper, call, state):
        """Walk the helper. Return {parameter: (safe_for, checked_at)} for when it returns normally."""
        inside = self._arguments(helper, call, state)
        # The same helper with the same kind of input gives the same answer, so walk it only once.
        facts = frozenset((name, t.param, t.safe_for, t.resolved, t.checked_at) for name, t in inside.items())
        key = (helper.name, facts)
        if key not in self.followed:
            self.followed[key] = {}  # a recursive call finds this, and so proves nothing
            outer_exits, self.exits = self.exits, []
            end = self._block(helper.body, inside)
            exits = self.exits + ([end] if end is not None else [])
            self.exits = outer_exits
            self.followed[key] = _proven_on_every_exit(helper, inside, exits)
        return self.followed[key]

    def _proven_by_helper(self, stmt, state):
        """If this whole statement is `helper(x)`, return what we now know about the variables passed."""
        value = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
        awaited = isinstance(value, ast.Await)
        call = value.value if awaited else value
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)):
            return {}
        helper = self.functions.get(call.func.id)
        # An async helper that is not awaited never runs, and a decorator could change what a call does.
        if not helper or helper.decorator_list or awaited != isinstance(helper, ast.AsyncFunctionDef):
            return {}
        proven = self._follow(helper, call, state)
        return {
            value.id: (state[value.id], *proven[param.arg])
            for param, value in _pair_arguments(helper, call)
            if param and param.arg in proven and isinstance(value, ast.Name) and value.id in state
        }

    def _arguments(self, helper, call, state):
        """Return the helper's starting state: which of its parameters receive tool input."""
        inside = {}
        for param, value in _pair_arguments(helper, call):
            taint = self._taint(value, state)
            if param and taint:
                step = (param.lineno, f"{helper.name}({param.arg})")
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
        code = self.lines[call.lineno - 1].strip()
        if taint is None or rule in taint.safe_for:
            self.reports.append(
                Report("capability", rule, self.tool.name, call.lineno, code, f"This tool {CAPABILITY[rule]}.")
            )
            return
        why, confidence = WHY[rule], "high"
        if taint.checked_at:
            confidence = "medium"
            why += f" The check on line {taint.checked_at} may already block this; confirm by hand."
        steps = [f"{name} (line {line})" for line, name in taint.steps]
        steps[0] = f"tool input {steps[0]}"
        steps.append(f"{ast.unparse(call.func)}() (line {call.lineno})")
        self.reports.append(
            Report("vulnerability", rule, self.tool.name, call.lineno, code, why, confidence, steps)
        )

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


def _is_safe_type(annotation):
    if annotation is None:
        return False
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return _is_safe_type(annotation.left) and _is_safe_type(annotation.right)
    base = annotation.value if isinstance(annotation, ast.Subscript) else annotation
    return ast.unparse(base) in SAFE_TYPES


def _imports(tree):
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"
    return aliases


def _string_constants(tree):
    return {
        target.id: node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
