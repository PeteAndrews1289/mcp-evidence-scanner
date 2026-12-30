"""Remember that a person has read one checking function, and what they concluded.

`decide` is about one line. A review is about one function, such as a path check that 40 lines rely on.
Reviews go in the same log. A review holds only while the code it was about stays the same: a changed function
is a new function, so everything it settled comes back.
"""

import ast
import hashlib
import json
from datetime import date

from .decisions import DecisionError, append
from .project import FUNCTION
from .scanner import scan_project
from .sinks import FILE, SHELL

VERDICTS = {
    "works": "the check does its job",
    "broken": "the check can be bypassed",  # settles nothing
}
# A URL check is left out on purpose. The code can check a URL correctly and then follow a redirect to somewhere else.
RULES = (FILE, SHELL)


def find(project, file, name):
    """Return (module, class or None, function) for "check_path" or "Store.check_path". None unless there is exactly one."""
    module = next((m for m in project.modules.values() if m.path == file), None)
    owner, body = None, module.tree.body if module else []
    *classes, name = name.split(".")
    for wanted in classes:
        found = [node for node in _definitions(body) if isinstance(node, ast.ClassDef) and node.name == wanted]
        if len(found) != 1:
            return None
        owner, body = found[0], found[0].body
    found = [node for node in _definitions(body) if isinstance(node, FUNCTION) and node.name == name]
    return (module, owner, found[0]) if len(found) == 1 else None


def _definitions(body):
    """Functions and classes defined here, including inside `if` and `try`, but not inside each other."""
    for node in body:
        if isinstance(node, (*FUNCTION, ast.ClassDef)):
            yield node
        else:
            yield from _definitions(ast.iter_child_nodes(node))


def fingerprint(project, module, owner):
    """Changes when any code the function could depend on changes.

    That is its own file and every project file it imports, directly or not. A method can also depend on whatever
    set up its object, which can be anywhere, so for a method it is the whole project.
    """
    used, waiting = {}, list(project.modules.values()) if owner else [module]
    while waiting:
        current = waiting.pop()
        if current.path not in used:
            used[current.path] = current.lines
            waiting += project.imported_by(current)
    return hashlib.sha256(json.dumps(sorted(used.items())).encode()).hexdigest()


def latest(log):
    """The last review of each function in the log, which replaces any earlier one."""
    return list({(r["file"], r["function"], r["rule"]): r for r in log if "function" in r}.values())


def still_holds(review, project):
    found = find(project, review["file"], review["function"])
    return found is not None and fingerprint(project, *found[:2]) == review["fingerprint"]


def scan(project, reviews):
    """Scan again, this time trusting the functions that a person said work."""
    trusted = {}
    for review in reviews:
        trusted.setdefault(find(project, review["file"], review["function"])[2], []).append(review)
    return scan_project(project, trusted)


def make(project, file, name, given, makes_safe, rule, verdict, reason):
    """Build the log entry, or refuse if the review could not mean what the person thinks it means."""
    if not reason.strip():
        raise DecisionError("A review needs a reason, so that someone can check it later")
    found = find(project, file, name)
    if not found:
        raise DecisionError(f"There is not exactly one function called {name} in {file}")
    module, owner, function = found
    args = function.args
    if given not in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs} - {"self", "cls"}:
        raise DecisionError(f"{name} has no input called {given}")
    if function.decorator_list:
        raise DecisionError(f"{name} has a decorator, which can change what it does")
    if any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in ast.walk(function)):
        raise DecisionError(f"{name} hands back its values one at a time, which a review cannot cover")
    if makes_safe == "input" and _answers_yes_or_no(function):
        raise DecisionError(f"{name} answers yes or no, so the input is not safe just because it was called")
    return {
        "date": date.today().isoformat(),
        "verdict": verdict,
        "reason": reason.strip(),
        "rule": rule,
        "file": file,
        "function": name,
        "input": given,
        "makes_safe": makes_safe,
        "fingerprint": fingerprint(project, module, owner),
    }


def record(path, review):
    append(path, review)


def _answers_yes_or_no(function):
    returned = [node.value for node in ast.walk(function) if isinstance(node, ast.Return)]
    says_no = any(isinstance(value, ast.Constant) and value.value is False for value in returned)
    return says_no or getattr(function.returns, "id", None) == "bool"
