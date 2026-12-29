"""Recognise the ways Python code asks "is this path inside that folder?".

These functions only read the shape of the code. The scanner decides whether the path was resolved first and
whether the folder can be trusted.
"""

import ast

SAME_PATH = {"str", "os.fspath", "pathlib.Path"}  # these change the type of a path, but not where it points


def folder_question(test, outcome, name_of):
    """Return (path, folder) if `test` turning out to be `outcome` means path is inside folder, or None.

    `name_of` turns a function such as `realpath` into its full name, `os.path.realpath`.
    """
    # path.is_relative_to(folder) and path.startswith(folder + os.sep)
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and test.args and outcome:
        if test.func.attr == "is_relative_to":
            return test.func.value, test.args[0]
        if test.func.attr == "startswith" and len(test.args) == 1:
            folder = _before_separator(test.args[0], name_of)
            return (test.func.value, folder) if folder is not None else None

    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        left, op, right = test.left, test.ops[0], test.comparators[0]
        # folder in path.parents
        if isinstance(op, ast.In if outcome else ast.NotIn):
            if isinstance(right, ast.Attribute) and right.attr == "parents":
                return right.value, left
        # os.path.commonpath([path, folder]) == folder
        if isinstance(op, ast.Eq if outcome else ast.NotEq):
            for call, folder in ((left, right), (right, left)):
                call = without_conversion(call, name_of)
                if not (isinstance(call, ast.Call) and name_of(call.func) == "os.path.commonpath" and call.args):
                    continue
                items = getattr(call.args[0], "elts", [])
                if len(items) == 2:
                    for path, other in (items, items[::-1]):
                        if same_path(other, folder, name_of):
                            return path, folder
    return None


def equal_sides(test, outcome):
    """Return (a, b) if `test` turning out to be `outcome` means a == b."""
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        if isinstance(test.ops[0], ast.Eq if outcome else ast.NotEq):
            return test.left, test.comparators[0]
    return None


def without_not(test, outcome):
    while isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test, outcome = test.operand, not outcome
    return test, outcome


def without_conversion(expr, name_of):
    """`str(folder)` and `Path(folder)` mean the same place as `folder`."""
    while isinstance(expr, ast.Call) and len(expr.args) == 1 and not expr.keywords:
        if name_of(expr.func) not in SAME_PATH:
            break
        expr = expr.args[0]
    return expr


def same_path(a, b, name_of):
    return ast.dump(without_conversion(a, name_of)) == ast.dump(without_conversion(b, name_of))


def _before_separator(expr, name_of):
    """For `folder + os.sep`, return `folder`. Without a separator, "/notes" also matches "/notes-private"."""

    def is_separator(node):
        return name_of(node) == "os.sep" or (isinstance(node, ast.Constant) and node.value in ("/", "\\"))

    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add) and is_separator(expr.right):
        return expr.left
    if isinstance(expr, ast.JoinedStr) and len(expr.values) == 2:
        folder, end = expr.values
        end = end.value if isinstance(end, ast.FormattedValue) else end
        if isinstance(folder, ast.FormattedValue) and is_separator(end):
            return folder.value
    if isinstance(expr, ast.Call) and name_of(expr.func) == "os.path.join" and len(expr.args) == 2:
        if isinstance(expr.args[1], ast.Constant) and expr.args[1].value == "":
            return expr.args[0]
    return None
