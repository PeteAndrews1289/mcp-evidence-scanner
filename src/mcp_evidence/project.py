"""Load all of a server's Python files, and find functions by name even when they are in another file."""

import ast
import tokenize
from dataclasses import dataclass
from pathlib import Path

FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
SKIP_FOLDERS = {".venv", "venv", "node_modules", ".git", "__pycache__", "site-packages"}


@dataclass
class Module:
    """One Python file, parsed but never run."""

    path: str  # "notes/store.py"
    name: str  # "notes.store"
    lines: list[str]
    tree: ast.Module
    aliases: dict[str, str]  # what each imported name really is, e.g. {"sp": "subprocess"}
    constants: dict[str, str]  # top-level strings, e.g. {"API": "https://api.example.com"}
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]  # top-level functions


class Project:
    def __init__(self, sources: dict[str, str]):
        self.modules: dict[str, Module] = {}
        self.unreadable: dict[str, str] = {}
        for path, source in sources.items():
            try:
                module = _parse(path, source)
                self.modules[module.name] = module
            except (SyntaxError, ValueError, RecursionError) as error:
                self.unreadable[path] = str(error)

    @classmethod
    def read(cls, target: Path) -> "Project":
        """Read one file, or every Python file in a folder."""
        root = target.parent if target.is_file() else target
        files = [target] if target.is_file() else sorted(
            p for p in target.rglob("*.py") if not SKIP_FOLDERS & set(p.relative_to(target).parts)
        )
        sources, failed = {}, {}
        for path in files:
            name = path.relative_to(root).as_posix()
            try:
                with tokenize.open(path) as file:  # respects the file's declared encoding
                    sources[name] = file.read()
            except (OSError, SyntaxError, ValueError) as error:
                failed[name] = str(error)
        project = cls(sources)
        project.unreadable.update(failed)
        return project

    def find_module(self, name: str) -> Module | None:
        if name in self.modules:
            return self.modules[name]
        # In a "src/notes/store.py" layout, code still says "import notes.store".
        matches = [module for key, module in self.modules.items() if key.endswith("." + name)]
        return matches[0] if len(matches) == 1 else None

    def find_function(self, full_name: str):
        """Turn "notes.store.load" into (module, function), or None if it is not in this project."""
        seen = set()
        while full_name not in seen:
            seen.add(full_name)
            module_name, _, name = full_name.rpartition(".")
            module = self.find_module(module_name) if module_name else None
            if module is None:
                return None
            if name in module.functions:
                return module, module.functions[name]
            # The module may only pass the name along: "from .store import load" in __init__.py.
            if name not in module.aliases:
                return None
            full_name = module.aliases[name]
        return None


def _parse(path, source):
    tree = ast.parse(source)
    parts = path.removesuffix(".py").split("/")
    is_package = parts[-1] == "__init__"
    if is_package:
        parts.pop()
    package = parts if is_package else parts[:-1]
    functions = {node.name: node for node in tree.body if isinstance(node, FUNCTION)}
    aliases, constants = _imports(tree, package), _string_constants(tree)
    return Module(path, ".".join(parts), source.splitlines(), tree, aliases, constants, functions)


def _imports(tree, package):
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
                else:  # "import os.path" makes the name "os" available
                    top = item.name.split(".")[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom):
            # "from .store import load": one dot is this package, each extra dot is one level up.
            start = package[: len(package) - (node.level - 1)] if node.level else []
            source = [*start, node.module] if node.module else start
            for item in node.names:
                aliases[item.asname or item.name] = ".".join([*source, item.name])
    return aliases


def _string_constants(tree):
    constants = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            text, complete = leading_text(node.value, constants)
            for target in node.targets:
                if isinstance(target, ast.Name) and complete:
                    constants[target.id] = text
    return constants


def leading_text(node, constants):
    """Return (the fixed text a string starts with, whether the whole string is fixed)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, True
    if isinstance(node, ast.Name) and node.id in constants:
        return constants[node.id], True
    if isinstance(node, ast.FormattedValue):
        return leading_text(node.value, constants)
    if isinstance(node, ast.JoinedStr):
        parts = node.values
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = [node.left, node.right]
    else:
        return "", False
    text = ""
    for part in parts:
        piece, complete = leading_text(part, constants)
        text += piece
        if not complete:
            return text, False
    return text, True
