"""Load all of a server's Python files, and find things by name even when they are in another file."""

import ast
import tokenize
from dataclasses import dataclass
from pathlib import Path

FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
ADDS_TO = {"append", "appendleft", "add", "extend", "insert", "setdefault", "update"}  # methods that change a collection
SKIP_FOLDERS = {".venv", "venv", "node_modules", ".git", "__pycache__", "site-packages"}


def is_test_path(path: str) -> bool:
    """A project's test files are not the running server's attack surface; a tool or description rooted in one is noise."""
    lowered = path.replace("\\", "/").lower()
    name = lowered.rsplit("/", 1)[-1]
    return "/tests/" in lowered or "/test/" in lowered or name.startswith("test_") or name == "conftest.py"


@dataclass(eq=False)
class Module:
    """One Python file, parsed but never run."""

    path: str  # "notes/store.py"
    name: str  # "notes.store"
    lines: list[str]
    tree: ast.Module
    aliases: dict[str, str]  # what each imported name really is, e.g. {"sp": "subprocess"}
    constants: dict[str, str]  # top-level strings, e.g. {"API": "https://api.example.com"}
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]  # top-level functions
    classes: dict[str, ast.ClassDef]  # top-level classes
    instances: dict[str, ast.Call]  # top-level objects, e.g. {"store": the call NoteStore()}
    fixed_lists: dict[str, ast.expr]  # top-level lists of plain values that nothing in the project changes
    imports: set[str]  # everything it imports, e.g. {"notes.store.load"}
    renames: dict[str, ast.expr]  # second names, e.g. {"Client": WiresharkClient} after `Client = WiresharkClient`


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
        changed = {name for module in self.modules.values() for name in _changed_names(module.tree)}
        for module in self.modules.values():
            for name in changed & module.fixed_lists.keys():
                del module.fixed_lists[name]
        self._endings: dict[str, list[Module]] = {}  # "store" and "notes.store" both lead to "src.notes.store"
        for key, module in self.modules.items():
            while "." in key:
                key = key.partition(".")[2]
                self._endings.setdefault(key, []).append(module)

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
        matches = self._endings.get(name, [])
        return matches[0] if len(matches) == 1 else None

    def imported_by(self, module: Module) -> list[Module]:
        """Every project file that this one imports. If a name could mean several files, return them all."""
        found = []
        for name in module.imports:
            for key in (name, name.rpartition(".")[0]):  # "notes.store.load" is load, in notes.store
                found += [self.modules[key]] if key in self.modules else self._endings.get(key, [])
        return found

    def find(self, dotted: str, kind: str):
        """Turn "notes.store.load" into (module, function), or None if it is not in this project.

        `kind` says what to look for: "functions", "classes", "instances", "fixed_lists" or "renames".
        """
        seen = set()
        while dotted not in seen:
            seen.add(dotted)
            module_name, _, name = dotted.rpartition(".")
            module = self.find_module(module_name) if module_name else None
            if module is None:
                return None
            if name in getattr(module, kind):
                return module, getattr(module, kind)[name]
            # The module may only pass the name along: "from .store import load" in __init__.py.
            if name not in module.aliases:
                return None
            dotted = module.aliases[name]
        return None


def full_name(node, aliases):
    """Turn `sp.run` into "subprocess.run", following imports."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = full_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else None
    return None


def _parse(path, source):
    tree = ast.parse(source)
    parts = path.removesuffix(".py").split("/")
    is_package = parts[-1] == "__init__"
    if is_package:
        parts.pop()
    package = parts if is_package else parts[:-1]
    functions = {node.name: node for node in tree.body if isinstance(node, FUNCTION)}
    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    instances = {
        target.id: node.value
        for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call)
        for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
        if isinstance(target, ast.Name)
    }
    aliases, constants = _imports(tree, package), _string_constants(tree)
    renames = _second_names(tree, functions.keys() | classes.keys() | aliases.keys())
    aliases |= {
        name: full_name(value, aliases)
        for name, value in renames.items()
        if isinstance(value, ast.Attribute) and full_name(value, {}).split(".")[0] in aliases
    }
    fixed_lists = {
        target.id: node.value
        for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and is_fixed_list(node.value)
        for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
        if isinstance(target, ast.Name)
    }
    lines, imports = source.splitlines(), _imported(tree, package)
    return Module(
        path, ".".join(parts), lines, tree, aliases, constants, functions, classes, instances, fixed_lists, imports, renames
    )


def is_fixed_list(node):
    """True for ("a", "b") and other collections written out in the code, with nothing worked out at runtime."""
    if isinstance(node, ast.Call) and getattr(node.func, "id", None) in {"frozenset", "set", "tuple", "list"}:
        return len(node.args) == 1 and not node.keywords and is_fixed_list(node.args[0])
    items = node.keys if isinstance(node, ast.Dict) else getattr(node, "elts", None)
    return items is not None and all(isinstance(item, ast.Constant) for item in items)


def base_name(node):
    """The variable at the start of `table["a"][0]`, or the last part of `settings.table`."""
    while isinstance(node, ast.Subscript):
        node = node.value
    return getattr(node, "id", None) or getattr(node, "attr", None)


def _changed_names(tree):
    """Names of collections that are added to or replaced after they are created, anywhere in the file."""
    times_set = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ADDS_TO:
            yield base_name(node.func.value)
        elif isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(node.ctx, ast.Store):
            yield base_name(node)
        elif isinstance(node, ast.AugAssign):
            yield base_name(node.target)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            times_set[node.id] = times_set.get(node.id, 0) + 1
    yield from (name for name, times in times_set.items() if times > 1)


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
            for item in node.names:
                aliases[item.asname or item.name] = _source(node, package, item)
    return aliases


def _source(node, package, item):
    # "from .store import load": one dot is this package, each extra dot is one level up.
    start = package[: len(package) - (node.level - 1)] if node.level else []
    return ".".join([*start, *([node.module] if node.module else []), item.name])


def _imported(tree, package):
    """Unlike _imports(), this keeps every import, even if two of them set the same name."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {item.name for item in node.names}
        elif isinstance(node, ast.ImportFrom):
            found |= {_source(node, package, item) for item in node.names}
    return found


def _second_names(tree, taken):
    """After `run = queries.run`, the name `run` really is queries.run. Skip names that are ever set again."""
    times_set = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            times_set[node.id] = times_set.get(node.id, 0) + 1
    return {
        target.id: node.value
        for node in tree.body
        if isinstance(node, ast.Assign) and full_name(node.value, {})
        for target in node.targets
        if isinstance(target, ast.Name) and times_set[target.id] == 1 and target.id not in taken
    }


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
