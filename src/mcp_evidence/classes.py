"""Work out which class an object belongs to, so that a call like store.load(x) can be followed.

Python does not write this down, so we look for clues: `store = NoteStore()`, a type hint such as
`store: NoteStore`, a function that returns one, or `self.store = NoteStore()` inside another class.
With no clue, or clues that disagree, the answer is None and the scanner reports a blind spot.
"""

import ast
from typing import NamedTuple

from .project import FUNCTION, Module, Project, full_name

MIXED = object()  # a variable that has held objects of different classes, so we cannot say which
MAX_DEPTH = 8


class ClassRef(NamedTuple):
    module: Module
    node: ast.ClassDef


class Target(NamedTuple):
    """Where a call goes."""

    module: Module
    function: ast.FunctionDef | ast.AsyncFunctionDef | None  # None: a class with no __init__ to follow
    owner: ClassRef | None = None
    receiver: ast.expr | None = None  # the object before the dot, which the method sees as `self`
    fills_first: bool = False  # Python fills in the first parameter (self or cls)


class Classes:
    def __init__(self, project: Project):
        self.project = project
        self.attributes = {}  # answers already worked out by attribute_type()

    # --- Finding things by name

    def named(self, module, expr) -> ClassRef | None:
        """The class that a name such as NoteStore or store.NoteStore refers to."""
        name = full_name(expr, module.aliases)
        if name is None:
            return None
        if name in module.classes:
            return ClassRef(module, module.classes[name])
        found = self.project.find(name, "classes")
        return ClassRef(*found) if found else None

    def family(self, owner):
        """The class, then the classes it inherits from."""
        found, waiting = [], [owner]
        while waiting:
            current = waiting.pop(0)
            if current in found:
                continue
            found.append(current)
            bases = [b.value if isinstance(b, ast.Subscript) else b for b in current.node.bases]
            parents = [self.named(current.module, base) for base in bases]
            waiting = [parent for parent in parents if parent] + waiting
        return found

    def method(self, owner, name):
        for module, node in self.family(owner):
            for item in node.body:
                if isinstance(item, FUNCTION) and item.name == name:
                    return module, item
        return None

    def target(self, module, func, names) -> Target | None:
        """Where does calling `func` go? None means it leaves the project, or we cannot tell."""
        if isinstance(func, ast.Attribute):
            owner = self.type_of(module, func.value, names)
            through_class = None if owner else self.named(module, func.value)  # NoteStore.load(...)
            found = self.method(owner or through_class, func.attr) if owner or through_class else None
            if found:
                kinds = {getattr(d, "id", None) for d in found[1].decorator_list}
                if "staticmethod" in kinds:
                    return Target(*found, owner or through_class)
                if owner and "classmethod" not in kinds:
                    return Target(*found, owner, func.value, True)
                return Target(*found, owner or through_class, None, "classmethod" in kinds)
            if owner or through_class:
                return None

        created = self.named(module, func)
        if created:
            found = self.method(created, "__init__")
            return Target(*found, created, None, True) if found else Target(created.module, None, created)

        name = full_name(func, module.aliases)
        if name in module.functions:
            return Target(module, module.functions[name])
        found = self.project.find(name, "functions") if name else None
        return Target(*found) if found else None

    # --- Working out types

    def type_of(self, module, expr, names, depth=0) -> ClassRef | None:
        """The class of the object this expression gives. `names` holds what we know about variables."""
        if depth > MAX_DEPTH:
            return None
        if isinstance(expr, ast.Await):
            return self.type_of(module, expr.value, names, depth + 1)
        if isinstance(expr, ast.Name) and expr.id in names:
            known = names[expr.id]
            return known if isinstance(known, ClassRef) else None
        if isinstance(expr, ast.Call):
            return self._type_of_call(module, expr, names, depth)
        if isinstance(expr, ast.Attribute):
            owner = self.type_of(module, expr.value, names, depth + 1)
            if owner:
                return self.attribute_type(owner, expr.attr, depth + 1)
        if isinstance(expr, (ast.Name, ast.Attribute)):  # an object made at the top level of a file
            name = full_name(expr, module.aliases)
            if name in module.instances:
                return self.type_of(module, module.instances[name], {}, depth + 1)
            found = self.project.find(name, "instances") if name else None
            return self.type_of(*found, {}, depth + 1) if found else None
        return None

    def _type_of_call(self, module, call, names, depth):
        created = self.named(module, call.func)
        if created:
            return created
        target = self.target(module, call.func, names)
        if not target or not target.function:
            return None
        if target.function.returns:
            return self.from_annotation(target.module, target.function.returns)
        returned = [n.value for n in ast.walk(target.function) if isinstance(n, ast.Return) and n.value]
        types = [self.type_of(target.module, value, {}, depth + 1) for value in returned]
        return types[0] if types and all(t == types[0] for t in types) else None

    def attribute_type(self, owner, attr, depth=0):
        """The class of owner.attr, from a type hint, a property, or `self.attr = ...` in a method."""
        key = (owner.module.name, owner.node.name, attr)
        if key not in self.attributes:
            self.attributes[key] = None  # stops classes that refer to each other from looping
            self.attributes[key] = self._attribute_type(owner, attr, depth)
        return self.attributes[key]

    def _attribute_type(self, owner, attr, depth):
        for module, node in self.family(owner):
            for item in node.body:
                if isinstance(item, ast.AnnAssign) and getattr(item.target, "id", None) == attr:
                    return self.from_annotation(module, item.annotation)
                if isinstance(item, FUNCTION) and item.name == attr:
                    return self.from_annotation(module, item.returns)
            found = []
            for method in (item for item in node.body if isinstance(item, FUNCTION)):
                names = self.parameter_types(module, method, owner)
                for stmt in ast.walk(method):
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [getattr(stmt, "target", None)]
                    if not any(isinstance(t, ast.Attribute) and ast.unparse(t) == f"self.{attr}" for t in targets):
                        continue
                    if isinstance(stmt, ast.AnnAssign):
                        found.append(self.from_annotation(module, stmt.annotation))
                    elif not (isinstance(stmt.value, ast.Constant) and stmt.value.value is None):
                        found.append(self.type_of(module, stmt.value, names, depth + 1))
            if found:
                return found[0] if all(t == found[0] for t in found) else None
        return None

    def parameter_types(self, module, function, owner=None):
        args = function.args
        params = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
        names = {p.arg: self.from_annotation(module, p.annotation) for p in params}
        if owner and args.args and args.args[0].arg == "self":
            names["self"] = owner
        return names

    def from_annotation(self, module, annotation):
        """NoteStore, "NoteStore", NoteStore | None and Optional[NoteStore] all mean NoteStore."""
        if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            try:
                annotation = ast.parse(annotation.value, mode="eval").body
            except SyntaxError:
                return None
        if isinstance(annotation, ast.BinOp):
            options = [self.from_annotation(module, side) for side in (annotation.left, annotation.right)]
        elif isinstance(annotation, ast.Subscript):
            if ast.unparse(annotation.value).split(".")[-1] not in {"Optional", "Annotated", "Union"}:
                return None  # list[NoteStore] is a list, not a NoteStore
            inner = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
            options = [self.from_annotation(module, item) for item in inner]
        else:
            return self.named(module, annotation) if annotation else None
        options = [option for option in options if option]
        return options[0] if options and all(o == options[0] for o in options) else None
