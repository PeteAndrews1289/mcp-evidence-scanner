"""Work out which class an object belongs to, so that a call like store.load(x) can be followed.

Python does not write this down, so we look for clues: `store = NoteStore()`, a type hint such as
`store: NoteStore`, a function that returns one, or `self.store = NoteStore()` inside another class.
With no clue, or clues that disagree, the answer is None and the scanner reports a blind spot.
"""

import ast
from typing import NamedTuple

from .project import ADDS_TO, FUNCTION, Module, Project, full_name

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
        self.stored = {}  # answers already worked out by stored_function()
        self.lambdas = {}
        self.results = {}  # answers already worked out by _type_returned()
        self.method_names = {  # every method that the project itself has written
            item.name
            for module in project.modules.values()
            for node in ast.walk(module.tree)
            if isinstance(node, ast.ClassDef)
            for item in node.body
            if isinstance(item, FUNCTION)
        }
        self._creations = None

    # --- Finding things by name

    def _second_name(self, module, expr):
        """If this is only a second name for something, return (the module, what it stands for)."""
        name = full_name(expr, module.aliases)
        if name in module.renames:
            return module, module.renames[name]
        return self.project.find(name, "renames") if name else None

    def named(self, module, expr, depth=0) -> ClassRef | None:
        """The class that a name such as NoteStore or store.NoteStore refers to."""
        name = full_name(expr, module.aliases)
        if name is None:
            return None
        if name in module.classes:
            return ClassRef(module, module.classes[name])
        found = self.project.find(name, "classes")
        if found:
            return ClassRef(*found)
        other = self._second_name(module, expr) if depth < MAX_DEPTH else None
        return self.named(*other, depth + 1) if other else None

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

    def subclasses(self, owner):
        """Every class in the project that inherits from `owner` (directly or through others)."""
        self._look_at_objects()  # fills self._all_classes
        return [ref for ref in self._all_classes if ref != owner and owner in self.family(ref)]

    def concrete_overrides(self, owner, name):
        """(subclass, module, method) for each subclass that defines `name` itself.

        Used when `owner`.`name` is an abstract method: the real work is in the subclasses, and without
        a clue which one runs we would rather follow them all (at reduced confidence) than go blind.
        """
        found, seen = [], set()
        for sub in self.subclasses(owner):
            for module, node in self.family(sub):
                item = next((i for i in node.body if isinstance(i, FUNCTION) and i.name == name), None)
                if item and id(item) not in seen:
                    seen.add(id(item))
                    found.append((sub, module, item))
                if item:
                    break  # the nearest definition in this subclass's family wins
        return found

    def target(self, module, func, names, depth=0) -> Target | None:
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
                return self.stored_function(owner, func.attr) if owner else None

        created = self.named(module, func)
        if created:
            found = self.method(created, "__init__")
            return Target(*found, created, None, True) if found else Target(created.module, None, created)

        name = full_name(func, module.aliases)
        if name in module.functions:
            return Target(module, module.functions[name])
        found = self.project.find(name, "functions") if name else None
        if found:
            return Target(*found)
        other = self._second_name(module, func) if depth < MAX_DEPTH and getattr(func, "id", None) not in names else None
        return self.target(*other, {}, depth + 1) if other else None

    # --- Functions stored in objects: Service(find=find_note) and later self.find(name)

    def stored_function(self, owner, attr) -> Target | None:
        """The function that owner.attr holds, if everything that can set it agrees. None if we cannot tell."""
        key = (owner.module.name, owner.node.name, attr)
        if key not in self.stored:
            self.stored[key] = None  # stops loops
            values = self._stored_values(owner, attr)
            targets = [self._as_function(*value) for value in values or []]
            if targets and all(t and t.function is targets[0].function for t in targets):
                self.stored[key] = targets[0]
        return self.stored[key]

    def _stored_values(self, owner, attr):
        """Every value that can end up in owner.attr, as (module, functions around it, value). None if unknown."""
        self._look_at_objects()
        if attr in self._set_from_outside:
            return None
        family = self.family(owner)
        # The object may really be of a class that inherits from this one.
        family += [c for c in self._all_classes if c not in family and owner in self.family(c)]
        values, given = [], None  # given: which argument, of which class, ends up in owner.attr
        for ref in family:
            module, node = ref
            fields = [item for item in node.body if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)]
            names = [item.target.id for item in fields]
            if attr in names and any("dataclass" in ast.unparse(d) for d in node.decorator_list):
                if given:
                    return None
                # Only count positions in the simple case.
                simple = not node.bases and not any("ClassVar" in ast.unparse(f) or "init=" in ast.unparse(f) for f in fields)
                default = fields[names.index(attr)].value
                given = (None, names.index(attr) if simple else None, attr, default)
            for method in (item for item in node.body if isinstance(item, FUNCTION)):
                if method.name == attr:
                    return None
                params = [p.arg for p in method.args.posonlyargs + method.args.args]
                named_only = [p.arg for p in method.args.kwonlyargs]
                for stmt in ast.walk(method):
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [getattr(stmt, "target", None)]
                    if not any(isinstance(t, ast.Attribute) and ast.unparse(t) == f"self.{attr}" for t in targets):
                        continue
                    value = getattr(stmt, "value", None)
                    name = getattr(value, "id", None)
                    if method.name == "__init__" and name in params + named_only:
                        if given or name in _stored_names(method):
                            return None
                        position = params.index(name) - 1 if name in params else None
                        given = (method, position, name, _defaults(method).get(name))
                    elif value is not None:
                        values.append((module, (method,), value))
        if given:
            init, position, name, default = given
            if name in self._replaced:
                return None
            for module, around, call, created in self._creations:
                if owner not in self.family(created):
                    continue
                its_init = self.method(created, "__init__")
                if (its_init[1] if its_init else None) is not init:
                    return None  # it has its own __init__, which can pass on something else
                if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
                    return None
                passed = [k.value for k in call.keywords if k.arg == name]
                if not passed and position is not None:
                    passed = call.args[position : position + 1]
                if passed:
                    values.append((module, around, passed[0]))
                elif default is None or (position is None and call.args):
                    return None
                else:
                    values.append((created.module, (), default))
        return [v for v in values if not (isinstance(v[2], ast.Constant) and v[2].value is None)]

    def _look_at_objects(self):
        """Note every place that creates an object of one of our classes, or changes one from the outside."""
        if self._creations is not None:
            return
        self._creations, self._replaced, self._set_from_outside = [], set(), set()
        self._added_to = set()  # fields whose contents change, as in `self.items.append(x)` or `self.items[0] = x`
        self._all_classes = [ClassRef(m, node) for m in self.project.modules.values() for node in m.classes.values()]

        def visit(module, node, around, inside):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.Call):
                    created = self.named(module, child.func)
                    if inside and ast.unparse(child.func) in {"cls", "type(self)", "self.__class__"}:
                        created = inside
                    if created:
                        self._creations.append((module, around, child, created))
                    name = full_name(child.func, module.aliases)
                    if name == "dataclasses.replace":
                        self._replaced |= {k.arg for k in child.keywords}
                    elif name == "setattr" and len(child.args) > 1:
                        self._set_from_outside.add(getattr(child.args[1], "value", None))
                    if getattr(child.func, "attr", None) in ADDS_TO:
                        self._added_to.add(_holder(child.func.value))
                elif isinstance(child, ast.Attribute) and isinstance(child.ctx, ast.Store):
                    if getattr(child.value, "id", None) != "self":
                        self._set_from_outside.add(child.attr)
                        self._added_to.add(_holder(child.value))
                elif isinstance(child, ast.Subscript) and isinstance(child.ctx, ast.Store):
                    self._added_to.add(_holder(child))
                is_class = isinstance(child, ast.ClassDef) and module.classes.get(child.name) is child
                visit(
                    module, child, (*around, child) if isinstance(child, FUNCTION) else around,
                    ClassRef(module, child) if is_class else inside,
                )

        for module in self.project.modules.values():
            visit(module, module.tree, (), None)

    # --- Fields that keep the value they got when the object was made

    def settled_fields(self, owner, init):
        """{field: the values it can get} for each field that nothing but this __init__ sets or changes."""
        self._look_at_objects()
        values, stores, methods = {}, [], set()
        for _, node in self.family(owner):
            methods |= {item.name for item in node.body if isinstance(item, FUNCTION)}
            for part in ast.walk(node):
                name = getattr(part, "attr", None) or getattr(part, "id", None)
                if name in {"setattr", "vars", "__setattr__", "__dict__"}:
                    return {}  # it can set fields by name, so we cannot list them
                if isinstance(part, ast.Attribute) and isinstance(part.ctx, ast.Store):
                    if getattr(part.value, "id", None) == "self":
                        stores.append(part)
        if methods & {"__setattr__", "__getattr__", "__getattribute__"} or not init.args.args or init.args.args[0].arg != "self":
            return {}
        inner = {part for f in ast.walk(init) if isinstance(f, (*FUNCTION, ast.Lambda)) and f is not init for part in ast.walk(f)}
        understood = set()
        for stmt in ast.walk(init):
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value and stmt not in inner:
                for target in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                    if target in stores:
                        understood.add(target)
                        values.setdefault(target.attr, []).append(stmt.value)
        unsettled = {store.attr for store in stores if store not in understood}
        unsettled |= methods | self._set_from_outside | self._added_to
        return {name: found for name, found in values.items() if name not in unsettled}

    def _as_function(self, module, around, value):
        local = set().union(*(_local_names(function) for function in around))
        if isinstance(value, ast.Lambda):
            called = {_first_name(node.func) for node in ast.walk(value) if isinstance(node, ast.Call)}
            if called & local:
                return None
            if value not in self.lambdas:
                body = ast.copy_location(ast.Return(value.body), value)
                function = ast.FunctionDef("lambda", value.args, [body], [], None, None)
                function.type_params = []
                self.lambdas[value] = ast.copy_location(function, value)
            return Target(module, self.lambdas[value])
        if not isinstance(value, (ast.Name, ast.Attribute)) or _first_name(value) in local:
            return None  # a local variable may only share its name with a function
        found = self.target(module, value, {})
        return found if found and found.function and not found.fills_first else None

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
        if isinstance(expr, (ast.IfExp, ast.BoolOp)):  # W(a) if a else W(b), or: saved or W(a)
            options = [expr.body, expr.orelse] if isinstance(expr, ast.IfExp) else expr.values
            return self._agreed(module, options, names, depth)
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
        if full_name(call.func, module.aliases) in {"copy.copy", "copy.deepcopy"} and call.args:
            return self.type_of(module, call.args[0], names, depth + 1)
        target = self.target(module, call.func, names)
        if not target or not target.function:
            return None
        if target.function.returns:
            return self.from_annotation(target.module, target.function.returns)
        if target.function not in self.results:
            self.results[target.function] = None  # stops functions that call each other from looping
            self.results[target.function] = self._type_returned(target, depth)
        return self.results[target.function]

    def _agreed(self, module, values, names, depth):
        """The class that all of these have. None does not count, as in `return None` when nothing was found."""
        values = [v for v in values if not (isinstance(v, ast.Constant) and v.value is None)]
        types = [self.type_of(module, value, names, depth + 1) for value in values]
        return types[0] if types and all(t == types[0] for t in types) else None

    def _type_returned(self, target, depth):
        module, function = target.module, target.function
        names = self.parameter_types(module, function, target.owner)
        shared = {name for node in ast.walk(function) if isinstance(node, ast.Global) for name in node.names}
        values, stores = {}, {}
        for node in ast.walk(function):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                stores[node.id] = stores.get(node.id, 0) + 1
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
                for item in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if isinstance(item, ast.Name):
                        values.setdefault(item.id, []).append(node.value)
        known = dict(names)
        for name, count in stores.items():
            # Only when every place that sets the variable is a plain `name = value`.
            simple = len(values.get(name, [])) == count and name not in names
            found = self._agreed(module, values[name], known, depth) if simple else None
            if found or name not in shared:
                known[name] = found
        returned = [node.value for node in ast.walk(function) if isinstance(node, ast.Return) and node.value]
        return self._agreed(module, returned, known, depth)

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


def _local_names(function):
    """Parameters, variables and inner functions."""
    names = {node.arg for node in ast.walk(function) if isinstance(node, ast.arg)}
    names |= _stored_names(function)
    return names | {node.name for node in ast.walk(function) if isinstance(node, FUNCTION) and node is not function}


def _stored_names(function):
    return {node.id for node in ast.walk(function) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}


def _defaults(function):
    args = function.args
    positional = args.posonlyargs + args.args
    pairs = list(zip(positional[len(positional) - len(args.defaults) :], args.defaults))
    pairs += zip(args.kwonlyargs, args.kw_defaults)
    return {param.arg: default for param, default in pairs if default is not None}


def _holder(expr):
    """The field that is being changed in `self.items[0]` or `self.items`: "items"."""
    while isinstance(expr, ast.Subscript):
        expr = expr.value
    return getattr(expr, "attr", None)


def _first_name(expr):
    while isinstance(expr, ast.Attribute):
        expr = expr.value
    return getattr(expr, "id", None)
