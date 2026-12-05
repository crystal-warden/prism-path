# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What an edit changes and what it adds, read from its own text, for the Context Cloud point (contextcloud.py).

A change reaches a zone when it can alter what the zone's code does through calls (spec-policy-distribution.md, AF1).
The point asks Context Cloud about names, and this module says which names and constructs an edit puts in question,
from the file's text before and after the edit and nothing else. It never subtracts what the old text held: every
reference in the added code counts, and a line that binds a name in a function (an import, an assignment, a `for` or
`with` target, an exception name, a nested def, a parameter, `global`) makes the whole new body of the outermost
function around it count as added, since every unchanged line there may now mean something else. So does a change to a
function's header (its name, parameters or decorators). A construct counts when any line it spans is added.

  changed       every function a changed line falls in, in the old text or the new, and every function around it, by
                its dotted name as Context Cloud's index spells it (no `<locals>`)
  added         the functions of `changed` the old text does not have
  implicit      the functions of `changed` that code can run without a call the call graph sees: a special method other
                than `__init__`, and a function with a decorator other than `staticmethod` and `classmethod`
  outside       a changed line of code (not blank, not only a comment) that lies outside every function
  references    each name, attribute, call and import in the added code, as (kind, name), kind `name`, `attr`,
                `call_name`, `call_attr` or `import`; a name an import binds is spelled as the import spells it
  attribute_calls  each added call of an attribute as (receiver, name): receiver `own` for `self`, `cls` or `super()`,
                the dotted name an import or def binds for a module, class or function the file names, else `value`;
                and (`handed`, name) when the call is handed a value that is not a constant
  stores        each attribute name the added code stores or deletes (`x.name = ...`, `del x.name`, `x.name += ...`)
  module_stores each store into an attribute of a module or class the file names by an import or def, or into a name
                declared `global` or `nonlocal`: state that code anywhere may read
  computed_stores  each store or delete into the program's own tables (`__dict__`, `sys.modules`, `globals()`,
                `vars()`) or into a special attribute such as `__class__`
  value_calls   added calls whose target is a value (a parameter, a local, a module variable, a subscript, a call's
                result), which no name says
  dynamic       added calls of `getattr`, `setattr`, `eval`, `exec`, `import_module` and the other ways to reach code by
                a computed name, and loads of special attributes such as `__dict__` or `__globals__`
  attribute_access  each attribute name the added code loads, stores or deletes, not as the thing called: an attribute
                access may run a property, a descriptor or `__getattr__`
  constructs    added constructs that may run any special method without a call: an operator, a comparison, a
                subscript, an iteration or unpacking, `yield from`, a `with`, a format, a truth test, a dict or set
                display, `**`, `raise`, `match`, `del`, an augmented assignment, and a call of a builtin that is handed
                a value
  escapes       each name or attribute the added code hands on as a value without calling it (an argument, a store, a
                return), not a receiver; outside code or a call through a value may run it later
  handed_calls  each added call handed a value that is not a constant, as (receiver, last name): receiver `name` for a
                call of a bare name, else as in `attribute_calls`; code outside the project that such a call runs may
                run the value's special methods
  handed_functions  added lambdas and nested functions handed on as values

Nothing here asks Context Cloud. A text that does not parse raises SyntaxError (the point reads `unknown`). This module
imports no other prismpath package.
"""
from __future__ import annotations

import ast
import builtins
import difflib
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, Iterator, List, Set, Tuple

PLAIN_DECORATORS = frozenset({"staticmethod", "classmethod"})
DYNAMIC = frozenset({"getattr", "setattr", "delattr", "eval", "exec", "compile", "globals", "vars", "locals",
                     "__import__", "import_module", "attrgetter", "methodcaller", "reload"})
STATE_TABLES = frozenset({"__dict__", "modules", "__globals__", "__builtins__", "globals()", "vars()", "locals()"})
PLAIN_DUNDERS = frozenset({"__name__", "__qualname__", "__doc__", "__module__", "__file__", "__version__", "__all__",
                           "__spec__", "__package__"})
NOT_RUN = frozenset({"isinstance", "issubclass"})
BUILTIN_NAMES = frozenset(dir(builtins))
CONSTRUCTS = (ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.Subscript, ast.Starred, ast.JoinedStr, ast.Await,
              ast.YieldFrom, ast.Dict, ast.Set, ast.DictComp, ast.SetComp, ast.ListComp, ast.GeneratorExp, ast.IfExp,
              ast.AugAssign, ast.Delete, ast.Raise)
DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def special(name: str) -> bool:
    """A special method name other than `__init__`, the one a call graph sees run (a class's construction)."""
    last = name.rsplit(".", 1)[-1]
    return dunder(last) and last != "__init__"


def dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


@dataclass
class EditReading:
    changed: Set[str] = field(default_factory=set)
    added: Set[str] = field(default_factory=set)
    implicit: Set[str] = field(default_factory=set)
    outside: bool = False
    references: Counter = field(default_factory=Counter)
    attribute_calls: Counter = field(default_factory=Counter)
    stores: Counter = field(default_factory=Counter)
    module_stores: List[str] = field(default_factory=list)
    computed_stores: List[str] = field(default_factory=list)
    value_calls: List[str] = field(default_factory=list)
    dynamic: List[str] = field(default_factory=list)
    attribute_access: Counter = field(default_factory=Counter)
    constructs: List[str] = field(default_factory=list)
    escapes: Counter = field(default_factory=Counter)
    handed_calls: Counter = field(default_factory=Counter)
    handed_functions: int = 0
    whole: Set[str] = field(default_factory=set)     # functions read whole: the edit binds a name in them


def changed_lines(old: str, new: str) -> Tuple[Set[int], Set[int]]:
    """(lines of the old text that change, lines of the new text that are added), 1-based."""
    a, b = old.splitlines(), new.splitlines()
    old_lines, new_lines = set(), set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag != "equal":
            old_lines.update(range(i1 + 1, i2 + 1))
            new_lines.update(range(j1 + 1, j2 + 1))
    return old_lines, new_lines


class _Function:
    def __init__(self, node: ast.AST, name: str, start: int):
        self.node, self.name, self.start, self.end = node, name, start, node.end_lineno


def _functions(tree: ast.AST, module: str) -> List[_Function]:
    """Every function of the tree, by its dotted name as the index spells it; its first line is its first decorator's."""
    found: List[_Function] = []

    def walk(node: ast.AST, names: List[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, DEFS):
                inner = names + [child.name]
                if not isinstance(child, ast.ClassDef):
                    start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                    found.append(_Function(child, ".".join([module] + inner), start))
                walk(child, inner)
            else:
                walk(child, names)

    walk(tree, [])
    return found


def _around(functions: List[_Function], line: int) -> List[_Function]:
    return [f for f in functions if f.start <= line <= f.end]


def _code_line(lines: List[str], line: int) -> bool:
    text = lines[line - 1].strip() if 0 < line <= len(lines) else ""
    return bool(text) and not text.startswith("#")


def _decorator_name(node: ast.AST) -> str:
    target = node.func if isinstance(node, ast.Call) else node
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ""


def _implicit(function: _Function) -> bool:
    node = function.node
    return special(function.name) or any(_decorator_name(d) not in PLAIN_DECORATORS for d in node.decorator_list)


def _span(node: ast.AST) -> range:
    start = getattr(node, "lineno", None)
    if start is None:
        return range(0)
    return range(start, (getattr(node, "end_lineno", None) or start) + 1)


def _on(node: ast.AST, region: Set[int]) -> bool:
    return any(line in region for line in _span(node))


def _binds(node: ast.AST) -> bool:
    """The node binds a name in the scope it sits in."""
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return True
    if isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.arg, ast.NamedExpr) + DEFS):
        return True
    if isinstance(node, ast.ExceptHandler) and node.name:
        return True
    if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
        return True
    if isinstance(node, ast.MatchMapping) and node.rest:
        return True
    return False


def _module_bindings(tree: ast.Module) -> Tuple[Dict[str, str], Set[str]]:
    """({name: what it names} for the module's defs, classes and imports, the names its other statements store)."""
    named: Dict[str, str] = {}
    values: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    values.add("*")
                    continue
                if isinstance(node, ast.ImportFrom):
                    base = ("." * node.level) + (node.module or "")
                    named[alias.asname or alias.name] = f"{base}.{alias.name}" if base else alias.name
                else:
                    named[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
    for node in tree.body:
        if isinstance(node, DEFS):
            named[node.name] = node.name
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            values.add(node.id)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            values.update(node.names)
    return named, values


def _own(node: ast.AST) -> Iterator[ast.AST]:
    """Every node of a function's own code: its body, not the bodies of the functions and classes nested in it (their
    def lines count, as the binding of a name)."""
    stack = list(node.body) + list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
    while stack:
        child = stack.pop()
        yield child
        if isinstance(child, DEFS):
            stack.extend(child.decorator_list)
            if not isinstance(child, ast.ClassDef):
                stack.extend(child.args.defaults)
                stack.extend(d for d in child.args.kw_defaults if d is not None)
            else:
                stack.extend(child.bases)
                stack.extend(k.value for k in child.keywords)
            continue
        stack.extend(ast.iter_child_nodes(child))


def _bound_in(node: ast.AST) -> Set[str]:
    """The names a function binds as values: its parameters and every name it stores."""
    names: Set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            names.add(child.id)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            names.add(child.name)
        elif isinstance(child, ast.arg):
            names.add(child.arg)
        elif isinstance(child, (ast.Import, ast.ImportFrom)):
            names.update((a.asname or a.name.split(".")[0]) for a in child.names)
    return names


def _imported_only(node: ast.AST) -> Dict[str, str]:
    """{name: what the import spells} for the names a function binds by an import and by nothing else."""
    imports: Dict[str, str] = {}
    other: Set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, (ast.Import, ast.ImportFrom)):
            for alias in child.names:
                if isinstance(child, ast.ImportFrom):
                    base = ("." * child.level) + (child.module or "")
                    imports.setdefault(alias.asname or alias.name, f"{base}.{alias.name}" if base else alias.name)
                elif alias.asname:
                    imports.setdefault(alias.asname, alias.name)
                else:
                    imports.setdefault(alias.name.split(".")[0], alias.name.split(".")[0])
        elif isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            other.add(child.id)
        elif isinstance(child, ast.arg):
            other.add(child.arg)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            other.add(child.name)
    return {k: v for k, v in imports.items() if k not in other and k not in _declared(node)}


def _nested_defs(node: ast.AST) -> Set[str]:
    return {child.name for child in ast.walk(node) if isinstance(child, DEFS) and child is not node}


def _declared(node: ast.AST) -> Set[str]:
    out: Set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, (ast.Global, ast.Nonlocal)):
            out.update(child.names)
    return out


def _dotted(node: ast.AST) -> str:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func) + "()")
    else:
        parts.append("?")
    return ".".join(reversed(parts))


class _Reader:
    """Reads the added code of one function of the new text."""

    def __init__(self, reading: EditReading, tree: ast.Module, functions: List[_Function]):
        self.r, self.tree, self.functions = reading, tree, functions
        self.named, self.module_values = _module_bindings(tree)

    def read(self, function: _Function, region: Set[int]) -> None:
        node = function.node
        args = node.args.posonlyargs + node.args.args
        self.own = {args[0].arg} if args and args[0].arg in ("self", "cls") else set()
        self.around = [f for f in self.functions if f.start <= function.start and f.end >= function.end]
        self.nested, self.bound, self.declared = _nested_defs(node), _bound_in(node), _declared(node)
        self.imports = _imported_only(node)
        nodes = list(_own(node))
        self.callees: Set[int] = set()
        self.receivers: Set[int] = set()
        self.skipped: Set[int] = set()
        for child in nodes:
            if isinstance(child, ast.Call):
                self.callees.add(id(child.func))
                if isinstance(child.func, ast.Name) and child.func.id in NOT_RUN and len(child.args) == 2:
                    self.skipped.update(id(n) for n in ast.walk(child.args[1]))
            elif isinstance(child, ast.Attribute):
                self.receivers.add(id(child.value))
            elif isinstance(child, ast.Subscript):
                self.receivers.add(id(child.value))
            elif isinstance(child, ast.ExceptHandler) and child.type is not None:
                self.skipped.update(id(n) for n in ast.walk(child.type))
        for child in nodes:
            if _on(child, region) or (isinstance(child, DEFS) and child.lineno in region):
                self._node(child, region)

    def _local(self, name: str) -> bool:
        return name in self.bound and name not in self.declared

    def _receiver(self, value: ast.AST) -> str:
        if isinstance(value, ast.Name):
            if value.id in self.own:
                return "own"
            if value.id in self.imports:
                return self.imports[value.id]
            if not any(value.id in _bound_in(f.node) and value.id not in _declared(f.node) for f in self.around) \
                    and value.id in self.named:
                return self.named[value.id]
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "super":
            return "own"
        return "value"

    def _node(self, child: ast.AST, region: Set[int]) -> None:
        r = self.r
        if isinstance(child, DEFS):
            return                                       # a nested def: its name is bound (whole), its body its own
        if isinstance(child, ast.Call):
            self._call(child)
            if any(k.arg is None for k in child.keywords):
                r.constructs.append("**")
        if isinstance(child, CONSTRUCTS):
            r.constructs.append(type(child).__name__)
        elif isinstance(child, (ast.For, ast.AsyncFor)):
            if _on(child.iter, region) or _on(child.target, region):
                r.constructs.append("iteration")
        elif isinstance(child, ast.comprehension):
            if _on(child.iter, region) or _on(child.target, region) or any(_on(i, region) for i in child.ifs):
                r.constructs.append("iteration")
        elif isinstance(child, (ast.With, ast.AsyncWith)):
            if any(_on(item, region) for item in child.items):
                r.constructs.append("with")
        elif isinstance(child, (ast.If, ast.While, ast.Assert)):
            if _on(child.test, region):
                r.constructs.append("truth test")
        elif isinstance(child, ast.Match):
            if _on(child.subject, region):
                r.constructs.append("match")
        elif isinstance(child, (ast.Tuple, ast.List)) and isinstance(child.ctx, ast.Store):
            r.constructs.append("unpacking")
        elif isinstance(child, ast.Lambda) and id(child) not in self.callees:
            r.handed_functions += 1
        if isinstance(child, ast.Attribute):
            self._attribute(child)
        elif isinstance(child, ast.Name):
            if isinstance(child.ctx, ast.Load) and id(child) not in self.callees:
                resolved = child.id if self._local(child.id) else self.named.get(child.id, child.id)
                r.references[("name", resolved)] += 1
                if id(child) not in self.skipped and id(child) not in self.receivers:
                    if child.id in self.nested:
                        r.handed_functions += 1
                    r.escapes[child.id] += 1
            elif isinstance(child.ctx, (ast.Store, ast.Del)) and child.id in self.declared:
                r.module_stores.append(child.id)
        elif isinstance(child, (ast.Import, ast.ImportFrom)):
            for alias in child.names:
                base = ("." * child.level) + (child.module or "") if isinstance(child, ast.ImportFrom) else ""
                r.references[("import", f"{base}.{alias.name}" if base else alias.name)] += 1
        elif isinstance(child, ast.Subscript) and isinstance(child.ctx, (ast.Store, ast.Del)):
            text = _dotted(child.value)
            if any(part in STATE_TABLES for part in text.split(".")):
                r.computed_stores.append(text + "[...]")

    def _attribute(self, node: ast.Attribute) -> None:
        r = self.r
        if id(node) in self.callees:
            return                                  # read by _call
        r.attribute_access[node.attr] += 1
        if isinstance(node.ctx, ast.Load):
            r.references[("attr", node.attr)] += 1
            if id(node) not in self.receivers and id(node) not in self.skipped:
                r.escapes[node.attr] += 1
            if dunder(node.attr) and node.attr not in PLAIN_DUNDERS:
                r.dynamic.append("." + node.attr)
            return
        r.stores[node.attr] += 1                    # a store or a delete
        text = _dotted(node.value)
        if dunder(node.attr) or any(part in STATE_TABLES for part in text.split(".")):
            r.computed_stores.append(f"{text}.{node.attr}")
            return
        receiver = self._receiver(node.value)
        if receiver not in ("own", "value"):
            r.module_stores.append(f"{receiver}.{node.attr}")

    def _call(self, node: ast.Call) -> None:
        r = self.r
        func = node.func
        handed = [a for a in node.args if not isinstance(a, ast.Constant)] + \
            [k.value for k in node.keywords if not isinstance(k.value, ast.Constant)]
        if isinstance(func, ast.Name):
            name = func.id
            if handed:
                r.handed_calls[("name", self.named.get(name, name).rsplit(".", 1)[-1])] += 1
            if name in DYNAMIC:
                r.dynamic.append(name)
            elif name in self.nested:
                r.references[("call_name", name)] += 1
            elif name in self.imports:
                r.references[("call_name", self.imports[name])] += 1     # bound in the function by an import alone
            elif self._local(name) or any(name in _bound_in(f.node) and name not in _declared(f.node)
                                          for f in self.around if f.node is not None):
                r.value_calls.append(name)                 # a parameter or a local: a value, no name says what
            elif name in self.named:
                r.references[("call_name", self.named[name])] += 1
            elif name in BUILTIN_NAMES and name not in self.module_values and "*" not in self.module_values:
                r.references[("call_name", name)] += 1
            else:
                r.value_calls.append(name)                 # a module variable, or a name no binding explains
        elif isinstance(func, ast.Attribute):
            if func.attr in DYNAMIC:
                r.dynamic.append("." + func.attr)
            receiver = self._receiver(func.value)
            r.references[("call_attr", func.attr)] += 1
            r.attribute_calls[(receiver, func.attr)] += 1
            if handed:
                r.handed_calls[(receiver, func.attr)] += 1
        else:
            r.value_calls.append(type(func).__name__)


def read_edit(old: str, new: str, module: str) -> EditReading:
    """What the edit from `old` to `new` changes and adds, in the module `module` (see the module docstring)."""
    old_tree, new_tree = ast.parse(old), ast.parse(new)
    old_lines, new_lines = changed_lines(old, new)
    reading = EditReading()
    old_functions, new_functions = _functions(old_tree, module), _functions(new_tree, module)
    old_names = {f.name for f in old_functions}
    for functions, lines, text in ((old_functions, old_lines, old.splitlines()),
                                   (new_functions, new_lines, new.splitlines())):
        for line in sorted(lines):
            around = _around(functions, line)
            if not around:
                if _code_line(text, line):
                    reading.outside = True
                continue
            for function in around:
                reading.changed.add(function.name)
                if _implicit(function):
                    reading.implicit.add(function.name)
                if function.name not in old_names:
                    reading.added.add(function.name)
    # The code read: the added lines, and every line of the outermost function around a binding the edit adds, or
    # around a function whose header (decorators, name, parameters) the edit changes.
    region: Set[int] = set(new_lines)
    for node in ast.walk(new_tree):
        if _binds(node) and any(line in new_lines for line in _span(node)):
            line = node.lineno
            around = _around(new_functions, line)
            if isinstance(node, DEFS):        # a def binds its name in the scope around it, not in itself
                around = [f for f in around if f.node is not node]
            if around:
                outer = min(around, key=lambda f: f.start)
                region.update(range(outer.start, outer.end + 1))
                reading.whole.add(outer.name)
    for function in new_functions:
        if any(line in new_lines for line in range(function.start, function.node.body[0].lineno)):
            around = _around(new_functions, function.start)
            outer = min(around, key=lambda f: f.start)
            region.update(range(outer.start, outer.end + 1))
            reading.whole.add(outer.name)
    reader = _Reader(reading, new_tree, new_functions)
    for function in new_functions:
        if any(function.start <= line <= function.end for line in region):
            reader.read(function, region)
    return reading


def reference_names(reading: EditReading) -> FrozenSet[Tuple[str, str]]:
    """The added references as (kind, last name): what a name or attribute can be matched by in the index."""
    return frozenset((kind, name.rsplit(".", 1)[-1]) for (kind, name) in reading.references)


def imported(reading: EditReading) -> Iterable[str]:
    """The dotted names the added references spell in full (an import, or a name an import binds)."""
    for (_kind, name) in reading.references:
        if "." in name and not name.startswith("."):
            yield name
