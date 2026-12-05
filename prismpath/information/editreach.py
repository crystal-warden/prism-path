# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What an edit changes and what it adds, read from its own text, for the Context Cloud point (contextcloud.py).

A change reaches a zone when it can alter what the zone's code does through calls (spec-policy-distribution.md, AF1).
The point asks Context Cloud about names, and this module says which names and constructs an edit puts in question,
from the file's text before and after the edit and nothing else.

The reader is an allowlist. Every node of the code it reads, and every name there, must be of a kind `RULES` and
`NAME_KINDS` below give a rule for, and each rule says what the point must ask so that a `none` is sound. A node of any
other kind is recorded in `unsupported` by its kind, and the point reads `unknown` (`unsupported_construct`). So a
construct nobody thought of, or one a later Python adds, fails closed. The test suite walks every node class of the
`ast` module and checks each has a rule here or reads `unknown`.

The code read. Every line the edit adds, in the old text's functions and the new. A line that binds a name in a
function (an import, an assignment, a `for` or `with` target, an exception name, a nested def or class, a parameter,
`global`), added or removed, makes the whole new body of the outermost function around it count, since every unchanged
line there may now mean something else. So does a change to a function's header (its name, parameters, annotations or
decorators). Within a function everything is read except the bodies of the functions nested in it, which are read as
functions of their own. That takes in the bodies of classes nested in it, annotations, defaults and decorators. A
compound statement counts by the parts of its header the edit adds (a `with` by its items, an `if` by its test). A
`match` counts whenever any line of it is added. Nothing the old text held is discounted.

The rules, by node kind (`RULES`), with why each is sound.

  inert       Contexts, operator tokens, constants, `pass`, `break`, `continue`, `return`, an expression statement,
              an assignment statement, `yield`, a slice, a keyword argument, `try`, an `except` clause, the argument
              list, an alias. These run no code of their own. What runs is a child, read by the child's own rule. An
              `except` matches by the class's own type chain, which runs no Python code. `yield` and `return` change
              what the function gives its caller, and every changed function is asked whether the protected code
              calls it.
  binding     A parameter, `global`, `nonlocal` and a walrus. They bind a name, which makes the whole function count.
              A store into a name declared `global` or `nonlocal` is state other code reads (`module_stores`).
  name        A name, read by its kind (`NAME_KINDS`).
  attribute   An attribute, loaded, stored or deleted, called or not. It may run a property, a descriptor or
              `__getattr__`, so every attribute hook and decorated function of its name is asked. A special attribute
              (`__dict__`, `__setattr__` and the like) is a computed access. A store or delete asks both ways for every
              function of the stored name, and a store into a module or class the file names is module state.
  call        A call, by what is called (below), and the values handed to it.
  construct   An operator, a comparison, a subscript, a starred value, an f string and its parts, `await`,
              `yield from`, a dict or set display, every comprehension, a conditional expression, an augmented
              assignment, `del`, `raise`, `assert`, a truth test, an iteration or unpacking, a `with`, `match` with its
              cases and patterns, a nested class definition, and `**`. Each may run a special method of a value no
              name says, so every special method and decorated function of the index is asked.
  import      An import in a function binds names, which makes the whole function count, and each name it spells is a
              reference. An import of project code may run that module's top level code for the first time, which
              no question covers, so it reads `unknown` (`module_import`).
  nested def  A def binds its name, its decorators are calls of the function they are handed, its defaults and
              annotations run now, and its body is read as a function of its own.
  lambda      Read with the function around it. A lambda handed on is a function value.
  display     A list or tuple builds a value and runs nothing, except as an unpacking target, where it iterates
              (a construct).

The names (`NAME_KINDS`), resolved through the scopes as Python does.

  local       A parameter or local of the function or of a function around it, bound by anything but a single import.
              A value no name says. A call of it reads `unknown` (`value_calls`). Read otherwise, it is data, which is
              outside the reading (AF1).
  nested      A function or class nested in a function around it. Asked by its name.
  imported    A name bound once, by an import, in a function or at module level. Spelled in full as the import spells
              it, and asked by that name.
  defined     A name bound once at module level by a def or class. Spelled in full and asked by that name.
  module value  A name the module binds any other way (an assignment, two or more bindings, a binding under `if`,
              `try`, `with` or a loop, a `global` store anywhere, any binding in a module with a star import). A value no name says. A call of it is a value call,
              and handed on it may hold a function (`escapes`).
  builtin     A builtin the module does not bind, in a module with no star import. Outside code. Handed a value it
              may run that value's special methods (`handed_calls`). A builtin that reaches code by a computed name
              (`getattr`, `exec` and the rest of `DYNAMIC`), called or handed on, is a computed call.

Any other name (one a star import may bind, or one no binding explains) reads `unknown` (`unsupported`).

What is called. A local value, a module value, the result of a call or a subscript are value calls. An imported or
defined name, or an attribute of one, is asked by its full name, and is a computed call when any part of that name is
in `DYNAMIC`. An attribute of anything else is asked by its last name, its receiver is handed to it, and it may be
outside code (`handed_calls`). A decorator is a call of the function or class it decorates, and a class's bases and
keywords are read as calls of the class they build.

What is handed on (`escapes`). A name or attribute in a position whose value outlives the expression (an argument, a
default, a returned or yielded value, the value of an assignment, a stored key, and the items of a display or
comprehension in such a position). Outside code or a call through a value may run it later.

  changed       every function a changed line falls in, in the old text or the new, and every function around it, by
                its dotted name as Context Cloud's index spells it (no `<locals>`)
  added         the functions of `changed` the old text does not have
  implicit      the functions of `changed` that code can run without a call the call graph sees, a special method other
                than `__init__`, and a function with a decorator other than `staticmethod` and `classmethod`
  outside       a changed line of code (not blank, not only a comment) that lies outside every function
  references    each name, attribute, call and import the read code names, as (kind, name), kind `name`, `attr`,
                `call_name`, `call_attr` or `import`, a name an import or def binds spelled in full, a relative
                import resolved
  attribute_calls  each call of an attribute as (receiver, name), receiver `own` for `self`, `cls` or `super()`, the
                full name of a module, class or function the file names, else `value`
  stores        each attribute name stored or deleted
  module_stores each store into an attribute of a module or class the file names, or into a `global` or `nonlocal`
  computed_stores  each store or delete into the program's own tables or into a special attribute
  value_calls   calls whose target is a value no name says
  dynamic       computed calls and accesses, `DYNAMIC` names called or handed on, and special attributes
  attribute_access  each attribute name loaded, stored, deleted or called
  constructs    each construct read, by kind
  escapes       each name or attribute handed on, as its full name, or `.name` for an attribute
  handed_calls  each call that is handed a value, as (receiver, name), receiver `name` and the full name for a call of a
                name, else as in `attribute_calls`
  handed_functions  lambdas and nested functions handed on as values
  imports       the full names a function level import spells
  texts         each string constant read
  unsupported   each node or name kind with no rule

Nothing here asks Context Cloud. A text that does not parse raises SyntaxError (the point reads `unknown`). This module
imports no other prismpath package.
"""
from __future__ import annotations

import ast
import builtins
import difflib
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, Iterator, List, Optional, Set, Tuple

PLAIN_DECORATORS = frozenset({"staticmethod", "classmethod"})
DYNAMIC = frozenset({"getattr", "setattr", "delattr", "eval", "exec", "compile", "globals", "vars", "locals",
                     "__import__", "import_module", "attrgetter", "methodcaller", "reload", "resolve_name", "locate",
                     "patch", "call", "find_spec", "spec_from_file_location", "exec_module", "load_module",
                     "run_path", "run_module", "import_string", "load_entry_point", "entry_points"})
STATE_TABLES = frozenset({"__dict__", "modules", "__globals__", "__builtins__", "globals()", "vars()", "locals()"})
PLAIN_DUNDERS = frozenset({"__name__", "__qualname__", "__doc__", "__module__", "__file__", "__version__", "__all__",
                           "__spec__", "__package__"})
BUILTIN_NAMES = frozenset(dir(builtins))
DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)

_INERT = ("Load", "Store", "Del", "Add", "Sub", "Mult", "MatMult", "Div", "Mod", "Pow", "LShift", "RShift", "BitOr",
          "BitXor", "BitAnd", "FloorDiv", "And", "Or", "Invert", "Not", "UAdd", "USub", "Eq", "NotEq", "Lt", "LtE",
          "Gt", "GtE", "Is", "IsNot", "In", "NotIn", "Constant", "Pass", "Break", "Continue", "Return", "Expr",
          "Assign", "AnnAssign", "Yield", "Slice", "keyword", "Try", "TryStar", "ExceptHandler", "arguments", "alias",
          "withitem", "TypeIgnore")
_CONSTRUCTS = ("BinOp", "UnaryOp", "BoolOp", "Compare", "Subscript", "Starred", "JoinedStr", "FormattedValue", "Await",
               "YieldFrom", "Dict", "Set", "DictComp", "SetComp", "ListComp", "GeneratorExp", "comprehension", "IfExp",
               "AugAssign", "Delete", "Raise", "Assert", "If", "While", "For", "AsyncFor", "With", "AsyncWith",
               "Match", "match_case", "MatchValue", "MatchSingleton", "MatchSequence", "MatchMapping", "MatchClass",
               "MatchStar", "MatchAs", "MatchOr", "ClassDef")
# node kind -> rule (see the module docstring for each rule and why it is sound); a kind not here reads `unknown`
RULES: Dict[str, str] = {
    **{kind: "inert" for kind in _INERT},
    **{kind: "construct" for kind in _CONSTRUCTS},
    "arg": "binding", "Global": "binding", "Nonlocal": "binding", "NamedExpr": "binding",
    "Name": "name", "Attribute": "attribute", "Call": "call", "Import": "import", "ImportFrom": "import",
    "FunctionDef": "nested def", "AsyncFunctionDef": "nested def", "Lambda": "lambda", "List": "display",
    "Tuple": "display",
}
NAME_KINDS = ("local", "nested", "imported", "defined", "module value", "builtin")
# the statements whose header (not body) a construct is read by: a construct counts when its header is added
_HEADERS = {"If": ("test",), "While": ("test",), "For": ("target", "iter"), "AsyncFor": ("target", "iter"),
            "With": ("items",), "AsyncWith": ("items",)}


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
    imports: List[str] = field(default_factory=list)
    texts: List[str] = field(default_factory=list)
    unsupported: List[str] = field(default_factory=list)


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
    """Any line of the node is in the region; a node with no lines of its own (an item of a `with`, a comprehension,
    a case of a `match`) by its children."""
    if getattr(node, "lineno", None) is None:
        return any(_on(child, region) for child in ast.iter_child_nodes(node))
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


def _absolute(spelled: str, level: int, package: List[str]) -> str:
    """The full name of a name an import spells with `level` leading dots, from the module's package `package`."""
    if not level:
        return spelled
    base = package[:len(package) - (level - 1)] if level - 1 <= len(package) else []
    return ".".join(base + ([spelled] if spelled else []))


def _import_names(node: ast.AST, package: List[str]) -> List[Tuple[str, str]]:
    """[(the name an import binds, the full name it binds it to)]; `*` for a star import."""
    out: List[Tuple[str, str]] = []
    for alias in node.names:
        if isinstance(node, ast.ImportFrom):
            if alias.name == "*":
                out.append(("*", _absolute(node.module or "", node.level, package)))
                continue
            module = _absolute(node.module or "", node.level, package)
            out.append((alias.asname or alias.name, f"{module}.{alias.name}" if module else alias.name))
        elif alias.asname:
            out.append((alias.asname, alias.name))
        else:
            first = alias.name.split(".")[0]
            out.append((first, first))
    return out


def _scope_nodes(node: ast.AST) -> Iterator[ast.AST]:
    """The nodes of a function's own scope: everything in it except the bodies (and parameters) of the functions and
    lambdas nested in it. The decorators, defaults and annotations of a nested def are the outer scope's."""
    stack: List[ast.AST] = list(ast.iter_child_nodes(node))
    while stack:
        child = stack.pop()
        yield child
        if isinstance(child, FUNCTIONS):
            stack.extend(child.decorator_list)
            stack.extend(child.args.defaults)
            stack.extend(d for d in child.args.kw_defaults if d is not None)
            stack.extend(a.annotation for a in _all_args(child.args) if a.annotation is not None)
            if child.returns is not None:
                stack.append(child.returns)
            continue
        if isinstance(child, ast.Lambda):              # its parameters are its own, its body is read with this scope
            stack.extend(child.args.defaults)
            stack.extend(d for d in child.args.kw_defaults if d is not None)
            stack.append(child.body)
            continue
        stack.extend(ast.iter_child_nodes(child))


def _all_args(args: ast.arguments) -> List[ast.arg]:
    return list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs) + \
        [a for a in (args.vararg, args.kwarg) if a is not None]


class _Scope:
    """What a function's own scope binds (a comprehension's targets and a lambda's parameters taken as its own): {name: [what binds it]}, each `import:<full name>`, `def`, or `value`, and the
    names it declares `global` or `nonlocal`."""

    def __init__(self, node: ast.AST, package: List[str]):
        self.bindings: Dict[str, List[str]] = {}
        self.globals: Set[str] = set()
        self.nonlocals: Set[str] = set()
        for arg in _all_args(node.args):
            self.bindings.setdefault(arg.arg, []).append("value")
        for child in _scope_nodes(node):
            if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                self.bindings.setdefault(child.id, []).append("value")
            elif isinstance(child, DEFS):
                self.bindings.setdefault(child.name, []).append("def")
            elif isinstance(child, (ast.Import, ast.ImportFrom)):
                for name, full in _import_names(child, package):
                    self.bindings.setdefault(name, []).append("import:" + full)
            elif isinstance(child, ast.ExceptHandler) and child.name:
                self.bindings.setdefault(child.name, []).append("value")
            elif isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
                self.bindings.setdefault(child.name, []).append("value")
            elif isinstance(child, ast.MatchMapping) and child.rest:
                self.bindings.setdefault(child.rest, []).append("value")
            elif isinstance(child, ast.Lambda):
                for arg in _all_args(child.args):          # a lambda's own: taken as the function's values
                    self.bindings.setdefault(arg.arg, []).append("value")
            elif isinstance(child, ast.Global):
                self.globals.update(child.names)
            elif isinstance(child, ast.Nonlocal):
                self.nonlocals.update(child.names)


class _Module:
    """What the module binds at its top level: {name: [what binds it]} as in `_Scope`, a binding under a compound
    statement as `value`, every name a function declares `global` and stores as `value`, and whether it has a star
    import."""

    def __init__(self, tree: ast.Module, module: str, package: List[str]):
        self.bindings: Dict[str, List[str]] = {}
        self.star = False
        for stmt in tree.body:
            if isinstance(stmt, DEFS):
                self.bindings.setdefault(stmt.name, []).append("def:" + f"{module}.{stmt.name}")
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for name, full in _import_names(stmt, package):
                    if name == "*":
                        self.star = True
                    else:
                        self.bindings.setdefault(name, []).append("import:" + full)
            else:
                for node in ast.walk(stmt):
                    if _binds(node) and not isinstance(node, (ast.Global, ast.Nonlocal, ast.arg)):
                        for name in _bound_names(node, package):
                            if name == "*":
                                self.star = True
                            else:
                                self.bindings.setdefault(name, []).append("value")
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                for name in node.names:
                    self.bindings.setdefault(name, []).append("value")


def _bound_names(node: ast.AST, package: List[str]) -> List[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [name for name, _full in _import_names(node, package)]
    if isinstance(node, DEFS):
        return [node.name]
    if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
        return [node.target.id]
    if isinstance(node, ast.MatchMapping):
        return [node.rest] if node.rest else []
    name = getattr(node, "name", None)
    return [name] if isinstance(name, str) else []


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


_CONTAINERS = {"Tuple": ("elts",), "List": ("elts",), "Set": ("elts",), "Dict": ("keys", "values"),
               "Starred": ("value",), "IfExp": ("body", "orelse"), "BoolOp": ("values",), "NamedExpr": ("value",),
               "ListComp": ("elt",), "SetComp": ("elt",), "GeneratorExp": ("elt",), "DictComp": ("key", "value")}


def _handed_positions(nodes: List[ast.AST]) -> Set[int]:
    """The ids of the expressions whose value outlives the expression that holds them (see `escapes`)."""
    roots: List[ast.AST] = []
    for node in nodes:
        if isinstance(node, ast.Call):
            roots.extend(node.args)
            roots.extend(k.value for k in node.keywords)
        elif isinstance(node, (ast.Return, ast.Yield)) and node.value is not None:
            roots.append(node.value)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value is not None:
            roots.append(node.value)
        elif isinstance(node, ast.Lambda):
            roots.append(node.body)
            roots.extend(node.args.defaults)
            roots.extend(d for d in node.args.kw_defaults if d is not None)
        elif isinstance(node, FUNCTIONS):
            roots.extend(node.args.defaults)
            roots.extend(d for d in node.args.kw_defaults if d is not None)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store):
            roots.append(node.slice)
    out: Set[int] = set()
    while roots:
        node = roots.pop()
        if node is None or id(node) in out:
            continue
        out.add(id(node))
        for name in _CONTAINERS.get(type(node).__name__, ()):
            value = getattr(node, name, None)
            roots.extend(value if isinstance(value, list) else [value])
    return out


class _Reader:
    """Reads the code of the functions of the new text that the region touches."""

    def __init__(self, reading: EditReading, tree: ast.Module, functions: List[_Function], module: str,
                 package: List[str]):
        self.r, self.tree, self.functions, self.module, self.package = reading, tree, functions, module, package
        self.top = _Module(tree, module, package)
        self.scopes: Dict[int, _Scope] = {}
        self.future_annotations = any(isinstance(s, ast.ImportFrom) and s.module == "__future__"
                                      and any(a.name == "annotations" for a in s.names) for s in tree.body)

    def _scope(self, function: _Function) -> _Scope:
        key = id(function.node)
        if key not in self.scopes:
            self.scopes[key] = _Scope(function.node, self.package)
        return self.scopes[key]

    def read(self, function: _Function, region: Set[int]) -> None:
        node = function.node
        args = node.args.posonlyargs + node.args.args
        self.own = {args[0].arg} if args and args[0].arg in ("self", "cls") else set()
        self.chain = [f for f in self.functions if f.start <= function.start and f.end >= function.end]
        self.chain.sort(key=lambda f: f.start, reverse=True)         # innermost first: this function, then around it
        nodes = list(_scope_nodes(node))
        if self.future_annotations:            # annotations are text, never run
            skip = set()
            for child in [node] + nodes:
                if isinstance(child, FUNCTIONS):
                    for arg in _all_args(child.args):
                        if arg.annotation is not None:
                            skip.update(id(n) for n in ast.walk(arg.annotation))
                    if child.returns is not None:
                        skip.update(id(n) for n in ast.walk(child.returns))
                elif isinstance(child, ast.AnnAssign):
                    skip.update(id(n) for n in ast.walk(child.annotation))
            nodes = [n for n in nodes if id(n) not in skip]
        self.callees: Set[int] = set()
        self.receivers: Set[int] = set()
        self.handed = _handed_positions(nodes)
        for child in nodes:
            if isinstance(child, ast.Call):
                self.callees.add(id(child.func))
            elif isinstance(child, (ast.Attribute, ast.Subscript)):
                self.receivers.add(id(child.value))
            elif isinstance(child, DEFS):
                self.callees.update(id(d) for d in child.decorator_list)
                if isinstance(child, ast.ClassDef):
                    self.callees.update(id(b) for b in child.bases)
                    self.callees.update(id(k.value) for k in child.keywords)
        for child in nodes:
            if _on(child, region) or (isinstance(child, DEFS) and child.lineno in region):
                self._node(child, region)

    # --- names
    def resolve(self, name: str) -> Tuple[str, str]:
        """(kind, full name) of a name read in the function being read: a kind of `NAME_KINDS`, or `star` or
        `unbound`, which have no rule."""
        for function in self.chain:
            scope = self._scope(function)
            if name in scope.globals:
                break
            if name in scope.nonlocals:
                continue
            if name in scope.bindings:
                kinds = scope.bindings[name]
                if len(kinds) == 1 and kinds[0].startswith("import:"):
                    return "imported", kinds[0][len("import:"):]
                if len(kinds) == 1 and kinds[0] == "def":
                    return "nested", name
                return "local", name
        kinds = self.top.bindings.get(name)
        if kinds:
            if self.top.star:                         # a star import may bind it again
                return "module value", name
            if len(kinds) == 1 and kinds[0].startswith("import:"):
                return "imported", kinds[0][len("import:"):]
            if len(kinds) == 1 and kinds[0].startswith("def:"):
                return "defined", kinds[0][len("def:"):]
            return "module value", name
        if self.top.star:
            return "star", name
        if name in BUILTIN_NAMES:
            return "builtin", "builtins." + name
        return "unbound", name

    def _full(self, node: ast.AST) -> Optional[str]:
        """The full name an expression spells when it is an imported or defined name or an attribute chain on one."""
        if isinstance(node, ast.Name):
            kind, full = self.resolve(node.id)
            return full if kind in ("imported", "defined", "builtin") else None
        if isinstance(node, ast.Attribute):
            base = self._full(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def _receiver(self, value: ast.AST) -> str:
        if isinstance(value, ast.Name) and value.id in self.own:
            return "own"
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "super":
            return "own"
        return self._full(value) or "value"

    # --- nodes
    def _node(self, child: ast.AST, region: Set[int]) -> None:
        r = self.r
        kind = type(child).__name__
        rule = RULES.get(kind)
        if rule is None:
            r.unsupported.append(kind)
            return
        for leaf in ast.iter_child_nodes(child):                   # tokens and contexts have no lines of their own
            if getattr(leaf, "lineno", None) is None and not list(ast.iter_child_nodes(leaf)) \
                    and type(leaf).__name__ not in RULES:
                r.unsupported.append(type(leaf).__name__)
        if rule == "inert":
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                r.texts.append(child.value)
            elif isinstance(child, ast.keyword) and child.arg is None:
                r.constructs.append("**")
            return
        if rule == "construct":
            if kind in _HEADERS:
                parts = [getattr(child, name) for name in _HEADERS[kind]]
                parts = [p for part in parts for p in (part if isinstance(part, list) else [part])]
                if any(_on(p, region) for p in parts):
                    r.constructs.append(kind)
            elif kind == "ClassDef":
                if _on(child, region):
                    r.constructs.append("class definition")
                    for target in child.decorator_list + child.bases + [k.value for k in child.keywords]:
                        self._callee(target, handed=True)
            else:
                r.constructs.append(kind)
            if isinstance(child, (ast.Subscript, ast.Delete)):
                self._subscript_store(child)
            return
        if rule == "binding":
            return
        if rule == "display":
            if isinstance(child.ctx, (ast.Store, ast.Del)):
                r.constructs.append("unpacking")
            return
        if rule == "lambda":
            if id(child) not in self.callees:
                r.handed_functions += 1
            return
        if rule == "nested def":
            for target in child.decorator_list:
                self._callee(target, handed=True)
            return
        if rule == "import":
            for name, full in _import_names(child, self.package):
                r.references[("import", full)] += 1
                r.imports.append(full)
            return
        if rule == "name":
            self._name(child)
        elif rule == "attribute":
            self._attribute(child)
        elif rule == "call":
            self._call(child)

    def _subscript_store(self, node: ast.AST) -> None:
        targets = node.targets if isinstance(node, ast.Delete) else [node]
        for target in targets:
            if isinstance(target, ast.Subscript) and isinstance(target.ctx, (ast.Store, ast.Del)):
                text = _dotted(target.value)
                if any(part in STATE_TABLES for part in text.split(".")):
                    self.r.computed_stores.append(text + "[...]")

    def _name(self, node: ast.Name) -> None:
        r = self.r
        if id(node) in self.callees:
            return                                   # read by _call or _callee
        kind, full = self.resolve(node.id)
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            if self._declared(node.id):
                r.module_stores.append(node.id)
            return
        if kind in ("star", "unbound"):
            r.unsupported.append(f"{kind} name {node.id}")
            return
        handed = id(node) in self.handed
        if kind == "nested":
            if handed:
                r.handed_functions += 1
            r.references[("name", node.id)] += 1
        elif kind in ("imported", "defined"):
            r.references[("name", full)] += 1
            if full.rsplit(".", 1)[-1] in DYNAMIC:
                r.dynamic.append(full)
            elif handed:
                r.escapes[full] += 1
        elif kind == "builtin":
            if node.id in DYNAMIC:
                r.dynamic.append(node.id)
        elif kind == "module value":
            if handed:
                r.escapes["value:" + node.id] += 1

    def _declared(self, name: str) -> bool:
        for function in self.chain:
            scope = self._scope(function)
            if name in scope.globals or name in scope.nonlocals:
                return True
            if name in scope.bindings:
                return False
        return False

    def _attribute(self, node: ast.Attribute) -> None:
        r = self.r
        r.attribute_access[node.attr] += 1
        if dunder(node.attr) and node.attr not in PLAIN_DUNDERS and isinstance(node.ctx, ast.Load):
            r.dynamic.append("." + node.attr)
        if id(node) in self.callees:
            return                                  # the call is read by _call or _callee
        if isinstance(node.ctx, ast.Load):
            r.references[("attr", node.attr)] += 1
            full = self._full(node)
            if full and not full.startswith("builtins."):
                r.references[("name", full)] += 1
            if id(node) in self.handed:
                r.escapes[full if full else "." + node.attr] += 1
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
        handed = any(not isinstance(a, ast.Constant) for a in node.args) or \
            any(not isinstance(k.value, ast.Constant) for k in node.keywords)
        self._callee(node.func, handed)

    def _callee(self, func: ast.AST, handed: bool) -> None:
        """A call of `func` (a call's target, a decorator, a class's base or keyword), handed values when `handed`."""
        r = self.r
        if isinstance(func, ast.Name):
            kind, full = self.resolve(func.id)
            if kind in ("star", "unbound"):
                r.unsupported.append(f"{kind} name {func.id}")
            elif kind in ("local", "module value"):
                r.value_calls.append(func.id)
            elif kind == "nested":
                r.references[("call_name", func.id)] += 1
            elif any(part in DYNAMIC for part in full.split(".")):
                r.dynamic.append(full)
            elif kind == "builtin":
                if handed:
                    r.handed_calls[("name", full)] += 1
            else:
                r.references[("call_name", full)] += 1
                if handed:
                    r.handed_calls[("name", full)] += 1
        elif isinstance(func, ast.Attribute):
            self._attribute(func)
            receiver = self._receiver(func.value)
            full = f"{receiver}.{func.attr}" if receiver not in ("own", "value") else ""
            if func.attr in DYNAMIC or (full and any(part in DYNAMIC for part in full.split("."))):
                r.dynamic.append(full or "." + func.attr)
            if dunder(func.attr) and func.attr not in PLAIN_DUNDERS:
                return                                  # recorded as a computed access by _attribute
            r.references[("call_attr", func.attr)] += 1
            if full and not full.startswith("builtins."):
                r.references[("name", full)] += 1
            r.attribute_calls[(receiver, func.attr)] += 1
            r.handed_calls[(receiver, func.attr)] += 1       # the receiver is handed to the method
        else:
            r.value_calls.append(type(func).__name__)


def read_edit(old: str, new: str, module: str, package: bool = False) -> EditReading:
    """What the edit from `old` to `new` changes and adds, in the module `module` (see the module docstring). `package`
    says the file is a package's `__init__.py`, which relative imports are read from."""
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
    # The code read: the added lines, and every line of the outermost function around a binding the edit adds or
    # removes, or around a function whose header (decorators, name, parameters, annotations) the edit changes.
    region: Set[int] = set(new_lines)
    by_name = {f.name: f for f in new_functions}

    def whole(around: List[_Function]) -> None:
        outer = min(around, key=lambda f: f.start)
        region.update(range(outer.start, outer.end + 1))
        reading.whole.add(outer.name)

    for tree, functions, lines, new_side in ((new_tree, new_functions, new_lines, True),
                                             (old_tree, old_functions, old_lines, False)):
        for node in ast.walk(tree):
            if _binds(node) and any(line in lines for line in _span(node)):
                around = _around(functions, node.lineno)
                if isinstance(node, DEFS):        # a def binds its name in the scope around it, not in itself
                    around = [f for f in around if f.node is not node]
                if not around:
                    continue
                if new_side:
                    whole(around)
                else:                             # a binding removed: the same function in the new text
                    outer = min(around, key=lambda f: f.start)
                    if outer.name in by_name:
                        whole([by_name[outer.name]])
    for function in new_functions:
        header_end = function.node.body[0].lineno
        if any(line in new_lines for line in range(function.start, header_end)):
            whole(_around(new_functions, function.start))
    for function in old_functions:
        header_end = function.node.body[0].lineno
        if any(line in old_lines for line in range(function.start, header_end)) and function.name in by_name:
            whole(_around(new_functions, by_name[function.name].start))
    parts = module.split(".")
    reader = _Reader(reading, new_tree, new_functions, module, parts if package else parts[:-1])
    for function in new_functions:
        if any(function.start <= line <= function.end for line in region):
            reader.read(function, region)
    return reading


def reference_names(reading: EditReading) -> FrozenSet[Tuple[str, str]]:
    """The references as (kind, last name): what a name or attribute can be matched by in the index."""
    return frozenset((kind, name.rsplit(".", 1)[-1]) for (kind, name) in reading.references)


def imported(reading: EditReading) -> Iterable[str]:
    """The full names the references spell (an import, or a name an import or def binds)."""
    for (_kind, name) in reading.references:
        if "." in name and not name.startswith("."):
            yield name
