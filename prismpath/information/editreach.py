# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What an edit changes and what it adds, read from its own text, for the Context Cloud point (contextcloud.py).

A change reaches a zone when it can alter what the zone's code does (spec-policy-distribution.md, AF1). The point asks
Context Cloud about names, and this module says which names an edit puts in question, from the file's text before and
after the edit and nothing else:

  changed     every function a changed line falls in, in the old text or the new, and every function around it (an
              inner function is made by its outer one), by its dotted name as Context Cloud's index spells it (no
              `<locals>`)
  added       the functions of `changed` the old text does not have
  implicit    the functions of `changed` that code can run without a call the call graph sees: a special method other
              than `__init__` (an operator, a protocol), and a function with a decorator other than `staticmethod` and
              `classmethod` (a property is read, not called)
  outside     a changed line of code (not blank, not only a comment) that lies outside every function
  references  what the edit adds: each name, attribute and import on the new text's added lines that the old text's
              changed lines do not already hold as often, as (kind, name) with kind `name`, `attr`, `call_name`,
              `call_attr` or `import`
  value_calls added calls whose target is a value (a parameter, a local, a module variable, a subscript, a call's
              result), which no name says
  dynamic     added calls of `getattr`, `setattr`, `eval`, `exec` and the other builtins that reach code by a computed
              name
  implicit_ops added constructs that run special methods without a call (an operator, a comparison, a subscript, an
              iteration, a `with`, a format, a truth test) and added calls into code outside the project

Nothing here asks Context Cloud. A text that does not parse raises SyntaxError (the point reads `unknown`). This module
imports no other prismpath package.
"""
from __future__ import annotations

import ast
import builtins
import difflib
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

PLAIN_DECORATORS = frozenset({"staticmethod", "classmethod"})
DYNAMIC = frozenset({"getattr", "setattr", "delattr", "eval", "exec", "compile", "globals", "vars", "locals",
                     "__import__"})
IMPLICIT_NODES = (ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.AugAssign, ast.Subscript, ast.For, ast.AsyncFor,
                  ast.comprehension, ast.With, ast.AsyncWith, ast.JoinedStr, ast.Await, ast.Starred, ast.If, ast.While,
                  ast.IfExp, ast.Assert, ast.Delete)
BUILTIN_NAMES = frozenset(dir(builtins))


def special(name: str) -> bool:
    """A special method name other than `__init__`, the one a call graph sees run (a class's construction)."""
    last = name.rsplit(".", 1)[-1]
    return len(last) > 4 and last.startswith("__") and last.endswith("__") and last != "__init__"


@dataclass
class EditReading:
    changed: Set[str] = field(default_factory=set)
    added: Set[str] = field(default_factory=set)
    implicit: Set[str] = field(default_factory=set)
    outside: bool = False
    references: Counter = field(default_factory=Counter)
    value_calls: int = 0
    dynamic: int = 0
    implicit_ops: int = 0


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
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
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


def _line(node: ast.AST) -> int:
    return node.end_lineno if isinstance(node, ast.Attribute) else node.lineno


def _bound_in(node: ast.AST) -> Set[str]:
    """The names a function binds as values: its parameters and every name it stores, not its own nested defs."""
    names: Set[str] = set()
    args = node.args
    for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
        if arg is not None:
            names.add(arg.arg)
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            names.add(child.id)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            names.add(child.name)
        elif isinstance(child, ast.arg) and child is not None:
            names.add(child.arg)
    return names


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
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            named[node.name] = node.name
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            values.add(node.id)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            values.update(node.names)
    return named, values


def _keys(tree: ast.Module, lines: Set[int], functions: List[_Function]) -> Tuple[Counter, Counter]:
    """(references, constructs) of the nodes on `lines`: references as (kind, name); constructs as (kind, detail)
    with kind `value_call`, `dynamic` or `implicit`."""
    refs: Counter = Counter()
    constructs: Counter = Counter()
    named, module_values = _module_bindings(tree)
    callees: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            callees.add(id(node.func))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.lineno in lines:
            func = node.func
            if isinstance(func, ast.Name):
                around = _around(functions, node.lineno)
                nested = any(func.id in _nested_defs(f.node) for f in around)
                local = any(func.id in _bound_in(f.node) for f in around)
                if func.id in DYNAMIC:
                    constructs[("dynamic", func.id)] += 1
                elif nested:
                    refs[("call_name", func.id)] += 1
                elif local:
                    constructs[("value_call", func.id)] += 1      # a parameter or a local: a value, no name says what
                elif func.id in named:
                    refs[("call_name", named[func.id])] += 1
                elif func.id in BUILTIN_NAMES and func.id not in module_values and "*" not in module_values:
                    refs[("call_name", func.id)] += 1
                    constructs[("implicit", "outside call " + func.id)] += 1
                else:
                    constructs[("value_call", func.id)] += 1      # a module variable, or a name no binding explains
            elif isinstance(func, ast.Attribute):
                refs[("call_attr", func.attr)] += 1
            else:
                constructs[("value_call", type(func).__name__)] += 1
        if isinstance(node, IMPLICIT_NODES) and getattr(node, "lineno", None) in lines:
            constructs[("implicit", type(node).__name__)] += 1
        if isinstance(node, ast.comprehension) and getattr(node.target, "lineno", None) in lines:
            constructs[("implicit", "comprehension")] += 1
        if id(node) in callees:
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.lineno in lines:
            refs[("name", named.get(node.id, node.id))] += 1
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and _line(node) in lines:
            refs[("attr", node.attr)] += 1
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and node.lineno in lines:
            for alias in node.names:
                base = ("." * node.level) + (node.module or "") if isinstance(node, ast.ImportFrom) else ""
                refs[("import", f"{base}.{alias.name}" if base else alias.name)] += 1
    return refs, constructs


def _nested_defs(node: ast.AST) -> Set[str]:
    return {child.name for child in ast.walk(node)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and child is not node}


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
    old_refs, old_constructs = _keys(old_tree, old_lines, old_functions)
    new_refs, new_constructs = _keys(new_tree, new_lines, new_functions)
    reading.references = new_refs - old_refs
    more = new_constructs - old_constructs
    for (kind, _detail), count in more.items():
        if kind == "value_call":
            reading.value_calls += count
        elif kind == "dynamic":
            reading.dynamic += count
        else:
            reading.implicit_ops += count
    return reading


def reference_names(reading: EditReading) -> FrozenSet[Tuple[str, str]]:
    """The added references as (kind, last name): what a name or attribute can be matched by in the index."""
    out = set()
    for (kind, name) in reading.references:
        out.add((kind, name.rsplit(".", 1)[-1]))
    return frozenset(out)


def imported(reading: EditReading) -> Iterable[str]:
    """The dotted names the added references spell in full (an import, or a name an import binds)."""
    for (kind, name) in reading.references:
        if "." in name and not name.startswith("."):
            yield name
