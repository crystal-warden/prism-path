# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze what the Python edit reader reads from an edit, so the Rust reader is measured against it and not against a
reading of the code.

    python prismpath/portable/gen_edit_reader_fixtures.py   ->  conformance/edit_reader.json

The reader is `prismpath.information.editreach.read_edit` and the witnesses of `prismpath.information.contracts`. A case
holds the text of a module before and after an edit, the module's dotted name, whether the file is a package's
`__init__.py`, and what Python reads of the edit (`reading_facts`, `witness_facts`). Both runtimes replay the corpus and
must read each case alike.

Where the cases come from. `SOURCES` are real Python files of this repository and of the Context Cloud demo project (PyJWT),
copied into the corpus whole. The edits to them are made by a deterministic generator (`Rng`, no clock, no `random`
module) from a catalog of edits that change what a function does, what it names, what it binds, what it hands on, and
what a text says, and from edits that break the syntax. `HAND` are small modules written to reach each rule of the reader.
A case does not hold its second text. It holds a patch of the first (`apply_patch`), which both runtimes apply the same way.

Determinism. The corpus is a function of the source files and this script. Running it twice writes the same bytes. The
corpus replays without the source files, since each is embedded, so a source that changes later changes nothing.
`DIVERGENT` holds the cases that Python reads and the Rust parser cannot, each with the reading Rust gives instead
(DIVERGENCES.md, the Python parser).
"""
from __future__ import annotations

import ast
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath.information import contracts, editreach  # noqa: E402

OUT = HERE / "conformance" / "edit_reader.json"
DEMO = Path(os.environ.get("PP_DEMO_HOME", str(Path.home()))) / "contextcloud-demo" / "pyjwt"

# (path below its root, root, the dotted module, whether the file is a package's __init__.py)
SOURCES: List[Tuple[str, str, str, bool]] = [
    ("prismpath/information/fixed.py", "repo", "prismpath.information.fixed", False),
    ("prismpath/information/catalog.py", "repo", "prismpath.information.catalog", False),
    ("prismpath/information/indexstatement.py", "repo", "prismpath.information.indexstatement", False),
    ("prismpath/information/protectedfacts.py", "repo", "prismpath.information.protectedfacts", False),
    ("prismpath/information/contracts.py", "repo", "prismpath.information.contracts", False),
    ("prismpath/kernel/decision.py", "repo", "prismpath.kernel.decision", False),
    ("prismpath/kernel/parser.py", "repo", "prismpath.kernel.parser", False),
    ("prismpath/kernel/predicates.py", "repo", "prismpath.kernel.predicates", False),
    ("prismpath/ports/information.py", "repo", "prismpath.ports.information", False),
    ("jwt/utils.py", "demo", "jwt.utils", False),
    ("jwt/exceptions.py", "demo", "jwt.exceptions", False),
    ("jwt/api_jwk.py", "demo", "jwt.api_jwk", False),
    ("jwt/jwk_set_cache.py", "demo", "jwt.jwk_set_cache", False),
    ("jwt/help.py", "demo", "jwt.help", False),
    ("jwt/types.py", "demo", "jwt.types", False),
    ("jwt/api_jws.py", "demo", "jwt.api_jws", False),
    ("jwt/jwks_client.py", "demo", "jwt.jwks_client", False),
    ("jwt/__init__.py", "demo", "jwt", True),
]
EDITS_PER_SOURCE = 48
SEED = 20261211

# statements an edit may add, written at the indent of the statement they go before (`@self@` is the receiver of a method)
SNIPPETS: List[List[str]] = [
    ["marker = 1"], ["helper(marker)"], ["@self@.refresh()"], ["os.system('ls')"], ["getattr(@self@, name)()"], ["import json"],
    ["from . import sibling"], ["global COUNTER"], ["handler = lambda value: value"], ["rows = [item for item in range(3)]"],
    ["yield marker"], ["del marker"], ["@self@.field = marker"], ["target.attribute = 1"], ["raise ValueError('bad')"],
    ["assert marker, 'message'"], ["left, right = pair"], ["count: int = 3"], ["total += 1"], ["callback = @self@.refresh"],
    ["with open(path) as handle:", "    marker = handle.read()"], ["try:", "    marker = 1", "except Exception as error:", "    marker = error"],
    ["for index in range(3):", "    marker = index"], ["def inner():", "    return 1"], ["class Inner:", "    pass"],
    ["exec(source)"], ["eval('1 + 1')"], ["sys.modules['x'] = marker"], ["@self@.__dict__['a'] = 1"], ["json.dumps(marker, cls=Encoder)"],
    ["print(f'{marker!r:>{width}}')"], ["data = {**other, 'k': marker}"], ["if (n := len(marker)) > 3:", "    marker = n"],
    ["match marker:", "    case [1, *rest]:", "        marker = rest", "    case _:", "        pass"], ["value = marker if flag else None"],
    ["pairs = {key: value for key, value in table.items()}"], ["text = 'jwt.utils.base64url_decode'"], ["await marker"],
    ["return marker"], ["marker = (yield)"], ["setattr(@self@, 'x', marker)"], ["items.sort(key=len)"], ["result = items[0]"], ["result = items[1:2]"],
    ["import tests.test_a"], ["import pytest"], ["data = open('fixture.json').read()"], ["marker = __import__('os')"],
    ["@self@.__class__.counter = 1"], ["module.attribute = marker"], ["x = y = marker"], ["marker = not marker"], ["marker = -marker ** 2"],
    ["marker = a < b <= c"], ["marker = a and b or c"], ["marker = *a, b"], ["marker = b'bytes' + b'more'"], ["marker = 'pkg.mod.name'"],
]
DECORATORS = ["@staticmethod", "@classmethod", "@property", "@cached", "@registry.register('x')", "@functools.wraps(func)"]
DEFAULTS = ["None", "1", "'x'", "[]", "default_factory()", "lambda: 1"]
PARAMETERS = ["extra", "extra=None", "*extras", "**options", "*, flag=False"]
ANNOTATIONS = [" -> None", " -> int", " -> 'Thing'", " -> Callable[[int], str]"]
NEW_FUNCTIONS = [
    ["def added_function(value):", "    return value"], ["def __repr__(self):", "    return 'x'"], ["def __getattr__(self, name):", "    return name"],
    ["def keys(self):", "    return []"], ["@property", "def prop(self):", "    return 1"], ["def gen(self):", "    yield 1"],
    ["async def coroutine(self):", "    return 1"], ["def __eq__(self, other):", "    return True"], ["def __del__(self):", "    pass"],
]
TAILS = [
    ["", "if __name__ == '__main__':", "    main()"], ["", "VALUE = compute()"], ["", "__all__ = ['x']"], ["", "from os import *"], ["", "import os"],
    ["", "def late():", "    return 1"], ["", "class Late(Base):", "    attribute = 1"], ["", "try:", "    import fast", "except ImportError:", "    fast = None"],
]


class Rng:
    """xorshift64*, so the corpus does not depend on the version of Python's `random`."""
    MASK = (1 << 64) - 1

    def __init__(self, seed: int):
        self.state = seed & self.MASK or 1

    def next(self) -> int:
        x = self.state
        x ^= x >> 12
        x ^= (x << 25) & self.MASK
        x ^= x >> 27
        self.state = x & self.MASK
        return (self.state * 0x2545F4914F6CDD1D) & self.MASK

    def below(self, count: int) -> int:
        return self.next() % count if count > 0 else 0

    def pick(self, items: Sequence[Any]) -> Any:
        return items[self.below(len(items))]


def apply_patch(base: str, patch: Sequence[Sequence[Any]]) -> str:
    """The second text of a case: `["lines", first, last, text]` replaces the lines `first` up to `last` of the text split at
    `\\n` with `text` (which may hold `\\n`), `["eol", ending]` writes every `\\n` as `ending`, `["cut", count]` keeps the first
    `count` characters. Applied in order."""
    text = base
    for step in patch:
        if step[0] == "lines":
            lines = text.split("\n")
            lines[step[1]:step[2]] = [step[3]]
            text = "\n".join(lines)
        elif step[0] == "eol":
            text = text.replace("\n", step[1])
        elif step[0] == "cut":
            text = text[:step[1]]
        else:
            raise ValueError(step[0])
    return text


# ------------------------------------------------------------------------------------------------ what Python reads
def _pairs(counter, rows):
    return [list(rows(key)) + [count] for key, count in counter.items()]


def reading_facts(old: str, new: str, module: str, package: bool) -> Dict[str, Any]:
    """What `read_edit` reads of the edit, as the corpus records it: a set sorted, a counter as its keys and counts in the order
    they came, a list as it is, and `{"error": "unparsable"}` for a text the reader cannot read."""
    try:
        reading = editreach.read_edit(old, new, module, package)
    except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError):
        return {"error": "unparsable"}
    pair = lambda key: list(key)  # noqa: E731
    return {
        "changed": sorted(reading.changed), "added": sorted(reading.added), "implicit": sorted(reading.implicit), "outside": reading.outside,
        "references": _pairs(reading.references, pair), "attribute_calls": _pairs(reading.attribute_calls, pair),
        "stores": _pairs(reading.stores, lambda key: [key]), "module_stores": list(reading.module_stores), "computed_stores": list(reading.computed_stores),
        "value_calls": list(reading.value_calls), "dynamic": list(reading.dynamic), "attribute_access": _pairs(reading.attribute_access, lambda key: [key]),
        "constructs": list(reading.constructs), "escapes": _pairs(reading.escapes, lambda key: [key]), "handed_calls": _pairs(reading.handed_calls, pair),
        "handed_functions": reading.handed_functions, "whole": sorted(reading.whole), "imports": list(reading.imports), "texts": list(reading.texts),
        "unsupported": list(reading.unsupported), "drops": reading.drops, "own_calls": _pairs(reading.own_calls, pair), "arg_calls": _pairs(reading.arg_calls, pair),
        "unchanged_tree": reading.unchanged_tree,
    }


# the test roots the witnesses are read against: a fixed small project, so every case reads the same statement
ROOTS_GLOBS = ["tests/**"]
ROOTS_MODULE_OF = {"tests/test_a.py": "tests.test_a", "tests/helpers.py": "tests.helpers", "pkg/__init__.py": "pkg", "pkg/mod.py": "pkg.mod",
                   "jwt/utils.py": "jwt.utils", "prismpath/kernel/parser.py": "prismpath.kernel.parser"}
ROOTS_SYMBOL_FILE = {"tests.test_a.test_one": "tests/test_a.py", "pkg.mod.f": "pkg/mod.py"}


def witness_facts(old: str, new: str, module: str, package: bool) -> Dict[str, Any]:
    """The witnesses the new text adds to the two statements a contract may hold, and every witness of `no_rebinding` in it."""
    try:
        old_tree, new_tree = ast.parse(old), ast.parse(new)
    except (SyntaxError, ValueError, RecursionError):
        return {"error": "unparsable"}
    rel = module.replace(".", "/") + ("/__init__.py" if package else ".py")
    roots = contracts.TestRoots(ROOTS_GLOBS, ROOTS_MODULE_OF, ROOTS_SYMBOL_FILE)
    return {
        "no_rebinding_added": contracts.added(contracts.no_rebinding_witnesses(old_tree), contracts.no_rebinding_witnesses(new_tree)),
        "no_rebinding_new": contracts.no_rebinding_witnesses(new_tree),
        "test_roots_added": contracts.added(contracts.test_roots_witnesses(old_tree, rel, module, roots),
                                            contracts.test_roots_witnesses(new_tree, rel, module, roots)),
    }


# ------------------------------------------------------------------------------------------------ the edits
class Edits:
    """The edits one source gets: each a patch of its text, chosen by the generator from where the source has functions,
    classes and statements."""

    def __init__(self, text: str, rng: Rng):
        self.text, self.rng = text, rng
        self.lines = text.split("\n")
        self.tree = ast.parse(text)
        self.functions = [node for node in ast.walk(self.tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self.classes = [node for node in ast.walk(self.tree) if isinstance(node, ast.ClassDef)]

    def _statements(self, node: ast.AST) -> List[ast.stmt]:
        return [statement for statement in getattr(node, "body", []) if isinstance(statement, ast.stmt)]

    def _indent_of(self, line_index: int) -> str:
        line = self.lines[line_index]
        return line[:len(line) - len(line.lstrip())]

    def _receiver(self, function: Optional[ast.AST]) -> str:
        if function is not None and function.args.args:
            return function.args.args[0].arg
        return "self"

    def insert_snippet(self) -> Optional[List[Any]]:
        """A statement added before one of a function's statements (or a module level or class level one)."""
        scope = self.rng.pick(self.functions + self.classes + [self.tree]) if self.functions + self.classes else self.tree
        body = self._statements(scope)
        if not body:
            return None
        before = self.rng.pick(body)
        index = before.lineno - 1
        if isinstance(before, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and before.decorator_list:
            index = before.decorator_list[0].lineno - 1
        indent = self._indent_of(index)
        receiver = self._receiver(scope if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) else None)
        snippet = [indent + line.replace("@self@", receiver) for line in self.rng.pick(SNIPPETS)]
        return [["lines", index, index + 1, "\n".join(snippet + [self.lines[index]])]]

    def append_after_last(self) -> Optional[List[Any]]:
        tail = self.rng.pick(TAILS)
        last = len(self.lines)
        while last > 0 and not self.lines[last - 1].strip():
            last -= 1
        return [["lines", last, last, "\n".join([self.lines[last - 1]] + tail)]] if last else None

    def add_method(self) -> Optional[List[Any]]:
        if not self.classes:
            return None
        cls = self.rng.pick(self.classes)
        new = self.rng.pick(NEW_FUNCTIONS)
        indent = self._indent_of(cls.body[0].lineno - 1) if cls.body else "    "
        index = cls.end_lineno
        return [["lines", index, index, "\n".join([""] + [indent + line for line in new])]]

    def delete_function(self) -> Optional[List[Any]]:
        if not self.functions:
            return None
        function = self.rng.pick(self.functions)
        first = (function.decorator_list[0].lineno if function.decorator_list else function.lineno) - 1
        return [["lines", first, function.end_lineno, ""]]

    def rename_function(self) -> Optional[List[Any]]:
        if not self.functions:
            return None
        function = self.rng.pick(self.functions)
        index = function.lineno - 1
        line = self.lines[index]
        return [["lines", index, index + 1, line.replace(function.name, function.name + "_renamed", 1)]]

    def decorate(self) -> Optional[List[Any]]:
        if not self.functions:
            return None
        function = self.rng.pick(self.functions)
        index = (function.decorator_list[0].lineno if function.decorator_list else function.lineno) - 1
        return [["lines", index, index, self._indent_of(index) + self.rng.pick(DECORATORS) + "\n" + self.lines[index]]]

    def change_signature(self) -> Optional[List[Any]]:
        if not self.functions:
            return None
        function = self.rng.pick(self.functions)
        index = function.lineno - 1
        line = self.lines[index]
        if "):" in line and self.rng.below(2):
            parameter = self.rng.pick(PARAMETERS)
            joined = line.replace("):", (", " if not line.rstrip().endswith("():") else "") + parameter + "):", 1)
            return [["lines", index, index + 1, joined]]
        if line.rstrip().endswith(":") and "->" not in line:
            return [["lines", index, index + 1, line.rstrip()[:-1] + self.rng.pick(ANNOTATIONS) + ":"]]
        return None

    def change_default(self) -> Optional[List[Any]]:
        candidates = [function for function in self.functions if function.args.defaults]
        if not candidates:
            return None
        function = self.rng.pick(candidates)
        default = function.args.defaults[-1]
        if default.lineno != default.end_lineno:
            return None
        line = self.lines[default.lineno - 1]
        return [["lines", default.lineno - 1, default.lineno, line[:default.col_offset] + self.rng.pick(DEFAULTS) + line[default.end_col_offset:]]]

    def comment(self) -> List[Any]:
        index = self.rng.below(len(self.lines))
        return [["lines", index, index, "# a note"]]

    def blank(self) -> List[Any]:
        index = self.rng.below(len(self.lines))
        return [["lines", index, index, ""]]

    def trailing_space(self) -> List[Any]:
        index = self.rng.below(len(self.lines))
        return [["lines", index, index + 1, self.lines[index] + "  "]]

    def end_of_line(self) -> List[Any]:
        return [["eol", self.rng.pick(["\r\n", "\r"])]]

    def break_line(self) -> List[Any]:
        """An edit that may leave a text that does not parse, or one that parses and means something else."""
        index = self.rng.below(len(self.lines))
        kind = self.rng.below(5)
        if kind == 0:
            return [["lines", index, index + 1, ""]]
        if kind == 1:
            return [["lines", index, index, self.lines[index]]]
        if kind == 2 and index + 1 < len(self.lines):
            return [["lines", index, index + 2, self.lines[index + 1] + "\n" + self.lines[index]]]
        if kind == 3:
            return [["lines", index, index + 1, "    " + self.lines[index]]]
        return [["cut", self.rng.below(max(1, len(self.text)))]]

    def swap_name(self) -> Optional[List[Any]]:
        """One name of a call or attribute replaced by another that the file spells."""
        names = [node for node in ast.walk(self.tree) if isinstance(node, ast.Name) and node.lineno == node.end_lineno]
        if len(names) < 2:
            return None
        one, other = self.rng.pick(names), self.rng.pick(names)
        line = self.lines[one.lineno - 1]
        return [["lines", one.lineno - 1, one.lineno, line[:one.col_offset] + other.id + line[one.end_col_offset:]]]

    def make(self, round_index: int) -> Optional[Tuple[str, List[Any]]]:
        weighted = [("snippet", self.insert_snippet)] * 14 + [("tail", self.append_after_last)] * 2 + [("method", self.add_method)] * 3 + \
            [("delete", self.delete_function)] * 2 + [("rename", self.rename_function)] * 2 + [("decorate", self.decorate)] * 2 + \
            [("signature", self.change_signature)] * 3 + [("default", self.change_default)] * 2 + [("comment", self.comment)] * 3 + \
            [("blank", self.blank)] * 2 + [("space", self.trailing_space)] + [("eol", self.end_of_line)] + [("break", self.break_line)] * 4 + \
            [("name", self.swap_name)] * 4
        name, make = self.rng.pick(weighted)
        patch = make()
        return (name, patch) if patch else None


# ------------------------------------------------------------------------------------------------ cases made by hand
BASE = '''\
import os
import json
from . import sibling
from pkg.helper import util, Thing

COUNTER = 0
DATA = {"k": 1}


def helper(value):
    return value + 1


def uses_names(path):
    text = open(path).read()
    return json.loads(text)


class Box(Thing):
    kind = "box"

    def __init__(self, size):
        self.size = size

    def area(self):
        return self.size * self.size

    @property
    def label(self):
        return "box" + str(self.size)

    def grow(self, step=1):
        self.size = self.size + step
        return self
'''
def _at(text: str, match: str) -> int:
    """The index of the first line of `text` that holds `match`."""
    for index, line in enumerate(text.split("\n")):
        if match in line:
            return index
    raise ValueError(match)


def after(text: str, match: str, new: str) -> List[Any]:
    index = _at(text, match) + 1
    return [["lines", index, index, new]]


def before(text: str, match: str, new: str) -> List[Any]:
    index = _at(text, match)
    return [["lines", index, index, new]]


def replace(text: str, match: str, new: str, count: int = 1) -> List[Any]:
    index = _at(text, match)
    return [["lines", index, index + count, new]]


HELPER_BODY = "return value + 1"
BODY_OF_AREA = "return self.size * self.size"
HAND: List[Tuple[str, str, List[Any]]] = [
    ("a call in a function", BASE, after(BASE, "def helper", "    other = helper(value)")),
    ("a call of an attribute of self", BASE, after(BASE, "def grow", "        self.grow()")),
    ("a call of an unknown self method", BASE, after(BASE, "def grow", "        self.shrink()")),
    ("a store into an attribute", BASE, after(BASE, "def grow", "        self.size = 0")),
    ("a store into a module attribute", BASE, after(BASE, "def helper", "    sibling.state = value")),
    ("a global store", BASE, after(BASE, "def helper", "    global COUNTER\n    COUNTER = value")),
    ("an import in a function", BASE, after(BASE, "def helper", "    import pkg.other")),
    ("an import of a project module", BASE, after(BASE, "def helper", "    from pkg.helper import util as u")),
    ("a lambda handed on", BASE, after(BASE, "def helper", "    run(lambda: value)")),
    ("a nested function handed on", BASE, after(BASE, "def helper", "    def inner():\n        return value\n    run(inner)")),
    ("a decorator added", BASE, before(BASE, "def helper", "@memo")),
    ("a def removed", BASE, replace(BASE, "def helper", "", 3)),
    ("a def renamed", BASE, replace(BASE, "def helper", "def helper_two(value):")),
    ("a class base changed", BASE, replace(BASE, "class Box", "class Box(Other):")),
    ("a class variable changed", BASE, replace(BASE, "kind =", "    kind = compute()")),
    ("a default changed", BASE, replace(BASE, "def grow", "    def grow(self, step=compute()):")),
    ("a module level name added", BASE, after(BASE, "DATA =", "TABLE = build()")),
    ("a module level name rebound", BASE, after(BASE, "DATA =", "def helper(value):\n    return 0")),
    ("a star import added", BASE, after(BASE, "from pkg.helper", "from pkg.more import *")),
    ("a builtin shadowed", BASE, after(BASE, "DATA =", "def print(value):\n    pass")),
    ("a dynamic call", BASE, after(BASE, "def helper", "    getattr(value, name)()")),
    ("exec", BASE, after(BASE, "def helper", "    exec(value)")),
    ("a call through a value", BASE, after(BASE, "def helper", "    value()")),
    ("a call through a subscript", BASE, after(BASE, "def helper", "    DATA['k']()")),
    ("an f string call", BASE, replace(BASE, HELPER_BODY, "    return f'{helper(value)!r:>{width}}'")),
    ("a comprehension", BASE, replace(BASE, HELPER_BODY, "    return [x for x in range(value) if x]")),
    ("a generator expression argument", BASE, replace(BASE, HELPER_BODY, "    return sum(x for x in range(value))")),
    ("a with statement", BASE, after(BASE, "def uses_names", "    with open(path) as handle:\n        pass")),
    ("a try statement", BASE, after(BASE, "def uses_names", "    try:\n        pass\n    except OSError as error:\n        raise")),
    ("a match statement", BASE, after(BASE, "def helper", "    match value:\n        case [1, *rest]:\n            return rest\n        case {'k': v}:\n            return v\n        case Thing(size=s):\n            return s\n        case _:\n            pass")),
    ("a walrus", BASE, after(BASE, "def helper", "    if (n := value) > 3:\n        return n")),
    ("a yield", BASE, after(BASE, "def helper", "    yield value")),
    ("an await", BASE, replace(BASE, "def helper", "async def helper(value):\n    await value")),
    ("a delete", BASE, after(BASE, "def helper", "    del DATA['k']")),
    ("a raise", BASE, after(BASE, "def helper", "    raise Thing('x')")),
    ("a special method added", BASE, after(BASE, BODY_OF_AREA, "\n    def __eq__(self, other):\n        return True")),
    ("a dunder access", BASE, after(BASE, "def helper", "    value.__dict__")),
    ("a text naming a dotted name", BASE, after(BASE, "def helper", "    name = 'pkg.helper.util'")),
    ("a dotted call of an import", BASE, after(BASE, "def helper", "    util.run(value)")),
    ("a pure call", BASE, replace(BASE, HELPER_BODY, "    return math.floor(value)")),
    ("a builtin call", BASE, replace(BASE, HELPER_BODY, "    return len(value)")),
    ("a call of print", BASE, after(BASE, "def helper", "    print(value)")),
    ("a json dumps with a class", BASE, after(BASE, "def helper", "    json.dumps(value, cls=Encoder)")),
    ("a coding comment", BASE, [["lines", 0, 0, "# -*- coding: latin-1 -*-"]]),
    ("a comment only", BASE, after(BASE, "def helper", "    # nothing")),
    ("the same code with other spacing", BASE, replace(BASE, HELPER_BODY, "    return  value  +  1")),
    ("a type annotation only", BASE, replace(BASE, "def helper", "def helper(value: int) -> int:")),
    ("a type alias", BASE, after(BASE, "DATA =", "type Alias = int")),
    ("a generic function", BASE, replace(BASE, "def helper", "def helper[T](value: T):")),
    ("a nonlocal", BASE, after(BASE, "def helper", "    def inner():\n        nonlocal value\n        value = 1")),
    ("a class in a function", BASE, after(BASE, "def helper", "    class Local(Thing):\n        pass")),
    ("a call on super", BASE, after(BASE, "def __init__", "        super().__init__(self.size)")),
    ("a store through type", BASE, after(BASE, "def __init__", "        type(self).kind = 'x'")),
    ("a subscript store", BASE, after(BASE, "def helper", "    DATA['j'] = value")),
    ("a store into the module table", BASE, after(BASE, "def helper", "    globals()['x'] = value")),
    ("sys modules", BASE, after(BASE, "def helper", "    sys.modules['x'] = value")),
    ("a tuple unpacking target", BASE, after(BASE, "def helper", "    first, *rest = value")),
    ("a for loop", BASE, after(BASE, "def helper", "    for item in value:\n        helper(item)")),
    ("a while loop", BASE, after(BASE, "def helper", "    while value:\n        value -= 1")),
    ("an assert", BASE, after(BASE, "def helper", "    assert value, 'no'")),
    ("an augmented assignment", BASE, after(BASE, "def helper", "    value += 1")),
    ("a conditional expression", BASE, replace(BASE, HELPER_BODY, "    return value if value else 0")),
    ("a boolean operation", BASE, replace(BASE, HELPER_BODY, "    return value and helper(value)")),
    ("a comparison", BASE, replace(BASE, HELPER_BODY, "    return value < 3 < helper(value)")),
    ("a slice", BASE, replace(BASE, HELPER_BODY, "    return value[1:2, ::3]")),
    ("a starred call", BASE, after(BASE, "def helper", "    helper(*value, **DATA)")),
    ("a keyword call", BASE, after(BASE, "def helper", "    helper(value=1)")),
    ("a bytes text", BASE, after(BASE, "def helper", "    name = b'pkg.helper'")),
    ("a multi line call", BASE, after(BASE, "def helper", "    helper(\n        value,\n        1,\n    )")),
    ("a multi line f string", BASE, after(BASE, "def helper", "    text = f'''a\n{helper(value)}\nb {value}\nc'''")),
    ("a line continuation", BASE, replace(BASE, HELPER_BODY, "    return value + \\\n        1")),
    ("a semicolon line", BASE, replace(BASE, HELPER_BODY, "    other = 1; return value + other")),
    ("a tab indented block", "def f():\n\tif x:\n\t\treturn 1\n\treturn 2\n", [["lines", 2, 3, "\t\treturn helper(1)"]]),
    ("a syntax error", BASE, replace(BASE, HELPER_BODY, "    return value +")),
    ("an indentation error", BASE, replace(BASE, HELPER_BODY, "  return value")),
    ("a null byte", BASE, replace(BASE, HELPER_BODY, "    return value\x00")),
    ("a last line without a newline", "def f():\n    return 1", [["lines", 1, 2, "    return g(1)"]]),
    ("an empty file edited", "", [["lines", 0, 1, "x = 1\n"]]),
    ("a file emptied", BASE, [["cut", 0]]),
    ("crlf endings", BASE, [["eol", "\r\n"]]),
    ("cr endings", BASE, [["eol", "\r"]]),
    ("a form feed", BASE, after(BASE, "DATA =", "\x0c")),
    ("a non ascii name and text", BASE, after(BASE, "def helper", "    名前 = 'é日本'\n    helper(名前)")),
    ("an async def method", BASE, after(BASE, BODY_OF_AREA, "\n    async def fetch(self):\n        return await self.grow()")),
    ("a class method", BASE, after(BASE, BODY_OF_AREA, "\n    @classmethod\n    def make(cls):\n        return cls(1)")),
    ("a static method", BASE, after(BASE, BODY_OF_AREA, "\n    @staticmethod\n    def make():\n        return Box(1)")),
    ("a decorated method with a call", BASE, after(BASE, BODY_OF_AREA, "\n    @registry.register('x')\n    def made(self):\n        return 1")),
    ("an inner class method", BASE, after(BASE, BODY_OF_AREA, "\n    class Part:\n        def run(self):\n            return helper(1)")),
    ("two functions edited", BASE, after(BASE, "def helper", "    helper(1)") + after(BASE, "def uses_names", "    helper(2)")),
]
# texts the Rust parser cannot read and Python can, each with the reading the Rust adapter gives instead (DIVERGENCES.md)
DIVERGENT: List[Tuple[str, str, List[Any]]] = [
    ("a nested quote of the same kind in an f string (PEP 701)", "def f(x):\n    return x\n", [["lines", 1, 2, "    return f'{x.replace(\"a\", \"b\")}' + f\"{x.replace(\"a\", \"b\")}\""]]),
    ("a lone surrogate in a text", "def f(x):\n    return x\n", [["lines", 1, 2, "    return '\\ud800'"]]),
]


def _case(label: str, module: str, package: bool, old: str, patch: List[Any]) -> Dict[str, Any]:
    new = apply_patch(old, patch)
    return {"label": label, "module": module, "package": package, "source": None, "patch": patch,
            "reading": reading_facts(old, new, module, package), "witnesses": witness_facts(old, new, module, package)}


def _source_text(path: str, root: str) -> Optional[str]:
    base = REPO if root == "repo" else DEMO
    file = base / path
    return file.read_text(encoding="utf-8") if file.is_file() else None


def generate() -> Dict[str, Any]:
    sources: List[Dict[str, Any]] = []
    cases: List[Dict[str, Any]] = []
    rng = Rng(SEED)
    for path, root, module, package in SOURCES:
        text = _source_text(path, root)
        if text is None:
            raise SystemExit(f"{path} is not there: the corpus is made from the repository and the Context Cloud demo (PP_DEMO_HOME)")
        index = len(sources)
        sources.append({"path": path, "module": module, "package": package, "text": text})
        edits = Edits(text, rng)
        made = 0
        for round_index in range(EDITS_PER_SOURCE * 3):
            if made == EDITS_PER_SOURCE:
                break
            found = edits.make(round_index)
            if found is None:
                continue
            kind, patch = found
            case = _case(f"{module} {kind} {made}", module, package, text, patch)
            case["source"] = index
            cases.append(case)
            made += 1
    hand_module = "pkg.hand"
    by_text: Dict[str, int] = {}
    for label, text, patch in HAND:
        if text not in by_text:
            by_text[text] = len(sources)
            sources.append({"path": None, "module": hand_module, "package": False, "text": text})
        index = by_text[text]
        case = _case(label, hand_module, False, text, patch)
        case["source"] = index
        cases.append(case)
    divergent = []
    for label, text, patch in DIVERGENT:
        new = apply_patch(text, patch)
        divergent.append({"label": label, "module": hand_module, "package": False, "old": text, "patch": patch, "new": new,
                          "python_reads": "error" not in reading_facts(text, new, hand_module, False), "rust": {"error": "unparsable"}})
    return {"format": "edit-reader-corpus-1", "python": f"{sys.version_info[0]}.{sys.version_info[1]}",
            "roots": {"globs": ROOTS_GLOBS, "module_of": ROOTS_MODULE_OF, "symbol_file": ROOTS_SYMBOL_FILE},
            "sources": sources, "cases": cases, "divergent": divergent}


def main() -> int:
    corpus = generate()
    OUT.write_text(json.dumps(corpus, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(REPO)}: {len(corpus['sources'])} sources, {len(corpus['cases'])} cases, {len(corpus['divergent'])} divergent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
