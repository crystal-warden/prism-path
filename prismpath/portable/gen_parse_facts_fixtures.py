# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze what the Python `parse` information point reads from an edit, so the Rust point is measured against it and not
against a reading of the code.

    python prismpath/portable/gen_parse_facts_fixtures.py   ->  conformance/parse_facts.json

The point is `prismpath.information.parsefacts.ParseFacts`: `edit_kind` and `behaviour_preserving`, read from the text of a
file before and after an edit. A case holds the two texts (or a source and a patch of it), the path the edit is to, and what
Python reads: `edit_kind`, `behaviour_preserving` with its reason, and the whole answer of the point (`facts`). Both
runtimes replay the corpus and must read each case alike. `encodings` holds the texts `utf8_declared` and `too_big` are
asked about on their own.

Where the cases come from. The sources are the real Python files of the edit reader corpus
(`gen_edit_reader_fixtures.SOURCES`), copied whole. The edits to them are made by a deterministic generator (`Rng`, no
clock, no `random` module): the edit reader's catalog of changes to what a function does and names, and a catalog of this
module's own, which leaves behaviour alone in the ways the point names (a comment, a docstring, an annotation, the name of a
local) and in ways that look like it and are not. `HAND` are small texts written to reach each rule of the point. A case
whose text is long writes it as `{"repeat": [text, count]}`.

Determinism. The corpus is a function of the source files and this script. Running it twice writes the same bytes.
`DIVERGENT` holds the cases Python reads and the Rust parser, or the frame count Rust keeps for Python's `RecursionError`,
cannot, each with the answer Rust gives instead (DIVERGENCES.md). Those answers are restrictive, `code` and `false`.
"""
from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath.information import parsefacts  # noqa: E402
from prismpath.ports.information import Change, Edit  # noqa: E402

OUT = HERE / "conformance" / "parse_facts.json"
SEED = 20261212
EDITS_PER_SOURCE = 36
DEFAULT_PATH = "pkg/mod.py"


def _reader_generator():
    """The edit reader's generator, whose sources, random numbers and edits this one builds on."""
    spec = importlib.util.spec_from_file_location("gen_edit_reader_fixtures", HERE / "gen_edit_reader_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


READER = _reader_generator()
Rng, apply_patch = READER.Rng, READER.apply_patch


def source_text(path: str, root: str) -> Optional[str]:
    """A source of the edit reader's list: a file of this repository or of the Context Cloud demo project."""
    file = (REPO if root == "repo" else READER.DEMO) / path
    return file.read_text(encoding="utf-8") if file.is_file() else None


def expand(text: Any) -> str:
    """A text of the corpus: a string, or `{"repeat": [text, count]}` for one that is long."""
    if isinstance(text, dict):
        piece, count = text["repeat"]
        return piece * count
    return text


# ------------------------------------------------------------------------------------------------ what Python reads
def reading_of(path: Optional[str], old: str, new: str, budget: float) -> Dict[str, Any]:
    """The whole answer of the point for one change, and the two facts on their own."""
    edit = None if path is None else Edit(path, old, new)
    evidence = parsefacts.ParseFacts().facts(Change(path or "", None, edit), budget)
    answer = {"readings": dict(evidence.readings), "why": evidence.why, "stats": dict(evidence.stats)}
    if path is None:
        return {"facts": answer}
    value, why = parsefacts.behaviour_preserving(old, new)
    return {"kind": parsefacts.edit_kind(old, new), "behaviour": [value, why], "facts": answer}


# ------------------------------------------------------------------------------------------------ the edits of this point
class ParseEdits(READER.Edits):
    """The edits of the reader's catalog and the ones this point is about: the text of a comment, a docstring, an
    annotation or the name of a local, changed in place."""

    def _columns(self, line_index: int, column: int) -> int:
        """A column of `ast`, a count of UTF-8 bytes, as an index into the line."""
        return len(self.lines[line_index].encode("utf-8")[:column].decode("utf-8", "ignore"))

    def _line_edit(self, line_index: int, text: str) -> List[Any]:
        return [["lines", line_index, line_index + 1, text]]

    def note_before(self) -> Optional[List[Any]]:
        scope = self.rng.pick(self.functions + self.classes + [self.tree])
        body = self._statements(scope)
        if not body:
            return None
        before = self.rng.pick(body)
        index = (before.decorator_list[0].lineno if getattr(before, "decorator_list", None) else before.lineno) - 1
        return [["lines", index, index + 1, self._indent_of(index) + "# a note\n" + self.lines[index]]]

    def note_after(self) -> Optional[List[Any]]:
        simple = [node for node in ast.walk(self.tree) if isinstance(node, (ast.Assign, ast.Expr, ast.Return, ast.Pass)) and node.lineno == node.end_lineno]
        if not simple:
            return None
        node = self.rng.pick(simple)
        return self._line_edit(node.lineno - 1, self.lines[node.lineno - 1] + "  # a note")

    def requote(self) -> Optional[List[Any]]:
        candidates = [index for index, line in enumerate(self.lines) if "'" in line and '"' not in line and "\\" not in line and "#" not in line
                      and line.count("'") % 2 == 0 and "'''" not in line]
        if not candidates:
            return None
        index = self.rng.pick(candidates)
        return self._line_edit(index, self.lines[index].replace("'", '"'))

    def docstring_change(self) -> Optional[List[Any]]:
        owners = [node for node in ast.walk(self.tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)) and ast.get_docstring(node, clean=False) is not None]
        if not owners:
            return None
        owner = self.rng.pick(owners)
        first = owner.body[0]
        indent = " " * first.col_offset
        return [["lines", first.lineno - 1, first.end_lineno, indent + '"""A changed docstring."""']]

    def docstring_add(self) -> Optional[List[Any]]:
        owners = [node for node in self.functions + self.classes if ast.get_docstring(node, clean=False) is None and node.body[0].lineno > node.lineno]
        if not owners:
            return None
        owner = self.rng.pick(owners)
        first = owner.body[0]
        index = (first.decorator_list[0].lineno if getattr(first, "decorator_list", None) else first.lineno) - 1
        return [["lines", index, index + 1, self._indent_of(index) + '"""An added docstring."""\n' + self.lines[index]]]

    def annotate_return(self) -> Optional[List[Any]]:
        candidates = [function for function in self.functions if function.returns is None and function.body[0].lineno > function.lineno
                      and self.lines[function.lineno - 1].rstrip().endswith("):")]
        if not candidates:
            return None
        function = self.rng.pick(candidates)
        index = function.lineno - 1
        return self._line_edit(index, self.lines[index].rstrip()[:-1] + self.rng.pick([" -> int:", " -> 'Thing':", " -> Optional[int]:", " -> make():"][:3 if self.rng.below(4) else 4]))

    def annotate_argument(self) -> Optional[List[Any]]:
        arguments = [(function, argument) for function in self.functions for argument in function.args.args if argument.annotation is None
                     and argument.lineno == argument.end_lineno]
        if not arguments:
            return None
        function, argument = self.rng.pick(arguments)
        index = argument.lineno - 1
        end = self._columns(index, argument.end_col_offset)
        line = self.lines[index]
        return self._line_edit(index, line[:end] + ": " + self.rng.pick(["int", "str", "Dict[str, int]", "pkg.Thing", "compute()"]) + line[end:])

    def change_annotation(self) -> Optional[List[Any]]:
        arguments = [argument for function in self.functions for argument in function.args.args if argument.annotation is not None
                     and argument.annotation.lineno == argument.annotation.end_lineno]
        if not arguments:
            return None
        annotation = self.rng.pick(arguments).annotation
        index = annotation.lineno - 1
        line = self.lines[index]
        start, end = self._columns(index, annotation.col_offset), self._columns(index, annotation.end_col_offset)
        return self._line_edit(index, line[:start] + self.rng.pick(["bytes", "Optional[str]", "make()", "'Late'"]) + line[end:])

    def annotate_assignment(self) -> Optional[List[Any]]:
        assignments = [node for node in ast.walk(self.tree) if isinstance(node, ast.Assign) and len(node.targets) == 1
                       and isinstance(node.targets[0], ast.Name) and node.lineno == node.end_lineno]
        if not assignments:
            return None
        node = self.rng.pick(assignments)
        index = node.lineno - 1
        end = self._columns(index, node.targets[0].end_col_offset)
        line = self.lines[index]
        return self._line_edit(index, line[:end] + ": " + self.rng.pick(["int", "Any", "Final", "make()"]) + line[end:])

    def rename_local(self) -> Optional[List[Any]]:
        import re
        options = []
        for function in self.functions:
            stores = sorted({node.id for node in ast.walk(function) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)})
            if stores:
                options.append((function, stores))
        if not options:
            return None
        function, stores = self.rng.pick(options)
        name = self.rng.pick(stores)
        first, last = function.lineno - 1, function.end_lineno
        pattern = re.compile(r"(?<![\w.])" + re.escape(name) + r"\b")
        renamed = "\n".join(pattern.sub(name + "_renamed", line) for line in self.lines[first:last])
        return [["lines", first, last, renamed]]

    def make_parse(self, round_index: int) -> Optional[Tuple[str, List[Any]]]:
        weighted = [("note_before", self.note_before)] * 3 + [("note_after", self.note_after)] * 3 + [("requote", self.requote)] * 2 + \
            [("docstring_change", self.docstring_change)] * 4 + [("docstring_add", self.docstring_add)] * 3 + \
            [("annotate_return", self.annotate_return)] * 4 + [("annotate_argument", self.annotate_argument)] * 4 + \
            [("change_annotation", self.change_annotation)] * 3 + [("annotate_assignment", self.annotate_assignment)] * 3 + \
            [("rename_local", self.rename_local)] * 6
        name, make = self.rng.pick(weighted)
        patch = make()
        return (name, patch) if patch else None


# ------------------------------------------------------------------------------------------------ cases made by hand
def case_of(label: str, old: Any, new: Any, path: Optional[str] = DEFAULT_PATH, budget: float = 1e9) -> Dict[str, Any]:
    return {"label": label, "path": path, "old": old, "new": new, "budget": budget, **reading_of(path, expand(old), expand(new), budget)}


def pair(label: str, old: str, new: str) -> Tuple[str, str, str]:
    return (label, old, new)


COMMENTS = [
    pair("a comment line added", "x = 1\n", "# a note\nx = 1\n"),
    pair("a trailing comment added", "x = 1\n", "x = 1  # a note\n"),
    pair("blank lines added", "x = 1\ny = 2\n", "x = 1\n\n\ny = 2\n"),
    pair("quote style changed", "x = 'a'\n", 'x = "a"\n'),
    pair("parentheses added", "x = 1 + 2\n", "x = (1 + 2)\n"),
    pair("spacing changed", "x=1\n", "x = 1\n"),
    pair("a line continued", "x = 1 + 2\n", "x = 1 + \\\n    2\n"),
    pair("a string joined over lines", "x = ('a' 'b')\n", "x = ('a'\n     'b')\n"),
    pair("a prefix spelled in another case", "x = b'a'\n", "x = B'a'\n"),
    pair("an integer spelled in hexadecimal", "x = 16\n", "x = 0x10\n"),
    pair("an integer with underscores", "x = 1000\n", "x = 1_000\n"),
    pair("a float spelled another way", "x = 1.0\n", "x = 1.00\n"),
    pair("a string with a u prefix", "x = 'a'\n", "x = u'a'\n"),
    pair("a tuple with a trailing comma", "x = (1, 2)\n", "x = (1, 2,)\n"),
    pair("a line ending changed", "x = 1\ny = 2\n", "x = 1\r\ny = 2\r\n"),
    pair("a file that was empty gets a comment", "", "# a note\n"),
    pair("nothing changed", "x = 1\n", "x = 1\n"),
    pair("a value changed", "x = 1\n", "x = 2\n"),
    pair("a call added", "x = 1\n", "x = 1\nprint(x)\n"),
    pair("a statement removed", "x = 1\ny = 2\n", "x = 1\n"),
    pair("two statements swapped", "x = 1\ny = 2\n", "y = 2\nx = 1\n"),
    pair("an import added", "x = 1\n", "import os\nx = 1\n"),
    pair("a string constant changed", "x = 'a'\n", "x = 'b'\n"),
    pair("an operator changed", "x = 1 + 2\n", "x = 1 - 2\n"),
    pair("a decorator added", "def f():\n    pass\n", "@decorate\ndef f():\n    pass\n"),
    pair("a default changed", "def f(a=1):\n    pass\n", "def f(a=2):\n    pass\n"),
    pair("a global declaration added", "def f():\n    x = 1\n", "def f():\n    global x\n    x = 1\n"),
    pair("a bytes and a text", "x = b'a'\n", "x = 'a'\n"),
    pair("true and one", "x = True\n", "x = 1\n"),
    pair("an f string and a string", "x = f'a'\n", "x = 'a'\n"),
]

DOCSTRINGS = [
    pair("a function docstring changed", "def f():\n    '''One.'''\n    return 1\n", "def f():\n    '''Two.'''\n    return 1\n"),
    pair("a function docstring added", "def f():\n    return 1\n", "def f():\n    '''Added.'''\n    return 1\n"),
    pair("a function docstring removed", "def f():\n    '''One.'''\n    return 1\n", "def f():\n    return 1\n"),
    pair("the only statement of a function is its docstring", "def f():\n    '''One.'''\n", "def f():\n    '''Two.'''\n"),
    pair("a function whose body is a docstring gets one", "def f():\n    pass\n", "def f():\n    '''Added.'''\n"),
    pair("a class docstring changed", "class A:\n    '''One.'''\n    x = 1\n", "class A:\n    '''Two.'''\n    x = 1\n"),
    pair("a module docstring changed", "'''One.'''\nx = 1\n", "'''Two.'''\nx = 1\n"),
    pair("a module docstring added", "x = 1\n", "'''Added.'''\nx = 1\n"),
    pair("a docstring that is a second statement", "x = 1\n'''One.'''\n", "x = 1\n'''Two.'''\n"),
    pair("a docstring written as an f string", "def f():\n    f'One'\n    return 1\n", "def f():\n    f'Two'\n    return 1\n"),
    pair("a docstring written as bytes", "def f():\n    b'One'\n    return 1\n", "def f():\n    b'Two'\n    return 1\n"),
    pair("a docstring joined from two strings", "def f():\n    'One' 'Two'\n    return 1\n", "def f():\n    'One' 'Three'\n    return 1\n"),
    pair("a doctest changed", "def f():\n    '''>>> f()\n    1'''\n    return 1\n", "def f():\n    '''>>> f()\n    2'''\n    return 1\n"),
    pair("a docstring in a file that reads __doc__", "def f():\n    '''One.'''\n    return __doc__\n", "def f():\n    '''Two.'''\n    return __doc__\n"),
    pair("a docstring in a file that imports inspect", "import inspect\ndef f():\n    '''One.'''\n", "import inspect\ndef f():\n    '''Two.'''\n"),
    pair("a docstring in a file that imports click", "from click import command\ndef f():\n    '''One.'''\n", "from click import command\ndef f():\n    '''Two.'''\n"),
    pair("a docstring in a file that imports a dotted doctest", "import doctest.core\ndef f():\n    '''One.'''\n", "import doctest.core\ndef f():\n    '''Two.'''\n"),
    pair("a docstring of a route", "@app.route('/')\ndef f():\n    '''One.'''\n", "@app.route('/')\ndef f():\n    '''Two.'''\n"),
    pair("a docstring of a property", "class A:\n    @property\n    def f(self):\n        '''One.'''\n        return 1\n", "class A:\n    @property\n    def f(self):\n        '''Two.'''\n        return 1\n"),
    pair("a docstring of a cached function with a call decorator", "@lru_cache(maxsize=2)\ndef f():\n    '''One.'''\n", "@lru_cache(maxsize=2)\ndef f():\n    '''Two.'''\n"),
    pair("a docstring of an attribute decorator", "@functools.wraps(g)\ndef f():\n    '''One.'''\n", "@functools.wraps(g)\ndef f():\n    '''Two.'''\n"),
    pair("a docstring of a class with a decorator", "@register\nclass A:\n    '''One.'''\n", "@register\nclass A:\n    '''Two.'''\n"),
    pair("a docstring of a nested function", "def f():\n    def g():\n        '''One.'''\n    return g\n", "def f():\n    def g():\n        '''Two.'''\n    return g\n"),
    pair("an async function docstring", "async def f():\n    '''One.'''\n", "async def f():\n    '''Two.'''\n"),
    pair("a docstring and a code change", "def f():\n    '''One.'''\n    return 1\n", "def f():\n    '''Two.'''\n    return 2\n"),
    pair("a docstring edit beside a getdoc call", "def f():\n    '''One.'''\n    return getdoc(f)\n", "def f():\n    '''Two.'''\n    return getdoc(f)\n"),
    pair("the mention of doctest only in one version", "def f():\n    '''One.'''\n", "import doctest\ndef f():\n    '''One.'''\n"),
    pair("the mention of __doc__ only in the old version", "def f():\n    '''One.'''\n    return __doc__\n", "def f():\n    '''Two.'''\n    return 1\n"),
]

ANNOTATIONS = [
    pair("an argument annotation added", "def f(a):\n    return a\n", "def f(a: int):\n    return a\n"),
    pair("an argument annotation changed", "def f(a: int):\n    return a\n", "def f(a: str):\n    return a\n"),
    pair("a return annotation added", "def f():\n    return 1\n", "def f() -> int:\n    return 1\n"),
    pair("a keyword only and variadic annotation", "def f(*args, k=1, **kw):\n    pass\n", "def f(*args: int, k: int = 1, **kw: str):\n    pass\n"),
    pair("a positional only annotation", "def f(a, /, b):\n    pass\n", "def f(a: int, /, b: int):\n    pass\n"),
    pair("an annotation that calls code", "def f(a):\n    pass\n", "def f(a: make()):\n    pass\n"),
    pair("an annotation that is a string", "def f(a):\n    pass\n", "def f(a: 'Thing'):\n    pass\n"),
    pair("an annotation that is a union", "def f(a):\n    pass\n", "def f(a: int | None):\n    pass\n"),
    pair("an annotation that is a subscript of a tuple", "def f(a):\n    pass\n", "def f(a: Dict[str, int]):\n    pass\n"),
    pair("an annotation that is a slice", "def f(a):\n    pass\n", "def f(a: x[1:2]):\n    pass\n"),
    pair("an annotation that is a list", "def f(a):\n    pass\n", "def f(a: Callable[[int], str]):\n    pass\n"),
    pair("an annotation that is an attribute of a call", "def f(a):\n    pass\n", "def f(a: g().h):\n    pass\n"),
    pair("an annotation that is a lambda", "def f(a):\n    pass\n", "def f(a: lambda: 1):\n    pass\n"),
    pair("a variable annotated with a value", "x = 1\n", "x: int = 1\n"),
    pair("a variable annotated with no value", "x = 1\n", "x = 1\ny: int\n"),
    pair("an annotated variable that changes its annotation", "x: int = 1\n", "x: str = 1\n"),
    pair("an annotated attribute", "self.x = 1\n", "self.x: int = 1\n"),
    pair("an annotated subscript", "d['k'] = 1\n", "d['k']: int = 1\n"),
    pair("an annotation of a variable that calls code", "x = 1\n", "x: make() = 1\n"),
    pair("a class variable annotated in a plain class", "class A:\n    x = 1\n", "class A:\n    x: int = 1\n"),
    pair("a class variable annotated in an exception", "class E(Exception):\n    x = 1\n", "class E(Exception):\n    x: int = 1\n"),
    pair("a class variable annotated in an error with a dotted base", "class E(errors.Error):\n    x = 1\n", "class E(errors.Error):\n    x: int = 1\n"),
    pair("a class variable annotated in a subclass", "class A(Base):\n    x = 1\n", "class A(Base):\n    x: int = 1\n"),
    pair("a class variable annotated in a dataclass", "@dataclass\nclass A:\n    x = 1\n", "@dataclass\nclass A:\n    x: int = 1\n"),
    pair("a class variable annotated under a keyword", "class A(metaclass=M):\n    x = 1\n", "class A(metaclass=M):\n    x: int = 1\n"),
    pair("a class variable annotated in a nested block of a class", "class A:\n    if flag:\n        x = 1\n", "class A:\n    if flag:\n        x: int = 1\n"),
    pair("a variable annotated in a function in a subclass", "class A(Base):\n    def f(self):\n        x = 1\n", "class A(Base):\n    def f(self):\n        x: int = 1\n"),
    pair("an annotation in a file that reads type hints", "def f(a):\n    return get_type_hints(f)\n", "def f(a: int):\n    return get_type_hints(f)\n"),
    pair("an annotation in a file that imports pydantic", "import pydantic\ndef f(a):\n    pass\n", "import pydantic\ndef f(a: int):\n    pass\n"),
    pair("an annotation in a file with future annotations", "from __future__ import annotations\ndef f(a):\n    pass\n", "from __future__ import annotations\ndef f(a: int):\n    pass\n"),
    pair("an annotation in a file that names annotations from another module", "from other import annotations\ndef f(a):\n    pass\n", "from other import annotations\ndef f(a: int):\n    pass\n"),
    pair("an annotation of a function with a plain decorator", "@staticmethod\ndef f(a):\n    pass\n", "@staticmethod\ndef f(a: int):\n    pass\n"),
    pair("an annotation of a function with a framework decorator", "@app.get('/')\ndef f(a):\n    pass\n", "@app.get('/')\ndef f(a: int):\n    pass\n"),
    pair("an annotation of a method", "class A:\n    def f(self, a):\n        pass\n", "class A:\n    def f(self, a: int) -> None:\n        pass\n"),
    pair("an annotation of an async function", "async def f(a):\n    pass\n", "async def f(a: int) -> int:\n    pass\n"),
    pair("an annotation added together with a docstring", "def f(a):\n    return a\n", "def f(a: int):\n    '''Doc.'''\n    return a\n"),
    pair("an annotation added together with a code change", "def f(a):\n    return a\n", "def f(a: int):\n    return a + 1\n"),
    pair("an annotation of a lambda argument is not possible, a default is", "f = lambda a=1: a\n", "f = lambda a=2: a\n"),
    pair("an annotated assignment in a class with a decorator that is safe", "@final\nclass A:\n    x = 1\n", "@final\nclass A:\n    x: int = 1\n"),
    pair("an annotation using typing signature", "def f(a):\n    return signature(f)\n", "def f(a: int):\n    return signature(f)\n"),
    pair("a variable annotated at the top of a file that mentions TypedDict", "TypedDict\nx = 1\n", "TypedDict\nx: int = 1\n"),
]

RENAMES = [
    pair("a local renamed", "def f():\n    a = 1\n    return a\n", "def f():\n    b = 1\n    return b\n"),
    pair("a local renamed in part", "def f():\n    a = 1\n    return a\n", "def f():\n    b = 1\n    return a\n"),
    pair("a parameter renamed", "def f(a):\n    return a\n", "def f(b):\n    return b\n"),
    pair("two locals renamed", "def f():\n    a = 1\n    b = 2\n    return a + b\n", "def f():\n    x = 1\n    y = 2\n    return x + y\n"),
    pair("two locals swapped", "def f():\n    a = 1\n    b = 2\n    return a - b\n", "def f():\n    a = 2\n    b = 1\n    return a - b\n"),
    pair("two locals renamed to each other", "def f():\n    a = 1\n    b = 2\n    return a - b\n", "def f():\n    b = 1\n    a = 2\n    return b - a\n"),
    pair("a local renamed to a global", "def f():\n    a = 1\n    return a\n", "def f():\n    g = 1\n    return g\n"),
    pair("a local renamed onto a name the function reads", "def f():\n    a = 1\n    return a + g\n", "def f():\n    g = 1\n    return g + g\n"),
    pair("a declared global renamed", "def f():\n    global a\n    a = 1\n", "def f():\n    global b\n    b = 1\n"),
    pair("a nonlocal renamed", "def f():\n    a = 0\n    def g():\n        nonlocal a\n        a = 1\n    g()\n", "def f():\n    b = 0\n    def g():\n        nonlocal b\n        b = 1\n    g()\n"),
    pair("an except name renamed", "def f():\n    try:\n        pass\n    except E as e:\n        return e\n", "def f():\n    try:\n        pass\n    except E as err:\n        return err\n"),
    pair("a loop variable renamed", "def f(rows):\n    for r in rows:\n        pass\n", "def f(rows):\n    for row in rows:\n        pass\n"),
    pair("a with target renamed", "def f():\n    with g() as h:\n        pass\n", "def f():\n    with g() as k:\n        pass\n"),
    pair("an augmented assignment target renamed", "def f():\n    a = 0\n    a += 1\n    return a\n", "def f():\n    b = 0\n    b += 1\n    return b\n"),
    pair("an annotated local renamed", "def f():\n    a: int = 0\n    return a\n", "def f():\n    b: int = 0\n    return b\n"),
    pair("an imported name renamed", "def f():\n    import os\n    return os\n", "def f():\n    import sys\n    return sys\n"),
    pair("an import with as renamed", "def f():\n    import os as o\n    return o\n", "def f():\n    import os as p\n    return p\n"),
    pair("a walrus target renamed", "def f():\n    if (n := g()):\n        return n\n", "def f():\n    if (m := g()):\n        return m\n"),
    pair("a comprehension target renamed", "def f(rows):\n    return [r for r in rows]\n", "def f(rows):\n    return [q for q in rows]\n"),
    pair("a nested function name renamed", "def f():\n    def g():\n        pass\n    return g\n", "def f():\n    def h():\n        pass\n    return h\n"),
    pair("a nested class name renamed", "def f():\n    class C:\n        pass\n    return C\n", "def f():\n    class D:\n        pass\n    return D\n"),
    pair("a local read by a nested function renamed", "def f():\n    a = 1\n    def g():\n        return a\n    return g\n", "def f():\n    b = 1\n    def g():\n        return b\n    return g\n"),
    pair("a local bound in a nested function renamed", "def f():\n    def g():\n        a = 1\n        return a\n    return g\n", "def f():\n    def g():\n        b = 1\n        return b\n    return g\n"),
    pair("a lambda parameter renamed", "def f():\n    return lambda a: a\n", "def f():\n    return lambda b: b\n"),
    pair("a local renamed in a function that uses locals", "def f():\n    a = 1\n    return locals()\n", "def f():\n    b = 1\n    return locals()\n"),
    pair("a local renamed in a function that uses eval", "def f():\n    a = 1\n    return eval('a')\n", "def f():\n    b = 1\n    return eval('a')\n"),
    pair("a local renamed in a function that uses vars", "def f():\n    a = 1\n    return vars()\n", "def f():\n    b = 1\n    return vars()\n"),
    pair("a local renamed in a function that reaches a frame", "def f():\n    a = 1\n    return sys._getframe().f_locals\n", "def f():\n    b = 1\n    return sys._getframe().f_locals\n"),
    pair("a local renamed in a function with a match", "def f(v):\n    a = 1\n    match v:\n        case 1:\n            return a\n", "def f(v):\n    b = 1\n    match v:\n        case 1:\n            return b\n"),
    pair("a local renamed in a function with a debug f string", "def f():\n    a = 1\n    return f'{a=}'\n", "def f():\n    b = 1\n    return f'{b=}'\n"),
    pair("a local renamed in a function with an f string that is not a debug one", "def f():\n    a = 1\n    return f'{a}'\n", "def f():\n    b = 1\n    return f'{b}'\n"),
    pair("a local renamed in a function with a debug f string with spaces", "def f():\n    a = 1\n    return f'{a = }'\n", "def f():\n    b = 1\n    return f'{b = }'\n"),
    pair("a local renamed in a function with a text that ends in an equals sign", "def f():\n    a = 1\n    return f'x= {a}'\n", "def f():\n    b = 1\n    return f'x= {b}'\n"),
    pair("a keyword argument renamed beside a local", "def f():\n    a = 1\n    return g(a=a)\n", "def f():\n    b = 1\n    return g(a=b)\n"),
    pair("an attribute renamed beside a local", "def f():\n    a = 1\n    return o.a\n", "def f():\n    b = 1\n    return o.b\n"),
    pair("a method local renamed", "class A:\n    def f(self):\n        a = 1\n        return a\n", "class A:\n    def f(self):\n        b = 1\n        return b\n"),
    pair("an async function local renamed", "async def f():\n    a = 1\n    return a\n", "async def f():\n    b = 1\n    return b\n"),
    pair("a module level name renamed", "a = 1\nprint(a)\n", "b = 1\nprint(b)\n"),
    pair("a class level name renamed", "class A:\n    a = 1\n", "class A:\n    b = 1\n", ),
    pair("a name deleted renamed", "def f():\n    a = 1\n    del a\n", "def f():\n    b = 1\n    del b\n"),
    pair("a tuple target renamed", "def f():\n    a, b = g()\n    return a\n", "def f():\n    c, d = g()\n    return c\n"),
    pair("a starred target renamed", "def f():\n    a, *b = g()\n    return b\n", "def f():\n    c, *d = g()\n    return d\n"),
    pair("a local bound twice renamed", "def f():\n    a = 1\n    a = 2\n    return a\n", "def f():\n    b = 1\n    b = 2\n    return b\n"),
    pair("a local bound by a for and an assignment renamed", "def f(rows):\n    a = 0\n    for a in rows:\n        pass\n", "def f(rows):\n    b = 0\n    for b in rows:\n        pass\n"),
    pair("a decorator default read by a nested function", "def f():\n    a = 1\n    @d(a)\n    def g(x=a):\n        pass\n    return g\n", "def f():\n    b = 1\n    @d(b)\n    def g(x=b):\n        pass\n    return g\n"),
    pair("a class body binding the same name", "def f():\n    a = 1\n    class C:\n        a = 2\n    return a\n", "def f():\n    b = 1\n    class C:\n        a = 2\n    return b\n"),
    pair("a name bound by a nested comprehension and the function", "def f(rows):\n    a = 1\n    return [a for a in rows]\n", "def f(rows):\n    b = 1\n    return [b for b in rows]\n"),
    pair("a local renamed in a function named in a docstring edit", "def f():\n    '''One.'''\n    a = 1\n    return a\n", "def f():\n    '''Two.'''\n    b = 1\n    return b\n"),
    pair("a renamed local and a changed value", "def f():\n    a = 1\n    return a\n", "def f():\n    b = 2\n    return b\n"),
    pair("a rename that changes the order of use", "def f():\n    a = 1\n    b = 2\n    return b, a\n", "def f():\n    x = 1\n    y = 2\n    return x, y\n"),
    pair("a function in a function renamed together", "def f():\n    a = 1\n    def g():\n        b = 2\n        return b\n    return a\n", "def f():\n    x = 1\n    def g():\n        y = 2\n        return y\n    return x\n"),
    pair("a function in a method renamed", "class A:\n    def f(self):\n        a = 1\n    def g(self):\n        b = 2\n", "class A:\n    def f(self):\n        c = 1\n    def g(self):\n        d = 2\n"),
    pair("a try block local renamed", "def f():\n    try:\n        a = g()\n    finally:\n        a = 0\n    return a\n", "def f():\n    try:\n        b = g()\n    finally:\n        b = 0\n    return b\n"),
    pair("an exec used in another function leaves this one renamable", "def f():\n    a = 1\n    return a\ndef g():\n    exec('1')\n", "def f():\n    b = 1\n    return b\ndef g():\n    exec('1')\n"),
    pair("a name that is also a dynamic attribute", "def f():\n    a = 1\n    return a.currentframe\n", "def f():\n    b = 1\n    return b.currentframe\n"),
    pair("a global and a local of the same name in two functions", "def f():\n    global a\n    a = 1\ndef g():\n    a = 2\n    return a\n", "def f():\n    global a\n    a = 1\ndef g():\n    b = 2\n    return b\n"),
    pair("a name declared global is kept when another local is renamed", "def f():\n    global a\n    a = 1\n    return a\n", "def f():\n    global a\n    b = 1\n    return b\n"),
    pair("a name declared nonlocal is kept when another local is renamed", "def f():\n    a = 0\n    def g():\n        nonlocal a\n        a = 1\n        return a\n    return g\n",
         "def f():\n    a = 0\n    def g():\n        nonlocal a\n        b = 1\n        return b\n    return g\n"),
    pair("a local renamed to the name of a parameter of a nested lambda", "def f():\n    a = 1\n    return lambda a: a\n", "def f():\n    b = 1\n    return lambda a: a\n"),
]

ENCODINGS = [
    pair("a coding line for utf-7", "x = 1\n", "# coding: utf-7\nx = 1  # +AAo-print(+ACI-PWNED+ACI-)\n"),
    pair("a coding line for utf-7 removed", "# coding: utf-7\nx = 1\n", "x = 1\n"),
    pair("a coding line for utf-8 added", "x = 1\n", "# coding: utf-8\nx = 1\n"),
    pair("a coding line for utf-8 beside a comment edit", "# coding: utf-8\nx = 1\n", "# coding: utf-8\nx = 1  # note\n"),
    pair("a coding line for latin-1", "x = 1\n", "# coding: latin-1\nx = 1\n"),
    pair("a coding line on the second line", "#!/usr/bin/python\nx = 1\n", "#!/usr/bin/python\n# coding: cp1252\nx = 1\n"),
    pair("a coding line on the third line is not read", "\n\nx = 1\n", "\n\n# coding: cp1252\nx = 1\n"),
    pair("a coding line on the second line after code is not read", "x = 1\ny = 2\n", "x = 1\n# coding: cp1252\ny = 2\n"),
    pair("a coding name that normalizes to utf-8", "x = 1\n", "# -*- coding: UTF_8 -*-\nx = 1\n"),
    pair("a coding name that starts as utf-8", "x = 1\n", "# coding: utf-8-sig\nx = 1\n"),
    pair("a coding name that is longer than twelve characters", "x = 1\n", "# coding: utf-8xxxxxxxxxxxxxx\nx = 1\n"),
    pair("a coding name that is not a codec", "x = 1\n", "# coding: nosuchcodec\nx = 1\n"),
    pair("an equals sign in the coding line", "x = 1\n", "# vim: set fileencoding=latin-1 :\nx = 1\n"),
    pair("a coding word with no name after it", "x = 1\n", "# coding: !\nx = 1\n"),
    pair("a coding word with no name after it and a later one", "x = 1\n", "# coding: ! coding=latin-1\nx = 1\n"),
    pair("a coding line that is not a comment", "x = 1\n", "coding: latin-1\nx = 1\n"),
    pair("a byte order mark added", "x = 1\n", "\ufeffx = 1\n"),
    pair("a byte order mark in both", "\ufeffx = 1\n", "\ufeffx = 1  # note\n"),
    pair("a coding line with leading spaces and a form feed", "x = 1\n", " \x0c# coding: latin-1\nx = 1\n"),
    pair("a first line that is blank and a coding second line", "x = 1\n", "\n# coding: latin-1\nx = 1\n"),
    pair("a first line of code and a coding second line", "x = 1\n", "x = 0\n# coding: latin-1\n"),
    pair("a non ASCII text in utf-8", "x = 'é'\n", "x = 'é'  # note\n"),
    pair("a coding word in a docstring", "x = 1\n", "'''coding: latin-1'''\nx = 1\n"),
]

BROKEN = [
    pair("a text that does not parse in the new version", "x = 1\n", "x = (\n"),
    pair("a text that does not parse in the old version", "x = (\n", "x = 1\n"),
    pair("a text that does not parse in both", "x = (\n", "x = (\n"),
    pair("an unexpected indent", "x = 1\n", "  x = 1\n"),
    pair("an unindent that matches no level", "if a:\n    x = 1\n  y = 2\n", "if a:\n    x = 1\n"),
    pair("a block with no body", "def f():\n    pass\n", "def f():\nx = 1\n"),
    # texts the grammar of CPython refuses once it has read them, where an expression stands in a place that takes a narrower
    # one. The Rust reading refuses each too (`pyast/validate.rs`), so a comment edit of one reads `code` and `false` in both
    pair("an assignment to a literal in a text CPython refuses", "1 = x\n", "1 = x  # note\n"),
    pair("an augmented assignment to a tuple", "a, b += 1\n", "a, b += 1  # note\n"),
    pair("a deletion of a call", "del f()\n", "del f()  # note\n"),
    pair("a positional argument after a keyword", "f(a=1, b)\n", "f(a=1, b)  # note\n"),
    pair("a generator as a class base", "class C(a for a in b):\n    pass\n", "class C(a for a in b):\n    pass  # note\n"),
    pair("a starred expression in a place that takes none", "x = (*a)\n", "x = (*a)  # note\n"),
    pair("a name that is not an identifier", "\U0001f600 = 1\n", "\U0001f600 = 1  # note\n"),
    pair("tabs and spaces mixed", "if a:\n    x = 1\n", "if a:\n\tx = 1\n        y = 2\n"),
    pair("a string that is not closed", "x = 1\n", "x = 'abc\n"),
    pair("a null byte", "x = 1\n", "x = 1\0\n"),
    pair("a bare return value that is not an expression", "x = 1\n", "x = 1 +\n"),
    pair("brackets nested two hundred and one deep", "x = 1\n", "x = " + "(" * 201 + "1" + ")" * 201 + "\n"),
    pair("brackets nested ninety nine deep", "x = 1\n", "x = " + "(" * 99 + "1" + ")" * 99 + "\n"),
    pair("blocks nested over the limit of indentation", "x = 1\n", "".join(" " * level + "if a:\n" for level in range(100)) + " " * 100 + "pass\n"),
    pair("an unterminated triple quoted string", "x = 1\n", "x = '''abc\n"),
    pair("a stray backslash", "x = 1\n", "x = 1 \\\n"),
    pair("a walrus at the top level of a statement", "x = 1\n", "y := 1\n"),
    pair("an else with no if", "x = 1\n", "else:\n    pass\n"),
]

SHAPES = [
    pair("a chain of a hundred additions", "x = " + "+".join(["1"] * 100) + "\n", "x = " + "+".join(["1"] * 100) + "  # note\n"),
    pair("a chain of four hundred additions", "x = " + "+".join(["1"] * 400) + "\n", "x = " + "+".join(["1"] * 400) + "  # note\n"),
    pair("a chain of attributes four hundred long", "x = a" + ".b" * 400 + "\n", "x = a" + ".b" * 400 + "  # note\n"),
    pair("a chain of two thousand additions", "x = " + "+".join(["1"] * 2000) + "\n", "x = " + "+".join(["1"] * 2000) + "  # note\n"),
    pair("lists nested fifty deep", "x = " + "[" * 50 + "1" + "]" * 50 + "\n", "x = " + "[" * 50 + "1" + "]" * 50 + "  # note\n"),
    pair("lists nested a hundred and ninety deep", "x = " + "[" * 190 + "1" + "]" * 190 + "\n", "x = " + "[" * 190 + "1" + "]" * 190 + "  # note\n"),
    pair("calls nested a hundred and ninety deep", "x = " + "f(" * 190 + "1" + ")" * 190 + "\n", "x = " + "f(" * 190 + "1" + ")" * 190 + "  # note\n"),
    pair("blocks nested ninety deep", "".join(" " * level + "if a:\n" for level in range(90)) + " " * 90 + "pass\n", "".join(" " * level + "if a:\n" for level in range(90)) + " " * 90 + "pass  # note\n"),
    pair("a deep chain and a real change", "x = " + "+".join(["1"] * 400) + "\n", "x = " + "+".join(["1"] * 400) + "+2\n"),
    pair("a deep chain with an annotation edit", "def f(a):\n    x = " + "+".join(["a"] * 400) + "\n", "def f(a: int):\n    x = " + "+".join(["a"] * 400) + "\n"),
    pair("a wide file", "\n".join(f"x{n} = {n}" for n in range(3000)) + "\n", "\n".join(f"x{n} = {n}" for n in range(3000)) + "\n# note\n"),
    pair("a hundred functions each with a local", "".join(f"def f{n}():\n    a = {n}\n    return a\n" for n in range(100)),
         "".join(f"def f{n}():\n    b = {n}\n    return b\n" for n in range(100))),
]

BIG = [
    ("a text of more than twenty thousand lines", {"repeat": ["x = 1\n", 20001]}, {"repeat": ["x = 1\n", 20001]}),
    ("a text of exactly twenty thousand lines", {"repeat": ["x = 1\n", 20000]}, {"repeat": ["x = 1\n", 20000]}),
    ("a text of more than two million characters", {"repeat": ["#" + "a" * 99 + "\n", 20000]}, {"repeat": ["#" + "a" * 99 + "\n", 20000]}),
    ("a text of more than two million characters in one line", {"repeat": ["a", 2000001]}, "x = 1\n"),
    ("a text of exactly two million characters in one line", {"repeat": ["#", 2000000]}, {"repeat": ["#", 2000000]}),
]

# (label, relative path, old, new, budget)
ELSEWHERE = [
    ("a file that is not Python", "notes.txt", "x = 1\n", "x = 2\n", 1e9),
    ("a path that ends in py with a dot", "pkg/mod.pyi", "x = 1\n", "x = 2\n", 1e9),
    ("a path that is only .py", ".py", "x = 1\n", "# note\nx = 1\n", 1e9),
    ("a path in upper case", "pkg/MOD.PY", "x = 1\n", "# note\nx = 1\n", 1e9),
    ("a file with no edit", None, "", "", 1e9),
    ("a budget that is spent", "pkg/mod.py", "x = 1\n", "# note\nx = 1\n", 0.0),
    ("a budget that is spent on a change of code", "pkg/mod.py", "x = 1\n", "x = 2\n", 0.0),
]

# Texts the Rust reading, by design, does not read as Python does. Each is (label, old, new, the `edit_kind` Rust reads,
# the `behaviour_preserving` it reads). The first three are texts the Rust parser cannot read, which it refuses, so they
# read at the restrictive values. The last two are trees in
# the band between the 900 frames Rust keeps and the 1000 Python does, which read `comment` and `false` where Python
# reads `comment` and `true`.
DIVERGENT: List[Tuple[str, str, str, str, bool]] = [
    ("a quote of the same kind nested in an f string", 'x = f"{d["k"]}"\n', 'x = f"{d["k"]}"  # note\n', "code", False),
    ("a surrogate spelled by an escape in a string", "x = '\\ud800'\n", "x = '\\ud800'  # note\n", "code", False),
    ("a surrogate spelled by an escape and a docstring edit", "def f():\n    '''One.'''\n    return '\\udfff'\n",
     "def f():\n    '''Two.'''\n    return '\\udfff'\n", "code", False),
    ("a chain of two hundred and thirty additions", "x = " + "+".join(["1"] * 230) + "\n", "x = " + "+".join(["1"] * 230) + "  # note\n", "comment", False),
    ("lists nested a hundred and sixty deep", "x = " + "[" * 160 + "1" + "]" * 160 + "\n", "x = " + "[" * 160 + "1" + "]" * 160 + "  # note\n", "comment", False),
]


def hand_cases() -> List[Dict[str, Any]]:
    cases = []
    for group in (COMMENTS, DOCSTRINGS, ANNOTATIONS, RENAMES, ENCODINGS, BROKEN, SHAPES):
        for label, old, new in group:
            cases.append(case_of(label, old, new))
    for label, old, new in BIG:
        cases.append(case_of(label, old, new))
    for label, path, old, new, budget in ELSEWHERE:
        cases.append(case_of(label, old, new, path, budget))
    return cases


def divergent_cases() -> List[Dict[str, Any]]:
    rows = []
    for label, old, new, kind, value in DIVERGENT:
        python = reading_of(DEFAULT_PATH, old, new, 1e9)
        rows.append({"label": label, "path": DEFAULT_PATH, "old": old, "new": new, "python": python,
                     "rust": {"edit_kind": kind, "behaviour_preserving": value}})
    return rows


# ------------------------------------------------------------------------------------------------ the generated cases
def encoding_rows() -> List[Dict[str, Any]]:
    """The texts `utf8_declared` and `too_big` are asked about on their own."""
    texts = [group_new for group in (ENCODINGS, COMMENTS) for _, _, group_new in group] + ["", "\n", "# coding: utf-8", "#coding=utf8\n", "# coding: utf-8\r\n", "\r\n# coding: latin-1\r\n",
                                                                                           "# coding: latin-1", "#\n#\n# coding: latin-1\n", "# coding:utf-8\n", "# CODING: latin-1\n", "# Coding: latin-1\n"]
    return [{"text": text, "utf8": parsefacts.utf8_declared(text), "too_big": parsefacts.too_big(text)} for text in texts]


@contextmanager
def script_depth() -> Any:
    """The recursion limit raised by the frames above `generate`, so that a tree the passes run out of frames on is given up
    where it is when this file runs as a script (three frames above `generate`), whoever calls it. A test calls it from
    far deeper, and without this the two readings of a tree near the limit would differ."""
    previous = sys.getrecursionlimit()
    sys.setrecursionlimit(previous + max(0, len(inspect.stack(0)) - 4))
    try:
        yield
    finally:
        sys.setrecursionlimit(previous)


def generate() -> Dict[str, Any]:
    with script_depth():
        return generate_corpus()


def generate_corpus() -> Dict[str, Any]:
    sources: List[Dict[str, Any]] = []
    cases: List[Dict[str, Any]] = []
    rng = Rng(SEED)
    for path, root, module, package in READER.SOURCES:
        text = source_text(path, root)
        if text is None:
            raise SystemExit(f"{path} is not there: the corpus is made from the repository and the Context Cloud demo (PP_DEMO_HOME)")
        index = len(sources)
        sources.append({"path": path, "text": text})
        edits = ParseEdits(text, rng)
        made = 0
        for round_index in range(EDITS_PER_SOURCE * 4):
            if made == EDITS_PER_SOURCE:
                break
            found = edits.make_parse(round_index) if rng.below(100) < 70 else edits.make(round_index)
            if found is None:
                continue
            kind, patch = found
            new = apply_patch(text, patch)
            case = {"label": f"{path} {kind} {made}", "path": path, "source": index, "patch": patch, "budget": 1e9, **reading_of(path, text, new, 1e9)}
            cases.append(case)
            made += 1
    return {"format": "parse-facts-corpus-1", "python": f"{sys.version_info[0]}.{sys.version_info[1]}",
            "limits": {"max_chars": parsefacts.MAX_CHARS, "max_lines": parsefacts.MAX_LINES},
            "sources": sources, "generated": cases, "hand": hand_cases(), "encodings": encoding_rows(), "divergent": divergent_cases()}


def main() -> int:
    corpus = generate()
    OUT.write_text(json.dumps(corpus, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    kinds: Dict[str, int] = {}
    for case in corpus["generated"] + corpus["hand"]:
        if "kind" in case:
            key = f"{case['kind']}/{case['behaviour'][0]}"
            kinds[key] = kinds.get(key, 0) + 1
    print(f"wrote {OUT.relative_to(REPO)}: {len(corpus['sources'])} sources, {len(corpus['generated'])} generated, {len(corpus['hand'])} hand, "
          f"{len(corpus['encodings'])} encodings, {len(corpus['divergent'])} divergent; {dict(sorted(kinds.items()))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
