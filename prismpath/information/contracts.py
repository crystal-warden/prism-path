# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Contract statements: what the owner signs about the program beside the protected names, and how the Context Cloud
point keeps them true (spec-policy-distribution.md, AF1, and docs/design of the contract profiles, B-0042).

A contract is `{"format": 1, "statements": [...]}` under `contracts` in the zone document. Each statement is an object
with `statement` (its name) and its arguments. Two statements are known here, the two Context Cloud checks.

  test_roots     `globs`: the files matching them are tests, and no other file reaches them. Protected behaviour is
                 then what protected code does when no test runs.
  no_rebinding   no arguments: outside the test roots every name is bound once and looked up by name.

Context Cloud checks each statement on the index (`contextcloud contracts --json`) and says `holds`, `broken` with a
witness or `unchecked` with a reason. A statement is used for a call only when it holds and is bound: the digest of
every indexed file's path and sha256 on the disk (`disk_shas`, `index_digest`) equals the digest Context Cloud checked
it on. A statement
Context Cloud does not know reads `unchecked`, and one that is broken, unchecked or unbound is not used, so the
question is the one without it and no statement's failure ever makes a reading `none`.

The edit side keeps a held statement true. An edit outside the test roots that would add a witness of test_roots (an
import of a test module or a test runner, a text an outside loader may import that names one, an `__all__` text of a
package naming a test module in it, or a name by which the file may read a file under the roots as data:
`_data_witnesses`) or of no_rebinding (reflection or code run from a string, `setattr`, a `global`
statement, a name of a module or class body bound by a def, class or import and bound again, an import in a class
body, an assignment expression, an attribute store into a module, a class or a special attribute) breaks it. The
rules are Context Cloud's own (contextcloud/contracts.py), read here on the edit's new text, less the one about the
index (a store of a name the index does not record), which the next index records.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

FORMAT = 1
STATEMENTS = ("test_roots", "no_rebinding")
MAX_STATEMENTS = 64
MAX_GLOBS = 256
STATES = ("holds", "broken", "unchecked", "unbound", "unknown")
TEST_RUNNERS = ("pytest", "_pytest", "unittest", "doctest", "nose", "nose2")
TEST_RUNNERS_NOT = ("unittest.mock",)
_WORD = re.compile(r"[A-Za-z_][\w.]*")
_DUNDER = re.compile(r"__\w+__")
_CLASS_FIRST = ("__new__", "__init_subclass__", "__class_getitem__")
# Context Cloud's reflection words of widening rules version 6 (contextcloud/implicit.py `dynamic_code`). Version 7 reads
# reflection by an allowlist, so this list over the edit is a subset of what Context Cloud reads on the next index.
DYNAMIC_NAMES = frozenset({"exec", "eval", "compile", "__import__", "globals", "locals", "vars", "dir"})
REFLECTIVE_ATTRIBUTES = frozenset({"__dict__", "__globals__", "__builtins__", "__subclasses__", "f_globals", "f_locals",
                                   "__getattribute__", "__self__"})
LOOKUP_NAMES = frozenset({"getattr", "attrgetter", "methodcaller"})
REFLECTIVE_TEXTS = frozenset({"builtins", "__builtins__", "modules"}) | REFLECTIVE_ATTRIBUTES
REFLECTIVE_MODULES = ("inspect", "gc", "importlib", "pickle", "marshal", "ctypes", "types", "code", "codeop", "runpy",
                      "pydoc", "copyreg", "shelve", "dill", "cloudpickle", "pkgutil", "imp", "zipimport")


class ContractError(ValueError):
    """A contract that is not one the zone document may hold."""


def normalize(contract: Any) -> Dict[str, Any]:
    """The contract as the zone document holds it, checked for shape only: `format` an int and `statements` a list of
    at most 64 objects, each with a `statement` name and JSON arguments, test_roots' `globs` a list of relative path
    globs. A statement or format the information point does not know is kept, and Context Cloud reads it `unchecked`."""
    if not isinstance(contract, Mapping) or set(contract) != {"format", "statements"}:
        raise ContractError("a contract is an object with exactly `format` and `statements`")
    fmt, items = contract["format"], contract["statements"]
    if isinstance(fmt, bool) or not isinstance(fmt, int) or not isinstance(items, list) or not items \
            or len(items) > MAX_STATEMENTS:
        raise ContractError(f"a contract has an integer `format` and 1 to {MAX_STATEMENTS} statements")
    out = []
    for item in items:
        if not isinstance(item, Mapping) or not isinstance(item.get("statement"), str) \
                or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item["statement"]):
            raise ContractError("each statement is an object whose `statement` is a lower case name")
        if item["statement"] == "test_roots":
            globs = item.get("globs")
            if set(item) != {"statement", "globs"} or not isinstance(globs, list) or not globs \
                    or len(globs) > MAX_GLOBS or not all(isinstance(g, str) and g and not g.startswith("/")
                                                         and ".." not in g.split("/") for g in globs):
                raise ContractError("test_roots takes `globs`, a list of relative path globs")
        try:
            json.dumps(item, sort_keys=True, allow_nan=False)
        except (TypeError, ValueError):
            raise ContractError("a statement's arguments are JSON") from None
        out.append(dict(item))
    return {"format": fmt, "statements": out}


def text(statements: Iterable[Mapping[str, Any]], fmt: int = FORMAT) -> str:
    """The contract Context Cloud is handed for one question: the statements the question may use."""
    return json.dumps({"format": fmt, "statements": [dict(s) for s in statements]}, sort_keys=True)


def glob_regex(glob: str) -> "re.Pattern[str]":
    """A glob over relative paths with `/` separators: `**/` any directories (none included), `**` anything, `*` and
    `?` within one path part (Context Cloud's own reading of a glob)."""
    out, i = "", 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif glob.startswith("**", i):
            out, i = out + ".*", i + 2
        elif glob[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif glob[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(glob[i]), i + 1
    return re.compile(out + r"\Z")


def matches(path: str, globs: Iterable[str]) -> bool:
    return any(glob_regex(g).match(path) for g in globs)


def disk_shas(project: Path, files: Iterable[str]) -> List[Tuple[str, str]]:
    """(path, sha256) of each file as the disk holds it now (a file that cannot be read counts with an empty sha256).
    The binding of a statement is the digest of these (contextcloud.py `index_digest`, one `path<TAB>sha256` line per
    file in path order), the same digest a `no` rests on."""
    pairs = []
    for rel in files:
        try:
            pairs.append((rel, hashlib.sha256((project / rel).read_bytes()).hexdigest()))
        except OSError:
            pairs.append((rel, ""))
    return pairs


class TestRoots:
    """What test_roots' edit side reads, from the index: the test modules and symbols, and the top packages only tests
    have."""

    def __init__(self, globs: Iterable[str], module_of: Mapping[str, str], symbol_file: Mapping[str, str]):
        self.globs = list(globs)
        tests = {f for f in module_of if matches(f, self.globs)}
        self.files = tests
        self.modules = {module_of[f] for f in tests if module_of.get(f)}
        self.production_modules = {m for f, m in module_of.items() if f not in tests and m}
        self.tops = {m.split(".")[0] for m in self.modules} - {m.split(".")[0] for m in self.production_modules}
        self.lasts = {m.rsplit(".", 1)[-1] for m in self.modules}
        self.symbols = {s for s, f in symbol_file.items() if f in tests}

    def names_test(self, word: str) -> bool:
        return word in self.symbols or word.split(".")[0] in self.tops or \
            any(word == m or word.startswith(m + ".") for m in self.modules)

    def covers(self, name: str) -> bool:
        """A protected name is a test module or symbol, or lies in one."""
        return name in self.symbols or any(name == m or name.startswith(m + ".") for m in self.modules)


def _named(text: str) -> Iterable[str]:
    text = text.strip()
    if not text or any(c.isspace() for c in text):
        return
    for part in re.split(r"[:,;]", text):
        word = part.replace("/", ".").replace("\\", ".").strip(".")
        if word.endswith(".py"):
            word = word[:-3]
        if word and _WORD.fullmatch(word):
            yield word


def _strings(tree: ast.AST) -> Iterable[Tuple[ast.AST, str]]:
    docs = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body and \
                isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
            docs.add(id(node.body[0].value))
    for node in ast.walk(tree):
        if id(node) not in docs and isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            yield node, node.value if isinstance(node.value, str) else node.value.decode("latin-1")


def _absolute(node: ast.ImportFrom, module: str, package: bool) -> str:
    if not node.level:
        return node.module or ""
    parts = module.split(".") if module else []
    base = parts if package else parts[:-1]
    base = base[:len(base) - (node.level - 1)] if node.level > 1 else base
    return ".".join(base + ([node.module] if node.module else []))


# Outside modules a production file may import and keep test_roots: Context Cloud's reflection allowlist
# (contextcloud/walkrules.py OUTSIDE_MODULES, and `sys` for its listed names) less every module that reaches the file
# system by a path (contextcloud/contracts.py FILE_READERS). Anything else may read a file under the roots as data.
DATA_SAFE_MODULES = frozenset({
    "__future__", "abc", "argparse", "array", "atexit", "base64", "binascii", "bisect", "calendar", "cmath",
    "collections", "collections.abc", "contextlib", "copy", "csv", "dataclasses", "datetime", "decimal", "difflib",
    "enum", "errno", "fnmatch", "fractions", "functools", "getpass", "hashlib", "heapq", "hmac", "html", "html.parser",
    "itertools", "json", "keyword", "locale", "logging", "math", "numbers", "operator", "platform", "pprint", "queue",
    "random", "re", "reprlib", "secrets", "shlex", "signal", "stat", "statistics", "string", "struct", "sys",
    "textwrap", "threading", "time", "traceback", "typing", "unicodedata", "urllib.parse", "uuid", "warnings",
    "weakref", "zlib", "zoneinfo"})
# single names of those modules that reach the file system or the import path
DATA_UNSAFE_NAMES = ("logging.FileHandler", "logging.basicConfig", "logging.config", "logging.handlers", "sys.path")


def _data_witnesses(tree: ast.AST, is_project) -> List[str]:
    """Each name of the tree by which production code may read a file under the test roots as data: an import of
    outside code off `DATA_SAFE_MODULES`, a name of `DATA_UNSAFE_NAMES`, the builtin `open`, and reflection or code
    run from a string (`_dynamic`)."""
    out: List[str] = []
    unsafe = lambda d: any(d == n or d.startswith(n + ".") for n in DATA_UNSAFE_NAMES)
    safe = lambda d: any(d == m or d.startswith(m + ".") for m in DATA_SAFE_MODULES) and not unsafe(d)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out += [f"may read a file: imports {a.name}" for a in node.names if not is_project(a.name) and
                    not safe(a.name)]
        elif isinstance(node, ast.ImportFrom) and not node.level and not is_project(node.module or ""):
            for a in node.names:
                full = node.module or "" if a.name == "*" else f"{node.module}.{a.name}"
                if not safe(node.module or "") or unsafe(full) or full == "builtins.open":
                    out.append(f"may read a file: imports {full}")
        elif isinstance(node, ast.Name) and node.id == "open":
            out.append("may read a file: open")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and \
                unsafe(f"{node.value.id}.{node.attr}"):
            out.append(f"may read a file: {node.value.id}.{node.attr}")
    out += [f"may read a file: {w}" for w in _dynamic(tree)]
    return out


def test_roots_witnesses(tree: ast.AST, file: str, module: str, roots: TestRoots) -> List[str]:
    """What in a file outside the test roots breaks test_roots, as Context Cloud reads it: a route into a test
    module, and a name by which the file may read a file under the roots as data (`_data_witnesses`)."""
    out: List[str] = []
    is_package = file.endswith("__init__.py")
    package = module if is_package else module.rpartition(".")[0]
    for node in ast.walk(tree):
        imported: List[str] = []
        if isinstance(node, ast.Import):
            imported = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = _absolute(node, module, is_package)
            imported = [base] + [f"{base}.{a.name}" if base else a.name for a in node.names if a.name != "*"]
        for dotted in imported:
            runner = any(dotted == r or dotted.startswith(r + ".") for r in TEST_RUNNERS) and not \
                any(dotted == r or dotted.startswith(r + ".") for r in TEST_RUNNERS_NOT)
            bare = "." not in dotted and dotted in roots.lasts and dotted not in roots.production_modules
            if roots.names_test(dotted) or runner or bare:
                out.append(f"imports {dotted}")
    for node, value in _strings(tree):
        word = next((w for w in _named(value) if roots.names_test(w) or (
            is_package and "." not in w and f"{package}.{w}" in roots.modules)), None)
        if word:
            out.append(f"a text names {word}")
    tops = {m.split(".")[0] for m in roots.production_modules}
    out += _data_witnesses(tree, lambda d: d in roots.production_modules or d.split(".")[0] in tops)
    return out


def _computed_lookup(call: ast.Call) -> bool:
    func = call.func
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
    if name == "getattr":
        names = call.args[1:2]
    elif name in ("attrgetter", "methodcaller"):
        names = call.args[:1] if name == "methodcaller" else call.args
    else:
        return False
    return not names or any(not (isinstance(n, ast.Constant) and isinstance(n.value, str)) for n in names) or \
        any(isinstance(a, ast.Starred) for a in call.args)


def _dynamic(tree: ast.AST) -> List[str]:
    """Reflection or code run from a string in the text, as Context Cloud's `dynamic_code` reads it (an attribute
    `modules` of any name counts, since the index that resolves `sys` is not there for new text)."""
    out: List[str] = []
    called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in DYNAMIC_NAMES:
            out.append(f"reflection {node.id}")
        elif isinstance(node, ast.Attribute) and (node.attr in REFLECTIVE_ATTRIBUTES or node.attr == "modules" or (
                node.attr in DYNAMIC_NAMES and isinstance(node.value, ast.Name) and node.value.id == "builtins")):
            out.append(f"reflection {node.attr}")
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load) and id(node) not in called \
                and (node.id if isinstance(node, ast.Name) else node.attr) in LOOKUP_NAMES:
            out.append("a lookup function handed on")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in REFLECTIVE_TEXTS:
            out.append(f"a text names {node.value}")
        elif isinstance(node, ast.Call) and _computed_lookup(node):
            out.append("a computed lookup")
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if any(n == m or n.startswith(m + ".") for n in names for m in REFLECTIVE_MODULES + ("builtins",)):
                out.append("imports a reflective module")
            elif isinstance(node, ast.ImportFrom) and any(a.name in LOOKUP_NAMES | DYNAMIC_NAMES and a.asname and
                                                          a.asname != a.name for a in node.names):
                out.append("a lookup function under another name")
    return out


def _targets(node: ast.AST) -> Iterable[ast.AST]:
    if isinstance(node, ast.Assign):
        roots = list(node.targets)
    elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.For, ast.AsyncFor, ast.comprehension)):
        roots = [node.target]
    elif isinstance(node, ast.Delete):
        roots = list(node.targets)
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        roots = [i.optional_vars for i in node.items if i.optional_vars is not None]
    else:
        roots = []
    while roots:
        t = roots.pop()
        if isinstance(t, (ast.Tuple, ast.List)):
            roots.extend(t.elts)
        elif isinstance(t, ast.Starred):
            roots.append(t.value)
        else:
            yield t


def _body_bindings(body: List[ast.stmt]) -> Dict[str, List[Tuple[str, ast.AST]]]:
    out: Dict[str, List[Tuple[str, ast.AST]]] = {}
    stack: List[ast.AST] = list(body)
    while stack:
        node = stack.pop(0)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.setdefault(node.name, []).append(("def", node))
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if a.name != "*":
                    out.setdefault(a.asname or a.name.split(".")[0], []).append(("import", node))
            continue
        for t in _targets(node):
            if isinstance(t, ast.Name):
                out.setdefault(t.id, []).append(("assign", node))
        if isinstance(node, ast.ExceptHandler) and node.name:
            out.setdefault(node.name, []).append(("assign", node))
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case)):
                stack.append(child)
    return out


def _first_params(tree: ast.AST) -> Tuple[Set[int], Set[int]]:
    selfs: Set[int] = set()
    classes: Set[int] = set()
    for cls in ast.walk(tree):
        if not isinstance(cls, ast.ClassDef):
            continue
        for fn in cls.body:
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not fn.args.args:
                continue
            first = fn.args.args[0].arg
            decorators = {d.id if isinstance(d, ast.Name) else d.attr if isinstance(d, ast.Attribute) else ""
                          for d in fn.decorator_list}
            if "staticmethod" in decorators:
                continue
            is_class = "classmethod" in decorators or fn.name in _CLASS_FIRST
            rebound = any(isinstance(n, ast.Name) and n.id == first and isinstance(n.ctx, (ast.Store, ast.Del))
                          for n in ast.walk(fn))
            for node in ast.walk(fn):
                if isinstance(node, ast.Name) and node.id == first and isinstance(node.ctx, ast.Load):
                    (classes if is_class or rebound else selfs).add(id(node))
    return selfs, classes


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else "?")
    return ".".join(reversed(parts))


def no_rebinding_witnesses(tree: ast.AST) -> List[str]:
    """What in a file outside the test roots breaks no_rebinding, as Context Cloud reads it, less the rule about a
    store of a name the index does not record."""
    out = _dynamic(tree)
    selfs, cls_params = _first_params(tree)
    bound_names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            bound_names |= {a.asname or a.name.split(".")[0] for a in node.names if a.name != "*"}
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            bound_names.add(node.name)
    for body, where in [(tree.body, "module")] + [(c.body, "class") for c in ast.walk(tree)
                                                   if isinstance(c, ast.ClassDef)]:
        for bound, how in _body_bindings(body).items():
            kinds = [k for k, _ in how]
            if len(how) > 1 and ("def" in kinds or "import" in kinds):
                out.append(f"{bound} is bound more than once in a {where} body")
            if where == "class" and "import" in kinds:
                out.append("an import in a class body")
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            out.append("a global statement")
        elif isinstance(node, ast.NamedExpr):
            out.append("an assignment expression")
        elif isinstance(node, ast.Name) and node.id in ("setattr", "delattr"):
            out.append(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in ("__setattr__", "__delattr__", "setattr", "delattr"):
            out.append(node.attr)
        for target in _targets(node):
            if not isinstance(target, ast.Attribute):
                continue
            receiver = target.value
            root = receiver
            while isinstance(root, ast.Attribute):
                root = root.value
            if _DUNDER.fullmatch(target.attr):
                out.append(f"a store into the special attribute {target.attr}")
            elif isinstance(receiver, ast.Name) and id(receiver) in selfs:
                continue
            elif isinstance(root, ast.Name) and (root.id in bound_names or id(root) in cls_params) and \
                    not (receiver is not root and id(root) in selfs):
                out.append(f"a store into {_dotted(receiver)}.{target.attr}, a module or class")
            elif isinstance(receiver, ast.Call) or (isinstance(receiver, ast.Attribute) and
                                                    receiver.attr == "__class__"):
                out.append(f"a store into an attribute {target.attr} of a computed object")
    return out


def added(old: List[str], new: List[str]) -> List[str]:
    """The witnesses of `new` that `old` does not hold as often (an edit adds them)."""
    left = list(old)
    out = []
    for item in new:
        if item in left:
            left.remove(item)
        else:
            out.append(item)
    return out
