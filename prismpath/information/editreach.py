# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What an edit changes and what it adds, read from its own text, for the Context Cloud information point (contextcloud.py).

A change reaches a zone when it can alter what the zone's code does through calls (spec-policy-distribution.md, AF1).
The information point asks Context Cloud about names, and this module says which names and constructs an edit puts in question,
from the file's text before and after the edit and nothing else.

The reader is an allowlist. Every node of the code it reads, and every name there, must be of a kind `RULES` and
`NAME_KINDS` below give a rule for, and each rule says what the information point must ask before Context Cloud's general
reading can answer `no`. That reading is evidence, and never allows an edit on its own (contextcloud.py). A node of any
other kind is recorded in `unsupported` by its kind, and the information point reads `unknown` (`unsupported_construct`). So a
construct nobody thought of, or one a later Python adds, fails closed. The test suite walks every node class of the
`ast` module and checks each has a rule here or reads `unknown`.

The code read. Every line the edit adds, in the old text's functions and the new, counted as the parser counts lines
(at `\n`, `\r\n` and `\r` only, `split_lines`), and a text whose statements do not start where those lines say reads
`unknown` (`unparsable`). The unit of reading is the statement. An added line takes in the whole of the innermost
statement around it, or for a compound statement the whole of its header (a def's or class's from its first
decorator), so an argument on an unchanged line of a changed call is read. A line that binds a name in a
function (an import, an assignment, a `for` or `with` target, an exception name, a nested def or class, a parameter,
`global`), added or removed, makes the whole new body of the outermost function around it count, since every unchanged
line there may now mean something else. So does a change to a function's header (its name, parameters, annotations or
decorators). Within a function everything is read except the bodies of the functions nested in it, which are read as
functions of their own. That takes in the bodies of classes nested in it, annotations, defaults and decorators. A
compound statement counts by the parts of its header the edit adds (a `with` by its items, an `if` by its test). A
`match` counts whenever any line of it is added. Nothing the old text held is discounted.

What the module and its class bodies bind. A def or class at module or class level that the edit removes or renames, or
adds under a name the same body binds another way or more than once, or a builtin's or star import's name at module
level, is a change outside every function (`outside`), since every unchanged line that names it may now mean something
else. So is a changed decorator, default or annotation of such a def, or base or keyword of such a class, which runs at
import.

An unchanged tree. When the old and the new text parse to the same tree, compared by `ast.dump` with line and column
attributes left out, and both name the same source encoding, the edit reads nothing (`unchanged_tree`) and the information point
asks Context Cloud no question. That is no allow. The answer is Context Cloud's general reading, which PrismPath keeps
as evidence and never lets allow an edit (contextcloud.py, `general_none_not_trusted`): a program can read its own line
numbers (a frame, a traceback, `co_firstlineno`) and its own text (`open(__file__)`, `inspect`, a parse with type
comments), so whitespace, comments and line breaks can change what it does. Only an identical source reads `none`
(`contextcloud.identical_source`). A text that does not parse reads `unknown` as before.

The rules, by node kind (`RULES`), with what each asks and why.

  inert       Contexts, operator tokens, constants, `pass`, `break`, `continue`, `return`, an expression statement,
              an assignment statement, `yield`, a slice, a keyword argument, `try`, an `except` clause, the argument
              list, an alias. These run no code of their own. What runs is a child, read by the child's own rule. An
              `except` matches by the class's own type chain, which runs no Python code. `yield` and `return` change
              what the function gives its caller, and every changed function is asked whether the protected code
              calls it. A store, a `del` and a rebinding may drop the last reference to a value, which runs its
              `__del__`, so each is counted (`drops`) and every `__del__` of the index is asked.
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
              cases and patterns, a nested class definition, and `**`. Each may run a function of a value no name says
              without naming it, so every implicitly run function of the index (`IMPLICIT_RUN`) is asked. `raise`
              builds a class it is handed, so it asks `__init__` and `__new__` too.
  import      An import in a function binds names, which makes the whole function count, and each name it spells is a
              reference. An import of project code may run that module's top level code for the first time, which
              no question covers, so it reads `unknown` (`module_import`).
  nested def  A def binds its name, its decorators are calls of the function they are handed, its defaults and
              annotations run now, and its body is read as a function of its own.
  lambda      Read with the function around it. A lambda handed on is a function value.
  display     A list or tuple builds a value and runs nothing, except as an unpacking target, where it iterates
              (a construct).

The names (`NAME_KINDS`), resolved through the scopes as Python does (`_Walk`). A comprehension's targets, a lambda's
parameters and a class body's names belong to scopes of their own inside the function, and a name read there is looked
up in them first. A class body's names are not seen from the scopes nested in it. A name read in a class body that the
class body binds may be the class's or the module's, and one read in a scope that declares `global` or `nonlocal`
inside the function has no rule. Both read `unknown`.

  local       A parameter or local of the function or of a function around it, bound by anything but a single import.
              A value no name says. A call of it reads `unknown` (`value_calls`). Read otherwise, it is data, which is
              outside the reading (AF1).
  nested      A function or class nested in a function around it. Asked by its name.
  imported    A name bound once, by an import, in a function or at module level. Spelled in full as the import spells
              it, and asked by that name when the module it names binds it once, by a def or class, and nothing else
              may rebind it (the information point's `_not_single`). Otherwise it is a value, and a call of it a value call.
  defined     A name bound once at module level by a def or class. Spelled in full and asked by that name, under the
              same check.
  module value  A name the module binds any other way (an assignment, two or more bindings, a binding under `if`,
              `try`, `with` or a loop, a `global` store anywhere, any binding in a module with a star import or one
              that may bind names through its own table, `rebinds_itself`). A value no name says. A call of it is a
              value call, and handed on it may hold a function (`escapes`).
  builtin     A builtin the module does not bind, in a module with no star import. Outside code. A builtin of
              `PURE_BUILTINS` handed a value may run that value's implicitly run functions (`handed_calls`). Any other
              builtin called, given an argument or not, may run anything (`arg_calls`). A builtin that reaches code by a computed name
              (`getattr`, `exec` and the rest of `DYNAMIC`), called or handed on, is a computed call.

Any other name (one a star import may bind, or one no binding explains) reads `unknown` (`unsupported`).

What is called. A local value, a module value, the result of a call or a subscript are value calls. An imported or
defined name, or an attribute of one, is asked by its full name, and is a computed call when any part of that name is
in `DYNAMIC`. An attribute of anything else is asked by its last name, its receiver is handed to it, and it may be
outside code (`handed_calls`). Outside code may run any method of what it is handed or of a value global state holds,
or look a function up by a name in a text, so a call of outside code, given an argument or not, is read as answered only when the
code is pure (`pure`, a builtin of `PURE_BUILTINS`, a method of a builtin type other than one that looks an attribute up
by a name, or a module of `PURE_MODULES` less `NOT_PURE`), and then it runs only implicitly run functions. A method of a value whose name no
function of the index has and that is not a method of a builtin type may be a function a value holds under a field no
store names. A call on `self` (`own_calls`) is project code when its class or a base of it the index holds defines the
method. A decorator is a call of the function or class it decorates, and a class's bases and keywords are read as calls
of the class they build.

What is handed on (`escapes`). A name or attribute in a position whose value outlives the expression (an argument, a
default, a returned or yielded value, the value of an assignment, a stored key, and the items of a display or
comprehension in such a position). Outside code or a call through a value may run it later.

  changed       every function a changed line falls in, in the old text or the new, and every function around it, by
                its dotted name as Context Cloud's index spells it (no `<locals>`)
  added         the functions of `changed` the old text does not have
  implicit      the functions of `changed` that code can run without a call the call graph sees, a special method other
                than `__init__`, a method of a protocol name, a generator or coroutine, and a function with a
                decorator other than `staticmethod` and `classmethod`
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
  texts         each string or bytes constant read
  drops         how many stores, deletes and rebindings were read
  own_calls     each call on `self` or `cls` as (its class, name)
  arg_calls     each call, given an argument or not, as in `handed_calls` (outside code that is not pure may run a
                method of a value global state holds, or look a function up by a name in a text, with nothing handed)
  unsupported   each node or name kind with no rule
  unchanged_tree  the two texts are the same tree, and nothing else is read

Nothing here asks Context Cloud. A text that does not parse raises SyntaxError (the information point reads `unknown`). This module
imports no other prismpath package.
"""
from __future__ import annotations

import ast
import builtins
import difflib
import re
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
# The plain method names the language or outside code calls by protocol on what it is handed: `dict(m)`, `**m` and
# `dict.update` call `keys`, the mapping protocol and `json` call `items`, a metaclass's `mro` runs when a class is made,
# `yield from` calls `send`, `throw` and `close`, `print` calls `write` and `flush`, and a mapping pattern of `match`
# calls `get`. Every method of these names is implicitly run, as every special method is (`IMPLICIT_RUN`).
IMPLICIT_NAMES = ("keys", "items", "get", "mro", "send", "throw", "close", "write", "flush")
# What a construct or a call may run without naming it, by kind, each with why. The information point holds every function of these
# kinds of the index as implicitly run (contextcloud.py `_implicit_set`), and a test runs each construct on recording
# objects and checks every method it looks up is one of them.
IMPLICIT_RUN = {
    "special method": "an operator, comparison, format, truth test, hash, iteration, with, descriptor, constructor, "
                      "raise of a class, the drop of a last reference (`__del__`) and a metaclass run one",
    "protocol name": "a method named in IMPLICIT_NAMES, called by name by the language or by outside code",
    "generator": "a generator function or coroutine, whose body runs when what it returned is iterated or awaited",
    "bound special": "a function a class binds under a special name by assignment (`__iter__ = each`)",
    "decorated": "a decorated function other than a static or class method, and its decorator",
    "outside based": "a method of a class with a base outside the index that is not a builtin type, which the outside "
                     "base's own methods may call by name",
}
# The methods of the builtin types a value no name says most often is. A call of one of these on such a value is outside
# code that runs only implicitly run functions of what it is handed.
BUILTIN_METHODS = frozenset(n for t in (str, bytes, bytearray, list, dict, set, frozenset, tuple, int, float, complex)
                            for n in dir(t))
# Outside code known to run, of what it is handed, only implicitly run functions and the functions handed to it as
# values (which the information point reads as handed on). A builtin of PURE_BUILTINS, a method of a builtin type, or a function or
# class of a module of PURE_MODULES, each pure Python or C over values with no registry it looks a name up in. Any other
# outside call, given an argument or not (a text may name code, as `timeit.timeit` and `pickle.loads` read it, and
# `input` reads `sys.stdin`), may run anything.
PURE_BUILTINS = frozenset({
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes", "callable", "chr", "classmethod", "complex",
    "dict", "divmod", "enumerate", "filter", "float", "format", "frozenset", "hasattr", "hash", "hex", "id", "int",
    "isinstance", "issubclass", "iter", "len", "list", "map", "max", "memoryview", "min", "next", "object", "oct",
    "open", "ord", "pow", "print", "property", "range", "repr", "reversed", "round", "set", "slice", "sorted",
    "staticmethod", "str", "sum", "super", "tuple", "type", "zip", "aiter", "anext",
})
# The same list as Context Cloud's (contextcloud/implicit.py), whose tests run every name of it against probe objects
# whose plain methods record a call, on the running Python. A name is pure only as a public function or class of a
# listed module (or a public method of such a class), not a submodule or a private name, and not in `NOT_PURE`.
# prismpath/tests/test_zone_reach_rules.py keeps these lists equal to a recorded copy of Context Cloud's.
PURE_MODULES = ("math", "cmath", "re", "string", "os.path", "posixpath", "ntpath", "json", "time", "datetime", "random",
                "itertools", "functools", "collections", "hashlib", "hmac.compare_digest", "base64", "binascii",
                "struct", "bisect", "heapq", "decimal", "uuid", "shlex.quote", "shlex.join", "fnmatch", "glob",
                "keyword", "unicodedata", "zlib", "array", "dataclasses", "enum.auto", "typing.cast", "operator.add",
                "operator.sub", "operator.mul", "operator.eq", "operator.lt", "operator.itemgetter")
NOT_PURE = ("json.load", "json.detect_encoding", "json.JSONDecodeError", "json.JSONDecoder", "json.JSONEncoder",
            "array.array.fromfile", "base64.encode", "base64.decode", "hashlib.file_digest", "string.capwords",
            "string.Formatter", "string.Template", "re.Scanner", "random.Random", "random.SystemRandom",
            "bisect.insort", "bisect.insort_left", "bisect.insort_right", "functools.singledispatch",
            "functools.singledispatchmethod", "functools.update_wrapper", "functools.wraps", "dataclasses.asdict",
            "dataclasses.astuple", "dataclasses.fields", "dataclasses.replace", "collections.ChainMap",
            "collections.Counter", "collections.UserDict", "collections.UserList", "collections.UserString",
            "uuid.UUID")
# the builtin types whose methods are pure, each held by Context Cloud's probes on a sample value
BUILTIN_SAMPLES = ("str", "bytes", "bytearray", "list", "dict", "set", "frozenset", "tuple", "int", "float", "complex",
                   "bool", "object", "range", "slice", "memoryview")
# a pure call that gives this parameter, or may through `**`, builds the class it names and calls a plain method of it
CLASS_PARAMETERS = {"json.dumps": "cls", "json.dump": "cls", "json.loads": "cls"}
# the methods of the builtin types that look an attribute up by a name they are handed
LOOKUP_METHODS = frozenset({"__getattribute__", "__getattr__"})
MODULE_ENTRIES = frozenset({"os.path"})
_PUBLIC: Dict[str, frozenset] = {}


def public_callables(module: str) -> frozenset:
    """The public functions and classes of an outside module on the running Python (not its submodules), cached."""
    if module not in _PUBLIC:
        import importlib
        import inspect
        try:
            mod = importlib.import_module(module)
            _PUBLIC[module] = frozenset(n for n in dir(mod) if not n.startswith("_") and callable(getattr(mod, n))
                                        and not inspect.ismodule(getattr(mod, n)))
        except Exception:   # noqa: BLE001 - a module this Python lacks names nothing pure
            _PUBLIC[module] = frozenset()
    return _PUBLIC[module]


def pure(full: str) -> bool:
    """Outside code of the full name `full` runs only implicitly run functions and the functions it is handed."""
    if full.startswith("builtins."):
        rest = full[len("builtins."):].split(".")
        if len(rest) == 2:
            return rest[0] in BUILTIN_SAMPLES and rest[1] not in LOOKUP_METHODS
        return len(rest) == 1 and rest[0] in PURE_BUILTINS
    if any(full == m or full.startswith(m + ".") for m in NOT_PURE):
        return False
    for m in PURE_MODULES:
        if full == m or full.startswith(m + "."):
            name = m.rpartition(".")[2] if "." in m and m not in MODULE_ENTRIES else ""
            rest = full[len(m) + 1:].split(".") if full != m else []
            if name:                    # a single function of a module
                return not rest
            if not rest or len(rest) > 2 or any(p.startswith("_") for p in rest):
                return False
            return rest[0] in public_callables(m)
    return False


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
# node kind -> rule (see the module docstring for each rule and why); a kind not here reads `unknown`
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
    drops: int = 0                                    # stores, deletes and rebindings read, which may drop a value
    own_calls: Counter = field(default_factory=Counter)      # (the class of `self`, method name) for a call on `self`
    arg_calls: Counter = field(default_factory=Counter)      # (receiver, name) as `handed_calls`, every call
    unchanged_tree: bool = False                      # the two texts parse to the same tree, so nothing is read


_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def split_lines(text: str) -> List[str]:
    """The lines of a text as the parser counts them, at `\n`, `\r\n` and `\r` only (`str.splitlines` also splits at
    a form feed, a vertical tab, U+001C to U+001E, U+0085, U+2028 and U+2029, which would shift every line below)."""
    return _LINE_BREAK.split(text)


def check_lines(tree: ast.AST, lines: List[str]) -> None:
    """Raise ValueError when the tree's line numbers do not fall on the lines `split_lines` gives: a statement must start
    on its line at its column, and no node may end past the last line."""
    for node in ast.walk(tree):
        end = getattr(node, "end_lineno", None)
        if end is not None and end > len(lines):
            raise ValueError("a node ends past the last line")
        if isinstance(node, ast.stmt):
            text = lines[node.lineno - 1].encode("utf-8")
            if not text[node.col_offset:node.col_offset + 1].strip():
                raise ValueError("a statement does not start where its line says")


def changed_lines(old: str, new: str) -> Tuple[Set[int], Set[int]]:
    """(lines of the old text that change, lines of the new text that are added), 1-based."""
    a, b = split_lines(old), split_lines(new)
    old_lines, new_lines = set(), set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag != "equal":
            old_lines.update(range(i1 + 1, i2 + 1))
            new_lines.update(range(j1 + 1, j2 + 1))
    return old_lines, new_lines


class _Function:
    def __init__(self, node: ast.AST, name: str, start: int, cls: str = ""):
        self.node, self.name, self.start, self.end, self.cls = node, name, start, node.end_lineno, cls


def _functions(tree: ast.AST, module: str) -> List[_Function]:
    """Every function of the tree, by its dotted name as the index spells it; its first line is its first decorator's."""
    found: List[_Function] = []

    def walk(node: ast.AST, names: List[str], cls: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, DEFS):
                inner = names + [child.name]
                if not isinstance(child, ast.ClassDef):
                    start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                    found.append(_Function(child, ".".join([module] + inner), start, cls))
                walk(child, inner, ".".join([module] + inner) if isinstance(child, ast.ClassDef) else "")
            else:
                walk(child, names, cls)

    walk(tree, [], "")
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
    """Code may run the function without a call the call graph sees: a special method other than `__init__`, a method
    of a protocol name, a generator or coroutine, or a decorated function."""
    node = function.node
    if special(function.name) or function.name.rsplit(".", 1)[-1] in IMPLICIT_NAMES:
        return True
    if isinstance(node, ast.AsyncFunctionDef) or _own_yields(node):
        return True
    return any(_decorator_name(d) not in PLAIN_DECORATORS for d in node.decorator_list)


def _own_yields(fn: ast.AST) -> bool:
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(node))
    return False


def _span(node: ast.AST) -> range:
    """The lines of a node, a def's or class's from its first decorator."""
    start = getattr(node, "lineno", None)
    if start is None:
        return range(0)
    if isinstance(node, DEFS):
        start = min([start] + [d.lineno for d in node.decorator_list])
    return range(start, (getattr(node, "end_lineno", None) or start) + 1)


def _statement_region(tree: ast.AST, lines: Set[int]) -> Set[int]:
    """The unit of reading is the statement. For each line, the whole of the innermost statement around it (an `except`
    clause counts as one), or for a compound statement the whole of its header (a def's or class's from its first
    decorator), when the line falls there. A line in a compound statement's body that no statement of the body holds
    (a comment, `else:`) adds nothing."""
    spans: List[Tuple[int, int, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.stmt, ast.ExceptHandler)):
            continue
        span = _span(node)
        start, end = span.start, span.stop - 1
        body = getattr(node, "body", None)
        if isinstance(node, ast.Match) and node.cases:
            header = node.cases[0].pattern.lineno - 1
        elif isinstance(body, list) and body and isinstance(body[0], ast.stmt):
            header = body[0].lineno - 1
        else:
            header = end
        spans.append((start, end, max(header, start)))
    out: Set[int] = set()
    for line in lines:
        around = [s for s in spans if s[0] <= line <= s[1]]
        if not around:
            continue
        start, end, header = max(around, key=lambda s: (s[0], -s[1]))
        if line <= header:
            out.update(range(start, header + 1))
    return out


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


_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)


class _Inner:
    """A scope inside the function being read, as the compiler makes one: a class body, a lambda or a comprehension.
    `names` are the names it binds; `declares` says it holds `global` or `nonlocal`, which no rule here reads."""

    def __init__(self, kind: str):
        self.kind, self.names, self.declares = kind, set(), False


class _Walk:
    """The nodes of a function's code, everything but the bodies of the functions nested in it (which are read as
    functions of their own), each with the scopes inside the function it sits in, innermost first, as Python decides
    them. A nested def's decorators, defaults and annotations, a lambda's defaults, a comprehension's first iterable and
    a class's decorators, bases and keywords are in the scope around them. A lambda's parameters, a comprehension's
    targets, conditions, later iterables and elements, and a class body are in a scope of their own. `own` is what the
    function's own scope binds, {name: [what binds it]}, each `import:<full name>`, `def`, or `value`."""

    def __init__(self, fn: ast.AST, package: List[str]):
        self.nodes: List[ast.AST] = []
        self.where: Dict[int, Tuple[_Inner, ...]] = {}
        self.own: Dict[str, List[str]] = {}
        self.own_stores: Set[int] = set()        # the Name stores that bind in the function's own scope
        self.globals: Set[str] = set()
        self.nonlocals: Set[str] = set()
        self.package = package
        for arg in _all_args(fn.args):
            self.own.setdefault(arg.arg, []).append("value")
        for child in ast.iter_child_nodes(fn):
            if child is fn.args or child in fn.decorator_list or child is fn.returns:
                continue                        # the function's own header is the scope around it
            self._visit(child, ())

    def _bind(self, chain: Tuple[_Inner, ...], name: str, what: str, node: Optional[ast.AST] = None,
              walrus: bool = False) -> None:
        if walrus:                               # a walrus binds in the nearest scope that is not a comprehension
            chain = tuple(s for s in chain if s.kind != "comprehension")
        if chain:
            chain[0].names.add(name)
            return
        self.own.setdefault(name, []).append(what)
        if node is not None:
            self.own_stores.add(id(node))

    def _visit(self, node: ast.AST, chain: Tuple[_Inner, ...]) -> None:
        self.nodes.append(node)
        self.where[id(node)] = chain
        if isinstance(node, FUNCTIONS):
            self._bind(chain, node.name, "def")
            parts: List[ast.AST] = list(node.decorator_list) + list(node.args.defaults) + \
                [d for d in node.args.kw_defaults if d is not None] + \
                [a.annotation for a in _all_args(node.args) if a.annotation is not None] + \
                ([node.returns] if node.returns is not None else [])
            for part in parts:
                self._visit(part, chain)
            return
        if isinstance(node, ast.Lambda):
            inner = _Inner("lambda")
            for part in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                self._visit(part, chain)
            for arg in _all_args(node.args):
                inner.names.add(arg.arg)
                self._visit(arg, (inner,) + chain)
            self._visit(node.body, (inner,) + chain)
            return
        if isinstance(node, _COMPREHENSIONS):
            inner = _Inner("comprehension")
            here = (inner,) + chain
            self._visit(node.generators[0].iter, chain)
            for i, gen in enumerate(node.generators):
                self.nodes.append(gen)
                self.where[id(gen)] = here
                self._visit(gen.target, here)
                if i:
                    self._visit(gen.iter, here)
                for cond in gen.ifs:
                    self._visit(cond, here)
            for part in ((node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)):
                self._visit(part, here)
            return
        if isinstance(node, ast.ClassDef):
            self._bind(chain, node.name, "def")
            for part in list(node.decorator_list) + list(node.bases) + list(node.keywords):
                self._visit(part, chain)
            inner = _Inner("class")
            for stmt in node.body:
                self._visit(stmt, (inner,) + chain)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            self._bind(chain, node.id, "value", node)
        elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            self._bind(chain, node.target.id, "value", node.target, walrus=True)
            if not any(s.kind != "comprehension" for s in chain):
                self.own_stores.add(id(node.target))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for name, full in _import_names(node, self.package):
                self._bind(chain, name, "import:" + full)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            self._bind(chain, node.name, "value")
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            self._bind(chain, node.name, "value")
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self._bind(chain, node.rest, "value")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            if chain:
                chain[0].declares = True
            elif isinstance(node, ast.Global):
                self.globals.update(node.names)
            else:
                self.nonlocals.update(node.names)
        if isinstance(node, ast.NamedExpr):
            self._visit(node.value, chain)
            self.nodes.append(node.target)
            self.where[id(node.target)] = chain
            return
        for child in ast.iter_child_nodes(node):
            self._visit(child, chain)


def _all_args(args: ast.arguments) -> List[ast.arg]:
    return list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs) + \
        [a for a in (args.vararg, args.kwarg) if a is not None]


class _Scope:
    """What a function's own scope binds, as `_Walk.own`, and the names it declares `global` or `nonlocal`."""

    def __init__(self, walk: _Walk):
        self.bindings, self.globals, self.nonlocals = walk.own, walk.globals, walk.nonlocals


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
        self.dynamic = rebinds_itself(tree)
        if self.dynamic:                # the module's own table may bind any name: as a star import does
            self.star = True


def rebinds_itself(tree: ast.AST) -> bool:
    """The module may bind names through its own table: it calls `globals`, `vars`, `locals`, `exec`, `eval` or
    `__import__`, reads `sys.modules` or `__dict__`, or calls `setattr` on anything but a function's first parameter."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in ("globals", "vars", "locals", "exec", "eval", "__import__"):
                return True
            if node.func.id in ("setattr", "delattr"):
                first = node.args[0] if node.args else None
                if not (isinstance(first, ast.Name) and first.id in ("self", "cls")):
                    return True
        elif isinstance(node, ast.Attribute) and node.attr in ("modules", "__dict__") and \
                (node.attr == "__dict__" or _dotted(node.value) == "sys"):
            return True
    return False


def module_bindings(tree: ast.Module, module: str, package: bool = False) -> "_Module":
    """What a module's tree binds at its top level (`_Module`), for the point to check a name another module defines."""
    parts = module.split(".")
    return _Module(tree, module, parts if package else parts[:-1])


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
        self.walks: Dict[int, _Walk] = {}
        self.where: Dict[int, Tuple[_Inner, ...]] = {}
        self.future_annotations = any(isinstance(s, ast.ImportFrom) and s.module == "__future__"
                                      and any(a.name == "annotations" for a in s.names) for s in tree.body)

    def _walk(self, function: _Function) -> _Walk:
        key = id(function.node)
        if key not in self.walks:
            self.walks[key] = _Walk(function.node, self.package)
        return self.walks[key]

    def _scope(self, function: _Function) -> _Scope:
        key = id(function.node)
        if key not in self.scopes:
            self.scopes[key] = _Scope(self._walk(function))
        return self.scopes[key]

    def read(self, function: _Function, region: Set[int]) -> None:
        node = function.node
        args = node.args.posonlyargs + node.args.args
        self.own = {args[0].arg} if args and args[0].arg in ("self", "cls") else set()
        self.cls = function.cls
        self.chain = [f for f in self.functions if f.start <= function.start and f.end >= function.end]
        self.chain.sort(key=lambda f: f.start, reverse=True)         # innermost first: this function, then around it
        walk = self._walk(function)
        self.where, self.own_stores = walk.where, walk.own_stores
        nodes = list(walk.nodes)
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
    def resolve(self, name: str, node: Optional[ast.AST] = None) -> Tuple[str, str]:
        """(kind, full name) of a name read at `node` in the function being read: a kind of `NAME_KINDS`, or `star`,
        `unbound`, `class body` or `declared`, which have no rule. The scopes inside the function come first, as
        Python looks them up. A class body's names are not seen from the scopes nested in it, and one read in the class
        body itself has no rule, since it may be the class's or the module's."""
        for i, inner in enumerate(self.where.get(id(node), ()) if node is not None else ()):
            if inner.declares:
                return "declared", name
            if name in inner.names:
                if inner.kind == "class":
                    if i == 0:
                        return "class body", name
                    continue
                return "local", name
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
            kind, full = self.resolve(node.id, node)
            return full if kind in ("imported", "defined", "builtin") else None
        if isinstance(node, ast.Attribute):
            base = self._full(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def _receiver(self, value: ast.AST) -> str:
        if isinstance(value, ast.Name) and value.id in self.own and self.resolve(value.id, value)[0] == "local" \
                and not any(value.id in inner.names for inner in self.where.get(id(value), ())):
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
                if child.value:                                      # CPython 3.12 before 3.12.4 puts an empty text in an f string's format spec
                    r.texts.append(child.value)
            elif isinstance(child, ast.Constant) and isinstance(child.value, bytes):
                if child.value:
                    r.texts.append(child.value.decode("latin-1"))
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
            if isinstance(child, ast.MatchClass):
                for name in child.kwd_attrs:            # `case object(loud=fn)` reads `loud` and binds it, handed on
                    r.attribute_access[name] += 1
                    r.references[("attr", name)] += 1
                    r.escapes["." + name] += 1
            if isinstance(child, (ast.Subscript, ast.Delete)):
                self._subscript_store(child)
                if isinstance(child, ast.Delete) or isinstance(child.ctx, (ast.Store, ast.Del)):
                    r.drops += 1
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
            for alias in child.names:            # `from shapes import __dict__` hands out a namespace
                if any(dunder(part) and part not in PLAIN_DUNDERS for part in alias.name.split(".")):
                    r.dynamic.append(alias.name)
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
        kind, full = self.resolve(node.id, node)
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            r.drops += 1
            if id(node) in self.own_stores and self._declared(node.id):
                r.module_stores.append(node.id)
            return
        if kind in ("star", "unbound", "class body", "declared"):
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
        r.drops += 1
        text = _dotted(node.value)
        if dunder(node.attr) or any(part in STATE_TABLES for part in text.split(".")):
            r.computed_stores.append(f"{text}.{node.attr}")
            return
        receiver = self._receiver(node.value)
        if receiver not in ("own", "value"):
            r.module_stores.append(f"{receiver}.{node.attr}")

    @staticmethod
    def _given_class(full: str, keywords: Set[Optional[str]]) -> str:
        """`full`, marked so that no name is pure when the call gives the class parameter of `CLASS_PARAMETERS` or
        may through `**` (`json.dumps(o, cls=enc)` builds `enc` and calls its `encode`)."""
        if full in CLASS_PARAMETERS and (CLASS_PARAMETERS[full] in keywords or None in keywords):
            return full + "#" + CLASS_PARAMETERS[full]
        return full

    def _call(self, node: ast.Call) -> None:
        handed = any(not isinstance(a, ast.Constant) for a in node.args) or \
            any(not isinstance(k.value, ast.Constant) for k in node.keywords)
        self._callee(node.func, handed, bool(node.args or node.keywords),
                     {k.arg for k in node.keywords} & (set(CLASS_PARAMETERS.values()) | {None}))

    def _callee(self, func: ast.AST, handed: bool, given: bool = True, keywords: Set[Optional[str]] = frozenset()
                ) -> None:
        """A call of `func` (a call's target, a decorator, a class's base or keyword), handed values when `handed`."""
        r = self.r
        if isinstance(func, ast.Name):
            kind, full = self.resolve(func.id, func)
            if kind in ("star", "unbound", "class body", "declared"):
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
                r.arg_calls[("name", self._given_class(full, keywords))] += 1
            else:
                r.references[("call_name", full)] += 1
                if handed:
                    r.handed_calls[("name", full)] += 1
                r.arg_calls[("name", self._given_class(full, keywords))] += 1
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
            r.arg_calls[(receiver, self._given_class(f"{receiver}.{func.attr}", keywords).rsplit(".", 1)[-1])] += 1
            if receiver == "own" and self.cls:
                r.own_calls[(self.cls, func.attr)] += 1
        else:
            r.value_calls.append(type(func).__name__)


def level_bindings(tree: ast.AST, package: List[str]) -> Tuple[Counter, Set[Tuple[str, str]], Set[int]]:
    """What the module and its class bodies bind, outside every function: (each def or class as (the dotted path of the
    class body or `` for the module, name) with how many times, every other binding the same way, and the lines of every
    def's decorators, defaults and annotations and every class's decorators, bases and keywords, which run there)."""
    defs: Counter = Counter()
    others: Set[Tuple[str, str]] = set()
    header: Set[int] = set()

    def visit(node: ast.AST, path: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, DEFS):
                defs[(path, child.name)] += 1
                parts: List[ast.AST] = list(child.decorator_list)
                if isinstance(child, ast.ClassDef):
                    parts += list(child.bases) + [k.value for k in child.keywords]
                    visit(child, f"{path}.{child.name}" if path else child.name)
                else:
                    parts += list(child.args.defaults) + [d for d in child.args.kw_defaults if d is not None] + \
                        [a.annotation for a in _all_args(child.args) if a.annotation is not None] + \
                        ([child.returns] if child.returns is not None else [])
                for part in parts:
                    header.update(_span(part))
                continue
            if isinstance(child, (ast.Lambda,) + _COMPREHENSIONS):
                continue
            if _binds(child) and not isinstance(child, (ast.Global, ast.Nonlocal, ast.arg)):
                for name in _bound_names(child, package):
                    others.add((path, name))
            visit(child, path)

    visit(tree, "")
    return defs, others, header


# A comment on the first or second line that names the source encoding (PEP 263) decides how the bytes of every
# constant are read at import, so a change to it is a change even though the tree read from the text is the same.
_CODING = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")


def _coding(lines: List[str]) -> Optional[str]:
    for line in lines[:2]:
        found = _CODING.match(line)
        if found:
            return found.group(1)
    return None


def same_tree(old_tree: ast.AST, new_tree: ast.AST, old_lines: List[str], new_lines: List[str]) -> bool:
    """Whether two parsed texts are the same code: the same tree in every node, field and constant, compared without
    line and column attributes, under the same source encoding (see the module docstring, an unchanged tree)."""
    return _coding(old_lines) == _coding(new_lines) and \
        ast.dump(old_tree, include_attributes=False) == ast.dump(new_tree, include_attributes=False)


def read_edit(old: str, new: str, module: str, package: bool = False) -> EditReading:
    """What the edit from `old` to `new` changes and adds, in the module `module` (see the module docstring). `package`
    says the file is a package's `__init__.py`, which relative imports are read from. Raises ValueError when a text's
    line numbers cannot be matched to the parser's."""
    old_tree, new_tree = ast.parse(old), ast.parse(new)
    old_text, new_text = split_lines(old), split_lines(new)
    check_lines(old_tree, old_text)
    check_lines(new_tree, new_text)
    if same_tree(old_tree, new_tree, old_text, new_text):
        return EditReading(unchanged_tree=True)
    old_lines, new_lines = changed_lines(old, new)
    reading = EditReading()
    old_functions, new_functions = _functions(old_tree, module), _functions(new_tree, module)
    old_names = {f.name for f in old_functions}
    for functions, lines, text in ((old_functions, old_lines, old_text), (new_functions, new_lines, new_text)):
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
    # A def or class the module or a class body binds, removed or renamed, or added where the name is bound another
    # way, more than once, or is a builtin's: every unchanged line that names it may now mean something else. So is a
    # changed decorator, default or annotation of such a def, which runs at import.
    parts = module.split(".")
    package_parts = parts if package else parts[:-1]
    old_defs, old_others, old_header = level_bindings(old_tree, package_parts)
    new_defs, new_others, new_header = level_bindings(new_tree, package_parts)
    star = any(isinstance(s, ast.ImportFrom) and any(a.name == "*" for a in s.names) for s in new_tree.body)
    for key in set(old_defs) | set(new_defs):
        if new_defs[key] < old_defs[key]:
            reading.outside = True
        elif new_defs[key] > old_defs[key] and (new_defs[key] > 1 or key in old_others or key in new_others
                                                or (not key[0] and (key[1] in BUILTIN_NAMES or star))):
            reading.outside = True
    if old_header & old_lines or new_header & new_lines:
        reading.outside = True
    # The code read: the added lines, each widened to its whole statement, and every line of the outermost function
    # around a binding the edit adds or removes, or around a function whose header (decorators, name, parameters,
    # annotations) the edit changes.
    region: Set[int] = set(new_lines) | _statement_region(new_tree, new_lines)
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
        header_end = max(function.node.body[0].lineno, function.node.lineno + 1)
        if any(line in new_lines for line in range(function.start, header_end)):
            whole(_around(new_functions, function.start))
    for function in old_functions:
        header_end = max(function.node.body[0].lineno, function.node.lineno + 1)
        if any(line in old_lines for line in range(function.start, header_end)) and function.name in by_name:
            whole(_around(new_functions, by_name[function.name].start))
    reader = _Reader(reading, new_tree, new_functions, module, package_parts)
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
