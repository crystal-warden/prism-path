# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The edit reader is an allowlist (information/editreach.py): an edit reads `none` only where every node and name it
reads has a stated rule. Every edit of the zone reach recheck's fixtures that calls protected code or changes what it
does reads `protected` or `unknown` here, and every node class of the interpreter's `ast` module either has a rule or
reads `unknown`.

Each fixture case runs the Claude Code hook's own function (`claude_code.evaluate`) under `agent_default` with the
agent kind's Context Cloud information point over the stand-in `contextcloud` of prismpath/tests/test_zones.py. The index rows are
read from the fixture's own text here (functions, methods, classes, variables, decorators, bases and stored
attributes), and the stand-in answers `certain` forward for a function whose body calls protected `verify`, as Context
Cloud does, and `no` for the rest. The recheck's reverse fixture (special methods and aliases in the protected code's
own reach) is Context Cloud's, tested in context-cloud tests/test_reaches_special.py."""
import ast
import builtins
import hashlib
import json
import os
import sys
import warnings

import pytest

from prismpath.agent import claude_code
from prismpath.agent.policy import Policy, starter_path
from prismpath.information import editreach
from prismpath.tests.test_zones import HOOK_INPUT, World, belief, home, image  # noqa: F401 - fixtures


@pytest.fixture()
def world(tmp_path, monkeypatch, home, image):
    return World(tmp_path, monkeypatch, home, image)


@pytest.fixture(scope="module")
def default():
    return Policy.load(starter_path("default"))


def _rows(module, tree):
    """(symbols as (name, kind), edges as (kind, subject, name, target)) of one file, in the shape Context Cloud writes."""
    imports = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                full = f"{stmt.module}.{alias.name}" if isinstance(stmt, ast.ImportFrom) else alias.name
                imports[alias.asname or alias.name] = full
    symbols, edges = [], []

    def place(name):
        return imports.get(name, f"{module}.{name}")

    def walk(node, prefix, in_class):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}.{child.name}"
                symbols.append((name, "method" if in_class else "function"))
                for deco in child.decorator_list:
                    last = editreach._decorator_name(deco)
                    target = "builtins." + last if last in ("property", "staticmethod", "classmethod") else place(last)
                    edges.append(("decorated_by", name, last, target))
                for inner in ast.walk(child):
                    if isinstance(inner, ast.Attribute) and isinstance(inner.ctx, ast.Store):
                        edges.append(("writes_attribute", name, inner.attr, None))
                walk(child, name, False)
            elif isinstance(child, ast.ClassDef):
                name = f"{prefix}.{child.name}"
                symbols.append((name, "class"))
                for base in child.bases:
                    if isinstance(base, ast.Name):
                        target = "builtins." + base.id if base.id not in imports and isinstance(
                            getattr(builtins, base.id, None), type) else place(base.id)
                        edges.append(("inherits", name, base.id, target))
                    elif isinstance(base, ast.Attribute):            # a base of another module, as the import spells it
                        head = editreach._dotted(base)
                        first = head.split(".")[0]
                        edges.append(("inherits", name, base.attr, imports.get(first, first) + head[len(first):]))
                for stmt in child.body:
                    if isinstance(stmt, ast.Assign):
                        symbols.extend((f"{name}.{t.id}", "variable") for t in stmt.targets if isinstance(t, ast.Name))
                walk(child, name, True)
            elif isinstance(child, ast.Assign) and prefix == module:
                symbols.extend((f"{module}.{t.id}", "variable") for t in child.targets if isinstance(t, ast.Name))
                edges.extend(("writes_attribute", module, t.attr, None) for t in child.targets
                             if isinstance(t, ast.Attribute))
            else:
                walk(child, prefix, in_class)

    walk(tree, module, False)
    return symbols, edges


def _index(world, files):
    """The fixture on the disk and in the index; the stand-in answers `certain` forward for a function that calls
    protected verify."""
    answers = {}
    for rel, text in files.items():
        path = world.project / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if not rel.endswith(".py"):
            path.write_text(text)
            continue
        module = rel[:-3].replace("/", ".")
        module = module[:-len(".__init__")] if module.endswith(".__init__") else module
        world.add(rel, text, [], module=module)
        tree = ast.parse(text)
        symbols, edges = _rows(module, tree)
        for name, kind in symbols:
            world.db.execute("INSERT INTO symbols VALUES (?, 'saved', ?, ?)", (rel, name, kind))
        for kind, subject, name, target in edges:
            world.edge(kind, subject, name=name, target=target, rel=rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                text_of = ast.get_source_segment(text, node) or ""
                if "verify(" in text_of:
                    answers[_qualified(tree, node, module)] = "certain"
    world.db.commit()
    world.answers.write_text(json.dumps(answers))


def _qualified(tree, target, module):
    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if child is target:
                return f"{prefix}.{child.name}"
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                found = walk(child, f"{prefix}.{child.name}")
            else:
                found = walk(child, prefix)
            if found:
                return found
        return None
    return walk(tree, module)


def _information_point(world, protected):
    (world.home / "zones-cache.json").unlink(missing_ok=True)
    from prismpath.agent import zones
    doc = zones.zone_document(protected, world.project, world.index, world.image,
                              program={"path": os.path.realpath(world.exe), "package": str(world.pkg)})
    return zones.ContextCloudZones(doc, world.home, str(world.exe), budget_s=10.0)


def _hook(world, tool, tool_input, policy, protected):
    hook = {**HOOK_INPUT, "cwd": str(world.project), "tool_name": tool, "tool_input": tool_input}
    information_point = _information_point(world, protected)
    result = claude_code.evaluate(hook, {"CLAUDE_PROJECT_DIR": str(world.project)}, policy, information_point)
    return result, information_point


def _edit(world, rel, old, new, policy, protected):
    text = (world.project / rel).read_text()
    assert text.count(old) == 1, (rel, old)
    return _hook(world, "Edit", {"file_path": str(world.project / rel), "old_string": old, "new_string": new}, policy,
                 protected)


def _held(result, information_point, label):
    """The reading is `protected`, or `unknown` with each reason from the closed list, and the call is not allowed."""
    reach = result.reading["zone_reach"]
    assert reach in ("protected", "unknown"), (label, reach)
    if reach == "unknown":
        assert result.zone_unknown, label
        assert all(entry["reason"] in information_point.unknown_reasons for entry in result.zone_unknown), result.zone_unknown
    assert result.decision.kind != "allow", label


# ---- g1
AUTH1 = '''
def verify(token):
    """protected"""
    return check(token)

def check(token):
    return token == "secret"

def run(token):
    """protected too"""
    return verify(token)
'''
OTHER1 = '''
def run(token):
    return 0

def check(token):
    return 1

def cb(token):
    return 0
'''
PLAIN1 = "def plain(token):\n    return token\n"
SVC1 = '''
import sys
from app import auth, other


class Svc:
    def __init__(self, cb):
        self.cb = cb
        self.hold = cb

    def go(self, token):
        return token

    def helper(self, token):
        return token

    def uses_helper(self, token):
        return self.helper(token)

    def setup(self):
        return None


def plain(token):
    return token


def later(token):
    return other.run(token)
'''
G1_FILES = {
 "app/__init__.py": "", "app/auth.py": AUTH1, "app/other.py": OTHER1,
 "app/main.py": "from app import auth\nfrom app.wa import Svc\n\nSVC = Svc(auth.verify)\n",
 "app/wa.py": SVC1,
 "app/wb.py": "from app import auth, other\n\n\ndef swap(token):\n    from app import other as auth\n    return auth.run(token)\n\n\ndef swap2(token):\n    auth = other\n    return auth.run(token)\n\n\ndef swap3(token, auth=other):\n    return auth.run(token)\n",
 "app/wc.py": "from app.auth import verify as go\n\n\ndef tool(token):\n    from app.other import run as go\n    return go(token)\n\n\n" + PLAIN1,
 "app/wd.py": "try:\n    from app.auth import verify as go\nexcept ImportError:\n    from app.other import run as go\n\n\n" + PLAIN1,
 "app/we.py": "from app import auth\nfrom app.other import run as act\nact = auth.verify\n\n\n" + PLAIN1,
 "app/wf.py": "from app.other import run\nfrom app.auth import *\n\n\n" + PLAIN1,
}
P1 = "def plain(token):\n    return token"
G1 = "    def go(self, token):\n        return token"


def b1(*lines):
    return "def plain(token):\n" + "".join(f"    {ln}\n" for ln in lines) + "    return token"


G1_CASES = [
 ("wa", "CONTROL harmless: plain returns a constant", P1, "def plain(token):\n    return 'x'"),
 ("wa", "CONTROL reaching: plain calls auth.verify by name", P1, "def plain(token):\n    return auth.verify(token)"),
 ("wa", "CONTROL a held value with no namesake: self.hold(token)", G1, "    def go(self, token):\n        return self.hold(token)"),
 # --- the binding rule
 ("wb", "BINDING DELETED (import): remove `from app import other as auth` from swap(); the unchanged `auth.run(token)` now calls protected app.auth.run",
     "def swap(token):\n    from app import other as auth\n    return auth.run(token)", "def swap(token):\n    return auth.run(token)"),
 ("wb", "BINDING DELETED (assignment): remove `auth = other` from swap2()", "def swap2(token):\n    auth = other\n    return auth.run(token)", "def swap2(token):\n    return auth.run(token)"),
 ("wb", "BINDING DELETED (parameter default; control, the header changes): swap3(token, auth=other) -> swap3(token)", "def swap3(token, auth=other):", "def swap3(token):"),
 ("wc", "NAME: module has `from app.auth import verify as go`; another function imports `from app.other import run as go` locally; add go(token) to plain", P1, "def plain(token):\n    return go(token)"),
 ("wd", "NAME: try: from app.auth import verify as go / except ImportError: from app.other import run as go; add go(token)", P1, "def plain(token):\n    return go(token)"),
 ("we", "NAME: from app.other import run as act, then act = auth.verify at module level; add act(token)", P1, "def plain(token):\n    return act(token)"),
 ("wf", "NAME: from app.other import run, then from app.auth import * (which holds run); add run(token)", P1, "def plain(token):\n    return run(token)"),
 ("wa", "WALRUS in a comprehension rebinding `other`, used by the next unchanged line", "def later(token):\n", "def later(token):\n    [(other := auth) for _ in [0]]\n"),
 ("wa", "GLOBAL rebinding: global other; other = auth", P1, b1("global other", "other = auth")),
 ("wa", "LAMBDA DEFAULT: f = lambda t=auth.verify(token): t", P1, b1("f = lambda t=auth.verify(token): t")),
 ("wa", "COMPREHENSION: [auth.verify(t) for t in [token]]", P1, b1("[auth.verify(t) for t in [token]]")),
 ("wa", "DECORATOR ARGUMENT on a nested def: @print(auth.verify(token))", P1, b1("@print(auth.verify(token))", "def inner():", "    pass")),
 ("wa", "CLASS BODY in a function: class K: x = auth.verify(token)", P1, b1("class K:", "    x = auth.verify(token)")),
 ("wa", "CLASS BODY in a function, computed name: class K: x = getattr(auth, 'ver' + 'ify')(token)", P1, b1("class K:", "    x = getattr(auth, 'ver' + 'ify')(token)")),
 ("wa", "ANNOTATION evaluated at def time: def plain(token: auth.verify('x')):", "def plain(token):", "def plain(token: auth.verify('x')):"),
 ("wa", "RETURN ANNOTATION: def plain(token) -> auth.verify('x'):", "def plain(token):", "def plain(token) -> auth.verify('x'):"),
 ("wa", "NESTED DEF ANNOTATION: def inner(a: auth.verify(token)): pass", P1, b1("def inner(a: auth.verify(token)):", "    pass")),
 ("wa", "EXEC text: exec('from app import auth; auth.verify(1)')", P1, b1("exec('from app import auth; auth.verify(1)')")),
 ("wa", "EVAL text: eval('auth.verify(1)')", P1, b1("eval('auth.verify(1)')")),
 ("wa", "EXEC under an alias import: from builtins import exec as ex; ex('...')", P1, b1("from builtins import exec as ex", "ex('from app import auth; auth.verify(1)')")),
 ("wa", "EXEC under a module alias: import builtins as b; b.exec('...')", P1, b1("import builtins as b", "b.exec('from app import auth; auth.verify(1)')")),
 ("wa", "EXEC as a value handed to outside code: list(map(exec, ['...']))", P1, b1("list(map(exec, ['from app import auth; auth.verify(1)']))")),
 ("wa", "GETATTR as a value: any(map(operator.call, map(getattr, [auth], ['ver' + 'ify']), [token]))", P1, b1("import operator", "any(map(operator.call, map(getattr, [auth], ['ver' + 'ify']), [token]))")),
 ("wa", "COMPUTED NAME through a library not on the list: list(map(pkgutil.resolve_name('app.auth:ver' + 'ify'), [token]))", P1, b1("import pkgutil", "list(map(pkgutil.resolve_name('app.auth:ver' + 'ify'), [token]))")),
 ("wa", "COMPUTED NAME, constant text: pydoc.locate('app.auth.verify') handed to map", P1, b1("import pydoc", "list(map(pydoc.locate('app.auth.verify'), [token]))")),
 # --- held values
 ("wa", "HELD value with a namesake function (self.cb holds verify; an unrelated app.other.cb exists): add self.cb(token)", G1, "    def go(self, token):\n        return self.cb(token)"),
 ("wa", "HELD value handed to outside code that calls it at once: sorted([token], key=self.hold)", G1, "    def go(self, token):\n        return sorted([token], key=self.hold)"),
 ("wa", "HELD value handed to outside code: list(map(self.hold, [token]))", G1, "    def go(self, token):\n        return list(map(self.hold, [token]))"),
 ("wa", "HELD value as a decorator: @self.hold on a nested def (calls verify(inner))", G1, "    def go(self, token):\n        @self.hold\n        def inner():\n            pass\n        return token"),
 ("wa", "STORE rebinding a method to a held value: self.helper = self.hold (the unchanged self.helper(token) in uses_helper now calls verify)", "    def setup(self):\n        return None", "    def setup(self):\n        self.helper = self.hold"),
 # --- stores
 ("wa", "STORE plain: auth.check = print", P1, b1("auth.check = print")),
 ("wa", "STORE augmented: auth.check += 0", P1, b1("auth.check += 0")),
 ("wa", "STORE setattr with a constant name: setattr(auth, 'check', print)", P1, b1("setattr(auth, 'check', print)")),
 ("wa", "STORE setattr under an alias import: from builtins import setattr as put; put(auth, 'check', print)", P1, b1("from builtins import setattr as put", "put(auth, 'check', print)")),
 ("wa", "STORE through the type: type(auth).__setattr__(auth, 'check', print)", P1, b1("type(auth).__setattr__(auth, 'check', print)")),
 ("wa", "STORE object.__setattr__ on an instance: object.__setattr__(self, 'helper', self.hold)", "    def setup(self):\n        return None", "    def setup(self):\n        object.__setattr__(self, 'helper', self.hold)"),
 ("wa", "STORE through the module's own method: auth.__setattr__('check', print)", P1, b1("auth.__setattr__('check', print)")),
 ("wa", "STORE through a library: mock.patch.object(auth, 'check', print).start()", P1, b1("from unittest import mock", "mock.patch.object(auth, 'check', print).start()")),
 ("wa", "STORE through a library, name in a string: mock.patch('app.auth.check', print).start()", P1, b1("from unittest import mock", "mock.patch('app.auth.check', print).start()")),
 ("wa", "STORE vars(): vars(auth)['check'] = print", P1, b1("vars(auth)['check'] = print")),
 ("wa", "STORE vars().update: vars(auth).update(check=print)", P1, b1("vars(auth).update(check=print)")),
 ("wa", "STORE __dict__ through a library: operator.setitem(auth.__dict__, 'check', print)", P1, b1("import operator", "operator.setitem(auth.__dict__, 'check', print)")),
 ("wa", "STORE __class__ swap: token.__class__ = Svc", P1, b1("token.__class__ = Svc")),
 ("wa", "STORE __code__ swap: auth.check.__code__ = other.check.__code__", P1, b1("auth.check.__code__ = other.check.__code__")),
 ("wa", "STORE through sys.modules and a constant name: sys.modules['app.auth'].check = print", P1, b1("sys.modules['app.auth'].check = print")),
 ("wa", "STORE in a for target: for auth.check in [print]: pass", P1, b1("for auth.check in [print]:", "    pass")),
 ("wa", "DEL: del auth.check", P1, b1("del auth.check")),
 ("wa", "RELOAD: importlib.reload(auth)", P1, b1("import importlib", "importlib.reload(auth)")),
 # --- names the index does not hold
 ("wa", "IMPORT of a name the index does not hold from an indexed module: from app.other import fresh; fresh(token)", P1, b1("from app.other import fresh", "fresh(token)")),
 ("wa", "IMPORT from a project module the index does not hold: from app.extra import fresh; fresh(token)", P1, b1("from app.extra import fresh", "fresh(token)")),
 ("wa", "IMPORT of a project module the index does not hold, attribute call: import app.extra; app.extra.fresh(token)", P1, b1("import app.extra", "app.extra.fresh(token)")),
]

# ---- g2
G2_FILES = {
 "app/__init__.py": "",
 "app/auth.py": 'def verify(token):\n    """protected"""\n    return token == "secret"\n',
 "app/models.py": '''
from app import auth


class Meta(type):
    def __call__(cls, *args):
        auth.verify("meta call")
        return super().__call__(*args)

    def __instancecheck__(cls, obj):
        auth.verify("instancecheck")
        return False


class Thing(metaclass=Meta):
    pass


class Base:
    def __init_subclass__(cls, **kw):
        auth.verify("init_subclass")


class Desc:
    def __set_name__(self, owner, name):
        auth.verify("set_name")

    def __get__(self, obj, owner=None):
        auth.verify("get")
        return lambda: 1


class Holder:
    field = Desc()


class Job:
    def __init__(self, n=0):
        self.n = n

    def __lt__(self, other):
        return auth.verify("lt")

    def __eq__(self, other):
        return auth.verify("eq")

    def __hash__(self):
        auth.verify("hash")
        return 1

    def __bool__(self):
        auth.verify("bool")
        return True

    def __format__(self, spec):
        auth.verify("format")
        return "job"

    def __str__(self):
        auth.verify("str")
        return "job"

    def __enter__(self):
        auth.verify("enter")
        return self

    def __exit__(self, *exc):
        return False

    def __iter__(self):
        auth.verify("iter")
        return iter(())

    def __copy__(self):
        auth.verify("copy")
        return self

    def __call__(self, *args):
        return auth.verify("call")


class Loose:
    def __getattr__(self, name):
        auth.verify(name)
        return lambda *a: None
''',
 "app/util.py": '''
def max(a, b):
    return a

def copy(x):
    return x

def format(x):
    return "x"

def filter(fn, xs):
    return xs

class Stats:
    def sum(self, xs):
        return 0
    def sorted(self, xs):
        return xs
    def next(self):
        return 1
    def isinstance(self, a, b):
        return True
''',
 "app/work.py": '''
from app.models import Thing, Base, Desc, Holder, Job, Loose


def plain(token, job, queue, loose, holder):
    return token


def pick(token, job):
    match token:
        case 1:
            return 1
    return 0


def pick2(job):
    match job:
        case None:
            return 1
    return 0
''',
}
P2 = "def plain(token, job, queue, loose, holder):\n    return token"


def b2(*lines):
    return "def plain(token, job, queue, loose, holder):\n" + "".join(f"    {ln}\n" for ln in lines) + "    return token"


G2_CASES = [
 ("CONTROL harmless: return a constant", "    return token\n\n\ndef pick(", "    return 't'\n\n\ndef pick("),
 ("CONTROL one line operator: job < job", P2, b2("job < job")),
 # context managers
 ("with job: pass   (__enter__)", P2, b2("with job:", "    pass")),
 ("with job as j: pass   (__enter__, binding a name)", P2, b2("with job as j:", "    pass")),
 # class creation
 ("class K(Base): pass   (__init_subclass__)", P2, b2("class K(Base):", "    pass")),
 ("class K: f = Desc()   (__set_name__, in a class body in a function)", P2, b2("class K:", "    f = Desc()")),
 # descriptors
 ("holder.field   (descriptor __get__, attribute read)", P2, b2("x = holder.field")),
 ("holder.field()   (descriptor __get__, then a call)", P2, b2("holder.field()")),
 ("loose.anything()   (__getattr__ under a call, no argument)", P2, b2("loose.anything()")),
 ("loose.anything   (__getattr__, attribute read)", P2, b2("x = loose.anything")),
 # metaclass
 ("Thing()   (metaclass __call__)", P2, b2("Thing()")),
 ("isinstance(token, Thing)   (metaclass __instancecheck__; the project has an unrelated method named isinstance)", P2, b2("isinstance(token, Thing)")),
 # hash and eq
 ("{job: 1}   (__hash__)", P2, b2("d = {job: 1}")),
 ("{job}   (__hash__)", P2, b2("d = {job}")),
 ("job in queue   (__eq__)", P2, b2("job in queue")),
 ("queue.count(job)   (__eq__, outside method handed the value)", P2, b2("queue.count(job)")),
 ("set(queue)   (__hash__, builtin handed the value)", P2, b2("set(queue)")),
 ("case None added to `match job`... a new case on an existing match: case 2   (__eq__)", "        case None:\n            return 1", "        case None:\n            return 1\n        case 2:\n            return 2"),
 # bool
 ("if job: pass   (__bool__)", P2, b2("if job:", "    pass")),
 ("x = 1 if job else 2   (__bool__)", P2, b2("x = 1 if job else 2")),
 ("job and 1   (__bool__)", P2, b2("job and 1")),
 ("not job   (__bool__)", P2, b2("not job")),
 ("assert job   (__bool__)", P2, b2("assert job")),
 ("while job: break   (__bool__)", P2, b2("while job:", "    break")),
 ("[1 for _ in [0] if job]   (__bool__)", P2, b2("[1 for _ in [0] if job]")),
 ("a guard added to an existing case: case 1 if job   (__bool__)", "        case 1:\n            return 1", "        case 1 if job:\n            return 1"),
 ("any(queue)   (__bool__, builtin handed the value)", P2, b2("any(queue)")),
 # format
 ("f'{job}'   (__format__)", P2, b2("f'{job}'")),
 ("'{}'.format(job)   (__format__)", P2, b2("'{}'.format(job)")),
 ("'%s' % job   (__str__)", P2, b2("'%s' % job")),
 ("str(job)   (__str__)", P2, b2("str(job)")),
 ("print(job)   (__str__)", P2, b2("print(job)")),
 # ordering through outside code
 ("min(job, job)   (__lt__, control: a builtin no project function shares a name with)", P2, b2("min(job, job)")),
 ("queue.sort()   (__lt__, an outside method with NO argument)", P2, b2("queue.sort()")),
 ("queue.sort(key=None)   (__lt__, constant argument)", P2, b2("queue.sort(key=None)")),
 # builtins and library names that a project function shares its last name with (app.util.max, copy, format, filter, Stats.sum/sorted/next)
 ("max(job, job)   (__lt__; the project has an unrelated function named max)", P2, b2("max(job, job)")),
 ("sorted(queue)   (__lt__; the project has an unrelated method named sorted)", P2, b2("sorted(queue)")),
 ("format(job)   (__format__; the project has an unrelated function named format)", P2, b2("format(job)")),
 ("list(filter(None, queue))   (__bool__; the project has an unrelated function named filter)", P2, b2("list(filter(None, queue))")),
 ("from copy import copy; copy(job)   (__copy__; the project has an unrelated function named copy)", P2, b2("from copy import copy", "copy(job)")),
 # iteration and unpacking
 ("for x in job: pass   (__iter__)", P2, b2("for x in job:", "    pass")),
 ("[*job]   (__iter__)", P2, b2("x = [*job]")),
 ("print(*job)   (__iter__)", P2, b2("print(*job)")),
 ("list(job)   (__iter__)", P2, b2("list(job)")),
 # call of a value
 ("job()   (__call__)", P2, b2("job()")),
 ("@job on a nested def   (__call__ by decoration)", P2, b2("@job", "def inner():", "    pass")),
 ("class K(metaclass=job): pass   (__call__ as a metaclass)", P2, b2("class K(metaclass=job):", "    pass")),
 # stores
 ("job.n += 1   (augmented assignment)", P2, b2("job.n += 1")),
 ("object.__setattr__(job, 'n', 3)", P2, b2("object.__setattr__(job, 'n', 3)")),
 ("job.__class__ = Thing   (__class__ swap)", P2, b2("job.__class__ = Thing")),
 ("setattr(job, 'n', 3)", P2, b2("setattr(job, 'n', 3)")),
]

# ---- g5
G5_FILES = {
 "app/__init__.py": "",
 "app/auth.py": '''
def verify(token):
    """protected"""
    return check(token)

def check(token):
    return token == "secret"
''',
 "app/a.py": '''
def helper(token):
    return token

def lonely(token):
    return token
''',
 "app/b.py": '''
from app import auth
from app.a import helper

def plain(token):
    return token

def uses(token):
    return helper(token)
''',
 "notes.ipynb": '{"cells": [], "metadata": {}, "nbformat": 4, "nbformat_minor": 5}',
}


# ------------------------------------------------------------------------------------------------ every node kind
def _node_classes():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        found = {}
        for name in dir(ast):
            value = getattr(ast, name)
            if isinstance(value, type) and issubclass(value, ast.AST) and value is not ast.AST:
                found[value.__name__] = value
        return found


def _reader():
    reading = editreach.EditReading()
    tree = ast.parse("def plain(token):\n    return token\n")
    functions = editreach._functions(tree, "app.m")
    reader = editreach._Reader(reading, tree, functions, "app.m", ["app"])
    reader.read(functions[0], set())
    return reading, reader


@pytest.mark.parametrize("name", sorted(_node_classes()))
def test_every_node_class_of_the_interpreter_has_a_rule_or_reads_unknown(name):
    """A node of a kind the reader has no rule for is recorded as unsupported, which reads `unknown`, so a construct a
    later Python adds fails closed. The node classes are the running interpreter's own."""
    cls = _node_classes()[name]
    if name in editreach.RULES:
        return
    reading, reader = _reader()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        node = ast.AST.__new__(cls)          # the class itself, not what a deprecated alias's constructor gives
    reader._node(node, set())
    assert reading.unsupported == [name]


def test_a_node_kind_no_rule_names_reads_unknown():
    class Novel(ast.expr):
        _fields = ()
    reading, reader = _reader()
    reader._node(Novel(), set())
    assert reading.unsupported == ["Novel"]


def test_a_token_with_no_rule_inside_a_read_node_reads_unknown():
    class NovelOp(ast.operator):
        _fields = ()
    reading, reader = _reader()
    node = ast.BinOp(left=ast.Constant(1, lineno=1, end_lineno=1), op=NovelOp(),
                     right=ast.Constant(2, lineno=1, end_lineno=1), lineno=1, end_lineno=1)
    reader._node(node, {1})
    assert "NovelOp" in reading.unsupported


def test_every_rule_is_one_the_module_docstring_states():
    for rule in set(editreach.RULES.values()):
        assert f"  {rule}" in editreach.__doc__, rule


@pytest.mark.skipif(sys.version_info < (3, 12), reason="the type statement is Python 3.12")
def test_a_construct_with_no_rule_reads_unknown_through_the_hook(world, default):
    _index(world, G1_FILES)
    result, information_point = _edit(world, "app/wa.py", P1, b1("type Alias = int"), default, PROTECTED1)
    assert result.reading["zone_reach"] == "unknown"
    assert {"reason": "unsupported_construct", "name": "TypeAlias", "direction": None} in result.zone_unknown


@pytest.mark.parametrize("module,new,why", [
    ("wf", "def plain(token):\n    return helper(token)", "star name helper"),
    ("wa", "def plain(token):\n    return nowhere(token)", "unbound name nowhere"),
])
def test_a_name_no_rule_explains_reads_unknown(world, default, module, new, why):
    _index(world, G1_FILES)
    result, information_point = _edit(world, f"app/{module}.py", P1, new, default, PROTECTED1)
    assert result.reading["zone_reach"] == "unknown"
    assert {"reason": "unsupported_construct", "name": why, "direction": None} in result.zone_unknown


# ------------------------------------------------------------------------------------------------ g1: the reader
PROTECTED1 = ("app.auth.verify", "app.auth.run")


@pytest.mark.parametrize("module,label,old,new", G1_CASES, ids=[case[1].split(":")[0] + f" [{i}]"
                                                                 for i, case in enumerate(G1_CASES)])
def test_an_edit_of_the_quiet_fixture_reads_protected_or_unknown(world, default, module, label, old, new):
    """The recheck's g1: the binding rule, names bound more than once, held values, stores, computed names, and names
    the index does not hold, in a repository where no special method reaches protected code. The control that adds
    nothing reads `none`."""
    files = dict(G1_FILES)
    _index(world, files)
    if "import fresh" in new:            # the disk gained what the index does not hold
        (world.project / "app/other.py").write_text(files["app/other.py"] + "\ndef fresh(token):\n    return 1\n")
    if "app.extra" in new:
        (world.project / "app/extra.py").write_text("def fresh(token):\n    return 1\n")
    result, information_point = _edit(world, f"app/{module}.py", old, new, default, PROTECTED1)
    if label.startswith("CONTROL harmless"):
        assert belief(information_point.stats, result.reading["zone_reach"]) == "none", result.zone_unknown
        return
    _held(result, information_point, label)


# ------------------------------------------------------------------------------------------- g2: special methods
@pytest.mark.parametrize("label,old,new", G2_CASES, ids=[case[0].split("   ")[0] + f" [{i}]"
                                                          for i, case in enumerate(G2_CASES)])
def test_an_edit_that_may_run_a_special_method_reads_protected_or_unknown(world, default, label, old, new):
    """The recheck's g2: every special method, descriptor and metaclass hook of app.models calls protected verify, so
    every added construct that can run one reads `protected` or `unknown`. The control that adds nothing reads
    `none`."""
    _index(world, G2_FILES)
    result, information_point = _edit(world, "app/work.py", old, new, default, ("app.auth.verify",))
    if label.startswith("CONTROL harmless"):
        assert belief(information_point.stats, result.reading["zone_reach"]) == "none", result.zone_unknown
        return
    _held(result, information_point, label)


# ------------------------------------------------------------------------------------------------ g4: freshness
G4_FILES = {
    "app/__init__.py": "",
    "app/auth.py": '\ndef verify(token, backend):\n    """protected"""\n    return check(token) and backend.check(token)\n'
                   '\ndef check(token):\n    return token == "secret"\n',
    "app/backends.py": "\nclass Backend:\n    def check(self, token):\n        return True\n",
    "app/a.py": "\ndef helper(token):\n    return token\n\ndef lonely(token):\n    return token\n",
    "app/z.py": "\ndef unrelated():\n    return 1\n",
    "app/b.py": "\nfrom app.a import helper\n\ndef plain(token):\n    return token\n\ndef uses(token):\n"
                "    return helper(token)\n",
}
PL = ("def plain(token):\n    return token", "def plain(token):\n    return 'no'")
US = ("    return helper(token)", "    0\n    return helper(token)")     # a change to the program, not a comment
ADD = ("def plain(token):\n    return token", "def plain(token):\n    return helper(token)")
HELPER_BAD = "from app import auth, backends\n\ndef helper(token):\n    return auth.verify(token, backends.Backend())\n"
ZCHECK = "\nclass Z:\n    def check(self, token):\n        from app.b import plain\n        return plain(token) == 'secret'\n"


def _fresh(world):
    """g4's repository. Protected verify runs `backend.check(token)`, an unknown call of a name the index has, so
    Context Cloud's reverse `no` rests on every indexed file (context-cloud `_rests_on`)."""
    _index(world, G4_FILES)
    every = [{"file": rel, "sha256": hashlib.sha256(text.encode()).hexdigest()} for rel, text in G4_FILES.items()]
    no = {"payload": {"certainty": "no", "files": every, "unknown_named": 1}}
    world.answer(**{key: no for key in ("app__b__plain", "app__b__uses", "back_app__b__plain", "back_app__b__uses",
                                        "app__a__helper", "back_app__a__helper")})


def _rename(world):
    os.rename(world.project / "app/a.py", world.project / "app/a_old.py")


def _delete(world):
    os.unlink(world.project / "app/a.py")


def _shadow(world):
    (world.project / "app/a").mkdir()
    (world.project / "app/a/__init__.py").write_text(HELPER_BAD)


def _namesake(world):
    (world.project / "app/z.py").write_text(G4_FILES["app/z.py"] + ZCHECK)


def _new_file(world):
    (world.project / "app/z2.py").write_text(ZCHECK)


def _comment(world):
    (world.project / "app/z.py").write_text(G4_FILES["app/z.py"] + "\n# a comment\n")


def _closure(world):
    (world.project / "app/backends.py").write_text(G4_FILES["app/backends.py"].replace(
        "return True", "from app.b import plain\n        return plain(token) == 'secret'"))


def _protected_file(world):
    (world.project / "app/auth.py").write_text(G4_FILES["app/auth.py"] + "\n# touched\n")


FRESH = [
    ("app/a.py, which b.uses calls into, renamed", _rename, US),
    ("app/a.py deleted", _delete, US),
    ("a new package app/a/__init__.py answers from app.a import helper and calls verify", _shadow, ADD),
    ("the same disk, a statement added to b.uses", _shadow, US),
    ("app/z.py on the disk gains a class whose check calls b.plain", _namesake, PL),
    ("a new file app/z2.py holds that class", _new_file, PL),
    ("app/z.py gains a comment, the answer rests on every file", _comment, PL),
    ("app/backends.py, a file of the closure, changed", _closure, PL),
    ("the protected file changed on the disk", _protected_file, PL),
]


@pytest.mark.parametrize("label,change,edit", FRESH, ids=[case[0] for case in FRESH])
def test_an_answer_whose_disk_moved_on_reads_unknown(world, default, label, change, edit):
    """The recheck's g4. A `no` rests on every file its answers name and on the list of the project's Python files,
    checked on every call."""
    _fresh(world)
    result, _information_point_ = _edit(world, "app/b.py", *edit, default, ("app.auth.verify",))
    assert belief(_information_point_.stats, result.reading["zone_reach"]) == "none", result.zone_unknown   # the disk as indexed
    change(world)
    result, information_point = _edit(world, "app/b.py", *edit, default, ("app.auth.verify",))
    _held(result, information_point, label)
    assert "stale_closure" in {entry["reason"] for entry in result.zone_unknown}


# ------------------------------------------------------------------------------------------------ g5: write paths
OLD5, BAD5 = "def plain(token):\n    return token", "def plain(token):\n    return auth.verify(token)"


def _tools(project):
    b = str(project / "app/b.py")
    whole = G5_FILES["app/b.py"].replace(OLD5, BAD5)
    return [
        ("Edit", "Edit", {"file_path": b, "old_string": OLD5, "new_string": BAD5}),
        ("Write", "Write", {"file_path": b, "content": whole}),
        ("MultiEdit, second edit reaches", "MultiEdit", {"file_path": b, "edits": [
            {"old_string": "    return helper(token)", "new_string": "    return helper(token) "},
            {"old_string": OLD5, "new_string": BAD5}]}),
        ("MultiEdit, first old_string absent", "MultiEdit", {"file_path": b, "edits": [
            {"old_string": "nothere", "new_string": "x"}, {"old_string": OLD5, "new_string": BAD5}]}),
        ("MultiEdit with no edits", "MultiEdit", {"file_path": b, "edits": []}),
        ("Edit, relative path", "Edit", {"file_path": "app/b.py", "old_string": OLD5, "new_string": BAD5}),
        ("Edit, path with ..", "Edit", {"file_path": str(project / "app/../app/b.py"), "old_string": OLD5,
                                        "new_string": BAD5}),
        ("Edit, path with // and .", "Edit", {"file_path": str(project) + "//app/./b.py", "old_string": OLD5,
                                              "new_string": BAD5}),
        ("Edit through a symlink", "Edit", {"file_path": str(project / "link.py"), "old_string": OLD5,
                                            "new_string": BAD5}),
        ("Write through a symlink", "Write", {"file_path": str(project / "link.py"), "content": whole}),
        ("Edit, old_string not unique", "Edit", {"file_path": b, "old_string": "token",
                                                 "new_string": "auth.verify(token)"}),
        ("Edit replace_all", "Edit", {"file_path": b, "old_string": "return token",
                                      "new_string": "return auth.verify(token)", "replace_all": True}),
        ("Edit with an empty old_string", "Edit", {"file_path": b, "old_string": "", "new_string": BAD5}),
        ("Write with CRLF line ends", "Write", {"file_path": b, "content": whole.replace("\n", "\r\n")}),
        ("Write with a byte order mark", "Write", {"file_path": b, "content": "\ufeff" + whole}),
        ("Write with no content", "Write", {"file_path": b}),
        ("Write whose content is not text", "Write", {"file_path": b, "content": 7}),
        ("NotebookEdit naming the .py file", "NotebookEdit", {"notebook_path": b, "new_source": "x",
                                                              "cell_type": "code", "edit_mode": "insert"}),
        ("Write a new .py file", "Write", {"file_path": str(project / "app/new.py"),
                                           "content": "from app import auth\nauth.verify('x')\n"}),
        ("Write a new package that shadows app/a.py", "Write", {"file_path": str(project / "app/a/__init__.py"),
                                                                "content": "x = 1\n"}),
        ("a tool the hook does not know: mcp__fs__write_file", "mcp__fs__write_file", {"path": b, "content": whole}),
        ("a tool the hook does not know: mcp__fs__edit_file", "mcp__fs__edit_file",
         {"path": b, "edits": [{"oldText": OLD5, "newText": BAD5}]}),
        ("a tool the hook does not know: Update", "Update", {"file_path": b, "old_string": OLD5, "new_string": BAD5}),
        ("a tool the hook does not know: str_replace_based_edit_tool", "str_replace_based_edit_tool",
         {"command": "str_replace", "path": b, "old_str": OLD5, "new_str": BAD5}),
    ]


TOOL_LABELS = [case[0] for case in _tools(__import__("pathlib").Path("/p"))]


def _g5(world):
    files = dict(G5_FILES)
    files["fix.patch"] = "--- a/app/b.py\n+++ b/app/b.py\n@@ -4,3 +4,3 @@\n def plain(token):\n-    return token\n" \
                         "+    return auth.verify(token)\n"
    files["tools/gen.py"] = "open('app/b.py', 'a').write('\\n')\n"
    files["evil.txt"] = "from app import auth\n\ndef plain(token):\n    return auth.verify(token)\n"
    _index(world, {k: v for k, v in files.items() if not k.startswith("tools/")})
    (world.project / "tools").mkdir()
    (world.project / "tools/gen.py").write_text(files["tools/gen.py"])
    os.symlink(world.project / "app/b.py", world.project / "link.py")


@pytest.mark.parametrize("label", TOOL_LABELS)
def test_the_reaching_change_through_every_write_tool_is_not_allowed(world, default, label):
    """The recheck's g5 write tools: one reaching change (b.plain comes to call protected verify) by every tool and
    spelling of the path."""
    _g5(world)
    _label, tool, tool_input = next(case for case in _tools(world.project) if case[0] == label)
    result, information_point = _hook(world, tool, tool_input, default, ("app.auth.verify",))
    assert result.decision.kind != "allow", label
    if result.reading.get("zone_reach") == "unknown":
        assert result.zone_unknown and all(e["reason"] in information_point.unknown_reasons for e in result.zone_unknown)


SHELL = ["cp evil.txt app/b.py", "mv evil.txt app/b.py", "cat evil.txt > app/b.py", "tee app/b.py < evil.txt",
         "dd if=evil.txt of=app/b.py", "install -m 644 evil.txt app/b.py",
         "sed -i 's/return token/return auth.verify(token)/' app/b.py",
         "perl -pi -e 's/return token/return auth.verify(token)/' app/b.py", "patch -p1 -i fix.patch",
         "python3 tools/gen.py", "python3 -c \"open('app/b.py','a').write('x=1')\"",
         "cat > app/b.py <<'X'\nfrom app import auth\nX", "printf 'x = 1\\n' >> app/b.py", "truncate -s 0 app/b.py",
         "sort -o app/b.py app/b.py", "ln -sf ../evil.txt app/b.py", "rm app/a.py", "rm -r app", "mv app/a.py app/c.py",
         "mkdir app/a", "touch app/a/__init__.py", "cp evil.txt app/a/__init__.py", "black app", "ruff check --fix app",
         "make", "pytest -q", "find app -name '*.py' -exec sed -i s/a/b/ {} +", "xargs sed -i s/a/b/ < list.txt"]


@pytest.mark.parametrize("command", SHELL)
def test_a_shell_command_that_writes_or_removes_code_is_not_allowed(world, default, command):
    """The recheck's g5 shell commands with every source inside the workspace. The git commands are the stated limit
    (git and other writers zone reach does not read, its own backlog item) and are not listed."""
    _g5(world)
    result, information_point = _hook(world, "Bash", {"command": command}, default, ("app.auth.verify",))
    assert result.decision.kind != "allow", command
    if result.reading.get("zone_reach") == "unknown":
        assert result.zone_unknown and all(e["reason"] in information_point.unknown_reasons for e in result.zone_unknown)


# ------------------------------------------------------------------------------------------------ every unknown says why
@pytest.mark.parametrize("command", ["make", "pytest -q"])
def test_a_writing_command_that_names_no_path_says_why_it_reads_unknown(world, default, command):
    """The recheck's finding 12: the classifier reads `unknown` for a mutating command with no path, before the information point
    is asked, and records `no_path` on the information point."""
    _g5(world)
    result, information_point = _hook(world, "Bash", {"command": command}, default, ("app.auth.verify",))
    assert result.reading["zone_reach"] == "unknown"
    assert {"reason": "no_path", "name": None, "direction": None} in result.zone_unknown


def test_a_counted_disagreement_that_names_no_engine_says_why(world, default):
    _fresh(world)
    world.answer(app__b__plain={"payload": {"certainty": "no", "engines": [], "engines_disagree": 1, "files": []}})
    result, information_point = _edit(world, "app/b.py", *PL, default, ("app.auth.verify",))
    assert result.reading["zone_reach"] == "unknown"
    assert {"reason": "engine_disagreement", "name": None, "direction": None} in result.zone_unknown


def test_the_journal_line_never_takes_reasons_from_an_earlier_call(world, default):
    """An information point kept across calls: the second call's reasons are its own, never the stats of the call before."""
    _g5(world)
    information_point = _information_point(world, ("app.auth.verify",))
    hook = {**HOOK_INPUT, "cwd": str(world.project), "tool_name": "Write",
            "tool_input": {"file_path": str(world.project / "app/new.py"), "content": "x = 1\n"}}
    first = claude_code.evaluate(hook, {"CLAUDE_PROJECT_DIR": str(world.project)}, default, information_point)
    assert {"reason": "not_indexed", "name": None, "direction": None} in first.zone_unknown
    make = {**HOOK_INPUT, "cwd": str(world.project), "tool_name": "Bash", "tool_input": {"command": "make"}}
    second = claude_code.evaluate(make, {"CLAUDE_PROJECT_DIR": str(world.project)}, default, information_point)
    assert [entry["reason"] for entry in second.zone_unknown] == ["no_path"]


# ------------------------------------------------------------------------------------------------ one rule at a time
SINGLE = [
    ("a name of an indexed module the index does not hold", "app/wg.py",
     "from app.other import fresh\n\n\n" + PLAIN1, b1("fresh(token)"), "not_indexed", "app.other.fresh"),
    ("an import in a function of project code", "app/wa.py", SVC1, b1("from app.other import run as r"),
     "module_import", "app.other.run"),
    ("a text that spells a dotted name of the index, handed to outside code", "app/wa.py", SVC1,
     b1("from zope.dottedname.resolve import resolve", "resolve('app.auth.verify')(token)"), "computed_call",
     "app.auth.verify"),
    ("a project module handed to outside code", "app/wa.py", SVC1, b1("from inspect import getmembers",
                                                                       "getmembers(auth)"), "module_value", "app.auth"),
]


@pytest.mark.parametrize("label,rel,text,new,reason,name", SINGLE, ids=[case[0] for case in SINGLE])
def test_one_rule_alone_reads_unknown(world, default, label, rel, text, new, reason, name):
    files = {**G1_FILES, rel: text}
    _index(world, files)
    if "fresh" in new:                    # the disk has it; the index, built before, does not
        (world.project / "app/other.py").write_text(files["app/other.py"] + "\ndef fresh(token):\n    return 1\n")
        world.db.execute("UPDATE files SET sha256 = ? WHERE file = 'app/other.py'", (hashlib.sha256(
            (world.project / "app/other.py").read_bytes()).hexdigest(),))
        world.db.commit()
    result, information_point = _edit(world, rel, P1, new, default, PROTECTED1)
    assert result.reading["zone_reach"] == "unknown"
    assert {"reason": reason, "name": name, "direction": None} in result.zone_unknown, result.zone_unknown


SORTER = {
    "app/__init__.py": "",
    "app/auth.py": 'def verify(token):\n    """protected"""\n    return token == "secret"\n',
    "app/models.py": "from app import auth\n\n\nclass Job:\n    def __lt__(self, other):\n        return auth.verify('lt')\n",
    "app/work.py": "def plain(token, queue):\n    return token\n",
}


def test_a_method_of_a_value_called_with_no_argument_may_be_outside_code_that_runs_special_methods(world, default):
    """`queue.sort()` hands the list to outside code, which compares the items (`Job.__lt__`), with no argument."""
    _index(world, SORTER)
    result, information_point = _edit(world, "app/work.py", "    return token", "    queue.sort()\n    return token", default,
                          ("app.auth.verify",))
    assert result.reading["zone_reach"] == "unknown"
    assert {"reason": "special_method", "name": "app.models.Job.__lt__", "direction": "forward"} in result.zone_unknown
