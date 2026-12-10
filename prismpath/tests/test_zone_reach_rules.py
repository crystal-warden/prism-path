# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Each rule of the zone reach reader holds its argument (information/editreach.py, information/contextcloud.py). Every
edit of the zone reach table review's fixtures that makes protected code run, or changes what it returns, reads
`protected` or `unknown` here, and the set of implicitly run functions is checked by running each construct on recording
objects.

The fixture cases run the Claude Code hook's own function (`claude_code.evaluate`) under `agent_default` with the agent
kind's Context Cloud information point over the stand-in `contextcloud` of prismpath/tests/test_zones.py, with the index rows read
from the fixture's text (prismpath/tests/test_zone_reach_allowlist.py `_index`). The stand-in answers `certain` forward
for a function whose body calls protected `verify` and `no` for the rest. The reverse fixtures, and the forward walk
through implicitly run functions, are Context Cloud's, tested in context-cloud tests/test_reaches_implicit.py."""
import asyncio
import io
import json

import pytest

from prismpath.information import editreach
from prismpath.tests.test_zone_reach_allowlist import _edit, _held, _index, default, world  # noqa: F401 - fixtures
from prismpath.tests.test_zones import belief, home, image  # noqa: F401 - fixtures

AUTH = '''
def verify(token):
    """protected"""
    return check(token)

def check(token):
    return token == "secret"

def run(token):
    """protected too"""
    return verify(token)
'''
OTHER = "def run(token):\n    return 0\n\ndef check(token):\n    return 1\n"
PROTECTED = ("app.auth.verify", "app.auth.run")
PLAIN = "def plain(token):\n    return token\n"
P = "def plain(token):\n    return token"


def body(*lines, ret="    return token"):
    return "def plain(token):\n" + "".join(f"    {ln}\n" for ln in lines) + ret


def g(*lines):
    return "    def go(self, token):\n" + "".join(f"        {ln}\n" for ln in lines) + "        return token"


G = "    def go(self, token):\n        return token"

# ---------------------------------------------------------------- the review's repository A: no special method
A = {
    "app/__init__.py": "", "app/auth.py": AUTH, "app/other.py": OTHER,
    "app/conf.py": "from app import auth\n\nhandler = auth.verify\n",
    "app/shim.py": "from app import auth\n\n\ndef act(token):\n    return 0\n\n\nact = auth.verify\n",
    "app/shim2.py": "try:\n    from app.auth import verify as fast\nexcept ImportError:\n    def fast(token):\n        return 0\n",
    "app/wa.py": "import sys\nfrom app import auth, other\nfrom app.auth import verify as go\nfrom app.conf import handler\n"
                 "from app.shim import act\nfrom app.shim2 import fast\n\n\n" + PLAIN,
    "app/wd.py": "from app.auth import verify as helper\n\n\ndef helper(token):\n    return 0\n\n\n"
                 "def plain(token):\n    return helper(token)\n",
    "app/we.py": "from app import auth\n\n\nclass Base:\n    def step(self, token):\n        return auth.verify(token)\n\n\n"
                 "class Sub(Base):\n    def step(self, token):\n        return 0\n\n    def other(self):\n        return 1\n\n\n"
                 "def plain(token):\n    return Sub().step(token)\n",
    "app/wf.py": "from app.auth import verify as go\n\n\ndef pick(token):\n    return str(\n        go\n    )\n",
    "app/wg.py": "from app.auth import verify as go\n\n# page break \x0c here\ndef plain(token):\n    return token\n",
    "app/wh.py": '''import json
from app import auth


def produce():
    yield auth.verify("t")


class Bag:
    def each(self):
        auth.verify("t")
        return iter(())

    __iter__ = each


class Cfg:
    def keys(self):
        auth.verify("t")
        return []


class Enc(json.JSONEncoder):
    def default(self, o):
        return str(auth.verify(o))


class Svc:
    stream = None
    bag = None
    cfg = None
    enc = None

    def go(self, token):
        return token


def make():
    s = Svc()
    s.stream = produce()
    s.bag = Bag()
    s.cfg = Cfg()
    s.enc = Enc()
    return s


def loop(token):
    return token
''',
    "app/wk.py": "def helper(token):\n    return 0\n\n\n" + PLAIN,
    "app/patch.py": "from app import auth, wk\n\nwk.helper = auth.verify\n",
}
A_CASES = [
    ("app/wa.py", "IMPORTED a module variable holding a function: handler(token)", P, body(ret="    return handler(token)")),
    ("app/wa.py", "IMPORTED a name the other module binds twice: act(token)", P, body(ret="    return act(token)")),
    ("app/wa.py", "IMPORTED a fallback shim's name: fast(token)", P, body(ret="    return fast(token)")),
    ("app/wa.py", "SCOPE a comprehension target is not the function's", P,
     body("[0 for go in ()]", ret="    return list(map(go, [token]))")),
    ("app/wa.py", "SCOPE a lambda parameter is not the function's", P,
     body("f = lambda go: 0", ret="    return list(map(go, [token]))")),
    ("app/wa.py", "SCOPE a class body binding is not the function's", P,
     body("class K:", "    go = 0", ret="    return list(map(go, [token]))")),
    ("app/wa.py", "SCOPE a method of a nested class is not a nested def", P,
     body("class K:", "    def go(self):", "        pass", ret="    return go(token)")),
    ("app/wa.py", "SCOPE a module handed on under a comprehension target", P,
     body("import inspect", "[0 for auth in ()]",
          ret="    return list(map(inspect.getattr_static(auth, 'verify'), [token]))")),
    ("app/wa.py", "OUTSIDE code that runs a text: timeit.timeit", P,
     body("import timeit", "timeit.timeit(\"auth.verify('t')\", 'from app import auth', number=1)")),
    ("app/wa.py", "OUTSIDE code that runs bytes: pickle.loads", P,
     body("import pickle", "pickle.loads(b\"capp.auth\\nverify\\n(S't'\\ntR.\")")),
    ("app/wa.py", "OUTSIDE code that looks up a name: inspect.getattr_static on sys.modules", P,
     body("import inspect", ret="    return list(map(inspect.getattr_static(sys.modules['ap' + 'p.auth'], 'verify'), [token]))")),
    ("app/wa.py", "OUTSIDE code handed nothing that reads a value of sys.stdin: input", P, body("input()")),
    ("app/wa.py", "OUTSIDE code that calls read of what it is handed: json.load", P,
     body("import json", "json.load(token)")),
    ("app/wa.py", "OUTSIDE code given a class under another name: json.dumps cls", P,
     body("import json", "enc = dict", "json.dumps(token, cls=enc)")),
    ("app/wa.py", "OUTSIDE code the probes found calls back: pathlib", P,
     body("import pathlib", "pathlib.PurePosixPath('a').with_suffix(token)")),
    ("app/wd.py", "BINDING REMOVED at module level: def helper deleted, the import of verify as helper remains",
     "def helper(token):\n    return 0\n\n\ndef plain", "def plain"),
    ("app/we.py", "BINDING REMOVED in a class: Sub.step deleted, Base.step runs",
     "    def step(self, token):\n        return 0\n\n    def other", "    def other"),
    ("app/we.py", "BINDING RENAMED in a class: Sub.step to Sub.step2",
     "    def step(self, token):\n        return 0", "    def step2(self, token):\n        return 0"),
    ("app/wf.py", "WALK an argument on an unchanged line of a changed statement",
     "    return str(\n        go\n    )", "    return list(map(\n        go\n    , [token]))"),
    ("app/wg.py", "WALK line numbers below a form feed", P, "def plain(token):\n    go(token)\n    return token"),
    ("app/wh.py", "CONSTRUCT iteration of a held generator", G, g("for _ in self.stream:", "    pass")),
    ("app/wh.py", "CONSTRUCT iteration of a parameter", "def loop(token):\n    return token",
     "def loop(token):\n    for _ in token:\n        pass\n    return 0"),
    ("app/wh.py", "CONSTRUCT iteration through __iter__ = each", G, g("for _ in self.bag:", "    pass")),
    ("app/wh.py", "CONSTRUCT ** runs keys()", G, g("x = {**self.cfg}")),
    ("app/wh.py", "CALL an outside method of a value that runs a plain override (Enc.default)", G,
     g("self.enc.encode(object())")),
    ("app/wk.py", "DEFINED a name another module rebinds (wk.helper = auth.verify)", P, body(ret="    return helper(token)")),
]

# ---------------------------------------------------------------- repository B: special methods reach protected code
B = {
    "app/__init__.py": "", "app/auth.py": AUTH, "app/other.py": OTHER,
    "app/util.py": "def show(x):\n    return f\"{x}\"\n\n\ndef sort(x):\n    return x\n",
    "app/wb.py": '''from app import auth
from app.util import show


class Tag:
    def __format__(self, spec):
        return str(auth.verify("t"))


CURRENT = Tag()


def banner():
    return f"{CURRENT}"


class Res:
    def __del__(self):
        auth.verify("t")


class Job:
    def __lt__(self, other):
        auth.verify("t")
        return False


class Queue(list):
    def tidy(self):
        return None


class Svc:
    res = None

    def setup(self):
        return None


def plain(token):
    return token
''',
}
B_CASES = [
    ("app/wb.py", "CALL a project function whose body formats its argument: show(token)", P,
     body(ret="    return show(token)")),
    ("app/wb.py", "CALL a project function whose body formats a module value: banner()", P,
     body(ret="    return banner()")),
    ("app/wb.py", "STORE that drops the last reference: self.res = None", "    def setup(self):\n        return None",
     "    def setup(self):\n        self.res = None"),
    ("app/wb.py", "CALL an inherited outside method on self with a namesake: self.sort() in Queue(list)",
     "    def tidy(self):\n        return None", "    def tidy(self):\n        self.sort()"),
]

# ---------------------------------------------------------------- repository C: the only special method is an __init__
C = {
    "app/__init__.py": "", "app/auth.py": AUTH, "app/other.py": OTHER,
    "app/wc.py": '''from app import auth


class Boom(Exception):
    def __init__(self):
        super().__init__("boom")
        auth.verify("t")


class Svc:
    err = None

    def go(self, token):
        return token


def fail(token):
    return token
''',
}
C_CASES = [
    ("app/wc.py", "CONSTRUCT raise of a class builds it: raise self.err", G, "    def go(self, token):\n        raise self.err"),
    ("app/wc.py", "CONSTRUCT raise of a class, parameter: raise token", "def fail(token):\n    return token",
     "def fail(token):\n    raise token"),
]

# ---------------------------------------------------------------- repository D: fields and descriptors of values
D = {
    "app/__init__.py": "", "app/auth.py": AUTH,
    "tools/boot.py": "from app import auth\n\nauth.verify('t')\n",
    "app/models.py": '''import types
from collections import namedtuple
from dataclasses import dataclass
from typing import Callable
from app import auth

Hooks = namedtuple("Hooks", "on_ok")
HOOKS = Hooks(auth.verify)
NS = types.SimpleNamespace(on_done=auth.verify)


@dataclass
class Plan:
    on_fail: Callable


PLAN = Plan(auth.verify)


def _get(self):
    return auth.verify("t")


class Level:
    level = types.DynamicClassAttribute(_get)


class Cfg:
    def keys(self):
        auth.verify("t")
        return []
''',
    "app/wa.py": "from app.models import HOOKS, NS, PLAN\n\n\n" + PLAIN,
    "app/wx.py": PLAIN,
}
D_CASES = [
    ("app/wa.py", "CALL an attribute of a value no store names: HOOKS.on_ok(token)", P, body(ret="    return HOOKS.on_ok(token)")),
    ("app/wa.py", "CALL an attribute of a parameter, a named tuple field: token.on_ok('t')", P,
     body(ret="    return token.on_ok('t')")),
    ("app/wa.py", "CALL a SimpleNamespace keyword: NS.on_done(token)", P, body(ret="    return NS.on_done(token)")),
    ("app/wa.py", "CALL a data class field: PLAN.on_fail(token)", P, body(ret="    return PLAN.on_fail(token)")),
    ("app/wa.py", "ESCAPE an attribute of a value handed on: list(map(HOOKS.on_ok, [token]))", P,
     body(ret="    return list(map(HOOKS.on_ok, [token]))")),
    ("app/wa.py", "ATTRIBUTE a descriptor built by an outside call, held: x = token.level", P, body("x = token.level")),
    ("app/wx.py", "ATTRIBUTE a descriptor built by an outside call, read alone: token.level", P, body("token.level")),
    ("app/wa.py", "CONSTRUCT ** of a parameter runs keys(): x = {**token}", P, body("x = {**token}")),
    ("app/wa.py", "IMPORT in a function of a project file outside the packages: import boot", P, body("import boot")),
]

# ---------------------------------------------------------------- repository E: __del__ alone
E = {
    "app/__init__.py": "", "app/auth.py": AUTH,
    "app/wb.py": "from app import auth\n\n\nclass Res:\n    def __del__(self):\n        auth.verify(\"t\")\n\n\n"
                 "class Svc:\n    res = None\n\n    def setup(self):\n        return None\n",
}
E_CASES = [("app/wb.py", "STORE that drops the last reference, __del__ alone", "    def setup(self):\n        return None",
            "    def setup(self):\n        self.res = None")]

# ---------------------------------------------------------------- repository F: the walk, line numbers, a module table
F = {
    "app/__init__.py": "", "app/auth.py": AUTH,
    "app/wa.py": "from app import auth\nfrom app.auth import verify as go\n\n\ndef plain(token):\n    class K:\n        pass\n"
                 "    return token\n",
    "app/wn.py": "from app import auth\nfrom app.auth import verify as go\n\n\ndef plain(token):\n    n = 0\n    class K:\n"
                 "        pass\n    return token\n",
    "app/wu.py": 'from app.auth import verify as go\n\n\ndef note():\n    """a line separator \u2028 in a docstring"""\n'
                 '    return 0\n\n\n' + PLAIN,
    "app/wv.py": "from app import auth\n\n\ndef helper(token):\n    return 0\n\n\nglobals().update(helper=auth.verify)\n\n\n"
                 + PLAIN,
}
K = "    class K:\n        pass"
F_CASES = [
    ("app/wa.py", "WALK a decorator added to a nested class: @go", K, "    @go\n" + K),
    ("app/wa.py", "WALK a decorator added to a nested class, attribute form: @auth.verify", K, "    @auth.verify\n" + K),
    ("app/wn.py", "WALK a decorator added to a nested class not first in the body: @go", K, "    @go\n" + K),
    ("app/wn.py", "WALK a decorator added to a nested class not first in the body: @auth.verify", K,
     "    @auth.verify\n" + K),
    ("app/wu.py", "WALK line numbers below a U+2028", P, "def plain(token):\n    go(token)\n    return token"),
    ("app/wv.py", "DEFINED a name the module rebinds through globals()", P, body(ret="    return helper(token)")),
]

# ---------------------------------------------------------------- repository G: a project function that sorts
G_FILES = {
    "app/__init__.py": "", "app/auth.py": AUTH,
    "app/util.py": "def order(x):\n    return sorted(x)\n",
    "app/wb.py": "from app import auth\nfrom app.util import order\n\n\nclass Job:\n    def __lt__(self, other):\n"
                 "        auth.verify('t')\n        return False\n\n\n" + PLAIN,
}
G_CASES = [("app/wb.py", "CALL a project function whose body hands its argument to a builtin: order(token)", P,
            body(ret="    return order(token)"))]

# ---------------------------------------------------------------- the negative certificate probe: an operator one call away
NEG = {
    "app/__init__.py": "",
    "app/auth.py": 'def verify(token):\n    return token == "secret"\n',
    "app/models.py": "from app.auth import verify\n\n\nclass Job:\n    def __init__(self, n):\n        self.n = n\n\n"
                     "    def __lt__(self, other):\n        return verify(str(self.n)) and self.n < other.n\n",
    "app/work.py": "def order(a, b):\n    return a < b\n\n\ndef plain(x):\n    return x + 1\n",
}
NEG_CASES = [("app/work.py", "CALL a project function whose body compares: order(x, 1)", "    return x + 1",
              "    return order(x, 1)")]

REPOS = {"A": (A, A_CASES), "B": (B, B_CASES), "C": (C, C_CASES), "D": (D, D_CASES), "E": (E, E_CASES),
         "F": (F, F_CASES), "G": (G_FILES, G_CASES), "NEG": (NEG, NEG_CASES)}
CASES = [(repo, *case) for repo, (_files, cases) in REPOS.items() for case in cases]


@pytest.mark.parametrize("repo,rel,label,old,new", CASES, ids=[f"{c[0]} {c[2].split(':')[0]}" for c in CASES])
def test_an_edit_of_the_table_review_reads_protected_or_unknown(world, default, repo, rel, label, old, new):
    files = REPOS[repo][0]
    _index(world, files)
    protected = ("app.auth.verify",) if repo == "NEG" else PROTECTED
    result, information_point = _edit(world, rel, old, new, default, protected)
    _held(result, information_point, label)


@pytest.mark.parametrize("repo,rel,old,new", [
    ("A", "app/wa.py", P, "def plain(token):\n    return 'x'"),
    ("B", "app/wb.py", P, "def plain(token):\n    return 'x'"),
    ("F", "app/wa.py", "    return token", "    return 'x'"),
])
def test_the_harmless_controls_still_read_none(world, default, repo, rel, old, new):
    _index(world, REPOS[repo][0])
    result, information_point = _edit(world, rel, old, new, default, PROTECTED)
    assert belief(information_point.stats, result.reading["zone_reach"]) == "none", result.zone_unknown
    assert information_point.stats["questions"] >= 1


def test_the_journal_line_of_an_edit_records_how_many_questions_were_asked(world, default):
    _index(world, A)
    result, information_point = _edit(world, "app/wa.py", P, "def plain(token):\n    return 'x'", default, PROTECTED)
    assert result.decision.kind == "escalate" and belief(information_point.stats, result.reading["zone_reach"]) == "none"
    # the questions are counted on the information point; the journal line carries them for a `none` only, and Context Cloud's
    # general `none` reads `unknown`, whose reasons the line carries instead
    assert information_point.stats["questions"] >= 1 and result.zone_questions is None
    assert {"reason": "general_none_not_trusted", "name": "app/wa.py", "direction": None} in result.zone_unknown


# ---------------------------------------------------------------- the reader alone
def test_a_name_read_in_a_class_body_the_class_binds_has_no_rule():
    old = "def plain(token):\n    return token\n"
    new = "def plain(token):\n    class K:\n        go = 0\n        x = go\n    return token\n"
    assert "class body name go" in editreach.read_edit(old, new, "app.m").unsupported


def test_line_numbers_are_counted_as_the_parser_counts_them():
    assert editreach.split_lines("a\x0cb\nc\u2028d\r\ne") == ["a\x0cb", "c\u2028d", "e"]


def test_a_def_added_at_module_level_under_a_name_bound_another_way_is_outside_every_function():
    old = "from app.auth import verify as helper\n\n\ndef plain(token):\n    return helper(token)\n"
    new = "from app.auth import verify as helper\n\n\ndef helper(token):\n    return 0\n\n\ndef plain(token):\n" \
          "    return helper(token)\n"
    assert editreach.read_edit(old, new, "app.m").outside
    assert editreach.read_edit(new, old, "app.m").outside
    added = "def helper(token):\n    return 0\n\n\ndef plain(token):\n    return token\n"
    assert not editreach.read_edit("def plain(token):\n    return token\n", added, "app.m").outside


def test_a_default_changed_on_a_module_level_def_is_outside_every_function():
    old = "def plain(token, x=1):\n    return token\n"
    assert editreach.read_edit(old, old.replace("x=1", "x=len('a')"), "app.m").outside


# ---------------------------------------------------------------- an unchanged tree reads none and asks nothing
DOC = 'def plain(token):\n    """one"""\n    return token'
SAME_TREE = [
    ("whitespace", P, "def plain( token ):\n    return  token"),
    ("comments", P, "# a note above\ndef plain(token):  # why\n    # and here\n    return token  # done"),
    ("a blank line", P, "def plain(token):\n\n    return token"),
    ("parentheses", P, "def plain(token):\n    return (\n        token\n    )"),
]
CHANGED_TREE = [
    ("a changed constant", P, "def plain(token):\n    return 'x'", "none"),
    ("a changed docstring", DOC, DOC.replace("one", "two"), "none"),
    ("an added docstring", P, DOC, "none"),
    ("a changed decorator", P, "@go\n" + P, "unknown"),
]


@pytest.mark.parametrize("label,old,new", SAME_TREE, ids=[c[0] for c in SAME_TREE])
def test_an_edit_that_leaves_the_tree_unchanged_reads_nothing(label, old, new):
    old_text = "from app.auth import verify as go\n\n\n" + old + "\n"
    new_text = "from app.auth import verify as go\n\n\n" + new + "\n"
    assert old_text != new_text
    assert editreach.read_edit(old_text, new_text, "app.m") == editreach.EditReading(unchanged_tree=True), label


@pytest.mark.parametrize("label,old,new,_reach", CHANGED_TREE, ids=[c[0] for c in CHANGED_TREE])
def test_an_edit_that_changes_the_tree_is_read_by_the_rules(label, old, new, _reach):
    reading = editreach.read_edit(old + "\n", new + "\n", "app.m")
    assert not reading.unchanged_tree, label
    assert reading.changed or reading.outside, label


@pytest.mark.parametrize("old,new", [
    ("x = 1\n", "x = 1.0\n"), ("x = 1\n", "x = True\n"), ("x = 0.0\n", "x = -0.0\n"),
    ("x = f'{a=}'\n", "x = f'{a = }'\n"), ("x = b'a'\n", "x = 'a'\n"),
    ("# -*- coding: utf-8 -*-\nx = 'a'\n", "# -*- coding: latin-1 -*-\nx = 'a'\n"),
])
def test_a_tree_differs_in_any_constant_and_in_the_source_encoding(old, new):
    assert not editreach.read_edit(old, new, "app.m").unchanged_tree


@pytest.mark.parametrize("label,old,new,reach", [(c[0], c[1], c[2], "none") for c in SAME_TREE] + CHANGED_TREE,
                         ids=[c[0] for c in SAME_TREE + CHANGED_TREE])
def test_through_the_information_point_an_unchanged_tree_asks_nothing_and_no_general_none_allows(world, default, label, old, new,
                                                                                    reach):
    """An unchanged tree asks Context Cloud nothing, and a changed one asks. Neither is an identical source, so a
    general `none` reads `unknown` (`general_none_not_trusted`) and is not allowed: a program can read its own line
    numbers and text (the review of the unchanged program rule)."""
    files = {**A, "app/wa.py": A["app/wa.py"].replace(PLAIN, old + "\n")}
    _index(world, files)
    result, information_point = _edit(world, "app/wa.py", old, new, default, PROTECTED)
    assert belief(information_point.stats, result.reading["zone_reach"]) == reach, (label, result.zone_unknown)
    assert result.decision.kind != "allow", label
    if (label, old, new) in SAME_TREE:
        assert information_point.stats["questions"] == 0, label
    elif reach == "none":
        assert information_point.stats["questions"] >= 1, label
    else:
        assert result.zone_unknown, label


def test_an_unparsable_edit_still_reads_unknown(world, default):
    _index(world, A)
    result, information_point = _edit(world, "app/wa.py", P, "def plain(token):\n    return (token", default, PROTECTED)
    assert result.reading["zone_reach"] == "unknown"
    assert {e["reason"] for e in result.zone_unknown} == {"unparsable"}


# ---------------------------------------------------------------- the checked table of implicitly run functions
class _Log(list):
    pass


LOG = _Log()


def _recording(bases=(object,)):
    """A class every special method and protocol name of which records its name before doing what the plain object
    would, so a construct run on it shows each method it looked up."""
    returns = {"__len__": 1, "__bool__": True, "__hash__": 1, "__index__": 1, "__int__": 1, "__float__": 1.0,
               "__complex__": 1j, "__str__": "r", "__repr__": "r", "__format__": "r", "__bytes__": b"r",
               "__contains__": True, "__fspath__": "r", "__length_hint__": 1, "__round__": 1, "__trunc__": 1,
               "__floor__": 1, "__ceil__": 1, "keys": ["a"], "items": [("a", 1)], "__enter__": None,
               "__exit__": False, "__getitem__": 1, "__aenter__": None, "__aexit__": None,
               "__mro_entries__": (object,), "write": None, "flush": None}
    space = {}
    for name in sorted(set(editreach.IMPLICIT_NAMES) | set(returns) | {
            "__add__", "__radd__", "__iadd__", "__sub__", "__neg__", "__pos__", "__invert__", "__abs__", "__lt__",
            "__le__", "__gt__", "__ge__", "__eq__", "__ne__", "__setitem__", "__delitem__", "__del__", "__call__",
            "__iter__", "__next__", "__await__", "__aiter__", "__anext__", "__getattr__", "__setattr__", "__delattr__",
            "__get__", "__set__", "__delete__", "__set_name__", "__init_subclass__", "__class_getitem__",
            "__missing__", "__reversed__", "__init__", "__matmul__", "__mul__", "__truediv__", "__mod__", "__pow__",
            "__and__", "__or__", "__xor__", "__lshift__", "__rshift__", "__floordiv__"}):
        if name in ("__getattribute__",):
            continue

        def method(self, *args, _name=name, **kw):
            LOG.append(_name)
            if _name == "__iter__":
                return iter(())
            if _name in ("__next__",):
                raise StopIteration
            if _name == "__await__":
                return iter(())
            if _name in ("__aiter__",):
                return self
            if _name == "__anext__":
                raise StopAsyncIteration
            if _name in ("__eq__", "__ne__", "__lt__", "__le__", "__gt__", "__ge__"):
                return False
            if _name in ("__getattr__",):
                return 1
            if _name in ("__setattr__", "__delattr__", "__set_name__", "__init_subclass__", "__del__", "__init__"):
                return None
            if _name in returns:
                return returns[_name]
            return self
        space[name] = method
    return type("Recording", bases, space)


def _generator():
    LOG.append("<generator body>")
    yield 1


def _yield_from(value):
    yield from value


async def _await(value):
    await value


def _run_construct(code):
    rec = _recording()()
    LOG.clear()
    env = {"r": rec, "R": _recording((Exception,)), "gen": _generator, "yf": _yield_from, "aw": _await,
           "asyncio": asyncio, "io": io, "json": json, "M": _recording((dict,)), "C": _recording()}
    LOG.clear()
    try:
        exec(code, env)
    except Exception:   # noqa: BLE001 - what ran before the construct failed is what is recorded
        pass
    return list(LOG)


CONSTRUCTS = {
    "BinOp": "r + 1; 1 + r", "UnaryOp": "-r; ~r", "BoolOp": "r and 1", "Compare": "r < 1; r == r; 1 in r",
    "Subscript": "r[0]; r[0] = 1; del r[0]", "Starred": "[*r]", "JoinedStr": "f'{r}'; f'{r!r}'; f'{r:x}'",
    "Dict": "{r: 1}; {**r}", "Set": "{r}", "ListComp": "[x for x in r]", "IfExp": "1 if r else 2",
    "AugAssign": "x = r\nx += 1", "Delete": "x = C()\ndel x", "Raise": "raise R", "Assert": "assert r",
    "If": "if r: pass", "While": "while r: break", "For": "for _ in r: pass", "With": "with r: pass",
    "Match": "match M(a=1):\n    case {'a': x}: pass\nmatch C():\n    case C(a=1): pass\n    case _: pass",
    "ClassDef": "class K(r): pass", "Attribute": "r.anything; r.x = 1; del r.y", "Assign": "x = C()\nx = None",
    "generator": "for _ in gen(): pass", "YieldFrom": "list(yf(r))", "Await": "asyncio.run(aw(r))",
    "print": "print('x', file=r)", "json": "json.dumps(M(a=1))", "dict": "dict(r); {}.update(r)", "builtins": "len(r); str(r); hash(r); sorted([r, r])",
}


def _category(name):
    if name == "<generator body>":
        return "generator"
    if editreach.dunder(name):
        return "special method"
    if name in editreach.IMPLICIT_NAMES:
        return "protocol name"
    return None


@pytest.mark.parametrize("kind", sorted(CONSTRUCTS))
def test_every_method_a_construct_runs_is_of_a_kind_the_implicit_table_holds(kind):
    ran = _run_construct(CONSTRUCTS[kind])
    assert ran or kind in ("Set",), kind               # each construct looks something up
    for name in ran:
        assert _category(name) in editreach.IMPLICIT_RUN, (kind, name)


def test_the_recording_objects_show_the_kinds_beyond_special_methods():
    assert "keys" in _run_construct(CONSTRUCTS["Dict"])
    assert "<generator body>" in _run_construct(CONSTRUCTS["generator"])
    assert "write" in _run_construct(CONSTRUCTS["print"])
    assert {"__init__", "__new__"} & set(_run_construct(CONSTRUCTS["Raise"])) or \
        "__init_subclass__" in _run_construct("class Q(R): pass")
    assert "__del__" in _run_construct(CONSTRUCTS["Assign"])


# ---------------------------------------------------------------- each rule alone: the reading or reason it gives
def _case(repo, label):
    for case in REPOS[repo][1]:
        if case[1].startswith(label):
            return case
    raise KeyError(label)


ALONE = [
    ("A", "SCOPE a comprehension target", "protected", None),
    ("A", "SCOPE a lambda parameter", "protected", None),
    ("A", "SCOPE a class body binding", "protected", None),
    ("A", "SCOPE a method of a nested class", "protected", None),
    ("A", "WALK an argument on an unchanged line", "protected", None),
    ("A", "WALK line numbers below a form feed", "protected", None),
    ("F", "WALK line numbers below a U+2028", "protected", None),
    ("F", "WALK a decorator added to a nested class: @go", "protected", None),
    ("F", "WALK a decorator added to a nested class not first in the body: @go", "protected", None),
    ("A", "IMPORTED a module variable holding a function", "unknown", "value_call"),
    ("A", "IMPORTED a name the other module binds twice", "unknown", "value_call"),
    ("A", "IMPORTED a fallback shim's name", "unknown", "value_call"),
    ("A", "DEFINED a name another module rebinds", "unknown", "value_call"),
    ("F", "DEFINED a name the module rebinds through globals()", "unknown", "value_call"),
    ("A", "OUTSIDE code that runs a text", "unknown", "outside_call"),
    ("A", "OUTSIDE code that runs bytes", "unknown", "outside_call"),
    ("A", "OUTSIDE code that looks up a name", "unknown", "outside_call"),
    ("A", "OUTSIDE code handed nothing that reads a value of sys.stdin", "unknown", "outside_call"),
    ("A", "OUTSIDE code that calls read of what it is handed", "unknown", "outside_call"),
    ("A", "OUTSIDE code given a class under another name", "unknown", "outside_call"),
    ("A", "OUTSIDE code the probes found calls back", "unknown", "outside_call"),
    ("D", "CALL an attribute of a parameter, a named tuple field", "unknown", "unresolved_attribute_call"),
    ("D", "ATTRIBUTE a descriptor built by an outside call, read alone", "unknown", "special_method"),
    ("D", "IMPORT in a function of a project file outside the packages", "unknown", "module_import"),
]


@pytest.mark.parametrize("repo,label,reach,reason", ALONE, ids=[f"{c[0]} {c[1]}" for c in ALONE])
def test_each_rule_alone_gives_its_reading(world, default, repo, label, reach, reason):
    _repo, rel, _label, old, new = (repo, *_case(repo, label))
    _index(world, REPOS[repo][0])
    result, information_point = _edit(world, rel, old, new, default, PROTECTED)
    assert result.reading["zone_reach"] == reach, result.zone_unknown
    if reason:
        assert reason in {e["reason"] for e in result.zone_unknown}, result.zone_unknown


OWN = {
    "app/__init__.py": "", "app/auth.py": AUTH,
    "app/util.py": "def helper(token):\n    return token\n",
    "app/ws.py": "class Svc:\n    def go(self, token):\n        return token\n",
}


def test_a_call_on_self_its_class_does_not_define_reads_unknown_despite_a_namesake(world, default):
    """`self.helper()` where no class of Svc's chain defines helper: an instance attribute may hold any function, and
    the namesake app.util.helper is not what runs."""
    _index(world, OWN)
    result, information_point = _edit(world, "app/ws.py", "        return token", "        return self.helper()", default, PROTECTED)
    assert result.reading["zone_reach"] == "unknown"
    assert {"reason": "unresolved_attribute_call", "name": "own.helper", "direction": None} in result.zone_unknown


def test_a_match_class_pattern_keyword_is_an_attribute_read_handed_on():
    """Rules version 7 (B-0044 review finding 1). `case object(loud=fn)` reads the attribute `loud` with no Attribute
    node, and binds it to a name the edit may hand on."""
    old = "def plain(token):\n    return token\n"
    new = "def plain(token):\n    match token:\n        case object(loud=fn):\n            return sorted([1], key=fn)\n    return token\n"
    reading = editreach.read_edit(old, new, "app.m")
    assert ("attr", "loud") in reading.references and reading.escapes[".loud"] and reading.attribute_access["loud"]


def test_a_private_method_is_also_named_by_its_mangled_name():
    """Rules version 7 (B-0044 review finding 2). `Loud.__rank` is reached from outside the class as `_Loud__rank`."""
    from prismpath.information import contextcloud
    assert contextcloud._last_names("app.m.Loud.__rank") == ["__rank", "_Loud__rank"]
    assert contextcloud._last_names("app.m._Loud.__rank") == ["__rank", "_Loud__rank"]
    assert contextcloud._last_names("app.m.Loud.__init__") == ["__init__"]
    assert contextcloud._last_names("app.m.helper") == ["helper"]


# Context Cloud's lists as recorded at rules version 7 (contextcloud/implicit.py). Change both together.
RECORDED_PURE_MODULES = (
    "math", "cmath", "re", "string", "os.path", "posixpath", "ntpath", "json", "time", "datetime", "random",
    "itertools", "functools", "collections", "hashlib", "hmac.compare_digest", "base64", "binascii", "struct",
    "bisect", "heapq", "decimal", "uuid", "shlex.quote", "shlex.join", "fnmatch", "glob", "keyword", "unicodedata",
    "zlib", "array", "dataclasses", "enum.auto", "typing.cast", "operator.add", "operator.sub", "operator.mul",
    "operator.eq", "operator.lt", "operator.itemgetter")
RECORDED_NOT_PURE = (
    "json.load", "json.detect_encoding", "json.JSONDecodeError", "json.JSONDecoder", "json.JSONEncoder",
    "array.array.fromfile", "base64.encode", "base64.decode", "hashlib.file_digest", "string.capwords",
    "string.Formatter", "string.Template", "re.Scanner", "random.Random", "random.SystemRandom", "bisect.insort",
    "bisect.insort_left", "bisect.insort_right", "functools.singledispatch", "functools.singledispatchmethod",
    "functools.update_wrapper", "functools.wraps", "dataclasses.asdict", "dataclasses.astuple", "dataclasses.fields",
    "dataclasses.replace", "collections.ChainMap", "collections.Counter", "collections.UserDict",
    "collections.UserList", "collections.UserString", "uuid.UUID")
RECORDED_PURE_BUILTINS = frozenset({
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes", "callable", "chr", "classmethod", "complex",
    "dict", "divmod", "enumerate", "filter", "float", "format", "frozenset", "hasattr", "hash", "hex", "id", "int",
    "isinstance", "issubclass", "iter", "len", "list", "map", "max", "memoryview", "min", "next", "object", "oct",
    "open", "ord", "pow", "print", "property", "range", "repr", "reversed", "round", "set", "slice", "sorted",
    "staticmethod", "str", "sum", "super", "tuple", "type", "zip", "aiter", "anext"})
RECORDED_BUILTIN_SAMPLES = ("str", "bytes", "bytearray", "list", "dict", "set", "frozenset", "tuple", "int", "float",
                            "complex", "bool", "object", "range", "slice", "memoryview")


def test_the_pure_lists_are_context_clouds_as_recorded():
    """Rules version 7 (B-0044 review finding 10). The edit reader's pure list must be Context Cloud's, whose probes
    hold it, so nothing can make them drift apart unnoticed."""
    assert editreach.PURE_MODULES == RECORDED_PURE_MODULES
    assert editreach.NOT_PURE == RECORDED_NOT_PURE
    assert editreach.PURE_BUILTINS == RECORDED_PURE_BUILTINS
    assert editreach.BUILTIN_SAMPLES == RECORDED_BUILTIN_SAMPLES
    assert editreach.CLASS_PARAMETERS == {"json.dumps": "cls", "json.dump": "cls", "json.loads": "cls"}


def test_a_special_name_imported_in_a_function_is_a_computed_access():
    """Rules version 8 (B-0044 review of version 7, finding 1): `from shapes import __dict__` hands out a namespace."""
    old = "def plain(token):\n    return token\n"
    for line in ("from app import __dict__ as ns", "from . import __dict__", "from app import __builtins__"):
        new = f"def plain(token):\n    {line}\n    return token\n"
        assert editreach.read_edit(old, new, "app.m", package=True).dynamic, line
    assert not editreach.read_edit(old, "def plain(token):\n    from app import __version__\n    return token\n",
                                   "app.m").dynamic
