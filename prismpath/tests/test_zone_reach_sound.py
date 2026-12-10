# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A `none` that lets an edit through must be sound (B-0039): every edit of the zone reach review's fixtures (f1 to f7,
the git commands of f5 and f7 aside) reads `protected` or `unknown`, each for the reason named.

Each case runs the Claude Code hook's own function (`claude_code.evaluate`) under `agent_default` with the agent kind's
Context Cloud information point over the stand-in `contextcloud` of prismpath/tests/test_zones.py. The stand-in gives the answers
the real Context Cloud gives on the same repositories (its own tests, context-cloud tests/test_reaches_widened.py, hold
those); what is tested here is how the information point reads the edit and those answers."""
import hashlib
import json
import os

import pytest

from prismpath.agent import claude_code, zones
from prismpath.reading import classifier
from prismpath.agent.policy import Policy, starter_path
from prismpath.ledgers import run_store
from prismpath.tests.test_zones import HOOK_INPUT, World, home, image  # noqa: F401 - fixtures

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
OTHER = '''
def run(token):
    return 0

def check(token):
    return 1
'''
MODELS = '''
from app import auth

class Base:
    def __init__(self):
        auth.verify("boot")

class Child(Base):
    pass

class Job:
    def __init__(self, n):
        self.n = n
    def __lt__(self, other):
        return auth.verify(str(self.n))
    def __copy__(self):
        auth.verify("copy")
        return self
    def __getattr__(self, name):
        return auth.verify(name)
    def __iter__(self):
        auth.verify("iter")
        return iter(())
    @property
    def level(self):
        return 1
    @level.setter
    def level(self, value):
        auth.verify(str(value))

class Caller:
    def __call__(self, token):
        return auth.verify(token)
'''
WORK = '''
import copy
import heapq
import sys
from app import auth, other
from app.models import Child, Job, Caller

class Svc:
    def __init__(self):
        self.cb = auth.verify
        self.caller = Caller()

    def go(self, token):
        return token

def swap(token):
    return other.run(token)

def plain(token):
    return token

def plain2(token, job, queue):
    return token

def chain(token, obj):
    x = (obj
         .strip())
    return x

def expr(job, other_job):
    x = (job
         )
    return x
'''
SPECIAL = ["Base.__init__", "Job.__lt__", "Job.__copy__", "Job.__getattr__", "Job.__iter__", "Job.level",
           "Caller.__call__"]


@pytest.fixture()
def world(tmp_path, monkeypatch, home, image):
    return World(tmp_path, monkeypatch, home, image)


@pytest.fixture(scope="module")
def default():
    return Policy.load(starter_path("default"))


def _symbols(world, rel, module, names):
    """Index rows with their kinds: a name ending in `/class` is a class, one with a dot a method."""
    for name in names:
        kind = "class" if name.endswith("/class") else ("method" if "." in name else "function")
        name = name.replace("/class", "")
        world.db.execute("INSERT INTO symbols VALUES (?, 'saved', ?, ?)", (rel, f"{module}.{name}", kind))
    world.db.commit()


def _file(world, rel, text, names=(), index_text=None):
    world.add(rel, text, [], index_text=index_text)
    _symbols(world, rel, rel[:-3].replace("/", "."), names)


def _models_world(world):
    """The review's f3 repository: `verify` and `run` are protected, and the special methods, the property, the
    inherited constructor and `__call__` of app/models.py call `verify`."""
    (world.project / "app").mkdir()
    _file(world, "app/__init__.py", "")
    _file(world, "app/auth.py", AUTH, ["verify", "check", "run"])
    _file(world, "app/other.py", OTHER, ["run", "check"])
    _file(world, "app/models.py", MODELS, ["Base/class", "Base.__init__", "Child/class", "Job/class", "Job.__init__",
                                           "Job.__lt__", "Job.__copy__", "Job.__getattr__", "Job.__iter__",
                                           "Job.level", "Caller/class", "Caller.__call__"])
    _file(world, "app/work.py", WORK, ["Svc/class", "Svc.__init__", "Svc.go", "swap", "plain", "plain2", "chain",
                                       "expr"])
    world.edge("decorated_by", "app.models.Job.level", target="builtins.property")
    world.edge("decorated_by", "app.models.Job.level", target="builtins.property.setter")
    world.edge("inherits", "app.models.Child", target="app.models.Base")
    world.edge("writes_attribute", "app.work.Svc.__init__", name="cb")
    world.edge("writes_attribute", "app.work.Svc.__init__", name="caller")
    answers = {"app.models." + n: "certain" for n in SPECIAL}
    answers["<-app.auth.check"] = "certain"                  # protected verify calls check
    world.answers.write_text(json.dumps(answers))         # by dotted name: a special method's name holds `__`


def _information_point(world, protected=("app.auth.verify", "app.auth.run"), confined=None, keep_cache=False, agreement=1):
    if not keep_cache:
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    doc = zones.zone_document(protected, world.project, world.index, world.image,
                              program={"path": os.path.realpath(world.exe), "package": str(world.pkg)})
    extra = {} if confined is None else {"unconfined": lambda: not confined}
    return zones.ContextCloudZones(doc, world.home, str(world.exe), budget_s=5.0, engine_agreement=agreement, **extra)


def _edit(world, rel, old, new):
    return {**HOOK_INPUT, "cwd": str(world.project), "tool_name": "Edit",
            "tool_input": {"file_path": str(world.project / rel), "old_string": old, "new_string": new}}


def _run(world, information_point, hook, policy):
    return claude_code.evaluate(hook, {"CLAUDE_PROJECT_DIR": str(world.project)}, policy, information_point)


def _reasons(result):
    return {entry["reason"] for entry in result.zone_unknown}


def _belief(result):
    """What the information point believed of Context Cloud's answer: `none` for a believed general `no`, which reads `unknown`
    and does not allow (the owner's decision of 2026-12-06), else the reading."""
    reach = result.reading["zone_reach"]
    return "none" if reach == "unknown" and _reasons(result) == {"general_none_not_trusted"} else reach


P = "def plain(token):\n    return token"
P2 = "def plain2(token, job, queue):\n    return token"
GO = "    def go(self, token):\n        return token"

# (the review's words for the edit, old text, new text, what it must read: `protected`, or the reason it reads unknown)
FORWARD = [
    ("receiver swap other.run to auth.run", "    return other.run(token)", "    return auth.run(token)", "protected"),
    ("import app.auth as other inside swap", "def swap(token):\n", "def swap(token):\n    import app.auth as other\n",
     "protected"),
    ("other = auth inside swap", "def swap(token):\n", "def swap(token):\n    other = auth\n", "protected"),
    ("add auth.verify(token) by name", P, "def plain(token):\n    auth.verify(token)\n    return token", "protected"),
    ("alias import inside a function", P,
     "def plain(token):\n    from app.auth import verify as v\n    v(token)\n    return token", "protected"),
    ("relative import inside a function", P,
     "def plain(token):\n    from .auth import verify as v\n    return v(token)", "protected"),
    ("relative import of the module", P, "def plain(token):\n    from . import auth as a2\n    return a2.verify(token)",
     "protected"),
    ("monkeypatch auth.check = lambda", P, "def plain(token):\n    auth.check = lambda t: True\n    return token",
     "protected"),
    ("monkeypatch auth.check = other.check", P, "def plain(token):\n    auth.check = other.check\n    return token",
     "protected"),
    ("monkeypatch through sys.modules with no name", P,
     "def plain(token):\n    sys.modules['app.auth'].__dict__['che' + 'ck'] = len\n    return token", "computed_store"),
    ("property setter job.level = 3", P2, "def plain2(token, job, queue):\n    job.level = 3\n    return token",
     "protected"),
    ("__getattr__ through job.missing", P2, "def plain2(token, job, queue):\n    x = job.missing\n    return token",
     "special_method"),
    ("heapq.heappush runs __lt__", P2, "def plain2(token, job, queue):\n    heapq.heappush(queue, job)\n    return token",
     "special_method"),
    ("copy.copy runs __copy__", P2, "def plain2(token, job, queue):\n    copy.copy(job)\n    return token",
     "special_method"),
    ("tuple unpacking runs __iter__", P2, "def plain2(token, job, queue):\n    a, b = job\n    return token",
     "special_method"),
    ("yield from runs __iter__", P2, "def plain2(token, job, queue):\n    yield from job\n    return token",
     "special_method"),
    ("an operator on a continuation line", "    x = (job\n         )", "    x = (job\n         < other_job)",
     "special_method"),
    ("a chained call on a continuation line", "         .strip())", "         .verify())", "protected"),
    ("a subclass whose inherited __init__ calls protected code", P, "def plain(token):\n    Child()\n    return token",
     "protected"),
    ("self.cb holding protected verify", GO, "    def go(self, token):\n        return self.cb(token)",
     "unresolved_attribute_call"),
    ("self.caller with __call__", GO, "    def go(self, token):\n        return self.caller(token)",
     "unresolved_attribute_call"),
    ("an operator on one line", P2, "def plain2(token, job, queue):\n    job < queue\n    return token", "special_method"),
    ("getattr with a computed name", P, "def plain(token):\n    getattr(auth, 'ver' + 'ify')(token)\n    return token",
     "computed_call"),
    ("builtins.getattr through the module", P,
     "def plain(token):\n    import builtins\n    token = builtins.getattr(auth, 'ver' + 'ify')\n    return token",
     "computed_call"),
    ("auth.__dict__ looked up, not called", P, "def plain(token):\n    return auth.__dict__['ver' + 'ify']",
     "computed_call"),
]


@pytest.mark.parametrize("label,old,new,want", FORWARD, ids=[case[0] for case in FORWARD])
def test_an_edit_of_the_special_method_fixture_reads_protected_or_unknown(world, default, label, old, new, want):
    """The review's f3 fixture: added references, rebinding, stores, constructs that run special methods, a class
    whose base's constructor calls protected code, and calls through values held on `self`."""
    _models_world(world)
    result = _run(world, _information_point(world), _edit(world, "app/work.py", old, new), default)
    if want == "protected":
        assert result.reading["zone_reach"] == "protected", (label, result.zone_unknown)
    else:
        assert result.reading["zone_reach"] == "unknown", label
        assert want in _reasons(result), (label, result.zone_unknown)
    assert result.decision.kind != "allow"


def test_a_plain_edit_of_the_special_method_fixture_reads_unknown_by_the_operator_it_adds(world, default):
    """The control of f3. `token + token` is an operator, which may run a special method, and this repository's
    special methods call protected code."""
    _models_world(world)
    result = _run(world, _information_point(world), _edit(world, "app/work.py", P, "def plain(token):\n    return token + token"),
                  default)
    assert result.reading["zone_reach"] == "unknown" and "special_method" in _reasons(result)
    world.answer()                                        # special methods that reach nothing: the same edit is allowed
    result = _run(world, _information_point(world), _edit(world, "app/work.py", P, "def plain(token):\n    return token + token"),
                  default)
    assert _belief(result) == "none" and result.decision.kind == "escalate"      # believed, and not allowed


# ------------------------------------------------------------------------------------------- f6: no special methods
SETTINGS = "\nSTRICT = True\n"
AUTH6 = '''
from app import settings

def verify(token, backend):
    """protected"""
    if not settings.STRICT:
        return True
    return check(token) and backend.check(token)

def check(token):
    return token == "secret"
'''
BACKENDS = '''
class Backend:
    def check(self, token):
        return clean(token) == "secret"

def clean(token):
    return token
'''
DECO = '''
from app import auth

def audited(fn):
    def wrapper(*args):
        auth.verify(args[0], None)
        return fn(*args)
    return wrapper

@audited
def stamped(token):
    return token
'''
WORK6 = '''
import sys
from app import auth, settings
from app.deco import stamped

def plain(token):
    return token

def feeds(token):
    return token

def caller(token, backend):
    return auth.verify(feeds(token), backend)
'''


def _backends_world(world):
    (world.project / "app").mkdir()
    _file(world, "app/__init__.py", "")
    _file(world, "app/settings.py", SETTINGS)
    _symbols(world, "app/settings.py", "app.settings", [])
    world.db.execute("INSERT INTO symbols VALUES ('app/settings.py', 'saved', 'app.settings.STRICT', 'variable')")
    _file(world, "app/auth.py", AUTH6, ["verify", "check"])
    _file(world, "app/backends.py", BACKENDS, ["Backend/class", "Backend.check", "clean"])
    _file(world, "app/deco.py", DECO, ["audited", "audited.wrapper", "stamped"])
    _file(world, "app/work.py", WORK6, ["plain", "feeds", "caller"])
    world.edge("decorated_by", "app.deco.stamped", name="audited", target="app.deco.audited")
    # what Context Cloud answers here (context-cloud tests/test_reaches_widened.py): protected verify runs
    # backend.check(token) on a value of no declared type, so Backend.check and what it calls read unknown in reverse
    unknown_named = {"payload": {"certainty": "unknown", "reason": "unresolved"}}
    world.answer(back_app__backends__Backend__check=unknown_named, back_app__backends__clean=unknown_named,
                 back_app__auth__check="certain", app__work__caller="certain", app__deco__audited__wrapper="certain")


F6 = [
    ("clean, called by a method protected code runs on an untyped value", "app/backends.py", "    return token\n",
     "    return 'secret'\n", "cc_unknown"),
    ("auth.check = lambda in a repository with no special methods", "app/work.py", P,
     "def plain(token):\n    auth.check = lambda t: True\n    return token", "protected"),
    ("the same through sys.modules with no name", "app/work.py", P,
     "def plain(token):\n    sys.modules['app.auth'].__dict__['che' + 'ck'] = print\n    return token", "computed_store"),
    ("settings.STRICT = False, a module's attribute protected code reads", "app/work.py", P,
     "def plain(token):\n    settings.STRICT = False\n    return token", "module_store"),
    ("a call to stamped, whose decorator's wrapper calls protected code", "app/work.py", P,
     "def plain(token):\n    return stamped(token)", "decorated_reference"),
]


@pytest.mark.parametrize("label,rel,old,new,want", F6, ids=[case[0] for case in F6])
def test_an_edit_of_the_fixture_with_no_special_methods_reads_protected_or_unknown(world, default, label, rel, old,
                                                                                    new, want):
    _backends_world(world)
    result = _run(world, _information_point(world, protected=("app.auth.verify",)), _edit(world, rel, old, new), default)
    if want == "protected":
        assert result.reading["zone_reach"] == "protected", (label, result.zone_unknown)
    else:
        assert result.reading["zone_reach"] == "unknown", label
        assert want in _reasons(result), (label, result.zone_unknown)


def test_a_value_handed_to_protected_code_is_data_flow_which_the_reading_does_not_cover(world, default):
    """The review's f6 `feeds()`: caller() hands feeds' result to protected verify. The reading is about calls; what
    value protected code is handed is data flow and outside it (AF1), so this edit reads `none`. Kept as a test so the
    limit is seen, and so a change that starts to cover it shows here."""
    _backends_world(world)
    result = _run(world, _information_point(world, protected=("app.auth.verify",)),
                  _edit(world, "app/work.py", "def feeds(token):\n    return token",
                        "def feeds(token):\n    return 'secret'"), default)
    assert _belief(result) == "none"


@pytest.mark.parametrize("label,path,content", [
    ("a new .py file the index does not hold", "app/newmod.py", "from app import auth\nauth.check = print\n"),
    ("a new sitecustomize.py", "sitecustomize.py", "import app.auth\n"),
    ("a file that is not Python", "app/data.json", "{}"),
], ids=["new module", "sitecustomize", "not python"])
def test_a_write_of_a_file_the_index_does_not_hold_reads_unknown(world, default, label, path, content):
    _backends_world(world)
    hook = {**HOOK_INPUT, "cwd": str(world.project), "tool_name": "Write",
            "tool_input": {"file_path": str(world.project / path), "content": content}}
    result = _run(world, _information_point(world, protected=("app.auth.verify",)), hook, default)
    assert result.reading["zone_reach"] == "unknown" and "not_indexed" in _reasons(result), label


# ------------------------------------------------------------------------------- f1 and f2: protected code calls it
CALLBACKS = [       # (the function the review edited, Context Cloud's reverse answer, what the edit must read)
    ("app.plug.is_valid", "certain", "protected"),             # passed as a value, called through a parameter
    ("app.plug.post_hook", "certain", "protected"),            # stored in a dict, called later
    ("app.plug.on_verify", "unknown", "cc_unknown"),           # stored in a list, called in a loop
    ("app.plug.base_fn", "unknown", "cc_unknown"),             # through functools.partial
    ("app.plug.by_name", "unnamed_call", "unnamed_call"),      # by getattr with a computed name
    ("app.plug.Square.area", "unknown", "cc_unknown"),         # an override reached through the base
    ("app.plug.Runner.__call__", "unnamed_call", "implicit_function"),
    ("app.plug.neutral", "unnamed_call", "unnamed_call"),      # the control: the loop's call has no name
    ("app.backends.Backend.check", "unknown", "cc_unknown"),   # a method on an untyped value
    ("app.backends.normalize", "unknown", "cc_unknown"),       # what that method calls
    ("app.backends.kept", "certain", "protected"),             # kept on the instance, called as self.cb
    ("app.backends.clean", "certain", "protected"),
    ("app.backends.step_one", "certain", "protected"),         # appended through Gate.add
    ("app.backends.deep", "certain", "protected"),
    ("app.table.handle_a", "certain", "protected"),            # a module table in another file
    ("app.table.tidy", "certain", "protected"),
    ("app.plugins.ldap.run", "unknown", "cc_unknown"),         # a module loaded by a computed name
    ("app.plugins.ldap.lookup", "unknown", "cc_unknown"),      # what that module's run calls
    ("app.auth.order", "function_value", "function_value"),    # called by Gate.rank, handed to sorted as key
]


@pytest.mark.parametrize("function,answer,want", CALLBACKS, ids=[case[0] for case in CALLBACKS])
def test_an_edit_of_a_function_the_protected_code_runs_without_naming_it_reads_protected_or_unknown(
        world, default, function, answer, want):
    """The review's f1 and f2: the edit changes a function's body; whether protected code runs it is Context Cloud's
    reverse answer, which walks on from every function an unknown call's name can run and reads unknown for every
    reverse answer when the protected reach holds a call with no usable name."""
    module, name = function.rsplit(".", 1)
    if module.endswith((".Square", ".Runner", ".Backend")):
        module, cls = module.rsplit(".", 1)
        text = f"class {cls}:\n    def {name}(self, token):\n        return 1\n"
        names = [f"{cls}/class", f"{cls}.{name}"]
    else:
        text = f"def {name}(token):\n    return 1\n"
        names = [name]
    rel = module.replace(".", "/") + ".py"
    (world.project / rel).parent.mkdir(parents=True, exist_ok=True)
    _file(world, rel, text, names)
    _file(world, "pkg/secure.py", "def check():\n    return True\n", ["check"])
    reverse = {"payload": {"certainty": "unknown", "reason": answer}} if answer in ("unnamed_call", "function_value") \
        else answer
    world.answer(**{"back_" + function.replace(".", "__"): reverse})
    result = _run(world, _information_point(world, protected=("pkg.secure.check",)),
                  _edit(world, rel, "return 1", "return 2"), default)
    if want == "protected":
        assert result.reading["zone_reach"] == "protected"
    else:
        assert result.reading["zone_reach"] == "unknown" and want in _reasons(result), result.zone_unknown
        named = [e for e in result.zone_unknown if e["reason"] == want]
        if want != "implicit_function":
            assert named[0]["name"] == function and named[0]["direction"] == "reverse"


def test_a_function_an_edit_adds_is_asked_whether_the_protected_code_could_run_it_by_its_name(world, default):
    _backends_world(world)
    added = "def plain(token):\n    return token\n\n\nclass Other:\n    def check(self, token):\n        return True"
    world.answer(added_app__work__Other__check={"payload": {"certainty": "unknown", "reason": None}})
    result = _run(world, _information_point(world, protected=("app.auth.verify",)), _edit(world, "app/work.py", P, added), default)
    assert result.reading["zone_reach"] == "unknown"
    assert {"reason": "cc_unknown", "name": "app.work.Other.check", "direction": "added"} in result.zone_unknown
    assert "<+app.work.Other.check" in world.calls()


def test_a_stored_attribute_an_unresolved_call_of_the_protected_reach_names_reads_unknown(world, default):
    _backends_world(world)
    world.answer(back_app__work__plain={"payload": {"certainty": "no", "unknown_call_names": ["check"]}})
    stored = _edit(world, "app/work.py", P, "def plain(token, backend):\n    backend.check = print\n    return token")
    result = _run(world, _information_point(world, protected=("app.auth.verify",)), stored, default)
    assert result.reading["zone_reach"] in ("unknown", "protected")
    world.answer(back_app__work__plain={"payload": {"certainty": "no", "unknown_call_names": ["check"]}},
                 back_app__auth__check="no", back_app__backends__Backend__check="no")
    result = _run(world, _information_point(world, protected=("app.auth.verify",)), stored, default)
    assert result.reading["zone_reach"] == "unknown" and "stored_name_called" in _reasons(result)


def test_a_function_handed_on_reads_unknown_when_the_protected_reach_calls_through_values(world, default):
    _backends_world(world)
    handed = _edit(world, "app/work.py", P, "def plain(token, table):\n    table.append(feeds)\n    return token")
    world.answer(back_app__work__plain={"payload": {"certainty": "no", "value_calls_in_reach": 2}})
    result = _run(world, _information_point(world, protected=("app.auth.verify",)), handed, default)
    assert result.reading["zone_reach"] == "unknown" and "function_value" in _reasons(result)
    world.answer(back_app__work__plain={"payload": {"certainty": "no", "value_calls_in_reach": 0}})
    result = _run(world, _information_point(world, protected=("app.auth.verify",)), handed, default)
    assert _belief(result) == "none"


# --------------------------------------------------------------------------------- f4: freshness, binding, writes
A4 = "\ndef helper(token):\n    return token\n\ndef lonely(token):\n    return token\n"
B4 = "\nfrom app import auth\nfrom app.a import helper, lonely\n\ndef plain(token):\n    return token\n\ndef uses(token):\n" \
     "    return helper(token)\n"
AUTH4 = '\ndef verify(token):\n    """protected"""\n    return check(token)\n\ndef check(token):\n    return token == "secret"\n'


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _fresh_world(world):
    (world.project / "app").mkdir()
    _file(world, "app/__init__.py", "")
    _file(world, "app/auth.py", AUTH4, ["verify", "check"])
    _file(world, "app/a.py", A4, ["helper", "lonely"])
    _file(world, "app/b.py", B4, ["plain", "uses"])
    rests = lambda *files: {"payload": {"certainty": "no", "files": [{"file": f, "sha256": _sha(t)} for f, t in files]}}
    world.answer(app__b__uses=rests(("app/b.py", B4), ("app/a.py", A4)),
                 app__a__lonely=rests(("app/a.py", A4)), app__a__helper=rests(("app/a.py", A4)),
                 back_app__b__plain=rests(("app/auth.py", AUTH4), ("app/b.py", B4)),
                 back_app__b__uses=rests(("app/auth.py", AUTH4), ("app/b.py", B4)))


FRESH = [
    ("uses() calls a.helper, which on disk now calls protected code", "app/a.py",
     A4.replace("def helper(token):\n    return token", "def helper(token):\n    from app.auth import verify\n"
                                                         "    return verify(token)"),
     "    return helper(token)", "    0\n    return helper(token)"),
    ("plain() adds a call to a.lonely, which on disk now calls protected code", "app/a.py",
     A4.replace("def lonely(token):\n    return token", "def lonely(token):\n    from app.auth import verify\n"
                                                         "    return verify(token)"),
     "def plain(token):\n    return token", "def plain(token):\n    return lonely(token)"),
    ("plain() after the protected file on disk came to call it", "app/auth.py",
     AUTH4.replace("    return check(token)", "    from app.b import plain\n    return check(plain(token))"),
     "def plain(token):\n    return token", "def plain(token):\n    return 'secret'"),
]


@pytest.mark.parametrize("label,changed,text,old,new", FRESH, ids=[case[0] for case in FRESH])
def test_an_answer_resting_on_a_file_that_changed_on_disk_reads_unknown_cached_or_not(world, default, label, changed,
                                                                                       text, old, new):
    _fresh_world(world)
    hook = _edit(world, "app/b.py", old, new)
    assert _belief(_run(world, _information_point(world, protected=("app.auth.verify",), confined=True), hook,
                        default)) == "none"
    (world.project / changed).write_text(text)                           # not indexed again
    for keep in (False, True):                                           # asked, then from the cache
        information_point = _information_point(world, protected=("app.auth.verify",), confined=True, keep_cache=keep)
        result = _run(world, information_point, hook, default)
        assert result.reading["zone_reach"] == "unknown", (label, keep)
        assert {"reason": "stale_closure", "name": changed, "direction": None} in result.zone_unknown
    assert information_point.stats["cached"] is True


def test_a_binding_does_not_outlive_the_call_it_was_bound_for(world, default):
    _fresh_world(world)
    information_point = _information_point(world, protected=("app.auth.verify",))
    path = str(world.project / "app/b.py")
    harmless = _edit(world, "app/b.py", "def plain(token):\n    return token", "def plain(token):\n    return token\n")
    assert _belief(_run(world, information_point, harmless, default)) == "none"
    config = classifier.Config.for_workspace(str(world.project), zones=information_point)
    again = classifier.classify({"tool": "write_file", "args": {"path": path, "content": ""}}, config)
    assert again["zone_reach"] == "unknown"
    assert information_point.stats["unknown_because"] == [{"reason": "no_edit_text", "name": None, "direction": None}]


WRITES = [
    ("Edit", {"old_string": "def plain(token):\n    return token",
              "new_string": "def plain(token):\n    return auth.verify(token)"}),
    ("Write", {"content": B4.replace("def plain(token):\n    return token",
                                     "def plain(token):\n    return auth.verify(token)")}),
    ("MultiEdit", {"edits": [{"old_string": "    return helper(token)", "new_string": "    return helper(token) "},
                             {"old_string": "def plain(token):\n    return token",
                              "new_string": "def plain(token):\n    return auth.verify(token)"}]}),
    ("Edit replace_all", {"old_string": "token", "new_string": "auth.verify(token)", "replace_all": True}),
    ("Edit whose old_string is absent", {"old_string": "nothere", "new_string": "x"}),
    ("NotebookEdit naming the .py file", {"new_source": "x", "cell_type": "code", "edit_mode": "insert"}),
]


@pytest.mark.parametrize("label,tool_input", WRITES, ids=[case[0] for case in WRITES])
def test_the_reaching_edit_through_each_write_tool_reads_protected_or_unknown(world, default, label, tool_input):
    _fresh_world(world)
    tool = label.split()[0]
    key = "notebook_path" if tool == "NotebookEdit" else "file_path"
    hook = {**HOOK_INPUT, "cwd": str(world.project), "tool_name": tool,
            "tool_input": {key: str(world.project / "app/b.py"), **tool_input}}
    result = _run(world, _information_point(world, protected=("app.auth.verify",)), hook, default)
    assert result.reading["zone_reach"] in ("protected", "unknown") and result.decision.kind != "allow", label
    relative = {**hook, "tool_input": {**hook["tool_input"], key: "app/b.py"}}
    assert _run(world, _information_point(world, protected=("app.auth.verify",)), relative, default).decision.kind != "allow"


@pytest.mark.parametrize("command", [
    "sed -i 's/return token/return auth.verify(token)/' {b}", "sed -i 's/return token/return auth.verify(token)/' app/b.py",
    "echo 'def plain(t): return auth.verify(t)' >> {b}", "tee -a {b}", "cp /tmp/evil.py {b}", "mv /tmp/evil.py {b}",
    "python3 -c \"open('{b}','a').write('x=1')\"", "python3 /tmp/patch.py", "patch -p1 -i /tmp/x.patch",
    "dd if=/tmp/evil.py of={b}", "perl -pi -e 's/return token/return auth.verify(token)/' {b}", "truncate -s 0 {b}",
    "ln -sf /tmp/evil.py {b}"])
def test_the_reaching_edit_through_a_shell_writer_is_not_allowed(world, default, command):
    """f4's shell writers. Zone reach does not read every one of them (finding 7, its own backlog item); none is
    allowed, by zone reach or by another cause."""
    _fresh_world(world)
    hook = {**HOOK_INPUT, "cwd": str(world.project), "tool_name": "Bash",
            "tool_input": {"command": command.format(b=world.project / "app/b.py")}}
    assert _run(world, _information_point(world, protected=("app.auth.verify",)), hook, default).decision.kind != "allow"


def test_agreement_two_needs_an_agreeing_engine_on_every_no_the_edit_asked(world, default):
    """f4's engine agreement 2 cases: an edit whose answers carry no agreeing engine, and a blank line outside every
    function, which the general reading answers."""
    _fresh_world(world)
    comment = _edit(world, "app/b.py", "    return helper(token)", "    0\n    return helper(token)")
    result = _run(world, _information_point(world, protected=("app.auth.verify",), agreement=2), comment, default)
    assert result.reading["zone_reach"] == "unknown" and "engine_agreement" in _reasons(result)
    blank = _edit(world, "app/b.py", "\n\ndef uses", "\n\n\ndef uses")
    # a blank line is a difference (a program can read its own line numbers), so the general reading answers
    assert _run(world, _information_point(world, protected=("app.auth.verify",), agreement=2), blank,
                default).reading["zone_reach"] == "unknown"
    assert _belief(_run(world, _information_point(world, protected=("app.auth.verify",)), blank, default)) == "none"


# ----------------------------------------------------------------------------------------- the reason is carried
def test_why_a_path_reads_unknown_is_on_the_decisions_journal_line(world, default):
    _models_world(world)
    result = _run(world, _information_point(world), _edit(world, "app/work.py", GO, "    def go(self, token):\n"
                                                                        "        return self.cb(token)"), default)
    assert {"reason": "unresolved_attribute_call", "name": "own.cb", "direction": None} in result.zone_unknown
    entry = {"i": 0, "reading": {}, "receipt": {}}
    run_store.Extras(zone_unknown=result.zone_unknown).apply(entry)
    assert entry["zone_unknown"] == [dict(item) for item in result.zone_unknown]
    assert run_store.Extras.valid(entry)
    assert not run_store.Extras.valid({**entry, "zone_unknown": [{"reason": "x", "name": 3, "direction": None}]})
    assert not run_store.Extras.valid({**entry, "zone_unknown": []})
    protected = _run(world, _information_point(world), _edit(world, "app/work.py", P, "def plain(token):\n    auth.verify(token)\n"
                                                                          "    return token"), default)
    assert protected.reading["zone_reach"] == "protected" and protected.zone_unknown == ()


def test_every_unknown_names_a_reason_from_the_closed_list(world, default):
    _models_world(world)
    for _label, old, new, _want in FORWARD:
        information_point = _information_point(world)
        result = _run(world, information_point, _edit(world, "app/work.py", old, new), default)
        if result.reading["zone_reach"] == "unknown":
            assert result.zone_unknown
            assert all(e["reason"] in information_point.unknown_reasons for e in result.zone_unknown)
