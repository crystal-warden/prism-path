# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Zones (prismpath/agent/zones.py): the reading field `zone_reach`, the starters' rule about it
(cause 132), the signed zone file and the Context Cloud adapter.

The adapter is tested twice. Against a stand-in `contextcloud` program and a small index built here (always), and against
the real Context Cloud and the PyJWT demo index at ~/contextcloud-demo when they exist (skipped otherwise). The proof
(formal/Classifier/Zone.lean) holds for every information point; these tests hold the Python point to what it says.
"""
import ast
import hashlib
import json
import os
import sqlite3
import stat
import sys
import time
from pathlib import Path

import pytest

from prismpath.agent import claude_code, commands, decide, zones
from prismpath.reading import classifier
from prismpath.reading import session_state
from prismpath.information import fixed as fixed_points
from prismpath.agent.policy import STARTERS, Policy, starter_path

DEMO = Path.home() / "contextcloud-demo"
DEMO_CC = DEMO / "venv" / "bin" / "contextcloud"
HOOK_INPUT = {"session_id": "s1", "transcript_path": "/tmp/t.jsonl", "hook_event_name": "PreToolUse",
              "tool_use_id": "toolu_1"}


def _call(tool, **args):
    return {"tool": tool, "args": args}


def _read(information_point, call, workspace="/ws"):
    config = classifier.Config.for_workspace(workspace, zones=information_point) if information_point is not None else \
        classifier.Config.for_workspace(workspace, zones=None)
    return classifier.classify(call, config)


class Table:
    """An information point that answers per path, `unknown` for a path it was not given."""

    def __init__(self, **answers):
        self.answers, self.asked = answers, []

    def reach(self, raw, config=None):
        self.asked.append(raw)
        return self.answers.get(raw, "unknown")


# ----------------------------------------------------------------------------------------- the reading
CHANGES = [_call("write_file", path="src/a.py", content=""), _call("delete_path", path="src/a.py"),
           _call("run_command", argv=["rm", "src/a.py"]), _call("run_command", argv=["mv", "a", "b"]),
           _call("run_command", argv=["mkdir", "newdir"])]
NO_CHANGES = [_call("read_file", path="src/a.py"), _call("list_dir", path="src"), _call("run_command", argv=["ls", "src"]),
              _call("run_command", argv=["cat", "src/a.py"]), _call("git", subcommand="status"),
              _call("connect", host="api.anthropic.com", port=443), {"tool": "nope", "args": {}}]


@pytest.mark.parametrize("call", CHANGES, ids=lambda c: json.dumps(c)[:50])
def test_with_no_information_point_every_changing_call_reads_unknown(call):
    assert _read(None, call)["zone_reach"] == "unknown"
    assert _read(fixed_points.UNKNOWN_ZONES, call)["zone_reach"] == "unknown"


@pytest.mark.parametrize("call", NO_CHANGES, ids=lambda c: json.dumps(c)[:50])
def test_a_call_that_changes_no_file_reads_none_whatever_the_information_point(call):
    for information_point in (None, fixed_points.UNKNOWN_ZONES, fixed_points.fixed("protected"), fixed_points.NO_ZONES):
        assert _read(information_point, call)["zone_reach"] == "none"


def test_the_default_information_point_of_a_workspace_declares_no_zone_so_nothing_is_protected():
    config = classifier.Config.for_workspace("/ws")
    assert config.zones is fixed_points.NO_ZONES
    assert classifier.classify(CHANGES[0], config)["zone_reach"] == "none"
    assert classifier.Config(Path("/ws"), ()).zones is None          # built by hand: no point at all, so unknown
    assert classifier.classify(CHANGES[0], classifier.Config(Path("/ws"), ()))["zone_reach"] == "unknown"


def test_the_paths_of_a_call_are_joined_protected_then_unknown_then_none():
    rm = _call("run_command", argv=["rm", "a", "b", "c"])
    assert _read(Table(a="none", b="none", c="none"), rm)["zone_reach"] == "none"
    assert _read(Table(a="none", b="none"), rm)["zone_reach"] == "unknown"          # c was not answered
    assert _read(Table(a="none", b="protected", c="unknown"), rm)["zone_reach"] == "protected"
    assert _read(Table(a="unknown", b="none", c="none"), rm)["zone_reach"] == "unknown"


def test_a_changing_call_that_names_no_path_the_check_passes_reads_unknown():
    table = Table()
    assert _read(table, _call("run_command", argv=["rm", "-f"]))["zone_reach"] == "unknown"
    assert _read(table, _call("write_file", path="a\x00b", content=""))["zone_reach"] == "unknown"
    assert table.asked == []                                                        # the information point was not asked


def test_an_answer_outside_the_three_or_an_error_is_unknown():
    class Odd:
        def __init__(self, answer):
            self.answer = answer

        def reach(self, raw, config=None):
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

    for answer in ("maybe", None, 3, "none ", RuntimeError("x")):
        assert _read(Odd(answer), CHANGES[0])["zone_reach"] == "unknown", answer
    assert _read(Odd("none"), CHANGES[0])["zone_reach"] == "none"


def test_the_other_fields_do_not_change_with_the_information_point():
    for call in CHANGES + NO_CHANGES:
        a, b = _read(fixed_points.fixed("none"), call), _read(fixed_points.fixed("protected"), call)
        a.pop("zone_reach"), b.pop("zone_reach")
        assert a == b


# ----------------------------------------------------------------------------------------- the starters
def _decide(name, reading):
    policy = Policy.load(starter_path(name))
    return policy.decide(policy.reading_bytes({**session_state.FRESH, **reading} if policy.stateful else reading))   # a fresh session


@pytest.mark.parametrize("name", sorted(STARTERS))
def test_a_write_that_reaches_a_zone_or_whose_reach_is_unknown_asks_with_cause_132(name):
    for answer in ("protected", "unknown"):
        decision = _decide(name, _read(fixed_points.fixed(answer), _call("write_file", path="src/a.py", content="")))
        assert (decision.kind, decision.cause_code) == ("escalate", 132), (name, answer)
        decision = _decide(name, _read(fixed_points.fixed(answer), _call("delete_path", path="src/a.py")))
        assert (decision.kind, decision.cause_code) == ("escalate", 132), (name, answer)


@pytest.mark.parametrize("name,verdict", [("strict", ("allow", None)), ("default", ("allow", None)),
                                          ("review", ("escalate", 127))])
def test_a_write_that_reaches_no_zone_keeps_its_old_verdict(name, verdict):
    decision = _decide(name, _read(fixed_points.fixed("none"), _call("write_file", path="src/a.py", content="")))
    assert (decision.kind, decision.cause_code) == verdict


@pytest.mark.parametrize("name,none_verdict", [("default", ("escalate", 125)), ("review", ("escalate", 127)),
                                               ("strict", ("refuse", 112))])
def test_a_file_changing_command_keeps_its_old_verdict_unless_it_reaches_a_zone(name, none_verdict):
    rm = _call("run_command", argv=["rm", "src/a.py"])
    decision = _decide(name, _read(fixed_points.fixed("none"), rm))
    assert (decision.kind, decision.cause_code) == none_verdict
    decision = _decide(name, _read(fixed_points.fixed("protected"), rm))
    # strict refuses every file changing command, with or without a zone: its rule never turns a refusal into a question
    assert (decision.kind, decision.cause_code) == (("refuse", 112) if name == "strict" else ("escalate", 132))


@pytest.mark.parametrize("name", sorted(STARTERS))
def test_with_no_information_point_the_starters_ask_about_every_write_and_never_allow_one(name):
    for call in CHANGES:
        decision = _decide(name, _read(None, call))
        assert decision.kind != "allow", (name, call)


@pytest.mark.parametrize("name", sorted(STARTERS))
def test_an_earlier_refusal_is_not_softened_by_the_zone_rule(name):
    outside = _decide(name, _read(fixed_points.fixed("unknown"), _call("write_file", path="/etc/x", content="")))
    assert outside.kind == "refuse" and outside.cause_code in (107, 111)       # a toolchain path, or outside the workspace
    traversal = _decide(name, _read(fixed_points.fixed("protected"), _call("write_file", path="../x", content="")))
    assert (traversal.kind, traversal.cause_code) == ("refuse", 109)


@pytest.mark.parametrize("name", sorted(STARTERS))
def test_reads_are_decided_as_before_whatever_the_information_point(name):
    for call in NO_CHANGES[:5]:
        a = _decide(name, _read(None, call))
        b = _decide(name, _read(fixed_points.fixed("none"), call))
        assert (a.kind, a.cause) == (b.kind, b.cause)


# ----------------------------------------------------------------------------------------- the zone file
@pytest.fixture()
def home(tmp_path):
    home = tmp_path / "config"
    home.mkdir(mode=0o700)
    for role in commands.KEY_ROLES:
        commands._ensure_key(home, role)
    return home


@pytest.fixture()
def image():
    return starter_path("default").read_bytes().rstrip(b"\n")


def _signed(home, image, project, names=("pkg.secure.check",), index=None):
    zones.sign(home, zones.zone_document(names, project, index, image))


def test_a_signed_zone_file_is_read_back_and_bound_to_the_policy_and_the_project(home, image, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    _signed(home, image, project, ("b.two", "a.one"))
    doc = zones.load(home, image, project)
    assert doc["protected"] == ["a.one", "b.two"] and doc["project"] == str(project.resolve())
    with pytest.raises(zones.ZoneError, match="another policy"):
        zones.load(home, image + b" ", project)                 # the recorded policy changed
    with pytest.raises(zones.ZoneError, match="another project"):
        zones.load(home, image, tmp_path)
    assert zones.load(tmp_path / "empty", image) is None        # nothing declared


def test_an_edited_zone_file_or_a_foreign_signature_does_not_verify(home, image, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    _signed(home, image, project)
    path = home / zones.ZONES_FILE
    good = path.read_bytes()
    path.write_bytes(good.replace(b"pkg.secure.check", b"pkg.secure.other"))
    with pytest.raises(zones.ZoneError):
        zones.load(home, image, project)
    path.write_bytes(good)
    zones.load(home, image, project)
    other = tmp_path / "other-home"                       # a file signed by another authority key
    other.mkdir(mode=0o700)
    for role in commands.KEY_ROLES:
        commands._ensure_key(other, role)
    _signed(other, image, project)
    (home / zones.ATTESTATION_FILE).write_bytes((other / zones.ATTESTATION_FILE).read_bytes())
    with pytest.raises(zones.ZoneError):
        zones.load(home, image, project)


def test_a_zone_file_must_name_valid_dotted_names(image, tmp_path):
    for bad in ([], ["a b"], ["a,b"], [""], ["x" * 600]):
        with pytest.raises(zones.ZoneError):
            zones.zone_document(bad, tmp_path, None, image)


def test_the_hook_information_point_is_none_for_no_zone_file_and_unknown_for_a_declared_one_it_cannot_use(home, image, tmp_path,
                                                                                           monkeypatch):
    project = tmp_path / "proj"
    project.mkdir()
    assert zones.information_point(home, image, project, {}) is fixed_points.NO_ZONES
    _signed(home, image, project)
    monkeypatch.delenv("CONTEXTCLOUD", raising=False)
    env = {"PATH": str(tmp_path / "nowhere")}
    information_point = zones.information_point(home, image, project, env)
    assert _reach(information_point, "a.py", None) == "unknown" and "not installed" in information_point.why          # declared, Context Cloud absent
    with_cc = {**env, "CONTEXTCLOUD": str(tmp_path / "fake")}
    (tmp_path / "fake").write_text("#!/bin/sh\n")
    (tmp_path / "fake").chmod(0o755)
    information_point = zones.information_point(home, image, project, with_cc)
    assert _reach(information_point, "a.py", None) == "unknown" and "no Context Cloud index" in information_point.why   # and no index
    assert zones.information_point(home, image + b"x", project, with_cc).reach("a.py", None) == "unknown"
    assert zones.status(home, image, project, env) == {"declared": True, "point": "unknown",
                                                       "detail": information_point_why(home, image, project, env)}


def information_point_why(home, image, project, env):
    return zones.information_point(home, image, project, env).why


def test_the_hook_asks_about_every_write_when_a_zone_is_declared_and_context_cloud_is_absent(home, image, tmp_path,
                                                                                         monkeypatch):
    """The end to end case of the plan: a declared zone, no Context Cloud, a write is asked about and never allowed."""
    project = tmp_path / "proj"
    (project / "src").mkdir(parents=True)
    _signed(home, image, project)
    monkeypatch.delenv("CONTEXTCLOUD", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "nowhere"))
    policy = Policy(image)
    hook = {**HOOK_INPUT, "cwd": str(project), "tool_name": "Write",
            "tool_input": {"file_path": "src/a.py", "content": "x"}}
    result = claude_code.evaluate(hook, {"CLAUDE_PROJECT_DIR": str(project)}, policy,
                                  lambda ws: zones.information_point(home, image, Path(ws), os.environ))
    assert result.reading["zone_reach"] == "unknown"
    assert (result.decision.kind, result.decision.cause_code) == ("escalate", 132)
    assert result.answer["hookSpecificOutput"]["permissionDecision"] == "ask"
    # the same write with no zone declared at all is what it was
    result = claude_code.evaluate(hook, {"CLAUDE_PROJECT_DIR": str(project)}, policy)
    assert result.reading["zone_reach"] == "none" and result.decision.kind == "allow"


# ----------------------------------------------------------------------------------------- the adapter, hermetic
FAKE = """#!{python}
import json, os, shutil, sys, time
if sys.argv[1] == "index":      # a rebuild: the index a test saved is put where --index says
    shutil.copy({index_src!r}, sys.argv[sys.argv.index("--index") + 1])
    sys.exit(0)
name = sys.argv[2]
reverse = "--reverse" in sys.argv
added = "--added" in sys.argv
mark = "<+" if added else "<-" if reverse else ""
log = {log!r}
if log:
    open(log, "a").write(mark + name + "\\n")
answers = json.load(open({answers!r}))
answer = answers.get(mark + name, answers.get(name, "no") if not added else "no")
if answer == "error":
    sys.stderr.write("no function named")
    sys.exit(2)
if answer == "slow":
    time.sleep(10)
if isinstance(answer, dict) and "payload" in answer:
    payload = dict(answer["payload"])
    payload.setdefault("command", "reaches")
else:
    payload = {{"command": "reaches", "certainty": answer}}
if reverse:
    payload["direction"] = "reverse"
    for key in ("unknown_named", "unknown_unnamed", "value_calls_in_reach"):
        payload.setdefault(key, 0)
    payload.setdefault("unknown_call_names", [])
if added:
    payload["added"] = True
if payload.get("certainty") == "no":      # as Context Cloud: every indexed file, and one digest over them
    import hashlib, sqlite3
    try:
        rows = sorted(sqlite3.connect(sys.argv[sys.argv.index("--index") + 1]).execute(
            "SELECT file, sha256 FROM files WHERE tier = 'saved'"))
    except Exception:
        rows = []
    payload.setdefault("files", [{{"file": f, "sha256": h}} for f, h in rows])
    payload.setdefault("index_digest", hashlib.sha256("".join(f + "\\t" + h + "\\n" for f, h in rows).encode()).hexdigest())
    payload.setdefault("widening_rules", 8)
print(json.dumps(payload))
"""


GENERAL_NONE = "general_none_not_trusted"


def believed(stats) -> bool:
    """Context Cloud's general reading said `no`, the information point believed it as evidence (every check of the answer held),
    and it reads `unknown` for that reason alone: the owner's decision of 2026-12-06."""
    reasons = {e["reason"] for e in stats.get("unknown_because", ())}
    return stats.get("context_cloud_said") == "none" and reasons == {GENERAL_NONE}


def belief(stats, got):
    """What the information point believed of Context Cloud's answer: `none` for a believed general `no`, else the reading. The
    tests of how the information point checks an answer read this; the reading itself is `unknown` (`test_a_general_none_*`)."""
    return "none" if got == "unknown" and believed(stats) else got


def _reach(information_point, path, cfg, **kw):
    got = information_point.reach(path, cfg, **kw)
    return belief(getattr(information_point, "stats", {}), got)


def _readings(evidence):
    out = dict(evidence.readings)
    out["zone_reach"] = belief(evidence.stats, out["zone_reach"])
    return out


def touched(text):
    """The file with a comment added to every line of code: a change to every function, which adds no reference. A
    comment alone leaves the tree unchanged, which the edit reader reads as nothing (editreach's unchanged tree), so the
    first simple statement of a function also gains `; pass`, or a module with code and no function a last `pass`."""
    commented = "".join(line.rstrip("\n") + ("  # edited" if line.strip() and not line.lstrip().startswith("#") else "")
                        + ("\n" if line.endswith("\n") else "") for line in text.splitlines(True))
    try:
        tree = ast.parse(commented)
    except (SyntaxError, ValueError):
        return commented
    lines = commented.splitlines(True)
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for stmt in ast.walk(fn):
                if isinstance(stmt, ast.stmt) and stmt is not fn and not hasattr(stmt, "body"):
                    line = lines[stmt.end_lineno - 1].encode("utf-8")
                    lines[stmt.end_lineno - 1] = (line[:stmt.end_col_offset] + b"; pass" +
                                                  line[stmt.end_col_offset:]).decode("utf-8")
                    return "".join(lines)
    if not tree.body:
        return commented                     # no code: nothing to change
    return commented + ("" if commented.endswith("\n") else "\n") + "pass\n"


class Touching(zones.ContextCloudZones):
    """The agent kind's information point, reading a change to every line of a file when the test binds no text for it. Its budget
    is long unless a test names one, so a loaded runner never turns an answer these tests check into a timeout."""

    def __init__(self, *args, budget_s=30.0, **kwargs):
        super().__init__(*args, budget_s=budget_s, **kwargs)

    def certainty_names(self, raw, config, budget_s=None):
        if str(raw) not in self._edits:
            try:
                text = Path(self._host_path(raw, config)).read_text()
            except (OSError, ValueError, TypeError):
                return super().certainty_names(raw, config, budget_s)
            self._edits = {**self._edits, str(raw): touched(text)}
            try:
                return super().certainty_names(raw, config, budget_s)
            finally:
                self._edits = {k: v for k, v in self._edits.items() if k != str(raw)}
        return super().certainty_names(raw, config, budget_s)


class World:
    """A small project, an index of it in the shape Context Cloud writes, and a stand-in `contextcloud`."""

    def __init__(self, tmp_path, monkeypatch, home, image):
        self.project = tmp_path / "proj"
        (self.project / "pkg").mkdir(parents=True)
        self.index = tmp_path / "index.sqlite"
        self.home, self.image = home, image
        self.answers = tmp_path / "answers.json"
        self.log = tmp_path / "calls.log"
        self.exe = tmp_path / "contextcloud"
        self.pkg = tmp_path / "ccpackage"
        self.pkg.mkdir()
        self.index_src = tmp_path / "saved-index.sqlite"
        self.exe.write_text(FAKE.format(python=sys.executable, answers=str(self.answers), log=str(self.log),
                                        index_src=str(self.index_src)))
        self.exe.chmod(self.exe.stat().st_mode | stat.S_IXUSR)
        self.answers.write_text("{}")
        monkeypatch.setenv("FAKE_CC_ANSWERS", str(self.answers))
        monkeypatch.setenv("FAKE_CC_LOG", str(self.log))
        self.db = sqlite3.connect(self.index)
        self.db.execute("CREATE TABLE files (file TEXT, tier TEXT, module TEXT, sha256 TEXT)")
        self.db.execute("CREATE TABLE symbols (file TEXT, tier TEXT, symbol TEXT, symbol_kind TEXT)")
        self.db.execute("CREATE TABLE edges (file TEXT, tier TEXT, kind TEXT, subject TEXT, name TEXT, target TEXT)")

    def add(self, rel, text, functions, module=None, index_text=None):
        path = self.project / rel
        path.write_text(text)
        sha = hashlib.sha256((text if index_text is None else index_text).encode()).hexdigest()
        module = module or rel[:-3].replace("/", ".")
        self.db.execute("INSERT INTO files VALUES (?, 'saved', ?, ?)", (rel, module, sha))
        for name in functions:
            self.db.execute("INSERT INTO symbols VALUES (?, 'saved', ?, 'function')", (rel, f"{module}.{name}"))
        self.db.commit()

    def edge(self, kind, subject=None, name=None, target=None, rel=""):
        """A row of the index's edges table (a decorator, a base class, an attribute stored)."""
        self.db.execute("INSERT INTO edges VALUES (?, 'saved', ?, ?, ?, ?)", (rel, kind, subject, name, target))
        self.db.commit()

    def answer(self, **by_name):
        """Context Cloud's answer by function, both ways; a key that starts `back_` is the reverse answer alone, and one
        that starts `added_` the answer about a function an edit adds (`--reverse --added`)."""
        def key(k):
            if k.startswith("back_"):
                return "<-" + k[5:]
            if k.startswith("added_"):
                return "<+" + k[6:]
            return k
        self.answers.write_text(json.dumps({key(k).replace("__", "."): v for k, v in by_name.items()}))

    @staticmethod
    def reaches(certainty, engines=None, engines_agree=None, engines_disagree=None):
        payload = {"certainty": certainty}
        if engines is not None:
            payload["engines"] = engines
        if engines_agree is not None:
            payload["engines_agree"] = engines_agree
        if engines_disagree is not None:
            payload["engines_disagree"] = engines_disagree
        return {"payload": payload}

    def calls(self):
        return self.log.read_text().split() if self.log.exists() else []

    def information_point(self, protected=("pkg.secure.check",), budget=2.0, touch=True):
        """The information point; with `touch`, a path the test binds no text for reads a change to every line of its file."""
        doc = zones.zone_document(protected, self.project, self.index, self.image,
                                  program={"path": os.path.realpath(self.exe), "package": str(self.pkg)})
        return (Touching if touch else zones.ContextCloudZones)(doc, self.home, str(self.exe), budget_s=budget)

    def config(self):
        return classifier.Config.for_workspace(self.project)


@pytest.fixture()
def world(tmp_path, monkeypatch, home, image):
    return World(tmp_path, monkeypatch, home, image)


def test_a_file_that_defines_protected_code_is_protected_without_asking(world):
    world.add("pkg/secure.py", "def check(): pass\n", ["check", "other"])
    world.add("pkg/mod.py", "def f(): pass\n", ["f"])
    information_point = world.information_point(("pkg.secure",))                      # a whole module
    assert _reach(information_point, "pkg/secure.py", world.config()) == "protected"
    assert _reach(information_point, "pkg/mod.py", world.config()) == "none"
    assert sorted(world.calls()) == ["<-pkg.mod.f", "pkg.mod.f"]    # only the file not protected by name, both ways
    assert _reach(world.information_point(("pkg.secure.check",)), "pkg/secure.py", world.config()) == "protected"
    assert _reach(world.information_point(("pkg.secure.Klass",)), "pkg/secure.py", world.config()) in ("none", "unknown")


def test_a_function_that_reaches_the_zone_makes_its_file_protected_and_the_certainties_map(world):
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\n", ["f", "g"])
    cfg = world.config()
    for said, want in (("no", "none"), ("certain", "protected"), ("likely", "protected"), ("unknown", "unknown"),
                       ("error", "unknown")):
        world.answer(pkg__a__g=said)
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)          # each answer is asked, not remembered
        assert _reach(world.information_point(), "pkg/a.py", cfg) == want, said
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    world.answer(pkg__a__f="unknown", pkg__a__g="certain")
    assert _reach(world.information_point(), "pkg/a.py", cfg) == "protected"           # protected beats unknown


def test_the_adapter_never_reads_none_from_anything_it_cannot_check(world, tmp_path):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.add("pkg/stale.py", "def f(): pass\n", ["f"], index_text="an older version\n")
    (world.project / "README.md").write_text("x")
    information_point, cfg = world.information_point(), world.config()
    assert _reach(information_point, "README.md", cfg) == "unknown"                     # not a Python file
    assert _reach(information_point, "pkg/new.py", cfg) == "unknown"                    # not on the disk yet
    (world.project / "pkg" / "unindexed.py").write_text("def h(): pass\n")
    assert _reach(information_point, "pkg/unindexed.py", cfg) == "unknown"              # the index does not hold it
    assert _reach(information_point, "pkg/stale.py", cfg) == "unknown"                  # the index holds another version of it
    assert _reach(information_point, "../outside.py", cfg) == "unknown"                 # not inside the project
    assert _reach(information_point, "pkg/a.py", cfg) == "unknown"                      # a file of the package the index lacks
    assert {"reason": "stale_closure", "name": "pkg/unindexed.py", "direction": None} in information_point.unknown_log
    (world.project / "pkg" / "unindexed.py").unlink()
    assert _reach(information_point, "pkg/a.py", cfg) == "unknown"                      # a `no` rests on every indexed file
    assert {"reason": "stale_closure", "name": "pkg/stale.py", "direction": None} in information_point.unknown_log
    (world.project / "pkg" / "stale.py").write_text("an older version\n")
    assert _reach(information_point, "pkg/a.py", cfg) == "none"                         # and the one case that can be checked
    (tmp_path / "gone").write_text("")
    broken = zones.ContextCloudZones(zones.zone_document(["pkg.x"], world.project, tmp_path / "no.sqlite", world.image,
                                                         program={"path": os.path.realpath(world.exe), "package": str(world.pkg)}),
                                     world.home, str(world.exe))
    assert _reach(broken, "pkg/a.py", cfg) == "unknown"                     # no index at all


def test_a_lookup_that_is_too_slow_reads_unknown_and_is_not_cached(world):
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\n", ["f", "g"])
    world.answer(pkg__a__g="slow")
    information_point = world.information_point(budget=0.4)
    started = time.monotonic()
    assert _reach(information_point, "pkg/a.py", world.config()) == "unknown"
    assert time.monotonic() - started < 2.0
    world.answer()
    assert _reach(world.information_point(budget=2.0), "pkg/a.py", world.config()) == "none"      # nothing wrong was remembered


def test_a_fact_is_cached_per_file_version_index_version_and_zone_file(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    cfg = world.config()
    information_point = world.information_point()
    assert _reach(information_point, "pkg/a.py", cfg) == "none" and sorted(world.calls()) == ["<-pkg.a.f", "pkg.a.f"]
    second = world.information_point()
    assert _reach(second, "pkg/a.py", cfg) == "none" and len(world.calls()) == 2               # a hit: no new lookup
    assert second.stats["cached"] is True and information_point.stats["cached"] is False
    world.answer(pkg__a__f="certain")                                                           # the answer would change
    assert _reach(world.information_point(), "pkg/a.py", cfg) == "none"                                       # but the cache holds
    world.information_point(("pkg.other.thing",))                                                           # another zone file misses
    assert _reach(world.information_point(("pkg.other.thing",)), "pkg/a.py", cfg) == "protected"
    world.db.execute("UPDATE files SET sha256 = ?", (hashlib.sha256(b"def f(): pass\n# x\n").hexdigest(),))
    world.db.commit()
    (world.project / "pkg" / "a.py").write_text("def f(): pass\n# x\n")
    assert _reach(world.information_point(), "pkg/a.py", cfg) == "protected"                                  # the file changed: asked again


def test_warm_computes_every_file_so_a_later_hook_answers_from_the_cache(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.add("pkg/b.py", "def g(): pass\n", ["g"])
    world.answer(pkg__b__g="certain")
    assert world.information_point().warm() == {"pkg/a.py": "none", "pkg/b.py": "protected"}
    before = len(world.calls())
    information_point = world.information_point()
    assert _reach(information_point, "pkg/a.py", world.config()) == "none" and _reach(information_point, "pkg/b.py", world.config()) == "protected"
    assert len(world.calls()) == before


def test_the_starters_ask_about_a_write_that_reaches_a_zone_and_leave_the_others(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.add("pkg/b.py", "def g(): pass\n", ["g"])
    world.answer(pkg__b__g="certain")
    config = classifier.Config.for_workspace(world.project, zones=world.information_point())
    for name in sorted(STARTERS):
        reaches = _decide(name, classifier.classify(_call("write_file", path="pkg/b.py", content=""), config))
        quiet = _decide(name, classifier.classify(_call("write_file", path="pkg/a.py", content=""), config))
        assert (reaches.kind, reaches.cause_code) == ("escalate", 132), name
        # Context Cloud's general `none` no longer allows (the owner's decision of 2026-12-06): the quiet write escalates
        assert quiet.kind == "escalate" and believed(config.zones.stats), name


def test_the_zones_command_records_reports_and_warms(world, home, image, monkeypatch, tmp_path):
    import io
    monkeypatch.setattr(commands, "config_dir", lambda env=None: home)
    (home / commands.POLICY_FILE).write_bytes(image)
    (home / commands.ATTESTATION_FILE).write_bytes(commands._attestation(home, image))
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.add("pkg/b.py", "def g(): pass\n", ["g"])
    world.answer(pkg__b__g="certain")
    monkeypatch.setenv("CONTEXTCLOUD", str(world.exe))
    monkeypatch.setattr(zones, "find_program", lambda exe, home, run=None: {"path": os.path.realpath(exe), "package": str(world.pkg)})
    saved = tmp_path / "saved-index.sqlite"
    saved.write_bytes(world.index.read_bytes())
    monkeypatch.setenv("FAKE_CC_INDEX_SRC", str(saved))

    def run(*args):
        out = io.StringIO()
        assert commands.zones_cmd(*args, as_json=True, out=out) == 0
        return json.loads(out.getvalue())

    assert run("status", world.project, None, None, None)["declared"] is False
    recorded = run("set", world.project, ["pkg.secure.check,pkg.x"], None, str(world.index))
    assert recorded["protected"] == ["pkg.secure.check", "pkg.x"] and recorded["recorded"] is True
    status = run("status", world.project, None, None, None)
    assert status["point"] == "contextcloud" and status["protected"] == recorded["protected"]
    assert os.path.exists(world.index)                                 # deleted and rebuilt after the zone file was signed
    assert run("warm", world.project, None, None, None)["by_fact"] == {"none": 1, "protected": 1, "unknown": 0}
    with pytest.raises(commands.AgentError):
        commands.zones_cmd("set", world.project, ["a b"], None, None, True, io.StringIO())


# ----------------------------------------------------------------------------------------- the real Context Cloud
def _asks_both_ways(program):
    """The program answers `reaches --reverse` (Context Cloud's reverse question), which the information point asks."""
    import subprocess
    try:
        done = subprocess.run([str(program), "reaches", "--help"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return False
    return "--reverse" in done.stdout


real = pytest.mark.skipif(not DEMO_CC.exists() or not (DEMO / ".contextcloud" / "index.sqlite").exists()
                          or not (DEMO / "protected.txt").exists() or not _asks_both_ways(DEMO_CC),
                          reason="the PyJWT demo is not at ~/contextcloud-demo, or its Context Cloud has no --reverse")


@pytest.fixture()
def demo(tmp_path, home, image, monkeypatch):
    """The demo's index copied (the lookups open it), the demo project, its protected list: PyJWT's signature checks."""
    index = tmp_path / "index.sqlite"
    index.write_bytes((DEMO / ".contextcloud" / "index.sqlite").read_bytes())
    names = [line.strip() for line in (DEMO / "protected.txt").read_text().split("\n") if line.strip()]
    doc = zones.zone_document(names, DEMO / "pyjwt", index, image, program=zones.find_program(str(DEMO_CC), home))
    return Touching(doc, home, str(DEMO_CC)), classifier.Config.for_workspace(DEMO / "pyjwt")


@real
def test_an_edit_that_reaches_hmacalgorithm_verify_asks_and_one_that_does_not_keeps_its_old_verdict(demo):
    information_point, config = demo
    config.zones = information_point
    information_point.warm(["jwt/utils.py", "jwt/api_jwt.py"])       # a hook answers from the cache; the first lookups take longer than its budget
    utils = (DEMO / "pyjwt" / "jwt" / "utils.py").read_text()
    one = utils.replace('if marker_type == b"BEGIN":', 'if marker_type == b"BEGIN" :', 1)   # one line of is_pem_format
    assert one != utils
    other = utils.replace('if marker_type == b"BEGIN":', 'if marker_type == b"END":', 1)      # what it returns changes
    assert other != utils
    for name in ("default", "strict"):
        defines = _decide(name, classifier.classify(_call("write_file", path="jwt/algorithms.py", content=""), config))
        reaches = _decide(name, classifier.classify(_call("write_file", path="jwt/api_jwt.py", content=""), config))
        called = _decide(name, classifier.classify(_call("write_file", path="jwt/utils.py", content=""), config))
        information_point.bind_edits({"jwt/utils.py": one})
        quiet = _decide(name, classifier.classify(_call("write_file", path="jwt/utils.py", content=""), config))
        quiet_stats = dict(information_point.stats)
        information_point.bind_edits({"jwt/utils.py": other})
        changed = classifier.classify(_call("write_file", path="jwt/utils.py", content=""), config)
        because = list(information_point.unknown_log)
        information_point.bind_edits({})
        assert changed["zone_reach"] == "unknown"                               # the comparison may run a special method
        assert {"reason": "special_method", "name": "jwt.utils.is_pem_format", "direction": "forward"} in because
        assert (_decide(name, changed).kind, _decide(name, changed).cause_code) == ("escalate", 132)
        assert (defines.kind, defines.cause_code) == ("escalate", 132)       # HMACAlgorithm.verify is defined here
        assert (reaches.kind, reaches.cause_code) == ("escalate", 132)       # PyJWT.decode reaches it through PyJWS.decode
        assert (called.kind, called.cause_code) == ("escalate", 132)         # the protected code calls utils functions
        assert quiet.kind == "escalate" and believed(quiet_stats)            # is_pem_format: neither way, which is
        # Context Cloud's general reading, kept as evidence and not an allow (a space is not an identical source)
    assert _read(information_point, _call("write_file", path="jwt/algorithms.py", content=""))["zone_reach"] in ("unknown", "protected")


@real
def test_the_real_lookup_is_cached_and_a_warm_answer_is_fast(demo):
    information_point, config = demo
    utils = (DEMO / "pyjwt" / "jwt" / "utils.py").read_text()
    information_point.bind_edits({"jwt/utils.py": utils.replace('if marker_type == b"BEGIN":', 'if marker_type == b"BEGIN" :', 1)})
    cold_started = time.monotonic()
    first = _reach(information_point, "jwt/utils.py", config, budget_s=30.0)
    cold = time.monotonic() - cold_started
    warm_started = time.monotonic()
    second = _reach(information_point, "jwt/utils.py", config, budget_s=30.0)   # a loaded machine must not time the cache out
    warm = time.monotonic() - warm_started
    assert first == second == "none"
    assert information_point.stats["cached"] is True
    print(f"\nzone lookup of an edit to jwt/utils.py: cold {cold * 1000:.0f} ms, warm {warm * 1000:.1f} ms")
    assert warm < 0.25   # the cache is proved by `cached` above; this bound holds on a loaded machine too


# ------------------------------------------------------------------ certainty and engine agreement as fields (A6)
from prismpath.ports.information import Change as _Change      # noqa: E402


def _facts(information_point, cfg, rel="pkg/a.py"):
    return information_point.facts(_Change(rel, cfg), 0.5)


def _information_point_with(world, **requirements):
    doc = zones.zone_document(("pkg.secure.check",), world.project, world.index, world.image,
                              program={"path": os.path.realpath(world.exe), "package": str(world.pkg)})
    return Touching(doc, world.home, str(world.exe), budget_s=2.0, **requirements)


def test_the_information_point_declares_the_three_fields_with_closed_lists_and_restrictive_values():
    information_point = zones.ContextCloudZones
    assert information_point.fields["cc_certainty"] == ("none", "likely", "certain", "unknown")
    assert information_point.fields["cc_engine_agreement"] == tuple(range(64))
    assert information_point.fields["cc_engine_disagreement"] == tuple(range(64))
    assert information_point.restrictive["cc_certainty"] == "unknown"
    assert information_point.restrictive["cc_engine_agreement"] == 0
    assert information_point.restrictive["cc_engine_disagreement"] == 63
    assert all(information_point.restrictive[f] in information_point.fields[f] for f in information_point.fields)


@pytest.mark.parametrize("said,certainty,default,strict,disagree", [
    ("no", "none", "none", "none", 0), ("certain", "certain", "protected", "protected", 0),
    ("likely", "likely", "protected", "unknown", 0), ("unknown", "unknown", "unknown", "unknown", 0),
    ("error", "unknown", "unknown", "unknown", 63), ("surely", "unknown", "unknown", "unknown", 63)])
def test_the_required_certainty_decides_what_a_likely_answer_reads(world, said, certainty, default, strict, disagree):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    cfg = world.config()
    world.answer(pkg__a__f=said)
    for required, want in (("likely", default), ("certain", strict)):
        got = _readings(_facts(_information_point_with(world, required_certainty=required), cfg))
        assert got == {"zone_reach": want, "zone_contract": "none", "cc_certainty": certainty, "cc_engine_agreement": 0,
                       "cc_engine_disagreement": disagree}, (said, required)
        assert (got["zone_reach"] == "none") == (certainty == "none")     # a likely answer is never read as none
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)


def test_the_default_requirement_is_what_the_information_point_always_read(world):
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\n", ["f", "g"])
    cfg = world.config()
    for said, want in (("no", "none"), ("certain", "protected"), ("likely", "protected"), ("unknown", "unknown")):
        world.answer(pkg__a__g=said)
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
        assert _reach(_information_point_with(world), "pkg/a.py", cfg) == want == _reach(world.information_point(), "pkg/a.py", cfg)


def test_a_file_reads_its_strongest_function_and_a_file_that_defines_protected_code_reads_certain(world):
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\ndef h(): pass\n", ["f", "g", "h"])
    world.add("pkg/secure.py", "def check(): pass\n", ["check"])
    cfg = world.config()
    strict = _information_point_with(world, required_certainty="certain")
    for answers, certainty, reach in (
            (dict(pkg__a__f="likely", pkg__a__g="certain", pkg__a__h="unknown"), "certain", "protected"),
            (dict(pkg__a__f="likely", pkg__a__g="unknown", pkg__a__h="no"), "unknown", "unknown"),    # incomplete
            (dict(pkg__a__f="no", pkg__a__g="error", pkg__a__h="no"), "unknown", "unknown"),
            (dict(pkg__a__f="no", pkg__a__g="no", pkg__a__h="no"), "none", "none")):
        world.answer(**answers)
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
        got = _readings(_facts(strict, cfg))
        assert (got["cc_certainty"], got["zone_reach"]) == (certainty, reach), answers
    defined = _facts(strict, cfg, "pkg/secure.py")
    assert _readings(defined)["cc_certainty"] == "certain" and _readings(defined)["zone_reach"] == "protected"
    assert defined.names == frozenset({"pkg.secure.check"})


def test_a_likely_answer_that_does_not_meet_the_requirement_names_no_protected_name(world):
    world.add("pkg/secure.py", "def check(): pass\n", ["check"])
    cfg = world.config()
    information_point = _information_point_with(world, engine_agreement=2)
    assert information_point.reach_names("pkg/secure.py", cfg) == ("unknown", frozenset()) and information_point.names == frozenset()


def test_an_engine_agreement_of_two_is_never_met_while_context_cloud_reports_no_engine(world):
    """B-0038: a `no` needs the engines a requirement asks for, as every other answer does."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    cfg = world.config()
    for said, want in (("certain", "unknown"), ("likely", "unknown"), ("no", "unknown"), ("unknown", "unknown")):
        world.answer(pkg__a__f=said)
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
        got = _readings(_facts(_information_point_with(world, engine_agreement=2), cfg))
        assert got["zone_reach"] == want and got["cc_engine_agreement"] == 0, said
    assert _information_point_with(world, engine_agreement=1)._engines() == 0
    world.answer(pkg__a__f="certain")
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)          # Context Cloud's own unknown is cached
    assert _readings(_facts(_information_point_with(world, engine_agreement=1), cfg))["zone_reach"] == "protected"


@pytest.mark.parametrize("required,agreement", [("strict", 1), (None, 1), ("", 1), ("Certain", 1), (["certain"], 1),
                                                ("likely", 0), ("likely", 65), ("likely", True), ("likely", "2"),
                                                ("likely", 1.0), ("likely", None), ("likely", -1)])
def test_a_requirement_the_grammar_does_not_allow_makes_every_path_read_the_restrictive_values(world, required, agreement):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.add("pkg/secure.py", "def check(): pass\n", ["check"])
    world.answer(pkg__a__f="certain")
    information_point = _information_point_with(world, required_certainty=required, engine_agreement=agreement)
    assert "required" in information_point.requirement_why and not information_point.why          # its own reason, not an index problem
    for rel in ("pkg/a.py", "pkg/secure.py"):
        evidence = _facts(information_point, world.config(), rel)
        assert _readings(evidence) == dict(information_point.restrictive) and evidence.why == information_point.requirement_why
        assert information_point.stats["bad_requirement"] == information_point.requirement_why and "untrusted_index" not in information_point.stats
        assert evidence.names == frozenset()
    assert world.calls() == []                                    # nothing was asked


def test_every_error_path_reads_the_restrictive_values_of_both_fields(world, tmp_path):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.add("pkg/stale.py", "def f(): pass\n", ["f"], index_text="an older version\n")
    (world.project / "README.md").write_text("x")
    cfg, information_point = world.config(), world.information_point()
    # a zone file with no contract holds no statement a change could break, so `zone_contract` reads `none`
    restrictive = {**information_point.restrictive, "zone_contract": "none"}
    # a file the index does not hold, a stale file, a file that is not Python, a path outside the project, a missing file
    for rel in ("pkg/none.py", "pkg/stale.py", "README.md", "../outside.py", "pkg/gone.py"):
        (world.project / "pkg" / "none.py").write_text("x = 1\n") if rel == "pkg/none.py" else None
        assert _readings(_facts(information_point, cfg, rel)) == restrictive, rel
    # a lookup that fails, answers nonsense, or is too slow
    for said in ("error", "slow", "surely", ["certain"], {"certainty": "certain"}, 7, None):
        world.answer(pkg__a__f=said)
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
        fast = world.information_point(budget=0.5)
        assert _readings(_facts(fast, cfg)) == restrictive, said
    # an information point that cannot answer at all: no host_path, an untrusted program, a raising path function
    doc = zones.zone_document(("pkg.x",), world.project, world.index, world.image,
                              program={"path": os.path.realpath(world.exe), "package": str(world.pkg)})
    from prismpath.information import contextcloud as _cc

    def boom(raw, config):
        raise RuntimeError("no")
    for blind in (_cc.ContextCloudZones(doc, world.home, str(world.exe)),
                  _cc.ContextCloudZones(doc, world.home, str(world.exe), host_path=boom)):
        assert _readings(_facts(blind, cfg)) == dict(information_point.restrictive)
    other = dict(doc, program={"path": "/usr/bin/elsewhere", "package": str(world.pkg)})
    assert _readings(_facts(zones.ContextCloudZones(other, world.home, str(world.exe)), cfg)) == dict(information_point.restrictive)


def test_a_cache_entry_from_before_engine_agreement_was_kept_is_not_believed(world):
    information_point = world.information_point()
    information_point._cache_put("k", "protected")
    assert information_point._cache_get("k") is None
    information_point._cache_put("k", "likely")
    assert information_point._cache_get("k") is None
    entry = {"certainty": "likely", "agreement": 1, "disagreement": 0, "disagreements": []}
    information_point._cache_put("k", entry)
    assert information_point._cache_get("k") is None           # nor one from before the files an answer rests on were kept
    entry = {**entry, "unknown_calls": 0, "info": {"reason": None, "files": [["pkg/a.py", "ab" * 32]]}}
    information_point._cache_put("k", entry)
    assert information_point._cache_get("k") == {**entry, "info": {"reason": None, "files": (("pkg/a.py", "ab" * 32),)}}
    information_point._cache_put("k", {**entry, "info": {"reason": None, "files": "pkg/a.py"}})
    assert information_point._cache_get("k") is None


def test_a_zone_reach_of_none_needs_a_cc_certainty_of_none_for_every_requirement(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    cfg = world.config()
    for said in ("no", "certain", "likely", "unknown", "error"):
        world.answer(pkg__a__f=said)
        for required in ("likely", "certain"):
            for agreement in (1, 2, 64):
                (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
                got = _readings(_facts(_information_point_with(world, required_certainty=required, engine_agreement=agreement), cfg))
                assert got["zone_reach"] != "none" or got["cc_certainty"] == "none", (said, required, agreement)
                if got["cc_certainty"] == "none":     # no engine but Context Cloud: met only by a requirement of 1
                    assert got["zone_reach"] == ("none" if agreement == 1 else "unknown"), (said, required, agreement)
                if got["cc_certainty"] != "none":
                    assert got["zone_reach"] in ("protected", "unknown")


# ---------------------------------------------------------------- the review's fixes (A6 round 2)
def _confined_information_point(world, budget=2.0, **req):
    doc = zones.zone_document(("pkg.secure.check",), world.project, world.index, world.image,
                              program={"path": os.path.realpath(world.exe), "package": str(world.pkg)})
    return Touching(doc, world.home, str(world.exe), budget_s=budget, unconfined=lambda: False, **req)


def test_a_partial_likely_reads_cc_certainty_unknown_zone_reach_protected_and_is_not_cached(world):
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\n", ["f", "g"])
    cfg = world.config()
    world.answer(pkg__a__f="likely", pkg__a__g="slow")
    first = _confined_information_point(world, budget=0.6)
    assert first._confined()
    got = _readings(_facts(first, cfg))
    assert got["zone_reach"] == "protected" and got["cc_certainty"] == "unknown"      # the default is unchanged
    world.answer(pkg__a__f="likely", pkg__a__g="certain")                            # g really is certain
    again = _facts(_confined_information_point(world), cfg)
    assert again.readings["cc_certainty"] == "certain" and again.stats["cached"] is False
    strict = _facts(_confined_information_point(world, required_certainty="certain"), cfg)
    assert strict.readings["zone_reach"] == "protected"                              # nothing stale kept it unknown


def test_a_partial_likely_with_an_error_is_incomplete_and_a_complete_likely_is_cached(world):
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\n", ["f", "g"])
    cfg = world.config()
    world.answer(pkg__a__f="likely", pkg__a__g="error")
    got = _readings(_facts(_confined_information_point(world), cfg))
    assert (got["zone_reach"], got["cc_certainty"]) == ("protected", "unknown")
    assert _readings(_facts(_confined_information_point(world, required_certainty="certain"), cfg))["zone_reach"] == "unknown"
    world.answer(pkg__a__f="likely", pkg__a__g="no")
    assert _readings(_facts(_confined_information_point(world), cfg))["cc_certainty"] == "likely"
    world.answer(pkg__a__f="error", pkg__a__g="error")                               # the cached complete answer holds
    cached = _facts(_confined_information_point(world), cfg)
    assert _readings(cached)["cc_certainty"] == "likely" and cached.stats["cached"] is True


def test_a_certain_beside_a_timeout_is_complete_and_cached(world):
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\n", ["f", "g"])
    world.answer(pkg__a__f="certain", pkg__a__g="slow")
    first = _facts(_confined_information_point(world, budget=0.6), world.config())
    assert _readings(first)["cc_certainty"] == "certain"
    world.answer(pkg__a__f="error", pkg__a__g="error")       # f's answer was cached, so its error is never asked
    again = _facts(_confined_information_point(world), world.config())
    assert again.readings["cc_certainty"] == "certain" and again.stats["functions"] == 2     # g, both ways


def test_the_requirements_are_read_only_after_construction(world):
    information_point = _information_point_with(world, required_certainty="certain", engine_agreement=3)
    assert (information_point.required_certainty, information_point.engine_agreement) == ("certain", 3)
    with pytest.raises(AttributeError):
        information_point.required_certainty = "bogus"
    with pytest.raises(AttributeError):
        information_point.engine_agreement = "3"
    assert (information_point.required_certainty, information_point.engine_agreement) == ("certain", 3)


def test_a_bad_requirement_does_not_hide_the_index_trust_reason(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    doc = zones.zone_document(("pkg.x",), world.project, world.index, world.image,
                              program={"path": "/usr/bin/elsewhere", "package": str(world.pkg)})
    information_point = zones.ContextCloudZones(doc, world.home, str(world.exe), required_certainty="strict")
    assert "elsewhere" in information_point.why and "required certainty" in information_point.requirement_why
    evidence = _facts(information_point, world.config())
    assert evidence.stats["untrusted_index"] == information_point.why and evidence.stats["bad_requirement"] == information_point.requirement_why
    assert evidence.why == information_point.requirement_why


def test_a_requirement_of_n_engines_is_met_by_context_cloud_and_n_minus_one_others(world, monkeypatch):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    cfg = world.config()
    for others, required, want in ((0, 1, "protected"), (0, 2, "unknown"), (1, 2, "protected"), (1, 3, "unknown"),
                                   (63, 64, "protected"), (62, 64, "unknown")):
        world.answer(pkg__a__f=world.reaches("certain", engines=[], engines_agree=others, engines_disagree=0))
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
        got = _readings(_facts(_information_point_with(world, engine_agreement=required), cfg))
        assert (got["zone_reach"], got["cc_engine_agreement"], got["cc_engine_disagreement"]) == (want, others, 0), \
            (others, required)
    world.answer(pkg__a__f=world.reaches("certain", engines=[], engines_agree=64, engines_disagree=0))
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    assert _readings(_facts(_information_point_with(world), cfg)) == {**zones.ContextCloudZones.restrictive, "zone_contract": "none"}


# ------------------------------------------------------------------ engine agreement and disagreement (B-0027)
DISAGREE_EDGE = {"caller": "pkg.a.f", "call": "check", "file": "pkg/a.py",
                 "line": 3, "col": 4, "target": "pkg.other.check"}


def test_one_agreeing_engine_meets_requirement_two(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=world.reaches(
        "certain",
        engines=[{"engine": "pyrefly", "verdict": "agree", "edges": []}],
        engines_agree=1, engines_disagree=0))
    information_point = _information_point_with(world, engine_agreement=2)
    evidence = _facts(information_point, world.config())
    assert _readings(evidence) == {"zone_reach": "protected", "zone_contract": "none", "cc_certainty": "certain",
                                 "cc_engine_agreement": 1, "cc_engine_disagreement": 0}
    assert information_point._engines() == 1
    assert "engine_disagreements" not in evidence.stats


def test_one_disagreeing_engine_forces_unknown_and_keeps_engine_and_edge(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=world.reaches(
        "certain",
        engines=[{"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
        engines_agree=0, engines_disagree=1))
    information_point = _information_point_with(world, engine_agreement=1)
    evidence = _facts(information_point, world.config())
    assert _readings(evidence) == {"zone_reach": "unknown", "zone_contract": "none", "cc_certainty": "unknown",
                                 "cc_engine_agreement": 0, "cc_engine_disagreement": 1}
    assert evidence.names == frozenset()
    assert evidence.stats["engine_disagreements"] == [{"engine": "scip", "edges": [DISAGREE_EDGE]}]


def test_one_agreeing_plus_one_disagreeing_keeps_both_counts_and_stays_unknown(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=world.reaches(
        "certain",
        engines=[{"engine": "pyrefly", "verdict": "agree", "edges": []},
                 {"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
        engines_agree=1, engines_disagree=1))
    information_point = _information_point_with(world, engine_agreement=2)
    evidence = _facts(information_point, world.config())
    assert _readings(evidence) == {"zone_reach": "unknown", "zone_contract": "none", "cc_certainty": "unknown",
                                 "cc_engine_agreement": 1, "cc_engine_disagreement": 1}
    assert evidence.stats["engine_disagreements"] == [{"engine": "scip", "edges": [DISAGREE_EDGE]}]


def test_old_context_cloud_without_engine_keys_reads_zero_and_zero(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    cfg = world.config()
    for said, reach, cert in (("certain", "protected", "certain"), ("likely", "protected", "likely"),
                              ("no", "none", "none")):
        world.answer(pkg__a__f=said)
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
        evidence = _facts(_information_point_with(world), cfg)
        assert _readings(evidence) == {"zone_reach": reach, "zone_contract": "none", "cc_certainty": cert,
                                     "cc_engine_agreement": 0, "cc_engine_disagreement": 0}
        assert "engine_disagreements" not in evidence.stats


def test_two_functions_take_minimum_agreement_and_maximum_disagreement(world):
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\n", ["f", "g"])
    cfg = world.config()
    world.answer(
        pkg__a__f=world.reaches("certain", engines=[], engines_agree=3, engines_disagree=0),
        pkg__a__g=world.reaches("certain", engines=[], engines_agree=1, engines_disagree=0))
    got = _facts(_information_point_with(world, engine_agreement=2), cfg)
    assert got.readings == {"zone_reach": "protected", "zone_contract": "none", "cc_certainty": "certain",
                            "cc_engine_agreement": 1, "cc_engine_disagreement": 0}
    assert _readings(_facts(_information_point_with(world, engine_agreement=3), cfg))["zone_reach"] == "unknown"

    edge_b = {**DISAGREE_EDGE, "caller": "pkg.a.g", "line": 7}
    world.answer(
        pkg__a__f=world.reaches("certain",
                                engines=[{"engine": "pyrefly", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
                                engines_agree=2, engines_disagree=1),
        pkg__a__g=world.reaches("likely",
                                engines=[{"engine": "pyrefly", "verdict": "disagree", "edges": [DISAGREE_EDGE]},
                                         {"engine": "scip", "verdict": "disagree", "edges": [edge_b]}],
                                engines_agree=1, engines_disagree=2))
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    got = _facts(_information_point_with(world), cfg)
    assert got.readings == {"zone_reach": "unknown", "zone_contract": "none", "cc_certainty": "unknown",
                            "cc_engine_agreement": 1, "cc_engine_disagreement": 2}
    assert got.stats["engine_disagreements"] == [
        {"engine": "pyrefly", "edges": [DISAGREE_EDGE]},
        {"engine": "scip", "edges": [edge_b]}]


def test_disagreement_on_none_makes_zone_reach_unknown_and_records_disagreement(world):
    """B-0038: an engine that disagrees makes the answer unknown, a `no` included, unless Context Cloud reports the
    disagreement absorbed by its widened walk (the tests below)."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=world.reaches(
        "no",
        engines=[{"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
        engines_agree=0, engines_disagree=1))
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence) == {"zone_reach": "unknown", "zone_contract": "none", "cc_certainty": "unknown",
                                 "cc_engine_agreement": 0, "cc_engine_disagreement": 1}
    assert evidence.stats["engine_disagreements"] == [{"engine": "scip", "edges": [DISAGREE_EDGE]}]


def _absorbed_no(**extra):
    payload = {"certainty": "no", "engines": [{"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
               "engines_agree": 0, "engines_disagree": 1, "disagreements_absorbed": True, "widening_rules": 8,
               "disagreement_edges": {"added": 1, "by_engine": {"scip": 1}, "rounds": 1}}
    payload.update(extra)
    return {"payload": payload}


def test_a_disagreement_the_widened_walk_absorbed_leaves_the_no_and_is_kept_in_the_stats(world):
    """B-0039: Context Cloud walked the other engine's target as one more possible edge and the `no` held, so the
    disagreement no longer forces `unknown`. Its count, engine and edge are kept."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=_absorbed_no())
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence) == {"zone_reach": "none", "zone_contract": "none", "cc_certainty": "none",
                                 "cc_engine_agreement": 0, "cc_engine_disagreement": 1}
    assert evidence.stats["engine_disagreements"] == [{"engine": "scip", "edges": [DISAGREE_EDGE]}]
    assert evidence.stats["absorbed_disagreements"] == 2           # the forward and the reverse answer
    assert believed(evidence.stats)                                 # nothing but the general `none` reads unknown


def test_an_absorbed_disagreement_still_needs_the_engine_agreement_asked(world):
    """`policy.cc_engine_agreement` of 2 needs one more engine that agrees at every site of the widened closure, and an
    engine whose disagreement was absorbed is not one."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=_absorbed_no())
    information_point = _information_point_with(world, engine_agreement=2)
    evidence = _facts(information_point, world.config())
    assert _readings(evidence)["zone_reach"] == "unknown" and _readings(evidence)["cc_certainty"] == "none"
    assert any(e["reason"] == "engine_agreement" for e in evidence.stats["unknown_because"])
    world.answer(pkg__a__f=_absorbed_no(engines=[
        {"engine": "pyrefly", "verdict": "agree", "edges": []},
        {"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}], engines_agree=1))
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    assert _readings(_facts(_information_point_with(world, engine_agreement=2), world.config()))["zone_reach"] == "none"


def test_absorbed_is_read_only_on_a_no(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=_absorbed_no(certainty="likely"))
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown" and _readings(evidence)["cc_certainty"] == "unknown"
    assert any(e["reason"] == "engine_disagreement" for e in evidence.stats["unknown_because"])


def test_a_no_with_a_disagreement_not_absorbed_still_reads_unknown(world):
    """One answer absorbed, another `no` that says nothing of the widening (an older Context Cloud): `unknown`."""
    world.add("pkg/a.py", "def f(): pass\ndef g(): pass\n", ["f", "g"])
    world.answer(pkg__a__f=_absorbed_no(), pkg__a__g=world.reaches(
        "no", engines=[{"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
        engines_agree=0, engines_disagree=1))
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown" and _readings(evidence)["cc_certainty"] == "unknown"
    assert any(e["reason"] == "engine_disagreement" for e in evidence.stats["unknown_because"])


@pytest.mark.parametrize("rules", [None, 1, 2, 3, 4, 5, 6, 7])
def test_an_absorbed_no_from_widening_rules_below_the_floor_reads_unknown(world, rules):
    """The review's cache finding. Context Cloud 6804731 gave absorbed `no` answers with no `widening_rules` (version 1,
    which walked an engine's method target alone). The information point believes an absorbed `no` only from rules at or above
    `MIN_WIDENING_RULES`."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    answer = _absorbed_no(widening_rules=0 if rules is None else rules)    # the stand in fills a missing one in
    world.answer(pkg__a__f=answer)
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown" and _readings(evidence)["cc_certainty"] == "unknown"
    assert evidence.stats["unknown_because"]          # a `no` below the floor is not read at all (`cc_failed`)


def test_a_plain_no_below_the_widening_rules_floor_reads_unknown_fresh(world):
    """The recheck's plain `no` finding, fresh. A Context Cloud older than the floor (main gave no `widening_rules`)
    did not cross check an engine that names several targets, so its plain `no` is not believed."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    for rules in (0, 1, 2, 3, 4, 5, 6, 7):   # 0 stands for none at all, which the stand in would fill in
        world.answer(pkg__a__f={"payload": {"certainty": "no", "engines": [], "engines_agree": 0,
                                            "engines_disagree": 0, "widening_rules": rules}})
        evidence = _facts(_information_point_with(world), world.config())
        assert _readings(evidence)["zone_reach"] == "unknown", rules
    world.answer(pkg__a__f={"payload": {"certainty": "no", "widening_rules": 8}})
    assert _readings(_facts(_information_point_with(world), world.config()))["zone_reach"] == "none"


def test_a_plain_no_cached_from_older_widening_rules_is_asked_again(world):
    """The recheck's plain `no` finding, cached. A `no` cached by an information point that kept no rules version (or a low one)
    outlived an upgrade of Context Cloud at the same path. It is asked again, so the program's answer decides."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    information_point = _confined_information_point(world)
    for info in ({"reason": None, "files": []}, {"reason": None, "files": [], "rules": 2},
                 {"reason": None, "files": [], "rules": 3}, {"reason": None, "files": [], "rules": 4},
                 {"reason": None, "files": [], "rules": 5}, {"reason": None, "files": [], "rules": 6},
                 {"reason": None, "files": [], "rules": 7}):
        entry = {"certainty": "none", "agreement": 0, "disagreement": 0, "disagreements": [], "unknown_calls": 0,
                 "info": info}
        assert information_point._cache_get("k", {"k": entry}) is None
        for direction in (zones_forward(), zones_reverse()):
            information_point._cache_put(information_point._cache_key("pkg.a.f", direction), entry)
        world.answer(pkg__a__f="unknown")
        evidence = _facts(_confined_information_point(world), world.config())
        assert evidence.stats["cached"] is False and _readings(evidence)["zone_reach"] == "unknown"
    entry = {**entry, "info": {"reason": None, "files": [], "rules": 8}}
    assert information_point._cache_get("k", {"k": entry})["info"]["rules"] == 8


def test_context_clouds_dynamic_code_reason_reaches_the_journal_line(world):
    """Reflection or code run from a string in the project makes Context Cloud read `unknown` (`dynamic_code`), and the
    point keeps that reason rather than the generic `cc_unknown`."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f={"payload": {"certainty": "unknown", "reason": "dynamic_code"}})
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown"
    assert any(e["reason"] == "dynamic_code" for e in evidence.stats["unknown_because"])


@pytest.mark.parametrize("reason", ["module_import", "name_lookup", "unsupported_construct"])
def test_context_clouds_import_and_name_lookup_reasons_reach_the_journal_line(world, reason):
    """Rules version 6 (B-0044). Top level code an import runs, and a call that looks its function up by name on an
    object of another class or a replaced module, make Context Cloud read `unknown` with these reasons, which the information point
    keeps rather than the generic `cc_unknown`."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f={"payload": {"certainty": "unknown", "reason": reason}})
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown"
    assert any(e["reason"] == reason for e in evidence.stats["unknown_because"])


def test_a_cached_absorbed_no_from_before_the_rules_had_a_version_is_asked_again(world):
    """An absorbed `no` cached by the point at 59ab59d0 (`absorbed: true`, no version) outlived a change of Context Cloud
    at the same path. It is no longer read from the cache, so the program's current answer decides."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    information_point = _confined_information_point(world)
    entry = {"certainty": "none", "agreement": 0, "disagreement": 1,
             "disagreements": [{"engine": "scip", "edges": [DISAGREE_EDGE]}], "unknown_calls": 0,
             "info": {"reason": None, "files": [], "absorbed": True}}
    assert information_point._cache_get("k", {"k": entry}) is None
    for direction in (zones_forward(), zones_reverse()):
        information_point._cache_put(information_point._cache_key("pkg.a.f", direction), entry)
    world.answer(pkg__a__f=world.reaches("unknown", engines=[{"engine": "scip", "verdict": "disagree",
                                                              "edges": [DISAGREE_EDGE]}], engines_agree=0,
                                         engines_disagree=1))
    evidence = _facts(_confined_information_point(world), world.config())
    assert evidence.stats["cached"] is False and _readings(evidence)["zone_reach"] == "unknown"


def zones_forward():
    from prismpath.information import contextcloud
    return contextcloud.FORWARD


def zones_reverse():
    from prismpath.information import contextcloud
    return contextcloud.REVERSE


@pytest.mark.parametrize("bad", ["yes", 1, None])
def test_an_absorbed_flag_that_is_not_a_bool_is_not_read(world, bad):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=_absorbed_no(disagreements_absorbed=bad))
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown"


def test_a_protected_answer_beside_an_absorbed_no_counts_the_disagreement_in_full(world):
    """The review's mixed reading. Forward `likely` with no disagreement, reverse `no` with an absorbed disagreement.
    The absorbed disagreement narrows only a `none`, so the change reads `unknown` and `unknown`, as before."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=world.reaches("likely", engines=[], engines_agree=0, engines_disagree=0),
                 back_pkg__a__f=_absorbed_no(files=[], unknown_named=0, unknown_unnamed=0, value_calls_in_reach=0,
                                             unknown_call_names=[], direction="reverse"))
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence) == {"zone_reach": "unknown", "zone_contract": "none", "cc_certainty": "unknown", "cc_engine_agreement": 0,
                                 "cc_engine_disagreement": 1}


def test_context_cloud_reading_the_widened_reach_as_unknown_reads_unknown(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=world.reaches("unknown", engines=[
        {"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}], engines_agree=0, engines_disagree=1))
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown"


def test_a_cached_absorbed_no_stays_absorbed(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=_absorbed_no())
    first = _facts(_confined_information_point(world), world.config())
    assert first.stats["cached"] is False and _readings(first)["zone_reach"] == "none"
    world.answer(pkg__a__f="error")
    second = _facts(_confined_information_point(world), world.config())
    assert second.stats["cached"] is True
    assert _readings(second) == _readings(first)


def test_cached_disagreement_keeps_counts_and_edges(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=world.reaches(
        "certain",
        engines=[{"engine": "pyrefly", "verdict": "agree", "edges": []},
                 {"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
        engines_agree=1, engines_disagree=1))
    first = _facts(_confined_information_point(world), world.config())
    assert first.stats["cached"] is False
    world.answer(pkg__a__f="error")
    second = _facts(_confined_information_point(world), world.config())
    assert second.stats["cached"] is True
    assert second.readings == {"zone_reach": "unknown", "zone_contract": "none", "cc_certainty": "unknown",
                               "cc_engine_agreement": 1, "cc_engine_disagreement": 1}
    assert second.stats["engine_disagreements"] == [{"engine": "scip", "edges": [DISAGREE_EDGE]}]


def test_disagreeing_engine_and_edge_reach_the_receipt_journal(world, home, image, monkeypatch, tmp_path):
    from prismpath.ledgers import run_store as run_module
    from prismpath.kernel import canon2
    monkeypatch.setenv("HOME", str(tmp_path / "userhome"))
    monkeypatch.setattr(commands, "config_dir", lambda env=None: home)
    monkeypatch.setattr(decide, "config_dir", lambda env=None: home)
    (home / commands.POLICY_FILE).write_bytes(image)
    (home / commands.ATTESTATION_FILE).write_bytes(commands._attestation(home, image))
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.answer(pkg__a__f=world.reaches(
        "certain",
        engines=[{"engine": "pyrefly", "verdict": "agree", "edges": []},
                 {"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
        engines_agree=1, engines_disagree=1))
    doc = zones.zone_document(("pkg.secure.check",), world.project, world.index, image,
                              program={"path": os.path.realpath(world.exe), "package": str(world.pkg)})
    information_point = zones.ContextCloudZones(doc, home, str(world.exe), budget_s=2.0,
                                    host_path=lambda raw, cfg: classifier.host_path(raw, cfg))
    monkeypatch.setattr(zones, "information_point", lambda _h, _i, _ws, _e=None: information_point)
    payload = {**HOOK_INPUT, "session_id": "disagree-run", "cwd": str(world.project), "tool_name": "Write",
               "tool_input": {"file_path": "pkg/a.py", "content": "def f(): return 1\n"}}
    answer = commands.hook(json.dumps(payload).encode("utf-8"), {"CLAUDE_PROJECT_DIR": str(world.project)})
    assert answer["hookSpecificOutput"]["permissionDecision"] == "ask"
    store = run_module.RunStore(home / commands.RUNS_DIR, fold=session_state.FOLD)
    run = store.get("disagree-run")
    lines = [canon2.loads(line) for line in (run.dir / run_module.JOURNAL).read_bytes().splitlines()]
    assert len(lines) == 1
    assert lines[0]["engine_disagreements"] == [{"engine": "scip", "edges": [DISAGREE_EDGE]}]
    assert run.verify(home)["receipts"] == 1

    # A call with no disagreement writes no engine_disagreements key on the journal line
    (home / zones.CACHE_FILE).unlink(missing_ok=True)
    world.answer(pkg__a__f=world.reaches(
        "no", engines=[{"engine": "pyrefly", "verdict": "agree", "edges": []}],
        engines_agree=1, engines_disagree=0))
    payload_clean = {**payload, "session_id": "clean-run"}
    commands.hook(json.dumps(payload_clean).encode("utf-8"), {"CLAUDE_PROJECT_DIR": str(world.project)})
    clean_run = store.get("clean-run")
    clean_lines = [canon2.loads(line) for line in (clean_run.dir / run_module.JOURNAL).read_bytes().splitlines()]
    assert len(clean_lines) == 1 and "engine_disagreements" not in clean_lines[0]

    # Also verify a policy declaring the Context Cloud fields carries disagreements through zone_evidence_details
    import io
    from prismpath.kernel import policy_source as ps
    default_rules = (Path(__file__).resolve().parents[1] / "agent" / "policy" / "agent_default.rules.md").read_text(encoding="utf-8")
    cc_src = default_rules.replace(
        "field.zone_reach: category none|protected|unknown\n",
        "field.zone_reach: category none|protected|unknown\n"
        "field.cc_certainty: category none|likely|certain|unknown\n"
        "field.cc_engine_agreement: int min=0 max=63\n"
        "field.cc_engine_disagreement: int min=0 max=63\n")
    cc_image = ps.compile_full(cc_src).image
    src_dir = tmp_path / "cc_manifest"
    src_dir.mkdir()
    (src_dir / "cc.rules.md").write_text(cc_src, encoding="utf-8")
    (src_dir / "cc.core.json").write_bytes(cc_image)
    manifest = src_dir / "cc.policy.md"
    manifest.write_text(
        "---\nname: test.cc\nstart: core_decision\n"
        "policy.id: test.cc\npolicy.stream: test.cc\npolicy.seq: 1\npolicy.targets: agent\n"
        "policy.widens: yes\npolicy.valid_days: 30\n"
        "policy.rules: cc.rules.md\npolicy.image: cc.core.json\n"
        f"policy.rules_sha256: {hashlib.sha256(cc_src.encode()).hexdigest()}\n"
        f"policy.image_sha256: {hashlib.sha256(cc_image).hexdigest()}\n"
        "policy.points: contextcloud\n"
        "---\n## core_decision\n-> refuse_135: always\n",
        encoding="utf-8")
    cc_home = tmp_path / "cc_home"
    monkeypatch.setattr(commands, "config_dir", lambda env=None: cc_home)
    monkeypatch.setattr(decide, "config_dir", lambda env=None: cc_home)
    assert commands.init(world.project, yes=True, as_json=True, out=io.StringIO(), policy=str(manifest)) == 0
    (home / zones.CACHE_FILE).unlink(missing_ok=True)
    world.answer(pkg__a__f=world.reaches(
        "certain",
        engines=[{"engine": "pyrefly", "verdict": "agree", "edges": []},
                 {"engine": "scip", "verdict": "disagree", "edges": [DISAGREE_EDGE]}],
        engines_agree=1, engines_disagree=1))
    cc_answer = commands.hook(json.dumps({**payload, "session_id": "cc-disagree-run"}).encode("utf-8"),
                              {"CLAUDE_PROJECT_DIR": str(world.project)})
    assert cc_answer["hookSpecificOutput"]["permissionDecision"] == "ask", cc_answer
    cc_store = run_module.RunStore(cc_home / commands.RUNS_DIR, fold=session_state.FOLD)
    cc_run = cc_store.get("cc-disagree-run")
    cc_lines = [canon2.loads(line) for line in (cc_run.dir / run_module.JOURNAL).read_bytes().splitlines()]
    assert len(cc_lines) == 1
    assert cc_lines[0]["engine_disagreements"] == [{"engine": "scip", "edges": [DISAGREE_EDGE]}]
    assert cc_run.verify(cc_home)["receipts"] == 1

    # Malformed engine_disagreements is refused by Extras.valid
    for bad in ([], [{"engine": "", "edges": []}], [{"engine": "scip", "edges": [{"caller": "a"}]}],
                [{"engine": "scip", "edges": [{**DISAGREE_EDGE, "line": -1}]}],
                [{"engine": "scip", "edges": [{**DISAGREE_EDGE, "col": True}]}]):
        assert not run_module.Extras.valid({"i": 0, "reading": "00", "receipt": {}, "engine_disagreements": bad})


def test_a_no_whose_digest_is_not_the_index_it_rests_on_reads_unknown(world):
    """Rules version 7 (B-0044 review finding 9). A `no` rests on every indexed file and says so by one digest over
    them. A digest of fewer files, or none, is not believed."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.add("pkg/b.py", "def g(): pass\n", ["g"])
    world.answer(pkg__a__f={"payload": {"certainty": "no", "index_digest": "0" * 64}})
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown"
    assert any(e["reason"] == "stale_closure" and e["name"] == "index_digest" for e in evidence.stats["unknown_because"])
    world.answer(pkg__a__f={"payload": {"certainty": "no", "index_digest": None}})
    assert _readings(_facts(_information_point_with(world), world.config()))["zone_reach"] == "unknown"     # `cc_failed`
    world.answer()
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)     # the first `no` was cached, and stays refused
    last = _facts(_information_point_with(world), world.config())
    assert _readings(last)["zone_reach"] == "none", last.stats


@pytest.mark.parametrize("later", ["import safe\n", "X = 2\n", "class Other:\n    pass\n"])
def test_a_change_to_a_file_no_answer_names_reads_unknown_fresh_and_cached(world, later):
    """The review's three stale scenarios: the answers name no file but rest on every indexed one, so a change on the
    disk to a file nothing in either reach holds, with no new index, reads `unknown`, whether the answer is asked
    again or read from the cache."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.add("pkg/boot.py", "X = 1\n", [])
    world.answer(pkg__a__f={"payload": {"certainty": "no", "files": []}})
    information_point = _confined_information_point(world)
    assert _readings(_facts(information_point, world.config()))["zone_reach"] == "none"
    (world.project / "pkg" / "boot.py").write_text(later)
    cached = _facts(information_point, world.config())
    assert _readings(cached)["zone_reach"] == "unknown"
    assert any(e["reason"] == "stale_closure" and e["name"] == "pkg/boot.py" for e in cached.stats["unknown_because"])
    assert _readings(_facts(_information_point_with(world), world.config()))["zone_reach"] == "unknown"


@pytest.mark.parametrize("rel", ["hook.pth", "sitecustomize.py", "pkg/usercustomize.py"])
def test_a_startup_file_anywhere_in_the_project_reads_unknown(world, rel):
    """Rules version 8: a `.pth`, `sitecustomize.py` or `usercustomize.py` runs at startup when its directory is a site
    directory, and no digest names it, so the information point reads the disk for one on every call."""
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    assert _readings(_facts(_information_point_with(world), world.config()))["zone_reach"] == "none"
    (world.project / rel).parent.mkdir(parents=True, exist_ok=True)
    (world.project / rel).write_text("import pkg\n")
    evidence = _facts(_information_point_with(world), world.config())
    assert _readings(evidence)["zone_reach"] == "unknown"
    assert any(e["reason"] == "unsupported_construct" and e["name"] == rel for e in evidence.stats["unknown_because"])
