# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Contract statements in the zone information point (B-0042, build order step two, spec-policy-distribution.md AF1).

The zone document holds the owner's contract beside the protected names, signed with them. The information point asks Context
Cloud which statements hold (`contextcloud contracts --json`), binds each to the digest of every indexed file on the
disk on every call, and hands each question only the statements that hold, are bound and that the change does not
break. A broken, unchecked or unbound statement is not used, so the question is exactly the one without it. An edit
that would break a held statement reads `zone_contract` `breaks`, one the information point cannot read for it `unknown`, and the
journal line names every statement's state and use (`zone_contracts`). The stand in program answers as Context Cloud
does, from a table the test writes."""
import hashlib
import io
import json
import os
import sqlite3
import stat
import sys
from pathlib import Path

import pytest

from prismpath.agent import claude_code, commands, zones
from prismpath.reading import classifier
from prismpath.agent.policy import Policy, starter_path
from prismpath.distribution import kinds
from prismpath.information import contracts as contract_rules
from prismpath.kernel import canon2
from prismpath.ledgers import run_store
from prismpath.tests.test_zones import HOOK_INPUT, home, image  # noqa: F401 - fixtures

TEST_ROOTS = {"statement": "test_roots", "globs": ["tests/**"]}
NO_REBINDING = {"statement": "no_rebinding"}
CONTRACT = {"format": 1, "statements": [TEST_ROOTS, NO_REBINDING]}

FAKE = """#!{python}
import hashlib, json, sqlite3, sys
argv = sys.argv[1:]
table = json.load(open({answers!r}))
log = open({log!r}, "a")
index = argv[argv.index("--index") + 1]
handed = json.loads(sys.stdin.read()) if "--contract" in argv else None
if argv[0] == "contracts":
    db = sqlite3.connect(index)
    rows = sorted(db.execute("SELECT file, sha256 FROM files WHERE tier = 'saved'"))
    binding = hashlib.sha256("".join(f"{{f}}\\t{{s}}\\n" for f, s in rows).encode()).hexdigest()
    log.write("contracts\\n")
    out = []
    for item in handed["statements"]:
        state, what = table.get("states", {{}}).get(item["statement"], ["unchecked", "not a statement this Context Cloud knows"])
        out.append({{"statement": item["statement"], "state": state,
                     "witness": {{"file": "pkg/x.py", "line": 1, "col": 0, "what": what}} if state == "broken" else None,
                     "reason": what if state == "unchecked" else None, "uses": {{}}}})
    print(json.dumps({{"command": "contracts", "format": 1, "binding": table.get("binding", binding),
                      "statements": out}}))
    sys.exit(0)
name = argv[1]
reverse, added = "--reverse" in argv, "--added" in argv
mark = ("<+" if added else "<-" if reverse else "") + name
used = sorted(s["statement"] for s in handed["statements"]) if handed else []
log.write(mark + ("+" + ",".join(used) if handed else "") + "\\n")
key = mark + ("+" + ",".join(used) if used else "")
certainty = table.get("answers", {{}}).get(key, table.get("answers", {{}}).get(mark, "no"))
payload = {{"command": "reaches", "certainty": certainty, "engines": [], "engines_agree": 0, "engines_disagree": 0}}
if reverse:
    payload.update(direction="reverse", unknown_named=0, unknown_unnamed=0, value_calls_in_reach=0,
                   unknown_call_names=[])
if added:
    payload["added"] = True
if certainty == "no":      # as Context Cloud: every indexed file, and one digest over them
    rows = sorted(sqlite3.connect(index).execute("SELECT file, sha256 FROM files WHERE tier = 'saved'"))
    payload.update(files=[{{"file": f, "sha256": h}} for f, h in rows], widening_rules=8, unknown_calls_in_reach=0,
                   index_digest=hashlib.sha256("".join(f"{{f}}\\t{{h}}\\n" for f, h in rows).encode()).hexdigest())
if handed is not None:
    payload["contracts"] = {{"format": 1, "binding": "0" * 64, "statements": [
        {{"statement": s["statement"], "state": "holds", "used": s["statement"] in table.get("uses", ["test_roots"]),
          "witness": None, "reason": None}} for s in handed["statements"]]}}
print(json.dumps(payload))
"""


class Project:
    """A small project with production code and a test package, an index of it, and a stand in Context Cloud."""

    def __init__(self, tmp_path, home, image, contract=CONTRACT):
        self.project = tmp_path / "proj"
        for rel, text in {"pkg/__init__.py": "", "pkg/secure.py": "def check(t):\n    return t\n",
                          "pkg/app.py": "def run(t):\n    return t + 1\n",
                          "tests/__init__.py": "", "tests/test_app.py": "def test_run():\n    assert 1\n"}.items():
            (self.project / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.project / rel).write_text(text)
        self.index = tmp_path / "index.sqlite"
        db = sqlite3.connect(self.index)
        db.execute("CREATE TABLE files (file TEXT, tier TEXT, module TEXT, sha256 TEXT)")
        db.execute("CREATE TABLE symbols (file TEXT, tier TEXT, symbol TEXT, symbol_kind TEXT)")
        db.execute("CREATE TABLE edges (file TEXT, tier TEXT, kind TEXT, subject TEXT, name TEXT, target TEXT)")
        for rel, functions in {"pkg/__init__.py": [], "pkg/secure.py": ["check"], "pkg/app.py": ["run"],
                               "tests/__init__.py": [], "tests/test_app.py": ["test_run"]}.items():
            module = rel[:-3].replace("/", ".").replace(".__init__", "")
            sha = hashlib.sha256((self.project / rel).read_bytes()).hexdigest()
            db.execute("INSERT INTO files VALUES (?, 'saved', ?, ?)", (rel, module, sha))
            for f in functions:
                db.execute("INSERT INTO symbols VALUES (?, 'saved', ?, 'function')", (rel, f"{module}.{f}"))
        db.commit()
        db.close()
        self.table = tmp_path / "table.json"
        self.log = tmp_path / "calls.log"
        self.exe = tmp_path / "contextcloud"
        self.exe.write_text(FAKE.format(python=sys.executable, answers=str(self.table), log=str(self.log)))
        self.exe.chmod(self.exe.stat().st_mode | stat.S_IXUSR)
        self.pkg = tmp_path / "ccpackage"
        self.pkg.mkdir()
        self.home, self.image = home, image
        self.contract = contract
        self.say()

    def say(self, states=None, answers=None, uses=("test_roots",), binding=None):
        table = {"states": states or {"test_roots": ["holds", None], "no_rebinding": ["holds", None]},
                 "answers": answers or {}, "uses": list(uses)}
        if binding:
            table["binding"] = binding
        self.table.write_text(json.dumps(table))
        self.log.unlink(missing_ok=True)

    def calls(self):
        return self.log.read_text().split() if self.log.exists() else []

    def doc(self):
        return zones.zone_document(["pkg.secure.check"], self.project, self.index, self.image,
                                   program={"path": os.path.realpath(self.exe), "package": str(self.pkg)},
                                   contracts=self.contract)

    def information_point(self):
        return zones.ContextCloudZones(self.doc(), self.home, str(self.exe), budget_s=5.0)

    def read(self, information_point, rel, new):
        information_point.bind_edits({rel: new})
        try:
            evidence = information_point.facts(_Change(rel, classifier.Config.for_workspace(self.project)), 5.0)
        finally:
            information_point.release_edits()
        return evidence


class _Change:
    def __init__(self, raw_path, config, edit=None):
        self.raw_path, self.config, self.edit = raw_path, config, edit


@pytest.fixture()
def proj(tmp_path, home, image):  # noqa: F811 - the fixtures of test_zones
    return Project(tmp_path, home, image)


def _log(information_point):
    return {e["statement"]: e for e in information_point.contract_log}


# -- where the contract lives ------------------------------------------------------------------------------------------

def test_the_zone_document_holds_the_contract_signed_with_the_names(home, image, tmp_path):  # noqa: F811
    project = tmp_path / "proj"
    project.mkdir()
    zones.sign(home, zones.zone_document(["a.one"], project, None, image, contracts=CONTRACT))
    doc = zones.load(home, image, project)
    assert doc["contracts"] == CONTRACT
    signed = (home / zones.ZONES_FILE).read_bytes()
    (home / zones.ZONES_FILE).write_bytes(signed.replace(b"tests/**", b"src/***"))
    with pytest.raises(zones.ZoneError):
        zones.load(home, image, project)                       # a contract change needs the owner's signature
    with pytest.raises(zones.ZoneError):
        zones.zone_document(["a.one"], project, None, image, contracts={"format": 1, "statements": [
            {"statement": "test_roots", "globs": "tests/**"}]})
    without = zones.zone_document(["a.one"], project, None, image)
    assert "contracts" not in without


def test_agent_zones_format_2_holds_a_contract_and_format_1_is_still_read():
    from prismpath import canon
    old = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT, "protected": ["a.b"]})
    assert "contracts" not in kinds.read_zones(old) and kinds.read_zones(old)["protected"] == ["a.b"]
    new = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT_2, "protected": ["a.b"],
                              "contracts": CONTRACT})
    assert kinds.read_zones(new)["contracts"] == CONTRACT
    for bad in ({"format": 1}, {"format": 1, "statements": []}, {"format": "1", "statements": [TEST_ROOTS]},
                {"format": 1, "statements": [{"globs": []}]}):
        body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT_2,
                                   "protected": ["a.b"], "contracts": bad})
        with pytest.raises(kinds.Refused):
            kinds.read_zones(body)
    with pytest.raises(kinds.Refused):     # /1 with a contract is not /1
        kinds.read_zones(canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT,
                                             "protected": ["a.b"], "contracts": CONTRACT}))


# -- the binding and the fallback --------------------------------------------------------------------------------------

def test_a_held_and_bound_statement_is_handed_to_each_question_and_named_on_the_journal_line(proj):
    information_point = proj.information_point()
    evidence = proj.read(information_point, "pkg/app.py", "def run(t):\n    return t + 2\n")
    # Context Cloud's general `no` is evidence and does not allow an edit (the owner's decision of 2026-12-06)
    assert evidence.readings["zone_reach"] == "unknown" and evidence.readings["zone_contract"] == "none"
    assert evidence.stats.get("context_cloud_said") == "none"
    asked = [c for c in proj.calls() if c != "contracts"]
    assert asked and all(c.endswith("+no_rebinding,test_roots") for c in asked), asked
    log = _log(information_point)
    assert log["test_roots"] == {"statement": "test_roots", "state": "holds", "used": True, "breaks": False,
                                 "what": None}
    assert log["no_rebinding"]["state"] == "holds" and log["no_rebinding"]["used"] is False


@pytest.mark.parametrize("state", ["broken", "unchecked"])
def test_a_statement_that_does_not_hold_is_not_handed_and_the_question_is_the_one_without_it(proj, state):
    proj.say(states={"test_roots": [state, "why"], "no_rebinding": [state, "why"]})
    information_point = proj.information_point()
    proj.read(information_point, "pkg/app.py", "def run(t):\n    return t + 2\n")
    asked = [c for c in proj.calls() if c != "contracts"]
    assert asked and not any("+" in c for c in asked)           # exactly the command a zone file with no contract runs
    assert {e["state"] for e in information_point.contract_log} == {state}
    assert not any(e["used"] for e in information_point.contract_log)


def test_a_held_statement_whose_binding_no_longer_matches_the_disk_is_unbound_and_not_used(proj):
    """The agnostic answer, the statement named unbound (spec case 366 is in test_distribution_zone_reach.py)."""
    (proj.project / "tests" / "test_app.py").write_text("def test_run():\n    assert 2\n")   # not indexed again
    information_point = proj.information_point()
    proj.say(answers={"pkg.app.run+test_roots": "no", "pkg.app.run": "unknown"})
    evidence = proj.read(information_point, "pkg/app.py", "def run(t):\n    return t + 2\n")
    assert evidence.readings["zone_reach"] == "unknown"
    assert not any("+" in c for c in proj.calls() if c != "contracts")
    assert {e["state"] for e in information_point.contract_log} == {"unbound"}


def test_a_statement_context_cloud_does_not_know_reads_unchecked_and_is_not_used(proj, tmp_path):
    """The agnostic answer, `unchecked`."""
    proj.contract = {"format": 1, "statements": [{"statement": "zone_values", "classes": ["A"]}]}
    proj.say(states={})
    information_point = proj.information_point()
    proj.read(information_point, "pkg/app.py", "def run(t):\n    return t + 2\n")
    assert not any("+" in c for c in proj.calls() if c != "contracts")
    assert information_point.contract_log == [{"statement": "zone_values", "state": "unchecked", "used": False, "breaks": False,
                                   "what": "not a statement this Context Cloud knows"}]


def test_a_binding_context_cloud_did_not_check_the_index_on_reads_unbound(proj):
    proj.say(binding="f" * 64)
    information_point = proj.information_point()
    proj.read(information_point, "pkg/app.py", "def run(t):\n    return t + 2\n")
    assert {e["state"] for e in information_point.contract_log} == {"unbound"}


def test_a_contract_check_that_fails_reads_zone_contract_unknown_and_hands_nothing(proj):
    proj.table.write_text("not json")
    information_point = proj.information_point()
    evidence = proj.read(information_point, "pkg/app.py", "def run(t):\n    return t + 2\n")
    assert evidence.readings["zone_contract"] == "unknown"
    assert {e["state"] for e in information_point.contract_log} == {"unknown"}


def test_no_statements_failure_makes_a_reading_none(proj):
    """With every statement broken, unchecked or unbound the answers are exactly those of a zone file with no contract,
    and a question that reads `unknown` without the contract reads `unknown` with it."""
    proj.say(answers={"pkg.app.run+no_rebinding,test_roots": "no", "pkg.app.run": "unknown",
                      "<-pkg.app.run": "unknown"})
    for states in ({"test_roots": ["broken", "w"], "no_rebinding": ["broken", "w"]},
                   {"test_roots": ["unchecked", "r"], "no_rebinding": ["unchecked", "r"]}):
        proj.say(states=states, answers={"pkg.app.run+no_rebinding,test_roots": "no", "pkg.app.run": "unknown"})
        with_contract = proj.read(proj.information_point(), "pkg/app.py", "def run(t):\n    return t + 2\n").readings
        proj.contract = None
        without = proj.read(proj.information_point(), "pkg/app.py", "def run(t):\n    return t + 2\n").readings
        proj.contract = CONTRACT
        assert with_contract["zone_reach"] == without["zone_reach"] == "unknown"
        assert {k: v for k, v in with_contract.items() if k != "zone_contract"} == \
            {k: v for k, v in without.items() if k != "zone_contract"}


# -- the edit side -----------------------------------------------------------------------------------------------------

def test_an_edit_to_a_test_file_under_a_held_test_roots_reads_unknown_since_the_test_roots_way_is_parked(proj):
    """No contract statement allows an edit (the owner's decision of 2026-12-06): the statement holds and the edit is
    confined to the roots, and the reading is the general one, which does not allow."""
    information_point = proj.information_point()
    evidence = proj.read(information_point, "tests/test_app.py", "def test_run():\n    assert 2\n")
    assert evidence.readings["zone_reach"] == "unknown" and evidence.readings["zone_contract"] == "none"
    assert information_point._test_root_edit is True                          # confined to the held roots: evidence only
    assert _log(information_point)["test_roots"]["state"] == "holds"
    new_file = proj.read(information_point, "tests/test_new.py", "def test_x():\n    pass\n")
    assert new_file.readings["zone_reach"] == "unknown"


def test_a_production_edit_adding_an_import_of_a_test_module_breaks_test_roots(proj):
    """`zone_contract` `breaks`, and the reach questions of that edit are asked without test_roots."""
    information_point = proj.information_point()
    evidence = proj.read(information_point, "pkg/app.py", "def run(t):\n    import tests.test_app\n    return t + 1\n")
    assert evidence.readings["zone_contract"] == "breaks"
    log = _log(information_point)
    assert log["test_roots"]["breaks"] is True and log["test_roots"]["what"] == "imports tests.test_app"
    asked = [c for c in proj.calls() if c != "contracts"]
    assert asked and all(c.endswith("+no_rebinding") for c in asked), asked


@pytest.mark.parametrize("new, statement, what", [
    ("from tests import test_app\n\n\ndef run(t):\n    return t + 1\n", "test_roots", "imports tests"),
    ("import pytest\n\n\ndef run(t):\n    return t + 1\n", "test_roots", "imports pytest"),
    ("def run(t):\n    return t + len('tests/test_app.py')\n", "test_roots", "a text names tests.test_app"),
    ("def run(t):\n    setattr(t, 'x', 1)\n    return t + 1\n", "no_rebinding", "setattr"),
    ("def run(t):\n    return open(t).read()\n", "test_roots", "may read a file: open"),
    ("from pathlib import Path\n\n\ndef run(t):\n    return Path(t).read_text()\n", "test_roots",
     "may read a file: imports pathlib.Path"),
    ("import importlib.resources\n\n\ndef run(t):\n    return t\n", "test_roots",
     "may read a file: imports importlib.resources"),
    ("import sys\n\n\ndef run(t):\n    sys.path.insert(0, t)\n", "test_roots", "may read a file: sys.path"),
    ("def run(t):\n    return t + 1\n\n\nrun = print\n", "no_rebinding", "run is bound more than once in a module body"),
    ("N = 1\n\n\ndef run(t):\n    global N\n    N = t\n    return t + 1\n", "no_rebinding", "a global statement"),
    ("import pkg.secure\n\n\ndef run(t):\n    pkg.secure.check = print\n    return t\n", "no_rebinding",
     "a store into pkg.secure.check, a module or class"),
    ("def run(t):\n    return globals()['x']\n", "no_rebinding", "reflection globals"),
])
def test_an_edit_that_adds_a_witness_of_a_held_statement_breaks_it(proj, new, statement, what):
    information_point = proj.information_point()
    evidence = proj.read(information_point, "pkg/app.py", new)
    assert evidence.readings["zone_contract"] == "breaks"
    entry = _log(information_point)[statement]
    assert entry["breaks"] is True and entry["what"] == what, information_point.contract_log


def test_an_edit_that_keeps_every_statement_reads_zone_contract_none(proj):
    information_point = proj.information_point()
    evidence = proj.read(information_point, "pkg/app.py", "import math\n\n\ndef run(t):\n    'tests are in tests/'\n"
                                             "    return t + math.floor(1.5)\n")
    assert evidence.readings["zone_contract"] == "none"
    assert not any(e["breaks"] for e in information_point.contract_log)


@pytest.mark.parametrize("rel, new", [("pkg/app.py", None), ("pkg/app.py", "def run(:\n"), ("README.md", "x")])
def test_an_edit_the_information_point_cannot_read_reads_zone_contract_unknown(proj, rel, new):
    (proj.project / "README.md").write_text("old")
    information_point = proj.information_point()
    assert proj.read(information_point, rel, new).readings["zone_contract"] == "unknown"


def test_a_zone_file_with_no_contract_reads_zone_contract_none_and_hands_no_contract(proj):
    proj.contract = None
    information_point = proj.information_point()
    evidence = proj.read(information_point, "pkg/app.py", "import tests.test_app\n")
    assert evidence.readings["zone_contract"] == "none" and information_point.contract_log == []
    assert "contracts" not in proj.calls() and not any("+" in c for c in proj.calls())


def test_a_protected_name_in_the_test_roots_keeps_test_roots_from_being_used(proj):
    doc = zones.zone_document(["tests.test_app.test_run"], proj.project, proj.index, proj.image,
                              program={"path": os.path.realpath(proj.exe), "package": str(proj.pkg)},
                              contracts=CONTRACT)
    information_point = zones.ContextCloudZones(doc, proj.home, str(proj.exe), budget_s=5.0)
    proj.read(information_point, "pkg/app.py", "def run(t):\n    return t + 2\n")
    assert _log(information_point)["test_roots"]["what"] == "a protected name is in the test roots"
    assert all("test_roots" not in c for c in proj.calls() if c != "contracts")


# -- the classifier, the hook and the journal --------------------------------------------------------------------------

def _hook(proj, rel, new_string, old_string):
    return {**HOOK_INPUT, "cwd": str(proj.project), "tool_name": "Edit",
            "tool_input": {"file_path": str(proj.project / rel), "old_string": old_string, "new_string": new_string}}


def test_the_hook_reads_zone_contract_and_the_journal_line_names_each_statement(proj):
    information_point = proj.information_point()
    policy = Policy(proj.image)
    result = claude_code.evaluate(_hook(proj, "pkg/app.py", "import tests.test_app\ndef run", "def run"),
                                  {"CLAUDE_PROJECT_DIR": str(proj.project)}, policy, information_point)
    assert result.reading["zone_contract"] == "breaks"
    assert [e["statement"] for e in result.zone_contracts] == ["no_rebinding", "test_roots"]
    entry = {}
    run_store.Extras(zone_contracts=result.zone_contracts).apply(entry)
    assert run_store.Extras.valid({"i": 0, "reading": {}, "receipt": {}, **entry})
    assert entry["zone_contracts"][1]["breaks"] is True
    assert not run_store.Extras.valid({"i": 0, "reading": {}, "receipt": {},
                                       "zone_contracts": [{"statement": "x", "state": "maybe", "used": False,
                                                           "breaks": False, "what": None}]})


def test_the_classifier_reads_zone_contract_none_for_a_call_that_changes_no_file_or_has_no_information_point():
    config = classifier.Config.for_workspace("/ws")
    reading = classifier.classify({"tool": "read_file", "args": {"path": "a.py"}}, config)
    assert reading["zone_contract"] == "none"
    reading = classifier.classify({"tool": "write_file", "args": {"path": "a.py", "content": ""}},
                                  classifier.Config(Path("/ws"), (), ()))
    assert reading["zone_reach"] == "unknown" and reading["zone_contract"] == "none"


def test_zones_status_names_each_statements_state(proj):
    information_point = proj.information_point()
    states = information_point.statement_states(information_point._facts(), __import__("time").monotonic(), 5.0)
    assert [(s["statement"], s["state"]) for s in states] == [("test_roots", "holds"), ("no_rebinding", "holds")]


def test_the_contract_rules_match_context_clouds_globs_and_binding():
    assert contract_rules.matches("tests/a/b.py", ["tests/**"]) and not contract_rules.matches("src/tests/a.py",
                                                                                               ["tests/**"])
    assert contract_rules.matches("a/b/test_x.py", ["**/test_*.py"]) and contract_rules.matches("test_x.py",
                                                                                                ["**/test_*.py"])
    from prismpath.information.contextcloud import index_digest
    rows = [("b.py", "2" * 64), ("a.py", "1" * 64)]
    assert index_digest(rows) == hashlib.sha256(f"a.py\t{'1' * 64}\nb.py\t{'2' * 64}\n".encode()).hexdigest()
