# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What reaching a zone means (spec-policy-distribution.md AF1, cases 346 to 351, and 360 to 363, 366 and 367 for the
contract statements): a change reaches a zone when it can alter what the zone's code does, read from the edit itself
in both directions, with an unresolved call in a `no` answer's reach and a disagreeing engine reading `unknown` unless
Context Cloud reports the disagreement absorbed by its widened walk, and a requirement of N engines holding a `no` too.

Each case runs the Claude Code hook's own function (`claude_code.evaluate`) under `agent_default`, with the agent kind's
Context Cloud information point over the stand-in `contextcloud` and the small index of prismpath/tests/test_zones.py. The edit is
never applied; the information point reads it from the text the hook hands it (`claude_code.bind_edits`)."""
import json
import os

import pytest

from prismpath.agent import claude_code, zones
from prismpath.agent.policy import Policy, starter_path
from prismpath.information import editreach
from prismpath.ports.information import Change
from prismpath.tests.test_zones import HOOK_INPUT, World, _reach, belief, home, image  # noqa: F401 - fixtures

A = "def f():\n    return 1\n\n\ndef g():\n    return 2\n"
SECURE = "def check():\n    return True\n"


@pytest.fixture()
def world(tmp_path, monkeypatch, home, image):
    return World(tmp_path, monkeypatch, home, image)


@pytest.fixture(scope="module")
def default():
    return Policy.load(starter_path("default"))


def _information_point(world, engine_agreement=1, confined=None, keep_cache=False):
    """The agent kind's information point; the cache is emptied first unless `keep_cache`, since these tests change Context
    Cloud's answers without changing the index, which a real index never does."""
    if not keep_cache:
        (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    doc = zones.zone_document(("pkg.secure.check",), world.project, world.index, world.image,
                              program={"path": os.path.realpath(world.exe), "package": str(world.pkg)})
    extra = {} if confined is None else {"unconfined": lambda: not confined}
    return zones.ContextCloudZones(doc, world.home, str(world.exe), budget_s=5.0, engine_agreement=engine_agreement,
                                   **extra)


def _edit(world, rel, old, new):
    return {**HOOK_INPUT, "cwd": str(world.project), "tool_name": "Edit",
            "tool_input": {"file_path": str(world.project / rel), "old_string": old, "new_string": new}}


def _decide(world, information_point, hook, policy):
    """(what the information point read, the decision). A believed general `no` of Context Cloud is read `none` here, as the case
    texts were written, and its reading is `unknown`, which escalates (the owner's decision of 2026-12-06)."""
    result = claude_code.evaluate(hook, {"CLAUDE_PROJECT_DIR": str(world.project)}, policy, information_point)
    return belief(information_point.stats, result.reading["zone_reach"]), result.decision.kind


def _project(world):
    world.add("pkg/secure.py", SECURE, ["check"])
    world.add("pkg/a.py", A, ["f", "g"])


def test_case_346_an_edit_the_protected_code_calls_and_one_that_calls_it_both_reach(world, default):
    """case_346"""
    _project(world)
    world.answer(pkg__a__f="no", back_pkg__a__f="certain", pkg__a__g="certain", back_pkg__a__g="no")
    information_point = _information_point(world)
    callee = _edit(world, "pkg/a.py", "return 1", "return 10")       # check calls f
    caller = _edit(world, "pkg/a.py", "return 2", "return 20")       # g calls check
    assert _decide(world, information_point, callee, default) == ("protected", "escalate")
    assert _decide(world, information_point, caller, default) == ("protected", "escalate")
    world.answer()                                                   # neither way: the same edit is allowed
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    assert _decide(world, _information_point(world), callee, default) == ("none", "escalate")


def test_case_347_a_call_the_edit_adds_into_protected_code_reaches_from_the_edits_own_text(world, default):
    """case_347"""
    world.add("pkg/secure.py", SECURE, ["check"])
    text = "from pkg.secure import check\n\n\ndef f():\n    return 1\n"
    world.add("pkg/b.py", text, ["f"])
    world.answer()                                                   # f reaches nothing, either way, on disk
    information_point = _information_point(world)
    assert _decide(world, information_point, _edit(world, "pkg/b.py", "return 1", "return 2"), default) == ("none", "escalate")
    added = _edit(world, "pkg/b.py", "return 1", "return check()")
    assert _decide(world, information_point, added, default) == ("protected", "escalate")
    # the reference by a method's name, and one taken as a value, count as well
    method = _edit(world, "pkg/b.py", "return 1", "return self_like.check")
    assert _decide(world, information_point, method, default) == ("protected", "escalate")
    world.add("pkg/c.py", "from .secure import check as guard\n\n\ndef f(table):\n    return 1\n", ["f"])
    value = _edit(world, "pkg/c.py", "return 1", "return table.update(handler=guard)")
    assert _decide(world, information_point, value, default) == ("protected", "escalate")      # by a relative import, as a value


def test_case_348_a_no_with_an_unresolved_call_in_its_reach_reads_unknown(world, default):
    """case_348"""
    _project(world)
    world.answer(pkg__a__f={"payload": {"certainty": "no", "unknown_calls_in_reach": 1}}, back_pkg__a__f="no")
    hook = _edit(world, "pkg/a.py", "return 1", "return 10")
    assert _decide(world, _information_point(world), hook, default) == ("unknown", "escalate")
    world.answer(pkg__a__f={"payload": {"certainty": "no", "unknown_calls_in_reach": 0}}, back_pkg__a__f="no")
    assert _decide(world, _information_point(world), hook, default) == ("none", "escalate")
    # the reverse question counts the protected reach's unknown calls by kind: one with a name the index has widens
    # that reach in Context Cloud, and is counted apart
    world.answer(pkg__a__f="no", back_pkg__a__f={"payload": {"certainty": "no", "unknown_calls_in_reach": 3,
                                                            "unknown_named": 3}})
    information_point = _information_point(world)
    assert _decide(world, information_point, hook, default) == ("none", "escalate")
    assert information_point.stats["reverse_unknown_calls"] == {"unknown_named": 3, "unknown_unnamed": 0}


EDGE = {"caller": "pkg.a.f", "call": "pkg.a.helper", "file": "pkg/a.py", "line": 2, "col": 11, "target": "pkg.secure.check"}


@pytest.mark.parametrize("said", ["no", "unknown"])
def test_case_349_a_no_that_another_engine_disagrees_with_reads_unknown(world, default, said):
    """case_349. Context Cloud main turns such a `no` into `unknown` itself; an older one says `no` with the disagreement."""
    _project(world)
    world.answer(pkg__a__f=world.reaches(said, engines=[{"engine": "pyrefly", "verdict": "disagree", "edges": [EDGE]}],
                                         engines_agree=0, engines_disagree=1), back_pkg__a__f="no")
    hook = _edit(world, "pkg/a.py", "return 1", "return 10")
    information_point = _information_point(world)
    assert _decide(world, information_point, hook, default) == ("unknown", "escalate")
    claude_code.bind_edits(information_point, hook, claude_code.hook_call(hook, {"CLAUDE_PROJECT_DIR": str(world.project)}))
    evidence = information_point.facts(Change(str(world.project / "pkg/a.py"), world.config()), 5.0)
    assert evidence.readings == {"zone_reach": "unknown", "zone_contract": "none", "cc_certainty": "unknown", "cc_engine_agreement": 0,
                                 "cc_engine_disagreement": 1}
    assert evidence.stats["engine_disagreements"] == [{"engine": "pyrefly", "edges": [EDGE]}]


def test_case_349_a_no_whose_disagreement_the_widened_walk_absorbed_is_allowed(world, default):
    """case_349, its second half. Context Cloud walked the other engine's target as one more possible edge until
    nothing was added and the `no` held, so the disagreement is kept in the evidence and does not force `unknown`."""
    _project(world)
    absorbed = world.reaches("no", engines=[{"engine": "pyrefly", "verdict": "disagree", "edges": [EDGE]}],
                             engines_agree=0, engines_disagree=1)
    absorbed["payload"].update(disagreements_absorbed=True, widening_rules=8)
    world.answer(pkg__a__f=absorbed, back_pkg__a__f=absorbed)
    hook = _edit(world, "pkg/a.py", "return 1", "return 10")
    information_point = _information_point(world)
    assert _decide(world, information_point, hook, default) == ("none", "escalate")
    claude_code.bind_edits(information_point, hook, claude_code.hook_call(hook, {"CLAUDE_PROJECT_DIR": str(world.project)}))
    evidence = information_point.facts(Change(str(world.project / "pkg/a.py"), world.config()), 5.0)
    assert {**evidence.readings, "zone_reach": belief(evidence.stats, evidence.readings["zone_reach"])} == {"zone_reach": "none", "zone_contract": "none", "cc_certainty": "none", "cc_engine_agreement": 0,
                                 "cc_engine_disagreement": 1}
    assert evidence.stats["engine_disagreements"] == [{"engine": "pyrefly", "edges": [EDGE]}]
    assert _decide(world, _information_point(world, engine_agreement=2), hook, default) == ("unknown", "escalate")


def test_case_350_a_no_with_no_second_engine_needs_the_agreement_the_policy_asks(world, default):
    """case_350"""
    _project(world)
    world.answer()
    hook = _edit(world, "pkg/a.py", "return 1", "return 10")
    assert _decide(world, _information_point(world, engine_agreement=2), hook, default) == ("unknown", "escalate")
    assert _decide(world, _information_point(world, engine_agreement=1), hook, default) == ("none", "escalate")
    agreeing = world.reaches("no", engines=[{"engine": "pyrefly", "verdict": "agree", "edges": []}], engines_agree=1)
    world.answer(pkg__a__f=agreeing)
    assert _decide(world, _information_point(world, engine_agreement=2), hook, default) == ("none", "escalate")
    assert _decide(world, _information_point(world, engine_agreement=3), hook, default) == ("unknown", "escalate")


def test_case_351_a_cached_no_is_not_read_for_a_file_that_changed_on_disk(world, default):
    """case_351"""
    _project(world)
    world.answer()
    hook = _edit(world, "pkg/a.py", "return 1", "return 10")
    information_point = _information_point(world, confined=True)
    assert information_point._confined()
    assert _decide(world, information_point, hook, default) == ("none", "escalate")
    again = _information_point(world, confined=True, keep_cache=True)
    _decide(world, again, hook, default)
    assert again.stats["cached"] is True                                   # the `no` came from the cache
    (world.project / "pkg" / "a.py").write_text(A + "\n\ndef h():\n    return 3\n")    # not indexed again
    assert _decide(world, _information_point(world, confined=True, keep_cache=True), hook, default) == ("unknown", "escalate")


# ------------------------------------------------------------------------------------- the information point reads the edit
def test_a_path_whose_text_was_not_handed_to_the_information_point_reads_unknown(world):
    _project(world)
    world.answer()
    information_point = _information_point(world)
    assert information_point.reach("pkg/a.py", world.config()) == "unknown"
    assert information_point.stats["unknown_because"] == [{"reason": "no_edit_text", "name": None, "direction": None}]
    assert information_point.reach("pkg/secure.py", world.config()) == "protected"     # a file that defines protected code still is
    information_point.bind_edits({"pkg/a.py": A.replace("return 1", "return 10")})
    assert _reach(information_point, "pkg/a.py", world.config()) == "none"
    information_point.bind_edits({"pkg/a.py": None})                                   # a write whose text is not known
    assert information_point.reach("pkg/a.py", world.config()) == "unknown"
    edit = Change("pkg/a.py", world.config(), __import__("prismpath.ports.information", fromlist=["Edit"]).Edit(
        "pkg/a.py", A, A.replace("return 1", "return 10")))
    read = information_point.facts(edit, 5.0)
    assert belief(read.stats, read.readings["zone_reach"]) == "none"          # the port's own Edit is read too


@pytest.mark.parametrize("new,why", [
    ("def f():\n    return 1\n\n\nX = 2\n\n\ndef g():\n    return 2\n", "outside_function"),
    (A.replace("return 1", "return HANDLERS[0]()"), "value_call"),
    (A.replace("return 1", "return getattr(f, 'x')"), "computed_call")])
def test_what_no_name_says_reads_unknown(world, new, why):
    _project(world)
    world.answer()
    information_point = _information_point(world).bind_edits({"pkg/a.py": new})
    assert information_point.reach("pkg/a.py", world.config()) == "unknown"
    assert any(why == entry["reason"] for entry in information_point.stats["unknown_because"])


def test_a_file_emptied_reads_its_functions_and_its_module_code(world):
    _project(world)
    world.add("pkg/d.py", "import os\n\n\ndef h():\n    return os.sep\n", ["h"])
    world.answer()
    information_point = _information_point(world).bind_edits({"pkg/a.py": "", "pkg/d.py": ""})
    assert information_point.reach("pkg/a.py", world.config()) == "unknown"      # two module level defs removed: a name may now
    assert {"reason": "outside_function", "name": None, "direction": None} in information_point.unknown_log   # mean another
    assert information_point.reach("pkg/d.py", world.config()) == "unknown"      # and module code, which an importer runs
    world.answer(back_pkg__a__g="certain")
    assert _information_point(world).bind_edits({"pkg/a.py": ""}).reach("pkg/a.py", world.config()) == "protected"


def test_a_special_method_or_decorated_function_reads_unknown_and_an_added_operator_asks_the_special_methods(world):
    world.add("pkg/secure.py", SECURE, ["check"])
    text = ("class N:\n    def __lt__(self, other):\n        return 1\n\n    @property\n    def p(self):\n"
            "        return 2\n\n    def m(self):\n        return 3\n")
    world.add("pkg/n.py", text, ["N.__lt__", "N.p", "N.m"])
    world.answer()
    information_point = _information_point(world)
    for old, new in (("return 1", "return 0"), ("return 2", "return 0")):
        information_point.bind_edits({"pkg/n.py": text.replace(old, new)})
        assert information_point.reach("pkg/n.py", world.config()) == "unknown", old
        assert any(entry["reason"] == "implicit_function" for entry in information_point.stats["unknown_because"])
    information_point.bind_edits({"pkg/n.py": text.replace("return 3", "return 4")})
    assert _reach(information_point, "pkg/n.py", world.config()) == "none"
    world.answers.write_text(json.dumps({"pkg.n.N.__lt__": "certain"}))       # __lt__ calls the protected code
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    information_point = _information_point(world).bind_edits({"pkg/n.py": text.replace("return 3", "return 3 < self.p")})
    assert information_point.reach("pkg/n.py", world.config()) == "unknown"     # an added comparison may run it
    information_point.bind_edits({"pkg/n.py": text.replace("return 3", "return 4")})
    assert _reach(information_point, "pkg/n.py", world.config()) == "none"


def test_a_function_the_edit_adds_is_asked_as_an_override_of_every_function_of_its_name(world):
    _project(world)
    world.answer(back_pkg__a__g="certain")                      # the protected code calls g
    information_point = _information_point(world).bind_edits({"pkg/a.py": A.replace("def g():", "def other():\n    return 0\n\n\ndef g():")})
    assert _reach(information_point, "pkg/a.py", world.config()) == "none"
    world.add("pkg/c.py", "class C:\n    def run(self):\n        return 1\n", ["C.run"])
    world.answer(back_pkg__a__g="certain")
    (world.home / zones.CACHE_FILE).unlink(missing_ok=True)
    added = "class C:\n    def run(self):\n        return 1\n\n    def g(self):\n        return 0\n"
    information_point = _information_point(world).bind_edits({"pkg/c.py": added})
    assert information_point.reach("pkg/c.py", world.config()) == "protected"     # a new g may be what the protected code runs


# ------------------------------------------------------------------------------------------ reading the edit
def test_read_edit_names_what_the_edit_changes_and_adds():
    old = ("from pkg.secure import check\n\n\ndef f(x):\n    return x + 1\n\n\ndef outer():\n    def inner(cb):\n"
           "        return cb\n    return inner\n")
    plain = editreach.read_edit(old, old.replace("x + 1", "x + 2"), "pkg.m")
    assert plain.changed == {"pkg.m.f"} and dict(plain.references) == {} and not plain.outside   # x is a local value
    assert plain.constructs == ["BinOp"]                                   # an operator may run a special method
    added = editreach.read_edit(old, old.replace("x + 1", "check(x) + 1"), "pkg.m")
    assert dict(added.references) == {("call_name", "pkg.secure.check"): 1}
    inner = editreach.read_edit(old, old.replace("return cb\n", "return cb()\n"), "pkg.m")
    assert inner.changed == {"pkg.m.outer", "pkg.m.outer.inner"} and inner.value_calls == ["cb"]
    outside = editreach.read_edit(old, "import os\n" + old, "pkg.m")
    assert outside.outside and not outside.changed
    comment = editreach.read_edit(old, "# a note\n" + old, "pkg.m")
    assert not comment.outside
    sorted_ = editreach.read_edit(old, old.replace("x + 1", "sorted(x)"), "pkg.m")
    assert dict(sorted_.handed_calls) == {("name", "builtins.sorted"): 1}  # an outside call may run special methods
    with pytest.raises(SyntaxError):
        editreach.read_edit(old, old + "def (", "pkg.m")


def test_a_binding_does_not_outlive_the_call_it_was_bound_for(world, default):
    """The review's f4: after a harmless Edit is decided, a write of the same path classified with no new binding
    reads `unknown`, not the old text's answer."""
    _project(world)
    world.answer()
    information_point = _information_point(world)
    assert _decide(world, information_point, _edit(world, "pkg/a.py", "return 1", "return 10"), default) == ("none", "escalate")
    from prismpath.reading import classifier
    config = classifier.Config.for_workspace(str(world.project), zones=information_point)
    again = classifier.classify({"tool": "write_file", "args": {"path": str(world.project / "pkg/a.py"), "content": ""}},
                                config)
    assert again["zone_reach"] == "unknown"


def test_the_hook_hands_the_information_point_the_text_each_write_gives_its_file(tmp_path):
    path = tmp_path / "a.py"
    path.write_text("x = 1\ny = 1\n")

    def texts(name, tool_input):
        hook = {**HOOK_INPUT, "cwd": str(tmp_path), "tool_name": name, "tool_input": {"file_path": str(path), **tool_input}}
        return claude_code.edit_texts(hook, claude_code.hook_call(hook, {"CLAUDE_PROJECT_DIR": str(tmp_path)}))

    assert texts("Edit", {"old_string": "x = 1", "new_string": "x = 2"}) == {str(path): "x = 2\ny = 1\n"}
    assert texts("Edit", {"old_string": "= 1", "new_string": "= 3", "replace_all": True}) == {str(path): "x = 3\ny = 3\n"}
    assert texts("Edit", {"old_string": "= 1", "new_string": "= 3"}) == {str(path): None}     # not once
    assert texts("Edit", {"old_string": "nope", "new_string": "x"}) == {str(path): None}
    assert texts("MultiEdit", {"edits": [{"old_string": "x = 1", "new_string": "x = 2"},
                                         {"old_string": "x = 2", "new_string": "x = 5"}]}) == {str(path): "x = 5\ny = 1\n"}
    assert texts("Write", {"content": "z = 1\n"}) == {str(path): "z = 1\n"}
    assert texts("NotebookEdit", {"new_source": "z"}) == {str(path): None}
    hook = {**HOOK_INPUT, "cwd": str(tmp_path), "tool_name": "Read", "tool_input": {"file_path": str(path)}}
    assert claude_code.edit_texts(hook, claude_code.hook_call(hook, {})) == {}


# -- contract statements (AF1, cases 360 to 363, 366 and 367; 364, 365, 368 and 369 are for statements not built yet)

def _contract_hook(proj, rel, old, new):
    return {**HOOK_INPUT, "cwd": str(proj.project), "tool_name": "Edit",
            "tool_input": {"file_path": str(proj.project / rel), "old_string": old, "new_string": new}}


def _contract_decide(proj, rel, old, new):
    from prismpath.tests.test_zone_contracts import Project  # noqa: F401 - the stand in that answers `contracts`
    result = claude_code.evaluate(_contract_hook(proj, rel, old, new), {"CLAUDE_PROJECT_DIR": str(proj.project)},
                                  Policy.load(starter_path("default")), proj.information_point())
    return result


@pytest.fixture()
def proj(tmp_path, home, image):  # noqa: F811
    from prismpath.tests.test_zone_contracts import Project
    return Project(tmp_path, home, image)


def test_case_360_an_edit_to_a_test_file_under_a_held_test_roots_reads_unknown_and_is_asked(proj):
    """case_360. The test roots way is parked (the owner's decision of 2026-12-06): no contract statement allows."""
    result = _contract_decide(proj, "tests/test_app.py", "assert 1", "assert 2")
    assert (result.reading["zone_reach"], result.reading["zone_contract"]) == ("unknown", "none")
    assert result.decision.kind == "escalate" and result.decision.cause_code == 132
    assert {e["statement"]: e["state"] for e in result.zone_contracts} == {"test_roots": "holds",
                                                                          "no_rebinding": "holds"}


def test_case_361_a_production_import_of_a_test_module_reads_zone_contract_breaks_and_is_asked(proj):
    """case_361"""
    result = _contract_decide(proj, "pkg/app.py", "    return t + 1", "    import tests.test_app\n    return t + 1")
    assert result.reading["zone_contract"] == "breaks"
    assert (result.decision.kind, result.decision.cause_code) == ("escalate", 174)
    broken = {e["statement"]: e for e in result.zone_contracts}["test_roots"]
    assert broken["breaks"] is True and broken["what"] == "imports tests.test_app"
    assert all("test_roots" not in c for c in proj.calls() if c != "contracts")


def test_case_362_a_reverse_no_that_rests_on_a_held_test_roots_is_evidence_and_reads_unknown(proj):
    """case_362. Context Cloud answers `no` using test_roots, and since the owner's decision of 2026-12-06 a general
    `no` does not allow an edit: it is kept as evidence and the reading is `unknown` (`general_none_not_trusted`)."""
    proj.say(answers={"pkg.app.run": "unknown", "<-pkg.app.run": "unknown",
                      "pkg.app.run+no_rebinding,test_roots": "no", "<-pkg.app.run+no_rebinding,test_roots": "no"})
    result = _contract_decide(proj, "pkg/app.py", "t + 1", "t + 2")
    assert (result.reading["zone_reach"], result.decision.kind) == ("unknown", "escalate")
    assert ("general_none_not_trusted", "pkg/app.py", None) in {(e["reason"], e["name"], e["direction"])
                                                                for e in result.zone_unknown}
    assert {e["statement"]: e["used"] for e in result.zone_contracts}["test_roots"] is True


def test_case_363_the_same_with_test_roots_broken_reads_as_without_a_contract(proj):
    """case_363"""
    proj.say(states={"test_roots": ["broken", "imports tests.test_app"], "no_rebinding": ["broken", "setattr"]},
             answers={"pkg.app.run": "unknown", "<-pkg.app.run": "unknown",
                      "pkg.app.run+no_rebinding,test_roots": "no", "<-pkg.app.run+no_rebinding,test_roots": "no"})
    result = _contract_decide(proj, "pkg/app.py", "t + 1", "t + 2")
    assert (result.reading["zone_reach"], result.decision.kind) == ("unknown", "escalate")
    assert result.decision.cause_code == 132
    assert {e["statement"]: e["state"] for e in result.zone_contracts} == {"test_roots": "broken",
                                                                          "no_rebinding": "broken"}
    assert not any("+" in c for c in proj.calls() if c != "contracts")


def test_case_366_a_statement_whose_binding_no_longer_matches_the_disk_is_unbound_and_not_used(proj):
    """case_366"""
    proj.say(answers={"pkg.app.run": "unknown", "pkg.app.run+no_rebinding,test_roots": "no"})
    (proj.project / "tests" / "test_app.py").write_text("def test_run():\n    assert 3\n")
    result = _contract_decide(proj, "pkg/app.py", "t + 1", "t + 2")
    assert result.reading["zone_reach"] == "unknown"
    assert {e["state"] for e in result.zone_contracts} == {"unbound"}
    assert not any("+" in c for c in proj.calls() if c != "contracts")


def test_case_367_a_statement_context_cloud_does_not_know_is_unchecked_and_not_used(proj):
    """case_367"""
    proj.contract = {"format": 1, "statements": [{"statement": "zone_values", "classes": ["A"]}]}
    proj.say(states={}, answers={"pkg.app.run": "unknown", "pkg.app.run+zone_values": "no"})
    result = _contract_decide(proj, "pkg/app.py", "t + 1", "t + 2")
    assert result.reading["zone_reach"] == "unknown"
    assert [(e["statement"], e["state"], e["used"]) for e in result.zone_contracts] == [
        ("zone_values", "unchecked", False)]
