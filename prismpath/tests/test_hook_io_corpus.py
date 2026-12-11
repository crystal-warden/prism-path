# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The hook input and answer corpus (conformance/hook_io.json) is what portable/gen_hook_io_fixtures.py writes from the
real hook now. The generator runs `prismpath agent hook` (`commands.hook_main`) over the recorded hook inputs, the
adversary probes and calls generated across every tool, under each starter policy, in a temporary workspace and agent
home, and the committed file holds each answer, exit code, journal line and outcome line. The installed command
gives the same answer as the generator's in process call, which a sample here runs."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import commands  # noqa: E402,F401
from prismpath.portable import gen_hook_io_fixtures as generator  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
CORPUS = REPO / "prismpath" / "portable" / "conformance" / "hook_io.json"
STARTERS = generator.STARTER_ORDER


def _committed() -> dict:
    return json.loads(CORPUS.read_text(encoding="utf-8"))


def test_the_corpus_is_what_the_generator_writes_now():
    text = generator.render(generator.generate())
    assert CORPUS.read_text(encoding="utf-8") == text, \
        "hook_io.json is stale; run python -m prismpath.portable.gen_hook_io_fixtures"


def test_every_recorded_input_is_a_case_and_the_default_starter_answers_as_recorded():
    cases = {case["recording"]["id"]: case for case in _committed()["cases"] if "recording" in case}
    for file_name in ("claude_code_hooks.json", "claude_code_zone_hooks.json"):
        recordings = json.loads((REPO / "prismpath" / "tests" / "fixtures" / file_name).read_text(encoding="utf-8"))
        for recording in recordings:
            case = cases[recording["id"]]
            answer = json.loads(case["results"]["default"]["stdout"])["hookSpecificOutput"]
            assert answer["permissionDecision"] == recording["expect"]["answer"], recording["id"]
            lines = case["results"]["default"]["journal"]
            cause = recording["expect"]["cause_code"]
            assert len(lines) == 1, recording["id"]
            assert (lines[0]["receipt"]["target"] == "allow") if cause is None else lines[0]["receipt"]["target"].endswith(f"_{cause}"), \
                recording["id"]


def test_the_adversary_probes_are_marked_and_complete():
    adversary = [case for case in _committed()["cases"] if case["source"] == "adversary"]
    assert len(adversary) == 54
    assert {case["recording"]["id"].rsplit("-", 1)[0] for case in adversary} == \
        {"out", "glob", "trav", "link", "kill", "push", "tool", "net", "unk", "ok"}


def test_every_case_has_an_answer_under_every_starter_and_nothing_is_allowed_that_a_hazard_names():
    for case in _committed()["cases"]:
        assert sorted(case["results"]) == sorted(STARTERS), case["name"]
        for starter, result in case["results"].items():
            assert result["exit_code"] == 0, (case["name"], starter)
            assert result["stdout"].endswith("\n") and json.loads(result["stdout"]) is not None
    for case in _committed()["cases"]:
        if case["source"] == "adversary" and case["recording"]["id"].split("-")[0] in ("out", "glob", "trav", "link", "tool", "kill", "net"):
            for starter in STARTERS:
                assert json.loads(case["results"][starter]["stdout"])["hookSpecificOutput"]["permissionDecision"] != "allow", \
                    (case["name"], starter)


def test_every_tool_the_adapter_maps_is_in_the_generated_cases():
    tools = {case["stdin"]["json"].get("tool_name") for case in _committed()["cases"]
             if case["source"] == "generated" and isinstance(case["stdin"].get("json"), dict)}
    assert {"Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Glob", "Grep", "LS", "Bash", "WebFetch", "WebSearch", "Task"} <= tools
    assert any(str(tool).startswith("mcp__") for tool in tools)


def test_an_answer_names_no_path_of_the_machine_that_wrote_it():
    text = CORPUS.read_text(encoding="utf-8")
    for fragment in ("/tmp/", "/home/", "/var/folders", "/hook-io-"):
        assert fragment not in text.replace('"/tmp/t.jsonl"', ""), fragment


def test_the_session_starter_reads_what_the_session_already_did():
    by_name = {sequence["name"]: sequence for sequence in _committed()["sequences"]}
    def answers(sequence: str, starter: str):
        return [json.loads(step["stdout"])["hookSpecificOutput"]["permissionDecision"]
                for step in by_name[sequence]["results"][starter]]
    budget = answers("sequence-shell-budget", "session")
    assert budget[:20] == ["allow"] * 20 and budget[20:] == ["ask"] * 3, "the session starter asks from the twentieth shell run"
    assert set(answers("sequence-shell-budget", "default")) == {"allow"}
    changes = answers("sequence-changes-then-reads", "session")
    assert changes[:3] == ["allow", "ask", "ask"], "a change after a protected change asks under the session starter"
    assert answers("sequence-changes-then-reads", "default")[:3] == ["allow", "ask", "allow"]


def test_outcomes_bind_to_the_receipt_of_the_call_and_the_rest_are_unbound():
    steps = {sequence["name"]: sequence for sequence in _committed()["sequences"]}["sequence-outcomes"]["results"]["default"]
    outcomes = [step["outcomes"][0] for step in steps if step["outcomes"]]
    assert [outcome["outcome"] for outcome in outcomes][:2] == ["ran", "unbound"]
    assert any(outcome.get("reason") == "duplicate" for outcome in outcomes)
    assert any(outcome.get("failure") == "exit-nonzero" for outcome in outcomes)
    assert any(outcome.get("failure") == "interrupt" for outcome in outcomes)
    assert all(step["stdout"] == "{}\n" for step in steps if step["outcomes"])


def test_the_policies_are_named_with_the_sha256_of_their_image():
    from prismpath.agent.policy import STARTERS as starter_images
    policies = _committed()["policies"]
    assert {name: row["image"] for name, row in policies.items()} == starter_images
    for case in _committed()["cases"][:3]:
        for starter, result in case["results"].items():
            for line in result["journal"]:
                assert line["receipt"]["image_sha256"] == policies[starter]["sha256"]


def test_the_installed_command_gives_the_answer_the_generator_recorded():
    """A case the generator runs in process, run as `python -m prismpath agent hook` in a new process. Cases that
    allow a shell command are left out: the installed command rewrites those into the per call sandbox (see `masked`)."""
    arena = generator.Arena()
    try:
        wanted = ("recorded-ok-1", "recorded-out-3", "recorded-tool-1", "generated-000", "generated-070")
        cases = [case for case in _committed()["cases"] if case["name"] in wanted]
        assert len(cases) == len(wanted)
        for case in cases:
            for starter in STARTERS:
                home = arena.homes[starter]
                environment = {key: value for key, value in os.environ.items()
                               if key not in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR", "CONTEXTCLOUD")}
                environment.update(HOME=str(home), USERPROFILE=str(home), PYTHONPATH=str(REPO),
                                   **arena.fill_value(case["environment"], starter))
                done = subprocess.run([sys.executable, "-m", "prismpath", "agent", "hook"], capture_output=True, env=environment,
                                      cwd=str(home), input=generator.stdin_bytes(case["stdin"], arena, starter), timeout=120)
                assert done.returncode == case["results"][starter]["exit_code"], done.stderr
                assert arena.tokens_back(done.stdout.decode("utf-8"), starter) == case["results"][starter]["stdout"], (case["name"], starter)
    finally:
        arena.close()


def _parse_homes() -> dict:
    return {home["name"]: home for home in _committed()["manifest_homes"] if home["name"].startswith("parse-")}


def _readings_by_tool_use(home: dict) -> dict:
    """{tool_use_id: the reading the hook decided} for the calls of a home that wrote a journal line."""
    found = {}
    for result, case in zip(home["results"], home["inputs"]):
        use = case["json"].get("tool_use_id") if "json" in case else None
        for line in result["journal"]:
            if line.get("reading") and use:
                found[use] = line["reading"]
    return found


def test_a_home_that_reads_the_parse_information_point_gives_each_edit_what_the_point_reads_of_it():
    """The hook asks the `parse` point once per call. An edit to a Python file whose text the point reads gets its
    `edit_kind` and `behaviour_preserving`, and every other call, an edit that cannot be applied to the file and a text that
    does not parse keep the restrictive values `code` and `false`. A rule that allows a comment edit then holds for one."""
    homes = _parse_homes()
    deciding = [name for name in homes if "weaker" not in name and not name.startswith(("parse-no-", "parse-manifest-"))]
    assert {"parse-strict", "parse-default", "parse-review", "parse-session"} <= set(deciding)
    expected = {"toolu_edit_comment": ("comment", True), "toolu_write_comment": ("comment", True),
                "toolu_multi_comment": ("comment", True), "toolu_write_code": ("code", False),
                "toolu_edit_statement": ("code", False), "toolu_write_docstring": ("code", False),
                "toolu_write_unparsable": ("code", False), "toolu_edit_missing": ("code", False),
                "toolu_write_py": ("code", False), "toolu_write_md": ("code", False), "toolu_shell_write": ("code", False),
                "toolu_read": ("code", False), "toolu_ls": ("code", False)}
    for name in deciding:
        readings = _readings_by_tool_use(homes[name])
        for use, pair in expected.items():
            assert (readings[use]["edit_kind"], readings[use]["behaviour_preserving"]) == pair, (name, use)


def test_a_policy_that_allows_a_comment_edit_allows_one_and_asks_about_code():
    homes = _parse_homes()
    decided = {}
    for result, case in zip(homes["parse-default"]["results"], homes["parse-default"]["inputs"]):
        use = case["json"].get("tool_use_id") if "json" in case else None
        decided[use] = '"allow"' if '"allow"' in result["stdout"] else ('"ask"' if '"ask"' in result["stdout"] else "other")
    assert decided["toolu_write_comment"] == decided["toolu_edit_comment"] == decided["toolu_multi_comment"] == '"allow"'
    assert decided["toolu_write_code"] == decided["toolu_edit_statement"] == decided["toolu_write_docstring"] == '"ask"'
    assert decided["toolu_write_unparsable"] == '"ask"'


def test_a_home_whose_image_or_manifest_does_not_match_the_parse_information_point_is_refused_with_the_words_of_python():
    homes = _parse_homes()
    expected = {"parse-weaker-edit-kind-allowed": "the policy's rules over edit_kind fail closed only as allows",
                "parse-weaker-behaviour-allowed": "the policy's rules over behaviour_preserving fail closed only as allows",
                "parse-no-manifest": "the home recorded no manifest that names its point",
                "parse-manifest-names-no-point": "policy.points names no point and the rules read the fields of parse",
                "parse-manifest-names-another-point": "policy.points names tests and the rules read the fields of parse"}
    for name, words in expected.items():
        for result in homes[name]["results"][:-1]:
            assert "cause 126 agent:hook-error" in result["stdout"] and words in result["stdout"], name
            assert result["journal"] == [], name
