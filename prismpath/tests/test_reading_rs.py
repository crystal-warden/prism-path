# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Rust classifier (prismpath-rs/src/reading) is held to Python in three ways.

  * its word lists and control path tables are generated from the Python classifier (portable/gen_reading_rs.py), and a
    test fails when the committed file is not what the generator writes now;
  * the frozen reading corpus (portable/conformance/reading.json) is replayed here through Python's own functions, so the
    expected readings are Python's today, and the crate replays the same file through Rust (tests/test_reading.rs);
  * the differential harness (formal/diff/classifier_diff.py) runs its generated cases and the recorded hook inputs
    against the Rust binary `classifier_batch`, which speaks the Lean oracle's protocol, so Python and Rust read the same
    cases and must agree. The Lean oracle itself is not rebuilt for this.

The cross language run builds the binary with cargo and skips when cargo or the harness is absent, unless
PRISMPATH_REQUIRE_CROSS_LANGUAGE is set.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from prismpath.agent import claude_code
from prismpath.reading import classifier

REPO = Path(__file__).resolve().parents[2]
PORTABLE = REPO / "prismpath" / "portable"
CORPUS = PORTABLE / "conformance" / "reading.json"
REQUIRED = bool(os.environ.get("PRISMPATH_REQUIRE_CROSS_LANGUAGE"))
CROSS_CASES = 2000
CROSS_SEED = 11


def _generator():
    spec = importlib.util.spec_from_file_location("gen_reading_rs", PORTABLE / "gen_reading_rs.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.cross_language
def test_the_rust_word_lists_are_what_the_generator_writes_now():
    generator = _generator()
    committed = (REPO / "prismpath-rs" / "src" / "reading" / "tables.rs").read_text(encoding="utf-8")
    assert committed == generator.build_rust(), (
        "prismpath-rs/src/reading/tables.rs is stale; run prismpath/portable/gen_reading_rs.py and commit the result")
    assert generator.main(["--check"]) == 0


@pytest.mark.cross_language
def test_the_reading_corpus_is_copied_into_the_crate():
    assert (REPO / "prismpath-rs" / "tests" / "fixtures" / "reading.json").read_bytes() == CORPUS.read_bytes()


def _corpus():
    return json.loads(CORPUS.read_text(encoding="utf-8"))


class _Tables:
    """The facts of one frozen case, answering the way the harness's recorder did and noting any fact it did not hold."""

    def __init__(self, line):
        self.disk = {row[0]: classifier.DiskFacts(*row[1:8]) if len(row) > 6 else classifier.DiskFacts(*row[1:6]) for row in line["disk"]}
        self.inside = {(row[0], row[1]): row[2] for row in line["inside"]}
        self.same = {(row[0], row[1]): row[2] for row in line["same"]}
        self.exists = {row[0]: row[1] for row in line["exists"]}
        self.zone = {row[0]: row[1] for row in line["zone"]}
        self.missing = []

    def lookup(self, table, key):
        if key not in table:
            self.missing.append(key)
            return False
        return table[key]


@pytest.fixture
def replay_world():
    """The classifier's and the adapter's disk functions answered from a case's tables, and the working directory the case
    recorded. A function the reading asks that the tables lack is noted, not guessed."""
    state = {"tables": None, "cwd": "/"}
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(classifier, "disk_facts",
                      lambda raw, config: state["tables"].lookup(state["tables"].disk, raw) or classifier.DiskFacts(False, False, False))
        patch.setattr(classifier, "zone_fact", lambda raw, config: state["tables"].lookup(state["tables"].zone, raw) or "unknown")
        patch.setattr(claude_code, "_inside", lambda path, root: state["tables"].lookup(state["tables"].inside, (path, root)))
        patch.setattr(claude_code, "_same_dir", lambda path, root: state["tables"].lookup(state["tables"].same, (path, root)))
        patch.setattr(claude_code, "_exists", lambda path: state["tables"].lookup(state["tables"].exists, path))
        patch.setattr(os, "getcwd", lambda: state["cwd"])
        yield state


def _result_of(kind, value):
    from prismpath.portable import reading_answers
    return reading_answers.http_result(value) if kind == "http" else reading_answers.session_result(value)


def _python_answer(line):
    from prismpath.reading import mcp_map
    remotes = tuple(entry for entry in line["remotes"] if not entry.startswith("-host:"))
    hosts = tuple(entry[len("-host:"):] for entry in line["remotes"] if entry.startswith("-host:"))
    config = classifier.Config(Path("/"), (), remotes, hosts)
    value, kind = line["input"], line["kind"]
    if kind == "call":
        return {"reading": classifier.classify(value, config)}
    if kind == "mcp":
        call = mcp_map.classifier_call(value, line["server_cwd"])
        return {"call": call, "reading": classifier.classify(call, config)}
    if kind in ("http", "session"):
        return {"result": _result_of(kind, value)}
    if kind == "request":
        call = mcp_map.request_call(value["method"], value["params"], line["server_cwd"])
        return {"call": call, "reading": classifier.classify(call, config)}
    env = {"CLAUDE_PROJECT_DIR": line["project_dir"]} if line["project_dir"] is not None else {}
    hook = claude_code.hook_call(value, env)
    config.allowed_remotes, config.allowed_hosts = (), ()
    return {"call": hook.call, "workspace": hook.workspace, "reading": claude_code.hook_reading(value, hook, config)}


def test_python_reads_every_frozen_case_as_the_corpus_says(replay_world):
    bad = []
    for case in _corpus()["cases"]:
        line = case["line"]
        if line["nonscalar"]:
            continue                      # the transport sent null for a string Python reads and the model cannot
        replay_world["tables"], replay_world["cwd"] = _Tables(line), line["proc_cwd"]
        answer = _python_answer(line)
        for key, want in case["expect"].items():
            if json.loads(json.dumps(answer[key])) != want:
                bad.append((line["id"], key))
        if replay_world["tables"].missing:
            bad.append((line["id"], "missing", replay_world["tables"].missing))
    assert not bad, bad[:5]


def test_the_corpus_has_every_kind_and_the_write_tool_facts():
    cases = _corpus()["cases"]
    assert {case["line"]["kind"] for case in cases} == {"call", "hook", "http", "mcp", "request", "session"}
    assert any(len(row) == 8 for case in cases for row in case["line"]["disk"]), "no disk row carries dependency and git_dir"


# ----------------------------------------------------------------------------- Rust against the harness
def _fail_or_skip(why):
    if REQUIRED:
        pytest.fail(f"PRISMPATH_REQUIRE_CROSS_LANGUAGE is set and {why}")
    pytest.skip(why)


@pytest.fixture(scope="module")
def harness():
    if not (REPO / "formal" / "diff" / "classifier_diff.py").exists():
        _fail_or_skip("formal/diff is not beside this package (an installed wheel)")
    sys.path.insert(0, str(REPO / "formal" / "diff"))
    import classifier_diff
    return classifier_diff


@pytest.fixture(scope="module")
def rust_batch(harness):
    cargo = shutil.which("cargo")
    if cargo is None or not (REPO / "prismpath-rs" / "Cargo.toml").exists():
        _fail_or_skip("no cargo, or no Rust crate, in this tree")
    built = subprocess.run([cargo, "build", "-p", "prismpath-rs", "--bin", "classifier_batch", "--locked", "-j", "4"],
                           cwd=REPO, capture_output=True, text=True)
    assert built.returncode == 0, built.stderr[-2000:]
    out = subprocess.run([cargo, "metadata", "--format-version", "1", "--no-deps"], cwd=REPO, capture_output=True, text=True)
    return Path(json.loads(out.stdout)["target_directory"]) / "debug" / "classifier_batch"


@pytest.fixture
def rust_is_the_oracle(harness, rust_batch, monkeypatch):
    monkeypatch.setattr(harness, "ORACLE", rust_batch)
    # The Lean oracle's disk rows stop at the holder fact. A write tool's reading needs two more, so the rows carry them.
    spec = importlib.util.spec_from_file_location("gen_reading_corpus", PORTABLE / "gen_reading_corpus.py")
    corpus = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(corpus)
    monkeypatch.setattr(harness.Recorder, "tables", corpus.extended_tables)
    return harness


@pytest.mark.cross_language
def test_rust_reads_the_generated_cases_as_python_does(rust_is_the_oracle):
    result = rust_is_the_oracle.run(rust_is_the_oracle.generated_cases(CROSS_CASES, CROSS_SEED))
    assert result["cases"] == CROSS_CASES and result["disagreements"] == {}
    assert result["nonscalar"] > 0
    assert {key[0] for key in result["readings"]} >= {"run_command", "git", "read_file", "write_file", "list_dir", "delete_path", "unknown"}


@pytest.mark.cross_language
def test_rust_reads_the_recorded_hook_inputs_and_adversary_probes_as_python_does(rust_is_the_oracle, tmp_path):
    cases = rust_is_the_oracle.recorded_cases(tmp_path)
    result = rust_is_the_oracle.run(cases)
    assert result["kinds"] == {"hook": 174, "call": 54}
    assert result["disagreements"] == {}
    assert result["refilled"] == 0
