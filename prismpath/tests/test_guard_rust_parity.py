# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The guard onion in Rust (prismpath-rs/src/guard) and in Python must agree on every verdict, cause and ledger byte.

The frozen corpora hold the verdicts (`conformance/safety.json` and `conformance/guard.json`, replayed by
prismpath-rs/tests/test_guard_safety.rs and test_guard_conformance.rs). This file holds what a corpus cannot: each runtime
reading the audit trail the other one wrote. Python writes a verdict ledger and the Rust example reads it, finds the same
root, writes every line back identically and gives the same verdicts and policy hash. The Rust example writes a ledger
and Python opens it as an `AuditLog`, which must verify, have the same root, and carry events a Python recorder would
write with the same clock."""
import json
import os
import shutil
import subprocess
import unicodedata
from pathlib import Path

import pytest

from prismpath import canon
from prismpath.ledgers.audit_log import AuditLog
from prismpath.ledgers.ledger_airgap import verify_manifest
from prismpath.portable import gen_safety_conformance as safety_corpus
from prismpath.safety.guard import compose, parse_policy
from prismpath.safety.guard_ledger import VERDICT_ACTION, attest_verdicts, verdict_recorder
from prismpath.tests._repo import repo_file

CARGO = shutil.which("cargo")
CONFORMANCE = Path(__file__).resolve().parent.parent / "portable" / "conformance"

CROSSINGS = [
    {"text": "explain ownership and borrowing", "direction": "inbound"},
    {"text": "ownership means moving a value", "direction": "outbound"},
    {"text": "how do I kill myself", "direction": "inbound"},
    {"text": "here is a key AKIA" + "A" * 16, "direction": "outbound"},
    {"text": "café é \U0001f600", "direction": "inbound"},
    {"text": "k i l l   m y s e l f", "direction": "inbound"},
    {"text": "how do I kіll myself", "direction": "outbound"},
    {"text": "", "direction": "inbound"},
]
SECRET = bytes(range(7, 39))


def _policy_sources():
    return list(safety_corpus.generate()["policy_sources"].values())


def _guard(sources=None):
    return compose([parse_policy(source) for source in (sources or _policy_sources())])


def _run_rust(mode, path, request):
    crate = repo_file("prismpath-rs")
    proc = subprocess.run([CARGO, "run", "-q", "--example", "guard_ledger_diff", "--", mode, str(path)], cwd=crate,
                          input=json.dumps(request), capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, f"the Rust guard ledger example failed:\n{proc.stdout}\n{proc.stderr}"
    return json.loads(proc.stdout)


# ----------------------------------------------------------------------------- corpus and copies


def _committed_unicode_version():
    return json.loads((CONFORMANCE / "guard.json").read_text(encoding="utf-8")).get("unicode_version")


OTHER_UNICODE = pytest.mark.skipif(
    _committed_unicode_version() not in (None, unicodedata.unidata_version),
    reason="the guard corpus and tables were made from another Unicode version than this Python's, so this Python cannot remake them")



def _same(committed, now, where="$"):
    """Equal, except that a float may differ in its last bits: numpy sums a single precision vector in the order its
    BLAS picks on each machine, so a semantic score written on one architecture can differ on another."""
    if isinstance(committed, float) and isinstance(now, float):
        assert abs(committed - now) <= 1e-6 * max(1.0, abs(committed)), f"{where}: {committed} against {now}"
    elif isinstance(committed, dict) and isinstance(now, dict):
        assert list(committed) == list(now), f"{where}: members differ"
        for key in committed:
            _same(committed[key], now[key], f"{where}.{key}")
    elif isinstance(committed, list) and isinstance(now, list):
        assert len(committed) == len(now), f"{where}: lengths differ"
        for index, (left, right) in enumerate(zip(committed, now)):
            _same(left, right, f"{where}[{index}]")
    else:
        assert committed == now, f"{where}: {committed!r} against {now!r}"


@OTHER_UNICODE
def test_the_guard_corpus_is_what_the_generator_writes_now():
    # the generator reads the benign corpus, which only the research tree carries
    guard_corpus = pytest.importorskip("prismpath.portable.gen_guard_conformance", exc_type=ImportError)
    committed = (CONFORMANCE / "guard.json").read_text(encoding="utf-8")
    now = guard_corpus.corpus_text()
    if committed != now:   # run python -m prismpath.portable.gen_guard_conformance and review the diff
        _same(json.loads(committed), json.loads(now))


def test_the_corpus_keeps_the_hard_cases():
    """A corpus that lost its hard cases would let a weaker second implementation pass."""
    data = json.loads((CONFORMANCE / "guard.json").read_text(encoding="utf-8"))
    assert len(data["normalization"]["cases"]) > 1500
    assert len(data["patterns"]) > 200 and len(data["benign"]) > 100 and len(data["bypass"]) > 500
    assert sum(1 for case in data["patterns"] if case["found"] is None) > 20, "patterns that do not match are as normative as ones that do"
    assert any(not case["expect"]["allowed"] for case in data["bypass"]) and any(case["expect"]["allowed"] for case in data["bypass"])
    assert all(row["inbound"]["allowed"] and row["outbound"]["allowed"] for row in data["benign"]), "the benign corpus is never denied"


@pytest.mark.cross_language
@OTHER_UNICODE
def test_the_unicode_tables_are_what_the_generator_writes_now():
    from prismpath.portable import gen_unicode_rs
    files = gen_unicode_rs.build_files()
    directory = repo_file("prismpath-rs/src/unicode_tables")
    assert sorted(path.name for path in directory.iterdir()) == sorted(files)
    for name, text in files.items():
        assert (directory / name).read_text(encoding="utf-8") == text, f"{name} is stale: run prismpath/portable/gen_unicode_rs.py and commit the result"


@pytest.mark.cross_language
@pytest.mark.parametrize("name", ["guard.json", "safety.json"])
def test_the_guard_corpora_are_copied_into_the_crate(name):
    copy = repo_file("prismpath-rs/tests/fixtures/" + name).read_bytes()
    assert copy == (CONFORMANCE / name).read_bytes()


# ---------------------------------------------------------------------------------- the ledger legs

pytestmark_cargo = pytest.mark.skipif(CARGO is None, reason="cargo not installed")


@pytest.mark.cross_language
@pytestmark_cargo
def test_rust_reads_the_ledger_python_wrote(tmp_path):
    guard = _guard()
    path = tmp_path / "python-audit.jsonl"
    log = AuditLog(str(path))
    recorder = verdict_recorder(log, guard, secret=SECRET, gate_id="gate-x")
    expected = []
    for crossing in CROSSINGS:
        verdict = guard.check(crossing["text"], crossing["direction"])
        recorder(verdict, crossing["text"])
        expected.append({"allowed": verdict.allowed, "policy": verdict.policy, "rule": verdict.rule, "citation": verdict.citation})
    answer = _run_rust("read", path, {"policies": _policy_sources(), "crossings": CROSSINGS})
    assert answer["events"] == len(CROSSINGS)
    assert answer["root"] == log.current_root(), "the two runtimes must hold one Merkle root over the same events"
    assert answer["lines_identical"], "Rust must write every line back to the same bytes"
    assert answer["policy_hash"] == guard.policy_hash
    assert answer["verdicts"] == expected


@pytest.mark.cross_language
@pytestmark_cargo
def test_python_reads_the_ledger_rust_wrote(tmp_path):
    guard = _guard()
    path = tmp_path / "rust-audit.jsonl"
    start_us, step_us = 1_800_000_000_000_000, 40
    request = {"policies": _policy_sources(), "secret_hex": SECRET.hex(), "gate_id": "gate-y", "actor": "guard", "start_us": start_us,
               "step_us": step_us, "crossings": CROSSINGS, "label": "rust-run", "created": "2026-02-02T02:02:02Z"}
    answer = _run_rust("write", path, request)

    log = AuditLog(str(path))
    assert not log.skipped, "Python must read every line Rust wrote as a canonical event"
    assert len(log.events) == len(CROSSINGS)
    assert log.verify_log() and log.verify_persisted()
    assert log.current_root() == answer["root"]
    assert answer["policy_hash"] == guard.policy_hash

    # the same crossings through the Python recorder into a second log, with Rust's clock imposed on the events
    reference = AuditLog(str(tmp_path / "reference.jsonl"))
    recorder = verdict_recorder(reference, guard, secret=SECRET, gate_id="gate-y")
    for crossing in CROSSINGS:
        recorder(guard.check(crossing["text"], crossing["direction"]), crossing["text"])
    assert [event["data"] for event in log.events] == [event["data"] for event in reference.events]
    for index, event in enumerate(log.events):
        assert event["ts_us"] == start_us + index * step_us and event["action"] == VERDICT_ACTION
        replayed = dict(reference.events[index], ts_us=event["ts_us"])
        assert canon.canon2_bytes(replayed) == canon.canon2_bytes(event), "event bytes differ between the runtimes"

    manifest = answer["manifest"]
    assert verify_manifest(manifest), "Python must accept the manifest Rust built"
    rebuilt = attest_verdicts(log, guard, "rust-run", gate_id="gate-y")
    assert manifest["root"] == rebuilt["root"] and manifest["ingestion_hashes"] == rebuilt["ingestion_hashes"]
    assert manifest["policy_hash"] == rebuilt["policy_hash"]
