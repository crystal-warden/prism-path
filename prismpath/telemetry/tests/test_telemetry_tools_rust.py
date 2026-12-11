# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Rust crates against the Python reference for the telemetry tools: the crates replay the frozen corpus,
a journal either runtime writes opens in the other, and the Rust preflight and canary binaries write the
reports Python writes for a sample neither has seen. Skipped where cargo is not installed, and CI runs the
crates' own tests as well."""
import json
import os
import random
import shutil
import subprocess

import pytest

from prismpath.tests._repo import repo_file
from prismpath.telemetry import ackchannel, canary_verify, epoch_journal, preflight, zeckendorf
from prismpath.telemetry import gen_telemetry_tools_corpus as generator

CARGO = shutil.which("cargo")
pytestmark = [pytest.mark.cross_language, pytest.mark.skipif(CARGO is None, reason="cargo not installed: the Rust crates are untested here")]
ROOT = None


def _root():
    global ROOT
    if ROOT is None:
        ROOT = repo_file("prismpath-telemetry-rs").parent
    return ROOT


def _cargo(*arguments, environment=None, timeout=1500):
    process = subprocess.run([CARGO, *arguments], cwd=_root(), capture_output=True, text=True, timeout=timeout,
                             env={**os.environ, **(environment or {})})
    assert process.returncode == 0, f"cargo {' '.join(arguments)} failed:\n{process.stdout[-3000:]}\n{process.stderr[-2000:]}"
    return process


def test_the_rust_crates_replay_the_telemetry_tools_corpus():
    for crate, tests in (("prismpath-telemetry-rs", ("test_predicate_profile", "test_spiral_pack", "test_epoch_journal")),
                         ("prismpath-preflight", ("test_corpus", "test_canary_corpus"))):
        _cargo("test", "-p", crate, *[word for test in tests for word in ("--test", test)], "-q")


def test_a_journal_either_runtime_wrote_opens_in_the_other(tmp_path):
    bits = [zeckendorf.encode_stream(list(range(1 + seed, 40 + seed))) for seed in range(3)]
    plan = {"bits": bits, "block_bits": 64, "ack_epoch": 1, "secret_hex": generator.ACK_SECRET.hex()}
    (tmp_path / "plan.json").write_text(json.dumps(plan))

    python_journal = epoch_journal.EpochJournal(str(tmp_path / "python" / "journal"), block_bits=64, max_data_epochs=5)
    for sealing in bits:
        python_journal.seal(sealing)
    root = python_journal.chain()[1]
    assert epoch_journal.DurableAckReceiver(python_journal, generator.ACK_SECRET).on_ack(
        root, 1, ackchannel.sign_ack(generator.ACK_SECRET, root, 1))["accepted"]
    (tmp_path / "python" / "expected.json").write_text(json.dumps({
        "chain": python_journal.chain(), "retained": {str(key): value for key, value in python_journal.retained().items()},
        "last_seq": python_journal.last_seq, "acked_through": python_journal.acked_through}))

    _cargo("test", "-p", "prismpath-telemetry-rs", "--test", "test_epoch_journal", "the_journal_python_wrote", "-q",
           environment={"PRISMPATH_JOURNAL_CROSS_DIR": str(tmp_path)})

    opened = epoch_journal.EpochJournal(str(tmp_path / "rust" / "journal"), block_bits=64, max_data_epochs=5)
    assert opened.recovery_report() == [], "a journal Rust wrote opens in Python with no finding"
    assert opened.chain() == python_journal.chain() and opened.verify_chain()
    assert opened.retained() == python_journal.retained()
    assert (opened.last_seq, opened.acked_through) == (1, root)


def _fresh_events(count, seed):
    chooser = random.Random(seed)
    return [{"range": chooser.randint(0, 400), "level": chooser.randint(0, 600),
             "mode": chooser.choice(["armed", "test", "idle", "off"])} for _ in range(count)]


def _binary(name):
    _cargo("build", "-p", "prismpath-preflight", "--bins", "-q")
    return str(_root() / "target" / "debug" / name)


def test_the_rust_preflight_writes_the_report_python_writes_on_a_fresh_sample(tmp_path):
    files = {"flow.md": generator.PREFLIGHT_FUSION_FLOW,
             "sample.ndjson": "".join(json.dumps(event) + "\n" for event in _fresh_events(300, 7))}
    for tool_args in (["--privacy"], ["--privacy", "--route-node", "alarm"], []):
        status, text, python_report = generator._run_tool(
            preflight.main, ["flow.md", "sample.ndjson", *tool_args, "--json", "report.json"], str(tmp_path), files)
        process = subprocess.run([_binary("prismpath-preflight"), "flow.md", "sample.ndjson", *tool_args, "--json", "rust.json"],
                                 cwd=tmp_path, capture_output=True, text=True)
        assert process.returncode == status
        assert process.stdout.rstrip("\n").replace("\n\nwrote rust.json", "") == text
        rust_report = json.loads((tmp_path / "rust.json").read_text())
        assert rust_report == python_report
        assert ("privacy_aggregation" in rust_report) == ("--privacy" in tool_args)


def test_the_rust_canary_verifier_writes_the_verdict_python_writes_on_a_fresh_capture(tmp_path):
    raw = [{"temp": random.Random(index).randint(0, 120), "armed": index % 3 == 0, "id": f"e{index}"} for index in range(120)]
    routes = ["critical" if event["temp"] >= 90 and event["armed"] else "warn" if event["temp"] >= 50 else "ok" for event in raw]
    decoded = [{"facet_route": route, "id": event["id"]} for route, event in zip(routes, raw)]
    decoded[17]["facet_route"] = "warn" if decoded[17]["facet_route"] != "warn" else "ok"      # one skewed position
    del decoded[40]                                                                              # one lost event
    decoded[60] = dict(decoded[61])                                                              # a duplicate in its place
    files = {"flow.md": generator.CANARY_FLOW, "raw.ndjson": "".join(json.dumps(event) + "\n" for event in raw),
             "decoded.ndjson": "".join(json.dumps(event) + "\n" for event in decoded)}
    argv = ["flow.md", "--raw", "raw.ndjson", "--decoded", "decoded.ndjson", "--route-node", "classify", "--id-field", "id"]
    status, text, python_report = generator._run_tool(canary_verify.main, [*argv, "--json", "report.json"], str(tmp_path), files)
    process = subprocess.run([_binary("prismpath-canary-verify"), *argv, "--json", "rust.json"], cwd=tmp_path, capture_output=True, text=True)
    assert status == 1 and process.returncode == 1
    assert process.stdout.rstrip("\n").replace("\n\nwrote rust.json", "") == text
    assert json.loads((tmp_path / "rust.json").read_text()) == python_report
    assert python_report["identity"]["missing"] and python_report["identity"]["duplicated"] and python_report["mismatches"]
