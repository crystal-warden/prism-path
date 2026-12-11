# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The verify side corpus (portable/conformance/verify_proofs.json) and the in process OpenTimestamps reader.

The corpus is written by `gen_verify_proofs_fixtures.py` from fixed keys, and the Rust verifier
(`prismpath-hotswap-rs/tests/test_verify_proofs_cross_language.rs`) replays its crate copy. This test holds the
file to what the live reference produces, so a change to a verifier that changes a verdict shows here first, and
holds `ots_proof` to the structure the OpenTimestamps library itself reads."""
import hashlib
import importlib.util
import json

import pytest

from prismpath.ledgers import ots_proof
from prismpath.tests._repo import repo_file

CORPUS = repo_file("prismpath", "portable", "conformance", "verify_proofs.json")
DOC = json.loads(CORPUS.read_text(encoding="utf-8"))


def _generator():
    spec = importlib.util.spec_from_file_location("gen_verify_proofs_fixtures",
                                                  CORPUS.parent.parent / "gen_verify_proofs_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_silent_drift():
    assert _generator().render() == CORPUS.read_text(encoding="utf-8"), (
        "verify_proofs.json no longer matches what the live reference produces. If the change is intended, run "
        "`python prismpath/portable/gen_verify_proofs_fixtures.py` and review the diff.")


def test_every_section_holds_the_cases_the_package_names():
    for section, floor in (("cosignature_problems", 20), ("chains", 13), ("runs", 13), ("heads", 11),
                           ("run_reports", 20), ("open_statement", 26), ("root_statements", 12), ("bundles", 10),
                           ("ots", 30)):
        assert len(DOC[section]) >= floor, section


def test_the_corpus_holds_a_good_and_a_bad_answer_for_each_verifier():
    problems = {case["expect"] for case in DOC["cosignature_problems"]}
    assert {None, "bad_witness_signature", "witness_key_id_mismatch", "bad_cosignature"} <= problems
    findings = {finding["finding"] for case in DOC["runs"] for finding in case["expect"]["findings"]}
    assert {"statement_missing", "other_run", "cosignature_mismatch"} <= findings
    assert {case["expect"]["status"] for case in DOC["ots"]} == {"complete", "pending", "refused"}
    assert any("ok" in case["expect"] for case in DOC["open_statement"])
    assert any("refusal" in case["expect"] for case in DOC["open_statement"])


def test_the_reader_reads_what_the_openTimestamps_library_writes():
    opentimestamps = pytest.importorskip("opentimestamps.core.timestamp")
    serialize = pytest.importorskip("opentimestamps.core.serialize")
    structural = ("complete", "pending")
    for case in DOC["ots"]:
        if case["expect"]["status"] not in structural:
            continue
        proof = bytes.fromhex(case["proof_hex"])
        parsed = opentimestamps.DetachedTimestampFile.deserialize(serialize.BytesDeserializationContext(proof))
        assert parsed.file_digest.hex() == hashlib.sha256(case["file_text"].encode()).hexdigest(), case["name"]
        read = [item["kind"] for item in case["expect"]["attestations"]]
        assert len(read) == len(list(parsed.timestamp.all_attestations())), case["name"]


def test_a_refused_proof_is_never_read_as_stamped():
    for case in DOC["ots"]:
        if case["expect"]["status"] == "refused":
            verdict = ots_proof.verify_proof(bytes.fromhex(case["proof_hex"]), case["file_text"].encode())
            assert verdict == case["expect"], case["name"]
            assert verdict["reason"], case["name"]


def test_a_complete_proof_names_the_block_and_the_commitment():
    case = next(case for case in DOC["ots"] if case["name"].startswith("complete: a Bitcoin"))
    verdict = ots_proof.verify_proof(bytes.fromhex(case["proof_hex"]), case["file_text"].encode())
    bitcoin = [item for item in verdict["attestations"] if item["kind"] == "bitcoin"]
    assert [item["height"] for item in bitcoin] == [858123]
    assert len(bitcoin[0]["commitment"]) == 64
    assert {item["uri"] for item in verdict["attestations"] if item["kind"] == "pending"} == {
        "https://a.pool.opentimestamps.org", "https://b.pool.opentimestamps.org"}
