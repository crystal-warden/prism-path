# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze cross-language FLOOR LOG and TRAIL behaviour: what `prismpath.ledgers.floor_log.FloorLog` and
`prismpath.trail` did, so a port is measured against the bytes on disk and the reports and not against a reading
of the code.

    python prismpath/portable/gen_floor_trail_fixtures.py   ->  conformance/floor_trail.json

A floor case is a fresh directory and a list of operations (`append`, `raw` for bytes a cut leaves, `keep`, `seal`,
`seal_doc` for a seal signed over any document, `verify`, the reads, and `write`, `remove` and `replace` for damage).
It records the result of every operation and at the end every file the directory holds, so the receipt file, the
seal, and each kept answer are part of the expected bytes. A trail case holds a log and the root statements beside
it, the pinned keys and the window, and records the report `trail.run` gives and the text `trail.render` prints.
The bundle cases record `trail.check_bundle` and its text, and the since cases `trail.parse_since`.

Determinism. The one key comes from a fixed seed (Ed25519 signs deterministically), every event time is a number the
generator names, and nothing reads the wall clock. The one thing that cannot be frozen is the absolute path of the
work directory, which no recorded value names (the trail reports name the relative path `run.audit.jsonl`).

Left out on purpose: the anchor step of `trail --verify-bundle`, which runs the external `ots` program.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

OUT = HERE / "conformance" / "floor_trail.json"
SEEDS = {"instance": hashlib.sha256(b"prismpath-floor-trail/instance").hexdigest(),
         "other": hashlib.sha256(b"prismpath-floor-trail/other").hexdigest()}
POLICY = hashlib.sha256(b"a floor policy").hexdigest()
POLICY_B = hashlib.sha256(b"another floor policy").hexdigest()
LOG = "floor-receipts.jsonl"
ANSWER_A = hashlib.sha256(b"answer a").hexdigest()
ANSWER_B = hashlib.sha256(b"answer b").hexdigest()
BASE_US = 1_765_000_000_000_000


def _private(name: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(SEEDS[name]))


def _write_key(directory: Path, name: str):
    from cryptography.hazmat.primitives import serialization as ser
    from prismpath.ledgers import root_statement
    directory.mkdir(parents=True, exist_ok=True)
    key = _private(name)
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    path = directory / f"{name}.key"
    path.write_bytes(pem)
    os.chmod(path, 0o600)
    return root_statement.InstanceKey.load(str(path))


def public_hex(name: str) -> str:
    from cryptography.hazmat.primitives import serialization as ser
    return _private(name).public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def receipt_doc(outcome="allow", **extra):
    doc = {"basis": "floor", "outcome": outcome, "policy_sha256": POLICY, "time": 1765000120, "session": "sess"}
    doc.update(extra)
    return doc


# ------------------------------------------------------------------ the floor log

class FloorCase:
    def __init__(self, work: Path, key):
        from prismpath.ledgers.floor_log import FloorLog
        self.work, self.key = work, key
        self.log = FloorLog(str(work / LOG))
        self.keys = {name: _write_key(work.parent / "keys", name) for name in SEEDS}

    def files(self) -> dict:
        found = {}
        for path in sorted(self.work.rglob("*")):
            if path.is_file():
                found[str(path.relative_to(self.work))] = path.read_bytes().hex()
        return found

    def run(self, step: dict):
        from prismpath.canon import canon2_bytes
        from prismpath.distribution import floor
        from prismpath.ledgers.intoto import pae
        from prismpath.ledgers import floor_log
        operation = step["op"]
        log = self.log
        if operation == "append":
            data, digest = log.append(step["doc"], floor.receipt)
            return {"ok": {"line": data.hex(), "digest": digest}}
        if operation == "raw":
            with open(log.path, "ab") as handle:
                handle.write(bytes.fromhex(step["hex"]))
            return {"ok": None}
        if operation == "keep":
            try:
                log.keep_answer(step["id"], bytes.fromhex(step["sealed"]), bytes.fromhex(step["body"]))
            except ValueError:
                return {"error": "invalid"}
            return {"ok": None}
        if operation == "seal":
            return {"ok": log.seal(self.keys["instance"], step.get("policy"))}
        if operation == "seal_doc":
            signer = self.keys[step.get("key", "instance")]
            doc = dict(step["doc"])
            signature = signer.sign(pae(floor_log.SEAL_PAYLOAD, canon2_bytes(doc)))
            (self.work / (LOG + ".seal")).write_bytes(canon2_bytes({**doc, "sig": signature.hex()}))
            return {"ok": None}
        if operation == "verify":
            node = bytes.fromhex(step["node"]) if step.get("node") else None
            return {"ok": log.verify(node)}
        if operation == "head":
            count, digest = log.head()
            return {"ok": [count, digest]}
        if operation == "kept":
            return {"ok": log.kept_answers()}
        if operation == "kept_answer":
            kept = log.kept_answer(step["id"])
            return {"ok": None if kept is None else [kept[0].hex(), kept[1].hex()]}
        target = self.work / step["name"]
        if operation == "write":
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(bytes.fromhex(step["hex"]))
        elif operation == "remove":
            target.unlink()
        elif operation == "replace":
            data = target.read_bytes()
            old = bytes.fromhex(step["old"])
            assert old in data, step
            target.write_bytes(data.replace(old, bytes.fromhex(step["new"]), 1))
        else:
            raise AssertionError(operation)
        return {"ok": None}


def floor_specs():
    sealed_a, body_a = (b"sealed envelope a" * 3).hex(), b"body a".hex()
    sealed_b, body_b = b"sealed envelope b".hex(), b"body b".hex()
    three = [{"op": "append", "doc": receipt_doc("allow")}, {"op": "append", "doc": receipt_doc("refuse", time=1765000121)},
             {"op": "append", "doc": receipt_doc("allow", time=1765000122, note=None)}]
    kept_two = [{"op": "keep", "id": ANSWER_A, "sealed": sealed_a, "body": body_a},
                {"op": "keep", "id": ANSWER_B, "sealed": sealed_b, "body": body_b}]
    verify = {"op": "verify"}

    def index_true_case():
        # the second line says its index is true, which Python's == reads as 1
        return [{"op": "append", "doc": receipt_doc()}, {"op": "raw", "hex": "@index-true-line@"},
                {"op": "seal", "policy": POLICY}, verify]

    specs = [
        ("an_empty_log_has_no_head_and_no_seal", [{"op": "head"}, verify, {"op": "seal", "policy": POLICY}, verify]),
        ("receipts_chain_by_index_and_previous_hash", three + [{"op": "head"}, verify]),
        ("a_seal_names_the_floors_policy", three + [{"op": "seal", "policy": POLICY}, verify,
                                                    {"op": "verify", "node": public_hex("instance")}]),
        ("a_seal_names_no_policy_when_none_is_given", three + [{"op": "seal"}, verify]),
        ("a_seal_by_another_node_is_refused_when_a_node_is_pinned",
         three + [{"op": "seal", "policy": POLICY}, {"op": "verify", "node": public_hex("other")}]),
        ("a_seal_signed_by_another_key_that_it_names_verifies_unpinned",
         three + [{"op": "seal_doc", "key": "other", "doc": "@seal-other@"}, verify,
                  {"op": "verify", "node": public_hex("instance")}]),
        ("a_half_written_line_is_cut_off_before_the_next_is_written",
         three[:2] + [{"op": "raw", "hex": b'{"half":'.hex()}, verify, {"op": "head"}, {"op": "append", "doc": receipt_doc("allow")},
                      {"op": "head"}, verify]),
        ("a_cut_line_after_the_seal_is_a_finding_and_a_whole_one_is_not",
         three + [{"op": "seal", "policy": POLICY}, {"op": "raw", "hex": b"partial".hex()}, verify,
                  {"op": "append", "doc": receipt_doc("refuse")}, verify]),
        ("a_file_that_is_one_line_feed_holds_one_empty_line", [{"op": "raw", "hex": "0a"}, {"op": "head"}, verify]),
        ("a_file_with_no_line_feed_is_one_cut_line", [{"op": "raw", "hex": b"abc".hex()}, {"op": "head"}, verify]),
        ("a_line_that_does_not_read_breaks_the_chain",
         three + [{"op": "raw", "hex": (b"not canon\n").hex()}, {"op": "append", "doc": receipt_doc()}, verify]),
        ("an_edited_receipt_is_found", three + [{"op": "seal", "policy": POLICY},
                                                {"op": "replace", "name": LOG, "old": b"refuse".hex(), "new": b"allow!".hex()}, verify]),
        ("a_sealed_last_receipt_that_was_rewritten_is_no_longer_the_head",
         three + [{"op": "seal", "policy": POLICY},
                  {"op": "replace", "name": LOG, "old": b"1765000122".hex(), "new": b"1765000123".hex()}, verify]),
        ("a_removed_receipt_is_found_by_the_chain_and_the_seal",
         three + [{"op": "seal", "policy": POLICY}, {"op": "write", "name": LOG, "hex": "@drop-middle@"}, verify]),
        ("a_reordered_pair_of_receipts_is_found", three + [{"op": "write", "name": LOG, "hex": "@swap-first-two@"}, verify]),
        ("a_file_removed_while_its_seal_is_there_is_found",
         three + [{"op": "seal", "policy": POLICY}, {"op": "remove", "name": LOG}, verify]),
        ("a_receipt_added_after_the_seal_leaves_the_seal_holding",
         three + [{"op": "seal", "policy": POLICY}, {"op": "append", "doc": receipt_doc("refuse")}, verify]),
        ("a_log_sealed_again_after_more_receipts_names_the_new_head",
         three + [{"op": "seal", "policy": POLICY}, {"op": "append", "doc": receipt_doc("refuse")},
                  {"op": "seal", "policy": POLICY_B}, verify]),
        ("an_index_that_is_true_reads_as_place_one", index_true_case()),
        ("an_answer_is_kept_whole_before_its_receipt",
         kept_two + [{"op": "kept"}, {"op": "kept_answer", "id": ANSWER_A}, {"op": "kept_answer", "id": ANSWER_B},
                     {"op": "kept_answer", "id": "ab" * 32},
                     {"op": "append", "doc": receipt_doc("allow", basis="operator", answer=ANSWER_A, kept=True)},
                     {"op": "seal", "policy": POLICY}, verify]),
        ("keeping_the_same_answer_again_writes_the_same_bytes",
         kept_two[:1] + kept_two[:1] + [{"op": "append", "doc": receipt_doc()}, {"op": "seal", "policy": POLICY}, verify]),
        ("an_answer_under_a_name_that_is_not_an_envelope_id_is_refused",
         [{"op": "keep", "id": "short", "sealed": sealed_a, "body": body_a},
          {"op": "keep", "id": ANSWER_A.upper(), "sealed": sealed_a, "body": body_a},
          {"op": "keep", "id": ANSWER_A + "0", "sealed": sealed_a, "body": body_a}, {"op": "kept"}]),
        ("a_kept_answer_swapped_after_the_seal_fails_it",
         kept_two + three + [{"op": "seal", "policy": POLICY},
                             {"op": "write", "name": f"{LOG}.answers/{ANSWER_A}.body", "hex": b"swapped".hex()}, verify]),
        ("a_kept_answer_removed_after_the_seal_fails_it",
         kept_two + three + [{"op": "seal", "policy": POLICY},
                             {"op": "remove", "name": f"{LOG}.answers/{ANSWER_B}.sealed"}, verify]),
        ("a_kept_answer_added_after_the_seal_is_not_named_by_it",
         kept_two[:1] + three + [{"op": "seal", "policy": POLICY}] + kept_two[1:] + [{"op": "kept"}, verify]),
        ("a_file_in_the_answers_directory_that_is_not_a_kept_name_is_never_sealed",
         kept_two[:1] + three + [{"op": "write", "name": f"{LOG}.answers/{ANSWER_B}.sealed.tmp", "hex": "00"},
                                 {"op": "write", "name": f"{LOG}.answers/notes.txt", "hex": "01"},
                                 {"op": "write", "name": f"{LOG}.answers/{ANSWER_B.upper()}.body", "hex": "02"},
                                 {"op": "kept"}, {"op": "seal", "policy": POLICY}, verify]),
        ("a_seal_with_its_policy_changed_does_not_verify",
         three + [{"op": "seal", "policy": POLICY},
                  {"op": "replace", "name": LOG + ".seal", "old": POLICY.encode().hex(), "new": POLICY_B.encode().hex()}, verify]),
        ("a_seal_that_is_not_canon_does_not_hold",
         three + [{"op": "write", "name": LOG + ".seal", "hex": b"{not a seal".hex()}, verify]),
        ("a_seal_with_no_signature_does_not_hold",
         three + [{"op": "write", "name": LOG + ".seal", "hex": "@unsigned-seal@"}, verify]),
        ("a_seal_with_no_format_does_not_verify",
         three + [{"op": "seal_doc", "doc": "@seal-no-format@"}, verify]),
        ("a_seal_signed_over_another_format_does_not_verify",
         three + [{"op": "seal_doc", "doc": "@seal-format@"}, verify]),
        ("a_seal_whose_kept_answers_do_not_read_does_not_hold",
         three + [{"op": "seal_doc", "doc": "@seal-bad-answers@"}, verify]),
        ("a_seal_that_names_a_kept_file_that_is_not_there_is_a_problem",
         three + [{"op": "seal_doc", "doc": "@seal-names-missing@"}, verify]),
    ]
    return specs


def _seal_doc(count: int, head: str, node: str, **extra) -> dict:
    doc = {"encoding": "canon/2", "format": "prismpath.floor-receipts-seal/1", "count": count, "head": head, "node": node}
    doc.update(extra)
    return doc


def build_floor(work_root: Path) -> list:
    cases = []
    for name, steps in floor_specs():
        work = work_root / "floor" / name / "log"
        work.mkdir(parents=True)
        case = FloorCase(work, None)
        resolved = []
        results = []
        for step in steps:
            step = dict(step)
            _fill(step, case)
            resolved.append(step)
            results.append(case.run(step))
        cases.append({"name": name, "ops": resolved, "expect": {"results": results, "files": case.files()}})
    return cases


def _fill(step: dict, case: "FloorCase") -> None:
    """Placeholders the specs use for values that depend on the receipts the case wrote."""
    from prismpath import canon
    from prismpath import canon
    instance, other = public_hex("instance"), public_hex("other")
    lines = (case.work / LOG).read_bytes().split(b"\n") if (case.work / LOG).exists() else []
    count, head = case.log.head()
    value = step.get("hex")
    if value == "@drop-middle@":
        step["hex"] = (lines[0] + b"\n" + lines[2] + b"\n").hex()
    elif value == "@index-true-line@":
        quirk = canon.canon2_bytes({"format": "prismpath.dist-receipt/1", "basis": "floor", "index": True, "prev": head})
        step["hex"] = (quirk + b"\n").hex()
    elif value == "@unsigned-seal@":
        step["hex"] = canon.canon2_bytes(_seal_doc(count, head, instance)).hex()
    elif value == "@swap-first-two@":
        step["hex"] = (lines[1] + b"\n" + lines[0] + b"\n" + lines[2] + b"\n").hex()
    doc = step.get("doc")
    if doc == "@seal-other@":
        step["doc"] = _seal_doc(count, head, other)
    elif doc == "@seal-no-format@":
        step["doc"] = _seal_doc(count, head, instance)
        step["doc"].pop("format")
    elif doc == "@seal-format@":
        step["doc"] = _seal_doc(count, head, instance, format="prismpath.something-else/" + "1")
    elif doc == "@seal-bad-answers@":
        step["doc"] = _seal_doc(count, head, instance, answers={"not-a-kept-name": "00" * 32})
    elif doc == "@seal-names-missing@":
        step["doc"] = _seal_doc(count, head, instance, answers={f"{ANSWER_A}.body": "00" * 32})


# ------------------------------------------------------------------ the trail

def _decision(outcome, cause, rule):
    data = {"outcome": outcome, "rule": rule}
    if cause is not ...:
        data["cause"] = cause
    return ("decision", data)


def trail_events():
    """(actor, action, data) in the order a deployment writes them, with a few odd ones the report must read."""
    return [
        ("host", "swap", {"version": 1, "to_hash": "a" * 64}),
        ("pep", *_decision("allow", 0, "r-allow")),
        ("pep", *_decision("refuse", 2, "r-deny")),
        ("pep", *_decision("refuse", 2, "r-deny")),
        ("pep", *_decision("refuse", 999, "r-odd")),
        ("pep", *_decision("allow", ..., "r-allow")),
        ("pep", *_decision("refuse", 3, "r-other")),
        ("host", "swap_rejected", {"reasons": ["envelope:bad", "pack:stale"]}),
        ("host", "swap", {"version": 2, "to_hash": "b" * 64, "overlay_of": "c" * 64}),
        ("host", "rollback", {"to_hash": "a" * 64}),
        ("host", "attestation", {"version": 3, "overlay_of": "d" * 64}),
        ("host", "attestation", {"version": None}),
        ("pep", "heartbeat", {}),
        ("pep", *_decision("allow", 0, "r-allow")),
    ]


def _build_log(work: Path, events, key, sign: bool, checkpoint_at=(), base=BASE_US, step_us=1_500_000):
    """Write `events` to run.audit.jsonl in `work`, signing after every append when `sign`, and a checkpoint after
    each count in `checkpoint_at`."""
    from unittest import mock
    from prismpath.ledgers import audit_log
    state = {"now": base}
    # the audit log and the root signer both read the wall clock through time.time_ns
    with mock.patch("time.time_ns", lambda: state["now"] * 1000):
        log = audit_log.AuditLog(str(work / "run.audit.jsonl"), instance_key=key, sign_appends=sign)
        for index, (actor, action, data) in enumerate(events):
            state["now"] = base + index * step_us
            log.append(actor, action, data)
            if index + 1 in checkpoint_at:
                log.checkpoint("checkpoint")
    return log


def _read(path: Path):
    return path.read_bytes().decode("utf-8") if path.exists() else None


def trail_report(work: Path, pinned, options):
    from prismpath import trail
    from prismpath.ledgers import audit_log
    cwd = os.getcwd()
    os.chdir(work)
    try:
        log = audit_log.AuditLog("run.audit.jsonl")
        report = trail.run("run.audit.jsonl", since=options.get("since"), last=options.get("last"),
                           pinned=pinned or None, receipt=options.get("receipt"), log=log)
        return report, trail.render(report)
    finally:
        os.chdir(cwd)


def build_trail(work_root: Path) -> list:
    from prismpath.ledgers import root_statement
    key = _write_key(work_root / "keys", "instance")
    other = public_hex("other")
    instance = public_hex("instance")
    events = trail_events()
    scenarios = []

    def scenario(name, *, sign=False, checkpoints=(), mutate=None, pinned=(), options=None, events_=None):
        scenarios.append((name, sign, checkpoints, mutate, list(pinned), options or {}, events_ or events))

    scenario("an_unsigned_log_is_summarised_with_no_statements")
    scenario("an_empty_log_has_nothing_to_report", events_=[])
    scenario("a_signed_log_is_signed_unpinned_without_a_key", sign=True)
    scenario("a_signed_log_under_its_pinned_key_is_signed", sign=True, pinned=[instance])
    scenario("a_statement_under_a_key_that_is_not_pinned_is_invalid", sign=True, pinned=[other])
    scenario("a_log_signed_only_by_a_checkpoint_has_an_unsigned_tail", checkpoints=(6,), sign=False)
    scenario("a_pinned_log_with_no_statements_is_invalid", pinned=[instance])
    scenario("a_receipt_rewritten_under_a_signed_root_is_found", sign=True, pinned=[instance], mutate="rewrite")
    scenario("a_log_cut_short_of_its_signed_leaves_is_truncated", sign=True, pinned=[instance], mutate="truncate")
    scenario("a_torn_last_statement_is_noted_and_ignored", sign=True, pinned=[instance], mutate="tear-statement")
    scenario("a_line_that_is_not_an_event_is_named", sign=True, mutate="garbage-line")
    scenario("a_removed_statement_breaks_the_chain", sign=True, pinned=[instance], mutate="drop-statement")
    scenario("the_last_events_only", sign=True, options={"last": 3})
    scenario("a_negative_last_drops_from_the_front", sign=True, options={"last": -11})
    scenario("a_last_of_zero_keeps_all", sign=True, options={"last": 0})
    scenario("a_last_longer_than_the_log_keeps_all", sign=True, options={"last": 99})
    scenario("events_since_a_time", sign=True, options={"since": "2025-12-06T06:26:45Z"})
    scenario("events_since_a_time_with_a_zone_and_a_fraction", sign=True, options={"since": "2025-12-06T08:26:46.250000+02:00"})
    scenario("events_since_a_day", sign=True, options={"since": "2025-12-07"})
    scenario("one_receipt_is_checked_on_its_own", sign=True, pinned=[instance], options={"receipt": 2})
    scenario("one_receipt_is_checked_without_a_pinned_key", sign=True, options={"receipt": 0})
    scenario("a_receipt_past_the_signed_leaves_is_not_covered", checkpoints=(4,), options={"receipt": 9})
    scenario("a_receipt_of_an_unsigned_log_is_not_covered", options={"receipt": 1})
    scenario("a_receipt_past_the_log_is_not_covered", sign=True, options={"receipt": 40})
    scenario("a_receipt_under_the_wrong_pinned_key_does_not_verify", sign=True, pinned=[other], options={"receipt": 3})
    cases = []
    for name, sign, checkpoints, mutate, pinned, options, evs in scenarios:
        work = work_root / "trail" / name
        work.mkdir(parents=True)
        _build_log(work, evs, key if (sign or checkpoints) else None, sign, checkpoints)
        _mutate(work, mutate)
        report, text = trail_report(work, [bytes.fromhex(item) for item in pinned], options)
        cases.append({"name": name, "log": _read(work / "run.audit.jsonl"), "statements": _read(work / "run.audit.roots.jsonl"),
                      "pinned": pinned, "options": options, "expect": {"report": report, "text": text}})
    return cases


def _mutate(work: Path, how):
    log, statements = work / "run.audit.jsonl", work / "run.audit.roots.jsonl"
    if how == "rewrite":
        data = log.read_bytes()
        assert b"r-deny" in data
        log.write_bytes(data.replace(b"r-deny", b"r-pass", 1))
    elif how == "truncate":
        lines = log.read_bytes().split(b"\n")
        log.write_bytes(b"\n".join(lines[:5]) + b"\n")
    elif how == "tear-statement":
        data = statements.read_bytes()
        statements.write_bytes(data + data.split(b"\n")[0][:40])
    elif how == "garbage-line":
        lines = log.read_bytes().split(b"\n")
        lines.insert(2, b"this is not an event")
        log.write_bytes(b"\n".join(lines))
    elif how == "drop-statement":
        lines = statements.read_bytes().split(b"\n")
        del lines[3]
        statements.write_bytes(b"\n".join(lines))
    else:
        assert how is None


def build_bundles(work_root: Path) -> list:
    from prismpath import trail
    key = _write_key(work_root / "keys", "instance")
    other = bytes.fromhex(public_hex("other"))
    instance = bytes.fromhex(public_hex("instance"))
    work = work_root / "bundles"
    work.mkdir(parents=True)
    log = _build_log(work, trail_events(), key, True)
    good = log.receipt_bundle(3)
    swapped = json.loads(json.dumps(good))
    swapped["receipt"]["actor"] = "someone"
    moved = json.loads(json.dumps(good))
    moved["index"] = 4
    wide = json.loads(json.dumps(good))
    wide["index"] = 99
    no_path = {key_: value for key_, value in good.items() if key_ != "path"}
    cases = []
    for name, bundle, pinned in (("a_good_bundle_pinned", good, [instance]), ("a_good_bundle_unpinned", good, []),
                                 ("a_good_bundle_under_another_pinned_key", good, [other]),
                                 ("a_receipt_changed_after_it_was_signed", swapped, [instance]),
                                 ("an_index_that_is_not_the_receipts", moved, [instance]),
                                 ("an_index_the_statement_does_not_cover", wide, [instance]),
                                 ("a_bundle_with_no_inclusion_path", no_path, [instance]),
                                 ("not_a_bundle_at_all", {"hello": "world"}, [])):
        result = trail.check_bundle(bundle, pinned or None)
        cases.append({"name": name, "bundle": bundle, "pinned": [item.hex() for item in pinned],
                      "expect": {"result": result, "text": _bundle_text(work, bundle, pinned)}})
    return cases


def _bundle_text(work: Path, bundle: dict, pinned) -> str:
    """The text `prismpath trail --verify-bundle` prints, through the command and not a private helper."""
    import argparse
    import contextlib
    import io
    from prismpath import trail
    (work / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")
    pub_files = []
    for index, raw in enumerate(pinned):
        (work / f"pinned{index}.pub").write_bytes(raw)
        pub_files.append(str(work / f"pinned{index}.pub"))
    args = argparse.Namespace(pub=pub_files, verify_bundle=str(work / "bundle.json"), audit_log=None, since=None,
                              last=None, statements=None, receipt=None, bundle_out=None, anchor_dir=None, label="v1",
                              json=False)
    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        trail.trail_cmd(args)
    return captured.getvalue().rstrip("\n")


def since_cases() -> list:
    from prismpath import trail
    cases = []
    for text in ("", None, "2025-12-06", "2025-12-06T06:26:40Z", "2025-12-06T06:26", "2025-12-06T06", "2025-12-06 06:26:40",
                 "2025-12-06T06:26:40.123456", "2025-12-06T06:26:40.123",
                 "2025-12-06T06:26:40+02:00", "2025-12-06T06:26:40-05:30", "2025-12-06T06:26:40+00:00",
                 "2024-02-29", "1970-01-01", "1969-12-31T23:59:59Z", "0001-01-01", "9999-12-31T23:59:59Z",
                 "yesterday", "2025-13-01", "2025-02-30", "2023-02-29", "2025-12-06T25:00:00", "2025-12-06T06:61",
                 "2025-12-6", "25-12-06", "2025-12-06T06:26:40+25:00"):
        try:
            seconds = trail.parse_since(text)
            cases.append({"text": text, "seconds": seconds})
        except ValueError:
            cases.append({"text": text, "error": "ValueError"})
    return cases


def build():
    with tempfile.TemporaryDirectory() as raw:
        work = Path(raw)
        return json.loads(json.dumps({
            "format": "prismpath.floor-trail-corpus/1", "seeds": SEEDS, "policy": POLICY, "floor": build_floor(work),
            "trail": build_trail(work), "bundles": build_bundles(work), "since": since_cases(),
        }, sort_keys=True))


def main() -> int:
    doc = build()
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(f"wrote {OUT}  ({len(doc['floor'])} floor cases, {len(doc['trail'])} trail cases, "
          f"{len(doc['bundles'])} bundles, {len(doc['since'])} since bounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
