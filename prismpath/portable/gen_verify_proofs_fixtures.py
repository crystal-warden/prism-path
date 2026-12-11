# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze cross-language vectors for the verify side of witness cosignatures, in-toto envelopes and
OpenTimestamps proofs, so a Rust verifier gives what Python gives on what Python wrote.

    python prismpath/portable/gen_verify_proofs_fixtures.py   ->  conformance/verify_proofs.json

Every key is a fixed seed and every time is a fixed number, so Ed25519 (deterministic) writes the same bytes on
every run and regeneration is byte identical. No case touches the network. Each expected verdict is computed by
RUNNING the Python reference on the case, never written by hand:

    witness.cosignature_problem, witness.verify, witness.verify_run, witness.check_against_head and
    witness_service.report_for_run     for the cosignatures (good, wrong key, stale head, not extending, cut)
    intoto.open_statement, intoto.verify_root_statements and intoto.from_bundle     for the envelopes
    ots_proof.verify_proof              for the proofs (complete, pending, damaged)

Sections (each case is `{"name", ...inputs, "expect"}`):

    cosignature_problems   a cosignature -> its problem word or null
    chains                 statements, cosignatures, pinned witness keys -> `witness.verify`'s report
    runs                   a core run root statement, its leaves, a run name -> `witness.verify_run`'s report
    heads                  the witness's answer for a run against the record -> why not, or null
    run_reports            a run directory's texts, the pin -> `report_for_run`'s report
    open_statement         an envelope, a key, a predicate type -> the statement or the refusal
    root_statements        envelopes against a statements file -> the summary or the refusal
    bundles                a Sigstore bundle -> its envelope or the refusal
    ots                    a root file and a proof -> `ots_proof.verify_proof`'s verdict

`prismpath-hotswap-rs/tests/test_verify_proofs_cross_language.rs` replays the crate copy of this file.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath import canon  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402
from prismpath.ledgers import core_evidence, intoto, ots_proof, witness, witness_service  # noqa: E402
from prismpath.ledgers import root_statement as rs  # noqa: E402
from prismpath.onion import keys  # noqa: E402

OUT = HERE / "conformance" / "verify_proofs.json"
FORMAT_VERSION = 1
TIME_US = 1762257600000000

INSTANCE = keys.fixed_signer(bytes([1]) * 32)
OTHER_INSTANCE = keys.fixed_signer(bytes([2]) * 32)
WITNESS = keys.fixed_signer(bytes([3]) * 32)
OTHER_WITNESS = keys.fixed_signer(bytes([4]) * 32)


def leaf(index: int) -> str:
    return hashlib.sha256(b"leaf-%d" % index).hexdigest()


def flip(text: str) -> str:
    """The same hex with its last digit changed."""
    return text[:-1] + ("0" if text[-1] != "0" else "1")


def audit_chain(signer, counts, offset: int = 0) -> list:
    """Root statements of an audit log over `counts` leaves each, chained."""
    leaves = [leaf(index + offset) for index in range(max(counts))]
    statements, prev = [], ""
    for seq, count in enumerate(counts):
        statement = rs.make_statement(signer, log="audit-log", seq=seq, root=rs.merkle_root(leaves[:count]),
                                      leaves=count, prev=prev, trigger="seal", time_us=TIME_US + seq)
        statements.append(statement)
        prev = rs.statement_hash(statement)
    return statements


def audit_leaves(count: int, offset: int = 0) -> list:
    return [leaf(index + offset) for index in range(count)]


def new_witness(state_dir: Path, signer=WITNESS, signers=(INSTANCE,)) -> witness.Witness:
    state_dir.mkdir(parents=True, exist_ok=True)
    return witness.Witness(signer, [item.public_raw for item in signers], str(state_dir / f"{signer.key_id[:8]}.json"))


def resign(cosignature: dict, signer=WITNESS) -> dict:
    """A cosignature the witness key signs after its content was changed: a lie with a good signature."""
    out = dict(cosignature)
    out["sig"] = signer.sign(witness.signed_bytes(out)).hex()
    return out


def core_statement(leaves: list, time_us: int = TIME_US, signer=INSTANCE) -> dict:
    return core_evidence.make_root_statement(signer, rs.merkle_root(leaves), len(leaves), b"manifest", time_us)


def pins(*signers) -> list:
    return [signer.public_raw.hex() for signer in signers]


def pin_bytes(hexes) -> list:
    return [bytes.fromhex(item) for item in hexes]


# ------------------------------------------------------------------------------------ cosignatures

def cosignature_cases(state_dir: Path) -> list:
    chain = audit_chain(INSTANCE, [2, 4, 6])
    leaves = audit_leaves(6)
    cosigner = new_witness(state_dir)
    good = cosigner.cosign(chain[0], time_us=TIME_US + 10)
    core = core_statement(audit_leaves(5))
    core_named = new_witness(state_dir, OTHER_WITNESS).cosign(core, time_us=TIME_US + 11, run="run-a")
    del leaves
    swapped_key = dict(good, witness_public_key=OTHER_WITNESS.public_raw.hex(),
                       witness_key_id=OTHER_WITNESS.key_id)
    cases = [
        ("good, an audit log statement", good),
        ("good, a named core run", core_named),
        ("signed by another key than the one it names", swapped_key),
        ("signature changed", dict(good, sig=flip(good["sig"]))),
        ("content changed after signing", dict(good, root=flip(good["root"]))),
        ("key id is not the key's", dict(good, witness_key_id=OTHER_WITNESS.key_id)),
        ("a member missing", {key: value for key, value in good.items() if key != "time_us"}),
        ("an extra member", dict(good, extra=1)),
        ("another format", dict(good, format="prismpath-root-witness/2")),
        ("another encoding", dict(good, encoding="canon/1")),
        ("run name on a statement it cannot name", resign(dict(core_named, statement_format=rs.STATEMENT_FORMAT))),
        ("a run name that is not a file name", resign(dict(core_named, run="../up"))),
        ("a run name that is not a string", resign(dict(core_named, run=7))),
        ("a run name with a line feed after it", resign(dict(core_named, run="run-a\n"), OTHER_WITNESS)),
        ("a run name that is empty", resign(dict(core_named, run=""))),
        ("a run name of dots", resign(dict(core_named, run=".."))),
        ("signature in capitals", dict(good, sig=good["sig"].upper())),
        ("signature too short", dict(good, sig=good["sig"][:-2])),
        ("statement hash is not hex", dict(good, statement_sha256="zz" * 32)),
        ("witness key is not hex", dict(good, witness_public_key="zz" * 32)),
        ("a float in the body is no canon/2 document", dict(good, leaves=1.5)),
        ("an integer beyond canon/2", dict(good, time_us=2 ** 60)),
        ("not an object", [good]),
    ]
    out = []
    for name, cosignature in cases:
        out.append({"name": name, "cosignature": cosignature, "expect": witness.cosignature_problem(cosignature)})
    return out


def chain_cases(state_dir: Path) -> list:
    chain = audit_chain(INSTANCE, [2, 4, 6])
    forked = audit_chain(INSTANCE, [2, 4, 6], offset=100)
    leaves = audit_leaves(6)
    cosigner = new_witness(state_dir)
    first = cosigner.cosign(chain[0], time_us=TIME_US + 20)
    second = cosigner.cosign(chain[1], rs.consistency_proof(leaves[:4], 2), time_us=TIME_US + 21)
    third = cosigner.cosign(chain[2], rs.consistency_proof(leaves, 4), time_us=TIME_US + 22)
    stranger = new_witness(state_dir, OTHER_WITNESS)
    stranger_first = stranger.cosign(chain[0], time_us=TIME_US + 23)
    lie = resign(dict(third, root=flip(third["root"])))
    fork_cosigner = new_witness(state_dir / "fork", WITNESS)
    forked_first = fork_cosigner.cosign(forked[0], time_us=TIME_US + 24)
    pin = pins(WITNESS)
    cases = [
        ("every statement cosigned", chain, [first, second, third], pin),
        ("the last statement is not cosigned yet", chain, [first, second], pin),
        ("only the last statement cosigned covers the ones before", chain, [third], pin),
        ("no cosignatures", chain, [], pin),
        ("no statements", [], [first], pin),
        ("a witness the reader does not pin", chain, [first, second, third], pins(OTHER_WITNESS)),
        ("one pinned and one not", chain, [stranger_first, first, second, third], pin),
        ("two witnesses, both pinned", chain, [stranger_first, first, second, third], pins(WITNESS, OTHER_WITNESS)),
        ("a cosignature of a statement this log does not hold", chain, [forked_first, first, second, third], pin),
        ("a cosignature that contradicts its statement", chain, [first, second, lie], pin),
        ("a cosignature with a bad signature", chain, [first, second, dict(third, sig=flip(third["sig"]))], pin),
        ("an unpinned witness's bad cosignature still counts as a finding", chain,
         [first, second, third, dict(stranger_first, sig=flip(stranger_first["sig"]))], pin),
        ("a core run statement under no run name", [core_statement(leaves)], [], pin),
    ]
    out = []
    for name, statements, cosignatures, pinned in cases:
        out.append({"name": name, "statements": statements, "cosignatures": cosignatures, "pinned": pinned,
                    "expect": witness.verify(statements, cosignatures, pin_bytes(pinned))})
    return out


def run_fixture(state_dir: Path):
    """A run of nine receipts that a witness cosigned at three, at six and now at nine, with its cosignatures."""
    leaves = audit_leaves(9)
    statements = {count: core_statement(leaves[:count], TIME_US + count) for count in (3, 6, 9)}
    cosigner = new_witness(state_dir)
    cosignatures = {3: cosigner.cosign(statements[3], time_us=TIME_US + 30, run="run-a")}
    cosignatures[6] = cosigner.cosign(statements[6], rs.consistency_proof(leaves[:6], 3), time_us=TIME_US + 31,
                                      run="run-a")
    cosignatures[9] = cosigner.cosign(statements[9], rs.consistency_proof(leaves, 6), time_us=TIME_US + 32,
                                      run="run-a")
    return leaves, statements, cosignatures


def run_cases(state_dir: Path) -> list:
    leaves, statements, cosignatures = run_fixture(state_dir)
    current = statements[9]
    pin = pins(WITNESS)
    other_leaves = audit_leaves(9, offset=50)
    other_history = new_witness(state_dir / "other", WITNESS).cosign(
        core_statement(other_leaves[:6], TIME_US + 40), time_us=TIME_US + 41, run="run-a")
    unnamed = new_witness(state_dir / "unnamed", WITNESS).cosign(current, time_us=TIME_US + 42)
    stranger = new_witness(state_dir / "stranger", OTHER_WITNESS).cosign(current, time_us=TIME_US + 43, run="run-a")
    elsewhere = new_witness(state_dir / "elsewhere", WITNESS).cosign(current, time_us=TIME_US + 44, run="run-b")
    lie = resign(dict(cosignatures[9], root=flip(cosignatures[9]["root"])))
    longer = new_witness(state_dir / "longer", WITNESS).cosign(
        core_statement(audit_leaves(12), TIME_US + 45), time_us=TIME_US + 46, run="run-a")
    cases = [
        ("witnessed: the cosignature names this statement", current, leaves, "run-a", [cosignatures[9]], pin),
        ("witnessed with earlier heads that are prefixes", current, leaves, "run-a",
         [cosignatures[3], cosignatures[6], cosignatures[9]], pin),
        ("an earlier head only: not yet witnessed", current, leaves, "run-a", [cosignatures[3], cosignatures[6]], pin),
        ("no cosignatures", current, leaves, "run-a", [], pin),
        ("stale head: a root this record does not begin with", current, leaves, "run-a", [other_history], pin),
        ("a head longer than the record", current, leaves, "run-a", [longer], pin),
        ("another run's name", current, leaves, "run-a", [elsewhere], pin),
        ("a cosignature under no run name never witnesses", current, leaves, "run-a", [unnamed], pin),
        ("a witness the reader does not pin", current, leaves, "run-a", [stranger], pin),
        ("a cosignature that contradicts the statement", current, leaves, "run-a", [lie], pin),
        ("a cosignature that does not verify", current, leaves, "run-a",
         [dict(cosignatures[9], sig=flip(cosignatures[9]["sig"]))], pin),
        ("a statement that is not a root statement", {"format": "x"}, leaves, "run-a", [cosignatures[9]], pin),
        ("an audit log statement named by a run", audit_chain(INSTANCE, [2])[0], leaves, "run-a", [], pin),
    ]
    out = []
    for name, statement, held, run, given, pinned in cases:
        out.append({"name": name, "statement": statement, "leaves": held, "run": run, "cosignatures": given,
                    "pinned": pinned, "expect": witness.verify_run(statement, held, run, given, pin_bytes(pinned))})
    return out


def head_cases(state_dir: Path) -> list:
    leaves, statements, cosignatures = run_fixture(state_dir)
    current = statements[9]
    pin = WITNESS.public_raw.hex()
    sealed_again = core_statement(leaves, TIME_US + 99)
    rewritten = audit_leaves(9, offset=70)
    stranger = new_witness(state_dir / "stranger", OTHER_WITNESS).cosign(current, time_us=TIME_US + 50, run="run-a")
    elsewhere = new_witness(state_dir / "elsewhere", WITNESS).cosign(current, time_us=TIME_US + 51, run="run-b")
    other_signer = resign(dict(cosignatures[9], signer_key_id=OTHER_INSTANCE.key_id))
    cases = [
        ("the record holds the root the witness cosigned", cosignatures[9], current, leaves, "run-a", pin),
        ("the record extends an earlier head", cosignatures[6], current, leaves, "run-a", pin),
        ("the witness holds none", None, current, leaves, "run-a", pin),
        ("an answer under another witness key", stranger, current, leaves, "run-a", pin),
        ("an answer that does not verify", dict(cosignatures[9], sig=flip(cosignatures[9]["sig"])), current, leaves,
         "run-a", pin),
        ("an answer for another run", elsewhere, current, leaves, "run-a", pin),
        ("an answer for another signer", other_signer, current, leaves, "run-a", pin),
        ("receipts cut after the witness saw them", cosignatures[9], current, leaves[:7], "run-a", pin),
        ("receipts rewritten after the witness saw them", cosignatures[6], current, rewritten, "run-a", pin),
        ("sealed again over the same receipts", cosignatures[9], sealed_again, leaves, "run-a", pin),
        ("nothing held and an empty record", cosignatures[3], current, [], "run-a", pin),
    ]
    out = []
    for name, cosignature, statement, held, run, pinned in cases:
        out.append({"name": name, "cosignature": cosignature, "statement": statement, "leaves": held, "run": run,
                    "pinned": pinned,
                    "expect": witness.check_against_head(cosignature, statement, held, run, bytes.fromhex(pinned))})
    return out


def run_report_cases(state_dir: Path) -> list:
    leaves, statements, cosignatures = run_fixture(state_dir)
    receipts = [("receipt %d" % index).encode() for index in range(9)]
    receipt_leaves = [hashlib.sha256(line).hexdigest() for line in receipts]
    receipts_text = b"".join(line + b"\n" for line in receipts).decode()
    manifest = b"manifest"
    cosigner = new_witness(state_dir / "reports")
    run_statements = {count: core_evidence.make_root_statement(INSTANCE, rs.merkle_root(receipt_leaves[:count]), count,
                                                               manifest, TIME_US + count) for count in (3, 6, 9)}
    held = {3: cosigner.cosign(run_statements[3], time_us=TIME_US + 60, run="run-a")}
    held[6] = cosigner.cosign(run_statements[6], rs.consistency_proof(receipt_leaves[:6], 3), time_us=TIME_US + 61,
                              run="run-a")
    held[9] = cosigner.cosign(run_statements[9], rs.consistency_proof(receipt_leaves, 6), time_us=TIME_US + 62,
                              run="run-a")
    current = run_statements[9]
    digest = witness.subject_of(current)[1]
    roots_text = canon2.dumps(current).decode() + "\n"

    def lines(*cosignatures) -> str:
        return "".join(canon.canon2_bytes(item).decode() + "\n" for item in cosignatures)

    attempt = {"format": witness_service.ATTEMPT_FORMAT, "run": "run-a", "statement_sha256": digest,
               "cause": "the witness did not answer"}
    pin = WITNESS.public_raw.hex()
    base = {"roots_text": roots_text, "receipts_text": receipts_text, "run": "run-a", "pin": pin,
            "witness_named": False, "attempt": None, "witness_text": None}
    cases = [
        ("witnessed", dict(base, witness_text=lines(held[3], held[6], held[9]))),
        ("witnessed with the latest only", dict(base, witness_text=lines(held[9]))),
        ("not pinned, nothing named", dict(base, pin=None)),
        ("a witness named and no key pinned", dict(base, pin=None, witness_named=True)),
        ("a pinned key that is not 32 bytes", dict(base, pin="abcd", witness_text=lines(held[9]))),
        ("a pinned key that is another witness", dict(base, pin=OTHER_WITNESS.public_raw.hex(),
                                                      witness_text=lines(held[9]))),
        ("no witness file and no attempt", dict(base)),
        ("no witness file, the seal recorded why", dict(base, attempt=attempt)),
        ("an attempt for another statement", dict(base, attempt=dict(attempt, statement_sha256="0" * 64))),
        ("an attempt in another format", dict(base, attempt=dict(attempt, format="x"))),
        ("a witness file with no cosignature of this root", dict(base, witness_text=lines(held[3], held[6]))),
        ("a witness file, the seal recorded why", dict(base, witness_text=lines(held[3]), attempt=attempt)),
        ("a witness file with an attempt that gives no cause",
         dict(base, witness_text=lines(held[3]), attempt={key: value for key, value in attempt.items()
                                                          if key != "cause"})),
        ("a cosignature that contradicts the record",
         dict(base, witness_text=lines(resign(dict(held[9], root=flip(held[9]["root"])))))),
        ("a cosignature of another run", dict(base, witness_text=lines(
            new_witness(state_dir / "reports-b").cosign(current, time_us=TIME_US + 63, run="run-b")))),
        ("a line in the witness file that is not a cosignature", dict(base, witness_text=lines(held[9]) + "nope\n")),
        ("a witness file that is empty", dict(base, witness_text="")),
        ("a witness file with a blank line", dict(base, witness_text=lines(held[9]) + "\n")),
        ("a witness file with a carriage return", dict(base, witness_text=lines(held[9]).replace("\n", "\r\n"))),
        ("a witness file whose last line has no line feed", dict(base, witness_text=lines(held[9]).rstrip("\n"))),
    ]
    out = []
    for name, case in cases:
        out.append({"name": name, **case, "expect": python_report(case)})
    return out


def python_report(case: dict) -> dict:
    with tempfile.TemporaryDirectory(prefix="cw_verify_proofs_") as scratch:
        run_dir = Path(scratch) / "run"
        keys_dir = Path(scratch) / "keys"
        run_dir.mkdir()
        keys_dir.mkdir()
        (run_dir / "receipts.roots.jsonl").write_bytes(case["roots_text"].encode())
        (run_dir / "receipts.jsonl").write_bytes(case["receipts_text"].encode())
        if case["witness_text"] is not None:
            (run_dir / "receipts.roots.witness.jsonl").write_bytes(case["witness_text"].encode())
        if case["attempt"] is not None:
            (run_dir / witness_service.ATTEMPT).write_text(json.dumps(case["attempt"]))
        if case["witness_named"]:
            (keys_dir / witness_service.URL).write_text("http://witness.invalid")
        pin = None if case["pin"] is None else bytes.fromhex(case["pin"])
        return witness_service.report_for_run(run_dir, case["run"], keys_dir, pin)


# ------------------------------------------------------------------------------------ in-toto

def refusal_or(call):
    try:
        return {"ok": call()}
    except core_evidence.Bad as refusal:
        return {"refusal": str(refusal)}


def envelope_of(statement: dict, signer=INSTANCE) -> dict:
    return intoto.sign_statement(statement, signer)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def unchecked_envelope(statement: dict, signer=INSTANCE) -> dict:
    """An envelope of a statement `sign_statement` would refuse, signed all the same."""
    payload = canon2.dumps(statement)
    return {"payloadType": intoto.PAYLOAD_TYPE, "payload": b64(payload),
            "signatures": [{"keyid": signer.key_id, "sig": b64(signer.sign(intoto.pae(intoto.PAYLOAD_TYPE, payload)))}]}


def open_cases() -> list:
    statements = audit_chain(INSTANCE, [2, 4])
    base = {"_type": intoto.STATEMENT_TYPE, "predicateType": intoto.ROOT_STATEMENT_PREDICATE_TYPE,
            "subject": [{"name": "audit-log/0", "digest": {"sha256": rs.statement_hash(statements[0])}}],
            "predicate": statements[0]}
    good = envelope_of(base)
    payload = canon2.dumps(base)
    message = intoto.pae(intoto.PAYLOAD_TYPE, payload)
    spaced = json.dumps(base, sort_keys=True).encode()
    spaced_envelope = {"payloadType": intoto.PAYLOAD_TYPE, "payload": b64(spaced),
                       "signatures": [{"keyid": INSTANCE.key_id,
                                       "sig": b64(INSTANCE.sign(intoto.pae(intoto.PAYLOAD_TYPE, spaced)))}]}
    other_signature = envelope_of(base, OTHER_INSTANCE)["signatures"][0]
    tampered_base = dict(base, subject=[{"name": "audit-log/9", "digest": base["subject"][0]["digest"]}])
    tampered = dict(good, payload=b64(canon2.dumps(tampered_base)))
    # the same bytes spelled with non zero bits past the last byte: base64 a reader of the bytes accepts
    last = good["payload"].rstrip("=")
    padding = good["payload"][len(last):]
    lax = dict(good, payload=last[:-1] + ("B" if last[-1] != "B" else "C") + padding)

    def cases_for(name, envelope, public=INSTANCE.public_raw.hex(), predicate=intoto.ROOT_STATEMENT_PREDICATE_TYPE):
        return {"name": name, "envelope": envelope, "public_key": public, "predicate_type": predicate,
                "expect": refusal_or(lambda: intoto.open_statement(envelope, bytes.fromhex(public), predicate))}

    return [
        cases_for("good", good),
        cases_for("signed by another key than the one given", good, OTHER_INSTANCE.public_raw.hex()),
        cases_for("payload changed after signing", tampered),
        cases_for("signature changed", dict(good, signatures=[dict(good["signatures"][0],
                                                                  sig=b64(bytes(64)))])),
        cases_for("the second entry is the one that verifies",
                  dict(good, signatures=[other_signature, good["signatures"][0]])),
        cases_for("an entry that is not an object is skipped",
                  dict(good, signatures=["x", good["signatures"][0]])),
        cases_for("an entry whose signature is not base64 is skipped",
                  dict(good, signatures=[{"keyid": "x", "sig": "!!"}, good["signatures"][0]])),
        cases_for("no signatures", dict(good, signatures=[])),
        cases_for("signatures that are not a list", dict(good, signatures={})),
        cases_for("an extra member", dict(good, extra=1)),
        cases_for("a member missing", {key: value for key, value in good.items() if key != "payload"}),
        cases_for("not an object", [good]),
        cases_for("another payload type", dict(good, payloadType="text/plain")),
        cases_for("payload not a string", dict(good, payload=3)),
        cases_for("payload empty", dict(good, payload="")),
        cases_for("payload not base64", dict(good, payload="not base64!")),
        cases_for("payload without its padding", dict(good, payload=last)),
        cases_for("payload with a line feed inside", dict(good, payload=good["payload"][:8] + "\n" + good["payload"][8:])),
        cases_for("payload with padding before its end", dict(good, payload="QQ==" + good["payload"])),
        cases_for("payload in the URL alphabet", dict(good, payload=good["payload"].replace("+", "-").replace("/", "_") + "-")),
        cases_for("payload base64 in a spelling that is not canonical", lax),
        cases_for("payload not in canon/2 spelling", spaced_envelope),
        cases_for("payload not canon/2 at all", {"payloadType": intoto.PAYLOAD_TYPE, "payload": b64(b"{1.5}"),
                                                 "signatures": [{"keyid": INSTANCE.key_id, "sig": b64(
                                                     INSTANCE.sign(intoto.pae(intoto.PAYLOAD_TYPE, b"{1.5}")))}]}),
        cases_for("another predicate type asked for", good, predicate=intoto.PREDICATE_TYPE),
        cases_for("a key of 31 bytes", good, INSTANCE.public_raw.hex()[:-2]),
        cases_for("no key at all", good, ""),
        cases_for("a statement with other members", envelope_of(dict(base, extra=1))),
        cases_for("a statement of another type", unchecked_envelope(dict(base, _type="https://in-toto.io/Statement/v0.1"))),
        {"name": "the signed bytes are the PAE", "envelope": good, "public_key": INSTANCE.public_raw.hex(),
         "predicate_type": intoto.ROOT_STATEMENT_PREDICATE_TYPE, "pae_hex": message.hex(),
         "expect": refusal_or(lambda: intoto.open_statement(good, INSTANCE.public_raw,
                                                            intoto.ROOT_STATEMENT_PREDICATE_TYPE))},
    ]


def root_statement_cases(state_dir: Path) -> list:
    statements = audit_chain(INSTANCE, [2, 4, 6])
    text = "".join(canon.canon2_bytes(statement).decode() + "\n" for statement in statements)
    path = state_dir / "roots.jsonl"
    path.write_text(text)
    envelopes = intoto.export_root_statements(path, INSTANCE)
    elsewhere = audit_chain(INSTANCE, [2, 4, 6], offset=40)
    elsewhere_path = state_dir / "elsewhere.jsonl"
    elsewhere_path.write_text("".join(canon.canon2_bytes(item).decode() + "\n" for item in elsewhere))
    foreign = intoto.export_root_statements(elsewhere_path, INSTANCE)
    stranger_envelopes = [envelope_of(intoto.open_statement(envelope, INSTANCE.public_raw,
                                                            intoto.ROOT_STATEMENT_PREDICATE_TYPE), OTHER_INSTANCE)
                          for envelope in envelopes]
    torn = text + text.splitlines()[0][:40]

    def wrapped(statement, subject=None, signer=INSTANCE):
        """An envelope of `statement` as `export_root_statements` makes one, with the subject changed if asked."""
        named = [{"name": f"{statement['log']}/{statement['seq']}", "digest": {"sha256": rs.statement_hash(statement)}}]
        return envelope_of({"_type": intoto.STATEMENT_TYPE, "subject": subject or named,
                            "predicateType": intoto.ROOT_STATEMENT_PREDICATE_TYPE, "predicate": statement}, signer)

    mangled = dict(statements[1], sig=flip(statements[1]["sig"]))
    mangled_text = text.replace(statements[1]["sig"], mangled["sig"])
    other_subject = [{"name": "audit-log/9", "digest": {"sha256": rs.statement_hash(statements[1])}}]
    other_digest = [{"name": "audit-log/1", "digest": {"sha256": rs.statement_hash(statements[0])}}]
    two_subjects = other_subject + other_digest
    cases = [
        ("every envelope matches", text, envelopes, []),
        ("pinned to the signing key", text, envelopes, pins(INSTANCE)),
        ("pinned to another key", text, envelopes, pins(OTHER_INSTANCE)),
        ("one envelope short", text, envelopes[:2], []),
        ("no envelopes", text, [], []),
        ("envelopes out of order", text, [envelopes[1], envelopes[0], envelopes[2]], []),
        ("an envelope of another log's statement", text, [envelopes[0], envelopes[1], foreign[2]], []),
        ("envelopes signed by another key", text, stranger_envelopes, []),
        ("an envelope with a signature changed", text,
         [envelopes[0], dict(envelopes[1], signatures=[{"keyid": INSTANCE.key_id, "sig": b64(bytes(64))}]),
          envelopes[2]], []),
        ("a statements file with a torn last line", torn, envelopes, []),
        ("a statements file that is empty", "", envelopes, []),
        ("a statement whose signature changed", text.replace(statements[1]["sig"], flip(statements[1]["sig"])),
         envelopes, []),
        ("an envelope that wraps the statement whose signature changed", mangled_text,
         [envelopes[0], wrapped(mangled), envelopes[2]], []),
        ("an envelope whose subject names another statement", text,
         [envelopes[0], wrapped(statements[1], other_subject), envelopes[2]], []),
        ("an envelope whose subject holds another hash", text,
         [envelopes[0], wrapped(statements[1], other_digest), envelopes[2]], []),
        ("an envelope with two subjects", text, [envelopes[0], wrapped(statements[1], two_subjects), envelopes[2]], []),
        ("an envelope signed by another key over the right statement", text,
         [envelopes[0], wrapped(statements[1], signer=OTHER_INSTANCE), envelopes[2]], []),
    ]
    out = []
    for name, statements_text, given, pinned in cases:
        path.write_text(statements_text)
        out.append({"name": name, "statements_text": statements_text, "envelopes": given, "pinned": pinned,
                    "expect": refusal_or(lambda: intoto.verify_root_statements(
                        given, path, pin_bytes(pinned) if pinned else None))})
    return out


def bundle_cases() -> list:
    base = {"_type": intoto.STATEMENT_TYPE, "predicateType": intoto.PREDICATE_TYPE, "subject": [], "predicate": {}}
    envelope = envelope_of(base)
    bundle = intoto.to_bundle(envelope)
    second = dict(bundle["dsseEnvelope"], signatures=bundle["dsseEnvelope"]["signatures"] * 2)
    cases = [
        ("good", bundle),
        ("transparency log entries", dict(bundle, verificationMaterial={
            "publicKey": {"hint": INSTANCE.key_id}, "tlogEntries": [{}]})),
        ("no entries member", dict(bundle, verificationMaterial={"publicKey": {"hint": INSTANCE.key_id}})),
        ("a hint that is not the key id", dict(bundle, verificationMaterial={
            "publicKey": {"hint": OTHER_INSTANCE.key_id}, "tlogEntries": []})),
        ("a certificate", dict(bundle, verificationMaterial={"certificate": {}, "tlogEntries": []})),
        ("another media type", dict(bundle, mediaType="application/json")),
        ("an extra member", dict(bundle, extra=1)),
        ("two signatures", dict(bundle, dsseEnvelope=second)),
        ("a member of the envelope missing", dict(bundle, dsseEnvelope={
            key: value for key, value in bundle["dsseEnvelope"].items() if key != "payloadType"})),
        ("not an object", "bundle"),
    ]
    return [{"name": name, "bundle": item, "expect": refusal_or(lambda: intoto.from_bundle(item))}
            for name, item in cases]


# ------------------------------------------------------------------------------------ OpenTimestamps

def varuint(value: int) -> bytes:
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        out.append(low | (0x80 if value else 0))
        if not value:
            return bytes(out)


def varbytes(raw: bytes) -> bytes:
    return varuint(len(raw)) + raw


def bitcoin(height: int) -> bytes:
    return b"\x00" + ots_proof.BITCOIN_TAG + varbytes(varuint(height))


def pending(uri: str) -> bytes:
    return b"\x00" + ots_proof.PENDING_TAG + varbytes(varbytes(uri.encode()))


def fork(*branches: bytes) -> bytes:
    """Sibling branches of one timestamp: every one but the last is introduced by 0xff."""
    return b"".join(b"\xff" + branch for branch in branches[:-1]) + branches[-1]


def proof_of(digest: bytes, tree: bytes, magic: bytes = ots_proof.MAGIC, version: int = 1,
             operation: int = ots_proof.OP_SHA256) -> bytes:
    return magic + varuint(version) + bytes([operation]) + digest + tree


def ots_cases() -> list:
    root_file = (rs.merkle_root(audit_leaves(5)) + "\n").encode()
    digest = hashlib.sha256(root_file).digest()
    nonce = bytes(range(16))
    calendar_a, calendar_b = "https://a.pool.opentimestamps.org", "https://b.pool.opentimestamps.org"
    pending_tree = bytes([ots_proof.OP_APPEND]) + varbytes(nonce) + bytes([ots_proof.OP_SHA256]) + pending(calendar_a)
    complete_tree = (bytes([ots_proof.OP_APPEND]) + varbytes(nonce) + bytes([ots_proof.OP_SHA256])
                     + fork(pending(calendar_a), bytes([ots_proof.OP_PREPEND]) + varbytes(b"\x01\x02")
                            + bytes([ots_proof.OP_SHA256]) + fork(bitcoin(858123), pending(calendar_b))))
    hexlified = bytes([ots_proof.OP_HEXLIFY]) + bytes([ots_proof.OP_SHA256]) + bitcoin(1)
    unknown_tag = bytes(range(8))
    unknown = b"\x00" + unknown_tag + varbytes(b"\x01\x02")
    deep = (bytes([ots_proof.OP_SHA256]) * 300) + bitcoin(1)
    long_operand = bytes([ots_proof.OP_APPEND]) + varbytes(bytes(5000)) + bitcoin(1)
    growing = (bytes([ots_proof.OP_HEXLIFY]) * 8) + bitcoin(1)

    def case(name, proof, file_bytes=root_file):
        return {"name": name, "file_text": file_bytes.decode(), "proof_hex": proof.hex(),
                "expect": ots_proof.verify_proof(proof, file_bytes)}

    good = proof_of(digest, complete_tree)
    return [
        case("complete: a Bitcoin attestation beside two calendars", good),
        case("pending: one calendar", proof_of(digest, pending_tree)),
        case("complete: through hexlify", proof_of(digest, hexlified)),
        case("the shortest complete proof", proof_of(digest, bitcoin(1))),
        case("an attestation of a kind this reader does not know, and a calendar",
             proof_of(digest, fork(unknown, pending(calendar_a)))),
        case("only an attestation of an unknown kind", proof_of(digest, unknown)),
        case("for another file", good, b"another root\n"),
        case("the wrong magic", proof_of(digest, bitcoin(1), magic=ots_proof.MAGIC[:-1] + b"\x00")),
        case("another version", proof_of(digest, bitcoin(1), version=2)),
        case("a file hash operation that is sha1", proof_of(digest[:20], bitcoin(1), operation=0x02)),
        case("an empty file", b""),
        case("the magic alone", ots_proof.MAGIC),
        case("truncated in the digest", good[:len(ots_proof.MAGIC) + 20]),
        case("truncated in the tree", good[:-3]),
        case("truncated inside an attestation payload", proof_of(digest, b"\x00" + ots_proof.BITCOIN_TAG + b"\x09")),
        case("a byte after the last attestation", good + b"\x00"),
        case("an operation this reader does not take", proof_of(digest, bytes([0x03]) + bitcoin(1))),
        case("sha1 inside the tree", proof_of(digest, bytes([0x02]) + bitcoin(1))),
        case("an empty append operand", proof_of(digest, bytes([ots_proof.OP_APPEND]) + varbytes(b"") + bitcoin(1))),
        case("an operand past the limit", proof_of(digest, long_operand)),
        case("a result past the limit", proof_of(digest, growing)),
        case("nesting past the limit", proof_of(digest, deep)),
        case("a variable length integer that never ends", proof_of(digest, b"\x00" + ots_proof.BITCOIN_TAG
                                                                   + varbytes(b"\xff" * 10))),
        case("a Bitcoin payload with bytes after the height",
             proof_of(digest, b"\x00" + ots_proof.BITCOIN_TAG + varbytes(varuint(5) + b"\x00"))),
        case("a calendar address with a character outside the set",
             proof_of(digest, pending("http://a b"))),
        case("a calendar address that is empty", proof_of(digest, pending(""))),
        case("a calendar address past the limit", proof_of(digest, pending("a" * 1001))),
        case("a continuation byte and then the end", proof_of(digest, b"\xff")),
        case("two continuation bytes in a row", proof_of(digest, b"\xff\xff" + bitcoin(1))),
        case("a payload past the limit", proof_of(digest, b"\x00" + ots_proof.BITCOIN_TAG + varbytes(bytes(8193)))),
    ]


# ------------------------------------------------------------------------------------ the file

def build() -> dict:
    with tempfile.TemporaryDirectory(prefix="cw_verify_proofs_gen_") as scratch:
        state_dir = Path(scratch)
        doc = {
            "format_version": FORMAT_VERSION,
            "note": ("Verify side vectors for witness cosignatures, in-toto DSSE envelopes and OpenTimestamps proofs. "
                     "Every key is a fixed seed and every time a fixed number. Each expect is what the Python "
                     "reference returned for the case. A verifier must give the same verdict, reason and "
                     "findings. Generated by gen_verify_proofs_fixtures.py."),
            "keys": {"instance": INSTANCE.public_raw.hex(), "other_instance": OTHER_INSTANCE.public_raw.hex(),
                     "witness": WITNESS.public_raw.hex(), "other_witness": OTHER_WITNESS.public_raw.hex()},
            "cosignature_problems": cosignature_cases(state_dir / "problems"),
            "chains": chain_cases(state_dir / "chains"),
            "runs": run_cases(state_dir / "runs"),
            "heads": head_cases(state_dir / "heads"),
            "run_reports": run_report_cases(state_dir / "reports"),
            "open_statement": open_cases(),
            "root_statements": root_statement_cases(state_dir),
            "bundles": bundle_cases(),
            "ots": ots_cases(),
        }
    return doc


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=True) + "\n"


def main() -> int:
    OUT.write_text(render())
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
