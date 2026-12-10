# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the policy distribution corpus (spec-policy-distribution.md, I1): each conformance case of
section 20 that the verifier decides, as bytes in and a result out, so Python, Rust and the C core replay
the same file.

    python prismpath/portable/gen_distribution_corpus.py   ->  conformance/distribution.json

Every key comes from a fixed 32 byte test seed, so the Ed25519 signatures, the envelope ids and the file
are the same on every run. Each case is `{case, name, runs_on, trust, pep, now, sealed, body, expect}`,
bytes in lower case hex. `runs_on` is the case's row of section 20, and `pep.kind` the target kind it runs
on (I1). The C core has only `mesh` and `cfs`, so a case on `host` is replayed by Python and Rust. `trust`
is the trust store document, or null for a store that cannot be read. `expect` is what the Python verifier
decides, and the generator also asserts that it is the cause the spec gives, so the file never freezes a
wrong verdict. `release_ids` holds the release id vectors of E10.

`widening` holds the widening rule's cases (V12, W2 to W4, W6) for a PEP that cannot decide: `{case, name,
runs_on, kind, active_policy, active_table, table, sealed, statement, expect}`. `sealed` is the release envelope
whose `widens` and `replaces` are read, `table` its body and `active_table` the active one, which the PEP compares
byte for byte (W2), `active_policy` the PEP's active policy hash or null, `statement` the body of the
`trust.widening` envelope staged for the same release or null, and `expect` the cause, null when it may stage.

`commits` holds the commit cases of C2 and E10 for the PEP machine: `{case, name, runs_on, kind, now, anchor, steps,
expect}`. A PEP of `kind` provisioned with `anchor`, the hex of an anchor that trusts A on the corpus stream, names the
controller key C and has an install part of the two install keys N1 and N2 at threshold 2, runs each step,
`{op: "stage", sealed, body}` or `{op: "commit", seq, policy_sha256}`, at `now`, and `expect` is `{cause, active_seq}`,
the cause of the last state record and the seq of the release active after it, 0 for none. The first step stages a
ceiling that lists every table the entry stages, since a PEP takes no release until it holds its bounds and a table
kind built with no layout needs only a ceiling (IS3).

`frames` holds the frame binding's cases (B6, B7, B9, B10) for a PEP that assembles a transfer from frames:
`{case, name, runs_on, trust, pep, now, limit, ordered, steps, expect}`, where each step is `{at, frame}`, the
receiver's monotonic time in milliseconds and one frame's bytes, and `expect` lists each event the receiver
reports, `{step, event, transfer}` with the cause of a drop and the hashes of what was assembled. The sealed
envelope is admitted through V8 by the verifier under `trust`, `pep` and `now`.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from dataclasses import replace
from typing import Dict, List, Optional

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath import canon  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import frames as framing  # noqa: E402
from prismpath.distribution import kinds as dist_kinds  # noqa: E402
from prismpath.distribution import widening as widening_rule  # noqa: E402
from prismpath.distribution import verify as verifier  # noqa: E402
from prismpath.distribution.trust import TrustStore  # noqa: E402
from prismpath.hotswap import policy_pack as pp  # noqa: E402
from prismpath.kernel import canon2, ppt_compile  # noqa: E402
from prismpath.onion import keys as onion_keys  # noqa: E402
from prismpath import kinds_builtin  # noqa: E402

kinds_builtin.load()                               # the corpus verifies envelopes of every built in kind

OUT = HERE / "conformance" / "distribution.json"
SPEC = REPO / "docs" / "design" / "spec-policy-distribution.md"
_ROW = re.compile(r"^\| (\d+) \| (.+) \| (.+) \| (.+) \| ([PRC](?: [PRC])*) \|$")

STREAM = "host/demo"
NOT_BEFORE = 1_800_000_000
EXPIRES = NOT_BEFORE + 30 * 86400
NOW = NOT_BEFORE + 3600
QUALIFICATION = {"caps": dict(pp.DEFAULT_CAPS), "envelope_id": "dist-demo", "fields": {"x": "int"}}


def spec_cases(path: Path = SPEC) -> Dict[int, dict]:
    """Section 20 of the spec as {case: {case, expect, rules, runs_on}}, read from its table."""
    cases = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _ROW.match(line)
        if match:
            number = int(match.group(1))
            cases[number] = {"case": number, "text": match.group(2), "expect": match.group(3),
                             "rules": match.group(4), "runs_on": match.group(5).split()}
    return cases


def test_key(name: str):
    """The Ed25519 test key whose seed is the SHA-256 of `prismpath.dist test key <name>`."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"prismpath.dist test key {name}".encode()).digest())


def public_raw(private) -> bytes:
    return onion_keys.public_raw_of(private)


def image() -> bytes:
    return ppt_compile.compile_predicate("when x >= 5").serialize()


def image_meta(body: bytes) -> dict:
    header = pp.read_ppt_header(body)
    counts = {key: header[key] for key in ("atoms", "nodes", "edges", "prog_words", "max_steps", "max_stack")}
    return {"counts": counts, "fields": {"x": "int"}, "qualification": QUALIFICATION["envelope_id"],
            "wcet_cycles": pp.wcet_cycles(body)}


def release_of(body: bytes) -> str:
    return env.release_id([("policy.ppt", canon.sha256_hex(body))])


def envelope_doc(body: bytes, **changes) -> dict:
    """The envelope document of a `policy.ppt` release of `body`, with `changes` applied."""
    doc = {"artifact": "policy.ppt", "body_sha256": canon.sha256_hex(body), "body_size": len(body),
           canon.ENCODING_KEY: canon.CANON2, "expires": EXPIRES, "format": env.FORMAT, "meta": image_meta(body),
           "not_before": NOT_BEFORE, "policy_sha256": canon.sha256_hex(body), "release": release_of(body), "replaces": "", "seq": 1,
           "stream": STREAM, "targets": ["host"], "widens": False}
    doc.update(changes)
    return doc


def trust_store(**members) -> TrustStore:
    """A, B, R and Q in the authority role, R revoked and Q retired, and X in a role this version does not
    know (K4). U is held by no store."""
    keys = [public_raw(test_key(name)) for name in ("A", "B", "R", "Q")]
    ids = {name: env.key_id(public_raw(test_key(name))) for name in ("R", "Q")}
    store = TrustStore.with_keys(keys, revoked_keys=frozenset({ids["R"]}), retired=frozenset({ids["Q"]}), **members)
    other = TrustStore.with_keys([public_raw(test_key("X"))], role="timestamp")
    return replace(store, keys={**store.keys, **other.keys})


def pep_document(pep: verifier.PepView) -> dict:
    staged = pep.staged
    return {"kind": pep.kind, "stream": pep.stream, "floor": {"seq": pep.floor.seq, "ids": sorted(pep.floor.ids)},
            "active": pep.active, "qualification": pep.qualification, "body_bound": pep.body_bound,
            "has_clock": pep.has_clock,
            "staged": None if staged is None else {"stream": staged.stream, "seq": staged.seq,
                                                    "policy_sha256": staged.policy_sha256, "release": staged.release,
                                                    "replaces": staged.replaces, "widens": staged.widens}}


def pep_from_document(doc: dict) -> verifier.PepView:
    staged = doc["staged"]
    return verifier.PepView(kind=doc["kind"], stream=doc["stream"],
                            floor=verifier.Floor(doc["floor"]["seq"], frozenset(doc["floor"]["ids"])),
                            active=doc["active"], qualification=doc["qualification"], body_bound=doc["body_bound"],
                            has_clock=doc["has_clock"],
                            staged=None if staged is None else verifier.Staged(**staged))


def trust_from_document(doc: Optional[dict]) -> TrustStore:
    return TrustStore(readable=False) if doc is None else TrustStore.from_bytes(canon.canon2_bytes(doc))


def replay(case: dict) -> dict:
    """The verdict of the Python verifier on one corpus case, in the corpus's `expect` form."""
    verdict = verifier.verify(bytes.fromhex(case["sealed"]), bytes.fromhex(case["body"]),
                              trust=trust_from_document(case["trust"]), pep=pep_from_document(case["pep"]),
                              now=case["now"])
    return {"cause": verdict.cause, "unchanged": verdict.unchanged, "time_floor": verdict.time_floor,
            "envelope_id": verdict.envelope.envelope_id if verdict.envelope is not None else None}


def replay_frames(entry: dict) -> List[dict]:
    """The events a Python receiver reports for one frame case, in its `expect` form."""
    view, trust = pep_from_document(entry["pep"]), trust_from_document(entry["trust"])
    at = {"now": 0}
    assembler = framing.Assembler(
        framing.admit_through_v8(lambda sealed: verifier.verify_envelope(sealed, trust=trust, pep=view, now=entry["now"])),
        clock=lambda: at["now"] / 1000.0, ordered=entry["ordered"], limit=entry["limit"],
        artifact_bound=min(view.body_bound, verifier.kinds.TARGETS[view.kind].body_bound))
    events = []
    for index, step in enumerate(entry["steps"]):
        at["now"] = step["at"]
        event = assembler.receive(bytes.fromhex(step["frame"]))
        if isinstance(event, framing.Assembled):
            events.append({"step": index, "event": "assembled", "transfer": event.transfer,
                           "sealed_sha256": canon.sha256_hex(event.sealed), "body_sha256": canon.sha256_hex(event.body)})
        elif isinstance(event, framing.Dropped):
            events.append({"step": index, "event": "dropped", "transfer": event.transfer, "cause": event.cause})
    return events


def replay_widening(entry: dict) -> dict:
    """V12 on a PEP that cannot decide, as the Python PEP runs it, in the corpus's `expect` form."""
    envelope = env.read(env.unseal(bytes.fromhex(entry["sealed"]))[0], reads_meta=False)
    statement = None if entry["statement"] is None else bytes.fromhex(entry["statement"])
    target = dist_kinds.TARGETS[entry["kind"]]
    answer = None
    if entry["active_table"] is not None and envelope.artifact in target.compares:     # W2: the table compared
        answer = widening_rule.compare_artifact(envelope.artifact, bytes.fromhex(entry["active_table"]),
                                                bytes.fromhex(entry["table"]))
    cause = widening_rule.check(target, widens=envelope.widens, replaces=envelope.replaces,
                                active_policy=entry["active_policy"], answer=answer, statement=statement)
    return {"cause": cause}


def build_widening(spec: Dict[int, dict]) -> List[dict]:
    """The widening cases on `host` (Python and Rust) and on `mesh` (Python and the C core)."""
    out = []
    body = image()
    other = canon.sha256_hex(b"another policy")
    active_table = ppt_compile.compile_predicate("when x >= 3").serialize()
    active = canon.sha256_hex(active_table)

    def statement(froms):
        return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1",
                                   "from": sorted(froms)})

    for kind in ("host", "mesh"):
        implementations = {"host": "PR", "mesh": "PC"}[kind]

        def add(number, name, expected, *, replaces, widens=False, active_policy=active, froms=None, table=body,
                active_body=active_table):
            if implementations[1] not in spec[number]["runs_on"]:       # host for Rust, mesh for the C core
                return
            runs_on = [one for one in spec[number]["runs_on"] if one in implementations]
            doc = envelope_doc(table, targets=[kind], replaces=replaces, widens=widens)
            entry = {"case": number, "name": f"{number:03d}_{name}" + ("" if kind == "host" else f"_on_{kind}"),
                     "runs_on": runs_on, "kind": kind, "active_policy": active_policy,
                     "active_table": None if active_policy is None else active_body.hex(), "table": table.hex(),
                     "sealed": env.seal(canon2.dumps(doc), [test_key("A")]).hex(),
                     "statement": None if froms is None else statement(froms).hex()}
            entry["expect"] = replay_widening(entry)
            assert entry["expect"]["cause"] == expected, (entry["name"], entry["expect"])
            out.append(entry)

        unsigned = "dist:widening-unsigned"
        add(60, "a_renewal_of_the_active_table", None, replaces=active, table=active_table)
        add(61, "widens_false_replacing_another_hash", unsigned, replaces=other)
        add(61, "widens_true_without_a_statement", unsigned, replaces=active, widens=True)
        add(61, "another_table_that_says_it_does_not_widen", unsigned, replaces=active)
        add(61, "another_table_that_says_it_does_not_widen_with_a_statement", unsigned, replaces=active, froms=[])
        add(62, "a_statement_from_the_active_hash", None, replaces=active, widens=True, froms=[active])
        add(62, "a_statement_from_any", None, replaces=active, widens=True, froms=[])
        add(62, "a_statement_from_another_hash_only", unsigned, replaces=active, widens=True, froms=[other])
        add(63, "a_first_install_with_no_statement", unsigned, replaces="", widens=True, active_policy=None)
        add(63, "a_first_install_with_a_statement", None, replaces="", widens=True, active_policy=None, froms=[])
        add(109, "a_held_node_sent_a_larger_release_without_a_statement", unsigned, replaces=other)
        add(139, "a_first_install_that_says_it_does_not_widen_with_a_statement", unsigned, replaces="",
            active_policy=None, froms=[])
        renewal = canon.sha256_hex(body)                                # a kept renewal replaces its own table
        add(140, "a_rollback_to_a_kept_renewal_that_says_it_does_not_widen_with_a_statement", unsigned,
            replaces=renewal, froms=[])
    return out


def _commit_adapter(kind: str, state_dir: str, key):
    """The adapter of a `kind` PEP of the commit cases over `state_dir`."""
    if kind == "host":
        from prismpath.distribution.adapters.host import HostAdapter
        from prismpath.hotswap.policy_host import PolicyHost
        return HostAdapter(PolicyHost(state_dir, [], dict(QUALIFICATION), instance_key=key))
    from prismpath.distribution.adapters.mesh import MeshAdapter
    return MeshAdapter()


def _instance_key():
    from prismpath.ledgers.root_statement import InstanceKey
    private = test_key("I")
    return InstanceKey(private, public_raw(private))


def commit_anchor(kind: str) -> bytes:
    """The anchor of the commit cases on `kind`: trust A on STREAM with the controller key C, and an install part of the
    install keys N1 and N2 at threshold 2 in the domain the kind's PEP is built with (IS2, P4, K6)."""
    import tempfile
    from prismpath.distribution import install
    from prismpath.distribution import trust as trust_module
    with tempfile.TemporaryDirectory() as state_dir:
        domain = install.domain_sha256(_commit_adapter(kind, state_dir, _instance_key()))
    part = install.anchor_part([public_raw(test_key(name)) for name in ("N1", "N2")], threshold=2, operators=[],
                               seq=0, domain=domain)
    return trust_module.anchor_bytes([public_raw(test_key("A"))], target=kind, stream=STREAM,
                                     controller=public_raw(test_key("C")), install=part)


def ceiling_step(kind: str, steps: List[dict]) -> dict:
    """IS3, CL1: the step that stages a ceiling listing every `policy.ppt` the steps `steps` stage, signed by N1 and
    N2 at install sequence 1."""
    from prismpath.distribution import install
    tables = []
    for step in steps:
        if step["op"] == "stage" and env.read(env.unseal(bytes.fromhex(step["sealed"]))[0]).artifact == "policy.ppt":
            if bytes.fromhex(step["body"]) not in tables:
                tables.append(bytes.fromhex(step["body"]))
    [(sealed, body)] = install.seal_set(install.CEILING, {"policy.list": install.ceiling_body(tables)}, stream=STREAM,
                                        seq=1, target=kind, signers=[test_key("N1"), test_key("N2")],
                                        not_before=NOT_BEFORE)
    return {"op": "stage", "sealed": sealed.hex(), "body": body.hex()}


def replay_commits(entry: dict) -> dict:
    """The Python PEP machine on one commit case: a PEP of `entry["kind"]` provisioned with `entry["anchor"]` runs
    each step, `stage` or `commit`, at `now`. The result is the cause of the last state record and the seq of the
    release active after it, 0 for none."""
    import tempfile
    from prismpath.distribution.pep import Pep
    from prismpath.distribution import state_record
    key = _instance_key()
    with tempfile.TemporaryDirectory() as state_dir:
        adapter = _commit_adapter(entry["kind"], state_dir, key)
        pep = Pep(state_dir, adapter, key, lambda: entry["now"])
        pep.confirm(pep.provision(bytes.fromhex(entry["anchor"])))
        record = None
        for step in entry["steps"]:
            if step["op"] == "stage":
                record = pep.stage(bytes.fromhex(step["sealed"]), bytes.fromhex(step["body"]))
            else:
                record = pep.commit(STREAM, step["seq"], step["policy_sha256"])
        cause = state_record.read(record, key.public_raw).cause
        return {"cause": cause, "active_seq": pep.active.seq if pep.active is not None else 0}


def build_commits(spec: Dict[int, dict]) -> List[dict]:
    """C2 and E10 at commit: releases whose signed release id names an artifact that is not staged, a first
    install and an update, on `host` (Python and Rust) and on `mesh` (Python and the C core). Each `policy.ppt`
    declares no packing, so a `policy.spiral` its release id names may be left out by the transport, and only the
    recomputed release id finds it."""
    out = []
    first, second = image(), ppt_compile.compile_predicate("when x >= 3").serialize()
    spiral = canon.sha256_hex(b"a spiral sidecar the transport withheld")
    for kind in ("host", "mesh"):
        implementations = {"host": "PR", "mesh": "PC"}[kind]
        anchor = commit_anchor(kind)

        def release(body, seq, *, replaces, names_spiral):
            artifacts = [("policy.ppt", canon.sha256_hex(body))] + ([("policy.spiral", spiral)] if names_spiral else [])
            release_id = env.release_id(artifacts)
            common = {"targets": [kind], "seq": seq, "release": release_id, "replaces": replaces, "widens": True}
            statement = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1",
                                            "from": []})
            statement_doc = {**envelope_doc(body, **common), "artifact": "trust.widening",
                             "body_sha256": canon.sha256_hex(statement), "body_size": len(statement), "expires": 0,
                             "meta": {}}
            return [{"op": "stage", "sealed": env.seal(canon2.dumps(statement_doc), [test_key("A")]).hex(),
                     "body": statement.hex()},
                    {"op": "stage", "sealed": env.seal(canon2.dumps(envelope_doc(body, **common)), [test_key("A")]).hex(),
                     "body": body.hex()},
                    {"op": "commit", "seq": seq, "policy_sha256": canon.sha256_hex(body)}]

        def add(number, name, steps, expected, active_seq):
            runs_on = [one for one in spec[number]["runs_on"] if one in implementations]
            entry = {"case": number, "name": f"{number:03d}_{name}" + ("" if kind == "host" else f"_on_{kind}"),
                     "runs_on": runs_on, "kind": kind, "now": NOW, "anchor": anchor.hex(),
                     "steps": [ceiling_step(kind, steps)] + steps}
            entry["expect"] = replay_commits(entry)
            assert entry["expect"] == {"cause": expected, "active_seq": active_seq}, (entry["name"], entry["expect"])
            out.append(entry)

        add(137, "a_first_install_whose_release_id_names_a_withheld_spiral",
            release(first, 1, replaces="", names_spiral=True), "dist:incomplete", 0)
        installed = release(first, 1, replaces="", names_spiral=False)
        add(138, "an_update_whose_release_id_names_a_withheld_spiral",
            installed + release(second, 2, replaces=canon.sha256_hex(first), names_spiral=True), "dist:incomplete", 1)
        add(138, "the_same_update_without_the_spiral_in_its_release_id",
            installed + release(second, 2, replaces=canon.sha256_hex(first), names_spiral=False), None, 2)

        def statement_step(artifact, statement, body, seq, *, replaces, widens=False):
            common = {"targets": [kind], "seq": seq, "release": release_of(body), "replaces": replaces, "widens": widens}
            doc = {**envelope_doc(body, **common), "artifact": artifact, "body_sha256": canon.sha256_hex(statement),
                   "body_size": len(statement), "expires": 0, "meta": {}}
            return {"op": "stage", "sealed": env.seal(canon2.dumps(doc), [test_key("A")]).hex(), "body": statement.hex()}

        def change(source):
            return canon.canon2_bytes({"basis": "prismpath.table-compare/1", canon.ENCODING_KEY: canon.CANON2,
                                       "format": "prismpath.dist-change/1", "from": source})

        def table(body, seq, *, replaces, widens=False):
            common = {"targets": [kind], "seq": seq, "replaces": replaces, "widens": widens}
            return [{"op": "stage", "sealed": env.seal(canon2.dumps(envelope_doc(body, **common)), [test_key("A")]).hex(),
                     "body": body.hex()},
                    {"op": "commit", "seq": seq, "policy_sha256": canon.sha256_hex(body)}]

        held = canon.sha256_hex(first)
        other = canon.sha256_hex(b"another policy")
        add(294, "a_table_carried_by_a_change_statement_from_the_active_hash",
            installed + [statement_step("trust.change", change(held), second, 2, replaces=held)]
            + table(second, 2, replaces=held), None, 2)
        add(294, "the_same_table_without_its_change_statement", installed + table(second, 2, replaces=held)[:1],
            "dist:widening-unsigned", 1)
        add(295, "a_change_statement_that_says_it_widens",
            installed + [statement_step("trust.change", change(held), second, 2, replaces=held, widens=True)],
            "dist:bad-format", 1)
        add(295, "a_change_statement_on_a_first_install",
            [statement_step("trust.change", change(other), first, 1, replaces=other)], "dist:widening-unsigned", 0)
        add(295, "a_change_statement_from_another_hash",
            installed + [statement_step("trust.change", change(other), second, 2, replaces=other)],
            "dist:widening-unsigned", 1)
        widening_from = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1",
                                            "from": [held]})
        add(295, "a_change_statement_beside_a_widening_statement_of_its_release",
            installed + [statement_step("trust.widening", widening_from, second, 2, replaces=held),
                         statement_step("trust.change", change(held), second, 2, replaces=held)],
            "dist:bad-format", 1)
    return out


def build_frames(spec: Dict[int, dict], cases: List[dict]) -> List[dict]:
    """The frame cases, on the mesh round trip release, each frame at most `limit` bytes so a part takes
    several chunks."""
    import random
    base = next(case for case in cases if case["name"] == "001_round_trip_on_mesh")
    sealed, body = bytes.fromhex(base["sealed"]), bytes.fromhex(base["body"])
    limit, transfer = 64, 7
    whole = list(framing.frames_for(transfer, sealed, body, limit))
    offer, chunks = whole[0], whole[1:]
    out = []

    def add(number, name, sequence, expect_last, *, ordered=False):
        steps = [{"at": at, "frame": data.hex()} for at, data in sequence]
        entry = {"case": number, "name": f"{number:03d}_{name}", "runs_on": spec[number]["runs_on"],
                 "trust": base["trust"], "pep": base["pep"], "now": base["now"], "limit": limit, "ordered": ordered,
                 "steps": steps}
        entry["expect"] = replay_frames(entry)
        assert entry["expect"] and {key: entry["expect"][-1][key] for key in expect_last} == expect_last, (
            name, entry["expect"])
        out.append(entry)

    def at_zero(sequence):
        return [(0, data) for data in sequence]

    assembled = {"event": "assembled", "sealed_sha256": canon.sha256_hex(sealed), "body_sha256": canon.sha256_hex(body)}
    shuffled = chunks * 2
    random.Random(35).shuffle(shuffled)
    add(35, "chunks_out_of_order_and_repeated", at_zero([offer] + shuffled + chunks), assembled)

    invalid = {"event": "dropped", "cause": "dist:frame-invalid"}
    past = framing.encode(framing.Chunk(transfer, framing.SEALED, len(sealed) - 2, b"xyz"), limit)
    add(36, "chunk_past_the_offered_length", at_zero([offer, past]), invalid)
    add(36, "chunk_with_no_offer", at_zero(chunks[:1]), invalid)
    tampered = bytearray(sealed)
    tampered[-1] ^= 1
    add(36, "sealed_part_with_another_id", at_zero([offer] + list(framing.frames_for(transfer, bytes(tampered), body,
                                                                                     limit))[1:]), invalid)
    bad_body = body[:-1] + bytes([body[-1] ^ 1])
    add(36, "body_with_a_wrong_hash", at_zero([offer] + list(framing.frames_for(transfer, sealed, bad_body, limit))[1:]),
        invalid)

    add(37, "incomplete_for_5_seconds_then_sent_whole",
        at_zero(whole[:-1]) + [(5001, whole[-1])] + [(6001, data) for data in whole], assembled)

    prefix = framing.hash_prefix(env.envelope_id(env.unseal(sealed)[0]))
    add(120, "frame_sealed_offered_at_2441_bytes",
        at_zero([framing.encode(framing.Offer(transfer, prefix, env.MAX_SEALED + 1, len(body)), limit)]), invalid)
    add(120, "frame_body_offered_past_both_bounds",
        at_zero([framing.encode(framing.Offer(transfer, prefix, len(sealed), 16385), limit)]),
        {"event": "dropped", "cause": "dist:too-large"})
    add(120, "frame_body_longer_than_its_body_size",
        at_zero([framing.encode(framing.Offer(transfer, prefix, len(sealed), len(body) + 1), limit)] + chunks), invalid)
    entries = env.unseal(sealed)[1]
    forged = env.seal_entries(env.unseal(sealed)[0], [(entries[0][0], bytes(64))])
    forged_frames = list(framing.frames_for(transfer, forged, body, limit))
    sealed_only = [data for data in forged_frames[1:] if framing.decode(data, limit).part == framing.SEALED]
    add(120, "frame_body_never_read_for_a_bad_signature", at_zero(forged_frames[:1] + sealed_only),
        {"event": "dropped", "cause": "sig:invalid"})

    rng = random.Random(121)
    relayed = []
    for _ in range(3):
        for data in whole:
            roll = rng.random()
            if roll < 0.2:
                continue
            if roll < 0.4:
                relayed += [data, data]
            elif roll < 0.6:
                relayed.append(data[:-1] + bytes([data[-1] ^ 0xFF]))
            else:
                relayed.append(data)
    add(121, "relay_drops_repeats_and_corrupts_then_passes", at_zero(relayed + whole), assembled)
    entry = out[-1]
    assert sum(1 for event in entry["expect"] if event["event"] == "assembled") == 1
    assert entry["expect"][-1]["step"] >= len(relayed)
    return out


def build_cases(kind: str, spec: Dict[int, dict]) -> List[dict]:
    """The verifier cases on a PEP of `kind`: on `host` every case that runs in Rust or only in Python, for
    Python and Rust, and on `mesh` every case that runs in the C core, for Python and the C core (I1)."""
    body = image()
    signer = test_key("A")
    implementations = {"host": ("P", "R"), "mesh": ("P", "C")}[kind]
    cases: List[dict] = []

    def view(**members) -> verifier.PepView:
        if kind != "host":
            members.pop("qualification", None)               # only a host admits images under a qualification
        return verifier.PepView(kind, STREAM, **members)

    def kind_doc(body_: bytes, **changes) -> dict:
        return envelope_doc(body_, **{"targets": [kind], **changes})

    default_pep = view(qualification=QUALIFICATION)

    def add(number: int, name: str, expected: Optional[str], sealed: bytes, *, payload: bytes = body,
            trust: Optional[TrustStore] = None, pep: verifier.PepView = default_pep, now: int = NOW,
            unreadable: bool = False, unchanged: bool = False, on: Optional[str] = None) -> None:
        runs_on = spec[number]["runs_on"]
        if on is not None and on != kind:                   # a part of a case that is about one kind
            return
        if on is None and not ("C" in runs_on if kind == "mesh" else "R" in runs_on or "C" not in runs_on):
            return
        store = trust_store() if trust is None else trust
        suffix = "" if kind == "host" else f"_on_{kind}"
        case = {"case": number, "name": f"{number:03d}_{name}{suffix}",
                "runs_on": [implementation for implementation in runs_on if implementation in implementations],
                "trust": None if unreadable else store.document(), "pep": pep_document(pep), "now": now,
                "sealed": sealed.hex(), "body": payload.hex()}
        case["expect"] = replay(case)
        assert (case["expect"]["cause"], case["expect"]["unchanged"]) == (expected, unchanged), (
            case["name"], case["expect"], expected)
        cases.append(case)

    def raw(doc: dict) -> bytes:
        return canon2.dumps(doc)

    def sealed_by(envelope_bytes: bytes, *names: str) -> bytes:
        return env.seal(envelope_bytes, [test_key(name) for name in names])

    good = raw(kind_doc(body))
    good_sealed = sealed_by(good, "A")
    good_id = env.envelope_id(good)

    # E1 to E8, S1, S2: the envelope and the container read
    add(1, "round_trip", None, good_sealed)
    doc = kind_doc(body)
    del doc["meta"]
    add(2, "member_missing", "dist:bad-format", sealed_by(raw(doc), "A"))
    add(3, "member_extra", "dist:bad-format", sealed_by(raw(kind_doc(body, note="x")), "A"))
    reversed_doc = json.dumps(dict(sorted(kind_doc(body).items(), reverse=True)), separators=(",", ":"),
                              sort_keys=False, ensure_ascii=False).encode()
    add(4, "members_out_of_order", "document:not-canonical", sealed_by(reversed_doc, "A"))
    add(5, "unknown_artifact", "dist:bad-format", sealed_by(raw(kind_doc(body, artifact="policy.zip")), "A"))
    add(5, "unknown_target", "dist:bad-format", sealed_by(raw(kind_doc(body, targets=[kind, "toaster"])), "A"))
    add(6, "expires_not_above_not_before", "dist:bad-format",
        sealed_by(raw(kind_doc(body, expires=NOT_BEFORE)), "A"))
    long_doc = kind_doc(body)
    long_doc["meta"] = {**long_doc["meta"], "fields": {**long_doc["meta"]["fields"], "pad": ""}}
    long_doc["meta"]["fields"]["pad"] = "o" * (env.MAX_ENVELOPE + 1 - len(raw(long_doc)))
    long = raw(long_doc)
    assert len(long) == env.MAX_ENVELOPE + 1
    add(7, "envelope_2049_bytes", "dist:bad-format",
        env.seal_entries(long, [(env.key_id(public_raw(signer)), signer.sign(env.signed_message(long)))]))
    add(7, "body_over_bound", "dist:too-large", good_sealed,
        pep=view(qualification=QUALIFICATION, body_bound=len(body) - 1))

    a_entry = env.unseal(good_sealed)[1][0]
    b_entry = env.unseal(sealed_by(good, "B"))[1][0]
    two = sorted([a_entry, b_entry])
    add(8, "wrong_magic", "dist:bad-format", b"XXDE" + good_sealed[4:])
    add(8, "wrong_version", "dist:bad-format", good_sealed[:4] + b"\x02" + good_sealed[5:])
    add(8, "short", "dist:bad-format", good_sealed[:-1])
    add(8, "unsorted_entries", "dist:bad-format", env.seal_entries(good, [two[1], two[0]]))
    add(8, "repeated_key", "dist:bad-format", env.seal_entries(good, [a_entry, a_entry]))
    add(8, "zero_entries", "dist:bad-format", env.seal_entries(good, []))
    five = sorted(env.unseal(sealed_by(good, name))[1][0] for name in ("A", "B", "R", "Q", "U"))
    add(8, "five_entries", "dist:bad-format", env.seal_entries(good, five))

    # S1, S3 to S6: the signatures
    from prismpath.ledgers.intoto import pae
    add(9, "over_the_envelope_bytes_alone", "sig:invalid", env.seal_entries(good, [(a_entry[0], signer.sign(good))]))
    add(9, "another_payload_type", "sig:invalid",
        env.seal_entries(good, [(a_entry[0], signer.sign(pae("application/vnd.in-toto+json", good)))]))
    add(10, "unknown_key_only", "dist:unknown-key", sealed_by(good, "U"))
    add(11, "trusted_and_unknown", None, sealed_by(good, "A", "U"))
    forged_b = (b_entry[0], test_key("B").sign(env.signed_message(good + b" ")))
    add(12, "trusted_good_and_trusted_failing_is_skipped", None, env.seal_entries(good, sorted([a_entry, forged_b])))
    add(13, "revoked_key_only", "sig:revoked-key", sealed_by(good, "R"))
    add(13, "retired_key_only", "sig:revoked-key", sealed_by(good, "Q"))

    # E4, K1
    add(15, "body_unchanged_is_the_image", None, good_sealed)
    add(16, "trust_store_unreadable", "dist:unknown-key", good_sealed, unreadable=True)

    # Q1 to Q3, V8: the floor
    floored = sealed_by(raw(kind_doc(body, seq=5)), "A")
    floored_id = env.envelope_id(raw(kind_doc(body, seq=5)))
    add(20, "seq_below_floor", "dist:seq-replay", sealed_by(raw(kind_doc(body, seq=4)), "A"),
        pep=view(floor=verifier.Floor(5, frozenset({floored_id})),
                             qualification=QUALIFICATION))
    add(21, "seq_at_floor_committed_id", None, floored, unchanged=True,
        pep=view(floor=verifier.Floor(5, frozenset({floored_id})),
                             qualification=QUALIFICATION))
    add(22, "seq_at_floor_other_id", "dist:seq-replay", floored,
        pep=view(floor=verifier.Floor(5, frozenset({good_id})),
                             qualification=QUALIFICATION))

    # T3, T4, V6: time
    add(28, "not_before_301_ahead", "dist:not-yet-valid", good_sealed, now=NOT_BEFORE - 301)
    add(28, "not_before_299_ahead", None, good_sealed, now=NOT_BEFORE - 299)
    add(29, "time_equals_expires", "dist:expired", good_sealed, now=EXPIRES)
    add(29, "time_one_second_before_expires", None, good_sealed, now=EXPIRES - 1)

    # V1, V5, V7, V9, V11
    add(39, "two_failures_report_the_earlier", "dist:target-mismatch",
        sealed_by(raw(kind_doc(body, targets=["xdp"])), "A"), now=EXPIRES)
    add(40, "another_target_kind", "dist:target-mismatch", sealed_by(raw(kind_doc(body, targets=["agent"])), "A"))
    add(40, "an_artifact_the_kind_does_not_use", "dist:target-mismatch",
        sealed_by(raw(kind_doc(body, artifact="policy.core", meta={})), "A"))
    add(40, "another_stream", "dist:target-mismatch", sealed_by(raw(kind_doc(body, stream="host/other")), "A"))
    add(41, "envelope_id_revoked", "dist:revoked", good_sealed, trust=trust_store(revoked_envelopes=frozenset({good_id})))
    add(41, "policy_hash_revoked", "dist:revoked", good_sealed,
        trust=trust_store(revoked_policies=frozenset({canon.sha256_hex(body)})))
    add(42, "body_one_byte_short", "dist:body-mismatch", good_sealed, payload=body[:-1])
    add(42, "body_one_byte_changed", "dist:body-mismatch", good_sealed, payload=body[:-1] + bytes([body[-1] ^ 1]))
    meta = image_meta(body)
    add(44, "counts_differ", "manifest:count-mismatch",
        sealed_by(raw(kind_doc(body, meta={**meta, "counts": {**meta["counts"], "atoms": meta["counts"]["atoms"] + 1}})), "A"))
    add(44, "over_a_qualification_cap", "image:caps-exceeded", good_sealed,
        pep=view(qualification={**QUALIFICATION, "caps": {"atoms": 0}}))
    add(44, "wrong_wcet", "manifest:wcet-mismatch",
        sealed_by(raw(kind_doc(body, meta={**meta, "wcet_cycles": meta["wcet_cycles"] + 1})), "A"))

    # R1 to R7, X4: revocation lists, verified against the trust store a PEP holds
    r_id = env.key_id(public_raw(test_key("R")))

    def revocation_body(**lists) -> bytes:
        """A list on top of the corpus's store, which holds R revoked: every later list keeps R (R6)."""
        keys = sorted(set(lists.get("keys", [])) | ({r_id} if lists.get("keep_r", True) else set()))
        return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-revocation/1",
                                   "envelopes": sorted(lists.get("envelopes", [])), "keys": keys,
                                   "policies": sorted(lists.get("policies", [])), "floors": lists.get("floors", {})})

    def revocation_doc(listed: bytes, seq: int, **changes) -> dict:
        return {"artifact": "trust.revocation", "body_sha256": canon.sha256_hex(listed), "body_size": len(listed),
                canon.ENCODING_KEY: canon.CANON2, "expires": 0, "format": env.FORMAT, "meta": {},
                "not_before": NOT_BEFORE, "policy_sha256": env.ZERO_HASH, "release": env.ZERO_HASH, "replaces": "",
                "seq": seq, "stream": env.TRUST_STREAM, "targets": [kind], "widens": False, **changes}

    def applied(store: TrustStore, *steps) -> TrustStore:
        for sealed, listed in steps:
            store = store.apply_revocation(env.read(env.unseal(sealed)[0]), listed)
        return store

    b_id = env.key_id(public_raw(test_key("B")))
    first = revocation_body(keys=[b_id])
    first_sealed = sealed_by(raw(revocation_doc(first, 1)), "A")
    empty = revocation_body()
    keeping_b = revocation_body(keys=[b_id])
    second = (sealed_by(raw(revocation_doc(keeping_b, 2)), "A"), keeping_b)
    after_first = applied(trust_store(), (first_sealed, first))
    add(66, "one_above_the_trust_sequence", None, first_sealed, payload=first)
    add(66, "the_same_one_again", None, first_sealed, payload=first, trust=after_first, unchanged=True)
    add(66, "an_older_one", "dist:trust-replay", sealed_by(raw(revocation_doc(empty, 1)), "A"), payload=empty,
        trust=applied(after_first, second))
    add(66, "one_that_skips_a_number", "dist:trust-replay", sealed_by(raw(revocation_doc(empty, 3)), "A"),
        payload=empty, trust=after_first)
    add(67, "a_pack_signed_by_a_revoked_key", "sig:revoked-key", sealed_by(good, "B"), trust=after_first)
    floored_store = applied(trust_store(), (sealed_by(raw(revocation_doc(revocation_body(floors={STREAM: 9}), 1)), "A"),
                                            revocation_body(floors={STREAM: 9})))
    add(68, "a_release_below_a_raised_floor", "dist:seq-replay", sealed_by(raw(kind_doc(body, seq=8)), "A"),
        trust=floored_store)
    add(70, "a_later_list_dropping_the_key", "dist:trust-replay", sealed_by(raw(revocation_doc(empty, 2)), "A"),
        payload=empty, trust=after_first)
    add(70, "the_key_still_refused", "sig:revoked-key", sealed_by(good, "B"), trust=after_first)
    # R6: a floor passes a revoked envelope, the next list drops it, and the envelope is refused by the floor
    passed = raw(kind_doc(body, seq=5))
    passing = revocation_body(envelopes=[env.envelope_id(passed)], floors={STREAM: 6})
    passing_sealed = sealed_by(raw(revocation_doc(passing, 1)), "A")
    add(130, "a_floor_past_a_revoked_envelope", None, passing_sealed, payload=passing)
    dropping = revocation_body(floors={STREAM: 6})
    dropping_sealed = sealed_by(raw(revocation_doc(dropping, 2)), "A")
    after_passing = applied(trust_store(), (passing_sealed, passing))
    add(130, "the_next_list_dropping_it", None, dropping_sealed, payload=dropping, trust=after_passing)
    add(130, "the_envelope_again", "dist:seq-replay", sealed_by(passed, "A"),
        trust=applied(after_passing, (dropping_sealed, dropping)))
    # E6, V5, B9: a trust body has the trust bound of every kind; an artifact's signed size is held to its own bound
    full = revocation_body(envelopes=[canon.sha256_hex(b"e%d" % index) for index in range(64)],
                           keys=[canon.sha256_hex(b"k%d" % index) for index in range(63)],
                           policies=[canon.sha256_hex(b"p%d" % index) for index in range(64)],
                           floors={f"s/{index:02d}": 1 for index in range(16)})
    assert 640 < len(full) <= 16384
    add(132, "a_full_size_revocation_list", None, sealed_by(raw(revocation_doc(full, 1)), "A"), payload=full, on="mesh")
    big = body + b"\0" * (641 - len(body))
    add(132, "a_641_byte_table_from_its_signed_size", "dist:too-large",
        sealed_by(raw(kind_doc(big, meta=image_meta(body))), "A"), payload=b"", on="mesh")

    many = revocation_body(envelopes=[canon.sha256_hex(bytes([index])) for index in range(65)])
    add(71, "sixty_five_entries", "dist:too-large", sealed_by(raw(revocation_doc(many, 1)), "A"), payload=many)
    add(79, "trust_kind_with_expires", "dist:bad-format",
        sealed_by(raw(revocation_doc(empty, 1, expires=NOW + 1)), "A"), payload=empty)
    add(79, "revocation_read_years_later", None,
        sealed_by(raw(revocation_doc(empty, 1, not_before=NOW - 10 * 365 * 86400)), "A"), payload=empty)

    # E9, E11: a kind that does not read meta only bounds it; every other reads its members and forms
    loose = sealed_by(raw(kind_doc(body, meta={**meta, "counts": 7})), "A")
    add(128, "counts_an_integer_where_meta_is_read", "dist:bad-format", loose, on="host")
    add(128, "counts_an_integer_where_meta_is_skipped", None, loose, on="mesh")
    add(128, "meta_a_string", "dist:bad-format", sealed_by(raw(kind_doc(body, meta="x")), "A"), on="mesh")
    add(128, "meta_nested_four_levels", "dist:bad-format",
        sealed_by(raw(kind_doc(body, meta={"a": {"b": {"c": {}}}})), "A"), on="mesh")
    whole = raw(kind_doc(body))
    cut = whole[:whole.index(b'"meta":{') + len(b'"meta":{"counts":{')]
    add(128, "meta_running_past_the_envelope", "dist:bad-format", sealed_by(cut, "A"), on="mesh")
    # O1 to O4: rotations, verified against the trust store a PEP holds
    def rotation_body(add: str, retire: str = "") -> bytes:
        return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-rotation/1",
                                   "add": public_raw(test_key(add)).hex(),
                                   "retire": env.key_id(public_raw(test_key(retire))) if retire else ""})

    def rotation_doc(rotated: bytes, seq: int) -> dict:
        return {**revocation_doc(rotated, seq), "artifact": "trust.rotation"}

    # W4: a widening statement lists at most 64 hashes
    def widening_sealed(count: int):
        listed = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1",
                                     "from": sorted(canon.sha256_hex(bytes([n])) for n in range(count))})
        doc = {**kind_doc(body), "artifact": "trust.widening", "body_sha256": canon.sha256_hex(listed),
               "body_size": len(listed), "expires": 0, "meta": {}, "widens": True}
        return sealed_by(raw(doc), "A"), listed
    for count, expected in ((64, None), (65, "dist:too-large")):
        sealed_statement, listed = widening_sealed(count)
        add(135, f"a_statement_from_{count}_hashes", expected, sealed_statement, payload=listed)

    # V5, R1: a trust statement reaches every PEP whatever its targets
    only_mesh_sealed = sealed_by(raw(revocation_doc(first, 1, targets=["mesh"])), "A")
    add(134, "a_revocation_naming_only_mesh", None, only_mesh_sealed, payload=first)
    every_kind = rotation_body("U")
    every_sealed = sealed_by(raw({**rotation_doc(every_kind, 2), "targets": sorted(verifier.kinds.TARGET_KINDS)}),
                             "A", "U")
    add(134, "then_a_rotation_naming_every_kind", None, every_sealed, payload=every_kind,
        trust=applied(trust_store(), (only_mesh_sealed, first)))

    adding_b = rotation_body("U")
    rotate_sealed = sealed_by(raw(rotation_doc(adding_b, 1)), "A", "U")
    add(72, "signed_by_the_old_and_the_new_key", None, rotate_sealed, payload=adding_b)
    retiring = rotation_body("U", retire="A")
    retiring_sealed = sealed_by(raw(rotation_doc(retiring, 1)), "A", "U")
    after_retiring = trust_store().apply_rotation(env.read(env.unseal(retiring_sealed)[0]), retiring)
    add(72, "a_pack_under_the_new_key", None, sealed_by(good, "U"), trust=after_retiring)
    add(73, "a_pack_signed_by_the_retired_key", "sig:revoked-key", good_sealed, trust=after_retiring)
    add(74, "signed_only_by_an_unknown_key", "dist:unknown-key", sealed_by(raw(rotation_doc(adding_b, 1)), "U"),
        payload=adding_b)
    add(74, "without_the_new_key", "dist:rotation-invalid", sealed_by(raw(rotation_doc(adding_b, 1)), "A"),
        payload=adding_b)
    retire_unknown = rotation_body("U", retire="X9")
    add(75, "retiring_an_unknown_key", "dist:rotation-invalid", sealed_by(raw(rotation_doc(retire_unknown, 1)), "A", "U"),
        payload=retire_unknown)
    adding_revoked = rotation_body("R")
    add(75, "adding_a_revoked_key", "dist:rotation-invalid", sealed_by(raw(rotation_doc(adding_revoked, 1)), "A", "R"),
        payload=adding_revoked)
    adding_retired = rotation_body("Q")
    add(75, "adding_a_retired_key", "dist:rotation-invalid", sealed_by(raw(rotation_doc(adding_retired, 1)), "A", "Q"),
        payload=adding_retired)
    add(76, "a_rotation_after_a_revocation_at_its_seq", "dist:trust-replay", rotate_sealed, payload=adding_b,
        trust=after_first)
    # K5: at most 8 keys and 16 retired ids
    eight = TrustStore.with_keys([public_raw(test_key(name)) for name in ("A", "K1", "K2", "K3", "K4", "K5", "K6", "K7")])
    add(131, "a_ninth_key", "dist:too-large", rotate_sealed, payload=adding_b, trust=eight)
    rotated, previous = TrustStore.with_keys([public_raw(test_key("A"))]), "A"
    for index in range(1, 18):
        step = rotation_body(f"R{index}", retire=previous)
        step_sealed = sealed_by(raw(rotation_doc(step, index)), previous, f"R{index}")
        rotated = rotated.apply_rotation(env.read(env.unseal(step_sealed)[0]), step)
        previous = f"R{index}"
    assert len(rotated.retired) == 16
    add(131, "a_pack_by_the_first_of_seventeen_retired", "dist:unknown-key", good_sealed, trust=rotated)

    later = sealed_by(raw(rotation_doc(adding_b, 2)), "A", "U")
    add(123, "two_above_the_trust_sequence", "dist:trust-replay", later, payload=adding_b)
    add(123, "the_same_once_the_skipped_one_is_in", None, later, payload=adding_b, trust=after_first)

    # E11, V4: every meta member of its form, read before any check uses it
    for name, changes in (("fields_a_string", {"fields": "x"}), ("counts_an_integer", {"counts": 7}),
                          ("counts_lacking_a_member", {"counts": {key: value for key, value in meta["counts"].items()
                                                                  if key != "max_stack"}}),
                          ("packing_without_its_sidecar", {"packing": {"profile": "spiral"}})):
        add(127, name, "dist:bad-format", sealed_by(raw(kind_doc(body, meta={**meta, **changes})), "A"))

    # E7, E10, V10: one release id per release
    other_release = env.release_id([("policy.ppt", canon.sha256_hex(body)), ("policy.spiral", "ab" * 32)])
    add(114, "staged_release_id_differs", "dist:incomplete", good_sealed,
        pep=view(qualification=QUALIFICATION,
                             staged=verifier.Staged(STREAM, 1, canon.sha256_hex(body), other_release, "", False)))

    # S6: the signature block is not signed
    u_entry = env.unseal(sealed_by(good, "U"))[1][0]
    add(117, "signed_with_an_entry_added", None, env.seal_entries(good, sorted([a_entry, u_entry])))
    add(117, "signed_with_its_counting_entry_removed", "dist:unknown-key", env.seal_entries(good, [u_entry]))
    add(117, "unsigned_with_a_failing_entry_added", "sig:invalid", env.seal_entries(good, sorted([u_entry, forged_b])))

    # K4: a key in a role this version does not know is kept and never counts
    add(118, "unknown_role_signs", "dist:unknown-key", sealed_by(good, "X"))

    # T2, T3, V13: a PEP with no clock takes the authority's not_before as its time
    month = 30 * 86400
    add(119, "no_clock_a_month_behind", None, good_sealed, now=NOT_BEFORE - month,
        pep=view(qualification=QUALIFICATION, has_clock=False))
    add(119, "clock_a_month_early", "dist:not-yet-valid", good_sealed, now=NOT_BEFORE - month)

    # SPEC.md section 10, E11: the members of an envelope sealed from a policy manifest. Neither kind uses a
    # `policy.core` or an `egress.hosts`, so an envelope that reads is refused at V5. A host reads `meta` at V4 and refuses
    # a member the artifact does not carry or one of the wrong form; a mesh node's scanner skips `meta` (E9).
    core_body, hosts_body = canon.canon2_bytes({"format": "prismpath.core/1"}), canon.canon2_bytes(["api.example.com"])
    manifest_release = env.release_id([("egress.hosts", canon.sha256_hex(hosts_body)),
                                       ("policy.core", canon.sha256_hex(core_body))])

    def from_manifest(artifact: str, payload: bytes, members: dict) -> bytes:
        return sealed_by(raw(kind_doc(body, artifact=artifact, body_sha256=canon.sha256_hex(payload),
                                      body_size=len(payload), meta=members, release=manifest_release,
                                      policy_sha256=canon.sha256_hex(core_body), widens=True)), "A")

    manifest_sha, rules_sha = "1" * 64, "2" * 64
    wrong = "dist:bad-format" if kind == "host" else "dist:target-mismatch"
    add(309, "policy_core_sealed_from_a_manifest", "dist:target-mismatch",
        from_manifest("policy.core", core_body, {"manifest_sha256": manifest_sha, "source_sha256": rules_sha}),
        payload=core_body)
    add(309, "egress_hosts_sealed_from_a_manifest", "dist:target-mismatch",
        from_manifest("egress.hosts", hosts_body, {"manifest_sha256": manifest_sha, "rules_sha256": rules_sha}),
        payload=hosts_body)
    add(310, "policy_core_naming_rules_sha256", wrong,
        from_manifest("policy.core", core_body, {"manifest_sha256": manifest_sha, "rules_sha256": rules_sha}),
        payload=core_body)
    add(310, "egress_hosts_naming_source_sha256", wrong,
        from_manifest("egress.hosts", hosts_body, {"source_sha256": rules_sha}), payload=hosts_body)
    add(310, "manifest_sha256_not_a_hash", wrong,
        from_manifest("policy.core", core_body, {"manifest_sha256": "1" * 63}), payload=core_body)

    return cases


AGENT_FIELDS = ("field.tool: category\nfield.path_scope: category\nfield.command_class: category\n"
                "field.path_control: bool\nfield.zone_reach: category\nfield.zone_name: category\n")


def _core(fields: str, *rules: str) -> bytes:
    from prismpath.kernel.policy_source import compile_source
    return compile_source("---\nname: corpus\nstart: core_decision\n" + fields + "---\n## core_decision\n"
                          + "".join(rule + "\n" for rule in rules))


def build_kind_domain(spec: Dict[int, dict]) -> List[dict]:
    """Case 323 (9.4, V11) on the kinds that decide in a domain of their own, for Python: a `policy.core` is checked
    in the domain the PEP's own kind builds the policy in. On `agent` an image that declares the Context Cloud fields
    reads `cc_certainty` at a value its point gives and at one it never gives, and on `gateway` the demo policy and the
    same policy with a rule that names a method class the gateway's reading never gives, and with a field the
    gateway's reading does not have."""
    from prismpath.gateway import cli as gateway_cli
    cc = "field.cc_certainty: category none|likely|certain|unknown\nfield.cc_engine_agreement: int min=0 max=63\n"
    agent_rules = ('-> refuse agent:unclassifiable: when tool == "unknown"',)
    demo_text = gateway_cli.DEMO_POLICY.with_name("demo.rules.md").read_text(encoding="utf-8")
    from prismpath.kernel.policy_source import compile_source
    rows = [("agent", "agent_reads_a_value_its_point_gives", None,
             _core(AGENT_FIELDS + cc, *agent_rules, '-> allow: when tool == "list_dir" and cc_certainty == "none"')),
            ("agent", "agent_reads_a_value_its_point_never_gives", "policy:out-of-domain",
             _core(AGENT_FIELDS + cc.replace("unknown\n", "unknown|maybe\n", 1), *agent_rules,
                   '-> allow: when tool == "list_dir" and cc_certainty == "maybe"')),
            ("gateway", "gateway_names_the_classes_its_reading_gives", None, compile_source(demo_text)),
            ("gateway", "gateway_names_a_method_class_its_reading_never_gives", "policy:out-of-domain",
             compile_source(demo_text.replace('method_class == "unknown"', 'method_class == "teleport"', 1))),
            ("gateway", "gateway_reads_a_field_its_reading_does_not_have", "policy:out-of-domain",
             compile_source(demo_text.replace("field.grant: category\n", "field.grant: category\nfield.tool: category\n", 1)
                            .replace("-> refuse gateway:request-refused: always",
                                     '-> allow: when tool == "teleport"\n-> refuse gateway:request-refused: always', 1)))]
    out = []
    for kind, name, expected, body in rows:
        doc = {"artifact": "policy.core", "body_sha256": canon.sha256_hex(body), "body_size": len(body),
               canon.ENCODING_KEY: canon.CANON2, "expires": EXPIRES, "format": env.FORMAT, "meta": {},
               "not_before": NOT_BEFORE, "policy_sha256": canon.sha256_hex(body),
               "release": env.release_id([("policy.core", canon.sha256_hex(body))]), "replaces": "", "seq": 1,
               "stream": STREAM, "targets": [kind], "widens": False}
        case = {"case": 323, "name": f"323_{name}", "runs_on": spec[323]["runs_on"], "trust": trust_store().document(),
                "pep": pep_document(verifier.PepView(kind, STREAM)), "now": NOW,
                "sealed": env.seal(canon2.dumps(doc), [test_key("A")]).hex(), "body": body.hex()}
        case["expect"] = replay(case)
        assert (case["expect"]["cause"], case["expect"]["unchanged"]) == (expected, False), (name, case["expect"])
        out.append(case)
    return out


def _floor_voice_layout() -> bytes:
    """Layout used by the floor voice corpus cases: command reg 0, parameter reg 1, independent reg 2 (stale 5s)."""
    from prismpath.distribution import floor as floors
    return floors.layout_body([
        {"name": "cmd", "register": 0, "role": "command", "min": 0, "max": 255, "stale": 0},
        {"name": "p", "register": 1, "role": "parameter", "min": 0, "max": 100, "stale": 0},
        {"name": "w", "register": 2, "role": "independent", "min": 0, "max": 1, "stale": 5},
        {"name": "q", "register": 3, "role": "proposer", "min": 0, "max": 1, "stale": 0},
    ])


def _floor_voice_table(*conditions: str) -> bytes:
    """Compile a narrow single-decision-node table over cmd, p, w, q."""
    table_image = ppt_compile.TableImage(max_steps=1)
    for index, name in enumerate(("cmd", "p", "w", "q")):
        table_image.fields[name] = index
    table_image.nodes = [
        ("p", [(1, cond, table_image.compile_condition("when " + cond)) for cond in conditions]),
        ("t", []),
    ]
    table_image.start = 0
    return table_image.serialize()


def _floor_voice_regs(cmd: int, param: int, world: int, proposer: int) -> bytes:
    import struct
    return struct.pack("<I", 0) + b"".join(struct.pack("<ii", 2, val) for val in (cmd, param, world, proposer))


def _floor_voice_anchor(kind: str, layout: bytes) -> bytes:
    """Trust anchor for a floor voice corpus entry, using the kind domain and layout."""
    import tempfile
    from prismpath.distribution import install
    from prismpath.distribution import trust as trust_module
    with tempfile.TemporaryDirectory() as state_dir:
        adapter = _commit_adapter(kind, state_dir, _instance_key())
        adapter.floor_layout = layout
        domain = install.domain_sha256(adapter)
    part = install.anchor_part([public_raw(test_key(name)) for name in ("N1", "N2")], threshold=2, operators=[],
                               seq=0, domain=domain)
    return trust_module.anchor_bytes([public_raw(test_key("A"))], target=kind, stream=STREAM,
                                     controller=public_raw(test_key("C")), install=part)


def replay_floor_voice(entry: dict) -> dict:
    """Replay one floor voice corpus entry on the Python PEP machine and return its deterministic outcome."""
    import tempfile
    from prismpath.distribution import controller as controllers
    from prismpath.distribution import floor as floors
    from prismpath.distribution import install
    from prismpath.distribution import state_record
    from prismpath.distribution.pep import Pep
    from prismpath.ledgers.audit_log import AuditLog

    if entry["case"] == 314:
        layout = bytes.fromhex(entry["layout"])
        floor_body = bytes.fromhex(entry["floor_body"])
        sealer_cause = None
        try:
            install.seal_set(install.FLOOR, {"policy.ppt": floor_body}, stream=STREAM, seq=1, target="host",
                             signers=[test_key("N1"), test_key("N2")], widens=True, not_before=NOT_BEFORE,
                             layout=layout, metas={"policy.ppt": {**image_meta(floor_body), "command": 0}},
                             purpose={})
        except dist_kinds.Refused as refused:
            sealer_cause = refused.cause
        controller_cause = None
        with tempfile.TemporaryDirectory() as ctrl_dir:
            ctrl = controllers.Controller(ctrl_dir, _instance_key(), clock=lambda: entry["now"])
            ctrl.add_anchor(bytes.fromhex(entry["anchor"]), qualification=dict(QUALIFICATION), layout=layout)
            for step in entry["steps"]:
                try:
                    ctrl.put(bytes.fromhex(step["sealed"]), bytes.fromhex(step["body"]))
                except dist_kinds.Refused as refused:
                    controller_cause = refused.cause
        return {"sealer_cause": sealer_cause, "controller_cause": controller_cause}

    key = _instance_key()
    layout = bytes.fromhex(entry["layout"])
    clock_now = [entry["now"]]
    with tempfile.TemporaryDirectory() as state_dir:
        adapter = _commit_adapter(entry["kind"], state_dir, key)
        adapter.floor_layout = layout
        pep = Pep(state_dir, adapter, key, lambda: clock_now[0])
        pep.confirm(pep.provision(bytes.fromhex(entry["anchor"])))
        pep.drain()
        last_basis = None
        last_unable = None
        unable_events = 0
        lapse_event = None
        lapse_cause = None
        witness_in_state_record = False
        all_records = []
        for step in entry["steps"]:
            clock_now[0] = step.get("at", clock_now[0])
            op = step["op"]
            if op == "stage":
                pep.stage(bytes.fromhex(step["sealed"]), bytes.fromhex(step["body"]))
            elif op == "commit":
                pep.commit(STREAM, step["seq"], step["policy_sha256"])
            elif op == "ask":
                ages = {int(reg): val for reg, val in step["ages"].items()}
                req = {"regs": bytes.fromhex(step["regs"]), "ages": ages}
                decision = pep.decide(lambda: "release", request=req)
                last_basis = decision.get("basis")
                last_unable = decision.get("floor_unable")
            elif op == "beat":
                pep.record("beat")
            for raw_rec in pep.drain():
                parsed = state_record.read(raw_rec, key.public_raw)
                all_records.append((raw_rec, parsed))
                if parsed.event == "floor-unable":
                    unable_events += 1
                if parsed.event == "lapsed":
                    lapse_event = parsed.event
                    lapse_cause = parsed.cause
        audit_events = AuditLog(str(Path(state_dir) / "dist" / "audit.log")).events
        triggers = [ev for ev in audit_events if ev["action"] == "ceiling-triggered"]
        witness_hash = None
        if triggers:
            witness = triggers[-1]["data"].get("witness") or {}
            witness_hash = witness.get("body_sha256")
            if witness_hash:
                witness_in_state_record = any(witness_hash.encode() in raw_rec for raw_rec, _ in all_records)
        final_beat = state_record.read(pep.record("beat"), key.public_raw)
        unable_count = final_beat.install.unable if final_beat.install is not None else 0
        return {
            "last_basis": last_basis,
            "floor_unable_cause": last_unable.get("cause") if last_unable else None,
            "floor_unable_reason": last_unable.get("reason") if last_unable else None,
            "floor_unable_purpose": last_unable.get("purpose") if last_unable else None,
            "unable_events": unable_events,
            "unable_count": unable_count,
            "lapse_event": lapse_event,
            "lapse_cause": lapse_cause,
            "ceiling_triggered": bool(triggers),
            "witness_body_sha256": witness_hash,
            "witness_in_state_record": witness_in_state_record,
        }


def build_floor_voice(spec: Dict[int, dict]) -> List[dict]:
    """Conformance cases 311 to 315 for floor voice, rule purpose, and ceiling trigger ledger across Python, Rust,
    and C."""
    from prismpath.distribution import install
    layout = _floor_voice_layout()
    release_body = image()
    indep_floor = _floor_voice_table("cmd == 3 and p >= 2 and p <= 5 and w == 1")
    simple_floor = _floor_voice_table("cmd == 3 and p >= 2 and p <= 5")
    install_signers = [test_key("N1"), test_key("N2")]
    out = []

    def seal_release(kind: str, body: bytes, seq: int) -> List[dict]:
        release_id = release_of(body)
        common = {"targets": [kind], "seq": seq, "release": release_id, "replaces": "", "widens": True}
        statement = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1",
                                        "from": []})
        statement_doc = {**envelope_doc(body, **common), "artifact": "trust.widening",
                         "body_sha256": canon.sha256_hex(statement), "body_size": len(statement), "expires": 0,
                         "meta": {}}
        return [{"op": "stage", "sealed": env.seal(canon2.dumps(statement_doc), [test_key("A")]).hex(),
                 "body": statement.hex()},
                {"op": "stage", "sealed": env.seal(canon2.dumps(envelope_doc(body, **common)), [test_key("A")]).hex(),
                 "body": body.hex()},
                {"op": "commit", "seq": seq, "policy_sha256": canon.sha256_hex(body)}]

    def seal_ceiling(kind: str, tables: List[bytes], seq: int, *, replaces: str = "") -> dict:
        [(sealed, body)] = install.seal_set(install.CEILING, {"policy.list": install.ceiling_body(tables)},
                                            stream=STREAM, seq=seq, target=kind, signers=install_signers,
                                            replaces=replaces, widens=False, not_before=NOT_BEFORE)
        return {"op": "stage", "sealed": sealed.hex(), "body": body.hex()}

    def seal_floor(kind: str, body: bytes, seq: int, *, rate=None, purpose=None, check=True) -> dict:
        [(sealed, payload)] = install.seal_set(
            install.FLOOR, {"policy.ppt": body}, stream=STREAM, seq=seq, target=kind, signers=install_signers,
            widens=True, not_before=NOT_BEFORE, rate=rate, layout=layout, purpose=purpose, check=check,
            metas={"policy.ppt": {**image_meta(body), "command": 0}})
        return {"op": "stage", "sealed": sealed.hex(), "body": payload.hex()}

    req_hex = _floor_voice_regs(3, 4, 1, 0).hex()

    # Case 311: matched floor rule with stale independent field on host (P, R).
    host_anchor = _floor_voice_anchor("host", layout)
    steps_311 = [
        seal_ceiling("host", [release_body, indep_floor], 1),
        seal_floor("host", indep_floor, 1, purpose={"policy.ppt:0": "safe"}),
        *seal_release("host", release_body, 1),
        {"op": "ask", "at": NOW, "regs": req_hex, "ages": {"2": 31}},
    ]
    entry_311 = {"case": 311, "name": "311_stale_independent_field", "runs_on": spec[311]["runs_on"],
                 "kind": "host", "now": NOW, "layout": layout.hex(), "anchor": host_anchor.hex(),
                 "steps": steps_311}
    entry_311["expect"] = replay_floor_voice(entry_311)
    assert entry_311["expect"]["floor_unable_cause"] == "dist:floor-unable"
    assert entry_311["expect"]["unable_events"] == 1 and entry_311["expect"]["unable_count"] == 1
    out.append(entry_311)

    # Case 312: ten unable requests for one rule in one interval -> 1 event 15, count 10, then next interval -> 2, 11.
    steps_312 = [
        seal_ceiling("host", [release_body, indep_floor], 1),
        seal_floor("host", indep_floor, 1, purpose={"policy.ppt:0": "safe"}),
        *seal_release("host", release_body, 1),
        *[{"op": "ask", "at": NOW, "regs": req_hex, "ages": {"2": 31}} for _ in range(10)],
        {"op": "ask", "at": NOW + 30, "regs": req_hex, "ages": {}},
    ]
    entry_312 = {"case": 312, "name": "312_ten_unable_in_one_interval", "runs_on": spec[312]["runs_on"],
                 "kind": "host", "now": NOW, "layout": layout.hex(), "anchor": host_anchor.hex(),
                 "steps": steps_312}
    entry_312["expect"] = replay_floor_voice(entry_312)
    assert entry_312["expect"]["unable_events"] == 2 and entry_312["expect"]["unable_count"] == 11
    out.append(entry_312)

    # Case 313: mesh floor with spent rate (P, C).
    mesh_anchor = _floor_voice_anchor("mesh", layout)
    steps_313 = [
        seal_ceiling("mesh", [release_body, simple_floor], 1),
        seal_floor("mesh", simple_floor, 1, rate={"allows": 1, "window": 600}, purpose={"policy.ppt:0": "safe"}),
        *seal_release("mesh", release_body, 1),
        {"op": "ask", "at": NOW, "regs": req_hex, "ages": {"2": 1}},
        {"op": "ask", "at": NOW, "regs": req_hex, "ages": {"2": 1}},
    ]
    entry_313 = {"case": 313, "name": "313_mesh_floor_rate_spent", "runs_on": spec[313]["runs_on"],
                 "kind": "mesh", "now": NOW, "layout": layout.hex(), "anchor": mesh_anchor.hex(),
                 "steps": steps_313}
    entry_313["expect"] = replay_floor_voice(entry_313)
    assert entry_313["expect"]["floor_unable_reason"] == "rate_spent"
    assert entry_313["expect"]["unable_events"] == 1 and entry_313["expect"]["unable_count"] == 1
    out.append(entry_313)

    # Case 314: floor rule without purpose refused by sealer and controller with dist:floor-broad (P).
    ceiling_314 = seal_ceiling("host", [release_body, simple_floor], 1)
    unpurposed_314 = seal_floor("host", simple_floor, 1, purpose=None, check=False)
    entry_314 = {"case": 314, "name": "314_floor_rule_without_purpose", "runs_on": spec[314]["runs_on"],
                 "kind": "host", "now": NOW, "layout": layout.hex(), "anchor": host_anchor.hex(),
                 "floor_body": simple_floor.hex(), "steps": [ceiling_314, unpurposed_314]}
    entry_314["expect"] = replay_floor_voice(entry_314)
    assert entry_314["expect"] == {"sealer_cause": "dist:floor-broad", "controller_cause": "dist:floor-broad"}
    out.append(entry_314)

    # Case 315: ceiling lapses release -> dist:above-ceiling, ceiling-triggered with witness, no state record witness.
    for kind, runs_on, anchor_bytes in (("host", ["P", "R"], host_anchor), ("mesh", ["P", "C"], mesh_anchor)):
        first_ceiling_hash = canon.sha256_hex(install.ceiling_body([release_body, simple_floor]))
        steps_315 = [
            seal_ceiling(kind, [release_body, simple_floor], 1),
            seal_floor(kind, simple_floor, 1, purpose={"policy.ppt:0": "safe"}),
            *seal_release(kind, release_body, 1),
            seal_ceiling(kind, [simple_floor], 2, replaces=first_ceiling_hash),
        ]
        suffix = "" if kind == "host" else f"_on_{kind}"
        entry_315 = {"case": 315, "name": f"315_ceiling_lapses_release{suffix}", "runs_on": runs_on,
                     "kind": kind, "now": NOW, "layout": layout.hex(), "anchor": anchor_bytes.hex(),
                     "steps": steps_315}
        entry_315["expect"] = replay_floor_voice(entry_315)
        assert entry_315["expect"]["lapse_cause"] == "dist:above-ceiling"
        assert entry_315["expect"]["ceiling_triggered"] is True
        assert entry_315["expect"]["witness_body_sha256"] == canon.sha256_hex(release_body)
        assert entry_315["expect"]["witness_in_state_record"] is False
        out.append(entry_315)

    return out


def replay_reconcile_deadline(entry: dict, *, with_controller: bool = False) -> dict:
    """Replay one reconcile deadline conformance case on the Python host enforcement point."""
    import tempfile
    from prismpath.distribution import controller as controller_module
    from prismpath.distribution import state_record
    from prismpath.distribution.adapters.host import HostAdapter
    from prismpath.distribution.pep import Pep
    from prismpath.hotswap.policy_host import PolicyHost
    from prismpath.ledgers.audit_log import AuditLog
    from prismpath.ledgers.root_statement import InstanceKey

    class CorpusHostAdapter(HostAdapter):
        def __init__(self, host, layout_bytes: bytes):
            super().__init__(host)
            self.floor_layout = layout_bytes
            self.fail_withdraw = False

        def deactivate(self, cause: str) -> None:
            if self.fail_withdraw:
                raise RuntimeError("injected withdrawal failure")
            super().deactivate(cause)

    with tempfile.TemporaryDirectory() as state_dir:
        clock = [int(entry["now"])]
        instance_private = test_key("I")
        instance_key = InstanceKey(instance_private, public_raw(instance_private))
        layout_bytes = bytes.fromhex(entry["layout"])
        host = PolicyHost(state_dir, [], dict(QUALIFICATION), instance_key=instance_key)
        adapter = CorpusHostAdapter(host, layout_bytes)
        pep = Pep(state_dir, adapter, instance_key, lambda: clock[0])
        anchor_bytes = bytes.fromhex(entry["anchor"])
        fingerprint = pep.provision(anchor_bytes)
        pep.confirm(fingerprint)
        pep.drain()

        controller = None
        if with_controller:
            ctrl_private = test_key("C")
            ctrl_key = InstanceKey(ctrl_private, public_raw(ctrl_private))
            controller = controller_module.Controller(
                str(Path(state_dir) / "controller"), ctrl_key, clock=lambda: clock[0])
            controller.add_anchor(anchor_bytes, qualification=dict(QUALIFICATION), layout=layout_bytes)
            controller.enroll(instance_key.public_raw, kind="host", stream=STREAM, group="fleet")

        before_deadline_state = None
        lapse_event = None
        lapse_cause = None
        after_deadline_status = None
        for step in entry["steps"]:
            if "at" in step:
                clock[0] = int(step["at"])
            operation = step["op"]
            if operation == "stage":
                pep.stage(bytes.fromhex(step["sealed"]), bytes.fromhex(step["body"]))
            elif operation == "commit":
                pep.commit(STREAM, step["seq"], step["policy_sha256"])
            elif operation == "fail_withdraw":
                adapter.fail_withdraw = True
            elif operation == "lapse":
                pep.lapse(step["cause"])
            elif operation == "tick":
                pep.tick()
                if step.get("check") == "before_deadline":
                    before_deadline_state = pep.state()
            for raw_record in pep.drain():
                parsed = state_record.read(raw_record, instance_key.public_raw)
                if controller is not None:
                    controller.receive(raw_record)
                if parsed.event in ("lapsed", "fallback") and parsed.state == "contained":
                    lapse_event = parsed.event
                    lapse_cause = parsed.cause
                    after_deadline_status = parsed.status & 0x0F

        deadline_seconds, deadline_defaulted = pep.reconcile_deadline()
        audit_events = AuditLog(str(Path(state_dir) / "dist" / "audit.log")).events
        timeout_events = [event for event in audit_events if event["action"] == "reconcile-timeout"]
        contained_events = [event for event in audit_events if event["action"] == "contained"]
        errors_recorded = bool(
            timeout_events and contained_events
            and timeout_events[-1]["data"].get("errors")
            and contained_events[-1]["data"].get("errors"))
        result = {
            "reconcile_deadline": deadline_seconds,
            "reconcile_defaulted": deadline_defaulted,
            "before_deadline_state": before_deadline_state,
            "after_deadline_state": pep.state(),
            "after_deadline_status": after_deadline_status,
            "lapse_event": lapse_event,
            "lapse_cause": lapse_cause,
            "audit_reconcile_timeout": bool(timeout_events),
            "audit_contained": bool(contained_events),
            "audit_errors_recorded": errors_recorded,
        }
        if controller is not None:
            result["controller_findings"] = sorted(controller.fleet()["peps"][0]["findings"].keys())
        return result


def build_reconcile_deadline(spec: Dict[int, dict]) -> List[dict]:
    """Conformance case 316 for a host withdrawal failing past the reconcile deadline."""
    from prismpath.distribution import install
    from prismpath.kernel import causes

    layout = _floor_voice_layout()
    release_body = image()
    floor_body = _floor_voice_table("cmd == 3 and p >= 2 and p <= 5")
    install_signers = [test_key("N1"), test_key("N2")]
    host_anchor = _floor_voice_anchor("host", layout)

    [(ceiling_sealed, ceiling_body)] = install.seal_set(
        install.CEILING, {"policy.list": install.ceiling_body([release_body, floor_body])},
        stream=STREAM, seq=1, target="host", signers=install_signers, widens=False, not_before=NOT_BEFORE)
    [(floor_sealed, floor_payload)] = install.seal_set(
        install.FLOOR, {"policy.ppt": floor_body}, stream=STREAM, seq=1, target="host", signers=install_signers,
        widens=True, not_before=NOT_BEFORE, layout=layout, purpose={"policy.ppt:0": "safe"}, reconcile=60,
        metas={"policy.ppt": {**image_meta(floor_body), "command": 0}})

    release_id = release_of(release_body)
    common = {"targets": ["host"], "seq": 1, "release": release_id, "replaces": "", "widens": True}
    widening_body = canon.canon2_bytes({
        canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": []})
    widening_doc = {
        **envelope_doc(release_body, **common), "artifact": "trust.widening",
        "body_sha256": canon.sha256_hex(widening_body), "body_size": len(widening_body), "expires": 0, "meta": {}}
    steps = [
        {"op": "stage", "sealed": ceiling_sealed.hex(), "body": ceiling_body.hex()},
        {"op": "stage", "sealed": floor_sealed.hex(), "body": floor_payload.hex()},
        {"op": "stage", "sealed": env.seal(canon2.dumps(widening_doc), [test_key("A")]).hex(),
         "body": widening_body.hex()},
        {"op": "stage", "sealed": env.seal(canon2.dumps(envelope_doc(release_body, **common)), [test_key("A")]).hex(),
         "body": release_body.hex()},
        {"op": "commit", "seq": 1, "policy_sha256": canon.sha256_hex(release_body)},
        {"op": "fail_withdraw", "at": NOW},
        {"op": "lapse", "at": NOW, "cause": "dist:expired"},
        {"op": "tick", "at": NOW + 59, "check": "before_deadline"},
        {"op": "tick", "at": NOW + 60},
    ]
    entry = {
        "case": 316,
        "name": "316_host_withdrawal_fails_past_reconcile",
        "runs_on": spec[316]["runs_on"],
        "kind": "host",
        "now": NOW,
        "layout": layout.hex(),
        "anchor": host_anchor.hex(),
        "steps": steps,
    }
    entry["expect"] = replay_reconcile_deadline(entry)
    timeout_cause = causes.name(causes.DIST_RECONCILE_TIMEOUT)
    assert entry["expect"]["lapse_cause"] == timeout_cause
    assert entry["expect"]["after_deadline_status"] == 4
    assert entry["expect"]["audit_reconcile_timeout"] is True
    assert entry["expect"]["audit_contained"] is True
    return [entry]


def build() -> dict:
    spec = spec_cases()
    cases = build_cases("host", spec) + build_cases("mesh", spec)
    release_ids = []
    three = [("policy.core", canon.sha256_hex(b"core")), ("egress.hosts", canon.sha256_hex(b"[]")),
             ("sandbox.profile", canon.sha256_hex(b"profile"))]
    for name, artifacts in (("three_artifacts", three),
                            ("one_body_changed", three[:2] + [("sandbox.profile", canon.sha256_hex(b"profile2"))])):
        release_ids.append({"case": 115, "name": f"115_{name}", "runs_on": spec[115]["runs_on"],
                            "artifacts": [list(pair) for pair in artifacts], "release": env.release_id(artifacts)})
    assert release_ids[0]["release"] != release_ids[1]["release"]

    return {"format": "prismpath.dist-corpus/1", "spec": "docs/design/spec-policy-distribution.md",
            "note": "Each case is bytes in and the Python verifier's result out. Every implementation named in "
                    "runs_on replays it and must report exactly the expected cause, unchanged flag, time floor "
                    "and envelope id. Keys come from fixed seeds (gen_distribution_corpus.test_key).",
            "cases": cases + build_kind_domain(spec), "release_ids": release_ids, "frames": build_frames(spec, cases),
            "widening": build_widening(spec), "commits": build_commits(spec),
            "floor_voice": build_floor_voice(spec),
            "reconcile_deadline": build_reconcile_deadline(spec)}


def main() -> int:
    doc = build()
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(f"wrote {OUT}  ({len(doc['cases'])} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
