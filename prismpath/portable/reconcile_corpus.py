# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The reconcile deadline conformance cases, their generator and their Python replay.

Case 316 is a `host` withdrawal that fails past `reconcile`, 317 a reset that fails and then works, 320 a restart
midway and a high epoch statement that do not move the deadline, and 321 a commit in `contained` with and without a
widening statement whose `from` is empty (spec-policy-distribution.md, section 9.5, C14 to C17). Each entry is a list
of steps on one `host` PEP, and its result is a summary of the deadline and a trace of every state record each step
sent, which the Rust replay in prismpath-hotswap-rs/tests/test_distribution_conformance.rs must give byte for byte."""
from pathlib import Path
import tempfile
from typing import Dict, List, Optional

from prismpath import canon
from prismpath.distribution import controller as controller_module
from prismpath.distribution import envelope as env
from prismpath.distribution import floor as floors
from prismpath.distribution import install, state_record
from prismpath.distribution import statement as statements
from prismpath.distribution import trust as trust_module
from prismpath.distribution.adapters.host import HostAdapter
from prismpath.distribution.pep import EXPIRED, Pep
from prismpath.hotswap.policy_host import PolicyHost
from prismpath.kernel import canon2, causes, ppt_compile
from prismpath.ledgers.audit_log import AuditLog
from prismpath.ledgers.root_statement import InstanceKey


def build_host_layout() -> bytes:
    """Layout used by the reconcile deadline host conformance case."""
    return floors.layout_body([
        {"name": "cmd", "register": 0, "role": "command", "min": 0, "max": 255, "stale": 0},
        {"name": "p", "register": 1, "role": "parameter", "min": 0, "max": 100, "stale": 0},
        {"name": "w", "register": 2, "role": "independent", "min": 0, "max": 1, "stale": 5},
        {"name": "q", "register": 3, "role": "proposer", "min": 0, "max": 1, "stale": 0},
    ])


def compile_narrow_floor(*conditions: str) -> bytes:
    """Compile a narrow single-decision-node table over cmd, p, w, and q."""
    table_image = ppt_compile.TableImage(max_steps=1)
    for index, name in enumerate(("cmd", "p", "w", "q")):
        table_image.fields[name] = index
    table_image.nodes = [
        ("p", [(1, condition, table_image.compile_condition("when " + condition)) for condition in conditions]),
        ("t", []),
    ]
    table_image.start = 0
    return table_image.serialize()


def build_host_anchor(layout: bytes, *, test_key, public_raw, stream: str, qualification: dict) -> bytes:
    """Build the host trust anchor bound to the target kind domain and floor layout."""
    with tempfile.TemporaryDirectory() as state_dir:
        instance_private = test_key("I")
        instance_key = InstanceKey(instance_private, public_raw(instance_private))
        host = PolicyHost(state_dir, [], dict(qualification), instance_key=instance_key)
        adapter = HostAdapter(host)
        adapter.floor_layout = layout
        domain = install.domain_sha256(adapter)
    part = install.anchor_part(
        [public_raw(test_key(name)) for name in ("N1", "N2")],
        threshold=2, operators=[], seq=0, domain=domain,
    )
    return trust_module.anchor_bytes(
        [public_raw(test_key("A"))], target="host", stream=stream,
        controller=public_raw(test_key("C")), install=part,
    )


FAILURES = ("activate", "withdraw", "reset")


class CorpusHostAdapter(HostAdapter):
    """The host adapter whose install, withdrawal and reset fail while the step named in `failing` says so. The
    switches live outside the adapter so a restart keeps them."""

    def __init__(self, host, layout_bytes: bytes, failing: Dict[str, bool]):
        super().__init__(host)
        self.floor_layout = layout_bytes
        self.failing = failing

    def activate(self, release) -> None:
        if self.failing["activate"]:
            raise RuntimeError("injected install failure")
        super().activate(release)

    def deactivate(self, cause: str) -> None:
        if self.failing["withdraw"]:
            raise RuntimeError("injected withdrawal failure")
        super().deactivate(cause)

    def reset(self, fallback, cause: str, *, floor=None) -> None:
        if self.failing["reset"]:
            raise RuntimeError("injected reset failure")
        super().reset(fallback, cause, floor=floor)


def open_host_pep(state_dir: str, layout_bytes: bytes, failing: Dict[str, bool], clock: List[int]) -> Pep:
    """A host PEP over `state_dir`, opened as a start opens it, with the fixed instance key."""
    from prismpath.portable import gen_distribution_corpus as corpus

    instance_private = corpus.test_key("I")
    instance_key = InstanceKey(instance_private, corpus.public_raw(instance_private))
    host = PolicyHost(state_dir, [], dict(corpus.QUALIFICATION), instance_key=instance_key)
    return Pep(state_dir, CorpusHostAdapter(host, layout_bytes, failing), instance_key, lambda: clock[0])


def record_summary(parsed: state_record.StateRecord) -> dict:
    """What the trace keeps of one state record: its event, state, status, cause, the running release H14 names and
    the floor's unable count."""
    reconciling = parsed.reconciling
    installed = parsed.install
    return {"event": parsed.event, "state": parsed.state, "status": parsed.status & 0x0F, "fallback": parsed.fallback,
            "cause": parsed.cause, "running_seq": reconciling.running_seq if reconciling is not None else None,
            "unable": installed.unable if installed is not None else None}


def run_step(enforcement_point: Pep, step: dict, failing: Dict[str, bool]) -> Optional[dict]:
    """Make one step on the PEP. Returns what a step that sends no record of its own reports, else None."""
    from prismpath.portable import gen_distribution_corpus as corpus

    operation = step["op"]
    if operation == "stage":
        enforcement_point.stage(bytes.fromhex(step["sealed"]), bytes.fromhex(step["body"]))
    elif operation == "commit":
        enforcement_point.commit(corpus.STREAM, step["seq"], step["policy_sha256"])
    elif operation == "fail_withdraw":
        failing["withdraw"] = True
    elif operation == "runtime":
        failing.update({name: name in step["fail"] for name in FAILURES})
    elif operation == "lapse":
        enforcement_point.lapse(step["cause"])
    elif operation == "tick":
        enforcement_point.tick()
    elif operation == "rollback":
        enforcement_point.rollback()
    elif operation == "statement":
        return {"taken": enforcement_point.take_statement(bytes.fromhex(step["statement"]))}
    elif operation == "decide":
        decision = enforcement_point.decide(lambda: "release")
        return {"decided": decision["decision"] is not None, "cause": decision.get("cause"), "basis": decision.get("basis")}
    elif operation != "restart":
        raise ValueError(f"unexpected reconcile deadline step {operation}")
    return None


def audit_summary(state_dir: str) -> dict:
    """C17: whether the ledger holds `reconcile-timeout` and `contained`, and whether both carry runtime errors."""
    audit_events = AuditLog(str(Path(state_dir) / "dist" / "audit.log")).events
    timeout_events = [event for event in audit_events if event["action"] == "reconcile-timeout"]
    contained_events = [event for event in audit_events if event["action"] == "contained"]
    return {
        "audit_reconcile_timeout": bool(timeout_events),
        "audit_contained": bool(contained_events),
        "audit_errors_recorded": bool(
            timeout_events and contained_events
            and timeout_events[-1]["data"].get("errors")
            and contained_events[-1]["data"].get("errors")),
    }


def replay_reconcile_deadline(entry: dict, *, with_controller: bool = False) -> dict:
    """Replay one reconcile deadline conformance case on the Python host enforcement point."""
    from prismpath.portable import gen_distribution_corpus as corpus

    with tempfile.TemporaryDirectory() as state_dir:
        clock = [int(entry["now"])]
        failing = {name: False for name in FAILURES}
        layout_bytes = bytes.fromhex(entry["layout"])
        enforcement_point = open_host_pep(state_dir, layout_bytes, failing, clock)
        anchor_bytes = bytes.fromhex(entry["anchor"])
        enforcement_point.confirm(enforcement_point.provision(anchor_bytes))
        enforcement_point.drain()
        instance_public = enforcement_point.instance_key.public_raw

        controller = None
        if with_controller:
            ctrl_private = corpus.test_key("C")
            ctrl_key = InstanceKey(ctrl_private, corpus.public_raw(ctrl_private))
            controller = controller_module.Controller(
                str(Path(state_dir) / "controller"), ctrl_key, clock=lambda: clock[0])
            controller.add_anchor(anchor_bytes, qualification=dict(corpus.QUALIFICATION), layout=layout_bytes)
            controller.enroll(instance_public, kind="host", stream=corpus.STREAM, group="fleet")

        summary = {"before_deadline_state": None, "lapse_event": None, "lapse_cause": None,
                   "after_deadline_status": None}
        trace = []
        for step in entry["steps"]:
            if "at" in step:
                clock[0] = int(step["at"])
            if step["op"] == "restart":
                enforcement_point = open_host_pep(state_dir, layout_bytes, failing, clock)
            said = run_step(enforcement_point, step, failing)
            if step.get("check") == "before_deadline":
                summary["before_deadline_state"] = enforcement_point.state()
            records = []
            for raw_record in enforcement_point.drain():
                parsed = state_record.read(raw_record, instance_public)
                if controller is not None:
                    controller.receive(raw_record)
                if parsed.event in ("lapsed", "fallback") and parsed.state == "contained":
                    summary.update(lapse_event=parsed.event, lapse_cause=parsed.cause,
                                   after_deadline_status=parsed.status & 0x0F)
                records.append(record_summary(parsed))
            trace.append({"op": step["op"], "state": enforcement_point.state(), "records": records,
                          **({"said": said} if said is not None else {})})

        deadline_seconds, deadline_defaulted = enforcement_point.reconcile_deadline()
        result = {
            "reconcile_deadline": deadline_seconds,
            "reconcile_defaulted": deadline_defaulted,
            **summary,
            "after_deadline_state": enforcement_point.state(),
            **audit_summary(state_dir),
            "trace": trace,
        }
        if controller is not None:
            result["controller_findings"] = sorted(controller.fleet()["peps"][0]["findings"].keys())
        return result


def widening_step(body: bytes, *, seq: int, replaces: str, froms: List[str]) -> dict:
    """The stage step of a `trust.widening` statement for the `policy.ppt` release of `body`, whose `from` is
    `froms`."""
    from prismpath.portable import gen_distribution_corpus as corpus

    widening_body = canon.canon2_bytes({
        canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": list(froms)})
    common = {"targets": ["host"], "seq": seq, "release": corpus.release_of(body), "replaces": replaces, "widens": True}
    widening_doc = {
        **corpus.envelope_doc(body, **common), "artifact": "trust.widening",
        "body_sha256": canon.sha256_hex(widening_body), "body_size": len(widening_body), "expires": 0, "meta": {}}
    return {"op": "stage", "sealed": env.seal(canon2.dumps(widening_doc), [corpus.test_key("A")]).hex(),
            "body": widening_body.hex()}


def release_step(body: bytes, *, seq: int, replaces: str, widens: bool) -> dict:
    """The stage step of the `policy.ppt` release of `body`."""
    from prismpath.portable import gen_distribution_corpus as corpus

    common = {"targets": ["host"], "seq": seq, "release": corpus.release_of(body), "replaces": replaces, "widens": widens}
    return {"op": "stage", "sealed": env.seal(canon2.dumps(corpus.envelope_doc(body, **common)),
                                              [corpus.test_key("A")]).hex(), "body": body.hex()}


def commit_steps(body: bytes, *, seq: int, replaces: str, at: Optional[int] = None) -> List[dict]:
    """Stage the release of `body` with a widening statement whose `from` is empty, then commit it."""
    commit = {"op": "commit", "seq": seq, "policy_sha256": canon.sha256_hex(body), **({"at": at} if at else {})}
    return [widening_step(body, seq=seq, replaces=replaces, froms=[]),
            release_step(body, seq=seq, replaces=replaces, widens=True), commit]


def second_release() -> bytes:
    """A release other than `corpus.image()`, inside the same ceiling, for a commit that switches the runtime."""
    return ppt_compile.compile_predicate("when x >= 7").serialize()


def install_steps(reconcile_seconds: int) -> List[dict]:
    """Stage a ceiling over both releases and an action floor whose signed `reconcile` is `reconcile_seconds`."""
    from prismpath.portable import gen_distribution_corpus as corpus

    floor_body = compile_narrow_floor("cmd == 3 and p >= 2 and p <= 5")
    install_signers = [corpus.test_key("N1"), corpus.test_key("N2")]
    [(ceiling_sealed, ceiling_body)] = install.seal_set(
        install.CEILING, {"policy.list": install.ceiling_body([corpus.image(), second_release(), floor_body])},
        stream=corpus.STREAM, seq=1, target="host", signers=install_signers, widens=False,
        not_before=corpus.NOT_BEFORE)
    [(floor_sealed, floor_payload)] = install.seal_set(
        install.FLOOR, {"policy.ppt": floor_body}, stream=corpus.STREAM, seq=1, target="host",
        signers=install_signers, widens=True, not_before=corpus.NOT_BEFORE, layout=build_host_layout(),
        purpose={"policy.ppt:0": "safe"}, reconcile=reconcile_seconds,
        metas={"policy.ppt": {**corpus.image_meta(floor_body), "command": 0}})
    return [{"op": "stage", "sealed": ceiling_sealed.hex(), "body": ceiling_body.hex()},
            {"op": "stage", "sealed": floor_sealed.hex(), "body": floor_payload.hex()}]


def committed_steps(reconcile_seconds: int) -> List[dict]:
    """The bounds, then release 1 committed while the runtime works."""
    from prismpath.portable import gen_distribution_corpus as corpus

    return install_steps(reconcile_seconds) + commit_steps(corpus.image(), seq=1, replaces="")


def reconciling_steps(reconcile_seconds: int, *failures: str) -> List[dict]:
    """Release 1 committed, then the commit of release 2 at NOW whose install and withdrawal fail, so the PEP
    enters `reconciling` at NOW naming release 1 as the running release (C6, C10)."""
    from prismpath.portable import gen_distribution_corpus as corpus

    return (committed_steps(reconcile_seconds)
            + [{"op": "runtime", "fail": ["activate", "withdraw", *failures], "at": corpus.NOW}]
            + commit_steps(second_release(), seq=2, replaces=canon.sha256_hex(corpus.image())))


def high_epoch_statement() -> str:
    """H9: a controller statement for the stream with an epoch id far above any the PEP holds."""
    from prismpath.portable import gen_distribution_corpus as corpus

    controller_private = corpus.test_key("C")
    controller_key = InstanceKey(controller_private, corpus.public_raw(controller_private))
    statement = statements.Statement(stream=state_record.stream_prefix(corpus.STREAM), epoch=999_999, key_seq=0)
    return statements.build(statement, controller_key).hex()


def case_316_steps() -> List[dict]:
    """316: a host withdrawal that fails, past `reconcile`."""
    from prismpath.portable import gen_distribution_corpus as corpus

    return committed_steps(60) + [
        {"op": "fail_withdraw", "at": corpus.NOW},
        {"op": "lapse", "at": corpus.NOW, "cause": EXPIRED},
        {"op": "tick", "at": corpus.NOW + 59, "check": "before_deadline"},
        {"op": "tick", "at": corpus.NOW + 60},
    ]


def case_317_steps() -> List[dict]:
    """317: the reset fails at two ticks, each an AF13 notice naming the running release while every decision is
    refused, then works, and the PEP is contained (C15)."""
    from prismpath.portable import gen_distribution_corpus as corpus

    return reconciling_steps(60, "reset") + [
        {"op": "tick", "at": corpus.NOW + 59, "check": "before_deadline"},
        {"op": "tick", "at": corpus.NOW + 60},
        {"op": "decide"},
        {"op": "tick", "at": corpus.NOW + 120},
        {"op": "restart", "at": corpus.NOW + 150},
        {"op": "runtime", "fail": ["activate", "withdraw"]},
        {"op": "tick", "at": corpus.NOW + 180},
        {"op": "decide"},
    ]


def case_320_midway_steps() -> List[dict]:
    """320: a restart midway and a high epoch statement leave the deadline where entry set it (C14)."""
    from prismpath.portable import gen_distribution_corpus as corpus

    return reconciling_steps(120) + [
        {"op": "restart", "at": corpus.NOW + 60},
        {"op": "statement", "statement": high_epoch_statement()},
        {"op": "tick", "at": corpus.NOW + 119, "check": "before_deadline"},
        {"op": "tick", "at": corpus.NOW + 120},
    ]


def case_320_late_start_steps() -> List[dict]:
    """320: a start after the saved deadline times out though its runtime step would now work (C9, C14)."""
    from prismpath.portable import gen_distribution_corpus as corpus

    return reconciling_steps(120) + [
        {"op": "tick", "at": corpus.NOW + 60, "check": "before_deadline"},
        {"op": "runtime", "fail": []},
        {"op": "restart", "at": corpus.NOW + 200},
    ]


def case_321_steps() -> List[dict]:
    """321: in `contained` a rollback, a release that says it does not widen and one whose widening statement's
    `from` names a policy are refused, and a release with a widening statement whose `from` is empty commits (C16)."""
    from prismpath.portable import gen_distribution_corpus as corpus

    first, second = corpus.image(), second_release()
    return committed_steps(30) + commit_steps(second, seq=2, replaces=canon.sha256_hex(first)) + [
        {"op": "fail_withdraw", "at": corpus.NOW},
        {"op": "lapse", "at": corpus.NOW, "cause": EXPIRED},
        {"op": "tick", "at": corpus.NOW + 30},
        {"op": "runtime", "fail": []},
        {"op": "rollback"},
        release_step(first, seq=3, replaces=canon.sha256_hex(second), widens=False),
        widening_step(first, seq=4, replaces="", froms=[canon.sha256_hex(second)]),
        release_step(first, seq=4, replaces="", widens=True),
        {"op": "restart"},
        *commit_steps(first, seq=5, replaces=""),
        {"op": "decide"},
    ]


CASES = (
    (316, "316_host_withdrawal_fails_past_reconcile", case_316_steps),
    (317, "317_reset_fails_then_works", case_317_steps),
    (320, "320_restart_midway_and_a_high_epoch", case_320_midway_steps),
    (320, "320_start_after_the_deadline", case_320_late_start_steps),
    (321, "321_commit_in_contained", case_321_steps),
)


def build_reconcile_deadline(spec: Dict[int, dict]) -> List[dict]:
    """The reconcile deadline cases on a `host` PEP, each replayed here for its expected result."""
    from prismpath.portable import gen_distribution_corpus as corpus

    layout = build_host_layout()
    host_anchor = build_host_anchor(
        layout, test_key=corpus.test_key, public_raw=corpus.public_raw,
        stream=corpus.STREAM, qualification=corpus.QUALIFICATION,
    )
    entries = []
    for number, name, steps in CASES:
        entry = {"case": number, "name": name, "runs_on": spec[number]["runs_on"], "kind": "host",
                 "now": corpus.NOW, "layout": layout.hex(), "anchor": host_anchor.hex(), "steps": steps()}
        entry["expect"] = replay_reconcile_deadline(entry)
        entries.append(entry)
    timeout_cause = causes.name(causes.DIST_RECONCILE_TIMEOUT)
    first = entries[0]["expect"]
    assert first["lapse_cause"] == timeout_cause and first["after_deadline_status"] == 4
    assert first["audit_reconcile_timeout"] is True and first["audit_contained"] is True
    return entries
