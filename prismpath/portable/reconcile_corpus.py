# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Conformance case 316 generator and replay for the reconcile deadline."""
from pathlib import Path
import tempfile
from typing import Dict, List

from prismpath import canon
from prismpath.distribution import controller as controller_module
from prismpath.distribution import envelope as env
from prismpath.distribution import floor as floors
from prismpath.distribution import install, state_record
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


def replay_reconcile_deadline(entry: dict, *, with_controller: bool = False) -> dict:
    """Replay one reconcile deadline conformance case on the Python host enforcement point."""
    from prismpath.portable import gen_distribution_corpus as corpus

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
        instance_private = corpus.test_key("I")
        instance_key = InstanceKey(instance_private, corpus.public_raw(instance_private))
        layout_bytes = bytes.fromhex(entry["layout"])
        host = PolicyHost(state_dir, [], dict(corpus.QUALIFICATION), instance_key=instance_key)
        adapter = CorpusHostAdapter(host, layout_bytes)
        enforcement_point = Pep(state_dir, adapter, instance_key, lambda: clock[0])
        anchor_bytes = bytes.fromhex(entry["anchor"])
        fingerprint = enforcement_point.provision(anchor_bytes)
        enforcement_point.confirm(fingerprint)
        enforcement_point.drain()

        controller = None
        if with_controller:
            ctrl_private = corpus.test_key("C")
            ctrl_key = InstanceKey(ctrl_private, corpus.public_raw(ctrl_private))
            controller = controller_module.Controller(
                str(Path(state_dir) / "controller"), ctrl_key, clock=lambda: clock[0])
            controller.add_anchor(anchor_bytes, qualification=dict(corpus.QUALIFICATION), layout=layout_bytes)
            controller.enroll(instance_key.public_raw, kind="host", stream=corpus.STREAM, group="fleet")

        before_deadline_state = None
        lapse_event = None
        lapse_cause = None
        after_deadline_status = None
        for step in entry["steps"]:
            if "at" in step:
                clock[0] = int(step["at"])
            operation = step["op"]
            if operation == "stage":
                enforcement_point.stage(bytes.fromhex(step["sealed"]), bytes.fromhex(step["body"]))
            elif operation == "commit":
                enforcement_point.commit(corpus.STREAM, step["seq"], step["policy_sha256"])
            elif operation == "fail_withdraw":
                adapter.fail_withdraw = True
            elif operation == "lapse":
                enforcement_point.lapse(step["cause"])
            elif operation == "tick":
                enforcement_point.tick()
                if step.get("check") == "before_deadline":
                    before_deadline_state = enforcement_point.state()
            for raw_record in enforcement_point.drain():
                parsed = state_record.read(raw_record, instance_key.public_raw)
                if controller is not None:
                    controller.receive(raw_record)
                if parsed.event in ("lapsed", "fallback") and parsed.state == "contained":
                    lapse_event = parsed.event
                    lapse_cause = parsed.cause
                    after_deadline_status = parsed.status & 0x0F

        deadline_seconds, deadline_defaulted = enforcement_point.reconcile_deadline()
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
            "after_deadline_state": enforcement_point.state(),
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
    from prismpath.portable import gen_distribution_corpus as corpus

    layout = build_host_layout()
    release_body = corpus.image()
    floor_body = compile_narrow_floor("cmd == 3 and p >= 2 and p <= 5")
    install_signers = [corpus.test_key("N1"), corpus.test_key("N2")]
    host_anchor = build_host_anchor(
        layout, test_key=corpus.test_key, public_raw=corpus.public_raw,
        stream=corpus.STREAM, qualification=corpus.QUALIFICATION,
    )

    [(ceiling_sealed, ceiling_body)] = install.seal_set(
        install.CEILING, {"policy.list": install.ceiling_body([release_body, floor_body])},
        stream=corpus.STREAM, seq=1, target="host", signers=install_signers, widens=False,
        not_before=corpus.NOT_BEFORE)
    [(floor_sealed, floor_payload)] = install.seal_set(
        install.FLOOR, {"policy.ppt": floor_body}, stream=corpus.STREAM, seq=1, target="host",
        signers=install_signers, widens=True, not_before=corpus.NOT_BEFORE, layout=layout,
        purpose={"policy.ppt:0": "safe"}, reconcile=60,
        metas={"policy.ppt": {**corpus.image_meta(floor_body), "command": 0}})

    release_id = corpus.release_of(release_body)
    common = {"targets": ["host"], "seq": 1, "release": release_id, "replaces": "", "widens": True}
    widening_body = canon.canon2_bytes({
        canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": []})
    widening_doc = {
        **corpus.envelope_doc(release_body, **common), "artifact": "trust.widening",
        "body_sha256": canon.sha256_hex(widening_body), "body_size": len(widening_body), "expires": 0, "meta": {}}
    steps = [
        {"op": "stage", "sealed": ceiling_sealed.hex(), "body": ceiling_body.hex()},
        {"op": "stage", "sealed": floor_sealed.hex(), "body": floor_payload.hex()},
        {"op": "stage", "sealed": env.seal(canon2.dumps(widening_doc), [corpus.test_key("A")]).hex(),
         "body": widening_body.hex()},
        {"op": "stage", "sealed": env.seal(canon2.dumps(corpus.envelope_doc(release_body, **common)),
                                           [corpus.test_key("A")]).hex(),
         "body": release_body.hex()},
        {"op": "commit", "seq": 1, "policy_sha256": canon.sha256_hex(release_body)},
        {"op": "fail_withdraw", "at": corpus.NOW},
        {"op": "lapse", "at": corpus.NOW, "cause": EXPIRED},
        {"op": "tick", "at": corpus.NOW + 59, "check": "before_deadline"},
        {"op": "tick", "at": corpus.NOW + 60},
    ]
    entry = {
        "case": 316,
        "name": "316_host_withdrawal_fails_past_reconcile",
        "runs_on": spec[316]["runs_on"],
        "kind": "host",
        "now": corpus.NOW,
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
