# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Reconcile deadline policy, durable state, timeout containment, and controller tracking.

Holds the shared helpers for the action floor `reconcile` deadline, durable reconciling deadline and
contained state persistence, runtime reset and containment transitions, sealing CLI options, and
controller finding maintenance.
"""
from typing import Any, Callable, Dict, Mapping, Optional, Protocol, Tuple

from prismpath import canon
from prismpath.distribution import floor as floors
from prismpath.distribution import kinds, state_record
from prismpath.distribution.kinds import Refused
from prismpath.kernel import causes

DEFAULT_RECONCILE_SECONDS = 300
RECONCILING_KINDS = frozenset({"host", "agent", "xdp"})
RECONCILE_TIMEOUT = causes.name(causes.DIST_RECONCILE_TIMEOUT)
RECONCILE_FORMAT = "prismpath.dist-reconcile/1"
CONTAINED_FORMAT = "prismpath.dist-contained/1"
MAX_ERRORS = 32
REPORTED_KEYS = (
    "policy", "release", "seq", "floor", "trust_seq",
    "state", "event", "counter", "epoch",
    "reconcile", "reconcile_defaulted",
)


def effective_reconcile(envelopes: Optional[Mapping[str, Any]]) -> Tuple[int, bool]:
    """Return the reconcile deadline in seconds and whether it was defaulted because the action floor omitted it."""
    first = next(iter(envelopes.values()), None) if envelopes else None
    value = first.meta.get("reconcile") if first is not None else None
    if value is None:
        return DEFAULT_RECONCILE_SECONDS, True
    return int(value), False


def reconcile_longer(old_envelopes: Optional[Mapping[str, Any]], new_envelopes: Optional[Mapping[str, Any]]) -> bool:
    """Return whether the proposed action floor carries a longer reconcile deadline than the held action floor."""
    return effective_reconcile(new_envelopes)[0] > effective_reconcile(old_envelopes)[0]


def build_floor_meta(install_kind: str, floor_kind: str, *, rate: Optional[Mapping[str, int]],
                     answer_rate: Optional[Mapping[str, int]], purpose: Optional[Mapping[str, str]],
                     layout: Optional[bytes], reconcile: Optional[int]) -> Dict[str, Any]:
    """Validate and build the signed metadata map for an action floor install set."""
    if reconcile is not None and install_kind != floor_kind:
        raise Refused(kinds.BAD_FORMAT, "reconcile deadline belongs only on an action floor")
    if install_kind != floor_kind:
        return {}
    if reconcile is not None and not kinds.is_int(reconcile, 1, kinds.MAX_SEQ):
        raise Refused(kinds.BAD_FORMAT, "reconcile deadline must be a positive whole number of seconds")
    floor_meta: Dict[str, Any] = {
        **({"rate": dict(rate)} if rate else {}),
        **({"answer_rate": dict(answer_rate)} if answer_rate else {}),
        **({"purpose": dict(purpose)} if purpose is not None else {}),
        **({"reconcile": int(reconcile)} if reconcile is not None else {}),
    }
    if layout is not None:
        floor_meta["layout"] = canon.sha256_hex(layout)
    return floor_meta


def add_floor_install_arguments(parser: Any) -> None:
    """Register the action floor sealing options on the install subcommand parser."""
    parser.add_argument('--rate', default=None, metavar='ALLOWS/WINDOW',
                        help="a floor's signed rate of overrides (AF8)")
    parser.add_argument('--answer-rate', default=None, metavar='ALLOWS/WINDOW',
                        help="a floor's signed rate of operator allows (OP4)")
    parser.add_argument('--layout', default=None, metavar='FILE', help="a table floor's layout document (AF10)")
    parser.add_argument('--command', dest='command_register', type=int, default=None,
                        help="a table floor's command register (AF9)")
    parser.add_argument('--purpose', action='append', default=[], metavar='RULE=WORD',
                        help="signed purpose for each action floor rule, RULE=safe or RULE=recover, or one word for all")
    parser.add_argument('--reconcile', type=int, default=None, metavar='SECONDS',
                        help="action floor reconcile deadline in seconds before containment (default 300)")


def parse_floor_install_options(args: Any, kind: str, floor_kind: str,
                                parse_rate: Callable[[Optional[str]], Any]) -> Tuple[Dict[str, Any], Dict[str, Any], Optional[int]]:
    """Parse rate and reconcile options for an install set and raise Refused when invalid."""
    rates = {name: parse_rate(getattr(args, name)) for name in ("rate", "answer_rate")}
    reconcile_seconds = args.reconcile
    if reconcile_seconds is not None:
        if kind != floor_kind:
            raise Refused(kinds.BAD_FORMAT, "reconcile deadline belongs only on an action floor")
        if not kinds.is_int(reconcile_seconds, 1, kinds.MAX_SEQ):
            raise Refused(kinds.BAD_FORMAT, "reconcile deadline must be a positive whole number of seconds")
    floor_options = {**rates, **({"reconcile": reconcile_seconds} if reconcile_seconds is not None else {})}
    return rates, floor_options, reconcile_seconds


def deadline_fields(record: state_record.StateRecord) -> Dict[str, Any]:
    """Return the reported reconcile deadline fields decoded from a state record."""
    deadline = record.reconcile_deadline
    return {
        "reconcile": deadline.seconds if deadline is not None else None,
        "reconcile_defaulted": deadline.defaulted if deadline is not None else None,
    }


def update_reconciling_findings(member: Any, record: state_record.StateRecord, *, now: int, interval: int,
                                silent_after: int, file_finding: Callable[[Any, str, str], Any],
                                clear_finding: Callable[[Any, str], Any], reconciling_cause: str,
                                hex_fn: Callable[[bytes], str], floor_kind: str) -> None:
    """Update controller findings for reconciling state and post-deadline containment."""
    if record.state == "contained":
        file_finding(member, RECONCILE_TIMEOUT, "contained after reconcile deadline")
    else:
        clear_finding(member, RECONCILE_TIMEOUT)
    entry = record.reconciling
    if entry is None:
        member.reconciling_since = None
        member.last["running"] = None
        clear_finding(member, reconciling_cause)
        return
    if member.reconciling_since is None:
        member.reconciling_since = now
    running = entry.running_release != bytes(16)
    member.last["running"] = {
        "policy": hex_fn(entry.running_policy), "release": hex_fn(entry.running_release),
        "seq": entry.running_seq, "floor": hex_fn(entry.floor), "owed": entry.owed, "cause": entry.cause,
    }
    held = {bytes(16)} if member.install is None else set()
    for components in (member.install, member.install_previous):
        held_floor = components["sets"].get(floor_kind) if components else None
        if components:
            held.add(bytes.fromhex(held_floor[0])[:16] if held_floor else bytes(16))
    other_floor = bytes(entry.floor) not in held
    if running or other_floor or record.state == "locked":
        reason = (
            "the runtime may still run another release" if running else
            "the runtime holds another action floor" if other_floor else
            "a locked PEP whose runtime has not withdrawn"
        )
        file_finding(member, reconciling_cause, reason)
    elif now - member.reconciling_since >= silent_after * interval:
        file_finding(member, reconciling_cause, f"reconciling for {silent_after} intervals")


def load_state(store: Any) -> Tuple[Optional[int], bool, list, bool]:
    """Load persisted reconcile deadline and contained documents from the enforcement point store."""
    reconcile_since: Optional[int] = None
    reconcile_timed_out = False
    reconcile_errors: list = []
    contained = False
    if store.exists("reconcile.json"):
        try:
            reconcile_doc = store.read("reconcile.json", RECONCILE_FORMAT)
            since = reconcile_doc.get("since")
            timed_out = reconcile_doc.get("timed_out")
            errors = reconcile_doc.get("errors")
            if (kinds.is_int(since, 0, kinds.MAX_SEQ) and isinstance(timed_out, bool)
                    and isinstance(errors, list) and all(isinstance(item, str) for item in errors)):
                reconcile_since = since
                reconcile_timed_out = timed_out
                reconcile_errors = list(errors[-MAX_ERRORS:])
        except (Refused, KeyError, TypeError):
            pass
    if store.exists("contained.json"):
        try:
            store.read("contained.json", CONTAINED_FORMAT)
            contained = True
        except Refused:
            contained = True
    return reconcile_since, reconcile_timed_out, reconcile_errors, contained


def finish_leaving_contained(store: Any, contained: bool, holds_release: bool) -> bool:
    """C16: whether the PEP is `contained`. Only a commit makes a release active there, and it removes the contained
    document just after it writes the active record, so a start that finds both finishes that commit's way out
    rather than report status 4 over a release that decides."""
    if contained and holds_release:
        store.remove("contained.json")
        return False
    return contained


def append_error(errors: list, error: object) -> list:
    """Append a runtime error string to the bounded reconciling error list."""
    message = str(error)
    if message and (not errors or errors[-1] != message):
        errors.append(message)
        if len(errors) > MAX_ERRORS:
            return errors[-MAX_ERRORS:]
    return errors


def save_state(store: Any, provisioned: bool, since: Optional[int], timed_out: bool, errors: list) -> None:
    """Persist reconciling entry time, timeout flag, and runtime errors across restarts."""
    if provisioned and since is not None:
        store.write("reconcile.json", RECONCILE_FORMAT, {
            "since": since,
            "timed_out": timed_out,
            "errors": list(errors),
        })


def clear_state(store: Any) -> Tuple[None, bool, list]:
    """Remove durable reconciling deadline tracking once reconciling ends."""
    store.remove("reconcile.json")
    return None, False, []


def is_deadline_reached(reconcile_since: Optional[int], timed_out: bool, now: int, deadline_seconds: int) -> bool:
    """Return whether the reconcile deadline on the enforcement point clock has passed."""
    if reconcile_since is None:
        return False
    if timed_out:
        return True
    return now - reconcile_since >= deadline_seconds


def deadline_extension(target_kind: str, installed: Any, deadline_seconds: int, defaulted: bool) -> bytes:
    """Encode the reconcile deadline state record extension for reconciling target kinds."""
    if target_kind not in RECONCILING_KINDS:
        return b""
    if installed.record is None and not installed.record_lost:
        return b""
    return state_record.ReconcileDeadlineEntry(seconds=deadline_seconds, defaulted=defaulted).extension()


def first_floor_rule(target_kind: str, held_floor: Any) -> Tuple[str, Optional[str]]:
    """Return the first rule identifier and signed purpose of the held action floor."""
    meta = next(iter(held_floor.envelopes.values())).meta if held_floor and held_floor.envelopes else {}
    rule_keys = (
        floors.floor_rules(target_kind, next(iter(held_floor.bodies)), next(iter(held_floor.bodies.values())))
        if held_floor and held_floor.bodies else ()
    )
    first_rule = rule_keys[0] if rule_keys else "floor"
    return first_rule, floors.rule_purpose(meta, first_rule)


class ReconcileSubject(Protocol):
    """The enforcement point as the reconcile functions see it, and nothing more. Each name is read, and the five
    reconcile fields and `contained` are also written. `prismpath.distribution.pep_service.ReconcileSurface` is the
    object the parts hand over."""
    adapter: Any
    audit: Any
    store: Any
    active: Any
    locked: bool
    provisioned: bool
    contained: bool
    reconciling: Optional[dict]
    reconcile_errors: list
    reconcile_since: Optional[int]
    reconcile_timed_out: bool

    def time(self) -> int: ...

    def own_refusal(self) -> Optional[str]: ...

    def floor_set(self) -> Any: ...

    def reconcile_deadline(self) -> Tuple[int, bool]: ...


def enter_contained(enforcement_point: "ReconcileSubject", *, emit_record: Callable[[str, str], bytes],
                    cleanup: Callable[[], None], lapse_event: str) -> bytes:
    """Persist contained state, emit status 4, append the contained audit event, and clean up reconciling state."""
    previous_reconciling = enforcement_point.reconciling
    errors = list(enforcement_point.reconcile_errors)
    enforcement_point.store.write("contained.json", CONTAINED_FORMAT, {
        "cause": RECONCILE_TIMEOUT,
        "since": enforcement_point.time(),
    })
    enforcement_point.contained = True
    enforcement_point.reconciling = None
    try:
        record = emit_record(lapse_event, RECONCILE_TIMEOUT)
    except Exception:
        enforcement_point.reconciling = previous_reconciling
        enforcement_point.contained = False
        raise
    enforcement_point.audit.append("distribution", "contained", {
        "cause": RECONCILE_TIMEOUT,
        "errors": errors,
        "result": "contained",
    })
    cleanup()
    return record


def handle_timeout(enforcement_point: "ReconcileSubject", *, lapse_event: str, pending_format: str,
                   held_falls: Callable[[str, bool], None], fallback_release: Any,
                   emit_reset_failed: Callable[[], Optional[bytes]],
                   emit_record: Callable[[str, str], bytes], cleanup: Callable[[], None]) -> Optional[bytes]:
    """Lapse any held release at the reconcile deadline, audit the timeout, and run the target kind's reset."""
    state = enforcement_point.reconciling
    if state is None:
        return None
    if not enforcement_point.reconcile_timed_out:
        deadline_seconds, _defaulted = enforcement_point.reconcile_deadline()
        since = enforcement_point.reconcile_since
        elapsed = enforcement_point.time() - since if since is not None else deadline_seconds
        enforcement_point.reconcile_timed_out = True
        save_state(enforcement_point.store, enforcement_point.provisioned,
                   since, True, enforcement_point.reconcile_errors)
        enforcement_point.audit.append("distribution", "reconcile-timeout", {
            "cause": RECONCILE_TIMEOUT,
            "deadline": deadline_seconds,
            "elapsed": elapsed,
            "errors": list(enforcement_point.reconcile_errors),
            "result": "reconcile-timeout",
        })
        if enforcement_point.active is not None:
            held_falls(RECONCILE_TIMEOUT, True)
        else:
            state["owed"], state["cause"] = lapse_event, RECONCILE_TIMEOUT
            if enforcement_point.store.exists("pending.json"):
                try:
                    intent = enforcement_point.store.read("pending.json", pending_format)
                    enforcement_point.store.write("pending.json", pending_format, {**intent, "cause": RECONCILE_TIMEOUT})
                except Refused:
                    pass
    held_floor = enforcement_point.floor_set()
    try:
        enforcement_point.adapter.reset(fallback_release, RECONCILE_TIMEOUT, floor=held_floor)
    except Exception as reset_error:  # noqa: BLE001 - a failed reset retries on each subsequent tick
        enforcement_point.reconcile_errors = append_error(enforcement_point.reconcile_errors, reset_error)
        save_state(enforcement_point.store, enforcement_point.provisioned,
                   enforcement_point.reconcile_since, enforcement_point.reconcile_timed_out,
                   enforcement_point.reconcile_errors)
        return emit_reset_failed()
    return enter_contained(enforcement_point, emit_record=emit_record, cleanup=cleanup, lapse_event=lapse_event)


def withdraw_cause(enforcement_point: "ReconcileSubject", *, floor_lost: str, reconciling_cause: str) -> str:
    """Return the cause passed to the runtime when withdrawing during reconciliation."""
    if enforcement_point.locked:
        return floor_lost
    state = enforcement_point.reconciling
    if state is not None and state["owed"] in ("lapsed", "fallback") and state["cause"]:
        return state["cause"]
    return reconciling_cause


def note_withdrawn(enforcement_point: "ReconcileSubject", pending_format: str) -> None:
    """Mark the reconciling runtime as withdrawn in memory and in the durable intent document."""
    state = enforcement_point.reconciling
    state["withdrawn"], state["running"], state["running_fell"], state["running_floor"] = True, None, None, None
    if enforcement_point.store.exists("pending.json"):
        try:
            intent = enforcement_point.store.read("pending.json", pending_format)
        except Refused:
            return
        enforcement_point.store.write("pending.json", pending_format, {**intent, "running": None, "withdrawn": True})


def enter_reconciling(enforcement_point: "ReconcileSubject", owed: Tuple[str, Optional[str]], running: Any, error: Exception, *,
                      withdrawn: bool, floor_before: Optional[str], make_state: Callable,
                      withdraw_fn: Callable[[str], None], withdraw_cause_fn: Callable[[], str],
                      note_withdrawn_fn: Callable[[], None], drain_unable: Callable[[], None],
                      record_floor_unable: Callable, run_tests: Callable, emit_record: Callable[[str], bytes]) -> bytes:
    """Enter reconciling after a failed runtime step, record the durable deadline, and emit a reconciling record."""
    stepped_withdrawal = enforcement_point.own_refusal() is not None
    enforcement_point.reconciling = make_state(owed, running, withdrawn)
    enforcement_point.reconciling["running_floor"] = floor_before
    if enforcement_point.reconcile_since is None:
        enforcement_point.reconcile_since = enforcement_point.time()
    enforcement_point.reconcile_errors = append_error(enforcement_point.reconcile_errors, error)
    if not withdrawn and not stepped_withdrawal:
        try:
            withdraw_fn(withdraw_cause_fn())
            note_withdrawn_fn()
        except Exception as withdraw_error:  # noqa: BLE001 - a failed withdrawal retries on the next tick
            enforcement_point.reconcile_errors = append_error(enforcement_point.reconcile_errors, withdraw_error)
    save_state(enforcement_point.store, enforcement_point.provisioned, enforcement_point.reconcile_since,
               enforcement_point.reconcile_timed_out, enforcement_point.reconcile_errors)
    enforcement_point.audit.append("distribution", "reconciling", {
        "error": str(error), "withdrawn": enforcement_point.reconciling["withdrawn"], "result": "reconciling",
    })
    drain_unable()
    if floor_before is not None and not enforcement_point.reconciling["withdrawn"]:
        first_rule, purpose = first_floor_rule(enforcement_point.adapter.kind, enforcement_point.floor_set())
        record_floor_unable(first_rule, floors.UNABLE_RUNTIME_MISMATCH, purpose, emit_record=True)
    run_tests(never_ran=True)
    return emit_record("reconciling")


def try_reconcile(enforcement_point: "ReconcileSubject", *, deadline_reached_fn: Callable[[], bool],
                  handle_timeout_fn: Callable[[], Optional[bytes]], run_tests: Callable,
                  withdraw_fn: Callable[[str], None], withdraw_cause_fn: Callable[[], str],
                  note_withdrawn_fn: Callable[[], None], leave_fn: Callable[[], bytes]) -> Optional[bytes]:
    """Perform one reconciliation retry tick, or trigger timeout containment once the deadline passes."""
    if not enforcement_point.locked and deadline_reached_fn():
        return handle_timeout_fn()
    run_tests(never_ran=True)
    state = enforcement_point.reconciling
    if state is None:
        return None
    if not state["withdrawn"]:
        try:
            withdraw_fn(withdraw_cause_fn())
        except Exception as withdraw_error:  # noqa: BLE001 - a failed withdrawal retries on the next tick
            enforcement_point.reconcile_errors = append_error(enforcement_point.reconcile_errors, withdraw_error)
            save_state(enforcement_point.store, enforcement_point.provisioned, enforcement_point.reconcile_since,
                       enforcement_point.reconcile_timed_out, enforcement_point.reconcile_errors)
            return None
        note_withdrawn_fn()
    if enforcement_point.own_refusal() is None:
        try:
            enforcement_point.adapter.activate(enforcement_point.active)
        except Exception as activate_error:  # noqa: BLE001 - a failed activation retries on the next tick
            enforcement_point.reconcile_errors = append_error(enforcement_point.reconcile_errors, activate_error)
            save_state(enforcement_point.store, enforcement_point.provisioned, enforcement_point.reconcile_since,
                       enforcement_point.reconcile_timed_out, enforcement_point.reconcile_errors)
            return None
    return leave_fn()


def leave_reconciling(enforcement_point: "ReconcileSubject", *, emit_record: Callable[[str, Optional[str]], bytes],
                      cleanup: Callable[[], None]) -> bytes:
    """Exit reconciling cleanly, emit the owed state record, append the reconciled audit event, and clean up."""
    state, enforcement_point.reconciling = enforcement_point.reconciling, None
    try:
        record = emit_record(state["owed"], state["cause"])
    except Exception:
        enforcement_point.reconciling = state
        raise
    enforcement_point.audit.append("distribution", "reconciled", {"result": "reconciled"})
    if not enforcement_point.locked:
        cleanup()
    return record

