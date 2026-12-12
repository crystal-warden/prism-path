# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The decision use case of the governed agent: load the checked policy, decide one call, write its receipt, answer.

`hook` is what Claude Code runs for every call (through `prismpath agent hook`), what the decider of `prismpath agent
run` answers with, and the action floor is asked first in every state (`floor_decide`, `floor_run`, `floor_session`).
The MCP proxy, the decider, the launcher and the zone tools all need this and none of them is the command line, so it
lives here, in the adapter layer, and `prismpath/agent/commands.py` only parses and prints. It lives in the agent
package and not in the onion because it reads Claude Code's hook input, the classifier, the sandbox and the zone hold,
all of them agent specific.

`hook` FAILS CLOSED: whatever goes wrong (input that does not read, a missing or broken key, a policy whose
attestation does not verify, any exception at all) the answer is `deny` with the registered cause 126
`agent:hook-error`, never an allow. Each hook call is a new process, so the import cost of this module is the hook's
latency: it loads no numpy and nothing the decision does not need, and the heavier modules are imported inside the
functions that use them.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from prismpath.agent import dist_kind  # noqa: F401 - registers the agent kind for every reader of a home
from prismpath.agent import hook_errors
from prismpath.onion import home as onion_home
from prismpath.reading import session_state
from prismpath.onion.home import (RUNS_DIR, AgentError, Committed, config_dir, hook_code_paths,  # noqa: F401
                                  load_distributed)

HOOK_ERROR = "agent:hook-error"
SANDBOX_ERROR = "agent:sandbox-unavailable"
OUTCOME_EVENTS = ("PostToolUse", "PostToolUseFailure")
HOOK_DEADLINE_S = 30.0     # the same bound the hook client of `agent run` keeps; Claude Code's own is 600 and fails open
STATE_ATTEMPTS = 8      # how often a decision is made again when a parallel call appended a receipt first

home_detail = onion_home.detail


def load_checked(home: Path):
    """The policy the hook decides under and the store of runs, after checking that both key pairs are
    present and read, the instance key is not the authority key, and the policy's attestation verifies under
    the authority key (`home.load_checked`). Raises with the reason otherwise; the hook answers that reason with a
    deny. A home that follows a stream reads its committed release instead (`load_distributed`)."""
    from prismpath.reading import session_state
    from prismpath.agent import manifest_home
    policy = onion_home.load_checked(home)
    try:
        manifest_home.terms(home, policy.image)     # a recorded manifest verifies again, or nothing is decided
    except manifest_home.ManifestHomeError as exc:
        refused = AgentError(str(exc))
        if hasattr(exc, "cause_name"):          # a home its witness shows to be older or emptied (`HomeBehindWitness`)
            refused.cause_name = exc.cause_name
        raise refused from None
    return policy, session_state.store(home / RUNS_DIR)



def _cause_code(name: str = HOOK_ERROR) -> Optional[int]:
    try:
        from prismpath.kernel import causes
        return causes.code(name)
    except Exception:  # noqa: BLE001
        return None


def deny_answer(detail: str, name: str = HOOK_ERROR) -> Dict[str, Any]:
    if name == HOOK_ERROR:
        hook_errors.record(detail)          # no receipt is written for this answer, so this line is its only record
    code = _cause_code(name)
    cause = f"{code} {name}" if code is not None else name
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": f"PrismPath refused this call: cause {cause} ({detail}). It was not run. "
                                    f"No receipt was written for it."}}


def receipt_id(session: str, index: int) -> str:
    return f"{index} of session {session}"


def observation_answer(data: Dict[str, Any], home: Path, store) -> Dict[str, Any]:
    """Record what a nested per call sandbox showed (`observe.send`), bound to the receipt of the call. The request
    comes from inside the agent sandbox, so it is a claim: it is read from at most the tail of the standard error, and
    `Run.observe` refuses a receipt or hashes that are not the call's."""
    from prismpath.agent import observe
    session = data.get("session_id")
    stderr = data.get("stderr")
    returncode, timed_out = int(data["returncode"]), bool(data.get("timed_out"))
    body = observe.observed(returncode, stderr.encode("utf-8", "replace")[-observe.MAX_STDERR:] if isinstance(stderr, str) else b"",
                            timed_out, str(data.get("backend") or "") or None,
                            str(data.get("limit_method") or "") or None)
    if not (store.root / _run_dir(session)).exists():
        raise AgentError(f"session {session} has no run to record an observation in")
    receipt, image, profile = data.get("receipt"), str(data.get("image_sha256")), str(data.get("profile_sha256"))
    run = store.get(session)
    if body is not None:
        run.observe(receipt, image, profile, body)
    # the runner finished the command, whatever it showed: that is an outcome of the receipt (like an observation, a claim)
    claimed_id, claimed_digest = data.get("tool_use_id"), data.get("command_sha256")
    run.outcome_of_runner(receipt, image, profile, returncode, timed_out,
                          claimed_id if isinstance(claimed_id, str) and claimed_id else None,
                          claimed_digest if isinstance(claimed_digest, str) and claimed_digest else None)
    return {"recorded": True}


def failure_class(data: Dict[str, Any]) -> str:
    """The class of a PostToolUseFailure, from fields the hooks reference documents (`is_interrupt`, and the
    `Exit code N` first line of `error` for a shell command). The error text itself is never kept."""
    import re
    if data.get("is_interrupt") is True:
        return "interrupt"
    error = data.get("error")
    return "exit-nonzero" if isinstance(error, str) and re.match(r"Exit code -?\d+", error) else "error"


def outcome_answer(data: Dict[str, Any], event: str, store) -> Dict[str, Any]:
    """Record a PostToolUse or PostToolUseFailure event as the outcome of the call whose receipt carries the same
    `tool_use_id`. An outcome is read only and decides nothing: the call already ran, the answer is always `{}`, and
    what cannot be bound (no run, no id, no receipt, a refusal, a repeat) is recorded as unbound or dropped, never
    raised. Nothing the tool returned (`tool_response`, `error`) is kept."""
    session = data["session_id"]
    if (store.root / _run_dir(session)).exists():
        store.get(session).outcome_of_hook(data.get("tool_use_id"), event, data.get("tool_name"),
                                           failure_class(data) if event == "PostToolUseFailure" else None)
    return {}


FLOOR_RUN = "floor-"                               # RC4: the floor's decisions are a run of their own, under its image


def _seal_floor_runs(store, home: Path, session: str) -> None:
    """SI10: every floor answered run of `session`, sealed with the floor's install statement as its attestation. A
    run whose floor the home no longer holds stays open, and `prismpath agent verify` says so."""
    prefix = floor_session(session)
    for run in store.runs():
        if run.dir.name == prefix or run.dir.name.startswith(prefix + "-"):
            try:
                run.seal(home)
            except Exception:   # noqa: BLE001 - nothing the anchor's install keys signed attests it
                pass


def _seal_floor_receipts(home: Path) -> None:
    """SI11: the action floor's receipt chain sealed by the home's instance key at the end of a session."""
    from prismpath.agent import dist_kind as agent_home
    from prismpath.ledgers import root_statement
    key = Path(home) / "instance.key"
    if key.is_file():
        held, _installed = onion_home.held_floor(home)
        agent_home.floor_receipts(home).seal(root_statement.InstanceKey.load(str(key)),
                                             held.policy_sha256 if held is not None else None)


def floor_session(session: str) -> str:
    return FLOOR_RUN + session


def floor_run(home: Path, session: str, runs: Optional[Path] = None):
    """The run of the action floor's decisions in `session`, under the floor's own image, so each receipt replays
    under the set that made it (RC1, RC4): one session is decided by one policy."""
    from prismpath.reading import session_state
    from prismpath.agent import dist_kind as agent_home
    image = agent_home.floor_image(home)
    if image is None:
        raise AgentError("the home holds no action floor")
    store = session_state.store(Path(runs) if runs is not None else Path(home) / RUNS_DIR)
    return store.open(floor_session_of(store, session, image), image)


def floor_session_of(store, session: str, image: bytes) -> str:
    """SI11 item 5: the floor run of `session` under `image`. A floor replaced in the middle of a session answers in a
    run of its own, named by the new floor's image hash, so the floor answers in every state (AF1)."""
    from prismpath.ledgers import core_evidence
    name = floor_session(session)
    try:
        held = store.get(name)
        if (held.dir / "image.bin").read_bytes() == image:
            return name
    except Exception:  # noqa: BLE001 - no run of that name yet
        return name
    return f"{name}-{core_evidence.sha256_hex(image)[:16]}"


def floor_decide(home: Path, call: Any, workspace, *, env: Optional[Mapping[str, str]] = None,
                 policy_image: Optional[bytes] = None, hook_input: Any = None, session: Optional[str] = None):
    """AF1: the action floor's decision on one call in a home that follows a stream, asked before the release, or None
    when the home holds no floor or the floor is silent. The call is read as the release reads it, with the zone information point
    of the policy in force (`policy_image`, or none when no release or fallback decides, which reads `unknown`), and
    `zone_name` beside `zone_reach` (`classifier.zone_of`). `session`, the asking session, is named on the floor's
    receipt with the reading's tool. Returns (decision, reading bytes, the floor's answer)."""
    from prismpath.agent import claude_code, zones as zone_module
    from prismpath.reading import classifier
    from prismpath.information import fixed as fixed_points
    from prismpath.agent.policy import Decision, Policy
    from prismpath.agent import dist_kind as agent_home
    from prismpath.kernel import causes
    image = agent_home.floor_image(home)
    if image is None:
        return None
    if policy_image is None:
        try:
            policy_image = load_distributed(Path(home))[0].image
        except AgentError:
            policy_image = None
    information_point = zone_module.information_point(Path(home), policy_image, Path(workspace), env) if policy_image is not None \
        else fixed_points.unusable("no release or fallback policy decides, so no zone can be read")
    config = classifier.Config.for_workspace(str(workspace), zones=information_point, home=home)
    if hook_input is not None:
        hc = claude_code.hook_call(hook_input, env)
        claude_code.bind_edits(information_point, hook_input, hc)
        try:
            call, reading = hc.call, claude_code.decided_reading(hook_input, hc, config)
            reach, name = classifier.zone_of(call, reading, config)
        finally:
            claude_code.release_edits(information_point)
    else:
        reading = classifier.classify(call, config)
        reach, name = classifier.zone_of(call, reading, config)
    request = {"reading": {**reading, "zone_reach": reach, "zone_name": name}}
    answered = agent_home.ask_floor(Path(home), request, session=session, tool=request["reading"].get("tool"),
                                    report_unable=True)
    if answered is None:
        return None
    if answered.get("decision") == "unable":
        return None, b"", answered
    floor = Policy(image)
    raw = floor.reading_bytes(request["reading"])
    decision = floor.decide(raw)
    if decision.kind != answered["decision"]:
        # past the signed rate the floor escalates with dist:floor-rate (AF8); its receipt is the floor's own
        code = causes.code(answered["cause"])
        decision = Decision("escalate", answered["cause"], code,
                            {"verdict": "refuse", "cause": answered["cause"], "code": code})
    return decision, raw, answered


def _sandbox_extras(profile, nested, data: Dict[str, Any]) -> Dict[str, Any]:
    """The journal line extras of a call the hook rewrote to run in the sandbox: the profile's hash, the per call sandbox
    and the digest of the command the runner will run, which the runner computes again and reports (`run_observer`).
    None of them when the call is not rewritten."""
    if profile is None:
        return {"sandbox_profile": None, "sandbox_backend": None, "sandbox_command_sha256": None}
    from prismpath.agent import observe
    tool_input = data.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    return {"sandbox_profile": profile.hash(), "sandbox_backend": nested.backend if nested else "bwrap",
            "sandbox_command_sha256": observe.command_digest(command) if isinstance(command, str) else None}


def _runtime_control_paths(home: Path, workspace: str) -> Tuple[str, ...]:
    """The PrismPath home and any hook code path sitting inside `workspace`, as sandbox control paths."""
    from prismpath.reading import controls as controls_module
    ws = Path(workspace)
    out: List[str] = []
    home_control = str(home).rstrip("/") + "/"
    if controls_module.extra_path(home_control, ws)[0] is not None:
        out.append(home_control)
    covered_dirs: List[str] = []
    for raw in hook_code_paths():
        if not os.path.lexists(raw):
            continue
        is_dir = os.path.isdir(raw) and not os.path.islink(raw)
        entry = raw.rstrip("/") + "/" if is_dir else raw
        if controls_module.extra_path(entry, ws)[0] is None:
            continue
        if any(raw.startswith(d) for d in covered_dirs):
            continue
        if entry not in out:
            out.append(entry)
            if is_dir:
                covered_dirs.append(entry)
    return tuple(out)


def _annotate_floor_unable(answer: Dict[str, Any], notice: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Append the unable action floor notice to a refusal or escalation text, naming only purpose and reason."""
    if notice is None or not isinstance(answer, dict):
        return answer
    output = answer.get("hookSpecificOutput")
    if not isinstance(output, dict) or output.get("permissionDecision") not in ("deny", "ask"):
        return answer
    reason = notice.get("reason", "unknown")
    purpose = notice.get("purpose")
    note = (f" Action floor unable (purpose: {purpose}, reason: {reason})." if purpose
            else f" Action floor unable (reason: {reason}).")
    updated = dict(output)
    updated["permissionDecisionReason"] = str(updated.get("permissionDecisionReason") or "") + note
    return {**answer, "hookSpecificOutput": updated}


def _floor_hook(data: Dict[str, Any], env, home: Path, session: str, nested,
                uncovered: Tuple[str, ...] = ()) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Ask the home action floor first in every state. Returns (hook_answer, unable_notice); when the floor is
    unable, hook_answer is None so the release still decides and unable_notice names only purpose and reason. When
    the floor answers, its decision is the answer, written as a receipt of the floor's own run, and an allowed shell
    command runs under the profile of the policy in force and the floor together, holding the owner's protected files
    as the release's own shell commands do (zone_hold.py). The answer is None too, before the floor is asked, for a
    shell command run while a protected file is a link: the floor only allows or asks and reads no `zone_hold`, so
    the release decides that call, and its reading asks with cause 175 or the hook refuses it before any receipt."""
    from prismpath.agent import claude_code, sandbox_hook, zone_hold, zones as zone_module
    from prismpath.information import fixed as fixed_points
    from prismpath.agent import dist_kind as agent_home
    try:
        in_force = load_distributed(home)[0].image
    except AgentError:
        in_force = None
    hold = None
    if data.get("tool_name") == "Bash" and sandbox_hook.supported():
        workspace = claude_code.hook_call(data, env).workspace
        zone_information_point = zone_module.information_point(home, in_force, Path(workspace), env) if in_force is not None \
            else fixed_points.unusable("no release or fallback policy decides, so no zone can be read")
        hold = zone_hold.plan(zone_information_point, workspace)
        if hold.linked:
            return None, None
        try:
            zone_hold.check_runnable(hold, ())      # before the floor is asked, so no floor receipt says otherwise
        except sandbox_hook.SandboxRefused as exc:
            return deny_answer(home_detail(exc), SANDBOX_ERROR), None
    floored = floor_decide(home, None, claude_code.hook_call(data, env).workspace, env=env, policy_image=in_force,
                           session=session, hook_input=data)
    if floored is None:
        return None, None
    decision, raw, answered = floored
    if decision is None and answered.get("decision") == "unable":
        return None, answered.get("floor_unable")
    run = floor_run(home, session)
    profile = None
    has_command = isinstance(data.get("tool_input"), dict) and isinstance(data["tool_input"].get("command"), str)
    if (decision.kind == "allow" or (decision.kind == "escalate" and has_command)) \
            and data.get("tool_name") == "Bash" and sandbox_hook.supported():
        try:
            profile = sandbox_hook.sandbox_profile_for_call(data, home, in_force or agent_home.floor_image(home), nested,
                                                            floor=agent_home.floor_image(home))
        except sandbox_hook.SandboxRefused as exc:
            return deny_answer(home_detail(exc), SANDBOX_ERROR), None
    hc = claude_code.hook_call(data, env)
    if answered["cause"] == "dist:floor-rate":
        # past the signed rate (AF8): its receipt is the floor's own, which an operator's answer names (OP2), and the
        # floor run's image would not decide it so, so it is not a line of that run
        updated = sandbox_hook.sandbox_input(data, hc.workspace, profile, backend=nested.backend if nested else "bwrap",
                                             python=nested.python if nested else None,
                                             runner=nested.runner if nested else None,
                                             control_paths=_runtime_control_paths(home, hc.workspace),
                                             held=hold.held if hold is not None else ()) if profile is not None else None
        return claude_code.fill_receipt(claude_code.hook_answer(decision, updated),
                                        f"floor receipt {answered['receipt_sha256']}"), None
    from prismpath.ledgers import run_store as run_module
    from prismpath.onion.governor import Governor, Proposal
    outcome = Governor(None, run).govern(lambda _state: Proposal(raw, decision, run_module.Extras(
        **_sandbox_extras(profile, nested, data),
        tool_use_id=data.get("tool_use_id"), uncovered=tuple(uncovered) or None,
        zone_hold=hold.record() if hold is not None and profile is not None else None)))
    if outcome.failure is not None:         # no receipt, so the hook denies (its caller answers the exception)
        raise outcome.error if outcome.error is not None else AgentError(outcome.failure)
    index = outcome.receipt
    answer = claude_code.hook_answer(decision)
    if profile is not None:
        from prismpath.ledgers import core_evidence
        observe = {"session": run.session, "receipt": index, "profile_sha256": profile.hash(),
                   "image_sha256": core_evidence.sha256_hex(agent_home.floor_image(home))}
        if nested is None:
            observe["run_dir"] = str(run.dir)
        else:
            observe["socket"] = nested.socket
        updated = sandbox_hook.sandbox_input(data, hc.workspace, profile, observe=observe,
                                             python=nested.python if nested else None,
                                             runner=nested.runner if nested else None,
                                             backend=nested.backend if nested else "bwrap",
                                             control_paths=_runtime_control_paths(home, hc.workspace),
                                             held=hold.held if hold is not None else ())
        answer = claude_code.hook_answer(decision, updated)
    return claude_code.fill_receipt(answer, receipt_id(run.session, index)), None


def hook(raw: bytes, env: Optional[Mapping[str, str]] = None, nested=None,
         launch: Optional[List[str]] = None, uncovered: Tuple[str, ...] = ()) -> Dict[str, Any]:
    """The answer to one hook input. Never raises; whatever fails is a deny with cause 126.

    `nested` (a `sandbox_hook.Nested`) is for the decider of `prismpath agent run`, where the hook client is inside
    the outer sandbox and the host interpreter and checkout that the per call rewrite names do not exist there. The
    rewrite then names the system interpreter and the runner the launcher bound, and the runner reports what the
    command showed over the decider's socket. Where the outer sandbox cannot host the per call one, a shell command
    is denied with cause 129; it is never run under the outer profile alone.

    `launch` is the list of sessions one `prismpath agent run` has decided calls for, which its decider keeps and this
    extends: a policy that reads the session's history reads every one of them, so a new Claude Code session in the
    same launch (`/clear`) keeps the state. With no launch (the stdin hook) the state is the session's own.

    `uncovered` are the `agent run` flags the signed policy does not cover (`uncovered_flags`), which the decider of that
    run passes, and every receipt written is marked with them (`Extras.uncovered`). A receipt with none is unmarked, and
    its journal line is byte for byte what it was before the mark existed."""
    event = None
    # Set before the try, so an input that fails to parse still reaches the fail closed answer below.
    floor_unable_notice: Optional[Dict[str, Any]] = None
    try:
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise AgentError("the hook input is not a JSON object")
        event = data.get("hook_event_name")
        session = data.get("session_id")
        if not isinstance(session, str) or not session:
            raise AgentError("the hook input names no session_id")
        home = config_dir(env)
        if event == "PreToolUse":
            from prismpath.agent import dist_kind as agent_home
            if agent_home.floor_image(home) is not None:
                floored, floor_unable_notice = _floor_hook(data, env, home, session, nested, uncovered)
                if floored is not None:
                    return floored
        policy, store = load_checked(home)
        if event == "SessionEnd":
            if (store.root / _run_dir(session)).exists():
                run = store.get(session)
                try:
                    run.infer_outcomes()    # allowed and asked receipts with no outcome, recorded as such; never blocks the seal
                except Exception:           # noqa: BLE001
                    pass
                try:
                    run.seal(home)      # SI10: a home that follows a stream seals with its instance key alone
                except Exception:       # noqa: BLE001 - a run nothing the anchor signed attests stays open
                    if not onion_home.is_distributed(home):
                        raise
            if onion_home.is_distributed(home):
                _seal_floor_runs(store, home, session)
            if onion_home.is_distributed(home):
                _seal_floor_receipts(home)
            return {}
        if event in OUTCOME_EVENTS:
            return outcome_answer(data, event, store)
        if event == "PrismPathObservation" and nested is not None:
            try:
                return observation_answer(data, home, store)
            except Exception as exc:    # noqa: BLE001
                return {"recorded": False, "systemMessage": f"the observation was not recorded: {home_detail(exc)}"}
        if event != "PreToolUse":
            raise AgentError(f"the hook was called for {event!r}; it answers PreToolUse and SessionEnd")
        from prismpath.agent import claude_code
        from prismpath.agent.policy import classifier_mismatch
        mismatch = classifier_mismatch(policy)
        if mismatch:
            raise AgentError(mismatch)          # a deny with the hook-error cause and the fix, not a bare cause 37
        from prismpath.agent import sandbox_hook, zone_hold, zones as zone_module
        from prismpath.ledgers import run_store as run_module
        from prismpath.onion.governor import Governor, Proposal
        # A policy that reads the session's history decides against the receipts the session holds when the decision
        # is made, and the append names that count: a receipt appended meanwhile (a parallel tool call) means the
        # decision may rest on state that is no longer true, so the governor has it made again (prismpath/onion/governor.py).
        if launch is not None and session not in launch:
            launch.append(session)
        made: Dict[str, Any] = {}

        def propose(state) -> Proposal:
            information_points = []

            def information_point_for(ws):
                information_points.append(zone_module.information_point(home, policy.image, Path(ws), env))
                return information_points[-1]
            result = claude_code.evaluate(data, env, policy, information_point_for, session=state, home=home,
                                          hold_files=data.get("tool_name") == "Bash" and sandbox_hook.supported())
            profile = None
            has_command = isinstance(data.get("tool_input"), dict) and isinstance(data["tool_input"].get("command"), str)
            if (result.decision.kind == "allow" or (result.decision.kind == "escalate" and has_command)) \
                    and data.get("tool_name") == "Bash" and sandbox_hook.supported():
                # an allowed shell call, or a question the person approves, runs only inside the sandbox the same policy compiles to (sandbox_hook.py);
                # on a platform without the sandbox the call is decided and not confined, as before
                from prismpath.agent import dist_kind as agent_home
                profile = sandbox_hook.sandbox_profile_for_call(data, home, policy.image, nested,
                                                                floor=agent_home.floor_image(home))
            hold = result.hold if profile is not None else None
            if hold is not None:
                zone_hold.check_runnable(hold, policy.doc["fields"])        # raises SandboxRefused, before any receipt
            made.update(result=result, profile=profile, information_points=information_points, hold=hold)
            return Proposal(policy.reading_bytes(result.reading), result.decision, run_module.Extras(
                **_sandbox_extras(profile, nested, data),
                tool_use_id=data.get("tool_use_id"), uncovered=tuple(uncovered) or None,
                engine_disagreements=result.engine_disagreements or None, zone_unknown=result.zone_unknown or None,
                zone_questions=result.zone_questions, zone_contracts=result.zone_contracts or None,
                zone_hold=hold.record() if hold is not None else None))
        governor = Governor(policy, lambda: store.open(session, policy.image), attempts=STATE_ATTEMPTS)
        try:
            outcome = governor.govern(propose, state=(lambda: session_state.read(store, session, launch or ()))
                                      if policy.stateful else None)
        except sandbox_hook.SandboxRefused as exc:
            return deny_answer(home_detail(exc), SANDBOX_ERROR)
        if outcome.failure is not None:
            raise outcome.error if outcome.error is not None else AgentError(outcome.failure)
        result, profile, information_points, index, run = made["result"], made["profile"], made["information_points"], outcome.receipt, governor.journal
        hold = made["hold"]
        answer = result.answer
        from prismpath.agent import dist_kind as agent_home
        agent_home.note(home, result.reading)           # the decision made, for a following home's heartbeat (H5)
        if profile is not None:
            # the receipt is written first so the runner can bind what the command shows to it (observe.py)
            from prismpath.ledgers import core_evidence
            observe = {"session": session, "receipt": index, "profile_sha256": profile.hash(),
                       "image_sha256": core_evidence.sha256_hex(policy.image)}
            if nested is None:
                observe["run_dir"] = str(run.dir)
            else:
                observe["socket"] = nested.socket
            extra_controls = (tuple(getattr(information_points[-1], "control_paths", ())) if information_points else ()) + _runtime_control_paths(home, result.workspace)
            updated = sandbox_hook.sandbox_input(data, result.workspace, profile, observe=observe,
                                                 python=nested.python if nested else None, runner=nested.runner if nested else None,
                                                 backend=nested.backend if nested else "bwrap",
                                                 control_paths=extra_controls, held=hold.held)
            answer = claude_code.hook_answer(result.decision, updated)
            if hold.linked and result.decision.cause == zone_hold.LINK_CAUSE:
                answer = zone_hold.name_linked(answer, hold)
        answer = claude_code.fill_receipt(answer, receipt_id(session, index))
        return _annotate_floor_unable(answer, floor_unable_notice)
    except BaseException as exc:  # noqa: BLE001 - fail closed on everything, never allow
        if event == "SessionEnd":
            return {"systemMessage": f"PrismPath could not seal this session's run: cause {HOOK_ERROR} "
                                     f"({home_detail(exc)}). `prismpath agent verify` seals it later."}
        if event in OUTCOME_EVENTS:     # the call already ran: there is nothing to deny, and nothing changes
            return {"systemMessage": f"PrismPath could not record this outcome ({home_detail(exc)}). Nothing was changed."}
        return _annotate_floor_unable(deny_answer(home_detail(exc), getattr(exc, "cause_name", None) or HOOK_ERROR),
                                      floor_unable_notice or getattr(exc, "floor_unable", None))


def hook_within(raw: bytes, deadline_s: Optional[float] = None, decide=None) -> Dict[str, Any]:
    """`hook(raw)`, or the answer that stands in for it when it takes longer than `deadline_s` seconds.

    Claude Code cancels a command hook that outlives its timeout and lets a tool call go on, so the hook keeps its own
    deadline and answers before that. A call that was not decided is a deny with the hook error cause, the same as any
    other failure. An event that only reports what already happened gets the answer its failure path gives. The slow
    decision keeps running on a daemon thread, which the process leaving ends. `decide` is for tests."""
    decide = decide or hook
    deadline_s = HOOK_DEADLINE_S if deadline_s is None else deadline_s
    result: List[Dict[str, Any]] = []
    worker = threading.Thread(target=lambda: result.append(decide(raw)), daemon=True)
    worker.start()
    worker.join(deadline_s)
    if result:
        return result[0]
    detail = f"the decision took longer than {deadline_s:g} seconds"
    try:
        event = json.loads(raw.decode("utf-8")).get("hook_event_name")
    except (ValueError, AttributeError):
        event = None
    if event == "SessionEnd":
        return {"systemMessage": f"PrismPath could not seal this session's run: cause {HOOK_ERROR} ({detail}). "
                                 f"`prismpath agent verify` seals it later."}
    if event in OUTCOME_EVENTS:
        return {"systemMessage": f"PrismPath could not record this outcome ({detail}). Nothing was changed."}
    return deny_answer(detail)


def _run_dir(session: str) -> str:
    from prismpath.ledgers.run_store import run_dir_name
    return run_dir_name(session)
