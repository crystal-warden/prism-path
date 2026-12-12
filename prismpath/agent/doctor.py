# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""`prismpath agent doctor`: checks a governed agent setup end to end and reports, for each check, ok, warn
or fail, with one plain line and the exact command that fixes it.

It only reports. Nothing under the configuration directory or the project is written, changed or repaired:
the hook dry run is a child process that decides one recorded harmless call without opening a run, and each
run is verified on a throwaway copy, so a run that is open stays open and a seal is never made here.

Checks, in the order they are reported:
  config-dir, key-files     the directory is mode 0700 and each key file 0600 (not applicable on Windows)
  authority-key, instance-key   the private key matches its public key (a nonce is signed and verified)
  policy                    the recorded policy's attestation verifies under the authority key, and its
                            hash is one of the shipped starters, strict, default, review or session (an older
                            shipped image of one, or an attested custom image, is a warning)
  policy-control            the recorded policy refuses every change to the agent's own control files (warn when
                            it does not: an older starter, or a custom image without the rule)
  hook-PreToolUse, hook-SessionEnd   the project's .claude/settings.json has our entry, the command ends in
                            `|| exit 2`, and the interpreter it names exists and can `import prismpath`
  hook-PostToolUse, hook-PostToolUseFailure   the same for the two events that record outcomes; a missing
                            entry is a warning, since calls are still decided and only outcomes go unrecorded
  hook-dry-run              a recorded Read of a file in the project answers allow within the budget
  runs                      an open run older than a day (warn), a run that fails verification as `agent verify`
                            judges it, with the witness the home pins, on a sealed run (fail)
  disk                      free space under the runs directory (warn under 1 GiB)
  hook-errors               the calls refused with cause 126 that left no receipt (warn when there are any)
  home-generation           only when the home names a witness (`witness.url`): the home's generation and floor
                            against the head the witness holds, asked live. A home older than the witness's or emptied
                            fails, one the witness has not heard from warns. A home that agrees keeps the witness's
                            answer, which is the one file doctor writes, so the hook has the newest one
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from prismpath.agent import commands
from prismpath.agent import hook_errors
from prismpath.agent import policy as policy_mod
from prismpath.agent.verify_findings import verify_findings
from prismpath.agent.commands import (ATTESTATION_FILE, KEY_ROLES, POLICY_FILE, RUNS_DIR, home_detail, is_ours,
                                      key_paths, sha256_hex)

BUDGET_MS = 150
OPEN_RUN_DAYS = 1
LOW_DISK_BYTES = 1 << 30
OLDER_IMAGES = policy_mod.OLDER_STARTERS      # shipped starter images older than the current ones
EVENTS = ("PreToolUse", "SessionEnd", "PostToolUse", "PostToolUseFailure")
OUTCOME_EVENTS = ("PostToolUse", "PostToolUseFailure")     # a missing entry is a warning: calls are still governed, outcomes are not recorded

_DRY_RUN = (
    "import json, sys\n"
    "from pathlib import Path\n"
    "from prismpath.agent import claude_code, commands\n"
    "policy, _ = commands.load_checked(Path(sys.argv[1]))\n"
    "result = claude_code.evaluate(json.loads(sys.stdin.read()), None, policy, home=Path(sys.argv[1]))\n"
    "print(result.answer['hookSpecificOutput']['permissionDecision'])\n")


def _check(name: str, status: str, detail: str, fix: Optional[str] = None, **extra: Any) -> Dict[str, Any]:
    row: Dict[str, Any] = {"check": name, "status": status, "detail": detail, "fix": fix}
    row.update(extra)
    return row


def _q(path: Any) -> str:
    return shlex.quote(str(path))


def _init_fix(project: Path) -> str:
    return f"prismpath agent init --project {_q(project)} --yes"


# --------------------------------------------------------------------------------------- permissions
def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def _check_permissions(home: Path, project: Optional[Path] = None) -> List[Dict[str, Any]]:
    overlap = commands.home_workspace_problem(home, project) if project is not None else None
    overlap_fix = ("move the PrismPath home outside the workspace (set HOME or XDG_CONFIG_HOME outside it) "
                   "and run `prismpath agent init`")
    if not home.is_dir():
        if overlap:
            return [_check("config-dir", "fail", overlap, overlap_fix)]
        return [_check("config-dir", "fail", f"{home} does not exist", "prismpath agent init")]
    if os.name == "nt":                                                         # pragma: no cover
        if overlap:
            return [_check("config-dir", "fail", overlap, overlap_fix)]
        return [_check("config-dir", "ok", f"{home} exists (file modes do not apply on Windows)")]
    rows = []
    mode = _mode(home)
    if overlap:
        rows.append(_check("config-dir", "fail", overlap, overlap_fix, mode=f"{mode:04o}"))
    elif mode & 0o077:
        rows.append(_check("config-dir", "fail", f"{home} is mode {mode:04o}, readable or writable by others",
                           f"chmod 700 {_q(home)}", mode=f"{mode:04o}"))
    else:
        rows.append(_check("config-dir", "ok", f"{home} is mode {mode:04o}", mode=f"{mode:04o}"))
    loose, missing = [], []
    for role in KEY_ROLES:
        for path in key_paths(home, role):
            if not path.exists():
                missing.append(path)
            elif _mode(path) & 0o077:
                loose.append(path)
    if loose:
        rows.append(_check("key-files", "fail", "readable by others: " + ", ".join(f"{p.name} ({_mode(p):04o})" for p in loose),
                           "chmod 600 " + " ".join(_q(p) for p in loose), files=[str(p) for p in loose]))
    elif missing:
        rows.append(_check("key-files", "fail", "missing: " + ", ".join(p.name for p in missing), "prismpath agent init"))
    else:
        rows.append(_check("key-files", "ok", "all four key files are mode 0600"))
    return rows


# -------------------------------------------------------------------------------------------- keys
def _nonce() -> bytes:
    return os.urandom(32)


def _check_key_pair(home: Path, role: str) -> Dict[str, Any]:
    name = f"{role}-key"
    key, pub = key_paths(home, role)
    if not key.is_file() or not pub.is_file():
        return _check(name, "fail", f"the {role} key pair is not complete in {home}", "prismpath agent init")
    try:
        from prismpath.hotswap import policy_pack
        verifier, key_id = policy_pack.load_public(str(pub))
        if role == "authority":
            from prismpath.onion import keys as onion_keys
            signer = onion_keys.load_signer(str(key))
        else:
            from prismpath.ledgers import root_statement
            signer = root_statement.InstanceKey.load(str(key))
        nonce = _nonce()
        verifier.verify(signer.sign(nonce), nonce)
    except Exception as exc:  # noqa: BLE001 - any failure to read, sign or verify is the finding
        return _check(name, "fail", f"{role}.key does not match {role}.pub, or one does not read ({home_detail(exc)})",
                      f"move both {role} files aside and run `prismpath agent init`; a policy and runs signed "
                      f"under the old key must then be recorded again")
    return _check(name, "ok", f"{role}.key signs what {role}.pub verifies (key {key_id[:16]})", key_id=key_id)


# ------------------------------------------------------------------------------------------ policy
def _check_control(home: Path) -> Dict[str, Any]:
    """Whether the recorded policy refuses every change to the agent's own control files (cause 128)."""
    try:
        result = policy_mod.control_check((home / POLICY_FILE).read_bytes())
    except Exception as exc:  # noqa: BLE001
        return _check("policy-control", "fail", f"the recorded policy could not be checked for control files: {home_detail(exc)}",
                      "prismpath agent init", refuses_control_changes=None)
    if result["refuses_control_changes"]:
        return _check("policy-control", "ok", "the recorded policy refuses every change to the agent's own control files",
                      refuses_control_changes=True)
    return _check("policy-control", "warn", result["message"], result["fix"], refuses_control_changes=False,
                  reason=result["reason"])


def _check_policy(home: Path) -> Dict[str, Any]:
    from prismpath.agent.policy import STARTERS, starter_of
    fix = "prismpath agent init"
    try:
        commands.load_checked(home)
    except Exception as exc:  # noqa: BLE001
        return _check("policy", "fail", f"the recorded policy is not usable: {home_detail(exc)}", fix)
    image = (home / POLICY_FILE).read_bytes()
    recorded = sha256_hex(image)
    starter = starter_of(image)
    if starter is not None:
        return _check("policy", "ok", f"the {starter} starter ({STARTERS[starter]}) {recorded[:16]} is attested by the "
                      f"authority key and is the shipped image", sha256=recorded, starter=starter)
    if recorded[:16] in OLDER_IMAGES:
        was, older = OLDER_IMAGES[recorded[:16]]
        return _check("policy", "warn", f"the recorded policy is an older shipped image, {older}; attested, but not the "
                      f"current {was} starter ({STARTERS[was]})", f"prismpath agent init --policy {was}",
                      sha256=recorded, starter=was)
    return _check("policy", "warn", f"the recorded policy {recorded[:16]} is custom: attested, but not one of the shipped "
                  f"starters (strict, default, review or session) nor a known older image of one", fix, sha256=recorded,
                  starter="custom")


# ------------------------------------------------------------------------------------------- hooks
def _entries(settings: Any, event: str) -> List[str]:
    hooks = settings.get("hooks", {}) if isinstance(settings, dict) else {}
    groups = hooks.get(event, []) if isinstance(hooks, dict) else []
    out = []
    for group in groups if isinstance(groups, list) else []:
        for hook in group.get("hooks", []) if isinstance(group, dict) and isinstance(group.get("hooks"), list) else []:
            if isinstance(hook, dict) and is_ours(hook.get("command")):
                out.append(hook["command"])
    return out


def _interpreter(command: str) -> Optional[str]:
    try:
        words = shlex.split(command, posix=os.name != "nt")
    except ValueError:
        return None
    return words[0] if words else None


_INSPECT_HOOK = (
    "import json, os, site, sys\n"
    "del sys.path[0]\n"
    "import prismpath\n"
    "try:\n"
    "    from prismpath.onion import home as _h\n"
    "    print(json.dumps(_h.hook_code_locations()))\n"
    "except Exception:\n"
    "    out = []\n"
    "    pf = getattr(prismpath, '__file__', None)\n"
    "    if pf:\n"
    "        out.append(['the PrismPath package', os.path.dirname(os.path.abspath(pf))])\n"
    "    for p in getattr(prismpath, '__path__', ()) or ():\n"
    "        out.append(['the PrismPath package', os.path.abspath(str(p))])\n"
    "    if sys.prefix:\n"
    "        out.append(['the hook Python prefix', os.path.abspath(sys.prefix)])\n"
    "    if hasattr(site, 'getsitepackages'):\n"
    "        for sp in site.getsitepackages():\n"
    "            out.append(['the hook site-packages directory', os.path.abspath(sp)])\n"
    "    if getattr(site, 'ENABLE_USER_SITE', False) and hasattr(site, 'getusersitepackages'):\n"
    "        out.append(['the hook site-packages directory', os.path.abspath(site.getusersitepackages())])\n"
    "    if sys.executable:\n"
    "        out.append(['the hook interpreter', os.path.abspath(sys.executable)])\n"
    "    print(json.dumps(out))\n"
)

_HOOK_CODE_FIX = "install PrismPath in a Python environment outside the workspace and run `prismpath agent init`"


def _inspect_interpreter(interpreter: str, project: Path, running_overlap: Optional[str]):
    """`(problem, fix_override)` for `interpreter` against `project`, or `(None, None)` when usable and separate."""
    if running_overlap and os.path.normpath(os.path.abspath(interpreter)) == os.path.normpath(os.path.abspath(sys.executable)):
        return running_overlap, _HOOK_CODE_FIX
    interp_overlap = commands.workspace_overlap_problem(
        Path(interpreter), project, "the hook interpreter", "keep the hook code outside the workspace"
    )
    if interp_overlap:
        return interp_overlap, _HOOK_CODE_FIX
    try:
        done = subprocess.run([interpreter, "-c", _INSPECT_HOOK], capture_output=True, timeout=60,
                              cwd=str(project) if project.is_dir() else None)
    except Exception as exc:  # noqa: BLE001
        return f"{interpreter} cannot import prismpath ({home_detail(exc)})", None
    if done.returncode != 0:
        lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
        err = lines[-1] if lines else f"exit {done.returncode}"
        return f"{interpreter} cannot import prismpath ({err})", None
    try:
        raw_locs = json.loads(done.stdout.decode("utf-8", "replace"))
        locations = tuple((str(label), str(loc)) for label, loc in raw_locs)
    except Exception:  # noqa: BLE001
        return f"{interpreter} did not report its PrismPath code locations cleanly", _HOOK_CODE_FIX
    overlap = commands.hook_code_workspace_problem(project, locations)
    if overlap:
        return overlap, _HOOK_CODE_FIX
    return None, None


def _bad(event: str) -> str:
    return "warn" if event in OUTCOME_EVENTS else "fail"


def _check_hooks(project: Path):
    """The rows for the two events and the first usable interpreter (None when there is none)."""
    path = project / ".claude" / "settings.json"
    fix = _init_fix(project)
    running_overlap = commands.hook_code_workspace_problem(project)
    try:
        settings = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [
            _check(
                f"hook-{e}",
                _bad(e),
                running_overlap if (running_overlap and e == "PreToolUse") else f"{path} does not exist",
                _HOOK_CODE_FIX if (running_overlap and e == "PreToolUse") else fix,
            )
            for e in EVENTS
        ], None
    except Exception as exc:  # noqa: BLE001
        return [_check(f"hook-{e}", _bad(e), f"{path} does not read as JSON ({home_detail(exc)})",
                       f"fix {_q(path)} by hand, then {fix}") for e in EVENTS], None
    rows, usable, inspected = [], None, {}
    for event in EVENTS:
        name = f"hook-{event}"
        commands_found = _entries(settings, event)
        if not commands_found:
            if running_overlap and event == "PreToolUse":
                rows.append(_check(name, _bad(event), running_overlap, _HOOK_CODE_FIX))
            else:
                rows.append(_check(name, _bad(event), f"{path} has no PrismPath {event} entry, " + (
                    "so what became of each call is not recorded (calls are still decided)" if event in OUTCOME_EVENTS
                    else "so those calls are not governed"), fix))
            continue
        problem = None
        row_fix = fix
        for command in commands_found:
            tail = command.rstrip().endswith("|| exit 2")
            interpreter = _interpreter(command)
            if os.name != "nt" and not tail:
                problem = "the command does not end in `|| exit 2`, so a hook that cannot start lets the call run"
            elif not interpreter or not (os.path.isfile(interpreter) and os.access(interpreter, os.X_OK)):
                problem = f"the interpreter {interpreter!r} does not exist or cannot run"
            else:
                if interpreter not in inspected:
                    inspected[interpreter] = _inspect_interpreter(interpreter, project, running_overlap)
                prob, fix_override = inspected[interpreter]
                if prob:
                    problem = prob
                    if fix_override:
                        row_fix = fix_override
                elif running_overlap:
                    problem = running_overlap
                    row_fix = _HOOK_CODE_FIX
                elif usable is None:
                    usable = interpreter
            if problem:
                break
        if problem:
            rows.append(_check(name, _bad(event), problem, row_fix))
        else:
            rows.append(_check(name, "ok", f"{event} runs {commands_found[0]}"))
    return rows, usable


def _check_dry_run(home: Path, project: Path, interpreter: Optional[str], budget_ms: float) -> Dict[str, Any]:
    name = "hook-dry-run"
    if interpreter is None:
        return _check(name, "fail", "not run: there is no hook interpreter that imports prismpath", _init_fix(project),
                      budget_ms=budget_ms)
    sample = {"session_id": "prismpath-doctor", "cwd": str(project), "hook_event_name": "PreToolUse", "tool_name": "Read",
              "tool_input": {"file_path": str(project / "README.md")}}
    start = time.perf_counter()
    try:
        done = subprocess.run([interpreter, "-c", _DRY_RUN, str(home)], input=json.dumps(sample).encode(),
                              capture_output=True, timeout=60, cwd=str(project) if project.is_dir() else None)
    except Exception as exc:  # noqa: BLE001
        return _check(name, "fail", f"the dry run did not finish ({home_detail(exc)})", "prismpath agent status", budget_ms=budget_ms)
    elapsed = (time.perf_counter() - start) * 1000
    answer = done.stdout.decode("utf-8", "replace").strip()
    if done.returncode != 0 or answer != "allow":
        why = answer or (done.stderr.decode("utf-8", "replace").strip().splitlines() or ["no answer"])[-1]
        return _check(name, "fail", f"a Read of a file in the project did not answer allow ({home_detail(Exception(why))})",
                      "prismpath agent init", budget_ms=budget_ms, elapsed_ms=round(elapsed, 1))
    if elapsed > budget_ms:
        return _check(name, "warn", f"a Read of a file in the project answered allow in {elapsed:.0f} ms, over the "
                      f"{budget_ms:g} ms budget; a slow hook slows every tool call",
                      "run it again when the machine is idle, and `prismpath agent status` to see what is installed",
                      budget_ms=budget_ms, elapsed_ms=round(elapsed, 1))
    return _check(name, "ok", f"a Read of a file in the project answered allow in {elapsed:.0f} ms (budget {budget_ms:g} ms)",
                  budget_ms=budget_ms, elapsed_ms=round(elapsed, 1))


# -------------------------------------------------------------------------------------------- runs
def _check_runs(home: Path, now: float) -> Dict[str, Any]:
    from prismpath.ledgers import run_observer, run_store as runmod, witness
    from prismpath.reading import session_state
    store = runmod.RunStore(home / RUNS_DIR, fold=session_state.FOLD)
    try:
        runs = store.runs()
    except Exception as exc:  # noqa: BLE001
        return _check("runs", "fail", f"the runs directory does not read ({home_detail(exc)})", "prismpath agent verify")
    if not runs:
        return _check("runs", "ok", "no runs yet", runs=0)
    failed, stale, opened, witnessed = [], [], 0, 0
    scratch = Path(tempfile.mkdtemp(prefix="prismpath-doctor-"))
    try:
        for index, original in enumerate(runs):
            try:
                copy = scratch / str(index)
                shutil.copytree(original.dir, copy)
                run = runmod.Run(copy, original.session, session_state.FOLD)
                summary = run.summary()
                if summary["receipts"]:
                    # judged as `prismpath agent verify` judges it, with the witness the home pins. An open run is
                    # sealed here on the copy without asking the witness, so its witness is read at its next seal
                    result = run.verify(home, seal=summary["seal"] != "diverged", seal_asks_witness=False)
                    findings = verify_findings(result, run.outcome_counts(), witness=not summary["open"],
                                               observer=run_observer.of_run(run))
                    if findings:
                        failed.append(f"{original.session}: " + ", ".join(findings))
                    elif result["witness"].get("status") == witness.WITNESSED and not summary["open"]:
                        witnessed += 1
                if summary["open"]:
                    opened += 1
                    journal = original.dir / runmod.JOURNAL
                    age = now - (journal.stat().st_mtime if journal.exists() else original.dir.stat().st_mtime)
                    if age > OPEN_RUN_DAYS * 86400:
                        stale.append(f"{original.session} ({age / 86400:.0f} days)")
            except Exception as exc:  # noqa: BLE001 - the run that does not verify is the finding
                failed.append(f"{original.session}: {home_detail(exc)}")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if failed:
        return _check("runs", "fail", "a run fails verification: " + "; ".join(failed), "prismpath agent verify", runs=len(runs),
                      failed=len(failed))
    if stale:
        return _check("runs", "warn", "open for more than a day: " + ", ".join(stale), "prismpath agent verify",
                      runs=len(runs), stale=len(stale))
    witness_note = f", {witnessed} witnessed by the pinned witness" if witnessed else ""
    return _check("runs", "ok", f"{len(runs)} runs verify ({opened} still open{witness_note})", runs=len(runs),
                  witnessed=witnessed)


def _check_home_generation(home: Path) -> Optional[Dict[str, Any]]:
    """The home's generation against the head its outside witness holds, asked live, when the home names a witness."""
    from prismpath.agent import home_witness
    from prismpath.ledgers import home_generation
    standing = home_witness.check_live(home)
    if standing is None:
        return None
    if standing["status"] == home_generation.NOT_REPORTED:
        return _check("home-generation", "warn", standing["detail"], "prismpath agent init", standing=standing["status"])
    if not standing["ok"]:
        fix = ("prismpath agent witness-reset --reason TEXT, if this is a restored backup or a moved home, else put the "
               "home's newer files back" if standing.get("cause") else "check the witness and the pinned key")
        return _check("home-generation", "fail", standing["detail"], fix, standing=standing["status"],
                      cause=standing.get("cause"))
    return _check("home-generation", "ok", standing["detail"], standing=standing["status"],
                  generation=standing["generation"])


def _check_disk(home: Path) -> Dict[str, Any]:
    target = home / RUNS_DIR
    while not target.exists() and target != target.parent:
        target = target.parent
    free = shutil.disk_usage(target).free
    gib = free / (1 << 30)
    if free < LOW_DISK_BYTES:
        return _check("disk", "warn", f"{gib:.2f} GiB free under {home / RUNS_DIR}, under 1 GiB; a run that cannot write "
                      f"its receipt is refused", f"free space on the disk that holds {_q(home / RUNS_DIR)}", free_bytes=free)
    return _check("disk", "ok", f"{gib:.1f} GiB free under {home / RUNS_DIR}", free_bytes=free)


def _check_hook_errors(home: Path) -> Dict[str, Any]:
    count = hook_errors.count(home)
    if count:
        return _check("hook-errors", "warn", f"{count} calls were refused with cause 126 and left no receipt; each is a "
                      f"line in {home / hook_errors.HOOK_ERRORS_FILE}", f"read {_q(home / hook_errors.HOOK_ERRORS_FILE)}",
                      hook_errors=count)
    return _check("hook-errors", "ok", "no call was refused for a hook error", hook_errors=0)


# ----------------------------------------------------------------------------------------- report
def _control_rows(home: Path) -> List[Dict[str, Any]]:
    """The control-files row, only where a recorded policy is usable (the policy row already failed otherwise)."""
    try:
        commands.load_checked(home)
    except Exception:  # noqa: BLE001
        return []
    return [_check_control(home)]


def diagnose(project: Path, budget_ms: float = BUDGET_MS, now: Optional[float] = None) -> Dict[str, Any]:
    home = commands.config_dir()
    project = Path(project)
    checks = _check_permissions(home, project)
    if home.is_dir():
        checks += [_check_key_pair(home, role) for role in KEY_ROLES] + [_check_policy(home)] + _control_rows(home)
    state = commands.confinement_state()
    checks.append(_check("shell-confinement", "ok" if state["confined"] else "fail" if "refused" in state["detail"] else "warn",
                         state["detail"], None if state["confined"] else
                         ("install bubblewrap (bwrap) so allowed shell commands can run" if "refused" in state["detail"] else None)))
    hook_rows, interpreter = _check_hooks(project)
    checks += hook_rows
    checks.append(_check_dry_run(home, project, interpreter, budget_ms) if home.is_dir() else
                  _check("hook-dry-run", "fail", "not run: there is no configuration directory", "prismpath agent init",
                         budget_ms=budget_ms))
    if home.is_dir():
        checks += [_check_runs(home, time.time() if now is None else now), _check_disk(home),
                   _check_hook_errors(home)]
        generation_row = _check_home_generation(home)
        if generation_row is not None:
            checks.append(generation_row)
    counts = {s: sum(1 for c in checks if c["status"] == s) for s in ("ok", "warn", "fail")}
    return {"config_dir": str(home), "project": str(project), "budget_ms": budget_ms, "ok": counts["fail"] == 0,
            "counts": counts, "checks": checks}


def doctor(project: Path, as_json: bool, budget_ms: float = BUDGET_MS, out=None, now: Optional[float] = None) -> int:
    out = out or sys.stdout
    report = diagnose(project, budget_ms, now)
    if as_json:
        print(json.dumps(report, indent=2), file=out)
    else:
        for row in report["checks"]:
            print(f"{row['status'].upper():4}  {row['check']}: {row['detail']}", file=out)
            if row["fix"] and row["status"] != "ok":
                print(f"      fix: {row['fix']}", file=out)
        c = report["counts"]
        print(f"{c['ok']} ok, {c['warn']} warn, {c['fail']} fail", file=out)
    return 0 if report["ok"] else 1
