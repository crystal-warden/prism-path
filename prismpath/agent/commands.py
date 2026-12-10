# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""`prismpath agent init | hook | verify | status`: a Claude Code session governed by the core, from one command.

Where things live. Everything the commands keep is in one directory of the user's configuration directory,
`<config>/prismpath/agent` (mode 0700), where `<config>` is XDG_CONFIG_HOME or ~/.config on Linux,
~/Library/Application Support on macOS and %APPDATA% on Windows:

  authority.key, authority.pub   the authority key, which says which policy may run (mode 0600)
  instance.key, instance.pub     the instance key, which signs the root statement over a run (mode 0600)
  policy.core.json               the policy image every hook call decides under: the starter `init --policy`
                                 chose (`strict`, `default`, `review` or `session`), `default` (agent_default) unless told
  policy.attestation.json        its sealed `policy.core` distribution envelope on the stream `local`, signed
                                 with the authority key (L1 of spec-policy-distribution.md). A home recorded
                                 before distribution envelopes holds the older `prismpath.core-image/1` attestation here, which
                                 is still read, with a `legacy_form` event in audit.log, until `init` runs again
  audit.log                      the home's own audit log (`legacy_form` events, signed by the instance key)
  runs/<session>                 one run per Claude Code session (`prismpath.ledgers.run_store`)

`init` makes the keys (never replacing one), records the policy with its attestation, and writes the hook
entries into the project's `.claude/settings.json` only after showing the change and being told yes.

`hook` is what Claude Code runs. It FAILS CLOSED: whatever goes wrong (input that does not read, a missing or
broken key, a policy whose attestation does not verify, any exception at all) the answer is `deny` with the
registered cause 126 `agent:hook-error`, never an allow. Each hook call is a new process, so its import cost
is the hook's latency: this module and everything the hook path imports load no numpy and nothing the
decision does not need (tests/test_agent_cli.py checks it), and the heavier modules are imported inside the
functions that use them.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from prismpath.agent import dist_kind  # noqa: F401 - registers the agent kind for every reader of a home
from prismpath.onion import home as onion_home
# The home, its keys and its attestation live in the onion (prismpath/onion/home.py), which the gateway reads too.
# The names stay here for every caller that reads them from the agent's commands.
from prismpath.onion.home import (AGENT_DIR, ATTESTATION_FILE, KEY_ROLES, LOCAL_KINDS, POLICY_CASE,  # noqa: F401
                                  POLICY_FILE, RUNS_DIR, AgentError, Committed, config_dir, home_workspace_problem,
                                  hook_code_locations, hook_code_paths, hook_code_workspace_problem, load_distributed,
                                  workspace_overlap_problem)

# The decision use case lives in prismpath/agent/decide.py and the settings entries in prismpath/agent/hook_settings.py.
# The names stay here for every caller that reads them from the agent's commands.
from prismpath.agent.decide import (FLOOR_RUN, HOOK_DEADLINE_S, HOOK_ERROR, OUTCOME_EVENTS, SANDBOX_ERROR,  # noqa: F401
                                    STATE_ATTEMPTS, deny_answer, failure_class, floor_decide, floor_run, floor_session,
                                    floor_session_of, hook, hook_within,
                                    load_checked, observation_answer, outcome_answer, receipt_id)
from prismpath.agent.hook_settings import HOOK_EVENTS, is_ours, merged_settings, settings_text  # noqa: F401


# Python 3.10's stand-in for -P: `python -c` puts '' (the current directory) first on sys.path; drop it, then run
# the module named by the first argument as `python -m` would.
LAUNCHER_310 = ("import sys, runpy; del sys.path[0]; "
                "runpy.run_module(sys.argv.pop(1), run_name='__main__', alter_sys=True)")


def hook_command() -> str:
    """The command Claude Code runs: this interpreter, so the hook runs the PrismPath that was installed."""
    # `python -m` puts the current directory, which Claude Code sets to the workspace, first on sys.path, so a
    # `prismpath/` package the agent planted there would run in place of the installed one, before any call is
    # classified. -P (3.11 and later) drops that entry. 3.10 has no -P, and -I would also drop the user's site and
    # PYTHONPATH, so a `pip install --user` PrismPath would not import and every call would be refused; there a short
    # -c launcher drops only that first entry and runs the module named by the next word.
    if sys.version_info >= (3, 11):
        argv = [sys.executable, "-P", "-m", "prismpath", "agent", "hook"]
    else:
        argv = [sys.executable, "-c", LAUNCHER_310, "prismpath", "agent", "hook"]
    if os.name == "nt":                                     # pragma: no cover
        import subprocess
        return subprocess.list2cmdline(argv)
    import shlex
    # Claude Code blocks a call only on exit 2; a hook that cannot even import prismpath exits 1, which it treats
    # as a non-blocking error and lets the call run. `|| exit 2` turns any such failure into a block, so the
    # hook fails closed before Python is reached as well as after.
    return " ".join(shlex.quote(word) for word in argv) + " || exit 2"


sha256_hex = onion_home.sha256_hex
key_paths = onion_home.key_paths
key_id = onion_home.key_id
_make_dir = onion_home.make_dir
_ensure_key = onion_home.ensure_key
_attestation = onion_home.attestation
_is_sealed = onion_home.is_sealed
_check_sealed = onion_home.check_sealed
home_detail = onion_home.detail
require_keys = onion_home.require_keys


def hosts_of(home: Path):
    """The hosts a distributed home's egress proxy may reach: the committed `egress.hosts` (section 3)."""
    return dist_kind.hosts(load_distributed(home)[1])


# ------------------------------------------------------------------------------------------------- init
def _write_hook_entries(project, yes: bool, as_json: bool, confirm, out):
    """Show and, with consent, write the hook entries into the project's `.claude/settings.json`. Returns the path,
    what became of it (unchanged, written or not written) and the diff shown."""
    import difflib
    path = Path(project) / ".claude" / "settings.json"
    before_text = path.read_text(encoding="utf-8") if path.exists() else ""
    try:
        before = json.loads(before_text) if before_text.strip() else {}
    except json.JSONDecodeError as exc:
        raise AgentError(f"{path} is not valid JSON ({exc}); it is left as it is") from exc
    if not isinstance(before, dict):
        raise AgentError(f"{path} does not hold a JSON object; it is left as it is")
    after = merged_settings(before, hook_command())
    after_text = settings_text(after)
    diff = "" if after == before else "".join(difflib.unified_diff(
        before_text.splitlines(True) if before_text else [], after_text.splitlines(True),
        fromfile=str(path) if before_text else "/dev/null", tofile=str(path)))
    if not diff:
        settings_state = "unchanged"
    else:
        if not as_json:
            print(f"The hook entries for {path}:\n{diff}", file=out)
        if yes:
            agreed = True
        elif confirm is not None:
            agreed = confirm(f"Write this change to {path}? [y/N] ")
        elif not as_json and sys.stdin.isatty():
            agreed = input(f"Write this change to {path}? [y/N] ").strip().lower() in ("y", "yes")
        else:
            agreed = False
        if agreed:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(after_text, encoding="utf-8")
            os.replace(tmp, path)
            settings_state = "written"
        else:
            settings_state = "not written"
    return path, settings_state, diff


def follow(project: Path, stream: str, anchor: Optional[Path], fingerprint: Optional[str], yes: bool,
           as_json: bool, confirm=None, out=None, install=()) -> int:
    """Make the user config directory a home that follows `stream` (spec-policy-distribution.md, P2): the instance
    key and no authority key, the trust anchor received with the install sets in the directories `install` and its
    fingerprint shown, then, run again with the fingerprint the owner gave out of band, the anchor confirmed and the
    hook entries written, with a warning while the home holds no ceiling and action floor (IS3). Its policy is the
    release the PEP commits, read on every load (`load_distributed`)."""
    import time as _time
    from prismpath.agent.dist_kind import AgentHomeAdapter
    from prismpath.distribution.cli import check_install_part, install_statements, warn_bounds
    from prismpath.distribution.pep import Pep, PepRefused
    from prismpath.distribution.trust import read_anchor
    from prismpath.ledgers import root_statement
    out = out or sys.stdout
    home = config_dir()
    overlap = home_workspace_problem(home, Path(project)) or hook_code_workspace_problem(Path(project))
    if overlap:
        raise AgentError(f"{overlap}; nothing was changed")
    _make_dir(home)
    if any(path.exists() for path in key_paths(home, "authority")):
        raise AgentError(f"{home} holds an authority key; a home that follows a stream holds none, so move it aside")
    _ensure_key(home, "instance")
    instance = root_statement.InstanceKey.load(str(key_paths(home, "instance")[0]))
    try:
        pep = Pep(str(home), AgentHomeAdapter(home), instance, lambda: int(_time.time()))
        if fingerprint is None:
            if anchor is None:
                raise AgentError("`--follow` needs `--anchor FILE`, then `--confirm FINGERPRINT`")
            raw = Path(anchor).read_bytes()
            if read_anchor(raw).stream != stream:
                raise AgentError(f"the anchor is for the stream {read_anchor(raw).stream}, not {stream}")
            check_install_part(raw, pep)
            report = {"config_dir": str(home), "stream": stream,
                      "fingerprint": pep.provision(raw, install_statements(install)),
                      "next": "compare it with the owner's, then run again with --confirm FINGERPRINT"}
        else:
            if install:
                raise AgentError("`--install` goes with `--anchor`, before the fingerprint is confirmed")
            pep.confirm(fingerprint)
            missing = warn_bounds(pep)
            path, settings_state, _diff = _write_hook_entries(project, yes, as_json, confirm, out)
            report = {"config_dir": str(home), "stream": pep.stream, "state": pep.state(),
                      "settings": {"path": str(path), "state": settings_state}}
            if missing is not None:
                report["bounds"] = missing
    except (PepRefused, OSError, ValueError) as exc:
        raise AgentError(str(exc)) from None
    print(json.dumps(report, indent=2) if as_json else "\n".join(f"{key}: {value}" for key, value in report.items()),
          file=out)
    return 0


CUSTOM = "custom"                     # the name `init` and `status` give a recorded image that is no starter
MANIFEST = "manifest"                 # the name `init` gives a policy recorded from a policy manifest
POLICY_SUFFIXES = (".rules.md", ".core.json", ".policy.md")


def custom_image(path: Path) -> Tuple[bytes, List[str]]:
    """(image, warnings) of the owner's own policy, a rules source compiled here or an image read as it is, after
    the governed agent's checks (`prismpath policy compile --target agent`, prismpath/agent/target.py). AgentError
    naming each problem, with its line in a rules source, otherwise."""
    from prismpath.agent import target
    from prismpath.kernel import canon2, core_policy, policy_source
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise AgentError(f"{path}: {error.strerror}")
    warnings: List[str] = []
    if path.name.endswith(".rules.md"):
        try:
            compiled = policy_source.compile_full(raw.decode("utf-8"), str(path))
        except UnicodeDecodeError:
            raise AgentError(f"{path} is not UTF-8 text")
        except policy_source.SourceError as error:
            raise AgentError("the rules do not compile\n" + "\n".join(error.lines()))
        image, field_lines, rule_lines = compiled.image, compiled.field_lines, compiled.rule_lines
        warnings = [f"{path}:{line}: warning: {message}" for line, message in compiled.warnings]
        listed = target.check_listed(compiled.values)
        if listed:
            raise AgentError(f"{path} is not a policy the governed agent can run\n" + "\n".join(
                policy_source.SourceError([(target.line_of(where, field_lines, rule_lines), message)
                                           for where, message in listed], str(path)).lines()))
    else:
        image = raw[:-1] if raw.endswith(b"\n") else raw
        refusal = core_policy.load_policy(image)
        if refusal is not None:
            raise AgentError(f"{path} is not a policy image the core reads ({refusal[0]})")
        doc = canon2.loads(image)
        field_lines, rule_lines = {}, []
        found = target.check(image)
        if found:
            raise AgentError(f"{path} is not a policy the governed agent can run\n" + "\n".join(
                f"{path}: {_where(where, doc)}{message}" for where, message in found))
        return image, warnings
    found = target.check(image)
    if found:
        raise AgentError(f"{path} is not a policy the governed agent can run\n" + "\n".join(
            policy_source.SourceError([(target.line_of(where, field_lines, rule_lines), message)
                                       for where, message in found], str(path)).lines()))
    return image, warnings


def _copy_manifest(source: Path, target_dir: Path) -> Path:
    """Copy the manifest at `source` and every file it names, each confined to the manifest's directory, into
    `target_dir`. AgentError when one does not read or is not there."""
    from prismpath.agent import manifest_home
    from prismpath.kernel import policy_manifest
    try:
        text = source.read_bytes().decode("utf-8")
        manifest = policy_manifest.parse(text, str(source))
    except (OSError, UnicodeDecodeError) as error:
        raise AgentError(f"{source}: {getattr(error, 'strerror', None) or error}") from None
    except policy_manifest.ManifestError as error:
        raise AgentError("the manifest does not read\n" + "\n".join(error.lines())) from None
    (target_dir / source.name).write_text(text, encoding="utf-8")
    for name in (manifest.rules, manifest.image, *(ref.path for ref in manifest.files.values())):
        data = manifest_home.read_beside(source.parent, name)
        if data is None:
            raise AgentError(f"{name}, which the manifest names, is not a file beside it of at most 16 MiB")
        out = target_dir / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    return target_dir / source.name


def record_manifest(home: Path, source: Path, witness=None):
    """`agent init --policy NAME.policy.md`: copy the manifest and its files into a staging directory of the home, sign
    the copy with the home's authority key at `policy.seq`, and check it as `prismpath policy manifest check` checks it
    (the agent target alone, the target's compile checks with the information points it names among them). A seq below the one the
    home recorded for the stream is refused. Returns (image, terms, staging directory); the caller writes the image and
    the attestation naming the copy, then puts the copy in place (`manifest_home.install`). AgentError, with the
    staging directory removed and the home as it was, when anything does not hold."""
    import shutil
    import tempfile
    from prismpath.agent import manifest_home
    from prismpath.distribution import manifest_cli
    from prismpath.hotswap import flow_authority
    from prismpath.kernel import policy_manifest
    priv, pub = (str(path) for path in key_paths(home, "authority"))
    staging = Path(tempfile.mkdtemp(prefix=manifest_home.MANIFEST_DIR + ".", dir=home))
    try:
        os.chmod(staging, 0o700)
        copy = _copy_manifest(Path(source), staging)
        manifest = policy_manifest.parse(copy.read_text(encoding="utf-8"), str(copy))
        below = witness.streams.get(manifest.stream, 0) if witness is not None else 0   # read by `init` first
        if manifest.seq < below:
            raise AgentError(f"it is seq {manifest.seq} of {manifest.stream}, and the home recorded seq {below}; sign a "
                             f"new release at a higher seq")
        flow_authority.sign_flow(str(copy), manifest.seq, priv, pub)
        try:
            done = manifest_cli.examine(str(copy), [pub])
        except manifest_cli.Unreadable as error:
            raise AgentError("\n".join(error.lines)) from None
        if done.findings or done.release is None:
            raise AgentError("the manifest does not hold\n" + "\n".join(f.render(Path(source).name)
                                                                          for f in done.findings))
        release = done.release
        if release.manifest.targets != ("agent",):
            raise AgentError(f"an agent home records a release for the agent target alone, and {Path(source).name} is "
                             f"for {', '.join(release.manifest.targets)}")
        try:
            terms = manifest_home.terms_of(release.manifest, dict(release.files), release.image)
        except Exception as error:   # noqa: BLE001 - a key no reader holds, or a side file that does not read
            raise AgentError(str(error)) from None
        from dataclasses import replace
        final = home / manifest_home.MANIFEST_DIR / copy.name
        return release.image, replace(terms, path=str(final)), staging
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


RESET_NOTICE = "manifest.reset.json"   # what `init --reset-floor` discarded, shown by `agent status` until removed


def _reset_notice(home: Path, problem: str) -> None:
    """Keep a notice of a floor reset in the home, for `agent status` to show: when, and what was discarded."""
    import shutil
    from prismpath.agent import manifest_home
    floor_path = home / manifest_home.FLOOR_FILE
    saved = ""
    if floor_path.exists():
        saved = f"{manifest_home.FLOOR_FILE}.discarded.{int(time.time())}"
        shutil.copy2(floor_path, home / saved)
    notice = {"reset_at": int(time.time()), "problem": problem, "discarded_floor_kept_as": saved,
              "said": "the manifest floor did not verify and was discarded by `prismpath agent init --policy FILE "
                      "--reset-floor`; the home no longer knows which manifests it recorded before"}
    tmp = home / (RESET_NOTICE + ".tmp")
    tmp.write_text(json.dumps(notice, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, home / RESET_NOTICE)


def _holds_manifest(home: Path) -> bool:
    """Whether the home recorded a policy manifest and has not left it on purpose (`manifest_home.held_manifest`)."""
    from prismpath.agent import manifest_home
    return manifest_home.held_manifest(home)


def _stream_seq(terms) -> Tuple[str, int]:
    """(stream, seq) of the manifest copy `terms` came from."""
    from prismpath.kernel import policy_manifest
    manifest = policy_manifest.parse(Path(terms.path).read_text(encoding="utf-8"), terms.path)
    return manifest.stream, manifest.seq


def _where(where, doc) -> str:
    if isinstance(where, str):
        return f"field {where}, "
    if isinstance(where, int):
        return f"rule {where + 1} of {len(doc['rules'])}, "
    return ""


def init(project: Path, yes: bool, as_json: bool, confirm=None, out=None, policy: Optional[str] = None,
         reset_floor: bool = False, accept_loosening: Optional[List[str]] = None) -> int:
    """Keys, policy and the project's hook entries. `confirm(prompt) -> bool` asks the person; None means
    ask on a terminal and otherwise take no for an answer. `policy` names the starter to record (`strict`,
    `default`, `review`, `session`) or the path of the owner's own rules source or image (`custom_image`); None
    keeps the policy already recorded, starter or not, and records `default` where there is none.

    `accept_loosening` lists the loosening keys the owner accepts when the new policy allows more than the recorded
    terms (`manifest_home.LOOSENING_KEYS`). Every key in the loosened list, including `unverified` when the recorded
    manifest did not verify, must be named, or `init` refuses and changes nothing. The accepted keys are signed into
    the manifest floor and shown by `agent status`.

    `reset_floor` is the one way out of a home whose signed manifest floor does not verify (it was damaged, or the
    authority key it was signed with is gone): with `policy` given, and only when the floor does not verify, the floor
    is discarded, the policy is recorded with a new one, and a notice is kept that `agent status` shows. Every check
    is made before anything in the home is written, so a refused `init` changes nothing."""
    out = out or sys.stdout
    home = config_dir()
    overlap = home_workspace_problem(home, Path(project)) or hook_code_workspace_problem(Path(project))
    if overlap:
        raise AgentError(f"{overlap}; nothing was changed")
    from prismpath.agent import manifest_home
    from prismpath.agent.policy import DEFAULT_STARTER, STARTERS, Policy, older_starter_of, starter_of, starter_path
    accepted_list = list(accept_loosening or ())
    unknown_accepted = [key for key in accepted_list if key not in manifest_home.LOOSENING_KEYS]
    if unknown_accepted:
        raise AgentError(
            f"unknown --accept-loosening key {', '.join(repr(key) for key in unknown_accepted)}; "
            f"the loosening keys are {', '.join(manifest_home.LOOSENING_KEYS)}, so nothing was changed")
    accepted_set = set(accepted_list)
    custom: Optional[bytes] = None
    warnings: List[str] = []
    label = None
    if policy is not None and policy not in STARTERS:
        if not policy.endswith(POLICY_SUFFIXES):
            raise AgentError(f"no starter policy named {policy!r}. The starters are {', '.join(STARTERS)}, and your "
                             f"own policy is a file ending in .rules.md or .core.json, or a policy manifest ending in .policy.md")
        if not policy.endswith(".policy.md"):
            custom, warnings = custom_image(Path(policy))      # checked before the home is touched
        label = Path(policy).name
    if onion_home.is_distributed(home):
        raise AgentError(f"{home} follows a stream, so its policy is the release its PEP commits and none is recorded "
                         f"here; nothing was changed")
    _make_dir(home)
    keys = {role: _ensure_key(home, role) for role in KEY_ROLES}
    from prismpath.ledgers import root_statement
    root_statement.check_separation(root_statement.InstanceKey.load(str(key_paths(home, "instance")[0])),
                                    [key_id(home, "authority")])
    try:
        witness = manifest_home.read_floor(home)      # read before anything is written, so a refusal changes nothing
        floor_problem = ""
    except manifest_home.ManifestHomeError as exc:
        witness, floor_problem = None, str(exc)
    if reset_floor and (policy is None or not floor_problem):
        raise AgentError("`--reset-floor` is for a home whose manifest floor does not verify, with the policy to record "
                         "named by `--policy`; " + ("this floor verifies" if not floor_problem else "no --policy was given")
                         + ", so nothing was changed")
    if floor_problem and not reset_floor:
        raise AgentError(f"{floor_problem}; nothing was changed")
    had_policy = (home / POLICY_FILE).exists() or (home / ATTESTATION_FILE).exists()
    try:
        recorded: Optional[bytes] = load_checked(home)[0].image
        recorded_terms = manifest_home.terms(home, recorded)
    except Exception as exc:  # noqa: BLE001 - absent or not verifying: record it again
        if policy is None and (_holds_manifest(home) or witness is not None):
            # a home that recorded a manifest is never moved to the default starter because its manifest stopped
            # verifying (its release ended, a file changed): that would replace the owner's terms by a timer
            raise AgentError(f"the home's policy manifest does not verify ({home_detail(exc)}); nothing was changed. Record "
                             f"it again with `prismpath agent init --policy NAME.policy.md`, or record a starter or "
                             f"rules file with `--policy`") from None
        from dataclasses import replace
        recorded, recorded_terms = None, manifest_home.DEFAULT
        unverified = _holds_manifest(home)
        if unverified:
            # the copy's own terms, read without verifying it, when it still reads; else no terms can be compared and
            # the report says the recorded manifest did not verify (`unverified` heads the loosened list)
            stated = manifest_home.unverified_terms(home)
            recorded_terms = replace(stated if stated is not None else manifest_home.DEFAULT,
                                     manifest_sha256="unverified")
    terms = None
    staging = None
    try:
        if policy is not None and policy.endswith(".policy.md"):
            # the manifest and its files are copied into the home, signed there with the home's authority key and checked
            # as `policy manifest check` checks it; the image it names is the one recorded (record_manifest)
            try:
                custom, terms, staging = record_manifest(home, Path(policy), witness)
            except AgentError as exc:
                raise AgentError(f"{policy} is not a manifest the governed agent can run\n{exc}") from None
        kept = recorded is not None and (starter_of(recorded) or (older_starter_of(recorded) or (None,))[0] or CUSTOM)
        if policy is None and recorded_terms.manifest_sha256:
            terms = recorded_terms                    # a policy recorded from a manifest is kept with its manifest
        starter = (MANIFEST if terms is not None else CUSTOM) if custom is not None else (policy or kept or DEFAULT_STARTER)
        if custom is not None:
            image = custom
        elif starter == CUSTOM:
            image = recorded                 # the owner's own policy, recorded before, is kept as it is
        else:
            image = Policy.load(starter_path(starter)).image
        label = label or STARTERS.get(starter, POLICY_FILE)
        if recorded is None:
            policy_state = "recorded"
        else:
            policy_state = "kept" if recorded == image else "updated"
        # what the new terms allow beyond the recorded ones, a manifest's or the defaults a starter or rules file runs
        # under; refused unless the owner names every loosened key with --accept-loosening
        loosened = manifest_home.loosened(recorded_terms, terms or manifest_home.DEFAULT) \
            if recorded_terms.manifest_sha256 or (had_policy and terms is not None) else []
        if recorded_terms.manifest_sha256 == "unverified":
            loosened = ["unverified", *loosened]      # compared with the copy's terms as it states them, unverified
        missing = [key for key in loosened if key not in accepted_set]
        if missing:
            flags = " ".join(f"--accept-loosening {key}" for key in loosened)
            detail = (f"by {', '.join(loosened)} (missing: {', '.join(missing)})"
                      if len(missing) < len(loosened) else f"by {', '.join(missing)}")
            raise AgentError(f"the policy loosens the recorded terms {detail}; nothing was changed. "
                             f"Pass `{flags}` to record it")
        named = terms.manifest_sha256 if terms is not None else ""
        # a home recorded before distribution envelopes keeps its policy and has its older attestation sealed again as an envelope (L1)
        older = (home / ATTESTATION_FILE).is_file() and not _is_sealed((home / ATTESTATION_FILE).read_bytes())
        try:
            attested_now = onion_home.attested_state(home) if recorded is not None and not older else None
        except Exception:  # noqa: BLE001 - an attestation that does not verify is written again
            attested_now = None
        # The floor is written when a manifest is put in place, when the home leaves the manifest in force, after a
        # reset, or when a loosening is accepted; each write is a new generation, carried by the attestation with it.
        need_floor = staging is not None or reset_floor or bool(loosened) or (witness is not None and witness.current != named)
        if need_floor:
            generation = manifest_home.next_generation(witness, attested_now[1] if attested_now else 1)
        else:
            generation = witness.generation if witness is not None else 1
        # The image and an attestation that names the manifest (or none) are written first, then the copy is put in
        # place, then a copy no longer named is removed: a crash at any information point leaves an attestation and a manifest
        # directory that disagree, which refuses every call (manifest_home.recorded), never other terms.
        if reset_floor:
            _reset_notice(home, floor_problem)
        if policy_state != "kept" or older or attested_now != (named, generation):
            for name, data in ((POLICY_FILE, image),
                               (ATTESTATION_FILE, _attestation(home, image, label, manifest_sha256=named,
                                                               generation=generation))):
                tmp = home / (name + ".tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                os.replace(tmp, home / name)
        # then the signed floor names what is in force: a crash before it leaves a floor that names something else
        if staging is not None:
            manifest_home.install(home, staging)
        elif terms is None:
            manifest_home.forget(home)            # the policy recorded now is no manifest's
        if need_floor:
            stream, seq = _stream_seq(terms) if staging is not None else (None, None)
            floor_accepted = (tuple(loosened) if loosened else
                              (witness.accepted_loosening if witness is not None and witness.current == named else ()))
            manifest_home.write_floor(home, named, generation, stream, seq, witness, accepted_loosening=floor_accepted)
    finally:
        if staging is not None and staging.exists():
            import shutil
            shutil.rmtree(staging, ignore_errors=True)
    load_checked(home)
    from prismpath.agent import sandbox_hook
    sandbox_problem = None
    if sandbox_hook.supported():
        try:
            sandbox_hook.profile_for(home, image)      # compile once now, so the first Bash call does not
        except sandbox_hook.SandboxRefused as exc:      # the hook denies Bash with cause 129 until this is fixed
            sandbox_problem = str(exc) or type(exc).__name__

    path, settings_state, diff = _write_hook_entries(project, yes, as_json, confirm, out)
    report = {"config_dir": str(home),
              "keys": {role: {"id": key_id(home, role), "state": keys[role]} for role in KEY_ROLES},
              "policy": {"name": starter, "image": label, "sha256": sha256_hex(image),
                         "state": policy_state, "warnings": warnings,
                         **({"loosened": loosened} if loosened else {})},
              **({"manifest": {"path": terms.path, "sha256": terms.manifest_sha256, "points": list(terms.information_points),
                               "loosened": loosened}} if terms is not None else {}),
              "settings": {"path": str(path), "state": settings_state, "diff": diff, "command": hook_command()},
              "sandbox": {"problem": sandbox_problem}}
    if as_json:
        print(json.dumps(report, indent=2), file=out)
    else:
        for role in KEY_ROLES:
            print(f"{role} key {report['keys'][role]['id']} ({keys[role]}) in {home}", file=out)
        for warning in warnings:
            print(warning, file=out)
        print(f"policy {starter} ({label}) sha256 {report['policy']['sha256']} ({policy_state}), "
              f"attested by the authority key", file=out)
        if terms is not None:
            print(f"manifest {terms.path} sha256 {terms.manifest_sha256}, signed by the authority key", file=out)
        if loosened:
            print(f"note: the policy recorded now loosens the terms recorded before by "
                  f"{', '.join(loosened)}, accepted by the owner and signed in the manifest floor", file=out)
        if custom is not None:
            print("the policy passed the governed agent's checks (reading domain, fields, control files, connections, "
                  "sandbox profile); `prismpath agent rules` shows what it decides", file=out)
        if settings_state == "not written":
            print(f"{path} was not changed; run again with --yes to write the hook entries", file=out)
        else:
            print(f"{path}: {settings_state}", file=out)
        if sandbox_problem:
            print(f"warning: the sandbox profile could not be prepared ({sandbox_problem}), so every allowed shell "
                  f"command will be refused with cause 129 until it is fixed; `prismpath agent doctor` says more",
                  file=out)
    return 0 if settings_state != "not written" else 1


# ------------------------------------------------------------------------------------------------- hook
def hook_main() -> int:
    """Read stdin, answer on stdout, exit 0 (a nonzero exit would let Claude Code run the call)."""
    try:
        raw = sys.stdin.buffer.read()
    except BaseException as exc:  # noqa: BLE001
        answer = deny_answer(home_detail(exc))
    else:
        answer = hook_within(raw)
    try:
        sys.stdout.write(json.dumps(answer) + "\n")
        sys.stdout.flush()
    except BaseException:  # noqa: BLE001 - nothing left to tell; Claude Code treats no answer as no decision
        pass
    return 0


# ------------------------------------------------------------------------------------------ verify, status
def verify(as_json: bool, tamper_demo: bool = False, out=None, witness_pub: Optional[str] = None,
           ask_witness: Optional[str] = None) -> int:
    from prismpath.reading import session_state
    from prismpath.ledgers import run_store, witness_service
    out = out or sys.stdout
    home = config_dir()
    stream = onion_home.is_distributed(home)
    if stream:          # SI10: a home that follows a stream holds its instance key and its anchor, no authority key
        for path in onion_home.key_paths(home, "instance"):
            if not path.is_file():
                raise AgentError(f"no instance key at {path}; run `prismpath agent init --follow`")
    else:
        require_keys(home)
    pin = witness_service.read_pin_file(witness_pub, AgentError)
    store = session_state.store(home / RUNS_DIR)
    results: List[Dict[str, Any]] = []
    for run in store.runs():
        row: Dict[str, Any] = {"session": run.session, "dir": run.dir.name}
        try:
            summary = run.summary()
            row["was"] = "open" if summary["open"] else "sealed"
            if summary["receipts"] == 0:
                row.update(receipts=0, verified=True, note="no receipts yet")
            else:
                # an open run (never sealed, a first seal cut short, receipts appended since) is sealed first;
                # a sealed run whose receipts are not the journal's is verified as it stands, never resealed
                # over, so a changed seal file is refused rather than repaired
                if summary["seal"] == "diverged":
                    row["was"] = "sealed over other receipts than the journal's"
                result = run.verify(home, seal=summary["seal"] != "diverged", witness_pin=pin, ask_witness=ask_witness)
                checks = (result["disagree"] == 0 and result["root_statement"] == "signed"
                          and result["witness"]["ok"])
                # a run this call had to seal is signed over what the journal holds now: a record cut before that
                # shows nothing, so it is reported as sealed now and never counted as verified
                row.update(receipts=result["receipts"], replayed=result["replayed"], disagree=result["disagree"],
                           root_statement=result["root_statement"], observations=result.get("observations", 0),
                           outcomes=result.get("outcomes", 0), bound=result.get("bound", {}),
                           marks=result["marks"], witness=result["witness"], sealed_now=result["sealed_now"],
                           refused=not checks, verified=checks and result["sealed_now"] is None)
        except (run_store.RunError, Exception) as exc:  # noqa: BLE001 - one bad run does not stop the others
            row.update(verified=False, refused=True, error=home_detail(exc))
        results.append(row)
    refused = any(r.get("refused") for r in results)
    sealed_now = [r["session"] for r in results if r.get("sealed_now")]
    report: Dict[str, Any] = {"config_dir": str(home), "runs": results,
                              "verified": all(r["verified"] is not False for r in results),
                              "sealed_now": sealed_now}
    if stream:          # SI11: the floor's own receipts, chained and sealed by the instance key
        from prismpath.agent import dist_kind as agent_home
        floor = agent_home.floor_receipts(home).verify((home / "instance.pub").read_bytes())
        report["floor_receipts"] = floor
        report["verified"] = report["verified"] and not floor["problems"]
        refused = refused or bool(floor["problems"])
    if tamper_demo:
        report["tamper_demo"] = _tamper_demo(home, [r for r in results if r["verified"] and r.get("receipts")])
    tamper_failed = tamper_demo and report["tamper_demo"].get("refused") is not True
    code = 1 if refused or tamper_failed else 2 if sealed_now else 0     # 2: nothing refused, but a run was sealed now
    if as_json:
        print(json.dumps(report, indent=2), file=out)
    else:
        if not results:
            print(f"no runs in {home / RUNS_DIR}", file=out)
        for row in results:
            if row.get("error"):
                print(f"{row['session']}: REFUSED ({row['error']})", file=out)
            elif row.get("note"):
                print(f"{row['session']}: {row['note']}", file=out)
            else:
                print(f"{row['session']}: {row['receipts']} receipts, {row['replayed']} replayed through the reference "
                      f"kernel, {row['disagree']} disagree, root statement {row['root_statement']} "
                      f"(was {row['was']}){' REFUSED' if row['refused'] else ''}"
                      + (f"; SEALED NOW, not verified: the run was {row['sealed_now']} and this command signed the "
                         f"journal as it stands, so a receipt cut before now cannot show" if row.get("sealed_now") else "")
                      + witness_text(row.get("witness"))
                      + (f"; {row['observations']} sandbox observations bound to their receipts, none of them a decision"
                         if row.get("observations") else "")
                      + (f"; {row['outcomes']} outcome entries chained and bound to their receipts (outside the signed root, none of them a decision)"
                         if row.get("outcomes") else "")
                      + (f"; allowed host list sha256 {', '.join(row['bound']['hosts_sha256'])} (kept on the journal lines, "
                         f"{marks_text(row)})"
                         if row.get("bound", {}).get("hosts_sha256") else "")
                      + (f"; receipts decided in a run the signed policy did not cover, started with "
                         f"{' and '.join(row['bound']['uncovered'])} (kept on the journal lines, {marks_text(row)})"
                         if row.get("bound", {}).get("uncovered") else "")
                      + ("; the marks kept beside the receipts are not covered by the signed root (sealed before the "
                         "journal was bound)" if row.get("marks") == "not covered" else ""), file=out)
        demo = report.get("tamper_demo")
        if demo is not None:
            if demo.get("refused") is True:
                print(f"tamper demo: a copy of {demo['session']} with byte {demo['offset']} of {demo['file']} "
                      f"flipped is refused: {demo['reason']}. The copy was deleted.", file=out)
            else:
                print(f"tamper demo: {demo.get('reason')}", file=out)
    return code


def marks_text(row: Dict[str, Any]) -> str:
    """Where the marks kept beside a receipt stand against the signed root, for a verify line."""
    return ("under the signed root through the journal hash" if row.get("marks") == "covered"
            else "outside the signed root")


def witness_text(report: Optional[Dict[str, Any]]) -> str:
    """`; witness <status>` for a verify line when the home pins a witness key, else nothing."""
    from prismpath.ledgers import witness_service
    return witness_service.verify_suffix(report)


def _tamper_demo(home: Path, verified_rows) -> Dict[str, Any]:
    import shutil
    import tempfile
    from prismpath.ledgers import core_evidence
    if not verified_rows:
        return {"refused": None, "reason": "there is no verified run with receipts to copy"}
    row = verified_rows[-1]
    scratch = Path(tempfile.mkdtemp(prefix="prismpath-tamper-"))
    try:
        copy = scratch / "run"
        shutil.copytree(home / RUNS_DIR / row["dir"], copy)
        target = copy / "receipts.jsonl"
        data = bytearray(target.read_bytes())
        offset = len(data) // 2
        data[offset] ^= 0x01
        target.write_bytes(bytes(data))
        try:
            core_evidence.verify(copy, sample=None, pin_authority=home / "authority.pub",
                                 pin_instance=home / "instance.pub")
        except Exception as exc:  # noqa: BLE001 - the refusal is the information point of the demo
            return {"session": row["session"], "file": "receipts.jsonl", "offset": offset, "refused": True,
                    "reason": home_detail(exc)}
        return {"session": row["session"], "file": "receipts.jsonl", "offset": offset, "refused": False,
                "reason": "the tampered copy verified, which must never happen"}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def run(program: List[str], workspace: Optional[str] = None, credential: Optional[str] = None,
        egress_log: Optional[str] = None, max_processes: Optional[int] = None,
        local_model: Optional[str] = None, extra_ro: Optional[List[str]] = None,
        allowed_hosts: Optional[List[str]] = None) -> int:
    """`prismpath agent run -- PROGRAM [ARGS]`: the program as the agent, under the sandbox with only the hosts the
    recorded policy allows reachable (the model API, and `allowed_hosts` if the policy allows that class;
    prismpath/agent/launcher.py). Exits with the program's status. Raises AgentError, with
    nothing run, off Linux or without bwrap or socat."""
    from prismpath.agent import launcher
    if program[:1] == ["--"]:
        program = program[1:]
    ws = workspace or os.getcwd()
    overlap = home_workspace_problem(config_dir(), Path(ws)) or hook_code_workspace_problem(Path(ws))
    if overlap:
        raise AgentError(f"{overlap}; nothing was run")
    # the decider decides every tool call with the recorded keys and policy; without them it would refuse each call
    # with cause 126, so say what is missing now and run nothing
    from prismpath.agent.policy import classifier_mismatch
    try:
        policy, _store = load_checked(config_dir())
    except AgentError as exc:
        raise AgentError(f"{exc}; `prismpath agent run` needs it before it starts the agent, so nothing was run") from exc
    mismatch = classifier_mismatch(policy)
    if mismatch:
        raise AgentError(f"{mismatch}; nothing was run")
    from prismpath.agent import manifest_home
    terms = manifest_home.terms(config_dir(), policy.image)
    egress_kwargs: Dict[str, Any] = {}
    confinement_kwargs: Dict[str, Any] = {}
    # The flags below change what the run allows beside the signed policy, so a run that names one is not covered by
    # it: each is said on stderr and every receipt the run's hook writes carries the flags (`Extras.uncovered`).
    flags = uncovered_flags(max_processes, local_model, extra_ro, allowed_hosts)
    if max_processes is None:
        max_processes = terms.max_processes
    if max_processes is not None:
        confinement_kwargs["max_processes"] = max_processes
    local_model = local_model or terms.local_model
    if local_model:
        egress_kwargs["local_model"] = local_model
    if extra_ro:
        confinement_kwargs["extra_ro"] = extra_ro
    from prismpath.agent import dist_kind as agent_home
    if agent_home.is_distributed(config_dir()):
        if allowed_hosts:
            raise AgentError("this home follows a stream, so its hosts are the committed egress.hosts and "
                             "--allow-host is refused; nothing was run")
        allowed_hosts = list(hosts_of(config_dir()))
    elif terms.hosts is not None:
        allowed_hosts = sorted(set(terms.hosts) | {host.lower() for host in allowed_hosts or ()})
    if allowed_hosts:
        egress_kwargs["allowed_hosts"] = [host.lower() for host in allowed_hosts]
    if flags:
        print(f"note: this run is not covered by the signed policy, since {', '.join(flags)} "
              f"{'is' if len(flags) == 1 else 'are'} not part of it; every receipt of the run is marked with "
              f"{'it' if len(flags) == 1 else 'them'}", file=sys.stderr)
    return launcher.launch(program, ws, credential=credential, egress_log=egress_log,
                           egress_settings=launcher.EgressSettings(**egress_kwargs),
                           confinement=launcher.Confinement(**confinement_kwargs), uncovered=flags)


UNCOVERED_FLAGS = ("--allow-host", "--local-model", "--max-processes", "--ro")   # `Extras.uncovered`, sorted


def uncovered_flags(max_processes=None, local_model=None, extra_ro=None, allowed_hosts=None) -> Tuple[str, ...]:
    """The `agent run` flags given that the signed policy does not cover, sorted: each changes what the run allows (a
    host, a model route, a process limit, a read only path) by a value no signature names."""
    given = {"--allow-host": bool(allowed_hosts), "--local-model": bool(local_model),
             "--max-processes": max_processes is not None, "--ro": bool(extra_ro)}
    return tuple(flag for flag in UNCOVERED_FLAGS if given[flag])


def confinement_state() -> Dict[str, Any]:
    """Whether an allowed shell command is confined on this platform, and the sentence that says so."""
    from prismpath.agent import sandbox_exec, sandbox_hook
    if not sandbox_hook.supported():
        return {"confined": False, "platform": sys.platform,
                "detail": f"decided but not confined on this platform ({sys.platform}); the sandbox applies on Linux only"}
    if not sandbox_exec.available():
        return {"confined": False, "platform": sys.platform,
                "detail": f"not confined, and every allowed shell command is refused (cause 129): {sandbox_exec.BWRAP} is missing"}
    return {"confined": True, "platform": sys.platform, "detail": "decided and run inside the sandbox compiled from the policy"}


def zones_cmd(action: str, project: Path, protected: Optional[List[str]], protected_file: Optional[str],
              index: Optional[str], as_json: bool, out=None, contract: Optional[str] = None) -> int:
    """`prismpath agent zones set|status|warm` (prismpath/agent/zones.py). `contract`, for `set`, is a file holding
    the contract signed with the names (prismpath/information/contracts.py)."""
    from prismpath.agent import zones
    from prismpath.information import fixed as fixed_points
    out = out or sys.stdout
    home = config_dir()
    from prismpath.agent import dist_kind as agent_home
    distributed = agent_home.is_distributed(home)
    policy, _store = load_checked(home)                    # keys and a policy that verifies, or AgentError
    image = policy.image if distributed else (home / POLICY_FILE).read_bytes()
    project = Path(os.path.realpath(project))
    try:
        if action == "set" and distributed:
            if protected or protected_file or contract:
                raise zones.ZoneError("this home follows a stream, so its protected names and contract are the "
                                      "committed agent.zones; `zones set` records only where the project and Context "
                                      "Cloud are")
            exe = zones.contextcloud_executable()
            if exe is None:
                raise zones.ZoneError("Context Cloud is not installed (no `contextcloud` on the PATH and no $CONTEXTCLOUD), "
                                      "and `zones set` records where it is")
            program = zones.find_program(exe, home)
            from prismpath.agent import sandbox_hook
            confined = sandbox_hook.supported() and not zones.profile_writes_host(home, image)
            problem = zones.package_tree_problem(program["package"], project, confined)
            if problem:
                raise zones.ZoneError(problem)
            result = {"recorded": True, **zones.set_local(home, project, Path(index) if index else None, program)}
        elif action == "set":
            names = [n for item in (protected or []) for n in item.split(",") if n]
            if protected_file:
                names += [line.strip() for line in Path(protected_file).read_text(encoding="utf-8").split("\n")
                          if line.strip() and not line.strip().startswith("#")]
            exe = zones.contextcloud_executable()
            if exe is None:
                raise zones.ZoneError("Context Cloud is not installed (no `contextcloud` on the PATH and no $CONTEXTCLOUD), "
                                      "and `zones set` records where it is")
            program = zones.find_program(exe, home)
            from prismpath.agent import sandbox_hook
            confined = sandbox_hook.supported() and not zones.profile_writes_host(home, image)
            problem = zones.package_tree_problem(program["package"], project, confined)
            if problem:
                raise zones.ZoneError(problem)
            statements = None
            if contract:
                try:
                    statements = json.loads(Path(contract).read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise zones.ZoneError(f"the contract {contract} does not read ({type(exc).__name__})") from None
            doc = zones.zone_document(names, project, Path(index) if index else None, image, program=program,
                                      contracts=statements)
            from prismpath.agent import manifest_home
            manifest = manifest_home.recorded_path(home)

            def record_zones():
                zones.sign(home, doc)
                if manifest is not None:
                    # a home recorded from a manifest: the names are also its zone file, and the copy is signed again
                    manifest_home.write_zones(home, image, doc["protected"])
            zones.rebuild_index_after_signing(home, doc, record_zones)
            result = {"recorded": True, "project": doc["project"], "index": doc["index"],
                      "protected": doc["protected"], "policy_sha256": doc["policy_sha256"],
                      **({"contracts": doc["contracts"]} if "contracts" in doc else {})}
            if manifest is not None:
                result["manifest"] = str(manifest)
        elif action == "status":
            result = zones.status(home, image, project)
        else:
            information_point = zones.information_point(home, image, project)
            if not isinstance(information_point, zones.ContextCloudZones):
                raise AgentError(f"there is nothing to warm: {zones.status(home, image, project)['detail']}")
            started = time.monotonic()
            facts = information_point.warm()
            result = {"files": len(facts), "seconds": round(time.monotonic() - started, 2),
                      "by_fact": {k: sum(1 for v in facts.values() if v == k) for k in fixed_points.ANSWERS}}
    except zones.ZoneError as exc:
        raise AgentError(str(exc))
    except Exception as exc:   # noqa: BLE001 - a manifest that cannot be written again is said, not a traceback
        from prismpath.agent import manifest_home
        if isinstance(exc, manifest_home.ManifestHomeError):
            raise AgentError(str(exc)) from None
        raise
    if as_json:
        print(json.dumps(result, indent=1, sort_keys=True), file=out)
    else:
        for key, value in result.items():
            print(f"{key}: {value}", file=out)
    return 0


def outcome_line(c: Dict[str, int]) -> str:
    """One line of what became of the calls: `allowed 5 (4 ran, 1 no outcome); asked 3 (1 approved and ran, 1 failed or interrupted,
    1 no outcome); refused 3`. A call still waiting for its outcome shows as no outcome."""
    return (f"allowed {c['allowed']} ({c['allowed_ran']} ran, {c['allowed_no_outcome']} no outcome); "
            f"asked {c['asked']} ({c['asked_approved']} approved and ran, {c['asked_failed']} failed or interrupted, {c['asked_no_outcome']} no outcome); "
            f"refused {c['refused']}" + (f"; {c['unbound']} outcome events could not be bound" if c.get("unbound") else ""))


def status(project: Path, as_json: bool, out=None) -> int:
    from prismpath.agent.policy import STARTERS, control_check, older_date, older_starter_of, starter_of
    from prismpath.reading import session_state
    out = out or sys.stdout
    home = config_dir()
    keys = {role: {"present": all(p.is_file() for p in key_paths(home, role)), "id": key_id(home, role)}
            for role in KEY_ROLES}
    policy: Dict[str, Any] = {"path": str(home / POLICY_FILE)}
    if (home / POLICY_FILE).is_file():
        policy["sha256"] = sha256_hex((home / POLICY_FILE).read_bytes())
        image = (home / POLICY_FILE).read_bytes()
        older = older_starter_of(image)
        policy["name"] = starter_of(image) or (f"{older[0]} (before {older_date(image)})" if older else "custom")
        policy["image"] = STARTERS.get(policy["name"])
        try:
            policy["control"] = control_check(image)
        except Exception as exc:  # noqa: BLE001 - an image that does not load is reported by `attested` below
            policy["control"] = {"refuses_control_changes": None, "reason": home_detail(exc)}
    try:
        load_checked(home)
        policy["attested"] = True
    except Exception as exc:  # noqa: BLE001
        policy["attested"], policy["problem"] = False, home_detail(exc)
    from prismpath.agent import manifest_home
    try:
        floor = manifest_home.read_floor(home)
    except manifest_home.ManifestHomeError:
        floor = None
    if floor is not None and floor.accepted_loosening:
        policy["accepted_loosening"] = list(floor.accepted_loosening)
        policy["floor_generation"] = floor.generation
    runs = []
    for run in session_state.store(home / RUNS_DIR).runs():
        try:
            summary = run.summary()
            runs.append({"session": run.session, "receipts": summary["receipts"],
                         "state": "open" if summary["open"] else "sealed", "outcomes": run.outcome_counts(),
                         **({"uncovered": summary["uncovered"]} if summary.get("uncovered") else {})})
        except Exception as exc:  # noqa: BLE001
            runs.append({"session": run.session, "receipts": None, "state": "corrupt", "problem": home_detail(exc)})
    settings_path = Path(project) / ".claude" / "settings.json"
    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        hooks = settings.get("hooks", {}) if isinstance(settings, dict) else {}
        installed = {event: any(is_ours(h.get("command")) for g in hooks.get(event, []) if isinstance(g, dict)
                                for h in g.get("hooks", []) if isinstance(h, dict))
                     for event, _matcher in HOOK_EVENTS}
    except Exception:  # noqa: BLE001
        installed = {event: False for event, _matcher in HOOK_EVENTS}
    confinement = confinement_state()
    totals: Dict[str, int] = {}
    for r in runs:
        for key, value in (r.get("outcomes") or {}).items():
            totals[key] = totals.get(key, 0) + value
    report = {"config_dir": str(home), "keys": keys, "policy": policy, "runs": runs, "shell": confinement,
              "outcomes": totals, "project": {"settings": str(settings_path), "hooks": installed}}
    try:
        report["manifest_reset"] = json.loads((home / RESET_NOTICE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    ready = all(k["present"] for k in keys.values()) and policy["attested"]
    if as_json:
        print(json.dumps(report, indent=2), file=out)
    else:
        for role in KEY_ROLES:
            k = keys[role]
            print(f"{role} key: {k['id'] if k['present'] else 'missing'}", file=out)
        named = f"{policy['name']} {policy['sha256']}" if "sha256" in policy else "missing"
        print(f"policy: {named} ({'attested' if policy['attested'] else 'not usable: ' + policy['problem']})",
              file=out)
        if policy.get("control", {}).get("refuses_control_changes") is False:
            print(f"warning: {policy['control']['message']}", file=out)
        if policy.get("accepted_loosening"):
            print(f"accepted loosening: {', '.join(policy['accepted_loosening'])} "
                  f"(signed in manifest floor, generation {policy['floor_generation']})", file=out)
        if report.get("manifest_reset"):
            print(f"notice: {report['manifest_reset'].get('said', 'the manifest floor was reset')} (at "
                  f"{report['manifest_reset'].get('reset_at')}; remove {home / RESET_NOTICE} once read)", file=out)
        print(f"hooks in {settings_path}: " + ", ".join(f"{e} {'yes' if v else 'no'}" for e, v in installed.items()),
              file=out)
        print(f"shell commands: {confinement['detail']}", file=out)
        if not runs:
            print("runs: none", file=out)
        for r in runs:
            print(f"run {r['session']}: {r['receipts']} receipts, {r['state']}"
                  + (f"; {outcome_line(r['outcomes'])}" if r.get("outcomes") else "")
                  + (f"; {r['uncovered']} decided in a run the signed policy did not cover" if r.get("uncovered") else ""),
                  file=out)
        if totals:
            print(f"all runs: {outcome_line(totals)}", file=out)
            print("outcomes are records of what became of a call (PostToolUse, the sandbox runner, the end of the "
                  "session); outside the signed root, they decide nothing", file=out)
    return 0 if ready else 1

# The old private names stay importable. Patching one of them does not reach this module's own readers.
_is_ours = is_ours
_settings_text = settings_text
_key_id = key_id
_key_paths = key_paths
_require_keys = require_keys
_sha256_hex = sha256_hex
_detail = home_detail
