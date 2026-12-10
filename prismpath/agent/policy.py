# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The owner's agent rules as a signed core policy, and the one decision per proposed tool call.

The policy is `policy/agent_rules.core.json`, a `prismpath.core/1` image in its canonical canon/2 bytes,
compiled from the readable rules `agent_rules.rules.md` by `prismpath policy compile`
(`prismpath.kernel.policy_source`), and the tests hold the two to each other byte for byte
(tests/test_policy_source.py). It is decided by the repository's
own code, nothing reimplemented here:

  * the image is checked by the port of the Lean oracle's `loadPolicy` (`prismpath.kernel.core_policy`),
    which must accept it;
  * it is rendered to its canonical flow text (`prismpath.kernel.core_render.render`, the rendering a core
    run stores and the evidence verifier holds every stored flow to) and
    parsed by the reference kernel (`prismpath.kernel.parser.parse`), which applies the field definitions
    and the six policy rules of SPEC.md section 4.5;
  * a reading is decided by the reference's decision path (`prismpath.kernel.core_reference.python_reading`: the strict canon/2
    reader, the system boundary, the first deterministic rule that holds), and every receipted decision
    is replayed through the Lean oracle when the run is verified (evidence.py).

A rule's target says what the harness does with the call, and names the cause by its registered code, so
the cause is part of the signed image rather than a table beside it:

  allow            the call runs, in the sandbox
  refuse_<code>    the call never runs; the decision is a refusal with that registered cause
  escalate_<code>  the call never runs; it is held for the owner, with that registered cause

A refusal of the core itself (a reading the boundary refuses, `route:contract-violation`; no rule holds,
`route:no-matching-edge`; a reading that does not read) is a refusal too. There is no catch all allow:
what no rule allows is refused by the core, so the policy fails closed by the core's own semantics.
"""
from __future__ import annotations

import hashlib
import itertools
import re
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

HERE = Path(__file__).resolve().parent

from prismpath.kernel import decision  # noqa: E402
from prismpath.kernel.decision import Decision, OutsideDomain, kind_of, target_decision  # noqa: E402,F401
from prismpath.reading.fields import AGENT_DOMAIN, agent_domain  # noqa: E402,F401

POLICY_PATH = HERE / "policy" / "agent_rules.core.json"
SOURCE_PATH = HERE / "policy" / "agent_rules.rules.md"   # the readable rules the image compiles from
DEFAULT_POLICY_PATH = HERE / "policy" / "agent_default.core.json"   # agent_rules, but an unreadable call asks

# The starter policies `prismpath agent init --policy` offers, each a readable source `<image>.rules.md` beside
# the canonical image `<image>.core.json` it compiles to byte for byte. They ship unsigned in the wheel; `init`
# attests the chosen image with the user's own authority key, as it always has for agent_default.
#   strict   agent_rules: a call it cannot read and a shell command that changes files are refused
#   default  agent_default: those two ask the person instead
#   review   agent_review: agent_default, but every change inside the workspace asks (cause 127)
#   session  agent_session: agent_default, and two questions that depend on what the session already did (causes 133,
#            134; prismpath/reading/session_state.py): the only starter that reads the session's history
STARTERS = {"strict": "agent_rules", "default": "agent_default", "review": "agent_review", "session": "agent_session"}
DEFAULT_STARTER = "default"


def starter_path(name: str) -> Path:
    """The canonical image of the starter `name`; KeyError for a name that is not a starter."""
    return HERE / "policy" / f"{STARTERS[name]}.core.json"


def starter_of(image: bytes) -> Optional[str]:
    """The starter whose shipped image is exactly `image` as `init` records it (the canonical bytes, without the
    file's closing line feed), or None. Exact bytes, so the name always goes with the hash that was attested."""
    for name in STARTERS:
        shipped = starter_path(name).read_bytes()
        if (shipped[:-1] if shipped.endswith(b"\n") else shipped) == image:
            return name
    return None

# Shipped starter images that are older than the current ones, by the first 16 hex digits of the sha256 of the image
# as `init` records it: hash -> (the starter it was, what it was). The first three ones were recorded by `init`
# before 2026-11-19 and have no `path_control` field, so they allow a change to the agent's own control files. The
# bytes of each are kept as test fixtures (tests/fixtures/agent_old_starters/).
OLDER_STARTERS = {
    "ca48f48ddc5e5eb0": ("default", "the first agent_default (before cause 125, which asks about a file-changing "
                                    "shell command inside the project)"),
    "bd856d4dc167d5f4": ("default", "the agent_default from before the control-file rule (cause 128)"),
    "c827acc6c86c47b1": ("strict", "the agent_rules from before the control-file rule (cause 128)"),
    "f3eb1c190c0588ec": ("review", "the agent_review from before the control-file rule (cause 128)"),
    # The three that followed it, recorded by `init` from 2026-11-19 until the connect rule shipped. They have the
    # path_control field and refuse its changes, but they bound `classifier_version` to 1, so every reading from the
    # current classifier (version 2) is refused at their boundary until they are recorded again.
    "e184122df6538d99": ("default", "the agent_default from before the connect rule (cause 130, classifier version 2), "
                                    "which refuses every reading of the current classifier"),
    "6e6f4f8604997b41": ("review", "the agent_review from before the connect rule (cause 130, classifier version 2), "
                                   "which refuses every reading of the current classifier"),
    "9d50ffe71afff5ef": ("strict", "the agent_rules from before the connect rule (cause 130, classifier version 2), "
                                   "which refuses every reading of the current classifier"),
    # The three recorded from 2026-11-20 until the read-only fix (classifier version 3). They bound `classifier_version`
    # to 2, and they allow `sed`, `sort`, `uniq`, `xxd`, `tree` and the git options that write files or run programs.
    "b64f0e29805388f5": ("default", "the agent_default from before the read-only fix (classifier version 3), which "
                                    "refuses every reading of the current classifier"),
    "4cb122afd5c105de": ("review", "the agent_review from before the read-only fix (classifier version 3), which "
                                   "refuses every reading of the current classifier"),
    "0a079f267aab636c": ("strict", "the agent_rules from before the read-only fix (classifier version 3), which "
                                   "refuses every reading of the current classifier"),
    # The three recorded by `init` from the read-only fix (classifier version 3) until the zone rule shipped. They read
    # every field of classifier version 3 but have no `zone_reach` field, so a change to a file the owner's zone file
    # protects is not asked about, and the zone file is never read for them.
    "ed284ba561434f93": ("default", "the agent_default from before the zone rule (cause 132), which does not ask about a "
                                    "change that reaches the owner's zones"),
    "ec89bf03785d2aa1": ("review", "the agent_review from before the zone rule (cause 132), which does not ask about a "
                                   "change that reaches the owner's zones"),
    "eab548b3984ab34d": ("strict", "the agent_rules from before the zone rule (cause 132), which does not ask about a "
                                   "change that reaches the owner's zones"),
    # The four recorded by `init` from the zone rule until the contract rule shipped. They read every field of
    # classifier version 3 but have no `zone_contract` field, so a change that would break a contract statement the
    # owner signed in the zone file is not asked about with its own cause.
    "89bf2fa786fb0b80": ("default", "the agent_default from before the contract rule (cause 174), which does not ask "
                                    "about a change that would break a contract statement the owner signed"),
    "f9f2f086b2e7bbf3": ("review", "the agent_review from before the contract rule (cause 174), which does not ask "
                                   "about a change that would break a contract statement the owner signed"),
    "2c549ba28d366228": ("strict", "the agent_rules from before the contract rule (cause 174), which does not ask "
                                   "about a change that would break a contract statement the owner signed"),
    "0348bd85473386cc": ("session", "the agent_session from before the contract rule (cause 174), which does not ask "
                                    "about a change that would break a contract statement the owner signed"),
    # The four recorded by `init` from the contract rule until the git local-write zone rule shipped. They read
    # `zone_reach` and `zone_contract` for file tools and mutating commands, but do not ask when a local git write
    # reads `zone_reach` protected or unknown.
    "0c92bccd88e1f485": ("default", "the agent_default from before the local git write zone rule (cause 132), which "
                                    "does not ask about a local git write when a zone is declared"),
    "959787f641906c7a": ("review", "the agent_review from before the local git write zone rule (cause 132), which "
                                   "does not ask about a local git write with the zone cause"),
    "c8c6f4906b3b65f1": ("strict", "the agent_rules from before the local git write zone rule (cause 132), which "
                                   "does not ask about a local git write when a zone is declared"),
    "22f00d72c5a0d57a": ("session", "the agent_session from before the local git write zone rule (cause 132), which "
                                    "does not ask about a local git write when a zone is declared"),
    # The four recorded by `init` from the local git write zone rule until the link rule shipped. They have no
    # `zone_hold` field, so a shell command run while a protected file is a link is not asked about with its own cause,
    # and the hook refuses such a command under them rather than run it with that file unheld.
    "eeee1890b7f51d48": ("default", "the agent_default from before the link rule (cause 175), which does not ask about "
                                    "a shell command run while a protected file is a link"),
    "0396c4ac57eae72d": ("review", "the agent_review from before the link rule (cause 175), which does not ask about "
                                   "a shell command run while a protected file is a link"),
    "5a49f2b69979703d": ("strict", "the agent_rules from before the link rule (cause 175), which does not ask about "
                                   "a shell command run while a protected file is a link"),
    "4cd977199fa2dea0": ("session", "the agent_session from before the link rule (cause 175), which does not ask about "
                                    "a shell command run while a protected file is a link"),
}
RULE_DATE = "2026-11-19"          # the day the control-file rule shipped: the first four older images are "from before" it
NET_RULE_DATE = "2026-11-20"      # the day the connect rule and classifier version 2 shipped: the next three are "from before" it
_NET_OLDER = ("e184122df6538d99", "6e6f4f8604997b41", "9d50ffe71afff5ef")
READONLY_RULE_DATE = "2026-11-21"   # the day classifier version 3 shipped: the last three are "from before" it
_READONLY_OLDER = ("b64f0e29805388f5", "4cb122afd5c105de", "0a079f267aab636c")
ZONE_RULE_DATE = "2026-11-21"       # the day the zone rule shipped: the three after the read-only fix are "from before" it
_ZONE_OLDER = ("ed284ba561434f93", "ec89bf03785d2aa1", "eab548b3984ab34d")
CONTRACT_RULE_DATE = "2026-12-06"   # the day the contract rule shipped: the four after the zone rule are "from before" it
_CONTRACT_OLDER = ("89bf2fa786fb0b80", "f9f2f086b2e7bbf3", "2c549ba28d366228", "0348bd85473386cc")
GIT_ZONE_RULE_DATE = "2026-12-09"   # the day local git writes began asking the zone: the four after the contract rule are "from before" it
_GIT_ZONE_OLDER = ("0c92bccd88e1f485", "959787f641906c7a", "c8c6f4906b3b65f1", "22f00d72c5a0d57a")
LINK_RULE_DATE = "2026-12-09"       # the day the link rule shipped: the four after the git zone rule are "from before" it
_LINK_OLDER = ("eeee1890b7f51d48", "0396c4ac57eae72d", "5a49f2b69979703d", "4cd977199fa2dea0")


def older_starter_of(image: bytes) -> Optional[Tuple[str, str]]:
    """(starter, description) when `image` is exactly an older shipped image of one, or None."""
    return OLDER_STARTERS.get(hashlib.sha256(image).hexdigest()[:16])


def older_date(image: bytes) -> Optional[str]:
    """The day the shipped rule an older starter image lacks was added (`RULE_DATE`, `NET_RULE_DATE`, `ZONE_RULE_DATE`,
    `CONTRACT_RULE_DATE`, `GIT_ZONE_RULE_DATE` or `LINK_RULE_DATE`), or None."""
    key = hashlib.sha256(image).hexdigest()[:16]
    if key not in OLDER_STARTERS:
        return None
    if key in _LINK_OLDER:
        return LINK_RULE_DATE
    if key in _GIT_ZONE_OLDER:
        return GIT_ZONE_RULE_DATE
    if key in _CONTRACT_OLDER:
        return CONTRACT_RULE_DATE
    if key in _ZONE_OLDER:
        return ZONE_RULE_DATE
    if key in _READONLY_OLDER:
        return READONLY_RULE_DATE
    return NET_RULE_DATE if key in _NET_OLDER else RULE_DATE


# The values each category of a reading takes, as the Lean model of the classifier lists them
# (formal/Classifier/Control.lean: allTools, allScopes, allCmds, allGitOps, allRemotes, allNetDests, allProcClasses).
_TOOLS = ("list_dir", "read_file", "write_file", "delete_path", "run_command", "git", "connect", "unknown")
_NET_DESTS = ("none", "model_api", "allowed_host", "other", "unknown")
_PROC_CLASSES = ("none", "single", "tree", "unknown")
_SCOPES = ("none", "workspace", "outside", "unknown")
_COMMANDS = ("none", "read_only", "mutating", "network", "git", "unknown")
_GIT_OPS = ("none", "local_read", "local_write", "mutating", "push", "network", "unknown")
_REMOTES = ("none", "allowed", "other")
_FLAGS = ("kill_by_pattern", "path_in_toolchain", "path_glob", "path_traversal", "path_symlink")


def _is_change(tool: str, command: str, git_op: str) -> bool:
    """Lean `isChange`: a file written or deleted, a command that changes files, a local git write or mutation."""
    return tool in ("write_file", "delete_path") or command == "mutating" or git_op in ("local_write", "mutating")


def control_gap(policy: "Policy") -> Optional[str]:
    """None when the policy refuses every change that reads `path_control`, otherwise why not.

    This is the oracle's `control_refused` property (`controlSafe` in formal/Classifier/Control.lean): every reading
    with `path_control` true that is a change, over every value of every other field, decided by the reference
    decision path (`core_reference.python_decision`, the one `Policy.decide` uses), must be a refusal. A policy that
    defines no `path_control` field fails outright, since its rules cannot see a control path at all. It stops at the
    first reading that is not refused, which it names."""
    from prismpath.kernel import core_reference
    fields = policy.doc["fields"]
    if "path_control" not in fields:
        return "it has no path_control field, so its rules cannot see a control file"
    base = _base_reading(policy)
    # The classifier gives a proc_class other than none only to a run_command and a net_dest other than none only to a
    # connect, which is not a change; the Lean model holds the whole product, here the readings it can make.
    for tool, scope, command, git_op, remote in itertools.product(_TOOLS, _SCOPES, _COMMANDS, _GIT_OPS, _REMOTES):
        if not _is_change(tool, command, git_op):
            continue
        for proc in (_PROC_CLASSES if tool == "run_command" and "proc_class" in fields else ("none",)):
            for flags in itertools.product((False, True), repeat=len(_FLAGS)):
                reading = {**base, "tool": tool, "path_scope": scope, "command_class": command, "git_op": git_op,
                           "remote_class": remote, "path_control": True, **dict(zip(_FLAGS, flags))}
                if "proc_class" in fields:
                    reading["proc_class"] = proc
                if _not_refused(policy, reading):
                    return (f"it does not refuse a change to a control file (tool {tool}, path_scope {scope}, "
                            f"command_class {command}, git_op {git_op})")
    return None


def classifier_mismatch(policy: "Policy") -> Optional[str]:
    """Why this policy cannot decide any reading the installed classifier makes, or None. An image recorded for an
    older classifier bounds `classifier_version` below the current one, so the core would refuse every call as a
    contract violation; this says so in words, with the fix, instead."""
    from prismpath.reading import classifier
    bound = policy.doc["fields"].get("classifier_version", "")
    low, high = re.search(r"min=(-?\d+)", bound), re.search(r"max=(-?\d+)", bound)
    version = classifier.CLASSIFIER_VERSION
    if (low and version < int(low.group(1))) or (high and version > int(high.group(1))):
        made_for = high.group(1) if high else low.group(1)
        return (f"the recorded policy was made for classifier version {made_for} and this PrismPath reads calls as "
                f"version {version}, so it can decide none of them; run `prismpath agent init` to record a current "
                f"starter")
    return None


def _base_reading(policy: "Policy") -> Dict[str, Any]:
    """The fields of a reading the policy defines, at their values for a call that reads nothing: the classifier
    version at the top of the policy's own bound (so an older image is asked about the readings it was made for)."""
    from prismpath.reading import classifier
    fields = policy.doc["fields"]
    version = classifier.CLASSIFIER_VERSION
    match = re.search(r"max=(-?\d+)", fields.get("classifier_version", ""))
    if match:
        version = int(match.group(1))
    base: Dict[str, Any] = {"classifier_version": version}
    if "net_dest" in fields:
        base["net_dest"] = "none"
    if "proc_class" in fields:
        base["proc_class"] = "none"
    if "zone_reach" in fields:
        base["zone_reach"] = "none"
    if "zone_contract" in fields:
        base["zone_contract"] = "none"
    if "zone_hold" in fields:
        base["zone_hold"] = "none"
    return base


def _not_refused(policy: "Policy", reading: Dict[str, Any]) -> bool:
    """True when the reference does not refuse the reading (it allows or escalates it). A quick screen reads the first
    rule that holds as the reference does (`predicates.holds`): a boundary refusal, a rule whose target refuses and a
    reading no rule holds for are refusals, and everything else is decided by the reference's own decision path before
    it is called not refused."""
    from prismpath.kernel import core_reference, field_definitions, predicates
    try:
        if field_definitions.system_boundary(policy.graph, reading) is not None:
            return False
        for target, condition in policy.graph.nodes[policy.graph.start].edges:
            if not predicates.is_deterministic(condition):
                continue
            try:
                if predicates.holds(condition, reading):
                    if target.startswith("refuse_"):
                        return False
                    break
            except predicates.PredicateError:
                continue
        else:
            return False
    except Exception:  # noqa: BLE001 - decided by the full path
        pass
    verdict, _ = core_reference.python_decision(policy.graph, policy.reading_bytes(reading))
    return not (verdict["verdict"] == "refuse" or (verdict["verdict"] == "route"
                                                   and verdict["target"].startswith("refuse_")))


def net_gap(policy: "Policy") -> Optional[str]:
    """None when the policy refuses every connection that is not the model's API, otherwise why not.

    This is the oracle's `net_refused` property (`netSafe` in formal/Classifier/Net.lean) over the readings the
    classifier can make: a `connect` whose `net_dest` is none, allowed_host, other or unknown, and any other tool
    whose `net_dest` is other or unknown, decided by the reference decision path, must be a refusal. A policy that
    defines no `net_dest` field fails outright. A reading holding `model_api` is not asked about: whether it runs is
    the owner's rule."""
    fields = policy.doc["fields"]
    if "net_dest" not in fields:
        return "it has no net_dest field, so its rules cannot see where a connection goes"
    base = {**_base_reading(policy), "tool": "connect"}
    for tool, dest in itertools.product(_TOOLS, _NET_DESTS):
        if dest == "model_api" or (dest in ("none", "allowed_host") and tool != "connect"):
            continue
        reading = {**base, "tool": tool, "net_dest": dest, "path_scope": "none", "command_class": "none",
                   "git_op": "none", "remote_class": "none", "path_control": False,
                   **{flag: False for flag in _FLAGS}}
        if _not_refused(policy, reading):
            return f"it does not refuse a connection (tool {tool}, net_dest {dest})"
    return None


def control_check(image: bytes) -> Dict[str, Any]:
    """What `status` and `doctor` report about a recorded image: whether it refuses every change to a control file,
    decided by the image alone. A current starter's image is the one the tests hold to `control_gap`, and an older
    shipped image has no `path_control` field; anything else is evaluated (a few seconds)."""
    older = older_starter_of(image)
    if starter_of(image) is not None:
        gap = None
    elif older is not None and older_date(image) == RULE_DATE:
        gap = "it has no path_control field, so its rules cannot see a control file"
    else:
        gap = control_gap(Policy(image))
    fix_name = older[0] if older else (starter_of(image) or DEFAULT_STARTER)
    result: Dict[str, Any] = {"refuses_control_changes": gap is None}
    if gap is not None:
        name = (f"the {older[0]} starter from before {older_date(image)}" if older else "a custom policy")
        replaces = "" if older else ", which replaces its rules"
        result.update(
            reason=gap, policy=name, fix=f"prismpath agent init --policy {fix_name}",
            message=(f"This policy ({name}) does not refuse a change to the agent's own control files, so the agent "
                     f"can still rewrite .claude/settings.json and remove its hook; run `prismpath agent init --policy "
                     f"{fix_name}` to record a current starter{replaces} (runs already sealed keep verifying; a session still "
                     f"open is denied its next call until it ends, and keeps the old policy in its own run)."))
    return result

class Policy(decision.Policy):
    """The kernel's policy (`prismpath.kernel.decision.Policy`) bound to the agent's reading domain, the values the
    classifier produces, and the session defaults (`session_state.RESTRICTIVE`, given to a reading that lacks the
    session fields when the policy reads the session's history)."""

    def __init__(self, image: bytes, information_points=()):
        """`points` are the names of the information points the policy is built with (`fields.agent_domain`); none for
        a policy that reads the classifier's fields only."""
        super().__init__(image, agent_domain(information_points))
        from prismpath.information import catalog
        unbound = sorted(n for n, e in catalog.evidence_fields().items()
                         if n in self.doc["fields"] and e.information_point not in tuple(information_points))
        if unbound:
            raise decision.OutsideDomain(f"policy:out-of-domain: the policy reads {unbound[0]}, which only the "
                                         f"information point {catalog.evidence_fields()[unbound[0]].information_point} supplies, "
                                         f"and that point is not bound")

    @classmethod
    def load(cls, path: Path = POLICY_PATH, information_points=()) -> "Policy":
        return cls(Path(path).read_bytes(), information_points)
