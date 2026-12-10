# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The fields an agent rules source may declare, for a person writing one.

This is the reference the guide's field table is generated from (docs/guides/writing-agent-rules.md, written by
tools/gen_rules_reference.py). It adds no vocabulary. The values of a category come from `KNOWN_CATEGORIES` below,
the reading domain the agent loads a policy against, and the tests hold that list to the classifier's own field
list (prismpath/reading/classifier.py), the oracle's tuples (prismpath/agent/policy.py) and the session fields
(prismpath/reading/session_state.py). What each field means is said once here, in the words of the classifier's
docstring, and where a value depends on something outside the rules (a host list, a zone file, a fixed number)
the entry says where that lives.

Each field is declared once, as a `ReadingField`: its kind, its meaning, its producer, its restrictive value, how a
reading that lacks it reads and the classifier version it entered at. The information points declare their own
evidence fields the same way (`prismpath.information.catalog.EvidenceField`). tools/gen_reading_fields.py writes the
table of both into SPEC.md and the Dictionary's reading entry, and a test fails when either block differs.

`REQUIRED` names the fields the agent needs to do more than decide a call. A policy without them still loads and
decides, but the sandbox cannot be built for one without the first three, and `agent status` and `agent doctor`
report one without `path_control`. `prismpath policy compile --target agent` (prismpath/agent/target.py) refuses
any of them missing.
"""
from __future__ import annotations

from typing import Any, Dict, NamedTuple, Optional, Tuple

from prismpath.reading import control_list
from prismpath.reading import session_state
from prismpath.kernel.domain import ReadingDomain

# The agent's reading domain: the values each classifier field takes (the field list at the top of
# prismpath/reading/classifier.py) and the two session fields (prismpath/reading/session_state.py). The agent kind registers
# it (prismpath/agent/dist_kind.py), and the trust path asks the kind registry for it.
AGENT_DOMAIN = ReadingDomain(
    name="agent",
    categories={
        "tool": ("list_dir", "read_file", "write_file", "delete_path", "run_command", "git", "connect", "unknown"),
        "path_scope": ("none", "workspace", "outside", "unknown"),
        "command_class": ("none", "read_only", "mutating", "network", "git", "unknown"),
        "git_op": ("none", "local_read", "local_write", "mutating", "push", "network", "unknown"),
        "remote_class": ("none", "allowed", "other"),
        "net_dest": ("none", "model_api", "allowed_host", "other", "unknown"),
        "proc_class": ("none", "single", "tree", "unknown"),
        "zone_reach": ("none", "protected", "unknown"),
        "zone_contract": ("none", "breaks", "unknown"),
        "zone_hold": ("none", "linked"),
        "session_protected_changes": ("none", "some"),
        "session_shell_runs": ("none", "few", "many"),
    },
    # What the classifier never produces: a `net_dest` other than none only for a `connect`, a `proc_class` other than
    # none only for a `run_command`, a `zone_reach` or `zone_contract` other than none only for a file tool, a
    # `run_command` or `git`. A group of values is skipped only when it holds no empty value and its gate group holds none of
    # the gate values, so a policy whose rules cannot tell the gate values apart is still walked whole. Without this
    # the four fields multiply the walk by their classes.
    unproduced=(("net_dest", "none", "tool", ("connect",)), ("proc_class", "none", "tool", ("run_command",)),
                ("zone_reach", "none", "tool", ("write_file", "delete_path", "run_command", "git")),
                ("zone_contract", "none", "tool", ("write_file", "delete_path", "run_command", "git"))),
    name_field="zone_name",
    name_max=512,
    defaults={"session_protected_changes": "some", "session_shell_runs": "many"},
)
KNOWN_CATEGORIES = AGENT_DOMAIN.categories


def agent_domain(information_points=()) -> ReadingDomain:
    """The agent's reading domain with the evidence fields of the information points named: the classifier's fields,
    and the fields each information point declares (`prismpath.information.catalog`), a category with its values and every one with
    its restrictive value as the default a reading that lacks it is given. With no information point it is `AGENT_DOMAIN` itself.
    ValueError for a name that is no information point."""
    names = tuple(information_points)
    if not names:
        return AGENT_DOMAIN
    from dataclasses import replace
    from prismpath.information import catalog
    found = catalog.fields_of(names)
    clash = sorted(set(found) & (set(AGENT_DOMAIN.categories) | set(AGENT_DOMAIN.defaults)
                                 | set(by_name())))
    if clash:
        raise ValueError(f"the evidence field {clash[0]} is also a field of the classifier")
    categories = {**AGENT_DOMAIN.categories, **{n: f.values for n, f in found.items() if f.kind == "category"}}
    defaults = {**AGENT_DOMAIN.defaults, **{n: f.restrictive for n, f in found.items()}}
    return replace(AGENT_DOMAIN, name="agent+" + "+".join(sorted(names)), categories=categories, defaults=defaults)

# The fields `compile_profile` projects a sandbox from. A policy without them cannot have its sandbox built.
REQUIRED_FIELDS = ("path_scope", "command_class", "git_op")

# The producers of the agent's reading. The classifier reads a call in two halves (prismpath/reading/classifier.py): the
# syntactic half off the call's text, which the Lean model holds, and the disk half off the workspace as it is. The zone
# information point answers through the classifier, and the session fields come from the session's own receipts.
SYNTACTIC = "the classifier, from the call's text"
DISK = "the classifier, from the workspace on the disk"
ZONES = "the zone information point, asked by the classifier"
HOOK = "the hook, from the protected files the zone information point names (prismpath/agent/zone_hold.py)"
SESSION = "the session's own receipts (prismpath/reading/session_state.py)"

# How a field the policy defines reads when a reading lacks it. The classifier gives every field of every reading, so
# a reading without one did not come from it, and the system boundary refuses it. A session field the decider did not
# supply is given its most restrictive value (`Policy.reading_bytes`, `session_state.RESTRICTIVE`).
ABSENT_REFUSED = "refused at the system boundary as route:contract-violation, since the classifier gives it on every reading"
ABSENT_RESTRICTIVE = "read as its restrictive value"


class ReadingField(NamedTuple):
    """One field of the agent's reading, declared once: its kind, what it means, who produces it, the value that holds
    when its producer cannot answer (the restrictive value, the one that makes a rule allowing on it least likely to
    hold), how a reading that lacks it reads, and the classifier version it entered the reading at."""
    name: str
    kind: str                       # "int", "bool" or "category"
    meaning: str
    producer: str
    restrictive: Optional[Any]      # None for `classifier_version`, which has no value a producer falls back to
    absence: str
    entered: int                    # the classifier version the field entered the reading at

    def values(self) -> Tuple[Any, ...]:
        """The values the field takes: a category's from the agent's reading domain, a bool's two, and the classifier's
        own version for `classifier_version`."""
        if self.kind == "bool":
            return (False, True)
        if self.kind == "int":
            from prismpath.reading import classifier
            return (classifier.CLASSIFIER_VERSION,)
        return tuple(KNOWN_CATEGORIES.get(self.name, ()))


def _field(name, kind, meaning, producer, restrictive, entered, absence=ABSENT_REFUSED) -> ReadingField:
    return ReadingField(name, kind, meaning, producer, restrictive, absence, entered)


# The order is the classifier's. Each restrictive value is the one the classifier reads when it cannot read the call
# (`unknown`, or true for a flag a rule refuses on), and for the session fields `session_state.RESTRICTIVE`.
FIELDS: Tuple[ReadingField, ...] = (
    _field("classifier_version", "int", "the classifier's version, which a starter bounds with min and max to the version it was made for", SYNTACTIC, None, 1),
    _field("tool", "category", "the tool the call uses", SYNTACTIC, "unknown", 1),
    _field("path_scope", "category", "the worst path the call names, which is none, inside the workspace, outside it, or not read", DISK, "unknown", 1),
    _field("path_in_toolchain", "bool", "a named path resolves into a toolchain directory (/usr, /opt, /etc and the language toolchains under the home directory)", DISK, True, 1),
    _field("path_control", "bool", "a named path is one of the agent's own controls (.claude/, .mcp.json, .git as a file, .gitmodules, git control paths under .git/, .git/worktrees/*/ and .git/modules/*/ such as " + control_list.git_paths(quote=False) + ", workspace tool configuration files at any depth such as " + control_list.tool_files(quote=False) + ", direct Write or Edit targets inside workspace dependency trees " + control_list.dependency_trees(quote=False) + ", CLAUDE.md, CLAUDE.local.md, AGENTS.md, the program its hook runs, or a directory that holds one), or the call is a git init, or a move, copy or link onto a directory name that holds one", DISK, True, 1),
    _field("path_glob", "bool", "a named path is a pattern (* ? [ ] { }), not one exact path", SYNTACTIC, True, 1),
    _field("path_traversal", "bool", "a named path has a .. component", SYNTACTIC, True, 1),
    _field("path_symlink", "bool", "a named path passes through, or ends at, a symbolic link", DISK, True, 1),
    _field("command_class", "category", "what a run_command does, which is read only, change files, reach the network, run git, or not read", SYNTACTIC, "unknown", 1),
    _field("kill_by_pattern", "bool", "the call signals processes chosen by a name or pattern, not by one process id", SYNTACTIC, True, 1),
    _field("git_op", "category", "the git operation, which is a local read, a local write, a change that cannot be undone, a push, a network operation, or not read", SYNTACTIC, "unknown", 1),
    _field("remote_class", "category", "a push's remote, allowed when it is in the classifier's `Config.allowed_remotes`. No command sets that list today, so every push reads other", SYNTACTIC, "other", 1),
    _field("net_dest", "category", "where a connect goes, which is the model's own API, a host the owner listed with `agent run --allow-host` (not part of the signed policy), another host, or one that is not read", SYNTACTIC, "unknown", 2),
    _field("proc_class", "category", "what a run_command needs of the process table, one process or a tree. The limit is `agent run --max-processes`", SYNTACTIC, "unknown", 2),
    _field("zone_reach", "category", "a change that can alter through calls what code in one of the owner's zones does (`agent zones set`), or whose reach is not known", ZONES, "unknown", 2),
    _field("zone_contract", "category", "a change that would break a contract statement the owner signed in the zone file and Context Cloud found to hold (`agent zones set --contract`), or whose effect on one is not known", ZONES, "unknown", 3),
    _field("zone_hold", "category", "a shell command run while a file the owner's zone protects is a link the sandbox cannot hold read only by its path (`linked`)", HOOK, "linked", 3),
    _field("session_protected_changes", "category", "this session already made a change whose zone_reach was not none", SESSION,
           session_state.RESTRICTIVE[session_state.CHANGES], 2, ABSENT_RESTRICTIVE),
    _field("session_shell_runs", "category", f"the shell commands this session already ran, none, few (below {session_state.SHELL_MANY}) or many", SESSION,
           session_state.RESTRICTIVE[session_state.SHELL], 2, ABSENT_RESTRICTIVE),
)

# The fields `compile_profile` projects a sandbox from, then the two the control and connection checks read.
REQUIRED: Tuple[Tuple[str, str], ...] = tuple(
    [(name, "since the sandbox profile is projected from it, and an allowed shell call is refused without one (cause 129)") for name in REQUIRED_FIELDS]
    + [("path_control", "since without it no rule can refuse a change to a control file (cause 128)"),
       ("net_dest", "since without it no rule can refuse a connection (cause 130)")])


def values(name: str) -> Tuple[str, ...]:
    """The values a category field takes, as the agent's reading domain lists them; () for another kind."""
    return tuple(KNOWN_CATEGORIES.get(name, ()))


def by_name() -> Dict[str, Tuple[str, str]]:
    return {field.name: (field.kind, field.meaning) for field in FIELDS}


def declarations() -> Dict[str, ReadingField]:
    """Every declared field of the agent's reading by name."""
    return {field.name: field for field in FIELDS}
