# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The target kind port and the target runtime port of policy distribution.

`TargetKind` is what one kind of enforcement point registers with the kind registry
(`prismpath.distribution.kinds.register`): its row of the kind table, the readers of the artifacts only it uses,
their widening comparators, the reading domain its `policy.core` is checked against, the policy object it decides
with, the domain document and the categories it was built with (CL4, P4), and the checks `prismpath policy compile
--target` runs for it. A kind registers when its module is imported, and a surface imports every built in kind
once (`prismpath.kinds_builtin`). A kind that was never registered has no row, so no enforcement point of it can
be built and its artifacts do not read: the registry fails closed.

A kind that can be sealed from a signed policy manifest (`dist seal --manifest`, SPEC.md section 10) also registers
`derive`, which makes the bodies of its release from what the manifest check verified, `manifest_inputs`, the side
files of the manifest it reads and the artifact each one is, and `manifest_values`, the value keys it carries and the
one value it carries each at. A kind with no `derive` is not sealed from a manifest, and a manifest that names it
does not hold.

`Adapter` is the target runtime port, the interface between the one enforcement point machine
(`prismpath.distribution.pep`) and the runtime a target kind protects.

`kind` names the target. `check(artifact, body, staged)` is the target's own part of V11, run at commit over
the whole staged release, since one artifact may name another (C2). Whether a staged release allows more
(W1) is not an adapter's: a kind that can decide compares with the comparators of
`prismpath.distribution.widening`, one per artifact, which answer `LARGER`, `NOT_LARGER` or `CANNOT_DECIDE`.
`activate(release)` makes the runtime use a committed release, `deactivate()` makes
it refuse, and `withdraw_to(fallback, cause)` makes it run the fallback set in place of a release (FB1). An
adapter never verifies a signature, reads a clock or touches a floor. Those are the machine's.

Beside the calls an adapter tells the machine what it needs to build its view: `home`, the directory the
runtime keeps its files in (K2), `qualification`, the qualification envelope a `policy.ppt` is admitted
under, `body_bound`, its bound on a body (E6), and `floor_layout`, the layout document (AF10) a table kind was built
with, without which it takes no action floor.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from prismpath.kernel.domain import ReadingDomain

LARGER, NOT_LARGER, CANNOT_DECIDE = "larger", "not-larger", "cannot-decide"

Comparator = Callable[[Any, Any], str]            # (active body, staged body) -> LARGER, NOT_LARGER, CANNOT_DECIDE
Reader = Callable[[bytes], Any]                    # a body to its reading, or `Refused` with the cause
CompileChecks = Callable[[bytes, Mapping[str, Sequence[str]]], List[Tuple[Any, str]]]
Derive = Callable[[Any], Mapping[str, bytes]]      # a verified `policy_manifest.Release` -> {artifact: body}


RuleProblem = Callable[[Mapping[str, Any], Sequence[Sequence[str]]], Optional[str]]


@dataclass(frozen=True)
class ActionFloorForm:
    """What a kind says of its action floor (spec-policy-distribution.md, section 21.2), so the floor machine
    (`prismpath.distribution.floor`) holds no branch on a kind's name. A kind with no form here has no action floor
    that escalates, no action field and no layout. `escalates` is true for a kind whose policy form escalates
    (AF2, OP1) and `action_field` is the field of the reading each deciding rule tests for equality (AF9), None for
    a kind that reads registers. `rule_problem(equal, tested)` answers why one deciding rule is not narrow beyond
    the equality of its action field, or None, from the equalities of the whole rule and the fields each conjunct
    tests. `registers` is true for a kind whose request is register bytes and whose policy is a `policy.ppt` table,
    `layout_required` for one whose floor needs the layout document to be read (AF10), and `layout_command` for one
    whose action field is the layout's command field and whose independent fields are taken from the request
    (AF10). `core_artifact` names the artifact that holds a core image inside a table, with `core_of` giving the
    image and `table_image` the compiled table of it. `own_artifacts` are the artifacts only this kind's floor
    holds. `forbids_rate` is true for a kind whose floor carries no `rate` (AF8). `warns_locally` is true for a kind whose unable rule is also written to the local system log.
    `classified_by` names the artifact that classifies the request's path into the action field. `egress_artifact`
    names the artifact of hosts a request that names a host is answered from, and `egress_action` the value of the
    action field that may reach only a host of it (AF9). `protects_zones` is true for a kind whose floor rules
    guard protected zones (AF1). `value_when_absent` maps each reading field a request from an older client may
    lack to the restrictive value it reads at when the policy declares it."""
    escalates: bool = False
    action_field: Optional[str] = None
    rule_problem: Optional[RuleProblem] = None
    registers: bool = False
    layout_required: bool = False
    layout_command: bool = False
    core_artifact: Optional[str] = None
    core_of: Optional[Callable[[bytes], bytes]] = None
    table_image: Optional[Callable[[bytes], bytes]] = None
    own_artifacts: FrozenSet[str] = frozenset()
    forbids_rate: bool = False
    warns_locally: bool = False
    classified_by: Optional[str] = None
    egress_artifact: Optional[str] = None
    egress_action: Optional[str] = None
    protects_zones: bool = False
    value_when_absent: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class TargetKind:
    """One target kind as it registers itself. `name` is on the closed list of the format (E8) and `row` is its
    `kinds.Target`. `readers` and `comparators` are the kind's own, by artifact. `domain` answers the reading domain
    its `policy.core` is checked against, and None is the agent kind's, which every kind is checked against until each
    has its own (owner answer Q4). `policy` builds the policy object the kind decides with from an image, and None is
    the kernel's policy bound to `domain`. `domain_document` answers the domain the kind was built with as a document
    (P4) and `categories` its category fields (CL4), None for the defaults the install part gives. `compile_checks`
    answers the findings of `prismpath policy compile --target` for an image and its listed values. `derive` answers the
    bodies of the kind's release from a verified `policy_manifest.Release`, by artifact, or raises `kinds.Refused`;
    `manifest_inputs` maps each side file key of the manifest it reads to the artifact the file's bytes are, and
    `manifest_values` each value key it carries to the value it carries it at (a key at another value is not carried,
    and the sealing tool refuses it rather than seal a release that drops it). `floor` is the kind's action floor form
    (`ActionFloorForm`). `change_statements` is true for a kind whose floor and fallback tables are changed by an
    install change statement (IS14, IS15), `keeps_zones` for a kind whose install record keeps the protected zone
    names of its releases (FB9), `needs_qualification` for a kind whose stream needs the qualification envelope its
    PEPs admit images under (V11), `takes_grants` for a kind that reads a grant the gateway owner signs (GR2),
    `slow_link` for a kind whose PEPs the controller stages and commits over a slow
    link, so it waits longer, and `routed_by` names the artifact whose route classes the kind's ceiling is read
    against (9.4)."""
    name: str
    row: Any
    readers: Mapping[str, Reader] = field(default_factory=dict)
    comparators: Mapping[str, Comparator] = field(default_factory=dict)
    domain: Optional[Callable[[], ReadingDomain]] = None
    policy: Optional[Callable[[bytes], Any]] = None
    domain_document: Optional[Callable[[], Any]] = None
    categories: Optional[Callable[[], FrozenSet[str]]] = None
    compile_checks: Optional[CompileChecks] = None
    derive: Optional[Derive] = None
    manifest_inputs: Mapping[str, str] = field(default_factory=dict)
    manifest_values: Mapping[str, Any] = field(default_factory=dict)
    floor: ActionFloorForm = field(default_factory=ActionFloorForm)
    change_statements: bool = False
    keeps_zones: bool = False
    needs_qualification: bool = False
    takes_grants: bool = False
    slow_link: bool = False
    routed_by: Optional[str] = None


class Adapter:
    """The base every adapter extends. A subclass sets `kind` and overrides `activate` and `deactivate`.

    This class is the one place that names every optional member an adapter may have, with the default a kind that
    does not have it gets. The machine reads each of these members directly and never probes for them, so an adapter
    that says nothing gets the safe side of each default.

    `reset_runs_fallback` is false here, the side that does not widen: a contained PEP of an adapter that does not say
    otherwise reports that no fallback policy runs (C15, H1). A kind whose reset runs the fallback policy sets it true
    in its own class. `floor_in_runtime` is false for a runtime that does not load the action floor itself (C6)."""
    kind: str = ""
    home: Optional[str] = None
    qualification: Optional[dict] = None
    body_bound: int = 16777215
    floor_layout: Optional[bytes] = None
    domain: Optional[bytes] = None              # P4: the domain document this adapter names itself, over its kind's
    layout: Optional[Any] = None                # P4: the layout a kind that cannot decide was built for
    reset_runs_fallback: bool = False
    floor_in_runtime: bool = False

    def readings(self) -> list:
        """H5: the readings another process of the home decided since the last call. None unless the kind spools."""
        return []

    def floor_counts(self) -> Tuple[int, int]:
        """AF7: the floor answers and overrides another process of the home counted since the last call."""
        return (0, 0)

    def floor_unable_events(self) -> list:
        """The unable floor events another process of the home or an edge loader spooled. None unless it spools."""
        return []

    def pin_floor(self, floor_set: Any = None) -> Any:
        """SI11: keep a newly applied action floor where a reset can attach it. Nothing for a runtime with no reset
        program."""
        return None

    def check(self, artifact: str, body: bytes, staged: Mapping[str, Tuple[Any, bytes]]) -> Optional[str]:
        """The target's own check of one staged artifact against the rest of the staged release, which maps
        each artifact to its (envelope, body). None when it holds, else the cause."""
        return None

    def activate(self, release: Any) -> None:
        raise NotImplementedError

    def deactivate(self, cause: str) -> None:
        raise NotImplementedError

    def withdraw_to(self, fallback: Any, cause: str) -> None:
        """C10, FB1: withdraw the release and run the PEP's fallback set, given in the shape of a release, in its
        place. A runtime that runs what `activate` gives it runs the fallback set the same way."""
        self.activate(fallback)

    def reset(self, fallback: Any, cause: str, *, floor: Any = None) -> None:
        """Replace the runtime after a reconcile deadline so it runs only the action floor and fallback policy."""
        if fallback is not None:
            self.withdraw_to(fallback, cause)
        else:
            self.deactivate(cause)


TargetRuntime = Adapter                            # the port's name in the plan of the layers
