# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The widening rule of policy distribution (spec-policy-distribution.md, section 9.4, V12 and RB3).

A release is larger than another when some request is treated more permissively. The comparators here
answer that per artifact, `LARGER`, `NOT_LARGER` or `CANNOT_DECIDE`:

    policy.core      every reading of the finite reading domain, walked by the classes the agent profile
                     compiler uses (`domain.domain_classes`), and a reading that moves up the order refuse,
                     escalate, allow is larger. Two policies whose fields differ are larger
    egress.hosts     larger when the staged list is not a subset of the active one, registered by the agent kind
    agent.zones      larger when a protected name is gone, and a release that drops the artifact drops them all,
                     registered by the agent kind (`prismpath/agent/dist_kind.py`)
    gateway.routes   any change is larger, registered by the gateway kind (`prismpath/gateway/dist_kind.py`)
    identity.bundle  larger unless every staged CA is one the active bundle holds for the same trust domain (ID7),
                     registered by the gateway kind
    identity.map     larger unless the staged map is the active one with entries taken out, in the same order, and
                     no entry taken out matches an ID a later entry kept also matches (ID7), registered by the
                     gateway kind
    policy.ppt       any change is larger, since the table format gives its nodes no meaning and nothing in
                     the image says which outcome is the more permissive one. That is the PEP's rule (W2). The
                     sealing tool and the controller also run `table_compare` (W8), which never changes it
    cfs.table        ordered by the core image inside it, registered from `integrations/cfs/dist_kind.py`
    net.dests        larger when the edge it compiles to would allow an address the active one's does not,
                     registered from `prismpath-ebpf/net_dist.py`, which the `net.dests` check loads

Going from no policy to any policy is larger, and an answer that cannot be reached is treated as larger. An
artifact whose reader lives with its kind adds its comparator when the kind registers (`kinds.register`) or with
`register_comparator`. An artifact whose comparator was never registered cannot be decided unless it is unchanged.

`check` is V12 for one envelope at staging and `check_release` for a whole release at commit. A PEP that can
decide computes the answer itself (W1) and refuses a release it finds larger whose `widens` is false, even
with a statement (W6). A PEP that cannot decide treats a release as not larger only when `widens` is false
and `replaces` is its active policy hash (W2). A larger release needs a `trust.widening` statement of the
same release, staged before it, whose `from` is empty or holds the active policy hash (W3, W4). `covers`
answers that last part, and a rollback (RB3) uses the same comparison, with a release identical to the active
one never larger.
"""
from __future__ import annotations

from typing import Callable, Dict, Mapping, Optional

from prismpath.distribution import kinds
from prismpath.kernel import canon2
from prismpath.distribution.adapters import CANNOT_DECIDE, LARGER, NOT_LARGER
from prismpath.distribution.kinds import Refused

ROUTES = "gateway.routes"                           # the artifact whose classes a routed kind's ceiling is read against (9.4)

UNSIGNED = "dist:widening-unsigned"
RANK = {"refuse": 0, "escalate": 1, "allow": 2}

Comparator = Callable[[bytes, bytes], str]       # (active body, staged body) -> LARGER, NOT_LARGER, CANNOT_DECIDE


_DECIDED: Dict[tuple, str] = {}                  # compare_policies answers this process already walked for
_DECIDED_MAX = 64


def compare_policies(active: bytes, staged: bytes) -> str:
    """W1 for `policy.core`, remembered. A walk over a starter's whole domain takes seconds, and a release meets the
    same ceiling at staging, at commit and at every rollback (CL2), so a decided answer for the same two images is
    kept. An answer that cannot decide is never kept, since loading a kind later can decide it."""
    key = (bytes(active), bytes(staged))
    answer = _DECIDED.get(key)
    if answer is None:
        answer = _compare_policies(*key)
        if answer != CANNOT_DECIDE:
            if len(_DECIDED) >= _DECIDED_MAX:
                _DECIDED.pop(next(iter(_DECIDED)))
            _DECIDED[key] = answer
    return answer


def _routed_kind() -> str:
    """The name of the kind whose ceiling is read against the classes of a route table (9.4), the one that registered
    the reader of the table. `Refused` when none is loaded, so no ceiling is compared against a guess."""
    owner = kinds.owner_of(ROUTES)
    if owner is None:
        raise Refused(kinds.BAD_FORMAT, "no loaded kind reads a route table")
    return owner


def _compare_policies(active: bytes, staged: bytes) -> str:
    """W1 for `policy.core`: walk the finite reading domain once for both images, a class at a time, and find
    the first reading the staged policy treats more permissively. A combination the classifier never gives
    (`domain.unproduced`) is walked too, so a release that allows more there is larger, and one that refuses
    more there is a tightening (9.4). Each image is read as the agent kind builds its policy (`kinds.kind_policy`),
    so an image that declares evidence fields is walked in the domain of the information points it reads, every value
    of each of their categories and the bounds of each int, as the classifier's fields are. A kind with no domain of
    its own walks the agent's, as it always has (Q4), and a process with no agent kind loaded cannot decide."""
    from prismpath.kernel import domain
    from prismpath.kernel.decision import kind_of
    if active == staged:
        return NOT_LARGER
    try:
        old, new = kinds.kind_policy(kinds.FALLBACK_DOMAIN_KIND, active), kinds.kind_policy(kinds.FALLBACK_DOMAIN_KIND, staged)
    except (Refused, ValueError):
        return CANNOT_DECIDE
    if old.doc["fields"] != new.doc["fields"]:
        return LARGER                                  # 9.4: two policies without the same fields
    reading_domain = old.domain
    if new.domain.name != reading_domain.name:
        return CANNOT_DECIDE                           # the same fields always name the same points; never a guess
    return _walk(old, new, reading_domain)


def compare_gateway_policies(active: bytes, staged: bytes, routes: bytes,
                             staged_routes: Optional[bytes] = None) -> str:
    """CL1 for the `policy.core` of a gateway set held to a gateway ceiling: 9.4 over the gateway's reading domain,
    whose `path_class` takes the classes the ceiling's route table `routes` gives with `other` and `unknown`. A table
    inside the ceiling's gives a path the ceiling's class or `other` (`install._routes_inside`), and it gives `other`
    to a path the ceiling reads as its own class when it leaves out that class's route. So with the set's own table
    `staged_routes`, the set's answer for `other` is also held to the ceiling's answer for every class that table
    does not fully cover (`uncovered_classes`). The set's policy may define fewer fields than the ceiling's (CL4), and
    then decides alike whatever the others hold. A category with no classes of its own, such as a workload field,
    takes the values either policy names and one neither does (`_named`)."""
    from prismpath.kernel.decision import Policy, OutsideDomain
    from prismpath.kernel.domain import ReadingDomain
    try:
        table = kinds.read(ROUTES, routes)
        moved = frozenset() if staged_routes is None else uncovered_classes(
            table, kinds.read(ROUTES, staged_routes))
    except (Refused, ValueError, KeyError, TypeError):
        return CANNOT_DECIDE
    if active == staged and not moved:
        return NOT_LARGER
    try:
        classes = tuple(sorted({name for _base, _prefix, name in table.entries} | {"other", "unknown"}))
        routed = _routed_kind()
        action_field = kinds.floor_form(routed).action_field
        categories = {**dict(kinds.reading_domain(routed).categories), action_field: classes}
        docs = [canon2.loads(bytes(active)), canon2.loads(bytes(staged))]
        if any(docs[0]["fields"].get(name) != text for name, text in docs[1]["fields"].items()):
            return LARGER                              # 9.4, CL4: a field the ceiling does not define as it does
        for name in sorted(set(docs[0]["fields"]) - set(categories)):
            if str(docs[0]["fields"][name]).split()[:1] == ["category"]:
                categories[name] = _named(docs, name)      # a workload field, whose classes are the owner's
        reading_domain = ReadingDomain(name=routed, categories=categories)
        old, new = Policy(bytes(active), reading_domain), Policy(bytes(staged), reading_domain)
    except (Refused, ValueError, KeyError, TypeError, OutsideDomain):
        return CANNOT_DECIDE
    return _walk(old, new, reading_domain, (action_field, moved, "other") if moved else None)


def uncovered_classes(ceiling, staged) -> frozenset:
    """The classes of the ceiling's route table `ceiling` that the route table `staged` does not give to every path
    the ceiling gives them, so some such path reads as `other` under `staged`. A prefix route is covered by a prefix
    route of `staged` with the same class over it, and an exact route by the class `staged` gives its path. Anything
    else counts as uncovered, which can only hold the set to more."""
    out = set()
    for cbase, cprefix, cname in ceiling.entries:
        if cprefix:
            covered = any(sprefix and sname == cname
                          and (sbase == "" or cbase == sbase or cbase.startswith(sbase + "/"))
                          for sbase, sprefix, sname in staged.entries)
        else:
            covered = staged.classify(cbase) == cname
        if not covered:
            out.add(cname)
    return frozenset(out)


def _named(docs, name: str) -> tuple:
    """The values the rules of `docs` test the category `name` against, and one value none of them names, which stands
    for every other. A rule tells two values apart only by naming one, so these are every class the walk needs."""
    named, stack = set(), [rule["when"] for doc in docs for rule in doc["rules"]]
    while stack:
        item = stack.pop()
        if not isinstance(item, list):
            continue
        if len(item) == 4 and item[0] == "cmp" and item[1] == name and isinstance(item[3], list) and len(item[3]) == 2:
            named.add(str(item[3][1]))
        elif len(item) == 3 and item[0] in ("in", "not in") and item[1] == name and isinstance(item[2], list):
            named.update(str(one[1]) for one in item[2] if isinstance(one, list) and len(one) == 2)
        stack.extend(part for part in item if isinstance(part, list))
    other = "unnamed"
    while other in named:
        other += "_"
    return tuple(sorted(named)) + (other,)


def policy_witness(active: bytes, staged: bytes) -> Optional[dict]:
    """Return the first reading where the staged core policy is more permissive than the active one, or None."""
    if active == staged:
        return None
    try:
        old, new = kinds.kind_policy(kinds.FALLBACK_DOMAIN_KIND, active), kinds.kind_policy(kinds.FALLBACK_DOMAIN_KIND, staged)
    except (Refused, ValueError):
        return {"reason": "unreadable_policy"}
    if old.doc["fields"] != new.doc["fields"]:
        return {"reason": "fields_differ"}
    reading_domain = old.domain
    if new.domain.name != reading_domain.name:
        return {"reason": "domain_mismatch"}
    answer, witness = _walk_witness(old, new, reading_domain)
    return witness if answer == LARGER else ({"reason": "cannot_decide"} if answer == CANNOT_DECIDE else None)


def gateway_policy_witness(active: bytes, staged: bytes, routes: bytes,
                           staged_routes: Optional[bytes] = None) -> Optional[dict]:
    """Return the first reading where a gateway policy is more permissive than the ceiling policy, or None."""
    from prismpath.kernel.decision import Policy, OutsideDomain
    from prismpath.kernel.domain import ReadingDomain
    try:
        table = kinds.read(ROUTES, routes)
        moved = frozenset() if staged_routes is None else uncovered_classes(
            table, kinds.read(ROUTES, staged_routes))
    except (Refused, ValueError, KeyError, TypeError):
        return {"reason": "unreadable_routes"}
    if active == staged and not moved:
        return None
    try:
        classes = tuple(sorted({name for _base, _prefix, name in table.entries} | {"other", "unknown"}))
        routed = _routed_kind()
        action_field = kinds.floor_form(routed).action_field
        categories = {**dict(kinds.reading_domain(routed).categories), action_field: classes}
        docs = [canon2.loads(bytes(active)), canon2.loads(bytes(staged))]
        if any(docs[0]["fields"].get(name) != text for name, text in docs[1]["fields"].items()):
            return {"reason": "fields_differ"}
        for name in sorted(set(docs[0]["fields"]) - set(categories)):
            if str(docs[0]["fields"][name]).split()[:1] == ["category"]:
                categories[name] = _named(docs, name)
        reading_domain = ReadingDomain(name=routed, categories=categories)
        old, new = Policy(bytes(active), reading_domain), Policy(bytes(staged), reading_domain)
    except (Refused, ValueError, KeyError, TypeError, OutsideDomain):
        return {"reason": "unreadable_policy"}
    answer, witness = _walk_witness(old, new, reading_domain, (action_field, moved, "other") if moved else None)
    return witness if answer == LARGER else ({"reason": "cannot_decide"} if answer == CANNOT_DECIDE else None)


def _walk_witness(old, new, reading_domain, moved=None):
    """Walk the finite reading domain and return (verdict, witness) for the first reading treated more permissively."""
    from prismpath.kernel import domain
    from prismpath.kernel.decision import kind_of
    try:
        names, constant, groups = domain.domain_classes([old.doc, new.doc], reading_domain, boundary_ints=True)
    except domain.DomainError:
        return CANNOT_DECIDE, None
    import itertools
    field, classes, to = moved if moved is not None else (None, frozenset(), None)
    for combo in itertools.product(*groups):
        reading = dict(zip(names, (group[0] for group in combo)), **constant)
        before_kind, after_kind = kind_of(old, reading), kind_of(new, reading)
        before, after = RANK[before_kind], RANK[after_kind]
        if after > before:
            return LARGER, {"reading": dict(reading), "ceiling": before_kind, "proposed": after_kind}
        if field is not None:
            values = combo[names.index(field)] if field in names else [reading[field]]
            if any(value in classes for value in values):
                moved_reading = {**reading, field: to}
                moved_kind = kind_of(new, moved_reading)
                if RANK[moved_kind] > before:
                    return LARGER, {"reading": moved_reading, "ceiling": before_kind, "proposed": moved_kind}
    return NOT_LARGER, None


def _walk(old, new, reading_domain, moved=None) -> str:
    """W1: the first combination of classes of `reading_domain` the policy `new` treats more permissively than `old`
    makes it larger. With `moved`, (field, classes, to), `new` is also read with `field` as `to` wherever `old` reads
    one of `classes`, since the set reads those values as `to` (`compare_gateway_policies`)."""
    return _walk_witness(old, new, reading_domain, moved)[0]


def compare_ppt(active: bytes, staged: bytes) -> str:
    """W1 for `policy.ppt`: the same image is not larger and any other is (section 9.4)."""
    return NOT_LARGER if bytes(active) == bytes(staged) else LARGER


COMPARATORS: Dict[str, Comparator] = {
    "policy.core": compare_policies,
    "policy.ppt": compare_ppt,
}
OPTIONAL = frozenset({"agent.zones"})              # an artifact whose absence is a value: it drops every name


def register_comparator(artifact: str, comparator: Comparator) -> None:
    """Add the comparator of an artifact whose reader lives outside this package. One per artifact."""
    if artifact not in kinds.ARTIFACTS or artifact in kinds.TRUST_ARTIFACTS:
        raise ValueError(f"{artifact!r} is not an artifact a release carries")
    existing = COMPARATORS.get(artifact)
    if existing is not None and existing is not comparator:
        raise ValueError(f"{artifact} already has a comparator")
    COMPARATORS[artifact] = comparator


def compare_artifact(artifact: str, active: Optional[bytes], staged: Optional[bytes]) -> str:
    """W1 for one artifact. An artifact with no comparator compares only as unchanged bytes. Three follow the
    policy of their release and answer not larger: `sandbox.profile` and `net.edge`, which a kind that uses
    them holds to what it compiles from the staged policy (`dist:derived-mismatch`), and `policy.spiral`, which
    the host's adapter holds at commit to the sidecar hash the `policy.ppt` envelope signs (C2)."""
    if artifact in ("sandbox.profile", "net.edge", "policy.spiral"):
        return NOT_LARGER
    if artifact in OPTIONAL:
        comparator = COMPARATORS.get(artifact)
        return CANNOT_DECIDE if comparator is None else comparator(active, staged)
    if active is None or staged is None:
        return LARGER if staged is not None else NOT_LARGER
    comparator = COMPARATORS.get(artifact)
    if comparator is None:
        return NOT_LARGER if bytes(active) == bytes(staged) else CANNOT_DECIDE
    return comparator(bytes(active), bytes(staged))


def compare_release(active: Optional[Mapping[str, bytes]], staged: Mapping[str, bytes]) -> str:
    """W1 for a whole release, the artifacts of each as {artifact: body}, trust kinds left out. None for
    `active` is no policy, and any release is larger than that. The release is larger when one artifact is,
    and cannot be decided when one artifact cannot and none is larger."""
    if active is None:
        return LARGER
    active = {name: body for name, body in active.items() if name not in kinds.TRUST_ARTIFACTS}
    staged = {name: body for name, body in staged.items() if name not in kinds.TRUST_ARTIFACTS}
    if active == staged:
        return NOT_LARGER
    answers = {compare_artifact(name, active.get(name), staged.get(name))
               for name in sorted(set(active) | set(staged))
               if name in staged or name in OPTIONAL}
    if LARGER in answers:
        return LARGER
    return CANNOT_DECIDE if CANNOT_DECIDE in answers else NOT_LARGER


def covers(statement: Optional[bytes], active_policy: Optional[str]) -> bool:
    """W4: a widening statement covers a PEP when its `from` is empty or holds the PEP's active policy hash."""
    if statement is None:
        return False
    froms = kinds.read_widening(statement)["from"]
    return not froms or (active_policy is not None and active_policy in froms)


def changes(change: Optional[bytes], active_policy: Optional[str]) -> bool:
    """W11: a change statement stands for a release on a PEP whose active policy hash is its `from`. A PEP with no
    policy has none, so no change statement stands for a first install."""
    if change is None or active_policy is None:
        return False
    return kinds.read_change(change)["from"] == active_policy


def larger(target: kinds.Target, *, widens: bool, replaces: str, active_policy: Optional[str],
           answer: Optional[str]) -> bool:
    """Whether the PEP treats a release as larger. `answer` is its own comparison when it can decide (W1), and
    anything but not larger counts as larger. A PEP that cannot decide reads the release's `widens` and
    `replaces` (W2), and still counts as larger what a comparison it can make, `answer`, finds larger."""
    if target.decides:
        return answer != NOT_LARGER
    return widens or active_policy is None or replaces != active_policy or answer == LARGER


def check(target: kinds.Target, *, widens: bool, replaces: str, active_policy: Optional[str],
          answer: Optional[str], statement: Optional[bytes], change: Optional[bytes] = None) -> Optional[str]:
    """V12 for a release with these `widens` and `replaces`, on a PEP whose active policy hash is
    `active_policy`. `answer` is the PEP's own comparison: of the whole release when it can decide, and on a kind
    that cannot of the artifacts in its row's `compares`, a table any change of which is larger, which no
    statement saves when `widens` is false (W6). `statement` is the body of the `trust.widening` envelope staged
    for the same release, or None. None when the release may be staged or committed, else
    `dist:widening-unsigned`. Going from no policy to any is a comparison every PEP makes, so a first install
    whose `widens` is false is refused on every kind, with a statement or without (W6). `change` is the body of a
    `trust.change` envelope staged for the same release, or None. On a kind that cannot decide it stands in place of
    a widening statement for a release whose `widens` is false and whose `replaces` is the active policy hash, when
    its `from` is that hash (W11). The PEP still compares nothing more than W2 does."""
    if active_policy is None:
        answer = LARGER
    if not larger(target, widens=widens, replaces=replaces, active_policy=active_policy, answer=answer):
        return None
    if (not target.decides and not widens and replaces == active_policy
            and "trust.change" in target.applies and changes(change, active_policy)):
        return None                                    # W11: the authority signed that the table allows nothing more
    if not widens and (target.decides or answer == LARGER):
        return UNSIGNED                                # W6: the signer said it does not widen, and it does
    return None if covers(statement, active_policy) else UNSIGNED
