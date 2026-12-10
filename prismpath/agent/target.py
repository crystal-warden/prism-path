# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The checks `prismpath policy compile --target agent` runs on a compiled image, before anything records it.

The core accepts any image that is well formed. The governed agent needs more, and until now it found out late:
a value outside a field's reading domain when the image loads (`Policy`, cause 160), a field the classifier does
not read when every call is refused as a contract violation (cause 37), no sandbox for want of a field when an
allowed shell call is refused (cause 129), and a policy that cannot see a control file or a connection in `agent
status` and `agent doctor`. Each check here is the agent's own (prismpath/agent/policy.py and profile.py), run
on the image the compiler just made, so the author learns it with the line it is about.

  outside the domain   every rule is asked `profile.outside_domain` on its own, so each value is named on its rule's line
  unknown fields       a declared field the classifier never reads (prismpath/agent/fields.py), or one declared with
                       another kind than the classifier gives it
  required fields      `fields.REQUIRED`
  control files        `policy.control_gap`, every change to a control file refused
  connections          `policy.net_gap`, every connection but the model's API refused
  the sandbox          `profile.compile_profile` for both roles
  listed values        `check_listed`, on the source, a category whose `a|b|c` list is not the classifier's values

A finding is (field or rule index, message), and the compiler turns a field into its declaration line and a rule into
its rule line. The agent kind registers these checks with the kind registry (prismpath/agent/dist_kind.py), and the
compiler runs what the registry holds for `--target`.
"""
from __future__ import annotations

from typing import List, Sequence, Tuple, Union

from prismpath.agent import fields as agent_fields
from prismpath.information import catalog

Where = Union[None, str, int]       # a field name, a rule index, or the whole policy


def _evidence_finding(name, text, have, bound) -> List[Tuple[Where, str]]:
    if have.information_point not in bound:
        return [(name, f"{name} is a field of the information point {have.information_point}, and no point of that name is "
                       f"bound, so nothing would supply it; write "
                       f"`policy.points: {have.information_point}` in the policy's manifest")]
    if text.split()[:1] != [have.kind]:
        return [(name, f"the information point {have.information_point} gives {name} as a {have.kind}, not a "
                       f"{(text.split() or ['nothing'])[0]}")]
    if have.kind == "int" and sorted(text.split()) != sorted(catalog.declaration(have).split()):
        return [(name, f"the information point {have.information_point} gives {name} as `{catalog.declaration(have)}`, not "
                       f"`{text}`")]
    return []


def evidence_findings(image: bytes, information_points: Sequence[str] = ()) -> List[Tuple[Where, str]]:
    """Only the findings about evidence fields: one for each field the image declares that an information point
    supplies and `points` does not name, or declares as another kind than the information point gives it, and one for an information point
    name that is no information point. The manifest check runs this on the image its rules compile to."""
    from prismpath.agent import profile
    from prismpath.kernel import canon2

    declared = canon2.loads(image)["fields"]
    try:
        profile.agent_domain(tuple(information_points))
    except ValueError as error:
        return [(None, str(error))]
    known = agent_fields.by_name()
    evidence = catalog.evidence_fields()
    found: List[Tuple[Where, str]] = []
    for name, text in declared.items():
        if name not in known and name in evidence:
            found.extend(_evidence_finding(name, text, evidence[name], tuple(information_points)))
    return found


def monotone(loaded, bound) -> List[Tuple[Where, str]]:
    """A value that says an information point gave no evidence (`tests_pass` `not_run`) must never get past a rule that the
    restrictive value does not: every reading the policy allows with the field at such a value it must allow with the
    field at its restrictive value too, else a rule that refuses only on `false` lets an unrun test through. Walks the
    policy's finite domain by classes of values, as `profile.needs_all` does. One finding for each field and value,
    on the field's declaration."""

    from prismpath.kernel import domain as kdomain
    found: List[Tuple[Where, str]] = []
    doc, domain = loaded.doc, loaded.domain
    for name in sorted(bound):
        have = bound[name]
        if not have.no_evidence:
            continue
        try:
            kdomain.domain_classes([doc], domain, (name,))
        except kdomain.DomainError as error:
            found.append((name, UNBOUNDED.format(name=name, error=error)))
            continue
        fast = [counterexample(loaded, name, value, have.restrictive,
                                lambda at_value, at_other: at_value == "allow" and at_other != "allow")
                for value in have.no_evidence]
        if any(one is NotImplemented for one in fast):
            found.append((name, UNREADABLE.format(name=name)))
            continue
        bad = {value for value, one in zip(have.no_evidence, fast) if one is not None}
        for value in sorted(bad, key=str):
            found.append((name, f"{name} read as {value!r} allows a reading that {name} read as {have.restrictive!r} "
                                f"refuses, so a point that gave no evidence would get past a rule written for failing "
                                f"evidence; make the rule allow only on a value that is evidence"))
    return found


ORDER = {"refuse": 0, "escalate": 1, "allow": 2}
_UNKNOWN = object()
UNBOUNDED = ("the rules over {name} cannot be checked because a field of this policy has no finite domain to check them "
             "over ({error}); declare each field with the values the classifier gives (an int with a range of at most 64)")
UNREADABLE = ("a rule of this policy has a condition form the check of the rules over {name} cannot read, so it is "
              "refused rather than walked over every reading; write the condition with ==, !=, in, not in, the order "
              "operators on numbers, and, or and not")



def _holds(when, assign):
    """A rule condition's truth under a partial reading: True, False, or `_UNKNOWN` when a field it needs is not yet
    assigned. Raises KeyError for a form this does not read, which the caller refuses."""
    head = when[0]
    if head == "always":
        return True
    if head == "never":
        return False
    if head == "not":
        inner = _holds(when[1], assign)
        return inner if inner is _UNKNOWN else not inner
    if head in ("and", "or"):
        unknown = False
        for part in when[1:]:
            value = _holds(part, assign)
            if value is _UNKNOWN:
                unknown = True
            elif value is (head == "or"):
                return value
        return _UNKNOWN if unknown else head == "and"
    if head not in ("cmp", "in", "not in", "truthy") or when[1] not in assign:
        if head in ("cmp", "in", "not in", "truthy"):
            return _UNKNOWN
        raise KeyError(head)
    value = assign[when[1]]
    if head == "truthy":
        return bool(value)
    if head in ("in", "not in"):
        return (value in [const[1] for const in when[2]]) is (head == "in")
    _cmp, _field, op, (_kind, const) = when
    return {"==": value == const, "!=": value != const, ">=": value >= const, ">": value > const,
            "<=": value <= const, "<": value < const}[op]


def _first(rules, assign):
    """The kind of the first rule that holds under a partial reading, `refuse` when none can, or (`_UNKNOWN`, the
    first rule whose truth is not yet known)."""
    for when, kind in rules:
        value = _holds(when, assign)
        if value is _UNKNOWN:
            return _UNKNOWN, when
        if value:
            return kind, None
    return "refuse", None


def counterexample(loaded, name, value, other, worse):
    """A reading of the policy's finite domain, as {field: value}, at which `worse(kind at value, kind at other)` holds
    for the field `name`, each kind confirmed by `Policy.decide`, or None when there is none. A search over the classes
    of the other fields that branches only on a field a rule still needs and stops when both kinds are known, so a
    policy the size of a starter is answered in a fraction of a second, not by walking a million readings. Returns
    `NotImplemented` when a rule has a form the search does not read, which the caller refuses (`UNREADABLE`) rather
    than walk every class, so no load of a policy starts a walk of a million readings."""
    from prismpath.kernel import domain as kdomain
    from prismpath.kernel.decision import target_decision
    doc, domain = loaded.doc, loaded.domain
    names, constant, groups = kdomain.domain_classes([doc], domain, (name,))
    classes = {n: g for n, g in zip(names, groups) if n != name}
    rules = []
    for rule in doc["rules"]:
        decided = target_decision(rule["target"])
        if decided is None:
            return NotImplemented
        rules.append((rule["when"], decided[0]))

    gated = {f for row in domain.unproduced for f in (row[0], row[2])}    # the fields `unproduced` reads

    def complete(assign):
        """A produced completion of `assign` (field -> class) whose kinds `Policy.decide` confirms, or None. The kinds
        are already fixed by `assign`, so only the fields `unproduced` reads are enumerated, and every other field takes
        its first class."""
        import itertools
        rest = [n for n in classes if n not in assign]
        varied = [n for n in rest if n in gated]
        fixed = {n: classes[n][0] for n in rest if n not in gated}
        for combo in itertools.product(*(classes[n] for n in varied)):
            chosen = {**assign, **fixed, **dict(zip(varied, combo))}
            full = {n: members[0] for n, members in chosen.items()}
            if kdomain.unproduced(list(chosen) + [name], tuple(list(chosen.values()) + [[value]]), domain):
                continue                    # the rows come from one place, the policy's own domain
            reading = {**constant, **full}
            at_value = loaded.decide(loaded.reading_bytes({**reading, name: value})).kind
            at_other = loaded.decide(loaded.reading_bytes({**reading, name: other})).kind
            if worse(at_value, at_other):
                return {**reading, name: value}
        return None

    def search(assign):
        if kdomain.unproduced(list(assign) + [name], tuple(list(assign.values()) + [[value]]), domain):
            return None                     # no reading the classifier gives lies below this branch
        at = {n: members[0] for n, members in assign.items()}
        kind_value, need_value = _first(rules, {**at, name: value})
        kind_other, need_other = _first(rules, {**at, name: other})
        if kind_value is not _UNKNOWN and kind_other is not _UNKNOWN:
            return complete(assign) if worse(kind_value, kind_other) else None
        need = need_value if kind_value is _UNKNOWN else need_other
        field = next(n for n in sorted(kdomain.names_read(need, doc["fields"])) if n in classes and n not in assign)
        for members in classes[field]:
            found = search({**assign, field: members})
            if found is not None:
                return found
        return None

    try:
        return search({})
    except (KeyError, StopIteration, TypeError, ValueError, IndexError):
        return NotImplemented


def dominance(loaded, bound) -> List[Tuple[Where, str]]:
    """Every evidence field's weaker values must be treated no more permissively than its stronger ones
    (`catalog.weaker_pairs`, in the order refuse < escalate < allow): every reading the policy decides at a weaker
    value it must decide at a stronger value no stricter. This covers both the restrictive value (read when the information point
    cannot answer) below every other value and the declared weaker than order per field (`catalog.EVIDENCE_ORDER`).
    Walks the policy's finite domain by classes of values, checking each distinct pair of classes once so integer
    fields stay fast. One finding for each field, on the field's declaration, naming the first pair where the weaker
    value is decided more permissively."""

    from prismpath.kernel import domain as kdomain
    found: List[Tuple[Where, str]] = []
    doc, domain = loaded.doc, loaded.domain
    for name in sorted(bound):
        have = bound[name]
        try:
            names, _constant, groups = kdomain.domain_classes([doc], domain, (name,))
        except kdomain.DomainError as error:
            found.append((name, UNBOUNDED.format(name=name, error=error)))
            continue
        if name not in names:
            continue
        class_of = {value: index for index, members in enumerate(groups[list(names).index(name)]) for value in members}
        seen = set()
        unreadable = False
        bad = None
        for weaker, stronger in catalog.weaker_pairs(have):
            if weaker not in class_of or stronger not in class_of:
                continue
            key = (class_of[weaker], class_of[stronger])
            if key[0] == key[1] or key in seen:
                continue
            seen.add(key)
            one = counterexample(loaded, name, weaker, stronger,
                                 lambda at_weaker, at_stronger: ORDER[at_weaker] > ORDER[at_stronger])
            if one is NotImplemented:
                unreadable = True
                break
            if one is not None:
                bad = (weaker, stronger)
                break
        if unreadable:
            found.append((name, UNREADABLE.format(name=name)))
        elif bad is not None:
            weaker, stronger = bad
            found.append((name, f"{name} read as {weaker!r} is decided more permissively than {name} read as "
                                f"{stronger!r}, so weaker evidence would get past a rule written for stronger "
                                f"evidence; write the rules over {name} as allows (refuse < escalate < allow)"))
    return found


def profile_unproduced(names, combo) -> bool:
    from prismpath.agent import profile
    return profile.unproduced(list(names), combo)


def check(image: bytes, information_points: Sequence[str] = ()) -> List[Tuple[Where, str]]:
    """What stops the governed agent from running this image as its policy, in source order. Empty when nothing does.
    `points` are the information points the policy is built with (`policy.points` of a manifest): a field
    that only an information point supplies is read when its information point is named and refused when it is not."""
    from prismpath.agent import policy as agent_policy
    from prismpath.agent import profile
    from prismpath.kernel import canon2

    doc = canon2.loads(image)
    declared = doc["fields"]
    found: List[Tuple[Where, str]] = []
    known = agent_fields.by_name()
    try:
        domain_information_points = tuple(information_points)
        profile.agent_domain(domain_information_points)
    except ValueError as error:
        return [(None, str(error))]
    evidence = catalog.evidence_fields()
    for name, text in declared.items():
        if name not in known and name in evidence:
            found.extend(_evidence_finding(name, text, evidence[name], domain_information_points))
        elif name not in known:
            found.append((name, f"the agent's classifier reads no field {name}, so every call would be refused as a "
                                f"contract violation (route:contract-violation)"))
        elif text.split()[:1] != [known[name][0]]:
            found.append((name, f"the agent's classifier gives {name} as a {known[name][0]}, not a "
                                f"{(text.split() or ['nothing'])[0]}"))
    for index, rule in enumerate(doc["rules"]):
        outside = profile.outside_domain({"fields": declared, "rules": [rule]}, domain_information_points)
        if outside is not None:
            found.append((index, f"{outside} (policy:out-of-domain)"))
        if agent_policy.target_decision(rule["target"]) is None:
            found.append((index, f"the agent acts on allow, refuse and escalate only, not the route {rule['target']}"))
    for name, why in agent_fields.REQUIRED:
        if name not in declared:
            found.append((None, f"the policy declares no {name} field, {why}"))
    if found:
        return found                   # the checks below load the image as the agent does, which these stop
    try:
        loaded = agent_policy.Policy(image, domain_information_points)
    except ValueError as error:
        return [(None, str(error))]
    bound = {n: e for n, e in evidence.items() if n in declared and n not in known and e.information_point in domain_information_points}
    if bound:
        found.extend(dominance(loaded, bound))
    mismatch = agent_policy.classifier_mismatch(loaded)
    if mismatch is not None:
        found.append(("classifier_version", mismatch))
    gap = agent_policy.control_gap(loaded)
    if gap is not None:
        found.append(("path_control", f"{gap} (agent:control-write is never decided)"))
    gap = agent_policy.net_gap(loaded)
    if gap is not None:
        found.append(("net_dest", f"{gap} (agent:net-refused is never decided)"))
    for role in ("bash", "agent"):
        try:
            profile.compile_profile(loaded, role)
        except profile.ProfileError as error:
            found.append((None, f"no sandbox profile can be built for the {role} role, because {error} "
                                f"(agent:sandbox-unavailable)"))
    return found


def check_listed(values) -> List[Tuple[Where, str]]:
    """A category whose source lists values other than the ones the agent's classifier produces, named on its
    declaration. The list never reaches the image, so this runs on the source (`Compiled.values`)."""
    found: List[Tuple[Where, str]] = []
    evidence = catalog.evidence_fields()
    for name, listed in values.items():
        known = agent_fields.values(name)
        if not known and name in evidence and evidence[name].kind == "category":
            known = tuple(evidence[name].values)
        if known and tuple(listed) != known:
            found.append((name, f"{name} lists {'|'.join(listed)}, but the agent's classifier gives "
                                f"{'|'.join(known)}"))
    return found


TARGETS = {"agent": check}
LISTED = {"agent": check_listed}


from prismpath.kernel.policy_source import line_of  # noqa: E402,F401 - the source line a finding is about
