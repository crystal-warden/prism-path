# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The ceiling an install set states (spec-policy-distribution.md, section 21.4): the grammar a ceiling's tables
use, whether a release or an install set is inside it, and the witness that names what a release adds.
"""
from __future__ import annotations

from typing import Dict, FrozenSet, Iterable, Mapping, Optional, Tuple

from prismpath import canon
from prismpath.distribution import kinds
from prismpath.distribution.adapters import NOT_LARGER
from prismpath.distribution.kinds import Refused
from prismpath.distribution.install_record import CEILING, WITNESS_HOST, HeldSet

# ------------------------------------------------------------------ CL4: the grammar the ceiling states

OUT_OF_DOMAIN = "policy:out-of-domain"
BOUNDED = ("int", "fixed")                         # the field kinds whose floor and ceiling are `min` and `max`


def built_categories(kind: str, domain=None) -> FrozenSet[str]:
    """CL4, P4: the category fields of the domain a PEP of `kind` was built with, as `domain_document` names them. A
    kind that registered its own names them (`TargetKind.categories`): on `gateway` the fields its reading gives. On
    every other kind, `agent` and `xdp` among them, they are the categories of the reading domain its policy is checked
    against, `domain` when the caller built the policy (`kinds.kind_policy`) and else `kinds.reading_domain`: the ones
    the classifier produces, on `agent` with those of the information points the policy reads, and its name field
    `zone_name`, the one category of the reading whose values are the names of the zones (AF1)."""
    registered = kinds.KINDS.get(kind)
    if registered is not None and registered.categories is not None:
        return frozenset(registered.categories())
    domain = kinds.reading_domain(kind) if domain is None else domain
    return frozenset(domain.categories) | ({domain.name_field} if domain.name_field else frozenset())


def _definitions(body: bytes) -> Dict[str, Tuple[dict, Dict[str, str]]]:
    """{field: (the core's reading of its definition, its options as written)} of a `policy.core` that loads."""
    from prismpath.kernel import canon2, core_policy
    out = {}
    for name, text in canon2.loads(bytes(body))["fields"].items():
        words = core_policy.split_words(text)
        out[name] = (core_policy.parse_def(name, text), dict(word.split("=", 1) for word in words[1:]))
    return out


def _within(stated: Tuple[dict, Dict[str, str]], used: Tuple[dict, Dict[str, str]]) -> bool:
    """CL4: a field the set uses is in the grammar the ceiling states for it. The definitions are the same but for an
    int or a fixed field, whose `min` and `max` may lie inside the ceiling's."""
    (ceiling, ceiling_options), (field_def, options) = stated, used
    same = lambda key: field_def[key] == ceiling[key]  # noqa: E731
    if not all(same(key) for key in ("kind", "scale", "rounding", "absent_ok")):
        return False
    if options.get("unit") != ceiling_options.get("unit"):
        return False
    if field_def["kind"] in BOUNDED:
        return ceiling["lo"] <= field_def["lo"] <= field_def["hi"] <= ceiling["hi"]
    return True


def out_of_scope(kind: str, artifact: str, body: bytes, ceiling: Optional[HeldSet], *, domain=None) -> Optional[str]:
    """CL4: `policy:out-of-domain` when the `policy.core` `body` of `artifact` uses grammar outside its scope, or None.
    A ceiling states the grammar its PEP may be sent. Each of its fields is in the domain the PEP was built with, a
    category the PEP reads, and an int or a fixed field states its `min` and `max`. A release or an install set under a
    held ceiling uses only fields the ceiling's `policy.core` defines, each defined as the ceiling defines it, and an
    int or a fixed field within the ceiling's bounds. A category's values are the built ones, and no ceiling narrows
    them. With no ceiling, or a ceiling in another form, the built domain alone is the scope (9.4). `domain` is the
    reading domain of the policy the PEP's kind builds from `body` (`kinds.kind_policy`), when the caller built it."""
    used = _definitions(body)
    if artifact == CEILING:
        categories = built_categories(kind, domain)
        for name, (definition, options) in sorted(used.items()):
            if definition["kind"] == "category" and name not in categories:
                return OUT_OF_DOMAIN
            if definition["kind"] in BOUNDED and not {"min", "max"} <= set(options):
                return OUT_OF_DOMAIN
        return None
    if ceiling is None or ceiling.empty or "policy.core" not in ceiling.bodies:
        return None
    stated = _definitions(ceiling.bodies["policy.core"])
    if any(name not in stated or not _within(stated[name], one) for name, one in sorted(used.items())):
        return OUT_OF_DOMAIN
    return None


# ------------------------------------------------------------------ CL1: inside the ceiling

def _routes_inside(ceiling: bytes, staged: bytes) -> bool:
    """CL1: every path of every route of `staged` gets the same class from the ceiling's table. A route that ends in
    `/*` covers every path below it, and the ceiling must give all of them its class, so any entry of the ceiling
    that reaches one of them with another class, or a path the ceiling leaves to `other`, puts it outside."""
    try:
        ceiling_routes, staged_routes = kinds.read("gateway.routes", ceiling), kinds.read("gateway.routes", staged)
    except Refused:
        return False
    for base, prefix, name in staged_routes.entries:
        if not prefix:
            if ceiling_routes.classify(base) != name:
                return False
            continue
        covered = False
        for cbase, cprefix, cname in ceiling_routes.entries:
            whole = cprefix and (cbase == "" or base == cbase or base.startswith(cbase + "/"))
            reaches = whole or cbase == base or base == "" or cbase.startswith(base + "/")
            if reaches and cname != name:
                return False
            if whole:
                covered = True
                break
        if not covered:
            return False
    return True


def _names(body: Optional[bytes]) -> FrozenSet[str]:
    return frozenset() if body is None else frozenset(kinds.read_zones(body)["protected"])


def artifact_inside(name: str, ceiling: Optional[bytes], body: bytes) -> bool:
    """CL1 for one artifact of a set the ceiling is in the form of: not larger than the ceiling's by section 9.4,
    with a route table held as `_routes_inside` says and the derived artifacts following their policy."""
    from prismpath.distribution import widening
    if name in ("sandbox.profile", "net.edge", "policy.spiral"):
        return True
    if name == "agent.zones":
        try:
            return _names(ceiling) <= _names(body)
        except Refused:
            return False
    if ceiling is None:
        return False
    if name == "gateway.routes":
        return _routes_inside(ceiling, body)
    return widening.compare_artifact(name, ceiling, body) == NOT_LARGER


def inside(kind: str, ceiling: Optional[HeldSet], bodies: Mapping[str, bytes], *, whole: bool = True) -> bool:
    """CL1: `bodies`, {artifact: body} of a release or an install set, is inside `ceiling`, the held ceiling or None.
    On a kind that cannot decide the `body_sha256` of its `policy.ppt` or `cfs.table` is on the ceiling's list, and
    the empty list holds nothing. On a kind that can decide each artifact is inside the ceiling's, and with `whole`
    every name the ceiling's `agent.zones` protects is protected."""
    if ceiling is None or ceiling.empty:
        return True
    if kinds.POLICY_LIST in ceiling.bodies:
        listed = set(kinds.read_ceiling_list(ceiling.bodies[kinds.POLICY_LIST])["bodies"])
        tables = [bodies[name] for name in ("policy.ppt", "cfs.table") if name in bodies]
        return all(canon.sha256_hex(table) in listed for table in tables)
    names = set(bodies) - kinds.TRUST_ARTIFACTS
    if whole:
        names |= {"agent.zones"} & set(ceiling.bodies)
    routes = kinds.registered(kind).routed_by
    if routes is not None and "policy.core" in names and routes in ceiling.bodies:
        from prismpath.distribution import widening      # 9.4: the kind's classes are its ceiling's routes
        if widening.compare_gateway_policies(ceiling.bodies["policy.core"], bodies["policy.core"],
                                             ceiling.bodies[routes], bodies.get(routes)) != NOT_LARGER:
            return False
        names.discard("policy.core")
    return all(artifact_inside(name, ceiling.bodies.get(name), bodies.get(name)) for name in sorted(names)
               if name in bodies or name == "agent.zones")


def ceiling_witness(kind: str, ceiling: Optional[HeldSet], bodies: Mapping[str, bytes], *,
                    whole: bool = True) -> Optional[dict]:
    """Return the witness explaining why bodies exceed ceiling, or None when inside."""
    if ceiling is None or ceiling.empty:
        return None
    if kinds.POLICY_LIST in ceiling.bodies:
        listed = set(kinds.read_ceiling_list(ceiling.bodies[kinds.POLICY_LIST])["bodies"])
        for name in ("policy.ppt", "cfs.table"):
            if name in bodies:
                digest = canon.sha256_hex(bodies[name])
                if digest not in listed:
                    return {"artifact": name, "body_sha256": digest, "reason": "unlisted_body"}
        return None
    from prismpath.distribution import widening
    names = set(bodies) - kinds.TRUST_ARTIFACTS
    if whole:
        names |= {"agent.zones"} & set(ceiling.bodies)
    routes = kinds.registered(kind).routed_by
    if routes is not None and "policy.core" in names and routes in ceiling.bodies:
        witness = widening.gateway_policy_witness(
            ceiling.bodies["policy.core"], bodies["policy.core"], ceiling.bodies[routes], bodies.get(routes))
        if witness is not None:
            return {"artifact": "policy.core", **witness}
        names.discard("policy.core")
    for name in sorted(names):
        if name not in bodies and name != "agent.zones":
            continue
        ceiling_body = ceiling.bodies.get(name)
        proposed_body = bodies.get(name)
        if artifact_inside(name, ceiling_body, proposed_body):
            continue
        if name == "policy.core" and ceiling_body is not None and proposed_body is not None:
            witness = widening.policy_witness(ceiling_body, proposed_body)
            return {"artifact": name, **(witness or {"reason": "above_ceiling"})}
        if name == "egress.hosts" and ceiling_body is not None and proposed_body is not None:
            allowed_hosts = set(kinds.read("egress.hosts", ceiling_body))
            extra_hosts = sorted(set(kinds.read("egress.hosts", proposed_body)) - allowed_hosts)
            return {"artifact": name, WITNESS_HOST: extra_hosts[0] if extra_hosts else ""}
        if name == "agent.zones":
            missing_zones = sorted(_names(ceiling_body) - _names(proposed_body))
            return {"artifact": name, "zone": missing_zones[0] if missing_zones else ""}
        return {"artifact": name, "reason": "above_ceiling"}
    return None


def ceiling_body(tables: Iterable[bytes]) -> bytes:
    """CL1: the policy list of the tables `tables`, by their body hash."""
    body = canon.canon2_bytes({"bodies": sorted({canon.sha256_hex(bytes(one)) for one in tables}),
                               canon.ENCODING_KEY: canon.CANON2, "format": kinds.CEILING_FORMAT})
    kinds.read_ceiling_list(body)
    return body
