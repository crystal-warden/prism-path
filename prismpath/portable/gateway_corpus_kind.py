# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The kind section of the gateway corpus: the gateway kind's readers, comparators, release checks and compile checks."""
from __future__ import annotations

import json
from types import SimpleNamespace
from prismpath import canon
from prismpath.gateway import agents
from prismpath.gateway import dist_kind
from prismpath.portable.gateway_corpus_common import Authority, NOW, agent_images, b64, bundle_bytes, ec_key, finding, map_bytes, key_bytes_of, routes_body, sha


def _kind_cases_part1(context):
    """Part 1 of `kind_cases`: what it builds goes on the shared context."""
    agent_part,  = context.agent_part,
    from prismpath.ports.target import CANNOT_DECIDE, LARGER, NOT_LARGER
    images = agent_images()
    routes_cases = []

    def add_routes(name: str, body: bytes):
        try:
            read = dist_kind.read_routes(body)
            expect = {"entries": [[base, prefix, cls] for base, prefix, cls in read.entries], "classes": read.classes(), "digest": read.digest()}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        routes_cases.append({"name": name, "body": body.hex(), "expect": expect})

    from prismpath.reading.http_request import Routes
    table = lambda rows: Routes.from_doc({"routes": rows}).canonical()                 # noqa: E731
    add_routes("the demo routes", routes_body())
    add_routes("no routes", table([]))
    add_routes("a root prefix", table([{"match": "/*", "class": "all"}]))
    add_routes("a root path", table([{"match": "/", "class": "root"}]))
    add_routes("a capital kept lower", canon.canon2_bytes({"routes": [{"class": "a", "match": "/Admin/*"}]}))
    add_routes("not the canonical spelling", b'{"routes":[{"class":"a","match":"/a"}]}')
    add_routes("a pretty spelling", json.dumps({"routes": [{"class": "a", "match": "/a"}]}, indent=1).encode())
    for name, rows in [("a match that is not a path", [{"match": "a", "class": "a"}]), ("a double slash", [{"match": "/a//b", "class": "a"}]),
                       ("a trailing slash", [{"match": "/a/", "class": "a"}]), ("a star in the middle", [{"match": "/a/*/b", "class": "a"}]),
                       ("a class other", [{"match": "/a", "class": "other"}]), ("a class unknown", [{"match": "/a", "class": "unknown"}]),
                       ("a class with a capital", [{"match": "/a", "class": "A"}]), ("a path with a percent", [{"match": "/a%20", "class": "a"}]),
                       ("a path with an extra member", [{"match": "/a", "class": "a", "x": 1}]), ("a path of numbers", [{"match": 1, "class": "a"}]),
                       ("a class of 33", [{"match": "/a", "class": "a" * 33}]), ("a class of 32", [{"match": "/a", "class": "a" * 32}]),
                       ("a path with a dot", [{"match": "/a.b/c-d_e~f+g=h@i:j,k", "class": "a"}]), ("a path with a bracket", [{"match": "/a[", "class": "a"}])]:
        add_routes(name, canon.canon2_bytes({"routes": rows}))
    add_routes("an extra member", canon.canon2_bytes({"routes": [], "x": 1}))
    add_routes("not an object", canon.canon2_bytes([]))

    # the comparators (W1)
    comparators = []

    def compare(kind: str, name: str, active: bytes, staged: bytes):
        function = {"routes": dist_kind.compare_routes, "bundle": dist_kind.compare_bundles, "map": dist_kind.compare_maps,
                    "enrollment": dist_kind.compare_enrollments, "binding": dist_kind.compare_bindings}[kind]
        answer = {LARGER: "larger", NOT_LARGER: "not_larger", CANNOT_DECIDE: "cannot_decide"}[function(active, staged)]
        comparators.append({"kind": kind, "name": name, "active": active.hex(), "staged": staged.hex(), "expect": answer})

    org, second, other = Authority("example.org", "one"), Authority("example.org", "two"), Authority("other.test")
    plain = Authority("other.test", "plain", uris=())
    both = bundle_bytes({"example.org": sorted([b64(org.der), b64(second.der)]), "other.test": [b64(other.der)]})
    only_org = bundle_bytes({"example.org": [b64(org.der)]})
    compare("bundle", "a CA and a trust domain dropped", both, only_org)
    compare("bundle", "the same", both, both)
    compare("bundle", "a CA added", only_org, both)
    compare("bundle", "a CA moved to another trust domain", bundle_bytes({"example.org": [b64(plain.der)], "other.test": [b64(org.der)]}),
            bundle_bytes({"example.org": [b64(plain.der), b64(org.der)] if False else [b64(plain.der)], "other.test": [b64(org.der)]}))
    compare("bundle", "a CA moved between domains", bundle_bytes({"other.test": [b64(plain.der)]}), bundle_bytes({"example.org": [b64(plain.der)]}))
    compare("bundle", "a staged bundle that does not read", both, b"{}")
    compare("bundle", "an active bundle that does not read", b"{}", both)
    rows = [{"match": "spiffe://example.org/ops/admin", "class": "admin"}, {"match": "spiffe://example.org/ops/*", "class": "ops"},
            {"match": "spiffe://example.org/billing/*", "class": "billing"}]
    full = map_bytes(rows)
    compare("map", "the first entry dropped", full, map_bytes(rows[1:]))
    compare("map", "the last entry dropped", full, map_bytes(rows[:2]))
    compare("map", "a middle entry dropped", full, map_bytes(rows[:1] + rows[2:]))
    compare("map", "moved", full, map_bytes([rows[0], rows[2], rows[1]]))
    compare("map", "an entry added", full, map_bytes(rows + [{"match": "spiffe://a.test/*", "class": "a"}]))
    compare("map", "another class", full, map_bytes([dict(rows[0], **{"class": "ops"})] + rows[1:]))
    compare("map", "the same", full, full)
    compare("map", "everything dropped but one", full, map_bytes(rows[2:]))
    compare("map", "a prefix dropped under a longer one", map_bytes([rows[0], rows[1]]), map_bytes([rows[0]]))
    compare("map", "a longer one dropped under a prefix", map_bytes([rows[1], {"match": "spiffe://example.org/ops/x", "class": "x"}]), map_bytes([rows[1]]))
    compare("map", "a staged map that does not read", full, b"{}")
    compare("routes", "the same", routes_body(), routes_body())
    compare("routes", "another table", routes_body(), table([{"match": "/a", "class": "a"}]))
    compare("routes", "bytes that are not a table", b"x", b"x")
    compare("routes", "bytes that are not a table and differ", b"x", b"y")
    enrollment_body = bytes.fromhex(agent_part["enrollment"])
    reader_key = ec_key("agent reader")
    deployer_key = ec_key("agent deployer")
    expires = NOW + 86400

    def enrollment_of(rows, revoked=()):
        return canon.canon2_bytes({"agents": sorted((e.row() for e in rows), key=lambda r: (r["name"], r["key"])), "encoding": "canon/2",
                                   "format": agents.ENROLLMENT_FORMAT, "revoked": sorted(revoked)})

    deployer = agents.Enrolled("deployer", key_bytes_of(deployer_key), expires)
    reader = agents.Enrolled("reader", key_bytes_of(reader_key), expires)
    compare("enrollment", "the same", enrollment_body, enrollment_body)
    compare("enrollment", "a key dropped", enrollment_body, enrollment_of([deployer]))
    compare("enrollment", "a key added", enrollment_of([deployer]), enrollment_body)
    context.CANNOT_DECIDE = CANNOT_DECIDE
    context.LARGER = LARGER
    context.NOT_LARGER = NOT_LARGER
    context.Routes = Routes
    context.add_routes = add_routes
    context.both = both
    context.comparators = comparators
    context.compare = compare
    context.deployer = deployer
    context.deployer_key = deployer_key
    context.enrollment_body = enrollment_body
    context.enrollment_of = enrollment_of
    context.expires = expires
    context.full = full
    context.images = images
    context.name = name
    context.only_org = only_org
    context.org = org
    context.other = other
    context.plain = plain
    context.reader = reader
    context.reader_key = reader_key
    context.routes_cases = routes_cases
    context.rows = rows
    context.second = second
    context.table = table


def _kind_cases_part2(context):
    """Part 2 of `kind_cases`: what it builds goes on the shared context."""
    agent_part, compare, deployer, enrollment_body, enrollment_of, expires, identity_part, images, name, reader, table = context.agent_part, context.compare, context.deployer, context.enrollment_body, context.enrollment_of, context.expires, context.identity_part, context.images, context.name, context.reader, context.table
    compare("enrollment", "a key that expires sooner", enrollment_body, enrollment_of([deployer, agents.Enrolled("reader", reader.key, expires - 1)]))
    compare("enrollment", "a key that expires later", enrollment_body, enrollment_of([deployer, agents.Enrolled("reader", reader.key, expires + 1)]))
    compare("enrollment", "a key given to another agent", enrollment_body, enrollment_of([deployer, agents.Enrolled("other", reader.key, expires)]))
    revoked_id = agents.key_id(key_bytes_of(ec_key("agent revoked")))
    compare("enrollment", "a revoked key dropped from the list", enrollment_of([deployer], [revoked_id]), enrollment_of([deployer]))
    compare("enrollment", "a key revoked", enrollment_of([deployer]), enrollment_of([deployer], [revoked_id]))
    compare("enrollment", "a key moved to the revoked list", enrollment_body, enrollment_of([deployer], [reader.key_id]))
    compare("enrollment", "a staged enrollment that does not read", enrollment_body, b"{}")
    binding_body = bytes.fromhex(agent_part["binding"])
    base = json.loads(binding_body)

    def binding_of(**changes):
        return canon.canon2_bytes({**base, **changes})

    compare("binding", "the same", binding_body, binding_body)
    compare("binding", "an agent with fewer roles", binding_body, binding_of(agents={"deployer": ["viewer"], "reader": ["viewer"]}))
    compare("binding", "an agent given a role", binding_of(agents={"deployer": ["viewer"], "reader": ["viewer"]}), binding_body)
    compare("binding", "an agent dropped", binding_body, binding_of(agents={"reader": ["viewer"]}))
    compare("binding", "an agent added", binding_of(agents={"reader": ["viewer"]}), binding_body)
    compare("binding", "a role with a pair dropped", binding_body, binding_of(roles={**base["roles"], "deploy": base["roles"]["deploy"][:1]}))
    compare("binding", "a role with a pair added", binding_of(roles={**base["roles"], "deploy": base["roles"]["deploy"][:1]}), binding_body)
    compare("binding", "a secret moved to another header", binding_body, binding_of(secrets={**base["secrets"], "admin_token": "x-other"}))
    compare("binding", "a secret dropped", binding_of(agents={}, roles={}), binding_of(agents={}, roles={}, secrets={}))
    compare("binding", "a staged binding that does not read", binding_body, b"{}")

    # what a release carries (ID3, section 13.3)
    refusals = []
    bodies_of = {"bundle": bytes.fromhex(identity_part["bundles"][0]["body"]), "map": bytes.fromhex(identity_part["maps"][0]["body"])}
    org_only_map = map_bytes([{"match": "spiffe://example.org/ops/*", "class": "ops"}])
    stranger_map = map_bytes([{"match": "spiffe://stranger.test/*", "class": "ops"}])
    route_body = routes_body()
    admin_binding = binding_body
    for policy_name in ("demo", "workload", "agent", "both", "extra", "missing"):
        for held_name, held in [
                ("nothing", {}), ("bundle and map", {"identity.bundle": bodies_of["bundle"], "identity.map": org_only_map}),
                ("map only", {"identity.map": org_only_map}), ("bundle only", {"identity.bundle": bodies_of["bundle"]}),
                ("a map naming a domain the bundle lacks", {"identity.bundle": bodies_of["bundle"], "identity.map": stranger_map}),
                ("an unreadable bundle", {"identity.bundle": b"{}", "identity.map": org_only_map}),
                ("an unreadable map", {"identity.bundle": bodies_of["bundle"], "identity.map": b"{}"}),
                ("enrollment and binding", {"identity.enrollment": enrollment_body, "identity.binding": admin_binding, "gateway.routes": route_body}),
                ("enrollment and binding without routes", {"identity.enrollment": enrollment_body, "identity.binding": admin_binding}),
                ("enrollment only", {"identity.enrollment": enrollment_body, "gateway.routes": route_body}),
                ("binding only", {"identity.binding": admin_binding, "gateway.routes": route_body}),
                ("a binding of a route the table lacks", {"identity.enrollment": enrollment_body, "identity.binding": admin_binding,
                                                           "gateway.routes": table([{"match": "/api/*", "class": "orders"}])}),
                ("a binding of an agent not enrolled", {"identity.enrollment": enrollment_of([deployer]), "identity.binding": admin_binding,
                                                         "gateway.routes": route_body}),
                ("an unreadable enrollment", {"identity.enrollment": b"{}", "identity.binding": admin_binding, "gateway.routes": route_body}),
                ("all four", {"identity.bundle": bodies_of["bundle"], "identity.map": org_only_map, "identity.enrollment": enrollment_body,
                              "identity.binding": admin_binding, "gateway.routes": route_body})]:
            held = dict(held)
            held.setdefault("gateway.routes", route_body)
            refusals.append({"policy": policy_name, "held": held_name, "image": images[policy_name].hex(),
                             "bodies": {name: body.hex() for name, body in sorted(held.items())},
                             "identity": dist_kind.identity_refusal(images[policy_name], held),
                             "agent": dist_kind.agent_refusal(images[policy_name], held)})

    # V11 of a gateway's policy.core
    policy_core = []
    pep = SimpleNamespace(kind="gateway", install=None)
    for name, image in sorted(images.items()):
        for label, claimed in [("its own hash", sha(image)), ("another hash", "ab" * 32)]:
            envelope = SimpleNamespace(policy_sha256=claimed, artifact="policy.core")
            policy_core.append({"name": f"{name} with {label}", "image": image.hex(), "policy_sha256": claimed,
                                "expect": dist_kind.check_policy_core(envelope, image, pep)})
    broken = [("not canon", b"{}"), ("not an image", canon.canon2_bytes({"a": 1})), ("empty", b""),
              ("an unknown target", canon.canon2_bytes({"fields": {"method_class": "category", "path_class": "category", "body_class": "category",
                                                                 "content_class": "category", "query": "category", "grant": "category",
                                                                 "http_reading_version": "int min=1 max=1"},
                                                       "format": "prismpath.core/1", "rules": [{"target": "nonsense", "when": ["cmp", "grant", "==", ["str", "none"]]}]})),
              ("a value outside the domain", canon.canon2_bytes({"fields": {"method_class": "category", "path_class": "category", "body_class": "category",
                                                                          "content_class": "category", "query": "category", "grant": "category",
                                                                          "http_reading_version": "int min=1 max=1"},
                                                                "format": "prismpath.core/1",
                                                                "rules": [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "fetch"]]}]})),
              ("a trailing line feed", images["demo"] + b"\n")]
    for name, image in broken:
        envelope = SimpleNamespace(policy_sha256=sha(image), artifact="policy.core")
        policy_core.append({"name": name, "image": image.hex(), "policy_sha256": sha(image),
                            "expect": dist_kind.check_policy_core(envelope, image, pep)})

    # derive: the bodies of a release from a manifest's files
    derives = []
    context.admin_binding = admin_binding
    context.base = base
    context.binding_body = binding_body
    context.binding_of = binding_of
    context.bodies_of = bodies_of
    context.broken = broken
    context.claimed = claimed
    context.derives = derives
    context.envelope = envelope
    context.held = held
    context.held_name = held_name
    context.image = image
    context.label = label
    context.name = name
    context.org_only_map = org_only_map
    context.pep = pep
    context.policy_core = policy_core
    context.policy_name = policy_name
    context.refusals = refusals
    context.revoked_id = revoked_id
    context.route_body = route_body
    context.stranger_map = stranger_map


def kind_cases(identity_part: dict, agent_part: dict) -> dict:
    context = SimpleNamespace(identity_part=identity_part, agent_part=agent_part)
    _kind_cases_part1(context)
    _kind_cases_part2(context)
    bodies_of, comparators, derives, image, images, name, org_only_map, policy_core, refusals, route_body, routes_cases, stranger_map = context.bodies_of, context.comparators, context.derives, context.image, context.images, context.name, context.org_only_map, context.policy_core, context.refusals, context.route_body, context.routes_cases, context.stranger_map

    def add_derive(name: str, policy: str, files: dict):
        release = SimpleNamespace(image=images[policy], files=files)
        try:
            bodies = dist_kind.derive(release)
            expect = {"bodies": {key: value.hex() for key, value in sorted(bodies.items())}}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        derives.append({"name": name, "image": images[policy].hex(), "files": {key: value.hex() for key, value in sorted(files.items())},
                        "expect": expect})

    add_derive("routes only", "demo", {"routes": route_body})
    add_derive("no routes", "demo", {})
    add_derive("bad routes", "demo", {"routes": b"{}"})
    add_derive("identity files and a policy that reads workload", "workload", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": org_only_map})
    add_derive("identity files and a policy that does not", "demo", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": org_only_map})
    add_derive("a policy that reads workload and no identity files", "workload", {"routes": route_body})
    add_derive("a bad bundle", "workload", {"routes": route_body, "identity_bundle": b"{}", "identity_map": org_only_map})
    add_derive("a bad map", "workload", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": b"{}"})
    add_derive("a map naming a domain the bundle lacks", "workload", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": stranger_map})
    add_derive("a policy that reads agent", "agent", {"routes": route_body})
    add_derive("a policy that reads both", "both", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": org_only_map})

    # the checks `policy compile --target gateway` makes
    compile_checks = []

    def add_compile(name: str, image: bytes, values=None, information_points=()):
        compile_checks.append({"name": name, "image": image.hex(), "values": values or {}, "information_points": list(information_points),
                               "expect": finding(dist_kind.compile_checks(image, values or {}, information_points))})

    for name, image in sorted(images.items()):
        add_compile(f"the {name} policy", image)
    add_compile("an information point named", images["demo"], information_points=["zone"])
    classes_ = {"method_class": list(("read", "write", "delete", "other", "unknown")), "body_class": ["none", "small", "large", "oversize", "unknown"]}
    add_compile("the listed values the reading gives", images["demo"], classes_)
    add_compile("a listed value that differs", images["demo"], {"method_class": ["read", "write"], "grant": ["none", "valid", "invalid", "expired"]})
    add_compile("a listed value out of order", images["demo"], {"query": ["present", "none", "unknown"]})
    add_compile("a list for a field with no classes", images["demo"], {"path_class": ["a"]})
    base_fields = {"method_class": "category", "path_class": "category", "body_class": "category", "content_class": "category",
                   "query": "category", "grant": "category", "http_reading_version": "int min=1 max=1"}

    def image_of(fields: dict, rules: list) -> bytes:
        return canon.canon2_bytes({"fields": fields, "format": "prismpath.core/1", "rules": rules})

    tests = [("a field the reading has not", {**base_fields, "colour": "category"}, [{"target": "allow", "when": ["cmp", "grant", "==", ["str", "valid"]]}]),
             ("a field declared as a bool", {**base_fields, "grant": "bool"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a field missing", {k: v for k, v in base_fields.items() if k != "grant"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a version the reading does not carry", {**base_fields, "http_reading_version": "int min=2 max=3"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a version with no bounds", {**base_fields, "http_reading_version": "int"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a version with bounds that are not numbers", {**base_fields, "http_reading_version": "int min=a max=b"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a version declared as a category", {**base_fields, "http_reading_version": "category"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a value outside the domain", base_fields, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "fetch"]]},
                                                          {"target": "allow", "when": ["cmp", "query", "==", ["str", "present"]]},
                                                          {"target": "allow", "when": ["in", "grant", [["str", "none"], ["str", "maybe"]]]}]),
             ("a rule with a target the gateway does not act on", base_fields, [{"target": "route_x", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("an escalation", base_fields, [{"target": "escalate_175", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a refusal", base_fields, [{"target": "refuse_131", "when": ["cmp", "method_class", "==", ["str", "read"]]}])]
    for name, fields, rules in tests:
        try:
            image = image_of(fields, rules)
            add_compile(name, image)
        except Exception as error:             # noqa: BLE001 - an image the writer will not write is no case
            print("skipped", name, error)
    return {"routes": routes_cases, "comparators": comparators, "refusals": refusals, "policy_core": policy_core, "derive": derives,
            "compile": compile_checks}
