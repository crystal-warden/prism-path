# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The `gateway` target kind of policy distribution (spec-policy-distribution.md, section 3) and the adapter of one
gateway home, the reverse proxy of `prismpath.gateway.proxy` in front of one service. A release is its `policy.core`
and its `gateway.routes`, and any change of the route table is larger (9.4), so it needs a widening statement.

Importing this module registers the kind (`kinds.register`): its row, the readers and comparators of
`gateway.routes`, `identity.bundle` and `identity.map`, the domain it is built with (CL4, P4) and the checks of
`prismpath policy compile --target gateway` (`prismpath.gateway.target`). It registers its own reading domain, the
classes its reading gives (`gateway.target.domain`, the categories `domain_document` names), so its `policy.core` is
checked at V11 against the domain a gateway decides in, and its policy is the kernel's under that domain
(`onion.home.policy_of`).

A gateway home has the layout of an agent home. In one that follows a stream the PEP's store is `<home>/dist/`, the
home holds its instance key and no authority key, and the committed release is read from the store on every load
and checked again (`home.load_distributed` with kind `gateway`). The adapter keeps nothing of its own: activating
a release is the PEP's active record, which the gateway then finds, and deactivating it is the lapse that record
shows. The staged `gateway.routes` is read by the artifact's own V11 check (`read_routes`, through `kinds.read`),
and the adapter adds nothing to it.

A release whose policy reads `workload` carries `identity.bundle` and `identity.map`, and one whose policy does not
carries neither (ID3). The adapter holds that at commit, with every trust domain the map names held by the bundle,
and refuses anything else with `dist:incomplete`, since the envelopes of the release then disagree.

A release whose policy reads `agent` carries `identity.enrollment` and `identity.binding`, and one whose policy does
not carries neither (section 13.3). The adapter holds that at commit, with every agent the binding names enrolled and
every route class it names one of the release's route table, and refuses anything else with `dist:incomplete`.

A gateway that runs long follows the committed state through `Following`: at every decision it takes the committed
policy, the committed route table and a grant verifier over the PEP's trust store, loaded again only when a file of
the store changed or the release's earliest expiry came. So a revocation, an expiry or a new route table reaches it
at its next request, and a grant revoked by its envelope id in a `trust.revocation` reads invalid from then (GR3).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence

from prismpath.distribution import kinds
from prismpath.distribution.kinds import BAD_FORMAT, Refused
from prismpath.onion import home as onion_home
from prismpath.ports.target import CANNOT_DECIDE, LARGER, NOT_LARGER, ActionFloorForm, Adapter, TargetKind


class GatewayHomeAdapter(Adapter):
    """The adapter of one gateway home at `home`. `home` is also the directory K2 looks in for an authority key."""
    kind = "gateway"
    reset_runs_fallback = True                         # C15: the reset runs the fallback policy as well as the floor

    def __init__(self, home):
        self.home = str(home)
        self.running = None

    def check(self, artifact: str, body: bytes, staged) -> Optional[str]:
        """ID3 at commit, once, on the release's `policy.core`: the identity artifacts are there exactly when the
        policy reads `workload`, and the map names no trust domain the bundle does not hold."""
        if artifact != "policy.core":
            return None
        bodies = {name: pair[1] for name, pair in staged.items()}
        return identity_refusal(body, bodies) or agent_refusal(body, bodies)

    def readings(self) -> list:
        """The readings the gateway decided since the last call, oldest first, taken off the spool (H5)."""
        return onion_home.take_readings(self.home)

    def floor_counts(self):
        """Floor answers and overrides spooled by the gateway since the last state record."""
        return onion_home.take_floor_counts(self.home)

    def floor_unable_events(self) -> list:
        """Unable floor events spooled by the gateway since the last state record."""
        return onion_home.take_floor_unable(self.home)

    def activate(self, release) -> None:
        self.running = release.policy_sha256

    def deactivate(self, cause: str) -> None:
        self.running = None


def identity_refusal(policy_body: bytes, bodies: Mapping[str, bytes]) -> Optional[str]:
    """ID3: None when the identity artifacts of `bodies` agree with the policy, else `dist:incomplete`. The bodies
    themselves were read by their own checks (V11)."""
    from prismpath.gateway import identity
    try:
        reads = identity.FIELD in onion_home.policy_of("gateway", bytes(policy_body)).fields
    except (ValueError, onion_home.AgentError):
        return None                                    # the policy's own check refuses it
    held = [name in bodies for name in ("identity.bundle", "identity.map")]
    if held != [reads, reads]:
        return "dist:incomplete"
    if reads:
        try:
            domains = set(read_identity_bundle(bodies["identity.bundle"]))
            entries = read_identity_map(bodies["identity.map"])
        except Refused as refused:
            return refused.cause
        if any(entry.domain not in domains for entry in entries):
            return "dist:incomplete"
    return None


def agent_refusal(policy_body: bytes, bodies: Mapping[str, bytes]) -> Optional[str]:
    """Section 13.3: None when the agent artifacts of `bodies` agree with the policy, else `dist:incomplete`. Both
    are there exactly when the policy reads `agent`, every agent the binding names is enrolled, and every route class
    it names is one the release's route table gives. The bodies themselves were read by their own checks (V11)."""
    from prismpath.gateway import agents
    try:
        reads = agents.FIELD in onion_home.policy_of("gateway", bytes(policy_body)).fields
    except (ValueError, onion_home.AgentError):
        return None                                    # the policy's own check refuses it
    held = [name in bodies for name in ("identity.enrollment", "identity.binding")]
    if held != [reads, reads]:
        return "dist:incomplete"
    if reads:
        try:
            enrollment = read_agent_enrollment(bodies["identity.enrollment"])
            binding = read_agent_binding(bodies["identity.binding"])
            routes = read_routes(bodies["gateway.routes"]) if "gateway.routes" in bodies else None
        except Refused as refused:
            return refused.cause
        if not set(binding.agents) <= enrollment.names():
            return "dist:incomplete"
        if routes is None or not binding.routes() <= {name for _base, _prefix, name in routes.entries}:
            return "dist:incomplete"
    return None


def stream_of(home) -> str:
    """The stream the home's PEP follows, as its confirmed anchor names it."""
    from prismpath.distribution.trust import read_anchor
    return read_anchor((Path(home) / "dist" / "anchor.json").read_bytes()).stream


@dataclass(frozen=True)
class State:
    """What one decision of a following gateway is made under: the committed policy and route table, and the
    verifier of a grant over the trust store and stream of the PEP."""
    policy: Any
    routes: Any
    grants: Any
    bodies: Dict[str, bytes]
    identity: Any = None
    agents: Any = None


def state_of(home, policy, bodies: Dict[str, bytes], setting=None) -> State:
    """The `State` of a committed release, its route table read as V11 reads it, its grants verified under the
    trust store the PEP holds now and, when its policy reads `workload`, its workload reader over the committed
    bundle and map with the front proxy `setting` (ID3, ID4). AgentError when the table does not read, the identity
    artifacts disagree with the policy, or the policy reads `workload` and no front proxy is set."""
    from prismpath.distribution.trust import TrustStore
    from prismpath.gateway import grants
    try:
        routes = read_routes(bodies["gateway.routes"])
    except (KeyError, Refused) as error:
        raise onion_home.AgentError(f"the committed release holds no route table the gateway reads ({error})") from None
    trust = TrustStore.load(str(Path(home) / "dist" / "trust.json"))
    try:
        stream = stream_of(home)
    except (OSError, Refused) as error:
        raise onion_home.AgentError(f"the home's anchor cannot be read ({error})") from None
    verifier = grants.Verifier(None, onion_home.sha256_hex(policy.image), trust=trust, stream=stream,
                               clock=lambda: onion_home.clock())
    return State(policy, routes, verifier, dict(bodies), workload_reader(policy, bodies, setting),
                 agent_reader(policy, bodies))


def workload_reader(policy, bodies: Mapping[str, bytes], setting):
    """The `identity.Identity` a policy that reads `workload` is decided with, or None for one that does not.
    AgentError when it cannot be built (ID3, ID4)."""
    from prismpath.gateway import identity
    if identity.FIELD not in policy.fields:
        return None
    if identity_refusal(policy.image, bodies) is not None:
        raise onion_home.AgentError("the committed release's identity.bundle and identity.map do not agree with its "
                                  "policy, which reads workload (ID3)")
    if setting is None:
        raise onion_home.AgentError("the policy reads workload, and no front proxy header is set to read the client "
                                  "certificate from (--client-cert-header and --front-proxy)")
    try:
        return identity.Identity.from_bodies(bodies["identity.bundle"], bodies["identity.map"], setting,
                                             clock=lambda: onion_home.clock())
    except identity.IdentityError as error:
        raise onion_home.AgentError(f"the committed identity artifacts do not read ({error})") from None


def agent_reader(policy, bodies: Mapping[str, bytes]):
    """The `agents.Agents` a policy that reads `agent` is decided with, over the committed enrollment and binding,
    or None for one that does not. AgentError when it cannot be built, so no request is decided and no secret is
    attached (section 13.3)."""
    from prismpath.gateway import agents
    if agents.FIELD not in policy.fields:
        return None
    if agent_refusal(policy.image, bodies) is not None:
        raise onion_home.AgentError("the committed release's identity.enrollment and identity.binding do not agree "
                                  "with its policy, which reads agent")
    try:
        enrollment = read_agent_enrollment(bodies["identity.enrollment"])
        binding = read_agent_binding(bodies["identity.binding"])
        return agents.Agents.from_docs(enrollment, binding, clock=lambda: onion_home.clock())
    except (Refused, agents.AgentError) as error:
        raise onion_home.AgentError(f"the committed agent artifacts do not read ({error})") from None


class Following:
    """The committed release of a gateway home that follows a stream, for the gateway that runs long. `current()`
    answers the `State` of the next decision or raises `home.AgentError` with why the release no longer
    decides. It builds the state again only when `home.Committed` loaded the release again."""

    def __init__(self, home, setting=None):
        self.home = Path(home)
        self.setting = setting
        self.committed = onion_home.Committed(self.home, kind="gateway")
        self._loaded: Any = None
        self._state: Any = None

    def current(self) -> State:
        loaded = self.committed.current()
        if loaded is not self._loaded:
            policy, bodies = loaded
            self._state, self._loaded = state_of(self.home, policy, bodies, self.setting), loaded
        return self._state


# ------------------------------------------------------------------ the gateway's artifacts

def read_routes(body: bytes):
    """`gateway.routes`: a route table in canon/2 bytes, read by `Routes.from_doc` and spelled as
    `Routes.canonical` spells it, so one table is one body. `Refused` with `dist:bad-format` otherwise."""
    from prismpath.reading.http_request import RouteError, Routes
    doc = kinds.load_canonical(body, "gateway.routes")
    try:
        routes = Routes.from_doc(doc)
    except RouteError as error:
        raise Refused(BAD_FORMAT, f"gateway.routes is not a route table ({error})") from None
    if routes.canonical() != bytes(body):
        raise Refused(BAD_FORMAT, "gateway.routes is not the table's canonical spelling")
    return routes


def read_identity_bundle(body: bytes) -> dict:
    """`identity.bundle` (section 13.1, ID1): a canon/2 object with `domains`, `encoding` and `format`
    `prismpath.dist-identity-bundle/1`, each trust domain to the standard base64 DER of its X.509 CA certificates,
    sorted, without repeats, each a CA with keyCertSign. `Refused` with `dist:bad-format` otherwise."""
    from prismpath.gateway import identity
    doc = kinds.load_canonical(body, "identity.bundle")
    try:
        return identity.bundle_doc(doc)
    except identity.IdentityError as error:
        raise Refused(BAD_FORMAT, f"identity.bundle is not a trust bundle ({error})") from None


def read_identity_map(body: bytes) -> tuple:
    """`identity.map` (section 13.1, ID2): a canon/2 object with `encoding`, `entries` and `format`
    `prismpath.dist-identity-map/1`, its entries SPIFFE ID patterns to classes, in order. `Refused` with
    `dist:bad-format` otherwise."""
    from prismpath.gateway import identity
    doc = kinds.load_canonical(body, "identity.map")
    try:
        return identity.map_doc(doc)
    except identity.IdentityError as error:
        raise Refused(BAD_FORMAT, f"identity.map is not an identity map ({error})") from None


def read_agent_enrollment(body: bytes):
    """`identity.enrollment` (section 13.3): a canon/2 object with `agents`, `encoding`, `format`
    `prismpath.dist-agent-enrollment/1` and `revoked`, read by `agents.enrollment_doc`. `Refused` with
    `dist:bad-format` otherwise."""
    from prismpath.gateway import agents
    doc = kinds.load_canonical(body, "identity.enrollment")
    try:
        return agents.enrollment_doc(doc)
    except agents.AgentError as error:
        raise Refused(BAD_FORMAT, f"identity.enrollment is not an agent enrollment ({error})") from None


def read_agent_binding(body: bytes):
    """`identity.binding` (section 13.3): a canon/2 object with `agents`, `encoding`, `format`
    `prismpath.dist-agent-binding/1`, `roles` and `secrets`, read by `agents.binding_doc`. `Refused` with
    `dist:bad-format` otherwise."""
    from prismpath.gateway import agents
    doc = kinds.load_canonical(body, "identity.binding")
    try:
        return agents.binding_doc(doc)
    except agents.AgentError as error:
        raise Refused(BAD_FORMAT, f"identity.binding is not an agent binding ({error})") from None


def compare_enrollments(active: bytes, staged: bytes) -> str:
    """W1 for `identity.enrollment`: not larger when every staged key is an active one for the same agent with an
    `expires` no later, and every key the active one revokes the staged one revokes too. A key added, given to
    another agent, lasting longer or no longer revoked is larger, since a request would read an agent it did not."""
    try:
        old, new = read_agent_enrollment(active), read_agent_enrollment(staged)
    except Refused:
        return CANNOT_DECIDE
    held = old.by_key()
    for key, entry in new.by_key().items():
        before = held.get(key)
        if before is None or before.name != entry.name or entry.expires > before.expires:
            return LARGER
    return NOT_LARGER if old.revoked <= new.revoked else LARGER


def compare_bindings(active: bytes, staged: bytes) -> str:
    """W1 for `identity.binding`: not larger when every agent holds only roles it held, every role binds only
    (route class, secret) pairs it bound, and every secret kept goes in the header it went in. Anything else gives
    some request a secret it was not given."""
    try:
        old, new = read_agent_binding(active), read_agent_binding(staged)
    except Refused:
        return CANNOT_DECIDE
    if any(not set(roles) <= set(old.agents.get(agent, ())) for agent, roles in new.agents.items()):
        return LARGER
    if any(not set(pairs) <= set(old.roles_of.get(role, ())) for role, pairs in new.roles_of.items()):
        return LARGER
    if any(old.secrets.get(name) != header for name, header in new.secrets.items()):
        return LARGER
    return NOT_LARGER


def compare_routes(active: bytes, staged: bytes) -> str:
    """W1 for `gateway.routes`: any change is larger, because a path that loses its route reads as another class."""
    return NOT_LARGER if bytes(active) == bytes(staged) else LARGER


def compare_bundles(active: bytes, staged: bytes) -> str:
    """W1 for `identity.bundle` (ID7): not larger when the staged bundle only removes CAs or trust domains, so a
    certificate it validates the active one validates too. Anything else, a CA added or moved to another trust
    domain, is larger."""
    try:
        old, new = read_identity_bundle(active), read_identity_bundle(staged)
    except Refused:
        return CANNOT_DECIDE
    return NOT_LARGER if all(domain in old and set(cas) <= set(old[domain]) for domain, cas in new.items()) else LARGER


def compare_maps(active: bytes, staged: bytes) -> str:
    """W1 for `identity.map` (ID7): not larger only when the staged entries are the active ones with some taken out,
    in the same order, and no entry taken out overlaps an entry kept after it. Each SPIFFE ID then keeps its class
    or reads `other`. A class changed, an entry added or moved, or one taken out whose IDs a later entry would take
    is larger, since an ID would read another class."""
    try:
        old, new = read_identity_map(active), read_identity_map(staged)
    except Refused:
        return CANNOT_DECIDE
    kept, at = [], 0
    for index, entry in enumerate(old):
        if at < len(new) and new[at] == entry:
            kept.append(index)
            at += 1
    if at != len(new):
        return LARGER                                  # an entry that is not one of the active ones, in its order
    removed = [index for index in range(len(old)) if index not in set(kept)]
    if any(old[gone].overlaps(old[later]) for gone in removed for later in kept if later > gone):
        return LARGER                                  # an ID the removed entry classed would take a later class
    return NOT_LARGER


# ------------------------------------------------------------------ the kind

def check_policy_core(envelope, body: bytes, pep) -> Optional[str]:
    """V11 for a gateway's `policy.core`: the check every kind runs, in the gateway's own domain
    (`kinds.check_policy_core`), and then the fields of the gateway's reading, the seven or the seven and `workload`
    (`reading.fields_ok`), which the gateway holds when it loads a policy. A policy with any other field decides no
    request, so it is `policy:out-of-domain`, as a field outside the gateway's reading is a resource nobody accounted
    for (9.4)."""
    cause = kinds.check_policy_core(envelope, body, pep)
    if cause is not None:
        return cause
    from prismpath.reading import http_request
    from prismpath.kernel import canon2
    if not http_request.fields_ok(canon2.loads(bytes(body))["fields"]):
        return "policy:out-of-domain"
    return None


ROW = kinds.Target(needs=frozenset({"policy.core", "gateway.routes"}), decides=True,
                   when_declared=frozenset({"identity.bundle", "identity.map", "identity.enrollment",
                                            "identity.binding"}),
                   checks={"policy.core": check_policy_core})


def domain_document() -> dict:
    """CL4, P4: the domain a gateway PEP is built with, the classes its reading gives."""
    from prismpath.reading import http_request
    return {"kind": "gateway", "fields": list(http_request.FIELDS),
            "categories": {"method_class": list(http_request.METHOD_CLASSES), "body_class": list(http_request.BODY_CLASSES),
                           "content_class": list(http_request.CONTENT_CLASSES), "query": list(http_request.QUERY_CLASSES),
                           "grant": list(http_request.GRANT_STATES)}}


def reading_domain():
    """The gateway's reading domain (9.4): the classes of each category its reading gives (`gateway.target.domain`)."""
    from prismpath.gateway import target
    return target.domain()


def categories() -> frozenset:
    """CL4: the category fields of the domain a gateway PEP is built with, the fields its reading gives, with the
    `workload` and the `agent` it gives when it reads the identity kinds (ID6, section 13.3), so a ceiling can state
    them."""
    from prismpath.reading import http_request
    return frozenset(http_request.ALL_FIELDS)


def compile_checks(image: bytes, values, information_points=()) -> list:
    """`prismpath policy compile --target gateway`: the listed values of the source, then the image's own checks. A
    gateway reads no information point, so one a manifest names in `policy.points` is refused."""
    from prismpath.gateway import target
    if information_points:
        return [(None, "a gateway reads no information point, so `policy.points` does not apply to it")]
    return target.compile_checks(image, values)


# ------------------------------------------------------------------ sealed from a policy manifest

# The side files of a manifest a gateway release is made from, and the artifact each one's bytes are (SPEC.md section 10).
MANIFEST_INPUTS = {"routes": "gateway.routes", "identity_bundle": "identity.bundle", "identity_map": "identity.map"}


def derive(release) -> Dict[str, bytes]:
    """The bodies of a gateway release from a verified manifest (`policy_manifest.Release`): its `policy.core`, the
    compiled image, its `gateway.routes`, the `policy.routes` file, and its `identity.bundle` and `identity.map`, the
    two identity files. A gateway has no route table to fall back on, so a manifest that names none is refused, and the
    identity files are held to ID3 as the adapter holds them at commit: both exactly when the policy reads `workload`.
    Each side file is the artifact's body byte for byte and is read as its artifact reads it."""
    if "routes" not in release.files:
        raise Refused(BAD_FORMAT, "a gateway release needs its route table, and the manifest names no policy.routes")
    bodies = {"policy.core": bytes(release.image), "gateway.routes": bytes(release.files["routes"])}
    read_routes(bodies["gateway.routes"])
    for key, artifact in (("identity_bundle", "identity.bundle"), ("identity_map", "identity.map")):
        if key in release.files:
            bodies[artifact] = bytes(release.files[key])
    if "identity.bundle" in bodies:
        read_identity_bundle(bodies["identity.bundle"])
    if "identity.map" in bodies:
        read_identity_map(bodies["identity.map"])
    refusal = identity_refusal(bodies["policy.core"], bodies)
    if refusal is not None:
        raise Refused(refusal, "the identity files are named exactly when the policy reads workload, and the map names "
                               "only trust domains the bundle holds (ID3)")
    if agent_refusal(bodies["policy.core"], bodies) is not None:
        raise Refused("dist:incomplete", "a policy that reads agent is released with its identity.enrollment and "
                                         "identity.binding, which a manifest does not name (section 13.3)")
    return bodies


def floor_rule_problem(equal: Mapping[str, Any], _tested: Sequence[Sequence[str]]) -> Optional[str]:
    """AF9 for a `gateway` floor rule whose `path_class` is tested for equality: it tests `path_class` and
    `method_class` for equality, never `other` or `unknown`. None when it is narrow."""
    if equal["path_class"] in ("other", "unknown") or equal.get("method_class") in (None, "other", "unknown"):
        return "a gateway floor rule tests `path_class` and `method_class` for equality, never `other` or `unknown`"
    return None


FLOOR_FORM = ActionFloorForm(escalates=True, action_field="path_class", rule_problem=floor_rule_problem,
                             classified_by="gateway.routes")
KIND = TargetKind(name="gateway", row=ROW,
                  readers={"gateway.routes": read_routes, "identity.bundle": read_identity_bundle,
                           "identity.map": read_identity_map, "identity.enrollment": read_agent_enrollment,
                           "identity.binding": read_agent_binding},
                  comparators={"gateway.routes": compare_routes, "identity.bundle": compare_bundles,
                               "identity.map": compare_maps, "identity.enrollment": compare_enrollments,
                               "identity.binding": compare_bindings},
                  domain=reading_domain, domain_document=domain_document, categories=categories,
                  compile_checks=compile_checks,
                  derive=derive, manifest_inputs=MANIFEST_INPUTS, floor=FLOOR_FORM, routed_by="gateway.routes",
                  takes_grants=True)
kinds.register(KIND)
