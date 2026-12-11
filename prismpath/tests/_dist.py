# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What the policy distribution tests share: the corpus generator's fixed keys and image, an enforcement point
over a temporary state directory for any built kind, a signer that seals releases for it, and the hold cases
(106, 107, 110 and 112), run alike on every kind whose row allows HOLD."""
from __future__ import annotations

import importlib.util
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution import trust as trust_module
from prismpath.distribution.adapters import Adapter
from prismpath.distribution.adapters.host import HostAdapter
from prismpath.distribution import state_record
from prismpath.distribution.pep import Pep, PepRefused
from prismpath.hotswap.policy_host import PolicyHost
from prismpath.ledgers.root_statement import InstanceKey

REPO = Path(__file__).resolve().parent.parent


def generator():
    spec = importlib.util.spec_from_file_location("gen_distribution_corpus",
                                                  REPO / "portable" / "gen_distribution_corpus.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = generator()
STREAM = GEN.STREAM
NOT_BEFORE, EXPIRES, NOW = GEN.NOT_BEFORE, GEN.EXPIRES, GEN.NOW


def instance_key(name: str = "I") -> InstanceKey:
    private = GEN.test_key(name)
    return InstanceKey(private, GEN.public_raw(private))


@dataclass
class Clock:
    now: int = NOW

    def __call__(self) -> int:
        return self.now


def seal(artifact: str, body: bytes, *, seq: int = 1, signer: str = "A", release: Optional[str] = None,
         policy_sha256: Optional[str] = None, not_before: int = NOT_BEFORE, expires: int = EXPIRES,
         meta: Optional[dict] = None, stream: str = STREAM, targets=("host",), replaces: str = "",
         widens: bool = False) -> bytes:
    """A sealed envelope for `body`, by default a `policy.ppt` release of one artifact."""
    if meta is None:
        meta = GEN.image_meta(body) if artifact == "policy.ppt" else {}
    trust_kind = artifact in ("trust.revocation", "trust.rotation", "trust.controller")
    envelope_bytes = env.build(
        artifact, body, stream=stream, seq=seq, targets=targets, not_before=not_before,
        expires=0 if artifact.startswith("trust.") else expires, meta=meta,
        replaces=replaces, widens=widens,
        policy_sha256=env.ZERO_HASH if trust_kind else (policy_sha256 or canon.sha256_hex(body)),
        release=env.ZERO_HASH if trust_kind else (release or env.release_id([(artifact, canon.sha256_hex(body))])))
    return env.seal(envelope_bytes, [GEN.test_key(signer)])


def revocation(*, envelopes=(), keys=(), policies=(), floors=None) -> bytes:
    """The canon/2 body of a revocation list (section 10)."""
    return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-revocation/1",
                               "envelopes": sorted(envelopes), "keys": sorted(keys), "policies": sorted(policies),
                               "floors": dict(floors or {})})


def widening(froms=()) -> bytes:
    """The canon/2 body of a widening statement (W4) that may replace the policy hashes `froms`, any when empty."""
    return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1",
                               "from": sorted(froms)})


def change(source: str) -> bytes:
    """A change statement (W10) from the policy hash `source`, resting on the table comparator."""
    return canon.canon2_bytes({"basis": "prismpath.table-compare/1", canon.ENCODING_KEY: canon.CANON2,
                               "format": "prismpath.dist-change/1", "from": source})


def rotation(add: str, retire: str = "", threshold: Optional[int] = None) -> bytes:
    """The canon/2 body of a rotation (section 11) adding the test key `add` and retiring the test key `retire`, and
    setting the authority threshold when `threshold` is given (O5)."""
    doc = {canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-rotation/1",
           "add": GEN.public_raw(GEN.test_key(add)).hex(), "retire": key_id(retire) if retire else ""}
    if threshold is not None:
        doc["threshold"] = threshold
    return canon.canon2_bytes(doc)


def controller_key(key: str) -> bytes:
    """The canon/2 body of a controller key statement (K7) naming the test key `key`."""
    return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-controller/1",
                               "key": GEN.public_raw(GEN.test_key(key)).hex()})


def trust_statement(artifact: str, body: bytes, *, seq: int, signers=("A",), targets=("host",)) -> bytes:
    """A sealed trust statement on `@trust`, signed by every test key in `signers` (O2 asks for two)."""
    envelope_bytes = env.build(artifact, body, stream=env.TRUST_STREAM, seq=seq, targets=targets, not_before=NOT_BEFORE,
                               expires=0, policy_sha256=env.ZERO_HASH, release=env.ZERO_HASH)
    return env.seal(envelope_bytes, [GEN.test_key(name) for name in signers])


def key_id(name: str) -> str:
    return env.key_id(GEN.public_raw(GEN.test_key(name)))


def public(name: str) -> bytes:
    return GEN.public_raw(GEN.test_key(name))


def image(threshold: int = 5) -> bytes:
    from prismpath.kernel import ppt_compile
    return ppt_compile.compile_predicate(f"when x >= {threshold}").serialize()


BOUND_KEYS = ("BK",)                               # IS3: the install key of an enforcement point provisioned with its bounds
_BOUND_TABLES: list = []


def bound_tables() -> list:
    """IS3, CL1: the tables the ceiling of a bounded `host` or `mesh` point lists, every `image(n)` a test stages."""
    if not _BOUND_TABLES:
        _BOUND_TABLES.extend([image(n) for n in range(0, 21)] + [image(n) for n in (25, 50, 99, 100)])
    return list(_BOUND_TABLES)


@dataclass
class EnforcementPoint:
    """A provisioned PEP of `kind` over `state_dir`, with its adapter, its clock and its instance key. A
    release is one `artifact`."""
    state_dir: Path
    clock: Clock = field(default_factory=Clock)
    key: InstanceKey = field(default_factory=instance_key)
    authorities: List[str] = field(default_factory=lambda: ["A"])
    authority_threshold: int = 1                   # S4: how many authorities must sign
    expiry_response: str = "refuse"
    kind: str = "host"
    artifact: str = "policy.ppt"
    controller: Optional[str] = None               # the test key named as the controller key, for a /2 anchor
    fresh: int = 0                                 # H16
    has_clock: bool = True
    stream: str = STREAM
    install_keys: Sequence[str] = ()               # section 21: the test keys of the anchor's install part
    install_threshold: int = 1
    operators: Sequence[str] = ()
    install_seq: int = 0
    install_copy: Optional[Path] = None            # IS10: the second medium of the install record
    store: Optional[object] = None                 # the state store every `open` hands the PEP, None for a directory
    bounds: bool = True                            # IS3: provisioned with the bounds a release needs, when no
                                                   # install keys are named

    def __post_init__(self):
        # IS3: a PEP takes no release until it holds an action floor and a ceiling, so an enforcement point that names no install
        # keys is provisioned with BOUND_KEYS and the bounds of `bound_sets`
        self.bounded = self.bounds and not self.install_keys
        if self.bounded:
            self.install_keys = BOUND_KEYS
        self.pep = self.open()

    def bound_sets(self) -> list:
        """IS3: the (sealed, body) pairs that give the enforcement point a ceiling, and an action floor where it takes one, as
        provisioning brings them. A table kind's ceiling lists every table of BOUND_TABLES."""
        from prismpath.distribution import install
        pairs = self.install_set(install.CEILING, {"policy.list": install.ceiling_body(bound_tables())}, 1)
        if install.takes_floor(self.kind, getattr(self.adapter(), "floor_layout", None)):
            raise NotImplementedError(f"a {self.kind} point names the action floor it is provisioned with")
        return pairs

    def handed(self, controller) -> Optional[list]:
        """IS8, P2 step 5: hand `controller` the bounds the enforcement point was provisioned with and give the envelope ids its PEP
        printed beside the anchor, which `Controller.enroll` takes as `install_envelopes`. None for an enforcement point provisioned
        with no bounds."""
        if not self.bounded:
            return None
        from prismpath.distribution.kinds import Refused
        pairs = self.bound_sets()
        for sealed, body in pairs:
            try:
                controller.put(sealed, body)
            except Refused as refused:
                if refused.cause != "dist:seq-replay":
                    raise                              # a statement another enforcement point of the stream handed already
        return [env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in pairs]

    def anchor(self, **changes) -> bytes:
        """The anchor of the enforcement point, `/2` with an install part when it names install keys. `changes` overrides the
        install part's members (`keys`, `threshold`, `operators`, `seq`, `domain`) by test key name."""
        from prismpath.distribution import install
        controller_name = self.controller or ("C" if self.install_keys else None)
        controller = GEN.public_raw(GEN.test_key(controller_name)) if controller_name else None
        part = None
        keys = changes.pop("keys", self.install_keys)
        if keys:
            part = install.anchor_part([public(name) for name in keys],
                                       threshold=changes.pop("threshold", self.install_threshold),
                                       operators=[public(name) for name in changes.pop("operators", self.operators)],
                                       seq=changes.pop("seq", self.install_seq),
                                       domain=changes.pop("domain", None) or install.domain_sha256(self.adapter()))
        return trust_module.anchor_bytes([public(name) for name in changes.pop("authorities", self.authorities)],
                                         target=self.kind, stream=self.stream, controller=controller,
                                         fresh=self.fresh, install=part, threshold=self.authority_threshold)

    def install_set(self, install_kind: str, bodies: dict, seq: int = 1, *, signers=None, metas=None,
                    **seal_args) -> list:
        """The (sealed, body) pairs of an install set of `install_kind` for this enforcement point, signed by `signers` (test key
        names, by default the first `install_threshold` install keys). A `policy.ppt` gets the image's `meta`."""
        from prismpath.distribution import floor as floors
        from prismpath.distribution import install, kinds
        names = signers if signers is not None else self.install_keys[:self.install_threshold]
        metas = dict(metas or {})
        if "policy.ppt" in bodies and "policy.ppt" not in metas:
            metas["policy.ppt"] = GEN.image_meta(bodies["policy.ppt"])
        if (install_kind == install.FLOOR and "purpose" not in seal_args
                and not any("purpose" in value for value in metas.values())):
            try:
                seal_args["purpose"] = floors.default_purposes(self.kind, bodies, "safe")
            except kinds.Refused:
                pass
        # the bounds an enforcement point is provisioned with are valid at its clock, also a clock set before NOT_BEFORE
        seal_args.setdefault("not_before", min(NOT_BEFORE, self.clock()) if getattr(self, "bounding", False) else NOT_BEFORE)
        return install.seal_set(install_kind, bodies, stream=self.stream, seq=seq, target=self.kind,
                                signers=[GEN.test_key(name) for name in names], metas=metas, **seal_args)

    def send(self, pairs, pep: Optional[Pep] = None) -> list:
        """Stage each (sealed, body) on the PEP and answer the state records, read."""
        pep = pep or self.pep
        return [state_record.read(pep.stage(sealed, body), self.key.public_raw) for sealed, body in pairs]

    def install_trust(self, seq: int, keys, *, threshold: int, operators=(), signers=None, widens=None):
        """A sealed `install.trust` with `keys` and `operators` (test key names), signed by `signers`, by default every
        current install key and every key it adds. Returns (sealed, body)."""
        from prismpath.distribution import install
        body = install.trust_body([public(name) for name in keys], threshold=threshold,
                                  operators=[public(name) for name in operators])
        if signers is None:
            signers = list(dict.fromkeys(list(self.install_keys) + list(keys) + list(operators)))
        record = self.pep.installed.record
        if widens is None:
            widens = install.trust_widens(record, body)
        envelope_bytes = env.build("install.trust", body, stream=self.stream, seq=seq, targets=(self.kind,),
                                   not_before=NOT_BEFORE, expires=0, policy_sha256=env.ZERO_HASH,
                                   release=env.ZERO_HASH, widens=widens)
        return env.seal(envelope_bytes, [GEN.test_key(name) for name in signers]), body

    def adapter(self):
        raise NotImplementedError("a Point names its adapter")

    def open(self, provision: bool = True) -> Pep:
        """A fresh PEP over the state directory, as after a restart, provisioned on first open."""
        pep = Pep(str(self.state_dir), self.adapter(), self.key, self.clock, expiry_response=self.expiry_response,
                  has_clock=self.has_clock, install_copy=str(self.install_copy) if self.install_copy else None,
                  store=self.store)
        if provision and not pep.provisioned:
            self.bounding = True
            try:
                brought = self.bound_sets() if self.bounded else ()
            finally:
                self.bounding = False
            pep.confirm(pep.provision(self.anchor(), brought))
        return pep

    def policy_of(self, body: bytes) -> str:
        """The policy hash a release of `body` names: the body's own unless the kind says otherwise."""
        return canon.sha256_hex(body)

    def seal(self, body: bytes, seq: int = 1, **seal_args) -> bytes:
        """A release of `body` that replaces the active one (W2): its `replaces` is the active policy hash."""
        seal_args.setdefault("policy_sha256", self.policy_of(body))
        active = getattr(self, "pep", None) and self.pep.active
        seal_args.setdefault("replaces", active.policy_sha256 if active else "")
        return seal(self.artifact, body, seq=seq, targets=(self.kind,), **seal_args)

    def widen(self, body: bytes, seq: int = 1, froms=(), *, pep: Optional[Pep] = None, **seal_args) -> bytes:
        """Stage the owner's widening statement (W4) for the release `seal(body, seq)` would make. It shares the
        release's stream, seq, policy hash, release id, `replaces` and `widens` (E7)."""
        pep = pep or self.pep
        policy = seal_args.get("policy_sha256") or self.policy_of(body)
        release = seal_args.get("release") or env.release_id([(self.artifact, canon.sha256_hex(body))])
        replaces = seal_args.get("replaces", pep.active.policy_sha256 if pep.active else "")
        statement = widening(froms)
        sealed = seal("trust.widening", statement, seq=seq, release=release, policy_sha256=policy,
                      targets=(self.kind,), signer=seal_args.get("signer", "A"), replaces=replaces,
                      widens=seal_args.get("widens", False), not_before=seal_args.get("not_before", NOT_BEFORE))
        return pep.stage(sealed, statement)

    def stage(self, body: bytes, seq: int = 1, *, pep: Optional[Pep] = None, **seal_args) -> bytes:
        """Stage a release of `body` that replaces the active one. A first install is larger than no policy, and
        on a kind that cannot decide another table than the active one is larger (W2), so the owner's widening
        statement covering any PEP is staged before it (W3) unless the caller says how it widens. A renewal of
        the active table goes in on its signature. Returns the release's stage-ack."""
        pep = pep or self.pep
        active = pep.active
        changed = (active is None or not pep.target.decides
                   and active.bodies.get(self.artifact, b"") != bytes(body))
        if changed and "widens" not in seal_args:
            seal_args["widens"] = True                   # it allows more than what it replaces (W1, W2, W6)
            self.widen(body, seq, pep=pep, **seal_args)
        seal_args.setdefault("replaces", pep.active.policy_sha256 if pep.active else "")
        return pep.stage(self.seal(body, seq=seq, **seal_args), body)

    def commit(self, body: bytes, seq: int = 1, **seal_args) -> bytes:
        """Stage and commit a release of `body` (`stage`)."""
        self.stage(body, seq, **seal_args)
        return self.pep.commit(STREAM, seq, seal_args.get("policy_sha256") or self.policy_of(body))

    def rotate(self, seq: int, add: str, retire: str = "", signers=None, threshold: Optional[int] = None) -> bytes:
        """Stage a rotation adding `add` and retiring `retire`, signed by the old key and the new one by default."""
        body = rotation(add, retire, threshold)
        sealed = trust_statement("trust.rotation", body, seq=seq, signers=signers or (self.authorities[0], add),
                                 targets=(self.kind,))
        return self.pep.stage(sealed, body)

    def revoke(self, seq: int, signer: str = "A", **lists) -> bytes:
        """Stage the revocation list `lists` at trust sequence `seq`, which applies it (B2)."""
        body = revocation(**lists)
        return self.pep.stage(seal("trust.revocation", body, seq=seq, stream="@trust", signer=signer,
                                   targets=(self.kind,)), body)


@dataclass
class HostPep(EnforcementPoint):
    """A host PEP with its PolicyHost."""

    def host(self) -> PolicyHost:
        return PolicyHost(str(self.state_dir), [], dict(GEN.QUALIFICATION), instance_key=self.key)

    def adapter(self):
        return HostAdapter(self.host())


@dataclass
class MeshPep(EnforcementPoint):
    """A modelled mesh node."""
    kind: str = "mesh"

    def adapter(self):
        from prismpath.distribution.adapters.mesh import MeshAdapter
        return MeshAdapter()


def release_with_statement(enforcement_point: "Point", body: bytes, seq: int, *, widen: bool, replaces: str,
                           froms=None, **seal_args) -> List[tuple]:
    """The (sealed, body) pairs a controller stores for one release of `body` on `enforcement_point`'s kind. With `widen`
    the release says it widens and its widening statement, from `replaces` (any policy when it replaces
    nothing) unless `froms` is given, comes first (W3, W7). Every envelope shares `replaces` and `widens` (E7)."""
    seal_args.setdefault("widens", widen)
    release = seal_args.get("release") or env.release_id([(enforcement_point.artifact, canon.sha256_hex(body))])
    policy = seal_args.get("policy_sha256") or enforcement_point.policy_of(body)
    pairs = []
    if widen:
        statement = widening(([replaces] if replaces else []) if froms is None else froms)
        pairs.append((seal("trust.widening", statement, seq=seq, release=release, policy_sha256=policy,
                           targets=(enforcement_point.kind,), replaces=replaces, widens=seal_args["widens"],
                           signer=seal_args.get("signer", "A")), statement))
    pairs.append((enforcement_point.seal(body, seq=seq, replaces=replaces, **seal_args), body))
    return pairs


def change_of(enforcement_point: "Point", body: bytes, seq: int, *, replaces: str, signer: str = "A", widens: bool = False,
              not_before: int = NOT_BEFORE) -> tuple:
    """The (sealed, body) of the change statement (W10, W11) for the release of `body` at `seq` on `enforcement_point`'s kind,
    from `replaces`. It shares the release's stream, seq, policy hash, release id, `replaces` and `widens` (E7)."""
    statement = change(replaces)
    release = env.release_id([(enforcement_point.artifact, canon.sha256_hex(body))])
    return seal("trust.change", statement, seq=seq, release=release, policy_sha256=enforcement_point.policy_of(body),
                targets=(enforcement_point.kind,), replaces=replaces, widens=widens, signer=signer,
                not_before=not_before), statement


HOSTS = canon.canon2_bytes(["api.example.com"])
BOUND_HOSTS = sorted(f"{name}.example.com" for name in ("api", "b", "bounds", "docs", "floor", "other", "x"))
FLOOR_FIELDS = ("tool", "path_scope", "command_class", "path_control", "zone_reach", "zone_name")


def fields_of(policy: bytes) -> dict:
    """The field definitions of the core policy `policy`, to build bounds that declare the same fields (9.4, CL1)."""
    from prismpath.kernel import canon2
    return dict(canon2.loads(bytes(policy))["fields"])


def core_over(fields: dict, *rules: dict) -> bytes:
    """A core policy over the field definitions `fields` with the rules `rules`, each a canon/2 rule object."""
    from prismpath.kernel import canon2
    return canon2.dumps({"fields": dict(fields), "format": "prismpath.core/1", "rules": list(rules)})


def allow_all(fields: dict) -> dict:
    """A rule that allows every reading, as the test of one category field for a value or any other."""
    name = next(one for one, definition in sorted(fields.items()) if definition == "category")
    return {"target": "allow", "when": ["or", ["cmp", name, "==", ["str", "none"]], ["cmp", name, "!=", ["str", "none"]]]}


def equal(**tests) -> dict:
    """A rule that allows the reading whose fields equal `tests`, each an equality test as a conjunct (AF9)."""
    conjuncts = [["cmp", name, "==", ["str", value]] for name, value in sorted(tests.items())]
    return {"target": "allow", "when": ["and", *conjuncts] if len(conjuncts) > 1 else conjuncts[0]}


def agent_core(*rules, fields=FLOOR_FIELDS) -> bytes:
    """A core policy of `rules` over the agent fields `fields`."""
    from prismpath.kernel.policy_source import compile_source
    kinds_of = {"path_control": "bool"}
    head = "".join(f"field.{name}: {kinds_of.get(name, 'category')}\n" for name in fields)
    return compile_source("---\nname: bounds\nstart: core_decision\n" + head + "---\n## core_decision\n"
                          + "".join(rule + "\n" for rule in rules))


def agent_bounds(bound_fields=FLOOR_FIELDS) -> tuple:
    """IS3: the bodies of an agent ceiling over `bound_fields` (names, or a policy's definitions from `fields_of`) that
    allows any reading and every host of BOUND_HOSTS, and of an action floor that allows only a listing outside the
    workspace, so the floor answers no request a test makes. (ceiling, floor)."""
    if isinstance(bound_fields, dict):                 # the definitions of the fields, as a policy holds them
        fields = dict(bound_fields)
        wide, narrow = core_over(fields, allow_all(fields)), core_over(fields, equal(tool="list_dir", path_scope="outside"))
    else:
        fields = tuple(bound_fields)
        wide = agent_core('-> allow: when tool != "unknown" or tool == "unknown"', fields=fields)
        narrow = agent_core('-> allow: when tool == "list_dir" and path_scope == "outside"', fields=fields)
    return ({"policy.core": wide, "egress.hosts": canon.canon2_bytes(BOUND_HOSTS)},
            {"policy.core": narrow, "egress.hosts": canon.canon2_bytes(["bounds.example.com"])})


class ModelAgent(Adapter):
    """A model of an agent home that holds the committed release in memory, as the mesh model holds its table.
    The agent home itself is PR 9's."""
    kind = "agent"
    reset_runs_fallback = True                         # C15: as the real agent adapter

    def __init__(self):
        self.running = None

    def activate(self, release) -> None:
        self.running = release

    def deactivate(self, cause: str) -> None:
        self.running = None


@dataclass
class AgentPep(EnforcementPoint):
    """A PEP of the `agent` row over `ModelAgent`. A release is its `policy.core` and its `egress.hosts`,
    `hosts` unless a call names others."""
    kind: str = "agent"
    artifact: str = "policy.core"
    hosts: bytes = HOSTS
    bound_fields: object = FLOOR_FIELDS            # IS3, 9.4: the fields of its bounds, which every release declares,
                                                   # as names or as a policy's definitions (`fields_of`)

    def adapter(self):
        return ModelAgent()

    def bound_sets(self) -> list:
        """IS3: a ceiling over `bound_fields` that allows any reading and every host of BOUND_HOSTS, and an action
        floor that allows only a listing outside the workspace, so the floor answers no request a test makes. A policy
        whose fields are not the ceiling's is larger (9.4, CL1), so every release of the enforcement point declares them."""
        from prismpath.distribution import install
        ceiling, floor = agent_bounds(self.bound_fields)
        return (self.install_set(install.CEILING, ceiling, 1)
                + self.install_set(install.FLOOR, floor, 1, widens=True))

    def release_of(self, body: bytes, hosts: Optional[bytes] = None) -> str:
        return env.release_id([("egress.hosts", canon.sha256_hex(hosts or self.hosts)),
                               ("policy.core", canon.sha256_hex(body))])

    def seal(self, body: bytes, seq: int = 1, hosts: Optional[bytes] = None, **seal_args) -> bytes:
        seal_args.setdefault("release", self.release_of(body, hosts))
        return super().seal(body, seq, **seal_args)

    def seal_hosts(self, body: bytes, seq: int = 1, hosts: Optional[bytes] = None, **seal_args) -> bytes:
        """The `egress.hosts` envelope of the release of `body` at `seq`."""
        hosts = hosts or self.hosts
        seal_args.setdefault("release", self.release_of(body, hosts))
        seal_args.setdefault("policy_sha256", self.policy_of(body))
        active = self.pep.active
        seal_args.setdefault("replaces", active.policy_sha256 if active else "")
        return seal("egress.hosts", hosts, seq=seq, targets=(self.kind,), **seal_args)

    def widen(self, body: bytes, seq: int = 1, froms=(), *, pep: Optional[Pep] = None, hosts: Optional[bytes] = None,
              **seal_args) -> bytes:
        seal_args.setdefault("release", self.release_of(body, hosts))
        return super().widen(body, seq, froms, pep=pep, **seal_args)

    def stage(self, body: bytes, seq: int = 1, *, pep: Optional[Pep] = None, hosts: Optional[bytes] = None,
              **seal_args) -> bytes:
        """Stage both envelopes of the release, the statement first on a first install. Returns the first
        refusal among the acks, or the last ack."""
        pep = pep or self.pep
        seal_args.setdefault("release", self.release_of(body, hosts))
        if pep.active is None and "widens" not in seal_args:
            seal_args["widens"] = True                   # a first install allows more than no policy
            self.widen(body, seq, pep=pep, hosts=hosts, **seal_args)
        seal_args.setdefault("replaces", pep.active.policy_sha256 if pep.active else "")
        acks = [super().stage(body, seq, pep=pep, **seal_args),
                pep.stage(self.seal_hosts(body, seq, hosts, **seal_args), hosts or self.hosts)]
        refused = [ack for ack in acks if state_record.read(ack, self.key.public_raw).event == "refused"]
        return refused[0] if refused else acks[-1]


def answer(enforcement_point, receipt, answer="allow", *, signer="O1", pep=None, not_before=None, lifetime=300, policy=None,
           kind=None):
    """A sealed `operator.answer` to the escalation whose receipt hash is `receipt`, and its body."""
    from prismpath.distribution import floor, kinds
    pep = pep or state_record.pep_id(enforcement_point.key.public_raw).hex()
    kind = kind or enforcement_point.kind
    body = floor.answer_body(answer, pep, receipt)
    start = enforcement_point.clock.now - 10 if not_before is None else not_before
    held = enforcement_point.pep.floor_set()
    doc = {"artifact": kinds.ANSWER, "body_sha256": canon.sha256_hex(body), "body_size": len(body),
           "encoding": "canon/2", "expires": start + lifetime, "format": env.FORMAT, "meta": {}, "not_before": start,
           "policy_sha256": policy or (held.policy_sha256 if held else "00" * 32), "release": env.ZERO_HASH,
           "replaces": "", "seq": 1, "stream": STREAM, "targets": [kind], "widens": False}
    raw = canon.canon2_bytes(doc)                     # raw, so a lifetime the writer refuses can be sent
    key = GEN.test_key(signer)
    return env.seal_entries(raw, [(key_id(signer), key.sign(env.signed_message(raw)))]), body


def empty_set(enforcement_point, install_kind: str, seq: int, *, widens: bool = False, replaces: str = "", signers=None) -> list:
    """IS1: the (sealed, body) of the empty set of `install_kind` for `enforcement_point`, built by hand, since the writer refuses
    the empty set of an action floor or a ceiling, which is never withdrawn (IS6)."""
    from prismpath.distribution import kinds
    names = signers if signers is not None else enforcement_point.install_keys[:enforcement_point.install_threshold]
    doc = {"artifact": install_kind, "body_sha256": env.EMPTY_SHA256, "body_size": 0, "encoding": "canon/2",
           "expires": 0, "format": env.FORMAT, "meta": {"as": kinds.NONE}, "not_before": NOT_BEFORE,
           "policy_sha256": env.ZERO_HASH, "release": env.install_release_id([(kinds.NONE, env.EMPTY_SHA256)]),
           "replaces": replaces, "seq": seq, "stream": enforcement_point.stream, "targets": [enforcement_point.kind], "widens": widens}
    raw = canon.canon2_bytes(doc)                     # raw, so a set the writer refuses can be sent
    entries = [(key_id(name), GEN.test_key(name).sign(env.signed_message(raw))) for name in names]
    return [(env.seal_entries(raw, entries), b"")]


# ------------------------------------------------------------------ the hold cases, on every kind with HOLD

def _read(enforcement_point: EnforcementPoint, signed: bytes):
    return state_record.read(signed, enforcement_point.key.public_raw)


def case_106_refuse_lapses(make: Callable[..., EnforcementPoint], bodies, decide: Callable) -> None:
    """X6, X1: with the setting left alone the release lapses at expiry and every decision is refused."""
    enforcement_point = make(expiry_response="refuse")
    enforcement_point.commit(bodies[0])
    assert enforcement_point.pep.decide(lambda: decide(enforcement_point.pep))["cause"] is None
    enforcement_point.clock.now = EXPIRES
    record = _read(enforcement_point, enforcement_point.pep.tick())
    assert (record.event, record.cause, record.state, record.held) == ("lapsed", "dist:expired", "no-policy", False)
    lapsed = enforcement_point.pep.decide(lambda: decide(enforcement_point.pep))
    assert _answer(lapsed) == {"decision": None, "cause": "dist:policy-lapsed", "mark": None}


def _answer(decided: dict) -> dict:
    """The decision, the cause and the mark of an answer of `decide`, without the receipt a PEP with an install part
    writes beside it (RC1), whose counter moves at every call."""
    return {key: decided[key] for key in ("decision", "cause", "mark")}


def case_107_hold_keeps_deciding_and_marks_everything(make: Callable[..., EnforcementPoint], bodies, decide: Callable) -> None:
    """X6, X7: under HOLD the expired release keeps deciding, `held` with `dist:held` is reported, bit 5 is in
    every record and the mark on every receipt until a release that passes every rule ends the hold."""
    enforcement_point = make(expiry_response="hold")
    enforcement_point.commit(bodies[0])
    before = enforcement_point.pep.decide(lambda: decide(enforcement_point.pep))
    enforcement_point.clock.now = EXPIRES
    enforcement_point.pep.drain()
    held = enforcement_point.pep.decide(lambda: decide(enforcement_point.pep))
    assert _answer(held) == {**_answer(before), "mark": "held"}
    sent = [_read(enforcement_point, data) for data in enforcement_point.pep.drain()]
    assert [(record.event, record.cause) for record in sent] == [("held", "dist:held")] and sent[0].state == "active"
    for signed in (enforcement_point.pep.record("beat"), enforcement_point.stage(bodies[1], 2, not_before=EXPIRES, expires=EXPIRES + 1000),
                   enforcement_point.pep.abort(STREAM, 9, "00" * 32)):
        assert _read(enforcement_point, signed).held
    enforcement_point.pep = enforcement_point.open()                                                        # a restart is still held
    assert enforcement_point.pep.decide(lambda: decide(enforcement_point.pep))["mark"] == "held"
    committed = _read(enforcement_point, enforcement_point.pep.commit(STREAM, 2, enforcement_point.policy_of(bodies[1])))
    assert committed.event == "committed" and not committed.held
    assert enforcement_point.pep.decide(lambda: decide(enforcement_point.pep))["mark"] is None and not _read(enforcement_point, enforcement_point.pep.record("beat")).held


def case_110_a_held_pep_never_widens(make: Callable[..., EnforcementPoint], bodies, decide: Callable) -> None:
    """X9: a held PEP refuses a rollback with `dist:held` and changes nothing, and a release that passes every
    rule ends the hold with `committed` and bit 5 clear."""
    enforcement_point = make(expiry_response="hold")
    enforcement_point.commit(bodies[0], seq=1, expires=EXPIRES - 100)
    enforcement_point.commit(bodies[1], seq=2)
    enforcement_point.clock.now = EXPIRES
    enforcement_point.pep.tick()
    record = _read(enforcement_point, enforcement_point.pep.rollback())
    assert (record.cause, record.held, record.active_seq) == ("dist:held", True, 2)
    enforcement_point.stage(bodies[0], 3, not_before=EXPIRES, expires=EXPIRES + 1000)
    committed = _read(enforcement_point, enforcement_point.pep.commit(STREAM, 3, enforcement_point.policy_of(bodies[0])))
    assert (committed.event, committed.held, committed.active_seq) == ("committed", False, 3)


def case_108_a_revocation_ends_a_hold(make: Callable[..., EnforcementPoint], bodies, decide: Callable) -> None:
    """X8, R5: a held PEP is sent a revocation of its active release, and one that raises the floor past it, and
    each time goes to `no-policy` with event `lapsed` and `dist:revoked`, the hold ended."""
    for lists in ({"policies": None}, {"floors": {STREAM: 2}}):
        enforcement_point = make(expiry_response="hold")
        enforcement_point.commit(bodies[0])
        enforcement_point.clock.now = EXPIRES
        enforcement_point.pep.tick()
        assert enforcement_point.pep.held
        if "policies" in lists:
            lists = {"policies": [enforcement_point.policy_of(bodies[0])]}
        enforcement_point.pep.drain()
        ack = _read(enforcement_point, enforcement_point.revoke(1, **lists))
        sent = [_read(enforcement_point, data) for data in enforcement_point.pep.drain()]
        assert [(record.event, record.cause) for record in sent] == [("lapsed", "dist:revoked"), ("trust-applied", None)]
        assert (ack.state, ack.held, ack.trust_seq) == ("no-policy", False, 1)
        assert enforcement_point.pep.decide(lambda: decide(enforcement_point.pep))["cause"] == "dist:policy-lapsed"


def case_112_no_message_changes_the_setting(make: Callable[..., EnforcementPoint], bodies, decide: Callable) -> None:
    """X10: a held and a not held PEP each take every message, and each still answers expiry as it was built
    and provisioned. A restart with the other setting is refused."""
    for setting, expected in (("hold", "held"), ("refuse", "lapsed")):
        enforcement_point = make(expiry_response=setting)
        enforcement_point.commit(bodies[0])
        pep = enforcement_point.pep
        pep.stage(enforcement_point.seal(bodies[1], seq=2), bodies[1])
        pep.abort(STREAM, 2, enforcement_point.policy_of(bodies[1]))
        pep.stage(enforcement_point.seal(bodies[1], seq=3), bodies[1])
        pep.commit(STREAM, 3, enforcement_point.policy_of(bodies[1]))
        pep.record("beat")
        pep.take_statement(b"PPEP" + bytes(98))
        pep.needs(["00" * 32])
        try:
            pep.rollback()
        except PepRefused:
            pass
        enforcement_point.clock.now = EXPIRES
        assert pep.expiry_response == setting and _read(enforcement_point, pep.tick()).event == expected
        enforcement_point.expiry_response = "refuse" if setting == "hold" else "hold"
        try:
            enforcement_point.open()
        except PepRefused:
            pass
        else:
            raise AssertionError("a PEP started with another expiry setting than it was provisioned with")

