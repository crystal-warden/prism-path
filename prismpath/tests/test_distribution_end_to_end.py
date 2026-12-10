# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""One core policy on three targets (spec-policy-distribution.md, section 20, case 105). One controller offers one
release of one core policy to a `host` PEP and the cFS app's table through the C harness, and a release of the agent
policy to an `agent` PEP over a real agent home. The test names the conformance case it covers.

The core policy is compiled once. The host and the cFS app get the artifacts they need from it, sealed once each: the
host takes the compiled `.ppt` image and the cFS app the table built from the image. Both envelope sets carry the
policy hash of the core image (E7), so both state records name one hash. The agent takes a policy of its own with its
egress hosts. Its bounds hold it to the fields of its ceiling (9.4) and its floor tests the category field `tool`,
which the core policy does not declare, and the cFS table takes only bool and int fields. So no one policy can be
bounded for all three kinds, and the agent runs the same flow under the hash of its own policy.

It skips, naming the reason, when there is no C compiler or the tree does not carry prismpath-hw and integrations/cfs."""
import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import state_record  # noqa: E402
from prismpath.distribution.controller import Controller  # noqa: E402
from prismpath.distribution.http import LocalTransport, PullClient  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests import test_distribution_c as base  # noqa: E402
from prismpath.tests.test_distribution_agent_home import DEFAULT, HomePep  # noqa: E402
from prismpath.tests.test_distribution_c_cfs import hc  # noqa: E402,F401  (the host_check build, as a fixture)

N = _dist.NOW
H = canon.sha256_hex
STREAMS = {"host": "e2e/host", "agent": "e2e/agent", "cfs": "e2e/cfs"}


def _core():
    """The core policy, compiled once: its canon/2 image, the PPT image the host runs and the cFS app's table."""
    from integrations.cfs.ground import table
    from integrations.cfs.prismpath_app.policy import gen_image
    core = gen_image.CORE.read_bytes().rstrip(b"\n")
    compiled = gen_image.build(core)
    data = table.pack(compiled)
    table.set_version(data, 1)
    return core, compiled["image"], bytes(data[:table.OFF["ImageSig"]])


def _release(enforcement_point, policy, artifacts):
    """The (sealed, body) pairs of a first release of `artifacts` on `enforcement_point`'s kind and stream, the widening statement
    first (W3). Every envelope carries the one policy hash (E7)."""
    shared = dict(stream=enforcement_point.stream, seq=1, targets=(enforcement_point.kind,), policy_sha256=policy, widens=True, replaces="",
                  release=env.release_id(sorted((name, H(body)) for name, body in artifacts)))
    statement = _dist.widening()
    return [(_dist.seal("trust.widening", statement, **shared), statement),
            *((_dist.seal(name, body, **shared), body) for name, body in artifacts)]


class CfsEnforcementPoint:
    """The cFS app behind the C harness: it stages what the controller offers, commits and sends its state records,
    as `PullClient` does for a Python PEP. The harness runs a script and exits, so each round runs the whole script
    again and reads the lines the new steps added."""

    def __init__(self, hc, controller, enforcement_point):
        from cryptography.hazmat.primitives import serialization as ser
        from prismpath.tests.test_distribution_c_cfs import enforcement_point_provision_lines
        seed = _dist.GEN.test_key("F").private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        self.hc, self.controller, self.key = hc, controller, enforcement_point.key
        self.id = state_record.pep_id(self.key.public_raw).hex()
        # IS3: provisioned with the anchor and the ceiling of the modelled app `enforcement_point`, which the controller holds
        self.script = [f"machine 0 1 {seed.hex()} cfs", *enforcement_point_provision_lines(enforcement_point, N)]
        self.done = set()
        self.seen = []                                  # every state record the app made, read

    def step(self, lines):
        out = base._run21(self.hc, [*self.script, *lines])[-len(lines):]
        self.script += lines
        for line in out:
            for item in line.split()[1:] if line.startswith("records") else ():
                self.seen.append(state_record.read(bytes.fromhex(item), self.key.public_raw))
                self.controller.receive(bytes.fromhex(item))

    def poll(self):
        from prismpath.distribution.http import _statement
        answer = self.controller.answer(self.id)
        statement = _statement(answer.get("epoch"))
        # H9: the controller statement, as PullClient takes it, since the anchor of a bounded app names the controller key
        lines = [f"statement {statement.hex()} {N}"] if statement is not None else []
        for offer in answer["offers"]:
            if offer["envelope_id"] not in self.done:
                self.done.add(offer["envelope_id"])
                body = self.controller.blob(self.controller.stored[offer["envelope_id"]]["body_sha256"])
                lines.append(f"stage {self.controller.sealed(offer['envelope_id']).hex()} {body.hex()} {N}")
        lines += [f"commit {one['stream']} {one['seq']} {one['policy']} {one['delay']} 0 {N}" for one in answer["commit"]]
        lines.append(f"record {state_record.EVENTS.index('beat')} {N}")
        self.step(lines)


def _listing(enforcement_point_class, table_body: bytes):
    """`point_class` provisioned with a ceiling that lists `table_body` alone. A host and a cFS app built with no layout
    take no action floor, so a ceiling is all they need (IS3, AF9)."""
    from prismpath.distribution import install, kinds

    class Listing(enforcement_point_class):
        def bound_sets(self) -> list:
            return self.install_set(install.CEILING, {kinds.POLICY_LIST: install.ceiling_body([table_body])}, 1)
    return Listing


@pytest.fixture
def fleet(hc, tmp_path):
    """One controller serving three streams, one PEP of each kind enrolled in a group of its own, and the release of
    the one core policy stored for each, sealed once per artifact."""
    from integrations.cfs import dist_kind  # noqa: F401  (registers the cfs row of the Python machine)
    from integrations.cfs.tests.test_cfs_dist import CfsPep
    core, image, table_body = _core()
    clock = _dist.Clock()
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=clock)
    host = _listing(_dist.HostPep, image)(tmp_path / "host", clock=clock, key=_dist.instance_key("H"),
                                          stream=STREAMS["host"])
    agent = HomePep(tmp_path / "agent", clock=clock, stream=STREAMS["agent"])       # bounded over the fields of DEFAULT
    cfs = _listing(CfsPep, table_body)(tmp_path / "cfs", clock=clock, key=_dist.instance_key("F"),
                                       stream=STREAMS["cfs"])
    controller.add_anchor(host.anchor(), dict(_dist.GEN.QUALIFICATION))
    controller.add_anchor(agent.anchor())
    controller.add_anchor(cfs.anchor())
    ids = {name: controller.enroll(enforcement_point.key.public_raw, enforcement_point.kind, enforcement_point.stream, enforcement_point.kind, "each",
                                   install_envelopes=enforcement_point.handed(controller))       # IS3, IS8: with its bounds
           for name, enforcement_point in (("host", host), ("agent", agent), ("cfs", cfs))}
    # one policy hash, the core image's, in every envelope of the host and the cFS app (E7), and the agent policy's
    # hash in every envelope of the agent
    policy, agent_policy = H(core), H(DEFAULT)
    sealed = [_release(host, policy, [("policy.ppt", image)]),
              _release(agent, agent_policy, [("policy.core", DEFAULT), ("egress.hosts", agent.hosts)]),
              _release(cfs, policy, [("cfs.table", table_body)])]
    for pairs in sealed:
        for envelope, body in pairs:
            controller.put(envelope, body)
    fleet = type("Fleet", (), {})()
    fleet.controller, fleet.policy, fleet.ids = controller, policy, ids
    fleet.policies = {"host": policy, "agent": agent_policy, "cfs": policy}
    fleet.enforcement_points = {"host": host, "agent": agent}
    fleet.clients = {name: PullClient(enforcement_point.pep, LocalTransport(controller)) for name, enforcement_point in fleet.enforcement_points.items()}
    fleet.cfs = CfsEnforcementPoint(hc, controller, cfs)
    fleet.keys = {"host": host.key, "agent": agent.key, "cfs": cfs.key}
    return fleet


def _drive(fleet, rollouts, *, until="committed", rounds=8):
    """Poll every PEP until each rollout reaches `until`."""
    for _ in range(rounds):
        for client in fleet.clients.values():
            client.poll()
        fleet.cfs.poll()
        if all(rollout.state == until for rollout in rollouts):
            return
    raise AssertionError({rollout.group: rollout.state for rollout in rollouts})


def _records(fleet):
    """The newest state record of each PEP, read under its instance key: the Python PEPs make one now, the cFS app's
    is the last it made from the harness."""
    out = {}
    for name, enforcement_point in fleet.enforcement_points.items():
        out[name] = state_record.read(enforcement_point.pep.record("beat"), enforcement_point.key.public_raw)
        enforcement_point.pep.drain()
    out["cfs"] = fleet.cfs.seen[-1]
    return out


def test_case_105_one_core_policy_is_one_policy_hash_on_a_host_and_a_cfs_table_beside_an_agent_and_one_revocation_lapses_all(fleet):
    """case_105: E7, H1, F4. One controller offers the one release of one core policy to a `host` PEP and a cFS app run
    by the C harness, and the release of the agent policy to an `agent` PEP. All three commit, the host and the cFS app
    with the core image's hash in their state records and in the controller's view, the agent with its policy's hash.
    One revocation of both policy hashes, sealed once for the three kinds, lapses all three."""
    controller = fleet.controller
    prefixes = {kind: bytes.fromhex(policy)[:16] for kind, policy in fleet.policies.items()}
    rollouts = [controller.offer(kind, STREAMS[kind], 1) for kind in ("host", "agent", "cfs")]
    _drive(fleet, rollouts)

    committed = _records(fleet)
    assert {name: (record.state, record.active_policy, record.active_seq) for name, record in committed.items()} == {
        name: ("active", prefixes[name], 1) for name in ("host", "agent", "cfs")}
    assert committed["host"].active_policy == committed["cfs"].active_policy == bytes.fromhex(fleet.policy)[:16]
    assert [rollout.policy for rollout in rollouts] == [fleet.policies[kind] for kind in ("host", "agent", "cfs")]
    viewed = {entry["labels"]["kind"]: entry for entry in controller.fleet()["peps"]}
    assert {kind: (entry["reported"]["policy"], entry["reported"]["state"], entry["findings"])
            for kind, entry in viewed.items()} == {kind: (prefixes[kind].hex(), "active", {})
                                                   for kind in ("host", "agent", "cfs")}
    assert {kind: entry["expected"]["policy"] for kind, entry in viewed.items()} == fleet.policies

    # one revocation of both policies, sealed once and stored once, which each PEP takes from the trust chain
    revoked = _dist.revocation(policies=sorted(set(fleet.policies.values())))
    controller.put(_dist.seal("trust.revocation", revoked, stream="@trust", targets=("agent", "cfs", "host")), revoked)
    for _ in range(4):
        for client in fleet.clients.values():
            client.poll()
        fleet.cfs.poll()

    lapsed = _records(fleet)
    assert {name: (record.event, record.state, record.cause) for name, record in lapsed.items()} == {
        name: ("beat", "no-policy", None) for name in lapsed}
    causes = {name: [event["data"].get("cause") for event in enforcement_point.pep.audit.events if event["action"] == "lapsed"]
              for name, enforcement_point in fleet.enforcement_points.items()}
    causes["cfs"] = [record.cause for record in fleet.cfs.seen if record.event == "lapsed"]
    assert causes == {name: ["dist:revoked"] for name in ("host", "agent", "cfs")}        # R5
    viewed = {entry["labels"]["kind"]: entry for entry in controller.fleet()["peps"]}
    assert {kind: (entry["reported"]["state"], entry["reported"]["policy"], sorted(entry["findings"]))
            for kind, entry in viewed.items()} == {kind: ("no-policy", "0" * 32, ["fleet:policy-mismatch"])
                                                   for kind in ("host", "agent", "cfs")}   # the controller still expects it
