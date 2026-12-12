# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The homes that follow a stream, for the hook corpus (`gen_hook_io_fixtures.py`, `follower_homes`).

A home that follows a stream holds its instance key and no authority key. Its PEP keeps what it committed in `dist/`,
and the hook reads all of it again on every call (SPEC section 3, `prismpath/onion/home.py`, `pep_release.py`). It
asks the home's action floor first in every state (`decide._floor_hook`), receipts each answer in the floor's own
chained log, counts an override against the floor's signed rate, and keeps a run of its own for the floor's
decisions. Each home below was made by the real PEP (`prismpath.tests._dist.AgentPep` over `AgentHomeAdapter`) with
the test keys of `gen_distribution_corpus` (the instance key is `test_key("I")`, not the corpus label's), and holds
the files the hook reads, `dist/` included. The home runs at one fixed time, `clock`, so no answer and no receipt
holds the day it was generated on.

A row is `{"name", "doc", "world", "clock", "files", "inputs", "results", "state"}`. `files` maps a path in the agent
home to its bytes in hex. `results` has, for each input, what the hook printed and the journal and outcome lines it
added to the session's run, and `floor_journal`, the lines it added to the floor's own run (`floor-<session>`). `state`
holds, after the last input, the bytes of the files the floor writes: its receipts and their seal, the rate counts in
both copies, the spools of its answers and of its unable rules, and the heartbeat's ring of readings.

The policies read five fields, so the walk of the domain that holds a release to its ceiling is short; a reading holds
more fields than a policy declares and the core takes it.
"""
from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

FOLLOWER_SESSION = "follower-session"
FOLLOWER_UNSEEN = ("runs/", "hook-errors", "dist/audit.log", "dist/state.jsonl", "dist/records.jsonl")
FOLLOWER_STATE = ("dist/install/floor-receipts.jsonl", "dist/install/floor-receipts.jsonl.seal",
                  "dist/install/floor-answers.jsonl", "dist/install/floor-unable.jsonl", "dist/install/rates.json",
                  "dist/install-copy/rates.json", "dist/recent.jsonl")
FLOOR_READ = '-> allow: when tool == "read_file" and path_scope == "workspace"'
ANSWERED = {"answer_rate": {"allows": 1, "window": 600}}     # a floor that can escalate says how often an answer may allow
FLOOR_WRITE_ZONE = '-> allow: when tool == "write_file" and path_scope == "workspace" and not path_control and zone_reach == "none"'
FLOOR_WRITE = '-> allow: when tool == "write_file" and path_scope == "workspace" and not path_control'


def follower_inputs(host) -> List[Dict[str, Any]]:
    session = FOLLOWER_SESSION
    return [host.session_input(session, "Read", {"file_path": "README.md"}, "toolu_read"),
            host.session_input(session, "Bash", {"command": "ls"}, "toolu_ls"),
            host.session_input(session, "Write", {"file_path": "src/new.py", "content": "x"}, "toolu_write"),
            host.session_input(session, "Read", {"file_path": "src/app.py"}, "toolu_app"),
            host.session_input(session, "Read", {"file_path": "notes.txt"}, "toolu_notes"),
            {"json": {"session_id": session, "hook_event_name": "SessionEnd", "reason": "other"}}]


@contextmanager
def fixed_clock(now: int) -> Iterator[None]:
    """The clock of the hook held still: the home's own clock, and `time.time` for what reads it directly."""
    import time
    from prismpath.onion import home as onion_home
    saved_home, saved_time = onion_home.clock, time.time
    onion_home.clock = lambda: now
    time.time = lambda: float(now)
    try:
        yield
    finally:
        onion_home.clock, time.time = saved_home, saved_time


# The policies of these homes read five fields, so the walk of the domain that holds a release to its ceiling is short.
# A reading holds more fields than a policy declares, and the core takes it (a field a policy does not define is not
# one it reads).
FOLLOWER_FIELDS = ("tool", "path_scope", "command_class", "path_control", "zone_reach")
RELEASE_RULES = ('-> allow: when tool == "read_file" and path_scope == "workspace"',
                 '-> allow: when tool == "run_command" and command_class == "read_only"',
                 '-> allow: when tool == "write_file" and path_scope == "workspace" and not path_control')
REFUSE_READS = '-> refuse agent:glob-path: when tool == "read_file"'
ESCALATE_SHELL = '-> escalate agent:zone-asked: when tool == "run_command" and command_class == "read_only"'
REFUSE_WRITES = '-> refuse agent:glob-path: when tool == "write_file"'


# The fields a policy must define for the per call sandbox profile to compile from it (`profile.REQUIRED_FIELDS`).
SANDBOX_FIELDS = FOLLOWER_FIELDS + ("git_op", "net_dest")


def follower_core(*rules: str, fields: Tuple[str, ...] = FOLLOWER_FIELDS) -> bytes:
    from prismpath.tests import _dist
    return _dist.agent_core(*rules, fields=fields)


def follower_pep(agent_dir: Path, fields: Tuple[str, ...] = FOLLOWER_FIELDS):
    """An agent PEP over the agent home at `agent_dir`: the adapter of a real home, its instance key written beside
    `dist/` as `test_key("I")`."""
    from dataclasses import dataclass, field
    from cryptography.hazmat.primitives import serialization as ser
    from prismpath.agent import dist_kind
    from prismpath.tests import _dist

    @dataclass
    class FollowerPep(_dist.AgentPep):
        bound_fields: object = field(default_factory=lambda: _dist.fields_of(follower_core(*RELEASE_RULES, fields=fields)))

        def adapter(self):
            return dist_kind.AgentHomeAdapter(self.state_dir)

        def __post_init__(self):
            self.state_dir.mkdir(parents=True, exist_ok=True)
            private = _dist.GEN.test_key("I")
            (self.state_dir / "instance.key").write_bytes(private.private_bytes(
                ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
            (self.state_dir / "instance.pub").write_bytes(_dist.GEN.public_raw(private))
            super().__post_init__()

        def release(self, body, seq, *, hosts=None, widens=True, froms=()):
            from prismpath.canon import sha256_hex
            hosts = hosts or self.hosts
            pairs = [("egress.hosts", hosts), ("policy.core", body)]
            release = _dist.env.release_id(sorted((name, sha256_hex(data)) for name, data in pairs))
            active = self.pep.active.policy_sha256 if self.pep.active else ""
            args = {"release": release, "policy_sha256": sha256_hex(body), "replaces": active, "widens": widens}
            if widens:
                statement = _dist.widening(froms)
                self.pep.stage(_dist.seal("trust.widening", statement, seq=seq, targets=("agent",), **args), statement)
            for name, data in pairs:
                self.pep.stage(_dist.seal(name, data, seq=seq, targets=("agent",), meta={}, **args), data)
            return self.pep.commit(_dist.STREAM, seq, sha256_hex(body))

    return FollowerPep


class FollowerHome:
    """One home that follows a stream as the corpus builds it."""

    def __init__(self, arena, name: str, clock: int) -> None:
        self.arena, self.name, self.clock = arena, name, clock
        self.home = arena.root / f"home-{name}"
        self.home.mkdir()
        self.agent_dir = self.home / ".config" / "prismpath" / "agent"
        arena.homes[name] = self.home
        self.pep = None

    def build(self, *, floor: Tuple[str, ...] = (), release_rules: Tuple[str, ...] = (), seal: Optional[Dict[str, Any]] = None,
              fallback: bool = False, fields: Tuple[str, ...] = FOLLOWER_FIELDS) -> None:
        """The PEP of the home provisioned with its ceiling, its action floor, its fallback policy when `fallback`, and a
        committed release of `RELEASE_RULES` after `release_rules`."""
        from prismpath import canon
        from prismpath.tests import _dist
        image = follower_core(*release_rules, *RELEASE_RULES, fields=fields)
        hosts = canon.canon2_bytes(["floor.example.com"])
        ceiling, _narrow = _dist.agent_bounds(_dist.fields_of(image))
        self.pep = follower_pep(self.agent_dir, fields)(self.agent_dir, install_keys=["N1", "N2", "N3"], install_threshold=2)
        self.pep.send(self.pep.install_set("install.ceiling", ceiling, 1))
        if floor:
            sent = self.pep.send(self.pep.install_set("install.floor", {"policy.core": follower_core(*floor, fields=fields), "egress.hosts": hosts},
                                                       1, widens=True, **(seal or {})))
            assert sent[-1].event == "install-widened", sent[-1]
        if fallback:
            sent = self.pep.send(self.pep.install_set("install.fallback", {"policy.core": follower_core(*RELEASE_RULES),
                                                                            "egress.hosts": hosts}, 1, widens=True))
            assert sent[-1].event == "install-widened", sent[-1]
        assert _read_event(self.pep, self.pep.release(image, 1)) == "committed"
        self.image = image

    def files(self) -> Dict[str, str]:
        found = {}
        for path in sorted(self.agent_dir.rglob("*")):
            relative = path.relative_to(self.agent_dir).as_posix()
            if path.is_file() and not any(relative.startswith(prefix) for prefix in FOLLOWER_UNSEEN):
                found[relative] = path.read_bytes().hex()
        return found

    def state(self) -> Dict[str, str]:
        return {name: (self.agent_dir / name).read_bytes().hex() for name in FOLLOWER_STATE if (self.agent_dir / name).is_file()}


def _read_event(pep, acked) -> str:
    from prismpath.distribution import state_record
    return state_record.read(acked, pep.key.public_raw).event


def trust_edits() -> SimpleNamespace:
    """The homes whose trust store was edited: the release is still the one active, and the store says it no longer
    stands."""
    from prismpath.tests import _dist

    def listed_revoked(home):
        from prismpath.canon import sha256_hex
        from prismpath.kernel import canon2
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        path = home.agent_dir / "dist" / "trust.json"
        doc = canon2.loads(path.read_bytes())
        doc["revoked_policies"] = sorted(set(doc["revoked_policies"]) | {sha256_hex(home.image)})   # the list, with the release still active
        path.write_bytes(canon2.dumps(doc))

    def floor_raised(home):
        from prismpath.kernel import canon2
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        path = home.agent_dir / "dist" / "trust.json"
        doc = canon2.loads(path.read_bytes())
        doc["floors"] = {_dist.STREAM: 2}                                                         # above the release's seq of 1
        path.write_bytes(canon2.dumps(doc))

    def clock_set_back(home):
        from prismpath.kernel import canon2
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        path = home.agent_dir / "dist" / "trust.json"
        doc = canon2.loads(path.read_bytes())
        doc["time_floor"] = _dist.EXPIRES + 5          # the PEP saw a time past the release's end, whatever its clock says now
        path.write_bytes(canon2.dumps(doc))

    def key_revoked(home):
        from prismpath.kernel import canon2
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        path = home.agent_dir / "dist" / "trust.json"
        doc = canon2.loads(path.read_bytes())
        doc["revoked_keys"] = sorted(doc["keys"])          # the key that signed the release no longer holds it up
        path.write_bytes(canon2.dumps(doc))

    return SimpleNamespace(listed_revoked=listed_revoked, floor_raised=floor_raised, clock_set_back=clock_set_back, key_revoked=key_revoked)


def damage_builders(host) -> SimpleNamespace:
    """How each home that was damaged is made: the PEP builds it whole and the builder then breaks it, or edits what
    it keeps, as a person or a crash would."""
    answered = ANSWERED
    edits = trust_edits()

    def spent_book(how):
        def build(home):
            home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,), seal={"rate": {"allows": 5, "window": 60}, **answered})
            for name in ("install", "install-copy"):
                path = home.agent_dir / "dist" / name / "rates.json"
                path.unlink(missing_ok=True) if how == "lost" else path.write_bytes(b"not a rate book")
        return build

    def revoked(home):
        from prismpath.canon import sha256_hex
        home.build(floor=(FLOOR_READ, FLOOR_WRITE), release_rules=(REFUSE_READS, REFUSE_WRITES), fallback=home.name.startswith("fallback"))
        home.pep.revoke(1, policies=[sha256_hex(home.image)])

    def revoked_with(home, floor):
        from prismpath.canon import sha256_hex
        home.build(floor=floor, release_rules=(REFUSE_READS, REFUSE_WRITES))
        home.pep.revoke(1, policies=[sha256_hex(home.image)])

    def damaged(name, data=b"not a document"):
        def build(home):
            home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
            (home.agent_dir / "dist" / name).write_bytes(data)
        return build

    def removed(name):
        def build(home):
            home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
            (home.agent_dir / "dist" / name).unlink()
        return build

    def blob_changed(which):
        def build(home):
            home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
            if which == "release":
                for name in release_names(home):
                    (home.agent_dir / "dist" / "blobs" / name).write_bytes(b"not the statement")
                return
            for directory in ("install", "install-copy"):
                for name in floor_names(home):
                    (home.agent_dir / "dist" / directory / "blobs" / name).write_bytes(b"not the statement")
        return build

    def release_names(home):
        import json
        active = json.loads((home.agent_dir / "dist" / "active.json").read_text())
        return {active["release"]["held"]["policy.core"][key] for key in ("sealed", "body")}

    def floor_names(home):
        import json
        record = json.loads((home.agent_dir / "dist" / "install" / "record.json").read_text())
        return {one[key] for one in record["sets"]["install.floor"]["statements"].values() for key in ("sealed", "body")}

    def witness_removed(home):
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        for path in (home.agent_dir / "dist" / "witness.json", home.agent_dir / "dist" / "install-copy" / "witness.json"):
            path.unlink()

    def witness_edited(home):
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        for path in (home.agent_dir / "dist" / "witness.json", home.agent_dir / "dist" / "install-copy" / "witness.json"):
            text = path.read_text()
            assert '"gen":1' in text
            path.write_text(text.replace('"gen":1', '"gen":2', 1))     # the signature no longer covers what it says

    def another_domain(home):
        from dataclasses import replace
        from prismpath.distribution.install import Installed
        from prismpath.ledgers import root_statement
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        installed = Installed(str(home.agent_dir / "dist"), signer=root_statement.InstanceKey.load(str(home.agent_dir / "instance.key")))
        installed.load()
        installed.save(replace(installed.record, domain="ab" * 32))      # a record made for a PEP built in another domain

    def record_edited(home):
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        for directory in ("install", "install-copy"):
            path = home.agent_dir / "dist" / directory / "record.json"
            text = path.read_text()
            assert '"answers":0' in text
            path.write_text(text.replace('"answers":0', '"answers":1', 1))      # no record the witness names is left

    def other_instance_public(home):
        home.build(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,))
        other = hashlib.sha256(f"{host.KEY_SEED_LABEL}/other".encode()).digest()
        (home.agent_dir / "instance.pub").write_bytes(
            Ed25519PrivateKey.from_private_bytes(other).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    return SimpleNamespace(
        spent_book=spent_book, revoked=revoked, revoked_with=revoked_with, damaged=damaged, removed=removed,
        blob_changed=blob_changed, witness_removed=witness_removed, witness_edited=witness_edited,
        another_domain=another_domain, listed_revoked=edits.listed_revoked, clock_set_back=edits.clock_set_back,
        record_edited=record_edited, key_revoked=edits.key_revoked, floor_raised=edits.floor_raised, other_instance_public=other_instance_public)


def follower_home_definitions(host) -> List[Tuple[str, str, Any, Dict[str, Any]]]:
    """(name, what it shows, how it is built from a fresh FollowerHome, the clock it runs at)."""
    from prismpath.tests import _dist
    made = damage_builders(host)
    answered = ANSWERED
    rated = {"rate": {"allows": 2, "window": 60}, **answered}
    both = (FLOOR_READ, FLOOR_WRITE)
    spent_book, revoked, revoked_with, damaged, removed, blob_changed = (
        made.spent_book, made.revoked, made.revoked_with, made.damaged, made.removed, made.blob_changed)
    witness_removed, witness_edited, another_domain = made.witness_removed, made.witness_edited, made.another_domain
    listed_revoked, floor_raised, other_instance_public = made.listed_revoked, made.floor_raised, made.other_instance_public
    clock_set_back, record_edited, key_revoked = made.clock_set_back, made.record_edited, made.key_revoked

    def plain(**kwargs):
        return lambda home: home.build(**kwargs)

    return [
        ("floor-allows-reads", "a floor that allows reads in the workspace answers each, and the release that refuses them is overridden",
         plain(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,)), {}),
        ("floor-and-release-agree", "a floor that allows what the release allows overrides nothing",
         plain(floor=(FLOOR_READ,)), {}),
        ("floor-rate-spent", "the third override of a rate of two a minute asks the person with dist:floor-rate",
         plain(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,), seal=rated), {}),
        ("floor-allows-reads-and-writes", "a floor with two allow rules answers a write in the workspace by its own rule",
         plain(floor=both, release_rules=(REFUSE_READS, REFUSE_WRITES), seal={"rate": {"allows": 9, "window": 60}, **answered}), {}),
        ("floor-purpose-recover", "the signed purpose of a rule is on its receipt",
         plain(floor=(FLOOR_READ,), release_rules=(REFUSE_READS,),
               seal={"purpose": {"policy.core:0": "recover", "egress.hosts:floor.example.com": "safe"}}), {}),
        ("floor-escalates", "a floor rule that escalates asks the person, and the open escalation is kept in the rate counts",
         plain(floor=('-> escalate agent:zone-asked: when tool == "write_file" and path_scope == "workspace" and not path_control',),
               release_rules=(REFUSE_WRITES,), seal=answered), {}),
        ("floor-escalates-shell", "a floor that escalates a shell command asks the person, though the release allows it",
         plain(floor=(ESCALATE_SHELL,), seal=answered, fields=SANDBOX_FIELDS), {}),
        ("floor-silent-on-shell", "a floor that answers nothing here leaves a shell command to the release, whose policy can compile a sandbox profile",
         plain(floor=('-> allow: when tool == "list_dir" and path_scope == "outside"',), fields=SANDBOX_FIELDS), {}),
        ("floor-is-silent", "a floor that answers nothing here leaves the decision to the release",
         plain(floor=('-> allow: when tool == "list_dir" and path_scope == "outside"',), release_rules=(REFUSE_READS,)), {}),
        ("rate-counts-lost", "with no copy of the rate counts every window starts spent, so the call asks the person",
         spent_book("lost"), {}),
        ("rate-counts-damaged", "damaged rate counts read as lost", spent_book("damaged"), {}),
        ("release-revoked-floor-answers", "the floor answers in every state: a revoked release leaves reads answered and a write unable",
         revoked, {}),
        ("release-expired-floor-answers", "a release past its end decides nothing, and the floor still answers a read",
         plain(floor=both, release_rules=(REFUSE_READS, REFUSE_WRITES)), {"clock": _dist.EXPIRES + 10}),
        ("fallback-decides", "with the release revoked the fallback policy decides, and a read is answered by the floor first",
         revoked, {}),
        ("release-revoked-floor-tests-the-zone", "a floor rule that tests the zone is unable when the zone is not known, and says so beside the refusal",
         lambda home: revoked_with(home, (FLOOR_READ, FLOOR_WRITE_ZONE)), {}),
        ("release-blob-changed", "a stored blob that is not its name's is no release, and the floor still answers",
         blob_changed("release"), {}),
        ("floor-blob-changed", "an action floor statement that no copy reads is a lost set, which answers nothing",
         blob_changed("floor"), {}),
        ("witness-removed", "a PEP that lost its witness lost its install record, so its floor allows nothing",
         witness_removed, {}),
        ("witness-edited", "a witness whose signature no longer covers it counts for nothing, so the record is lost",
         witness_edited, {}),
        ("record-of-another-domain", "an install record made for a PEP built in another domain holds no set here",
         another_domain, {}),
        ("release-listed-as-revoked", "a release the trust store lists as revoked decides nothing, though its record is still active",
         listed_revoked, {}),
        ("release-below-a-raised-floor", "a release below the floor a revocation raised decides nothing", floor_raised, {}),
        ("clock-set-back", "a trust store that saw a time past the release's end holds it expired, whatever the clock says now",
         clock_set_back, {}),
        ("signing-key-revoked", "a release whose signing key was revoked since decides nothing", key_revoked, {}),
        ("install-record-edited", "an install record the witness does not name is never held, so the floor allows nothing",
         record_edited, {}),
        ("trust-store-damaged", "a trust store that does not read counts nothing, and the release is refused",
         damaged("trust.json"), {}),
        ("active-record-damaged", "an active record that does not read is no release", damaged("active.json"), {}),
        ("floor-record-removed", "a floor record that is gone locks the PEP, and the release is refused", removed("floor.json"), {}),
        ("anchor-removed", "a home with no anchor is not provisioned", removed("anchor.json"), {}),
        ("other-instance-public-key", "an instance key that is not the public one beside it is refused", other_instance_public, {}),
    ]


def follower_home_cases(arena, host) -> List[Dict[str, Any]]:
    from prismpath.tests import _dist
    rows = []
    for name, doc, build, options in follower_home_definitions(host):
        clock = options.get("clock", _dist.NOW)
        home = FollowerHome(arena, name, clock)
        with fixed_clock(_dist.NOW):
            build(home)
        files = home.files()
        steps, seen_journal, seen_outcomes = [], 0, 0
        with fixed_clock(clock):
            for step in follower_inputs(host):
                result = host.record_result(arena, name, step, {}, (seen_journal, seen_outcomes))
                full = host.journal_of(home.agent_dir, FOLLOWER_SESSION)
                seen_journal, seen_outcomes = len(full[0]), len(full[1])
                floor_lines = host.journal_of(home.agent_dir, f"floor-{FOLLOWER_SESSION}")[0]
                result["floor_journal"] = json.loads(arena.tokens_back(json.dumps(floor_lines), name))
                steps.append(result)
        # the floor's journal is the whole run each time: keep only what a step added
        seen = 0
        for result in steps:
            total = result["floor_journal"]
            result["floor_journal"] = total[seen:]
            seen = len(total)
        rows.append({"name": name, "doc": doc, "world": "standard", "clock": clock, "files": files,
                     "inputs": follower_inputs(host), "results": steps, "state": home.state()})
    return rows
