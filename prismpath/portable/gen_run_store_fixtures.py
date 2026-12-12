# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze cross-language RUN STORE and GOVERNOR behaviour: a list of operations goes in, and what the Python
`prismpath.ledgers.run_store.Run` and `prismpath.onion.governor.Governor` did comes out, so a port is measured
against the bytes on disk and not against a reading of them.

    python prismpath/portable/gen_run_store_fixtures.py   ->  conformance/run_store.json

Each run case is a fresh root and a list of operations (`append`, `tail` for the bytes a killed writer leaves,
`edit` and `write` for damage, `snapshot`, `observe`, `hook`, `runner`, `infer`, `seal`, `verify` and the
reads). The case records the result of every operation (a value, or the name of the error) and at the end every
file the run directory holds, so the journal, the prefix record, `journal.torn`, the two chained files and the
sealed files are all part of the expected bytes. A governor case scripts a policy, a journal that works or
breaks, and the decisions asked of it, and records each outcome. The extras and directory name tables hold the
checks that need no run at all.

Determinism. The two keys come from fixed seeds, the seal's clock is an argument, the image and the readings
are the agent's own policy image and readings it decides, and nothing reads the wall clock. The one thing that
cannot be frozen is the absolute path of the work directory, which no recorded value names.

Left out on purpose: the witness (`witness_service`) and the stream seal of a home that follows a policy
stream, which the Rust crate does not do (DIVERGENCES.md).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

OUT = HERE / "conformance" / "run_store.json"
SEEDS = {"authority": hashlib.sha256(b"prismpath-run-store/authority").hexdigest(),
         "instance": hashlib.sha256(b"prismpath-run-store/instance").hexdigest()}
SEAL_TIME_US = 1_800_000_000_000_000
FULL = {"classifier_version": 3, "command_class": "none", "git_op": "none", "kill_by_pattern": False,
        "net_dest": "none", "path_control": False, "path_glob": False, "path_in_toolchain": False,
        "path_scope": "workspace", "path_symlink": False, "path_traversal": False, "proc_class": "none",
        "remote_class": "none", "tool": "read_file", "zone_contract": "none", "zone_hold": "none",
        "zone_reach": "none"}
READINGS = {
    "allow": {"tool": "read_file"},
    "escalate": {"tool": "read_file", "zone_hold": "linked"},
    "refuse": {"tool": "read_file", "path_scope": "outside"},
    "shell": {"tool": "run_command", "command_class": "read_only"},
    "unknown": {"tool": "unknown"},
}
HEX = "ab" * 32
HEX_B = "cd" * 32
EXTRA_KINDS = {
    "sandbox": {"sandbox_profile": HEX, "sandbox_backend": "landlock"},
    "sandbox_default": {"sandbox_profile": HEX},
    "tool_use_id": {"tool_use_id": "toolu_01ABC-def"},
    "tool_use_id_not_an_id": {"tool_use_id": "has space"},
    "grant": {"grant": {"grant_id": "12" * 16, "grant_sha256": HEX}},
    "digests": {"routes_sha256": HEX, "hosts_sha256": HEX_B},
    "uncovered": {"uncovered": ["--ro", "--allow-host", "--ro"]},
    "holding": {"enforcement_point": "mcp-proxy"},
    "zone_hold": {"zone_hold": {"state": "held", "protected": 2, "lagging": 1, "held": 3, "linked": ["a", "b"]}},
    "zone_unknown": {"zone_unknown": [{"reason": "no-index", "name": "f", "direction": "forward"}], "zone_questions": 4},
    "zone_contracts": {"zone_contracts": [{"statement": "s", "state": "holds", "used": True, "breaks": False,
                                           "what": None}]},
    "engine": {"engine_disagreements": [{"engine": "e", "edges": [{"caller": "a", "call": "b", "file": "f",
                                                                    "line": 1, "col": 2, "target": "t"}]}]},
    "broker": {"broker": {"agent": "claude", "attached": True, "check": "ok", "route_class": "model",
                          "bound": [{"header": "authorization", "role": "main", "secret": "key"}], "key": HEX}},
}


def _extras_of(spec):
    from prismpath.ledgers.run_store import Extras
    spec = dict(spec or {})
    for key in ("uncovered", "engine_disagreements", "zone_unknown", "zone_contracts"):
        if key in spec:
            spec[key] = tuple(spec[key])
    return Extras(**spec)


def _policy():
    from prismpath.agent import policy as policymod
    return policymod.Policy.load(policymod.POLICY_PATH)


def _write_keys(keys: Path) -> None:
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    keys.mkdir(parents=True, exist_ok=True)
    for name, seed in SEEDS.items():
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
        pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
        (keys / f"{name}.key").write_bytes(pem)
        os.chmod(keys / f"{name}.key", 0o600)
        (keys / f"{name}.pub").write_bytes(key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw))


class CountFold:
    """The session fold the corpus uses: how many lines, and how many of them refused."""
    zero = {"lines": 0, "refused": 0}

    def step(self, counts, entry):
        return {"lines": counts["lines"] + 1,
                "refused": counts["refused"] + (entry["receipt"]["decision"] == "refuse")}

    def valid(self, counts):
        return (isinstance(counts, dict) and set(counts) == {"lines", "refused"}
                and all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in counts.values()))


def _file_view(data: bytes) -> dict:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {"hex": data.hex()}
    return {"text": text} if all(ch == "\n" or ch.isprintable() for ch in text) else {"hex": data.hex()}


def _name_of(error: BaseException) -> str:
    from prismpath.kernel import canon2
    from prismpath.ledgers import core_evidence
    if isinstance(error, core_evidence.Bad):
        return "Bad"
    if isinstance(error, OSError):
        return "OSError"
    return type(error).__name__ if not isinstance(error, canon2.Canon2Error) else "Canon2Error"


class Case:
    """One run case executed against the Python run store."""

    def __init__(self, spec, work: Path, image: bytes, others: dict):
        from prismpath.ledgers import run_store
        self.rs, self.spec, self.work = run_store, spec, work
        self.image, self.others = image, others
        self.root, self.keys = work / "runs", work / "keys"
        _write_keys(self.keys)
        fold = CountFold() if spec.get("fold") else None
        self.store = run_store.RunStore(self.root, fold)
        self.run = self.store.open(spec["session"], image)
        self.table = {name: _reading(name) for name in READINGS}

    def directory(self) -> Path:
        return self.run.dir

    def do(self, op: dict):
        name = op["op"]
        run = self.run
        if name == "append":
            raw, verdict = self.table[op["reading"]]
            keywords = {"decider": op.get("decider", "python"), "extras": _extras_of(op.get("extras"))}
            if "expect" in op:
                keywords["expect"] = op["expect"]
            return run.append(raw, verdict, **keywords)
        if name == "reopen":
            self.run = self.store.open(self.spec["session"], self.others[op["image"]])
            return None
        if name == "tail":
            with open(self.directory() / "journal.jsonl", "ab") as handle:
                handle.write(bytes.fromhex(op["hex"]))
            return None
        if name == "write":
            (self.directory() / op["name"]).write_bytes(bytes.fromhex(op["hex"]))
            return None
        if name == "edit":
            path = self.directory() / op["name"]
            data = path.read_bytes()
            assert op["old"].encode() in data, op
            path.write_bytes(data.replace(op["old"].encode(), op["new"].encode(), 1))
            return None
        if name == "truncate_by":
            path = self.directory() / op["name"]
            path.write_bytes(path.read_bytes()[:-op["bytes"]])
            return None
        if name == "delete":
            (self.directory() / op["name"]).unlink()
            return None
        if name == "forge_duplicate":
            lines = run._outcome_lines()
            fields = {key: value for key, value in lines[-1].items() if key not in ("format", "i", "prev", "sha256")}
            run._add_outcome(lines, fields)
            return None
        if name == "snapshot":
            count, lines = run.snapshot()
            return {"count": count, "lines": lines}
        if name == "session_counts":
            count, counts = run.session_counts()
            return {"count": count, "counts": counts}
        if name == "observe":
            return run.observe(op["receipt"], op["image_sha256"], op["profile_sha256"], op["observed"])
        if name == "hook":
            return run.outcome_of_hook(op["tool_use_id"], op["event"], op["tool"], op.get("failure"))
        if name == "runner":
            return run.outcome_of_runner(op["receipt"], op["image_sha256"], op["profile_sha256"], op["returncode"],
                                         op.get("timed_out", False), op.get("tool_use_id"), op.get("command_sha256"))
        if name == "infer":
            return run.infer_outcomes()
        if name == "outcomes":
            return run.outcomes()
        if name == "observations":
            return run.observations()
        if name == "outcome_counts":
            return run.outcome_counts()
        if name == "outcome_map":
            return {str(k): v for k, v in run.outcome_map().items()}
        if name == "verify_outcomes":
            return run.verify_outcomes()
        if name == "verify_observations":
            return run.verify_observations()
        if name == "summary":
            return run.summary()
        if name == "is_open":
            return run.is_open()
        if name == "bound_digests":
            return run.bound_digests()
        if name == "seal":
            return run.seal(self.keys, time_us=op.get("time_us", SEAL_TIME_US))
        if name == "verify":
            result = self._verify_at_the_seal_time(op.get("seal", True))
            kept = ("cases", "excluded", "receipts", "root", "root_statement", "images", "observations", "outcomes",
                    "sealed_now", "marks", "bound")
            return {key: result[key] for key in kept}
        if name == "runs":
            return [[one.session, one.dir.name] for one in self.store.runs()]
        raise AssertionError(f"unknown operation {name}")

    def _verify_at_the_seal_time(self, seal: bool):
        """`verify` seals an open run with the wall clock, which a frozen corpus cannot hold, so the root
        statement it signs takes the corpus's own time."""
        from prismpath.ledgers import core_evidence
        real = core_evidence.make_root_statement
        core_evidence.make_root_statement = lambda *args, time_us=None, **more: real(*args, time_us=SEAL_TIME_US, **more)
        try:
            return self.run.verify(self.keys, seal=seal)
        finally:
            core_evidence.make_root_statement = real

    def run_ops(self):
        results = []
        for op in self.spec["ops"]:
            try:
                results.append({"ok": self.do(op)})
            except Exception as error:      # noqa: BLE001 - the error's name is what the corpus records
                results.append({"error": _name_of(error)})
        return results

    def files(self) -> dict:
        out = {}
        for path in sorted(self.directory().iterdir()):
            if path.name != "lock" and path.is_file():
                out[path.name] = _file_view(path.read_bytes())
        return out


def _reading(name: str):
    policy = _policy()
    raw = policy.reading_bytes({**FULL, **READINGS[name]})
    return raw, policy.decide(raw).verdict


def _append(reading, **extra):
    return {"op": "append", "reading": reading, **extra}


def _sealed_run_ops():
    return [_append("allow", extras=EXTRA_KINDS["tool_use_id"]), _append("refuse"), _append("escalate")]


def run_case_specs(profile_sha: str):
    """The run cases, as (name, spec). `profile_sha` is a sandbox profile hash the allowed lines carry."""
    sandboxed = {"sandbox_profile": profile_sha, "sandbox_backend": "bwrap", "tool_use_id": "toolu_shell"}
    cases = []

    def add(name, session, ops, **more):
        cases.append((name, {"session": session, "ops": ops, **more}))

    _append_cases(add)
    _recovery_cases(add)
    _chained_file_cases(add, sandboxed, profile_sha)
    _seal_cases(add, sandboxed, profile_sha)
    return cases


def _append_cases(add):
    add("append_three_then_read", "s1", [_append("allow"), _append("refuse"), _append("escalate"), {"op": "snapshot"}])
    add("append_with_every_extra", "s2", [
        _append("allow", extras=EXTRA_KINDS["sandbox"]), _append("allow", extras=EXTRA_KINDS["sandbox_default"]),
        _append("allow", extras=EXTRA_KINDS["tool_use_id"]), _append("allow", extras=EXTRA_KINDS["tool_use_id_not_an_id"]),
        _append("allow", extras=EXTRA_KINDS["grant"]), _append("allow", extras=EXTRA_KINDS["digests"]),
        _append("allow", extras=EXTRA_KINDS["uncovered"]), _append("escalate", extras=EXTRA_KINDS["holding"]),
        _append("allow", extras=EXTRA_KINDS["zone_hold"]), _append("allow", extras=EXTRA_KINDS["zone_unknown"]),
        _append("allow", extras=EXTRA_KINDS["zone_contracts"]), _append("allow", extras=EXTRA_KINDS["engine"]),
        _append("allow", extras=EXTRA_KINDS["broker"]), {"op": "snapshot"}, {"op": "bound_digests"},
        {"op": "summary"}])
    add("append_with_a_malformed_extra", "s3", [
        _append("allow", extras={"sandbox_profile": "not a digest"}), _append("allow", extras={"enforcement_point": "other"}),
        _append("allow", extras={"zone_hold": {"state": "held"}}), {"op": "snapshot"}])
    add("append_refused_when_the_count_moved", "s4", [
        _append("allow"), _append("allow", expect=0), _append("allow", expect=1), _append("allow", expect=1), {"op": "snapshot"}])
    add("a_run_keeps_one_image", "s5", [_append("allow"), {"op": "reopen", "image": "other"}, {"op": "reopen", "image": "same"},
                                         _append("refuse"), {"op": "snapshot"}])
    add("a_decider_is_named_on_the_receipt", "s6", [_append("allow", decider="rust"), _append("allow"), {"op": "snapshot"}])


def _recovery_cases(add):
    add("a_torn_last_line_is_cut_by_a_snapshot", "s7", [
        _append("allow"), _append("refuse"), {"op": "tail", "hex": b'{"format":"prismpath.jour'.hex()}, {"op": "snapshot"},
        _append("escalate"), {"op": "snapshot"}])
    add("a_torn_last_line_is_cut_by_an_append", "s8", [
        _append("allow"), {"op": "tail", "hex": b'{"i":1'.hex()}, _append("refuse"), {"op": "snapshot"}])
    add("a_torn_line_that_is_a_whole_line_is_not_torn", "s9", [
        _append("allow"), {"op": "tail", "hex": b'{"i":1}\n'.hex()}, {"op": "snapshot"}])
    add("a_second_torn_tail_is_added_to_the_record", "s10", [
        _append("allow"), {"op": "tail", "hex": b"abc".hex()}, {"op": "snapshot"}, {"op": "tail", "hex": b"def".hex()},
        {"op": "snapshot"}])
    add("a_torn_tail_with_no_complete_line", "s11", [
        {"op": "tail", "hex": b"half a line".hex()}, {"op": "snapshot"}, _append("allow"), {"op": "snapshot"}])
    damage = [("a_line_with_the_wrong_index", '"i":1,', '"i":7,'),
              ("a_line_that_is_not_canonical", '"i":1', '"i": 1'),
              ("a_receipt_of_another_session", '"case":"s13"', '"case":"zz"'),
              ("a_reading_that_is_not_the_receipts", '"reading":"', '"reading":"00'),
              ("a_line_of_another_format", "prismpath.journal-line/1", "prismpath.journal-line/" + "2"),   # not a format, a damage
              ("a_line_with_a_member_it_may_not_have", '"i":1,', '"i":1,"surprise":1,'),
              ("a_line_whose_index_is_true", '"i":1,', '"i":true,'),
              ("a_line_whose_receipt_index_is_true", '"idx":1,', '"idx":true,'),
              ("a_line_whose_receipt_reading_is_true", '"reading":1,', '"reading":true,')]
    for number, (label, old, new) in enumerate(damage):
        session = f"s{12 + number * 10}"
        add(f"damage_{label}", session, [
            _append("allow"), _append("refuse"), _append("allow"),
            {"op": "edit", "name": "journal.jsonl", "old": old.replace("s13", session), "new": new.replace("s13", session)},
            {"op": "snapshot"}, {"op": "seal"}, {"op": "is_open"}])
    add("a_journal_that_is_missing_while_other_files_remain", "s80", [
        _append("allow"), {"op": "delete", "name": "journal.jsonl"}, {"op": "snapshot"}])
    add("a_run_with_no_journal", "s81", [{"op": "snapshot"}, {"op": "summary"}, {"op": "is_open"}, {"op": "seal"}])
    add("a_prefix_that_does_not_read_is_ignored", "s82", [
        _append("allow"), _append("refuse"), {"op": "write", "name": "journal.prefix", "hex": b"nope".hex()}, _append("allow"),
        {"op": "snapshot"}])
    add("a_prefix_that_names_another_last_line_is_ignored", "s83", [
        _append("allow"), _append("refuse"),
        {"op": "edit", "name": "journal.prefix", "old": '"bytes":', "new": '"bytes":1'}, _append("allow"), {"op": "snapshot"}])
    add("a_prefix_trusts_a_changed_line_for_an_append_but_not_a_snapshot", "s84", [
        _append("allow"), _append("refuse"), _append("allow"),
        {"op": "edit", "name": "journal.jsonl", "old": '"i":0,', "new": '"i":4,'},
        _append("allow"), {"op": "snapshot"}])
    add("a_prefix_that_names_a_last_line_that_changed_is_not_trusted", "s87", [
        _append("allow"), _append("refuse"), _append("allow"),
        {"op": "edit", "name": "journal.jsonl", "old": '"i":2,', "new": '"i":9,'}, _append("allow"), {"op": "snapshot"}])
    add("session_counts_ride_the_prefix", "s85", [
        _append("allow"), _append("refuse"), {"op": "session_counts"}, _append("refuse"), {"op": "session_counts"},
        {"op": "write", "name": "journal.prefix", "hex": b"x".hex()}, {"op": "session_counts"}, _append("allow"),
        {"op": "session_counts"}, {"op": "snapshot"}], fold=True)
    add("a_run_without_a_fold_keeps_no_counts", "s86", [_append("allow"), {"op": "session_counts"}])


def _chained_file_cases(add, sandboxed, profile_sha):
    add("observations_are_bound_to_a_sandboxed_receipt", "s90", [
        _append("allow", extras=sandboxed), _append("allow"),
        {"op": "observe", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "observed": {"n": 1}},
        {"op": "observe", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "observed": {"backend": "bwrap"}},
        {"op": "observe", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "observed": {"backend": "landlock"}},
        {"op": "observe", "receipt": 1, "image_sha256": "@image@", "profile_sha256": profile_sha, "observed": {}},
        {"op": "observe", "receipt": 0, "image_sha256": "00" * 32, "profile_sha256": profile_sha, "observed": {}},
        {"op": "observe", "receipt": 0, "image_sha256": "@image@", "profile_sha256": HEX, "observed": {}},
        {"op": "observe", "receipt": 9, "image_sha256": "@image@", "profile_sha256": profile_sha, "observed": {}},
        {"op": "observations"}, {"op": "verify_observations"}])
    add("a_changed_observation_is_corrupt", "s91", [
        _append("allow", extras=sandboxed),
        {"op": "observe", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "observed": {"n": 1}},
        {"op": "edit", "name": "observations.jsonl", "old": '"n":1', "new": '"n":2'}, {"op": "observations"},
        {"op": "verify_observations"}])
    add("an_unfinished_observation_is_corrupt", "s92", [
        _append("allow", extras=sandboxed),
        {"op": "observe", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "observed": {}},
        {"op": "truncate_by", "name": "observations.jsonl", "bytes": 1}, {"op": "observations"}])
    add("outcomes_from_the_hook_and_the_runner", "s93", [
        _append("allow", extras={**sandboxed, "tool_use_id": "toolu_a"}), _append("escalate", extras={"tool_use_id": "toolu_b"}),
        _append("refuse", extras={"tool_use_id": "toolu_c"}), _append("allow", extras={"tool_use_id": "toolu_d"}),
        {"op": "hook", "tool_use_id": "toolu_a", "event": "PostToolUse", "tool": "Bash"},
        {"op": "hook", "tool_use_id": "toolu_a", "event": "PostToolUse", "tool": "Bash"},
        {"op": "hook", "tool_use_id": "toolu_b", "event": "PostToolUseFailure", "tool": "Edit", "failure": "interrupted"},
        {"op": "hook", "tool_use_id": "toolu_c", "event": "PostToolUse", "tool": "Read"},
        {"op": "hook", "tool_use_id": "toolu_zz", "event": "PostToolUse", "tool": "Read"},
        {"op": "hook", "tool_use_id": None, "event": "PostToolUse", "tool": "has space"},
        {"op": "hook", "tool_use_id": "bad id", "event": "PostToolUse", "tool": 5},
        {"op": "hook", "tool_use_id": "toolu_d", "event": "PreToolUse", "tool": "Read"},
        {"op": "runner", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "returncode": 0},
        {"op": "runner", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "returncode": 1},
        {"op": "runner", "receipt": 2, "image_sha256": "@image@", "profile_sha256": profile_sha, "returncode": 0},
        {"op": "infer"}, {"op": "infer"}, {"op": "outcomes"}, {"op": "outcome_map"}, {"op": "outcome_counts"},
        {"op": "verify_outcomes"}])
    plain = {"sandbox_profile": profile_sha, "sandbox_backend": "bwrap", "sandbox_command_sha256": HEX}
    ran = {"image_sha256": "@image@", "profile_sha256": profile_sha, "returncode": 0}
    add("the_runners_own_account_of_each_call", "s98", [
        _append("allow", extras={**plain, "tool_use_id": "toolu_one"}),
        _append("allow", extras={**plain, "tool_use_id": "toolu_two", "sandbox_command_sha256": HEX_B}),
        _append("allow", extras=plain), _append("allow", extras={**plain, "tool_use_id": "toolu_four"}),
        {"op": "runner", "receipt": 0, **ran, "tool_use_id": "toolu_one", "command_sha256": HEX},
        {"op": "runner", "receipt": 1, **ran, "tool_use_id": "toolu_two", "command_sha256": HEX_B, "returncode": 2},
        {"op": "runner", "receipt": 0, **ran, "tool_use_id": "toolu_one", "command_sha256": HEX},
        {"op": "runner", "receipt": 2, **ran, "command_sha256": HEX},
        {"op": "runner", "receipt": 3, **ran, "tool_use_id": "toolu_four", "command_sha256": "short"},
        {"op": "runner", "receipt": 3, **ran, "tool_use_id": "bad id", "command_sha256": HEX},
        {"op": "outcomes"}, {"op": "verify_outcomes"}])
    add("a_runner_that_timed_out_failed", "s94", [
        _append("allow", extras=sandboxed),
        {"op": "runner", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "returncode": 0, "timed_out": True},
        {"op": "outcomes"}, {"op": "outcome_counts"}])
    add("a_changed_outcome_is_corrupt", "s95", [
        _append("allow", extras={"tool_use_id": "toolu_a"}),
        {"op": "hook", "tool_use_id": "toolu_a", "event": "PostToolUse", "tool": "Bash"},
        {"op": "edit", "name": "outcomes.jsonl", "old": '"tool":"Bash"', "new": '"tool":"Edit"'}, {"op": "outcomes"},
        {"op": "verify_outcomes"}])
    add("two_outcomes_of_one_source_for_one_receipt_are_corrupt", "s97", [
        _append("allow", extras={"tool_use_id": "toolu_a"}),
        {"op": "hook", "tool_use_id": "toolu_a", "event": "PostToolUse", "tool": "Bash"}, {"op": "forge_duplicate"},
        {"op": "outcomes"}, {"op": "verify_outcomes"}])
    add("an_outcome_that_names_another_decision_is_corrupt", "s96", [
        _append("allow", extras={"tool_use_id": "toolu_a"}), _append("escalate", extras={"tool_use_id": "toolu_b"}),
        {"op": "hook", "tool_use_id": "toolu_a", "event": "PostToolUse", "tool": "Bash"},
        {"op": "edit", "name": "journal.jsonl", "old": '"target":"allow"', "new": '"target":"escalate_175"'},
        {"op": "verify_outcomes"}])


def _seal_cases(add, sandboxed, profile_sha):
    add("sealing_is_a_function_of_the_journal", "s100", [
        *_sealed_run_ops(), {"op": "summary"}, {"op": "is_open"}, {"op": "seal"}, {"op": "summary"}, {"op": "is_open"},
        {"op": "seal", "time_us": SEAL_TIME_US + 5}, {"op": "verify", "seal": False}])
    add("a_later_receipt_makes_the_seal_behind", "s101", [
        *_sealed_run_ops(), {"op": "seal"}, _append("allow"), {"op": "summary"}, {"op": "is_open"},
        {"op": "verify", "seal": False}, {"op": "seal", "time_us": SEAL_TIME_US + 9}, {"op": "summary"},
        {"op": "verify", "seal": False}])
    add("verify_seals_an_open_run", "s102", [*_sealed_run_ops(), {"op": "verify"}, {"op": "verify"}])
    add("verify_recovers_a_torn_tail", "s103", [
        *_sealed_run_ops(), {"op": "tail", "hex": b'{"i":3,"rea'.hex()}, {"op": "verify"}, {"op": "snapshot"}])
    add("a_seal_missing_its_root_statement_is_partial", "s104", [
        *_sealed_run_ops(), {"op": "seal"}, {"op": "delete", "name": "receipts.roots.jsonl"}, {"op": "summary"},
        {"op": "verify", "seal": False}, {"op": "verify"}, {"op": "summary"}])
    add("a_changed_sealed_file_is_diverged", "s105", [
        *_sealed_run_ops(), {"op": "seal"},
        {"op": "edit", "name": "receipts.jsonl", "old": '"decider":"python"', "new": '"decider":"rust"'}, {"op": "summary"},
        {"op": "verify", "seal": False}])
    add("a_mark_changed_after_the_seal_fails_verify", "s106", [
        _append("allow", extras=EXTRA_KINDS["tool_use_id"]), {"op": "seal"},
        {"op": "edit", "name": "journal.jsonl", "old": "toolu_01ABC-def", "new": "toolu_01ABC-xyz"},
        {"op": "verify", "seal": False}])
    add("an_outcome_cut_after_the_seal_fails_verify", "s107", [
        _append("allow", extras={"tool_use_id": "toolu_a"}),
        {"op": "hook", "tool_use_id": "toolu_a", "event": "PostToolUse", "tool": "Bash"}, {"op": "seal"},
        {"op": "verify", "seal": False}, {"op": "delete", "name": "outcomes.jsonl"}, {"op": "verify", "seal": False}])
    add("an_outcome_added_after_the_seal_still_verifies", "s108", [
        _append("allow", extras={"tool_use_id": "toolu_a"}), _append("allow", extras={"tool_use_id": "toolu_b"}),
        {"op": "hook", "tool_use_id": "toolu_a", "event": "PostToolUse", "tool": "Bash"}, {"op": "seal"},
        {"op": "hook", "tool_use_id": "toolu_b", "event": "PostToolUse", "tool": "Bash"}, {"op": "verify", "seal": False}])
    add("observations_and_outcomes_are_sealed_by_count_and_hash", "s109", [
        _append("allow", extras={**sandboxed, "tool_use_id": "toolu_a"}),
        {"op": "observe", "receipt": 0, "image_sha256": "@image@", "profile_sha256": profile_sha, "observed": {"n": 1}},
        {"op": "hook", "tool_use_id": "toolu_a", "event": "PostToolUse", "tool": "Bash"}, {"op": "seal"},
        {"op": "verify", "seal": False}, {"op": "delete", "name": "observations.jsonl"}, {"op": "verify", "seal": False}])
    add("a_session_id_that_is_not_a_file_name", "not a/safe id", [_append("allow"), _append("refuse"), {"op": "runs"},
                                                                  {"op": "verify"}])
    add("a_session_id_that_ends_in_a_line_feed", "line\n", [_append("allow"), {"op": "runs"}, {"op": "snapshot"}])
    add("a_small_run_is_sealed_and_verified", "s110", [_append("allow") for _ in range(3)] + [
        {"op": "snapshot"}, {"op": "seal"}, {"op": "verify", "seal": False}])


def dir_name_cases():
    from prismpath.ledgers import run_store
    names = ["s1", "a.b-c_d", ".", "..", ".hidden", "-lead", "a/b", "a b", "x" * 128, "x" * 129, "end\n", "end\n\n", "\n", "é", "x-0", "s1\n", "a.b-c_d\n"]
    return [{"session": name, "name": run_store.run_dir_name(name)} for name in names]


def extras_cases():
    """Whole journal lines, each with Python's verdict of `Extras.valid`."""
    from prismpath.ledgers import run_store
    base = {"i": 0, "reading": "00", "receipt": {}}
    digest = "ab" * 32
    candidates = [
        ("a bare line", {}), ("the required members", base), ("a format member", {**base, "format": "prismpath.journal-line/1"}),
        ("an unknown member", {**base, "zzz": 1}), ("a missing receipt", {"i": 0, "reading": "00"}),
        ("a route digest", {**base, "routes_sha256": digest}), ("an upper case digest", {**base, "routes_sha256": digest.upper()}),
        ("a short digest", {**base, "hosts_sha256": "ab"}), ("a digest that is a number", {**base, "hosts_sha256": 5}),
        ("a sandbox", {**base, "sandbox": {"profile_sha256": digest}}),
        ("a sandbox with a backend", {**base, "sandbox": {"profile_sha256": digest, "backend": "landlock"}}),
        ("a sandbox with another backend", {**base, "sandbox": {"profile_sha256": digest, "backend": "docker"}}),
        ("a sandbox with a stray member", {**base, "sandbox": {"profile_sha256": digest, "x": 1}}),
        ("a sandbox that is not an object", {**base, "sandbox": "x"}),
        ("a tool use id", {**base, "tool_use_id": "toolu_01"}), ("a tool use id with a space", {**base, "tool_use_id": "a b"}),
        ("a tool use id ending in a line feed", {**base, "tool_use_id": "abc\n"}),
        ("a tool use id of two line feeds", {**base, "tool_use_id": "abc\n\n"}),
        ("an empty tool use id", {**base, "tool_use_id": ""}), ("a long tool use id", {**base, "tool_use_id": "a" * 128}),
        ("a too long tool use id", {**base, "tool_use_id": "a" * 129}), ("a number tool use id", {**base, "tool_use_id": 5}),
        ("uncovered flags", {**base, "uncovered": ["--allow-host", "--ro"]}),
        ("uncovered out of order", {**base, "uncovered": ["--ro", "--allow-host"]}),
        ("uncovered with a repeat", {**base, "uncovered": ["--ro", "--ro"]}),
        ("uncovered with a stranger", {**base, "uncovered": ["--nope"]}), ("uncovered empty", {**base, "uncovered": []}),
        ("a short grant id", {**base, "grant": {"grant_id": "12" * 16, "grant_sha256": digest}}),
        ("a long grant id", {**base, "grant": {"grant_id": "12" * 32, "grant_sha256": digest}}),
        ("a grant id of the wrong length", {**base, "grant": {"grant_id": "12" * 20, "grant_sha256": digest}}),
        ("a grant with a stray member", {**base, "grant": {"grant_id": "12" * 16, "grant_sha256": digest, "x": 1}}),
        ("a zone question count", {**base, "zone_questions": 3}), ("a negative zone question count", {**base, "zone_questions": -1}),
        ("a boolean zone question count", {**base, "zone_questions": True}),
        ("the holding enforcement point", {**base, "enforcement_point": "mcp-proxy"}),
        ("another enforcement point", {**base, "enforcement_point": "gateway"}),
        ("a zone hold that is held", {**base, "zone_hold": {"state": "held", "protected": 1, "lagging": 0, "held": 1, "linked": ["a", "b"]}}),
        ("a zone hold with unsorted links", {**base, "zone_hold": {"state": "held", "protected": 1, "lagging": 0, "held": 1, "linked": ["b", "a"]}}),
        ("a zone hold with repeated links", {**base, "zone_hold": {"state": "held", "protected": 1, "lagging": 0, "held": 1, "linked": ["a", "a"]}}),
        ("a zone hold with an empty link", {**base, "zone_hold": {"state": "held", "protected": 1, "lagging": 0, "held": 1, "linked": [""]}}),
        ("a zone hold unknown", {**base, "zone_hold": {"state": "unknown", "why": "no index"}}),
        ("a zone hold unknown with no reason", {**base, "zone_hold": {"state": "unknown", "why": ""}}),
        ("a zone hold with too long a reason", {**base, "zone_hold": {"state": "unknown", "why": "x" * 301}}),
        ("a zone hold with a boolean count", {**base, "zone_hold": {"state": "held", "protected": True, "lagging": 0, "held": 1, "linked": []}}),
        ("a zone unknown", {**base, "zone_unknown": [{"reason": "r", "name": None, "direction": "added"}]}),
        ("a zone unknown with another direction", {**base, "zone_unknown": [{"reason": "r", "name": None, "direction": "sideways"}]}),
        ("an empty zone unknown", {**base, "zone_unknown": []}),
        ("zone contracts", {**base, "zone_contracts": [{"statement": "s", "state": "broken", "used": True, "breaks": True, "what": "w"}]}),
        ("a zone contract in another state", {**base, "zone_contracts": [{"statement": "s", "state": "maybe", "used": True, "breaks": True, "what": None}]}),
        ("engine disagreements", {**base, "engine_disagreements": [{"engine": "e", "edges": []}]}),
        ("an engine disagreement edge with a negative line", {**base, "engine_disagreements": [{"engine": "e", "edges": [{"caller": "a", "call": "b", "file": "f", "line": -1, "col": 0, "target": "t"}]}]}),
        ("a broker", {**base, "broker": {"agent": "claude", "attached": False, "check": "none", "route_class": "model", "bound": []}}),
        ("a broker attached with nothing bound", {**base, "broker": {"agent": "claude", "attached": True, "check": "ok", "route_class": "model", "bound": []}}),
        ("a broker with a refusal", {**base, "broker": {"agent": "claude", "attached": False, "check": "none", "route_class": "model", "bound": [], "refused": "policy"}}),
        ("a broker with an upper case name", {**base, "broker": {"agent": "Claude", "attached": False, "check": "none", "route_class": "model", "bound": []}}),
        ("a broker with an attestation", {**base, "broker": {"agent": "a", "attached": False, "check": "none", "route_class": "m", "bound": [], "attestation": "none"}}),
        ("a broker with another attestation", {**base, "broker": {"agent": "a", "attached": False, "check": "none", "route_class": "m", "bound": [], "attestation": "x"}}),
    ]
    return [{"name": name, "entry": entry, "valid": run_store.Extras.valid(entry)} for name, entry in candidates]


def governor_cases():
    """Governor scenarios: a scripted policy, a journal, and the decisions asked of it."""
    verdicts = {"read": ("allow", None, None, {"verdict": "route", "target": "allow"}),
                "ask": ("escalate", "route:contract-violation", 37, {"verdict": "route", "target": "escalate_174"}),
                "deny": ("refuse", "route:no-matching-edge", 14, {"verdict": "refuse", "cause": "route:no-matching-edge", "code": 14})}
    table = {name: {"kind": kind, "cause": cause, "cause_code": code, "verdict": verdict}
             for name, (kind, cause, code, verdict) in verdicts.items()}
    cases = [
        ("decide_three", {"journal": "run", "steps": [{"decide": {"tool": "read"}}, {"decide": {"tool": "ask"}}, {"decide": {"tool": "deny"}}]}),
        ("decide_with_extras", {"journal": "run", "steps": [{"decide": {"tool": "read"}, "extras": EXTRA_KINDS["tool_use_id"]}]}),
        ("a_reading_that_cannot_be_decided", {"journal": "run", "steps": [{"decide": {"tool": "boom"}}, {"decide": {"tool": "read"}}]}),
        ("a_subject_in_the_failure", {"journal": "run", "steps": [{"decide": {"tool": "boom"}, "subject": "hook call"}]}),
        ("a_receipt_that_cannot_be_written", {"journal": "broken", "steps": [{"decide": {"tool": "read"}}, {"decide": {"tool": "deny"}}]}),
        ("a_journal_that_cannot_open", {"journal": "lazy_fails", "steps": [{"decide": {"tool": "read"}}, {"opened": True}]}),
        ("a_journal_opens_at_the_first_receipt", {"journal": "lazy", "steps": [{"opened": True}, {"decide": {"tool": "boom"}}, {"opened": True}, {"decide": {"tool": "read"}}, {"opened": True}]}),
        ("a_proposal_is_one_policy_call_again", {"journal": "run", "steps": [
            {"govern": {"tool": "read"}}, {"govern": {"tool": "read"}, "propose_decision": "deny"}, {"govern": {"tool": "boom"}}]}),
        ("a_stale_append_decides_again", {"journal": "run", "steps": [
            {"decide": {"tool": "read"}},
            {"govern": {"tool": "ask"}, "state": [[None, 0], [None, 1]]}]}),
        ("a_stale_append_past_the_attempts_is_a_refusal", {"journal": "run", "attempts": 3, "steps": [
            {"decide": {"tool": "read"}},
            {"govern": {"tool": "ask"}, "state": [[None, 0], [None, 0], [None, 0], [None, 0]]}, {"decide": {"tool": "deny"}}]}),
        ("a_state_with_no_expectation_appends", {"journal": "run", "steps": [{"govern": {"tool": "read"}, "state": [[None, None]]}]}),
    ]
    return table, [{"name": name, **spec} for name, spec in cases]


class ScriptedPolicy:
    def __init__(self, table):
        self.table = table

    def reading_bytes(self, reading):
        from prismpath.kernel import canon2
        return canon2.dumps(reading)

    def decide(self, raw):
        from prismpath.kernel import canon2
        from prismpath.kernel.decision import Decision
        tool = canon2.loads(raw)["tool"]
        if tool == "boom":
            raise ValueError("cannot")
        entry = self.table[tool]
        return Decision(entry["kind"], entry["cause"], entry["cause_code"], entry["verdict"])


class BrokenJournal:
    def append(self, *_args, **_kwargs):
        raise OSError("disk full")


def _outcome_view(outcome):
    return {"kind": outcome.kind, "cause": outcome.cause, "cause_code": outcome.cause_code, "receipt": outcome.receipt,
            "failure": outcome.failure, "reading": outcome.reading.hex() if outcome.reading is not None else None}


def run_governor_case(case, table, work: Path, image: bytes):
    from prismpath.ledgers import run_store
    from prismpath.onion import governor as gov
    policy = ScriptedPolicy(table)
    store = run_store.RunStore(work / "runs")
    kind = case["journal"]
    opened = []

    def open_run():
        opened.append(1)
        if kind == "lazy_fails":
            raise OSError("read only")
        return store.open("g", image)
    if kind == "run":
        governor = gov.Governor(policy, store.open("g", image), attempts=case.get("attempts", gov.STATE_ATTEMPTS))
    elif kind == "broken":
        governor = gov.Governor(policy, BrokenJournal())
    else:
        governor = gov.Governor(policy, open_run)
    results = []
    for step in case["steps"]:
        if "opened" in step:
            results.append({"opened": bool(opened) if kind != "run" else True})
        elif "decide" in step:
            outcome = governor.decide(step["decide"], extras=_extras_of(step["extras"]) if "extras" in step else None,
                                      subject=step.get("subject", "reading"))
            results.append(_outcome_view(outcome))
        else:
            results.append(_govern(governor, policy, step, gov))
    files = {}
    directory = work / "runs" / "g"
    if directory.exists():
        files = {path.name: _file_view(path.read_bytes()) for path in sorted(directory.iterdir()) if path.is_file() and path.name != "lock"}
    return {"results": results, "files": files}


def _govern(governor, policy, step, gov):
    script = list(step.get("state", []))
    reading = step["govern"]

    def propose(_fields):
        raw = policy.reading_bytes(reading)
        try:
            decision = policy.decide(raw)
        except ValueError as error:
            raise RuntimeError(str(error))
        if "propose_decision" in step:
            decision = policy.decide(policy.reading_bytes({"tool": step["propose_decision"]}))
        return gov.Proposal(raw, decision)

    def state():
        fields, held = script.pop(0)
        return fields, held
    try:
        outcome = governor.govern(propose, state=state if step.get("state") else None)
    except RuntimeError as error:
        return {"raised": str(error)}
    return _outcome_view(outcome)


def build():
    policy = _policy()
    image = policy.image
    from prismpath.kernel import core_render
    flow, why = core_render.flow_of(image)
    assert why is None
    profile_sha = hashlib.sha256(b"a sandbox profile").hexdigest()
    other_image = image + b" "
    doc = {"format": "prismpath.run-store-corpus/1", "seeds": SEEDS, "seal_time_us": SEAL_TIME_US,
           "image": {"hex": image.hex(), "flow": flow, "sha256": hashlib.sha256(image).hexdigest()},
           "other_image_hex": other_image.hex(),
           "readings": {}, "dir_names": dir_name_cases(), "extras": extras_cases(), "cases": [], "governor": {}}
    for name in READINGS:
        raw, verdict = _reading(name)
        doc["readings"][name] = {"hex": raw.hex(), "verdict": verdict}
    sha = hashlib.sha256(image).hexdigest()
    with tempfile.TemporaryDirectory() as raw_home:
        home = os.environ.get("HOME")
        os.environ["HOME"] = raw_home
        try:
            for name, spec in run_case_specs(profile_sha):
                spec = json.loads(json.dumps(spec).replace("@image@", sha))
                work = Path(raw_home) / "cases" / name
                work.mkdir(parents=True)
                case = Case(spec, work, image, {"other": other_image, "same": image})
                spec["name"] = name
                spec["expect"] = {"results": case.run_ops(), "files": case.files()}
                doc["cases"].append(spec)
            table, governor = governor_cases()
            doc["governor"] = {"policy": table, "cases": []}
            for case in governor:
                work = Path(raw_home) / "governor" / case["name"]
                work.mkdir(parents=True)
                case["expect"] = run_governor_case(case, table, work, image)
                doc["governor"]["cases"].append(case)
        finally:
            if home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = home
    return json.loads(json.dumps(doc, sort_keys=True))


def main() -> int:
    doc = build()
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(f"wrote {OUT}  ({len(doc['cases'])} run cases, {len(doc['governor']['cases'])} governor cases, "
          f"{len(doc['extras'])} extras, {len(doc['dir_names'])} directory names)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
