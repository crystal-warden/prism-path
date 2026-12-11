# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A governed session's receipts across processes, as one signed core run.

Each hook call of an agent is a separate short-lived process, so the receipts of a session accumulate in
a run directory, one per session id under a root the caller names (`RunStore`). A run holds:

  * `image.bin`: the policy image of the session, written once; a later call with other bytes is refused;
  * `journal.jsonl`: the open part. One canon/2 line per decided reading, `{"format", "i", "reading" (hex), "receipt"}`
    where `receipt` is exactly the `prismpath.core-receipt/1` that `evidence.EpisodeRun.record` writes and `format` is
    `prismpath.journal-line/1` (`journal_reader`). A line may carry extras beside them: `sandbox` (the profile hash and
    backend of an allowed shell call), `tool_use_id` (the id Claude Code gave the call), `grant` (the grant a gateway
    request presented), `routes_sha256` (the digest of the gateway's route table), `hosts_sha256` (the digest of the egress
    proxy's allowed host list) and `enforcement_point` (the MCP proxy, which holds an escalated call, names itself). The
    journal check binds the extras to their line (`Extras.valid` and the line's own canon/2 bytes). The sealed root covers
    only the receipts, and the manifest `run.json`, which the root statement binds by hash, names the journal's own hash
    (`journal_sha256`), so a seal puts every extra under the signature and a journal that was changed after it fails verify.
    A run sealed before that member existed has no such binding and says so;
  * `lock`: the lock file every operation takes exclusively (`fcntl.flock`);
  * `journal.prefix`: the validated-prefix record that keeps an append's cost independent of the run's length;
  * after a seal, the files `core_evidence.verify` reads, in the layout of `prismpath.ledgers.evidence`:
    `run.json`, `cases.jsonl`, `images.jsonl`, `receipts.jsonl`, `receipts.roots.jsonl`, `authority.pub`,
    `instance.pub`. No second format is defined: sealing builds them from the journal with the same
    leaves, Merkle root, image attestation and root statement as `EpisodeRun.close`.

`append` takes the lock, writes the one line with a single `write` on an append-mode descriptor, `fsync`s the
file (and the directory when the journal is new), and releases. It returns the receipt's index only after
the bytes are durable, so a receipt a caller was told about survives a crash, a kill and a power cut.

An append does not re-read the journal. `journal.prefix` records how many bytes and lines of the journal
were already validated and the digest of the last of those lines; an append under the lock checks that the
journal is at least that long and still holds that last line there, validates only the bytes after it, and
rewrites the record after its own line. So an append costs the same at the thousandth receipt as at the
first. The record is a shortcut and never evidence: it is not fsynced, and when it is absent, does not
read, or does not match the file (a shorter journal, another last line), the whole journal is validated as
before. `seal`, `is_open` and `verify` always validate every line, so a change to the trusted prefix that
an append did not look at is still refused (`RunCorrupt`) at the seal.

`seal` writes the signed root over every receipt so far. It is a function of the journal: when the sealed
files already hold exactly the journal's receipts it does nothing (sealing twice is idempotent and keeps
the earlier root statement and its time), and when more receipts were appended since (a session resumed
after its end hook), it replaces the seal with one over all of them. A run has one root statement and
one seal at a time, as the evidence layout has; the receipts themselves are never rewritten, only the
files derived from them. The seal files are written to temporary names and renamed into place, the root
statement last; a seal interrupted between renames leaves a run that `verify` rejects and the next
`seal`/`verify` call rebuilds from the journal.

Recovery. A run left open by a crashed or killed process is recovered by the next `seal` or `verify` call
(`verify` seals first when the run is open or stale). What is kept: every receipt whose `append` returned,
in order, with its reading. What is detected and not kept: a final line without its terminating newline or
that does not parse, which only a writer killed inside `append` leaves; its caller never got an index, so
no completed receipt is lost. The next operation under the lock truncates the journal to the last complete
line and appends the dropped bytes to `journal.torn` for the record, so the torn tail never sits in front
of later receipts. A damaged line anywhere else (a complete line that does not parse, wrong index, wrong
case or a receipt that is not its reading's) is not recovered from: `RunCorrupt` is raised and nothing is
dropped silently. Tampering with a sealed run is caught by `verify` (the root, the manifest and the cases
are bound to each other and to the pinned keys).

Platforms. The lock is `fcntl.flock` on Linux and macOS, which the kernel releases when the process dies,
so a killed holder never leaves the run locked. On Windows it is `msvcrt.locking` on the first byte of the
lock file (taken with a polling loop and released when the descriptor closes), which gives the same
exclusion between processes; it has not been exercised on Windows here. A platform with neither module
refuses with `RunError` rather than run unlocked.

The session fold. The validated-prefix record can also keep the session counts of the lines it covers, so a caller
that reads a session's history reads only the lines since. What those counts are is the target kind's, not the
journal's: a run is given its kind's fold (`ports.receipts.SessionFold`, the agent's is `reading.session_state.FOLD`),
and a run given none keeps no counts, which only means `session_counts` cannot be asked of it.
"""
from __future__ import annotations

import hashlib
import os
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from prismpath.kernel import canon2
from prismpath.ledgers import core_evidence, journal_reader, run_outcome_report, run_seal_files
from prismpath.ports.receipts import SessionFold

try:                                    # Linux, macOS
    import fcntl as _fcntl
    _msvcrt = None
except ImportError:                     # Windows
    _fcntl = None
    try:
        import msvcrt as _msvcrt
    except ImportError:
        _msvcrt = None

DECIDER = "python"
JOURNAL = "journal.jsonl"
TORN = "journal.torn"
PREFIX = "journal.prefix"
IMAGE = "image.bin"
OBSERVATIONS = "observations.jsonl"
OUTCOMES = "outcomes.jsonl"
JOURNAL_MEMBER = "journal_sha256"      # the one member `run.json` gains at the seal: the journal's hash
WITNESS_PIN = "witness.pub"            # the witness's raw public key a home pins, beside its instance key
OUTCOME_FORMAT = "prismpath.outcome/1"
MAX_UNBOUND_OUTCOMES = 256
MAX_TOOL_NAME = 128
HOOK_EVENTS = ("PostToolUse", "PostToolUseFailure")
OUTCOME_SOURCES = ("hook", "runner", "session-end")   # strongest first: a hook outcome wins over the runner and the session end
NO_OUTCOME = {"allow": "no outcome", "escalate": "no outcome (declined or not run)"}
OUTCOME_CLASSES = ("ran", "failed", *NO_OUTCOME.values())
UNBOUND_REASONS = ("no-tool-use-id", "no-receipt", run_outcome_report.REFUSED_REPORTED_RUN_REASON, "duplicate")
_BOUND_KEYS = {"format", "i", "source", "event", "tool", "outcome", "decision", "receipt", "receipt_sha256", "prev", "sha256"}
_UNBOUND_KEYS = {"format", "i", "source", "event", "tool", "outcome", "reason", "prev", "sha256"}
_OPTIONAL_OUTCOME_KEYS = {"tool_use_id", "failure"}
_TOOL_USE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
LOCK = "lock"
_SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")



_HEX64 = re.compile(r"[0-9a-f]{64}")
# Digests of a launcher or server argument that is not part of the signed policy: the gateway's route table
# (`routes_sha256`) and the egress proxy's allowed host list (`hosts_sha256`).
BOUND_DIGESTS = ("routes_sha256", "hosts_sha256")
# The enforcement points that hold an escalated request with no person to ask and name themselves on a journal line
# (`Extras.enforcement_point`). The gateway is told apart by its route table digest, which only it records.
HOLDING_ENFORCEMENT_POINTS = ("mcp-proxy",)
# The `prismpath agent run` flags that change what a run allows by a value no signature names (`Extras.uncovered`).
UNCOVERED_FLAGS = ("--allow-host", "--local-model", "--max-processes", "--ro")
_GRANT_ID = re.compile(r"[0-9a-f]{32}(?:[0-9a-f]{32})?")     # an older grant's id, or a grant envelope's id


_DISAGREEMENT_EDGE_KEYS = {"caller", "call", "file", "line", "col", "target"}


def _valid_engine_disagreements(items: Any) -> bool:
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if not isinstance(item, dict) or set(item) != {"engine", "edges"}:
            return False
        if not isinstance(item["engine"], str) or not item["engine"]:
            return False
        edges = item["edges"]
        if not isinstance(edges, list):
            return False
        for edge in edges:
            if not isinstance(edge, dict) or set(edge) != _DISAGREEMENT_EDGE_KEYS:
                return False
            if any(not isinstance(edge[k], str) for k in ("caller", "call", "file", "target")):
                return False
            if any(isinstance(edge[k], bool) or not isinstance(edge[k], int) or edge[k] < 0 for k in ("line", "col")):
                return False
    return True


ZONE_CONTRACT_STATES = ("holds", "broken", "unchecked", "unbound", "unknown")


_BROKER_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_BROKER_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]{1,64}")
BROKER_CHECKS = ("ok", "none", "malformed", "unknown-key", "revoked", "expired", "stale", "bad-signature", "replay")
BROKER_REFUSALS = ("policy", "not-bound", "store-unreadable", "secret-absent")


def broker_record(agent: str, check: str, route_class: str, bound, attached: bool, refused: Optional[str],
                  key: Optional[str] = None, attestation: Optional[str] = None) -> Dict[str, Any]:
    """The `broker` extra of a gateway request under a policy that reads `agent`: the agent and why its signature
    read so, the enrolled key's id and attestation, the route class, each (role, secret, header) the agent's roles
    bind there, by name, whether the secrets were attached and, when the request went without them, why. Never a
    secret's value."""
    out: Dict[str, Any] = {"agent": agent, "attached": bool(attached), "bound": [dict(one) for one in bound],
                           "check": check, "route_class": route_class}
    if refused is not None:
        out["refused"] = refused
    if key is not None:
        out["key"] = key
    if attestation is not None:
        out["attestation"] = attestation
    return out


def _valid_broker(item: Any) -> bool:
    if not isinstance(item, dict) or not {"agent", "attached", "bound", "check", "route_class"} <= set(item) \
            <= {"agent", "attached", "bound", "check", "route_class", "refused", "key", "attestation"}:
        return False
    if not isinstance(item["agent"], str) or not _BROKER_NAME.fullmatch(item["agent"]):
        return False
    if item["check"] not in BROKER_CHECKS or not isinstance(item["attached"], bool):
        return False
    if not isinstance(item["route_class"], str) or not _BROKER_NAME.fullmatch(item["route_class"]):
        return False
    bound = item["bound"]
    if not isinstance(bound, list) or not all(
            isinstance(one, dict) and set(one) == {"header", "role", "secret"}
            and isinstance(one["role"], str) and _BROKER_NAME.fullmatch(one["role"])
            and isinstance(one["secret"], str) and _BROKER_NAME.fullmatch(one["secret"])
            and isinstance(one["header"], str) and _BROKER_HEADER.fullmatch(one["header"]) for one in bound):
        return False
    if "refused" in item and item["refused"] not in BROKER_REFUSALS:
        return False
    if item["attached"] and ("refused" in item or not bound):
        return False
    if "key" in item and not (isinstance(item["key"], str) and _HEX64.fullmatch(item["key"])):
        return False
    return "attestation" not in item or item["attestation"] == "none"


def _valid_zone_contracts(items: Any) -> bool:
    """`zone_contracts`: a non empty list of `{"statement", "state", "used", "breaks", "what"}`, each statement a name,
    its state one of `ZONE_CONTRACT_STATES`, `used` and `breaks` booleans and `what` a text or null."""
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if not isinstance(item, dict) or set(item) != {"statement", "state", "used", "breaks", "what"}:
            return False
        if not isinstance(item["statement"], str) or not item["statement"] or \
                item["state"] not in ZONE_CONTRACT_STATES:
            return False
        if not isinstance(item["used"], bool) or not isinstance(item["breaks"], bool):
            return False
        if item["what"] is not None and not isinstance(item["what"], str):
            return False
    return True


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _valid_zone_hold(item: Any) -> bool:
    """`zone_hold`: `{"state": "held", "protected", "lagging", "held", "linked"}` with three counts and a sorted list
    of paths, or `{"state": "unknown", "why"}` with a text."""
    if not isinstance(item, dict):
        return False
    if item.get("state") == "unknown":
        return set(item) == {"state", "why"} and isinstance(item["why"], str) and 0 < len(item["why"]) <= 300
    if item.get("state") != "held" or set(item) != {"state", "protected", "lagging", "held", "linked"}:
        return False
    linked = item["linked"]
    return (_count(item["protected"]) and _count(item["lagging"]) and _count(item["held"]) and isinstance(linked, list)
            and len(linked) <= 16
            and all(isinstance(path, str) and path for path in linked) and linked == sorted(linked))


def _valid_zone_unknown(items: Any) -> bool:
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if not isinstance(item, dict) or set(item) != {"reason", "name", "direction"}:
            return False
        if not isinstance(item["reason"], str) or not item["reason"]:
            return False
        if item["name"] is not None and not isinstance(item["name"], str):
            return False
        if item["direction"] not in (None, "forward", "reverse", "added"):
            return False
    return True


@dataclass(frozen=True)
class Extras:
    """What a journal line carries beside its reading and receipt. Each field is optional and is kept on the line
    only when given, so a next kind of extra is a field here, a key in `KEYS` and a check in `valid`, not another
    parameter of `Run.append`.

    `sandbox_profile` is the SHA-256 of the sandbox profile the allowed call was rewritten to run under, kept beside
    the receipt (the receipt is exactly `prismpath.core-receipt/1`, which has no such field), so it is bound to the
    line by the journal's own check and is not part of the sealed root. `sandbox_backend` (`bwrap` or `landlock`)
    is the per call sandbox the hook had the call rewritten to run in; a line that has none was written before the
    backend was recorded and means bwrap. `tool_use_id`, the id Claude Code gave the call, is kept the same way, so
    the PostToolUse outcome of that call can be bound to this receipt (`Run.outcome_of_hook`); a value that is not
    shaped like an id is left off. `grant` is the `{"grant_id", "grant_sha256"}` of the grant a gateway request
    presented. `routes_sha256` and `hosts_sha256` are the digests of the gateway's route table and of the egress
    proxy's allowed host list, so that `verify` reports which table or list the receipts were decided under.
    `uncovered` names the `prismpath agent run` flags the signed policy does not cover (`UNCOVERED_FLAGS`) that the
    run was started with, so a receipt decided in a run the policy does not fully describe says so on its line.
    `engine_disagreements` records each Context Cloud second engine that disagreed with the answer and the edges it
    disagreed on, so the disagreement is kept on the decision's journal line. `zone_unknown` records why the zone
    information point read `zone_reach` `unknown`: each reason from that information point's closed list with the question (function name and
    direction) that caused it. `zone_questions` records, for a call the zone information point read `none` for, how many questions
    it put to Context Cloud, so an audit can tell a `none` that asked forty things from one that asked two.
    `zone_hold` records, for a shell command the hook rewrote while a zone is declared, what the per call sandbox
    held of the owner's protected files (prismpath/agent/zone_hold.py): how many the zone protects, how many more were
    held because the index may lag behind them, how many paths were held and which protected files are links a hold by
    path does not cover, or that the set was not known and why.
    `zone_contracts` records, for a zone file that holds a contract, each statement's state on that call (`holds`,
    `broken`, `unchecked`, `unbound` or `unknown`), whether an answer used it, whether the change breaks it, and the
    witness or reason (`what`). `enforcement_point` names the enforcement point that decided the line when it is one that holds an
    escalated request and never forwards it (`HOLDING_ENFORCEMENT_POINTS`, the MCP proxy), so an export can say the request was
    held. `broker` records, for a gateway request under a policy that reads `agent`, the agent, the route class and the
    secrets bound there by name, and whether they were attached (`broker_record`); a secret's value is never on the
    line. Like every extra they are outside the sealed root."""
    sandbox_profile: Optional[str] = None
    sandbox_backend: Optional[str] = None
    tool_use_id: Optional[str] = None
    grant: Optional[Dict[str, str]] = None
    routes_sha256: Optional[str] = None
    hosts_sha256: Optional[str] = None
    uncovered: Optional[tuple] = None
    engine_disagreements: Optional[tuple] = None
    zone_unknown: Optional[tuple] = None
    zone_questions: Optional[int] = None
    zone_contracts: Optional[tuple] = None
    enforcement_point: Optional[str] = None
    broker: Optional[Dict[str, Any]] = None
    zone_hold: Optional[Dict[str, Any]] = None

    #: the keys a journal line may hold beside `i`, `reading` and `receipt`
    KEYS = ("sandbox", "tool_use_id", "grant", *BOUND_DIGESTS, "uncovered", "engine_disagreements", "zone_unknown",
            "zone_questions", "zone_contracts", "enforcement_point", "broker", "zone_hold")

    def apply(self, entry: Dict[str, Any]) -> None:
        """Add the given extras to the journal line `entry`."""
        if self.sandbox_profile is not None:
            entry["sandbox"] = {"profile_sha256": self.sandbox_profile}
            if self.sandbox_backend is not None:
                entry["sandbox"]["backend"] = self.sandbox_backend
        if valid_tool_use_id(self.tool_use_id):
            entry["tool_use_id"] = self.tool_use_id
        if self.grant is not None:
            entry["grant"] = {"grant_id": self.grant["grant_id"], "grant_sha256": self.grant["grant_sha256"]}
        for key in BOUND_DIGESTS:
            if getattr(self, key) is not None:
                entry[key] = getattr(self, key)
        if self.uncovered:
            entry["uncovered"] = sorted(set(self.uncovered))
        if self.engine_disagreements:
            entry["engine_disagreements"] = [
                {"engine": item["engine"], "edges": [dict(edge) for edge in item["edges"]]}
                for item in self.engine_disagreements
            ]
        if self.zone_unknown:
            entry["zone_unknown"] = [{"reason": item["reason"], "name": item["name"], "direction": item["direction"]}
                                     for item in self.zone_unknown]
        if self.zone_questions is not None:
            entry["zone_questions"] = int(self.zone_questions)
        if self.zone_contracts:
            entry["zone_contracts"] = [{k: item[k] for k in ("statement", "state", "used", "breaks", "what")}
                                       for item in self.zone_contracts]
        if self.enforcement_point is not None:
            entry["enforcement_point"] = self.enforcement_point
        if self.broker is not None:
            entry["broker"] = dict(self.broker)
        if self.zone_hold is not None:
            entry["zone_hold"] = dict(self.zone_hold)

    @staticmethod
    def valid(entry: Dict[str, Any]) -> bool:
        """A journal line holds `i`, `reading`, `receipt`, a `format` (checked by `journal_reader.parse_line`) and at most `KEYS`."""
        if not {"i", "reading", "receipt"} <= set(entry) <= {journal_reader.FORMAT_MEMBER, "i", "reading", "receipt", *Extras.KEYS}:
            return False
        if any(key in entry and not _HEX64.fullmatch(str(entry[key])) for key in BOUND_DIGESTS):
            return False
        sandbox, grant = entry.get("sandbox"), entry.get("grant")
        if "sandbox" in entry and not (isinstance(sandbox, dict)
                                       and set(sandbox) in ({"profile_sha256"}, {"profile_sha256", "backend"})
                                       and _HEX64.fullmatch(str(sandbox["profile_sha256"]))
                                       and sandbox.get("backend", "bwrap") in ("bwrap", "landlock")):
            return False
        if "tool_use_id" in entry and not valid_tool_use_id(entry["tool_use_id"]):
            return False
        uncovered = entry.get("uncovered")
        if "uncovered" in entry and not (isinstance(uncovered, list) and uncovered
                                         and uncovered == sorted(set(uncovered))
                                         and all(isinstance(flag, str) and flag in UNCOVERED_FLAGS for flag in uncovered)):
            return False
        if "grant" in entry and not (isinstance(grant, dict) and set(grant) == {"grant_id", "grant_sha256"}
                                     and _GRANT_ID.fullmatch(str(grant["grant_id"]))
                                     and _HEX64.fullmatch(str(grant["grant_sha256"]))):
            return False
        if "engine_disagreements" in entry and not _valid_engine_disagreements(entry["engine_disagreements"]):
            return False
        if "zone_unknown" in entry and not _valid_zone_unknown(entry["zone_unknown"]):
            return False
        questions = entry.get("zone_questions")
        if "zone_questions" in entry and (isinstance(questions, bool) or not isinstance(questions, int) or questions < 0):
            return False
        if "zone_contracts" in entry and not _valid_zone_contracts(entry["zone_contracts"]):
            return False
        if "enforcement_point" in entry and entry["enforcement_point"] not in HOLDING_ENFORCEMENT_POINTS:
            return False
        if "broker" in entry and not _valid_broker(entry["broker"]):
            return False
        if "zone_hold" in entry and not _valid_zone_hold(entry["zone_hold"]):
            return False
        return True


class RunError(Exception):
    """The run store cannot do what was asked (no lock available, other image, no such run)."""


class RunCorrupt(RunError):
    """The journal is damaged somewhere a killed writer cannot have damaged it."""


class RunStale(RunError):
    """An append that named how many receipts the run held when its decision was made found another count: a receipt
    was appended since (a parallel tool call), so the decision may rest on state that is no longer true."""


#: the format of an observation line, which `prismpath.agent.observe` names as its FORMAT
OBSERVATION_FORMAT = "prismpath.observation/1"


def observe_format() -> str:
    return OBSERVATION_FORMAT


def valid_tool_use_id(value: Any) -> bool:
    """Whether `value` is shaped like a Claude Code tool_use_id (`toolu_01ABC...`): 1 to 128 of letters, digits, `_`, `-`."""
    return isinstance(value, str) and _TOOL_USE_ID.fullmatch(value) is not None


def receipt_kind(receipt: Dict[str, Any]) -> str:
    """`allow`, `escalate` or `refuse`, which is what the receipt's decision says the hook answered
    (`allow`, `ask` or `deny`)."""
    if receipt.get("decision") != "route":
        return "refuse"
    target = receipt.get("target")
    return "allow" if target == "allow" else "escalate" if isinstance(target, str) and target.startswith("escalate_") else "refuse"


def _clean_tool(tool: Any) -> str:
    """A tool name as it may be kept: printable, no spaces, at most MAX_TOOL_NAME characters; anything else is empty."""
    return tool if isinstance(tool, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,%d}" % MAX_TOOL_NAME, tool) else ""


def real_outcomes(lines: List[Dict[str, Any]]) -> Dict[int, str]:
    """Receipt index to `ran` or `failed` from the bound outcome lines a hook or the runner wrote (the hook's wins)."""
    out: Dict[int, str] = {}
    for line in sorted(lines, key=lambda l: l["source"] != "runner"):      # the runner first, then the hook over it
        if line["outcome"] in ("ran", "failed"):
            out[line["receipt"]] = line["outcome"]
    return out


def outcome_counts(entries: List[Dict[str, Any]], lines: List[Dict[str, Any]]) -> Dict[str, int]:
    done = real_outcomes(lines)
    counts = {"allowed": 0, "allowed_ran": 0, "allowed_no_outcome": 0, "asked": 0, "asked_approved": 0,
              "asked_failed": 0, "asked_no_outcome": 0, "refused": 0, "failed": 0,
              "refused_reported_run": len(run_outcome_report.refused_reported_run(lines)),
              "unbound": sum(1 for l in lines if l["outcome"] == "unbound" and not run_outcome_report.is_refused_reported_run(l))}
    for entry in entries:
        kind = receipt_kind(entry["receipt"])
        if kind == "refuse":
            counts["refused"] += 1
            continue
        key, ran = ("allowed", "allowed_ran") if kind == "allow" else ("asked", "asked_approved")
        counts[key] += 1
        if entry["i"] in done:
            if done[entry["i"]] == "failed" and key == "asked":
                counts["asked_failed"] += 1         # a call the person approved that did not run to the end is not an approval that ran
            else:
                counts[ran] += 1
            counts["failed"] += done[entry["i"]] == "failed"
        else:
            counts[key + "_no_outcome"] += 1
    return counts


def run_dir_name(session: str) -> str:
    """The directory of a session: the id itself when it is a safe file name, else a digest of it."""
    return session if _SAFE.fullmatch(session) and session not in (".", "..") else "x-" + hashlib.sha256(session.encode()).hexdigest()[:32]


@contextmanager
def _locked(path: Path):
    if _fcntl is None and _msvcrt is None:
        raise RunError("this platform has no file lock, so a run cannot be shared safely between processes")
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX)
        else:                           # pragma: no cover (Windows)
            while True:
                try:
                    os.lseek(fd, 0, 0)
                    _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.005)
        yield
    finally:
        try:
            if _fcntl is None:          # pragma: no cover (Windows)
                os.lseek(fd, 0, 0)
                _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)                # releases a flock too


def _fsync_dir(path: Path) -> None:
    if os.name == "nt":                 # pragma: no cover
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_durable(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def journal_line(line: bytes, n: int, session: str, image_sha256: str) -> Dict[str, Any]:
    """Journal line `n` parsed and checked, or RunCorrupt: its canonical canon/2 spelling, its index, a receipt of
    `session` for its own reading under the image `image_sha256`, and well formed extras (`Extras.valid`). The one
    check of a line that `Run` and a read only reader (the Gemara exporter) both apply."""
    try:
        entry = journal_reader.parse_line(line)
        reading = journal_reader.reading_bytes(entry)
        receipt = journal_reader.receipt_of(entry)
        ok = (canon2.dumps(entry) == line and journal_reader.is_index(entry["i"], n) and journal_reader.is_index(receipt["idx"], n)
              and receipt["case"] == session and journal_reader.is_index(receipt["reading"], n)
              and receipt["reading_sha256"] == core_evidence.sha256_hex(reading)
              and receipt["image_sha256"] == image_sha256
              and Extras.valid(entry))
    except Exception:
        ok = False
    if not ok:
        raise RunCorrupt(f"session {session}: journal line {n} is damaged")
    return entry


def read_journal(directory: Path, session: str) -> List[Dict[str, Any]]:
    """Every line of the journal of the run in `directory`, each checked by `journal_line`, read only: no lock is
    taken and nothing is written, so a line its writer never finished is RunCorrupt here rather than cut off. A run
    with no journal has no lines."""
    directory = Path(directory)
    path = directory / JOURNAL
    if not path.exists():
        return []
    image_sha = core_evidence.sha256_hex((directory / IMAGE).read_bytes())
    data = path.read_bytes()
    if data and not data.endswith(b"\n"):
        raise RunCorrupt(f"session {session}: the journal ends in a line that was not finished")
    return [journal_line(line, n, session, image_sha) for n, line in enumerate(data.split(b"\n")[:-1])]


def journal_receipt_bytes(entries: List[Dict[str, Any]]) -> bytes:
    """The bytes `receipts.jsonl` holds when it is sealed over exactly these journal lines."""
    return b"".join(canon2.dumps(e["receipt"]) + b"\n" for e in entries)


def outcome_lines(data: bytes, session: str) -> List[Dict[str, Any]]:
    """The lines of an outcomes file's bytes, each checked for its own hash, its place in the chain, its format and
    its shape, or RunCorrupt. (Whether each is bound to the journal is `check_outcomes`.)"""
    if data and not data.endswith(b"\n"):
        raise RunCorrupt(f"session {session}: the outcomes file ends in a line that was not finished")
    out: List[Dict[str, Any]] = []
    prev = ""
    for n, line in enumerate(data.split(b"\n")[:-1]):
        try:
            entry = canon2.loads(line)
            body = {k: v for k, v in entry.items() if k != "sha256"}
            keys = set(entry)
            bound = entry["outcome"] != "unbound"
            required = _BOUND_KEYS if bound else _UNBOUND_KEYS
            ok = (canon2.dumps(entry) == line and entry["format"] == OUTCOME_FORMAT and journal_reader.is_index(entry["i"], n)
                  and entry["prev"] == prev and entry["sha256"] == core_evidence.sha256_hex(canon2.dumps(body))
                  and required <= keys <= required | _OPTIONAL_OUTCOME_KEYS
                  and entry["source"] in OUTCOME_SOURCES and entry["outcome"] in OUTCOME_CLASSES + ("unbound",)
                  and isinstance(entry["tool"], str) and len(entry["tool"]) <= MAX_TOOL_NAME
                  and ("tool_use_id" not in entry or valid_tool_use_id(entry["tool_use_id"]))
                  and (bound or entry["reason"] in UNBOUND_REASONS))
        except Exception:
            ok = False
        if not ok:
            raise RunCorrupt(f"session {session}: outcome {n} is damaged")
        prev = entry["sha256"]
        out.append(entry)
    return out


def check_outcomes(lines: List[Dict[str, Any]], entries: List[Dict[str, Any]], session: str) -> int:
    """Check outcome lines (`outcome_lines`) against the journal lines `entries` and return how many there are, or
    RunCorrupt. What `Run.verify_outcomes` checks, as a function of the two files' contents."""
    if not lines:
        return 0
    seen = set()
    unbound = 0
    for line in lines:
        where = f"session {session}: outcome {line['i']}"
        if line["outcome"] == "unbound":
            unbound += 1
            if unbound > MAX_UNBOUND_OUTCOMES:
                raise RunCorrupt(f"{where} is past the cap on unbound events")
            continue
        n = line["receipt"]
        if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n < len(entries):
            raise RunCorrupt(f"{where} names receipt {n}, which does not exist")
        journal, receipt = entries[n], entries[n]["receipt"]
        if line["receipt_sha256"] != core_evidence.sha256_hex(canon2.dumps(receipt)):
            raise RunCorrupt(f"{where} is not about the receipt it names")
        kind = receipt_kind(receipt)
        if kind == "refuse" or line["decision"] != kind:
            raise RunCorrupt(f"{where} does not match the decision of the receipt it names")
        if line.get("tool_use_id") != journal.get("tool_use_id"):
            raise RunCorrupt(f"{where} carries a tool_use_id that is not the receipt's")
        if (line["source"] == "session-end") != (line["outcome"] in NO_OUTCOME.values()):
            raise RunCorrupt(f"{where} has an outcome that does not fit its source")
        if line["source"] == "session-end" and line["outcome"] != NO_OUTCOME[kind]:
            raise RunCorrupt(f"{where} has a no outcome line that does not fit the decision")
        if (line["source"], n) in seen:
            raise RunCorrupt(f"{where} is a second {line['source']} outcome for receipt {n}")
        seen.add((line["source"], n))
    return len(lines)


class Run:
    """One session's run directory."""

    def __init__(self, directory: Path, session: str, fold: Optional[SessionFold] = None):
        self.dir, self.session = Path(directory), session
        self.fold = fold                # the kind's session fold, or None to keep no session counts

    # ------------------------------------------------------------------ open
    @classmethod
    def open(cls, root: Path, session: str, image: bytes, fold: Optional[SessionFold] = None) -> "Run":
        """The run of `session` under `root`, created with `image` when new. The image of an existing run
        must be the same bytes: one session is decided by one policy."""
        if not session:
            raise RunError("a run needs a session id")
        run = cls(Path(root) / run_dir_name(session), session, fold)
        run.dir.mkdir(parents=True, exist_ok=True)
        with _locked(run.dir / LOCK):
            path = run.dir / IMAGE
            if path.exists():
                if path.read_bytes() != image:
                    raise RunError(f"session {session}: the run was begun with another policy image")
            else:
                _write_durable(path, image)
                _fsync_dir(run.dir)
        return run

    @classmethod
    def existing(cls, root: Path, session: str, fold: Optional[SessionFold] = None) -> "Run":
        run = cls(Path(root) / run_dir_name(session), session, fold)
        if not (run.dir / IMAGE).exists():
            raise RunError(f"no run for session {session}")
        return run

    # ------------------------------------------------------------ the journal
    def _prefix(self) -> Optional[Dict[str, Any]]:
        """The validated-prefix record, or None when it is absent or does not read."""
        try:
            record = canon2.loads((self.dir / PREFIX).read_bytes())
            if (set(record) - {"state"} == {"bytes", "count", "last", "last_len"} and all(
                    isinstance(record[k], int) and not isinstance(record[k], bool) for k in ("bytes", "count", "last_len"))
                    and isinstance(record["last"], str) and 0 < record["last_len"] <= record["bytes"]
                    and record["count"] > 0 and ("state" not in record or self._counts_ok(record["state"]))):
                return record
        except Exception:   # noqa: BLE001 - a record that does not read is only a missed shortcut
            pass
        return None

    def _zero(self) -> Optional[Dict[str, int]]:
        """The counts of a journal with no line, or None for a run with no fold."""
        return dict(self.fold.zero) if self.fold is not None else None

    def _counts_ok(self, state: Any) -> bool:
        """A validated-prefix record's session counts are shaped as the fold's are. A run with no fold reads none of
        them, so it takes a record that has them as it takes one that has none."""
        return self.fold is None or self.fold.valid(state)

    def _write_prefix(self, length: int, count: int, last: bytes, state: Optional[Dict[str, int]] = None) -> None:
        """Record that the first `length` bytes of the journal, `count` lines ending with `last`, were
        validated, and, when known, the session counts of those lines (the fold's `step`). Not fsynced: the record
        is a shortcut, and a lost or stale one only means more is validated, and a record with no counts only means
        `session_counts` reads the whole journal once."""
        record = {"bytes": length, "count": count, "last": core_evidence.sha256_hex(last), "last_len": len(last)}
        if state is not None:
            record["state"] = state
        tmp = self.dir / (PREFIX + ".tmp")
        tmp.write_bytes(canon2.dumps(record))
        os.replace(tmp, self.dir / PREFIX)

    def _scan(self, full: bool, with_state: bool = False):
        """(count, entries) of the journal after dropping a torn tail, and with `with_state` the session counts of
        every line as a third item (None when they are not known). Call with the lock held.

        With `full`, every line is validated and `entries` holds them all. Without it, the lines the
        validated-prefix record covers are trusted when the record still matches the file (the journal is
        at least that long and its last recorded line is the same bytes, on a line boundary), only the bytes
        after it are validated, and `entries` holds only those. Any mismatch validates the whole journal.

        The counts are carried the same way: from zero when the scan starts at the first line, from the record's
        `state` when it starts after the record, and unknown when the record has none (one written before the counts
        were kept) or a line's reading does not read, in which case the record is written without them."""
        path = self.dir / JOURNAL
        if not path.exists():
            return (0, [], self._zero()) if with_state else (0, [])
        image_sha = core_evidence.sha256_hex((self.dir / IMAGE).read_bytes())
        start, count, last = 0, 0, b""
        state: Optional[Dict[str, int]] = self._zero()
        with open(path, "rb") as handle:
            record = None if full else self._prefix()
            if record is not None and record["bytes"] <= os.fstat(handle.fileno()).st_size:
                at = record["bytes"] - record["last_len"]
                handle.seek(at - 1 if at else 0)
                chunk = handle.read(record["last_len"] + (1 if at else 0))
                line = chunk[1:] if at else chunk
                if ((not at or chunk[:1] == b"\n") and line.endswith(b"\n")
                        and core_evidence.sha256_hex(line) == record["last"]):
                    start, count, last = record["bytes"], record["count"], line
                    state = dict(record["state"]) if "state" in record and self.fold is not None else None
            handle.seek(start)
            data = handle.read()
        end = data.rfind(b"\n") + 1
        if end != len(data):            # a final line its writer never finished
            with open(self.dir / TORN, "ab") as torn:
                torn.write(data[end:] + b"\n")
                torn.flush()
                os.fsync(torn.fileno())
            with open(path, "r+b") as handle:
                handle.truncate(start + end)
                handle.flush()
                os.fsync(handle.fileno())
            data = data[:end]
        entries = []
        lines = data.split(b"\n")[:-1]
        for k, line in enumerate(lines):
            n = count + k
            entry = journal_line(line, n, self.session, image_sha)
            entries.append(entry)
            if state is not None:
                try:
                    state = self.fold.step(state, entry)
                except Exception:   # noqa: BLE001 - counts that cannot be kept are unknown, and read as restrictive
                    state = None
        total = count + len(lines)
        if lines:
            last = lines[-1] + b"\n"
        if total and (lines or full):
            self._write_prefix(start + end, total, last, state)
        return (total, entries, state) if with_state else (total, entries)

    def _entries(self) -> List[Dict[str, Any]]:
        """Every complete journal line, parsed and validated, after dropping a torn tail. Call with the lock held."""
        return self._scan(full=True)[1]

    #: files a run holds only once it has a journal: a run that has one of them and no journal has lost it
    _JOURNAL_FILES = (PREFIX, TORN, OBSERVATIONS, OUTCOMES, "receipts.jsonl", "run.json")

    def snapshot(self) -> "tuple[int, List[Dict[str, Any]]]":
        """`(count, entries)`: how many receipts the run holds and every journal line, each validated against its
        reading and the image, read under the lock. A run with no journal and none of the files only a journal leaves
        has none; one that has such a file and no journal is `RunCorrupt`. What a decision that depends on the session's
        history reads (prismpath/reading/session_state.py)."""
        with _locked(self.dir / LOCK):
            if not (self.dir / IMAGE).exists():
                raise RunError(f"no run for session {self.session}")
            if not (self.dir / JOURNAL).exists():
                if any((self.dir / name).exists() for name in self._JOURNAL_FILES):
                    raise RunCorrupt(f"session {self.session}: the journal is missing")
                return 0, []
            return self._scan(full=True)

    def session_counts(self) -> "tuple[int, Dict[str, int]]":
        """`(count, counts)`: how many receipts the run holds and the session counts of all of them
        (the fold's `step`, `session_state.step` for the agent), read under the lock like `snapshot` and with the same missing-journal rule, but
        validating only the lines appended since the validated-prefix record, which keeps the counts of the lines it
        covers. `session_state.derive` over `snapshot()` is the same answer (prismpath/tests/test_session_state.py).
        The record is trusted as it is on append, and is in the run directory with the journal it describes, so
        whoever could change it could change the journal; `seal` and `verify` still validate every line. A run
        given no fold has no counts to give, which is `RunError`."""
        if self.fold is None:
            raise RunError(f"session {self.session}: this run was opened with no session fold, so it keeps no counts")
        with _locked(self.dir / LOCK):
            if not (self.dir / IMAGE).exists():
                raise RunError(f"no run for session {self.session}")
            if not (self.dir / JOURNAL).exists():
                if any((self.dir / name).exists() for name in self._JOURNAL_FILES):
                    raise RunCorrupt(f"session {self.session}: the journal is missing")
                return 0, self._zero()
            count, _entries, state = self._scan(full=False, with_state=True)
            if state is None:
                count, _entries, state = self._scan(full=True, with_state=True)
            if state is None:
                raise RunCorrupt(f"session {self.session}: a journal reading does not read as a reading")
            return count, state

    def _last_entry_with_tool_use_id(self, tool_use_id: str) -> Optional[Dict[str, Any]]:
        """The latest journal line that carries `tool_use_id`, or None. Call with the lock held.

        The cost does not grow with the run: `_scan(full=False)` validates only what was appended since the
        prefix record, and the journal is then read backwards in blocks, a line at a time, parsing only a line that
        holds the id (Claude Code answers a call a moment after it was decided, so the line is near the end). Lines
        the prefix record covers are trusted here as they are on append; `seal` and `verify` still validate them all."""
        self._scan(full=False)
        path = self.dir / JOURNAL
        if not path.exists():
            return None
        needle = b'"tool_use_id":' + canon2.dumps(tool_use_id)
        with open(path, "rb") as handle:
            position = handle.seek(0, os.SEEK_END)
            tail = b""
            while position > 0:
                step = min(65536, position)
                position -= step
                handle.seek(position)
                tail = handle.read(step) + tail
                parts = tail.split(b"\n")
                tail = parts[0] if position > 0 else b""        # a partial first line waits for the next block
                for line in reversed(parts[1:] if position > 0 else parts):
                    if needle in line:
                        entry = journal_reader.parse_line(line)
                        if entry.get("tool_use_id") == tool_use_id and Extras.valid(entry):
                            return entry
        return None

    def append(self, reading: bytes, verdict: Dict[str, Any], decider: str = DECIDER,
               extras: Extras = Extras(), expect: Optional[int] = None) -> int:
        """Record one decided reading as the next receipt, durably, and return its index. `extras` is what the journal
        line keeps beside the receipt (`Extras`), never in the receipt. `expect`, when given, is the number of receipts
        the caller's decision was made against (`snapshot`): the append is refused with `RunStale`, writing nothing,
        when the run holds another number."""
        with _locked(self.dir / LOCK):
            n, _tail, counts = self._scan(full=False, with_state=True)
            if expect is not None and n != expect:
                raise RunStale(f"session {self.session}: the run holds {n} receipts, not the {expect} this decision was made against")
            image = (self.dir / IMAGE).read_bytes()
            receipt = {"format": core_evidence.RECEIPT_FORMAT, "idx": n, "case": self.session, "reading": n,
                       "image_sha256": core_evidence.sha256_hex(image),
                       "reading_sha256": core_evidence.sha256_hex(reading), "decider": decider,
                       **core_evidence.receipt_decision(verdict)}
            entry = journal_reader.build_line(n, reading, receipt)
            extras.apply(entry)
            if not Extras.valid(entry):
                raise RunError(f"session {self.session}: a journal line's sandbox or grant record is malformed")
            line = canon2.dumps(entry) + b"\n"
            path = self.dir / JOURNAL
            new = not path.exists()
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                view = memoryview(line)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
                length = os.fstat(fd).st_size
            finally:
                os.close(fd)
            if new:
                _fsync_dir(self.dir)
            if counts is not None:
                try:
                    counts = self.fold.step(counts, entry)
                except Exception:   # noqa: BLE001 - counts that cannot be kept are unknown, and read as restrictive
                    counts = None
            self._write_prefix(length, n + 1, line, counts)
            return n

    # ------------------------------------------------------------------ observations
    def observe(self, receipt: int, image_sha256: str, profile_sha256: str, observed: Dict[str, Any]) -> int:
        """Append one observation, bound to the receipt of the allowed call it is about, and return its sequence
        number. An observation is a record of what a sandboxed command showed. It never changes a decision, a
        policy or a profile, and it is not read by anything that decides (prismpath/agent/observe.py). It is kept
        in its own file with its own hashes, not in the journal and not in the signed root, so `core-receipt/1`
        and the root statement are unchanged. Refused when the receipt does not exist, or the image or profile hash
        is not the one that receipt and its journal line record."""
        with _locked(self.dir / LOCK):
            entries = self._entries()
            if not isinstance(receipt, int) or isinstance(receipt, bool) or not 0 <= receipt < len(entries):
                raise RunError(f"session {self.session}: there is no receipt {receipt} to bind an observation to")
            self._check_binding(entries[receipt], image_sha256, profile_sha256, observed)
            lines = self._observation_lines()
            prev = lines[-1]["sha256"] if lines else ""
            entry = {"format": observe_format(), "i": len(lines), "receipt": receipt,
                     "receipt_sha256": core_evidence.sha256_hex(canon2.dumps(entries[receipt]["receipt"])),
                     "image_sha256": image_sha256, "profile_sha256": profile_sha256, "observed": observed, "prev": prev}
            entry["sha256"] = core_evidence.sha256_hex(canon2.dumps(entry))
            data = canon2.dumps(entry) + b"\n"
            path = self.dir / OBSERVATIONS
            new = not path.exists()
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            if new:
                _fsync_dir(self.dir)
            return entry["i"]

    @staticmethod
    def _check_binding(journal_entry: Dict[str, Any], image_sha256: str, profile_sha256: str,
                       observed: Optional[Dict[str, Any]] = None) -> None:
        if journal_entry["receipt"]["image_sha256"] != image_sha256:
            raise RunError("the observation's image hash is not the receipt's")
        if journal_entry.get("sandbox", {}).get("profile_sha256") != profile_sha256:
            raise RunError("the observation's profile hash is not the one the receipt's call was sandboxed under")
        claimed = (observed or {}).get("backend")
        if claimed is not None and claimed != journal_entry["sandbox"].get("backend", "bwrap"):
            raise RunError("the observation names a per call sandbox other than the one the receipt's call was rewritten to use")

    def _observation_lines(self) -> List[Dict[str, Any]]:
        """The observation lines, each checked for its own hash, its place in the chain and its format. Call with
        the lock held. Raises RunCorrupt."""
        path = self.dir / OBSERVATIONS
        if not path.exists():
            return []
        data = path.read_bytes()
        if data and not data.endswith(b"\n"):
            raise RunCorrupt(f"session {self.session}: the observations file ends in a line that was not finished")
        out: List[Dict[str, Any]] = []
        prev = ""
        for n, line in enumerate(data.split(b"\n")[:-1]):
            try:
                entry = canon2.loads(line)
                body = {k: v for k, v in entry.items() if k != "sha256"}
                ok = (canon2.dumps(entry) == line and entry["format"] == observe_format() and journal_reader.is_index(entry["i"], n)
                      and entry["prev"] == prev and entry["sha256"] == core_evidence.sha256_hex(canon2.dumps(body))
                      and set(entry) == {"format", "i", "receipt", "receipt_sha256", "image_sha256", "profile_sha256",
                                         "observed", "prev", "sha256"})
            except Exception:
                ok = False
            if not ok:
                raise RunCorrupt(f"session {self.session}: observation {n} is damaged")
            prev = entry["sha256"]
            out.append(entry)
        return out

    def observations(self) -> List[Dict[str, Any]]:
        """Every observation of the run, as written."""
        with _locked(self.dir / LOCK):
            return self._observation_lines()

    def verify_observations(self) -> int:
        """Check every observation against the journal and return how many there are: each hashes to itself, the
        chain holds, and each names a receipt that exists, whose canonical bytes hash to the recorded value, whose
        image hash it carries and whose journal line holds its profile hash. Raises RunCorrupt otherwise. A cut of
        its end is caught by the count and last hash the seal signs (`verify`)."""
        with _locked(self.dir / LOCK):
            lines = self._observation_lines()
            if not lines:
                return 0
            entries = self._entries()
            for line in lines:
                n = line["receipt"]
                if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n < len(entries):
                    raise RunCorrupt(f"session {self.session}: observation {line['i']} names receipt {n}, which does not exist")
                try:
                    self._check_binding(entries[n], line["image_sha256"], line["profile_sha256"], line.get("observed"))
                except RunError as exc:
                    raise RunCorrupt(f"session {self.session}: observation {line['i']}: {exc}") from exc
                if line["receipt_sha256"] != core_evidence.sha256_hex(canon2.dumps(entries[n]["receipt"])):
                    raise RunCorrupt(f"session {self.session}: observation {line['i']} is not about the receipt it names")
            return len(lines)

    # ------------------------------------------------------------------ outcomes
    def _outcome_lines(self) -> List[Dict[str, Any]]:
        """The outcome lines, each checked for its own hash, its place in the chain, its format and its shape. Call
        with the lock held. Raises RunCorrupt. (Whether each is bound to the journal is `verify_outcomes`.)"""
        path = self.dir / OUTCOMES
        if not path.exists():
            return []
        return outcome_lines(path.read_bytes(), self.session)

    def _add_outcome(self, lines: List[Dict[str, Any]], fields: Dict[str, Any]) -> Dict[str, Any]:
        """Append one outcome line after `lines` (the lines already there). Call with the lock held."""
        entry = {"format": OUTCOME_FORMAT, "i": len(lines), **fields, "prev": lines[-1]["sha256"] if lines else ""}
        entry["sha256"] = core_evidence.sha256_hex(canon2.dumps(entry))
        data = canon2.dumps(entry) + b"\n"
        path = self.dir / OUTCOMES
        new = not path.exists()
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        if new:
            _fsync_dir(self.dir)
        lines.append(entry)
        return entry

    @staticmethod
    def _bound_fields(journal_entry: Dict[str, Any], source: str, event: str, tool: str, outcome: str,
                      failure: Optional[str] = None) -> Dict[str, Any]:
        receipt = journal_entry["receipt"]
        fields: Dict[str, Any] = {"source": source, "event": event, "tool": _clean_tool(tool), "outcome": outcome,
                                  "decision": receipt_kind(receipt), "receipt": journal_entry["i"],
                                  "receipt_sha256": core_evidence.sha256_hex(canon2.dumps(receipt))}
        if "tool_use_id" in journal_entry:
            fields["tool_use_id"] = journal_entry["tool_use_id"]
        if failure:
            fields["failure"] = failure
        return fields

    def outcome_of_hook(self, tool_use_id: Any, event: str, tool: Any, failure: Optional[str] = None) -> Dict[str, Any]:
        """Record what a PostToolUse (`ran`) or PostToolUseFailure (`failed`, with `failure`, a class and never the
        error text) event says about the call whose receipt carries `tool_use_id`. Returns the line written, or
        None when an unbound one would pass the cap.

        An outcome is a record that an allowed call, or a call the person was asked about, did or did not run. It
        is never a decision and nothing that decides reads it. It is kept in its own hash-chained file, not in the
        journal, so `core-receipt/1` is unchanged, and the seal signs its line count and last hash. It fails open:
        an event that cannot be bound (no id, no receipt with that id, a receipt that was a refusal, a second
        outcome for one receipt) is recorded as `unbound` with the reason. What the tool returned is not kept,
        only the class of the outcome, the tool's name and the receipt's index."""
        if event not in HOOK_EVENTS:
            raise RunError(f"{event!r} is not an outcome event")
        with _locked(self.dir / LOCK):
            lines = self._outcome_lines()
            unbound: Optional[str] = None
            target = None
            if not valid_tool_use_id(tool_use_id):
                unbound = "no-tool-use-id"
            else:
                target = self._last_entry_with_tool_use_id(tool_use_id)
                if target is None:
                    unbound = "no-receipt"
                else:
                    if receipt_kind(target["receipt"]) == "refuse":
                        unbound = run_outcome_report.REFUSED_REPORTED_RUN_REASON
                    elif any(l.get("receipt") == target["i"] and l["source"] == "hook" for l in lines):
                        unbound = "duplicate"
            if unbound is not None:
                if sum(1 for l in lines if l["outcome"] == "unbound") >= MAX_UNBOUND_OUTCOMES:
                    return None
                fields: Dict[str, Any] = {"source": "hook", "event": event, "tool": _clean_tool(tool),
                                          "outcome": "unbound", "reason": unbound}
                if valid_tool_use_id(tool_use_id):
                    fields["tool_use_id"] = tool_use_id
                return self._add_outcome(lines, fields)
            return self._add_outcome(lines, self._bound_fields(
                target, "hook", event, tool, "ran" if event == "PostToolUse" else "failed", failure))

    def outcome_of_runner(self, receipt: int, image_sha256: str, profile_sha256: str, returncode: int,
                          timed_out: bool = False) -> Optional[Dict[str, Any]]:
        """Record that the per call sandbox's runner finished the allowed (or approved) shell command of `receipt`:
        `ran` for exit status 0, `failed` otherwise or at the time limit. Bound the way an observation is (the
        receipt exists, the image and profile hashes are its), and refused the same way. A second report for one
        receipt is dropped. Like every outcome it is a claim of the process that sent it, read by nothing that decides."""
        with _locked(self.dir / LOCK):
            entries = self._entries()
            if not isinstance(receipt, int) or isinstance(receipt, bool) or not 0 <= receipt < len(entries):
                raise RunError(f"session {self.session}: there is no receipt {receipt} to bind an outcome to")
            self._check_binding(entries[receipt], image_sha256, profile_sha256)
            if receipt_kind(entries[receipt]["receipt"]) == "refuse":
                raise RunError(f"session {self.session}: receipt {receipt} is a refusal, which does not run")
            lines = self._outcome_lines()
            if any(l.get("receipt") == receipt and l["source"] == "runner" for l in lines):
                return None
            failed = bool(timed_out) or returncode != 0
            failure = "timed-out" if timed_out else "exit-nonzero" if failed else None
            return self._add_outcome(lines, self._bound_fields(
                entries[receipt], "runner", "runner", "Bash", "failed" if failed else "ran", failure))

    def infer_outcomes(self) -> int:
        """At the end of a session, record every allowed receipt that has no outcome as `no outcome` and every
        escalated one as `no outcome (declined or not run)`: a question the person declined and one that was
        approved and never ran look the same from here. Returns how many were recorded. A receipt that already has
        an outcome line of any kind is left alone, so a second end hook adds only the receipts since."""
        with _locked(self.dir / LOCK):
            entries = self._entries()
            lines = self._outcome_lines()
            have = {l["receipt"] for l in lines if l["outcome"] != "unbound"}
            added = 0
            for entry in entries:
                kind = receipt_kind(entry["receipt"])
                if kind != "refuse" and entry["i"] not in have:
                    self._add_outcome(lines, self._bound_fields(
                        entry, "session-end", "SessionEnd", "", NO_OUTCOME[kind]))
                    added += 1
            return added

    def outcomes(self) -> List[Dict[str, Any]]:
        """Every outcome line of the run, as written."""
        with _locked(self.dir / LOCK):
            return self._outcome_lines()

    def outcome_map(self) -> Dict[int, str]:
        """Receipt index to `ran` or `failed`, for each receipt with an outcome a hook or the runner reported. The
        `no outcome` lines the end of a session writes are not outcomes and are not in it."""
        with _locked(self.dir / LOCK):
            return real_outcomes(self._outcome_lines())

    def outcome_counts(self) -> Dict[str, int]:
        """Totals over the receipts of this run: allowed, how many of them ran (an outcome was reported) and how many
        have no outcome, asked, how many were approved (ran) and how many have no outcome, refused, how many outcomes
        failed, and how many events could not be bound. A call still waiting for its outcome counts as having none."""
        with _locked(self.dir / LOCK):
            entries = self._entries()
            lines = self._outcome_lines()
        return outcome_counts(entries, lines)

    def verify_outcomes(self) -> int:
        """Check every outcome line against the journal and return how many there are: each hashes to itself, the
        chain holds, and each bound one names a receipt that exists, hashes to the recorded value, was an allow or
        an ask (the recorded decision), carries the journal line's tool_use_id (or none where the line has none),
        and is the only one of its source for that receipt; an outcome class fits its source. Raises RunCorrupt
        otherwise. A cut of its end is caught by the count and last hash the seal signs (`verify`)."""
        with _locked(self.dir / LOCK):
            lines = self._outcome_lines()
            if not lines:
                return 0
            return check_outcomes(lines, self._entries(), self.session)

    # ------------------------------------------------------------------ seal
    def bound_digests(self) -> Dict[str, List[str]]:
        """The distinct route table and allowed host list digests the journal's lines carry, each sorted. One value
        is a run decided under one table or list, none is a run that recorded none (an agent run has no route table),
        and more than one is a run that was resumed under another."""
        with _locked(self.dir / LOCK):
            entries = self._entries()
        bound = {key: sorted({e[key] for e in entries if key in e}) for key in BOUND_DIGESTS}
        marks = sorted({" ".join(e["uncovered"]) for e in entries if "uncovered" in e})
        return {**bound, "uncovered": marks} if marks else bound      # the flag lists the policy did not cover

    def summary(self) -> Dict[str, Any]:
        """The receipt count, whether the run is open, and how its seal stands against the journal, every
        journal line validated: `unsealed` (no seal file yet), `partial` (some seal files and not all, a first
        seal interrupted), `sealed` (the sealed receipts are the journal's), `behind` (they are a prefix of the
        journal's: receipts were appended after the seal) or `diverged` (they are not: a sealed file was changed,
        or a reseal was interrupted)."""
        with _locked(self.dir / LOCK):
            entries = self._entries()
            present = [(self.dir / name).exists() for name in core_evidence.files_of(self.dir)]
            if not any(present):
                seal = "unsealed"
            elif not all(present):
                seal = "partial"
            else:
                sealed, journal = (self.dir / "receipts.jsonl").read_bytes(), self._receipt_bytes(entries)
                seal = "sealed" if sealed == journal else "behind" if journal.startswith(sealed) else "diverged"
            out = {"receipts": len(entries), "open": seal != "sealed", "seal": seal}
            marked = sum(1 for e in entries if "uncovered" in e)
            return {**out, "uncovered": marked} if marked else out      # receipts of a run the policy did not cover

    def is_open(self) -> bool:
        """True when the sealed files do not hold exactly the journal's receipts (never sealed, a crash
        before the seal, or receipts appended since)."""
        with _locked(self.dir / LOCK):
            return not self._sealed_matches(self._entries())

    def _journal_sha256(self) -> str:
        """The hash of the journal as the seal sees it, the extras beside each receipt included. Call with the lock held
        and after `_entries`, which has cut a torn tail."""
        return core_evidence.sha256_hex((self.dir / JOURNAL).read_bytes())

    def _receipt_bytes(self, entries) -> bytes:
        return journal_receipt_bytes(entries)

    def _sealed_matches(self, entries) -> bool:
        files = [self.dir / name for name in core_evidence.files_of(self.dir)]
        if not all(f.exists() for f in files):
            return False
        return (self.dir / "receipts.jsonl").read_bytes() == self._receipt_bytes(entries)

    def seal(self, keys: Path, time_us: Optional[int] = None, decider: str = DECIDER, asks: bool = True) -> Dict[str, Any]:
        """Seal every receipt so far with the root statement signed by the instance key; the manifest. Does nothing when
        the run is already sealed over exactly these receipts. `asks` false never asks the witness (`ask_at_seal`)."""
        from prismpath.onion import keys as onion_keys
        from prismpath.ledgers import root_statement
        with _locked(self.dir / LOCK):
            entries = self._entries()
            if self._sealed_matches(entries):
                return canon2.loads((self.dir / "run.json").read_bytes().rstrip(b"\n"))
            image = (self.dir / IMAGE).read_bytes()
            if (Path(keys) / "dist" / "anchor.json").is_file() and not (Path(keys) / "authority.key").exists():
                return self._seal_stream(Path(keys), entries, image, time_us, decider, asks)
            authority_key, authority_pub, instance_key, instance_pub = core_evidence.ensure_keys(Path(keys))
            instance = root_statement.InstanceKey.load(str(instance_key))
            authority_id = core_evidence.sha256_hex(authority_pub.read_bytes())
            root_statement.check_separation(instance, [authority_id])
            receipts = self._receipt_bytes(entries)
            case = {"id": self.session, "image": image, "readings": [bytes.fromhex(e["reading"]) for e in entries]}
            out: Dict[str, bytes] = {}
            tmp_cases = self.dir / "cases.jsonl.tmp"
            core_evidence.write_cases([case], tmp_cases)
            out["cases.jsonl"] = tmp_cases.read_bytes()
            tmp_cases.unlink()
            signer = onion_keys.load_signer(str(authority_key))
            out["images.jsonl"] = canon2.dumps({
                "format": core_evidence.IMAGE_FORMAT, "case": self.session,
                "image_sha256": core_evidence.sha256_hex(image), "key_id": authority_id,
                "sig": signer.sign(core_evidence.IMAGE_DOMAIN + image).hex()}) + b"\n"
            leaves = [core_evidence.sha256_hex(e) for e in receipts.split(b"\n")[:-1]]
            manifest = {"format": core_evidence.RUN_FORMAT, **core_evidence.decider_members(entries, decider), "cases": 1, "receipts": len(leaves),
                        "excluded": [], "cases_sha256": core_evidence.sha256_hex(out["cases.jsonl"]),
                        "images_sha256": core_evidence.sha256_hex(out["images.jsonl"]),
                        "authority_key_id": authority_id, "instance_key_id": instance.key_id,
                        JOURNAL_MEMBER: self._journal_sha256(), **run_seal_files.seal_members(self.dir)}
            manifest_bytes = canon2.dumps(manifest)
            out["run.json"] = manifest_bytes + b"\n"
            out["receipts.jsonl"] = receipts
            out["authority.pub"] = authority_pub.read_bytes()
            out["instance.pub"] = instance_pub.read_bytes()
            statement = core_evidence.make_root_statement(
                instance, root_statement.merkle_root(leaves), len(leaves), manifest_bytes, time_us=time_us)
            out["receipts.roots.jsonl"] = canon2.dumps(statement) + b"\n"
            for name in core_evidence.FILES:         # the root statement is last in FILES' order of writing below
                if name != "receipts.roots.jsonl":
                    _write_durable(self.dir / name, out[name])
            _write_durable(self.dir / "receipts.roots.jsonl", out["receipts.roots.jsonl"])
            _fsync_dir(self.dir)
            self._ask_witness(Path(keys), statement, leaves, asks)
            return manifest

    def _seal_stream(self, home: Path, entries, image: bytes, time_us, decider: str, asks: bool) -> Dict[str, Any]:
        """SI10: seal a run of a home that follows a stream, which holds no authority key (K2). The root statement is
        signed by the home's instance key, and the image attestation is the sealed `policy.core` envelope of the
        release whose body is the run's image, read from the home's PEP store. A run whose image no envelope there
        holds stays open, since nothing the anchor signed can attest it."""
        from prismpath.ledgers import root_statement
        sealed, install = _sealed_policy_core(home, image), False
        if sealed is None:
            sealed, install = _sealed_floor(home, image), True     # a floor answered run (SI10, RC4)
        if sealed is None:
            raise RunError(f"session {self.session}: no release the home holds names this run's image, so the run "
                           f"stays open")
        instance = root_statement.InstanceKey.load(str(home / "instance.key"))
        anchor = (home / "dist" / "anchor.json").read_bytes()
        receipts = self._receipt_bytes(entries)
        case = {"id": self.session, "image": image, "readings": [bytes.fromhex(e["reading"]) for e in entries]}
        out: Dict[str, bytes] = {}
        tmp_cases = self.dir / "cases.jsonl.tmp"
        core_evidence.write_cases([case], tmp_cases)
        out["cases.jsonl"] = tmp_cases.read_bytes()
        tmp_cases.unlink()
        out["images.jsonl"] = core_evidence.release_attestation(self.session, image, sealed, install=install)
        leaves = [core_evidence.sha256_hex(e) for e in receipts.split(b"\n")[:-1]]
        manifest = {"format": core_evidence.RUN_FORMAT, **core_evidence.decider_members(entries, decider), "cases": 1, "receipts": len(leaves),
                    "excluded": [], "cases_sha256": core_evidence.sha256_hex(out["cases.jsonl"]),
                    "images_sha256": core_evidence.sha256_hex(out["images.jsonl"]),
                    "authority_key_id": core_evidence.sha256_hex(anchor), "instance_key_id": instance.key_id,
                    JOURNAL_MEMBER: self._journal_sha256(), **run_seal_files.seal_members(self.dir)}
        manifest_bytes = canon2.dumps(manifest)
        out["run.json"] = manifest_bytes + b"\n"
        out["receipts.jsonl"] = receipts
        out["anchor.json"] = anchor
        out["instance.pub"] = (home / "instance.pub").read_bytes()
        statement = core_evidence.make_root_statement(
            instance, root_statement.merkle_root(leaves), len(leaves), manifest_bytes, time_us=time_us)
        out["receipts.roots.jsonl"] = canon2.dumps(statement) + b"\n"
        for name in core_evidence.STREAM_FILES:
            if name != "receipts.roots.jsonl":
                _write_durable(self.dir / name, out[name])
        _write_durable(self.dir / "receipts.roots.jsonl", out["receipts.roots.jsonl"])
        _fsync_dir(self.dir)
        self._ask_witness(home, statement, leaves, asks)
        return manifest

    def _ask_witness(self, home: Path, statement: Dict[str, Any], leaves: List[str], asks: bool) -> None:
        """Once the root statement is durable, ask the witness the home names to cosign it; the run is sealed whatever it does."""
        from prismpath.ledgers import witness_service
        witness_service.ask_at_seal(self.dir, home, statement, leaves, run_dir_name(self.session), asks=asks)

    def verify(self, keys: Path, oracle=None, replay=None, seal: bool = True, witness_pin: Optional[bytes] = None,
               ask_witness: Optional[str] = None, seal_asks_witness: bool = True) -> Dict[str, Any]:
        """Seal if the run is open or stale (recovery), then verify it with `core_evidence.verify`: every
        receipt replayed, both keys pinned. With `seal=False` the run is verified as it stands. `witness_pin` is the
        reader's own witness key (else the home's `witness.pub`) and `ask_witness` a witness to ask for the last root
        it cosigned for this run (`_witness_report`). `seal_asks_witness` is the seal's `asks`."""
        sealed_now = None
        if seal:
            state = self.summary()["seal"]
            sealed_now = state if state != "sealed" else None     # what it was before this call signed the journal
            self.seal(keys, asks=seal_asks_witness)
        stream = (Path(keys) / "dist" / "anchor.json").is_file() and not (Path(keys) / "authority.pub").exists()
        with _locked(self.dir / LOCK):
            result = core_evidence.verify(
                self.dir, sample=None, pin_instance=Path(keys) / "instance.pub", replay=replay,
                **({"pin_anchor": Path(keys) / "dist" / "anchor.json"} if stream
                   else {"pin_authority": Path(keys) / "authority.pub"}))
        result["observations"] = self.verify_observations()      # raises RunCorrupt on a damaged or unbound one
        result["outcomes"] = self.verify_outcomes()               # the same for the outcomes file
        result["bound"] = self.bound_digests()                    # the route table and host list digests, kept on the journal
        result["sealed_now"] = sealed_now                         # None, or the state this call found and signed over
        result["marks"] = self._check_journal_bound()             # "covered" or "not covered"; RunCorrupt on a changed journal
        result["witness"] = self._witness_report(Path(keys), witness_pin, ask_witness)
        return result

    def _check_journal_bound(self) -> str:
        """Whether the marks kept beside the receipts are under the signed root, and the files the seal counted still
        hold their lines. A manifest that names the journal's hash binds every extra on every journal line, so another
        journal is refused. A manifest sealed before the member existed binds nothing, and the result says so."""
        with _locked(self.dir / LOCK):
            self._entries()                  # a torn tail is cut first, as it was before the seal
            manifest = canon2.loads((self.dir / "run.json").read_bytes().rstrip(b"\n"))
            run_seal_files.require_unchanged(self.dir, manifest, RunCorrupt, self.session)
            if JOURNAL_MEMBER not in manifest:
                return "not covered"
            path = self.dir / JOURNAL
            if core_evidence.sha256_hex(path.read_bytes() if path.exists() else b"") != manifest[JOURNAL_MEMBER]:
                raise RunCorrupt(f"session {self.session}: the journal is not the one the seal covered, so a mark kept "
                                 f"beside a receipt was changed, or receipts came after the seal")
            return "covered"

    def _witness_report(self, keys: Path, witness_pin: Optional[bytes] = None,
                        ask_witness: Optional[str] = None) -> Dict[str, Any]:
        """The witness's standing for this run and `ok`, whether it lets the run verify (`witness_service` has the rules)."""
        from prismpath.ledgers import witness_service
        return witness_service.report_for_run(self.dir, run_dir_name(self.session), Path(keys), witness_pin, ask_witness)


def _sealed_floor(home: Path, image: bytes):
    """SI10: the sealed install statement of the action floor the home's PEP holds whose `policy.core` body is
    `image`, else None. The kind is read from the home's anchor."""
    from prismpath.distribution import install, kinds
    from prismpath.distribution.trust import read_anchor
    dist = Path(home) / "dist"
    try:
        kind = read_anchor((dist / "anchor.json").read_bytes()).target
        held = install.load_installed(str(dist), kind).held(install.FLOOR)
    except Exception:  # noqa: BLE001 - no floor that reads, nothing attests the image
        return None
    if held is None or "policy.core" not in held.statements or held.bodies.get("policy.core") != image:
        return None
    _envelope_id, sealed_name, _body_name = held.statements["policy.core"]
    for directory in (dist / "install" / "blobs", dist / "install-copy" / "blobs"):
        try:
            sealed = (directory / sealed_name).read_bytes()
        except OSError:
            continue
        if core_evidence.sha256_hex(sealed) == sealed_name:
            return sealed
    return None


def _sealed_policy_core(home: Path, image: bytes):
    """SI10: the sealed `policy.core` envelope the home's PEP holds, active or kept, whose body is `image`, else None."""
    from prismpath.distribution.envelope import read as read_envelope, unseal
    from prismpath.distribution.kinds import Refused
    dist = Path(home) / "dist"
    want = core_evidence.sha256_hex(image)
    try:
        doc = canon2.loads((dist / "active.json").read_bytes())
    except Exception:  # noqa: BLE001 - no active record, nothing attests the image
        return None
    for release in (doc.get("release"), doc.get("previous")):
        held = (release or {}).get("held", {}).get("policy.core")
        if not held:
            continue
        try:
            sealed = (dist / "blobs" / held["sealed"]).read_bytes()
            if read_envelope(unseal(sealed)[0]).body_sha256 == want:
                return sealed
        except (OSError, Refused, KeyError, TypeError, ValueError):
            continue
    return None


class RunStore:
    """The runs of a root directory, by session id."""

    def __init__(self, root: Path, fold: Optional[SessionFold] = None):
        self.root = Path(root)
        self.fold = fold                # handed to every run of the store

    def open(self, session: str, image: bytes) -> Run:
        return Run.open(self.root, session, image, self.fold)

    def get(self, session: str) -> Run:
        return Run.existing(self.root, session, self.fold)

    def runs(self) -> List[Run]:
        """Every run under the root, each with its session id: the directory's name, or for a session id that
        is not a safe file name the `case` its receipts name (a digest-named run without receipts keeps the
        directory name, and has nothing to verify)."""
        out = []
        for name in self.sessions():
            session = name
            if name.startswith("x-"):
                try:
                    with open(self.root / name / JOURNAL, "rb") as handle:
                        session = journal_reader.receipt_of(journal_reader.parse_line(handle.readline().rstrip(b"\n")))["case"]
                except Exception:   # noqa: BLE001 - no journal yet, or one the full validation will refuse
                    session = name
                if run_dir_name(session) != name:
                    session = name
            out.append(Run(self.root / name, session, self.fold))
        return out

    def sessions(self) -> List[str]:
        return sorted(p.name for p in self.root.iterdir() if (p / IMAGE).exists()) if self.root.exists() else []
