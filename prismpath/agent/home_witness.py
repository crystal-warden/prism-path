# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""An agent home's side of the outside witness for its generation (`prismpath.ledgers.home_generation`).

A home names a witness the way it names one for its runs: `witness.pub`, the witness's raw public key, which the home
pins, and `witness.url`, one line, `http://host:port`. A home with no `witness.url` is not held to any witness, and
nothing here changes what it does. The witness pins the home's authority key on its own side, as the witness's
operator's own act (`prismpath witness init --home-authority`).

When it is named, three kinds of act reach the witness, and each fails closed.

  a write      `agent init`, `agent zones set` and `agent witness-reset` report the generation and the floor they are
               about to write, signed with the authority key, before they write anything. A witness that does not answer,
               refuses, or answers under another key stops the act and leaves the home as it was. The witness's answer
               is kept in the home (`CACHE_FILE`).
  a live ask   `agent doctor` and `agent verify` ask the witness for the head it holds for this home (`check_live`) and
               compare it with the home as it stands, so a home put back to an older generation or emptied is found.
  the hook     every call compares the home's generation with the last answer the home kept (`check_cached`). It makes
               no connection, so the hook has no network dependency and an unreachable witness never stops an agent. The
               price is stated in SPEC.md: the hook finds a rollback only when the cached answer is still in the home and
               newer than the home, and the next write, doctor or verify finds it either way.

A reset (`reset`, and `agent init --reset-floor`) is the owner's signed statement that the home moved to another
generation on purpose: a floor reset, a restored backup or a home moved to another place. The witness accepts it only
from the generation it holds, and keeps its reason.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from prismpath import canon
from prismpath.agent import manifest_home
from prismpath.kernel import canon2
from prismpath.ledgers import home_generation, witness_service
from prismpath.ledgers import root_statement as rs
from prismpath.onion import home as onion_home
from prismpath.onion import keys
from prismpath.onion.home import AgentError

CACHE_FILE = "witness.home.json"
CACHE_FORMAT = "prismpath-home-witness-cache/1"
RESET_REASON_FLOOR = "agent init --reset-floor discarded a floor that did not verify"


class HomeWitnessError(AgentError):
    """A write the witness would not take or did not answer, or a witness a home names badly. `cause` is the
    registered cause when the witness found the home older or emptied, and the message names it. It is an `AgentError`,
    so the command line says it and exits as it does for any other refusal of the home."""

    def __init__(self, message: str, cause: Optional[str] = None):
        super().__init__(message + (f" (cause {cause})" if cause else ""))
        self.cause = cause


class HomeBehindWitness(manifest_home.ManifestHomeError):
    """A home whose generation the last answer it kept shows to be older than the witness's. Every call is refused."""

    def __init__(self, message: str, cause_name: Optional[str] = None):
        super().__init__(message)
        self.cause_name = cause_name


@dataclass(frozen=True)
class Config:
    url: str
    pin: bytes


@dataclass(frozen=True)
class HomeState:
    """What a home reports of itself: its id, its generation, the digest of its floor and whether it holds one."""
    home_id: str
    generation: int
    floor_sha256: str
    holds_floor: bool


def _pin(home: Path) -> Optional[bytes]:
    path = Path(home) / witness_service.PIN
    if not path.is_file():
        return None
    raw = path.read_bytes()
    if len(raw) != 32:
        raise HomeWitnessError(f"{path} is not a raw 32 byte witness public key")
    return raw


def config(home: Path) -> Optional[Config]:
    """The witness a home names, or None when it names none. A witness named with no key pinned is an error, since
    nothing it answered could be checked."""
    url_path = Path(home) / witness_service.URL
    if not url_path.is_file():
        return None
    pin = _pin(home)
    if pin is None:
        raise HomeWitnessError(f"a witness is named ({witness_service.URL}) and no witness key is pinned "
                               f"({witness_service.PIN}), so nothing it answers can be checked")
    return Config(url_path.read_text(encoding="utf-8").strip(), pin)


def floor_digest(home: Path) -> str:
    """The digest of the home's signed floor file as it stands, or of no floor."""
    path = Path(home) / manifest_home.FLOOR_FILE
    return home_generation.floor_sha256(path.read_bytes() if path.is_file() else None)


def home_id(home: Path) -> str:
    key = onion_home.key_id(home, "authority")
    if key is None:
        raise HomeWitnessError(f"no authority key in {home}; run `prismpath agent init`")
    return key


def state_of(home: Path) -> HomeState:
    """The home as it stands. ManifestHomeError when its floor or attestation does not verify."""
    floor = manifest_home.read_floor(home)
    try:
        generation = floor.generation if floor is not None else onion_home.attested_state(home)[1]
    except onion_home.AgentError as error:
        raise manifest_home.ManifestHomeError(f"the home's attestation does not verify ({error})") from None
    return HomeState(home_id(home), generation, floor_digest(home), floor is not None)


# ------------------------------------------------------------------ the answer kept in the home

def _remember(home: Path, answer: dict) -> None:
    doc = {"format": CACHE_FORMAT, canon.ENCODING_KEY: canon.CANON2, "cosignature": answer}
    canon.atomic_write_bytes(Path(home) / CACHE_FILE, canon2.dumps(doc) + b"\n", mode=0o600)


def _remembered(home: Path) -> Optional[dict]:
    path = Path(home) / CACHE_FILE
    if not path.is_file():
        return None
    doc = canon2.loads(path.read_bytes().rstrip(b"\n"))
    if not isinstance(doc, dict) or doc.get("format") != CACHE_FORMAT or set(doc) != {"format", "encoding", "cosignature"}:
        raise ValueError("not a home witness cache")
    return doc["cosignature"]


def check_cached(home: Path, generation: int, holds_floor: bool) -> None:
    """What the hook runs on every call: the home against the last answer it kept, with no connection. A home that
    never reported to a witness kept none, and then nothing is checked and nothing else is read. HomeBehindWitness when
    the home is older, emptied or another story at its generation, or when the answer it kept cannot be read or checked."""
    try:
        answer = _remembered(home)
        if answer is None:
            return
        pin = _pin(home)
        if pin is None:
            raise HomeWitnessError("the home kept a witness answer and pins no witness key")
    except (OSError, ValueError, HomeWitnessError, canon.CanonicalError) as error:
        raise HomeBehindWitness(f"the home's kept witness answer ({CACHE_FILE}) cannot be read or checked ({error}); "
                                f"run `prismpath agent doctor`") from None
    result = home_generation.standing(home_id(home), generation, floor_digest(home), holds_floor, answer, pin)
    if not result["ok"]:
        raise HomeBehindWitness(f"{result['detail']}; refused until the owner signs a reset "
                                f"(`prismpath agent witness-reset`) or restores the files", result["cause"])


def refuse_if_behind(error: Exception) -> None:
    """For `init`, which records over a home whose policy does not verify: a home its witness shows to be older or
    emptied is not such a home, and recording over it would hide the rollback. HomeWitnessError when `error` is that."""
    if hasattr(error, "cause_name"):
        raise HomeWitnessError(f"{onion_home.detail(error)}; nothing was changed", error.cause_name)


# ------------------------------------------------------------------ a write

def _refusal_cause(reason: str, found_empty: bool) -> Optional[str]:
    if reason in ("older", "fork"):
        return home_generation.EMPTIED_CAUSE if found_empty else home_generation.OLDER_CAUSE
    return None


def _head(config_: Config, state_home_id: str) -> Optional[dict]:
    """The witness's head for this home, checked under the pinned key, or None when it holds none."""
    try:
        answer = witness_service.ask_head(config_.url, state_home_id, home_generation.FORMAT,
                                          home_generation.HEAD_LOG, None)
    except witness_service.Unreachable as error:
        raise HomeWitnessError(f"the witness did not answer ({error}); nothing was changed") from None
    if answer is not None and (home_generation.cosignature_problem(answer)
                               or answer["witness_key_id"] != keys.key_id_of(config_.pin)):
        raise HomeWitnessError("the witness's head does not verify under the pinned witness key; nothing was changed")
    return answer


def report(home: Path, generation: int, floor_sha256: str, *, found_empty: bool = False,
           reset_reason: Optional[str] = None) -> Optional[dict]:
    """Tell the home's witness the generation and floor the home is about to hold, and keep its cosignature in the home.
    None when the home names no witness. HomeWitnessError, with the cause when it is a rollback, when the witness
    does not answer, refuses, or answers something that is not a cosignature of this statement under the pinned key.
    Called before anything is written, so a refusal leaves the home as it was.

    The home as it stands is checked against the witness's head first (`home_generation.standing`), because a write that
    lands on the generation the witness holds would otherwise make a home put back from before look like one that moved
    on. A home found older or emptied is refused with its cause, whatever it is about to write.

    `reset_reason` makes the statement a reset from the generation the witness holds now (the head is asked first), and
    the home as it stands is not held against the head then. A witness that holds nothing for the home takes it as a
    plain first report."""
    witness_config = config(home)
    if witness_config is None:
        return None
    signer = keys.load_signer(str(onion_home.key_paths(home, "authority")[0]))
    reset_from, reason = None, None
    held = _head(witness_config, signer.key_id)
    if reset_reason is not None:
        if held is not None:
            reset_from, reason = held["generation"], reset_reason
    else:
        try:
            found = state_of(home)
        except manifest_home.ManifestHomeError:
            found = None                      # a home whose own files do not verify is refused by what reads them
        if found is not None:
            standing = home_generation.standing(found.home_id, found.generation, found.floor_sha256,
                                                found.holds_floor, held, witness_config.pin)
            if not standing["ok"]:
                raise HomeWitnessError(f"{standing['detail']}; nothing was changed", standing["cause"])
    statement = home_generation.make_statement(signer, generation=generation, floor_digest=floor_sha256,
                                               reset_from=reset_from, reason=reason, time_us=rs.now_us())
    try:
        out = witness_service.ask(witness_config.url, witness_service.request(statement))
    except witness_service.Unreachable as error:
        raise HomeWitnessError(f"the witness did not answer ({error}); nothing was changed") from None
    if "cosignature" not in out:
        refused = str(out.get("refused"))
        raise HomeWitnessError(f"the witness refused generation {generation} ({refused}: {out.get('cause')}); "
                               f"nothing was changed", _refusal_cause(refused, found_empty))
    answer = out["cosignature"]
    problem = home_generation.cosignature_problem(answer)
    if problem or answer["witness_key_id"] != keys.key_id_of(witness_config.pin) \
            or answer["statement_sha256"] != home_generation.statement_hash(statement) \
            or (answer["home"], answer["generation"], answer["floor_sha256"]) != (
                statement["home"], generation, floor_sha256):
        raise HomeWitnessError(f"the witness answered something that is not its cosignature of this statement under "
                               f"the pinned key ({problem or 'another key or statement'}); nothing was changed")
    _remember(home, answer)
    return answer


def report_planned_floor(home: Path, generation: int, need_floor: bool, named: str, stream: Optional[str],
                         seq: Optional[int], held: Optional[manifest_home.Floor], accepted: Tuple[str, ...],
                         reset: bool) -> None:
    """`agent init`'s report: the generation and floor it is about to write, or the floor as it stands when it writes
    none, told to the witness the home names before any of it is written. Nothing happens for a home that names none."""
    if config(home) is None:
        return
    if need_floor:
        _floor, data = manifest_home.floor_document(home, named, generation, stream, seq, held, accepted)
        digest = home_generation.floor_sha256(data)
    else:
        digest = floor_digest(home)
    report(home, generation, digest, found_empty=home_found_empty(home),
           reset_reason=RESET_REASON_FLOOR if reset else None)


def home_found_empty(home: Path) -> bool:
    """Whether the home holds no floor and no attestation, as it stands before a write: a new home or an emptied one."""
    return not (Path(home) / manifest_home.FLOOR_FILE).exists() \
        and not (Path(home) / onion_home.ATTESTATION_FILE).exists()


def reset(home: Path, reason: str) -> Dict[str, Any]:
    """`agent witness-reset`: the owner's signed statement that the home as it stands is the one the witness should
    hold, from the generation it holds now. For a restored backup or a home moved to another place."""
    reason = " ".join(reason.split())
    if not reason:
        raise HomeWitnessError("a reset says why, in a short line of text (--reason)")
    if config(home) is None:
        raise HomeWitnessError("the home names no witness, so there is nothing to reset")
    try:
        state = state_of(home)
    except manifest_home.ManifestHomeError as error:
        raise HomeWitnessError(f"the home does not verify, so it cannot be reported ({error})") from None
    answer = report(home, state.generation, state.floor_sha256, reset_reason=reason)
    assert answer is not None
    return {"generation": state.generation, "floor_sha256": state.floor_sha256, "reset_from": answer["reset_from"],
            "reason": reason}


# ------------------------------------------------------------------ a live ask

def check_live(home: Path, url: Optional[str] = None, pin: Optional[bytes] = None) -> Optional[Dict[str, Any]]:
    """Ask the witness for the head it holds for this home and say how the home stands (`home_generation.standing`),
    with `ok`. `url` and `pin` default to the ones the home names; a reader's own pin is the stronger one. None when
    no witness is named at all. A witness that does not answer, or is named with no key to check it by, is not ok. A
    home that agrees keeps the answer, so the hook has the newest one."""
    try:
        named = config(home) if url is None else None
        url = url or (named.url if named else None)
        if url is None:
            return None
        pin = pin or (named.pin if named else _pin(home))
        if pin is None:
            return {"status": home_generation.INVALID, "ok": False, "cause": None,
                    "detail": "a witness is named and no witness key is pinned, so nothing it answers can be checked"}
        state = state_of(home)
    except HomeWitnessError as error:
        return {"status": home_generation.INVALID, "ok": False, "cause": None, "detail": str(error)}
    except manifest_home.ManifestHomeError as error:
        return {"status": home_generation.INVALID, "ok": False, "cause": None,
                "detail": f"the home's own files do not verify ({error})"}
    try:
        answer = witness_service.ask_head(url, state.home_id, home_generation.FORMAT, home_generation.HEAD_LOG, None)
    except witness_service.Unreachable as error:
        return {"status": "unreachable", "ok": False, "cause": None,
                "detail": f"asked the witness and got no answer: {error}"}
    result = home_generation.standing(state.home_id, state.generation, state.floor_sha256, state.holds_floor, answer,
                                      pin)
    result.update(generation=state.generation, url=url)
    if result["status"] == home_generation.AGREES and answer is not None:
        try:
            _remember(home, answer)
        except OSError:
            pass                            # a home that cannot keep the answer still has the live one
    return result


def for_verify(home: Path, ask_witness: Optional[str], pin: Optional[bytes]) -> Optional[Dict[str, Any]]:
    """`agent verify`'s live ask: the home against the witness it names, or the one `--ask-witness` names with the
    reader's own pin. None when no witness is named, and when `--ask-witness` is given with no key pinned anywhere,
    which the check of the runs says already."""
    if ask_witness and pin is None and not (Path(home) / witness_service.PIN).is_file():
        return None
    return check_live(home, url=ask_witness, pin=pin)


def verify_line(standing: Dict[str, Any]) -> str:
    """The line `agent verify` prints for the home's generation."""
    refused = "" if standing["ok"] else " REFUSED" + (f" (cause {standing['cause']})" if standing.get("cause") else "")
    return f"home generation: {standing['status']}, {standing['detail']}{refused}"


def reset_command(reason: str, as_json: bool, out=None) -> int:
    """`prismpath agent witness-reset`: the owner's signed reset of the home's generation at the witness it names, for a
    restored backup or a home moved to another place."""
    out = out or sys.stdout
    home = onion_home.config_dir()
    onion_home.require_keys(home)
    done = reset(home, reason)
    if as_json:
        print(json.dumps(done, indent=2, sort_keys=True), file=out)
    else:
        held = done["reset_from"]
        print(f"the witness now holds generation {done['generation']} for this home"
              + (f", reset from generation {held}" if held is not None else "") + f" ({done['reason']})", file=out)
    return 0
