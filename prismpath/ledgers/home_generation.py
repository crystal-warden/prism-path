# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The generation of an agent home, held outside the home by a witness.

A home that holds its own authority key signs a floor and an attestation, and every write of them raises a generation
(`manifest_home.next_generation`). The home cannot tell from inside that a whole earlier set of those files was put back
together, or that it was emptied and initialised again, because each older set verifies on its own under the same key.
A witness held outside the home can tell, because it kept the highest generation the home reported. This module is the
third statement kind such a witness reads, the rule it applies, and the check a home makes of the witness's answer. It
reads no file of a home and opens no connection.

The statement, one canon/2 object signed by the home's authority key:

    {"format": "prismpath-home-generation/1", "encoding": "canon/2",
     "home": "<sha256 of the authority key>", "generation": 3, "floor_sha256": "<hex>",
     "reset_from": null, "reason": null, "time_us": 1762257600000000,
     "public_key": "<hex>", "sig": "<Ed25519, hex>"}

`home` is the home's id, the key id of the authority key. `floor_sha256` is the SHA-256 of the home's signed floor file
as it stands at that generation, and the SHA-256 of nothing for a home with no floor (`EMPTY_FLOOR_SHA256`). The
signature covers `SIGNING_DOMAIN` and the canon/2 bytes of every member but `sig`. A statement that carries
`reset_from` and `reason` (both, never one) is a reset the owner signed, for a floor reset, a restored backup or a
home moved to another place.

The witness keeps one head per home and applies one rule (`head_refusal`). A generation never goes down, and the same
generation always means the same floor. A request that breaks the rule is refused and leaves the head as it was. A
reset is accepted only when its `reset_from` is the generation the witness holds now, so an old reset cannot be played
again, and it moves the head to the generation the reset names. The witness pins the authority keys it accepts for this
statement kind and for no other, so an authority key never signs a root and an instance key never signs a home.

The witness answers with its own cosignature (`prismpath-home-witness/1`), signed by the witness key, which a home
checks under the witness key it pins (`standing`). What this proves and what it does not is in `SPEC.md` under what
the home cannot tell from inside: the check is only as strong as the files that name the witness, and an owner's own
authority key can sign a reset, which is why every reset stays in the witness's head with its reason.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, Iterable, List, Optional, Tuple

from prismpath import canon
from prismpath.kernel import causes
from prismpath.onion import keys

FORMAT = "prismpath-home-generation/1"
SIGNING_DOMAIN = b"prismpath-home-generation/1\x00"
COSIGNATURE_FORMAT = "prismpath-home-witness/1"
COSIGNATURE_DOMAIN = b"prismpath-home-witness/1\x00"
HEAD_LOG = "home"                                    # the log name a home's head is kept under at the witness
EMPTY_FLOOR_SHA256 = hashlib.sha256(b"").hexdigest()  # the floor digest of a home that holds no floor
MAX_REASON = 200
MAX_RESETS = 64                                      # how many resets a head keeps for the owner to read

_STATEMENT_BODY = ("format", "encoding", "home", "generation", "floor_sha256", "reset_from", "reason", "time_us",
                   "public_key")
_COSIGNATURE_BODY = ("format", "encoding", "statement_sha256", "home", "generation", "floor_sha256", "reset_from",
                     "witness_key_id", "witness_public_key", "time_us")

# What a home reports of itself, and how it stands against what its witness holds.
AGREES = "agrees"                    # the same generation and the same floor
NOT_REPORTED = "not reported"        # the witness holds nothing for this home yet
AHEAD = "ahead"                      # the home is past the witness, which will take the generation at the next write
OLDER = "older"                      # the home's generation is below the witness's
FORKED = "forked"                    # the same generation under another floor
EMPTIED = "emptied"                  # the home holds no floor and the witness holds a later generation
INVALID = "invalid"                  # the witness's answer does not verify under the pinned key, or is for another home

OLDER_CAUSE = causes.HOME_GENERATION_OLDER      # registered in kernel/causes.py, the authority for the names
EMPTIED_CAUSE = causes.HOME_EMPTIED


def head_key(home_id: str) -> str:
    """The key of a home's head in a witness's state: the home id, this statement's format and the home log."""
    return f"{home_id}/{FORMAT}/{HEAD_LOG}"


def floor_sha256(floor_bytes: Optional[bytes]) -> str:
    """The digest a statement carries for a floor file's bytes, or for no floor."""
    return hashlib.sha256(floor_bytes or b"").hexdigest()


def _hex(value: Any, size: int) -> bool:
    return isinstance(value, str) and len(value) == 2 * size and not value.strip("0123456789abcdef")


def _whole(value: Any) -> bool:
    return type(value) is int and value >= 1


def signed_bytes(statement: dict) -> bytes:
    return SIGNING_DOMAIN + canon.canon2_bytes({key: statement[key] for key in _STATEMENT_BODY})


def make_statement(signer: keys.Signer, *, generation: int, floor_digest: str, reset_from: Optional[int] = None,
                   reason: Optional[str] = None, time_us: int) -> dict:
    """A home's statement of its generation, signed with its authority key. `time_us` is the signer's own claim."""
    statement = {"format": FORMAT, canon.ENCODING_KEY: canon.CANON2, "home": signer.key_id,
                 "generation": generation, "floor_sha256": floor_digest, "reset_from": reset_from, "reason": reason,
                 "time_us": time_us, "public_key": signer.public_raw.hex()}
    statement["sig"] = signer.sign(signed_bytes(statement)).hex()
    return statement


def statement_hash(statement: dict) -> str:
    """The statement's content address, signature included: sha256 over its canon/2 bytes."""
    return canon.document_hash(statement)


def _reset_problem(statement: dict) -> Optional[str]:
    reset_from, reason = statement["reset_from"], statement["reason"]
    if reset_from is None and reason is None:
        return None
    if reset_from is None or reason is None or not _whole(reset_from):
        return "bad_reset"
    if not isinstance(reason, str) or not 0 < len(reason) <= MAX_REASON or any(
            ord(character) < 0x20 or ord(character) == 0x7f for character in reason):
        return "bad_reset"
    return None


def statement_problem(statement: Any, pinned_authorities: Iterable[bytes]) -> Optional[str]:
    """Why a statement is not one the witness accepts, as one word, or None. The words are `bad_format`, `bad_reset`
    (a reset with no reason, no `reset_from` or a reason that is not a short line of text), `unpinned_signer` (not
    signed by an authority key this witness was told to accept) and `bad_signature`."""
    if not isinstance(statement, dict) or set(statement) != set(_STATEMENT_BODY) | {"sig"} \
            or statement["format"] != FORMAT or statement["encoding"] != canon.CANON2 \
            or not _whole(statement["generation"]) or type(statement["time_us"]) is not int \
            or not _hex(statement["floor_sha256"], 32) or not _hex(statement["public_key"], 32) \
            or not _hex(statement["sig"], 64) or not isinstance(statement["home"], str):
        return "bad_format"
    if keys.key_id_of(bytes.fromhex(statement["public_key"])) != statement["home"]:
        return "bad_format"
    problem = _reset_problem(statement)
    if problem:
        return problem
    if statement["home"] not in {keys.key_id_of(raw) for raw in pinned_authorities}:
        return "unpinned_signer"
    try:
        message = signed_bytes(statement)
    except canon.CanonicalError:
        return "bad_format"
    keys.require()
    if not keys.verify(bytes.fromhex(statement["public_key"]), bytes.fromhex(statement["sig"]), message):
        return "bad_signature"
    return None


def head_refusal(head: Optional[dict], statement: dict) -> Optional[Tuple[str, str]]:
    """(reason, sentence) when the witness's rule refuses an otherwise good statement against its head, else None.

    `head` holds `generation` and `floor_sha256` as the witness last accepted them, or is None for a home it has not
    seen. A plain statement is refused when its generation is below the head's (`older`), or is the head's with
    another floor (`fork`). A reset is refused unless its `reset_from` is the head's generation (`reset_not_current`)."""
    if head is None:
        return None
    if statement["reset_from"] is not None:
        if statement["reset_from"] != head["generation"]:
            return ("reset_not_current", f"the reset is from generation {statement['reset_from']} and the witness "
                                         f"holds generation {head['generation']} for this home")
        return None
    if statement["generation"] < head["generation"]:
        return ("older", f"generation {statement['generation']} is below generation {head['generation']}, the last "
                         f"the witness accepted for this home")
    if statement["generation"] == head["generation"] and statement["floor_sha256"] != head["floor_sha256"]:
        return ("fork", f"generation {statement['generation']} is under another floor than the one the witness "
                        f"accepted at that generation")
    return None


def next_head(head: Optional[dict], statement: dict, cosignature: dict) -> dict:
    """The head after a statement the rule accepted: its generation and floor, the statement's hash, the witness's
    cosignature (what a reader who asks gets) and the resets so far, each with its reason."""
    resets: List[dict] = list((head or {}).get("resets", []))
    if statement["reset_from"] is not None:
        resets.append({"from": statement["reset_from"], "to": statement["generation"], "reason": statement["reason"],
                       "statement_sha256": statement_hash(statement)})
    return {"generation": statement["generation"], "floor_sha256": statement["floor_sha256"],
            "statement_sha256": statement_hash(statement), "cosignature": cosignature,
            "resets": resets[-MAX_RESETS:]}


# ------------------------------------------------------------------ the witness's cosignature

def cosignature_signed_bytes(cosignature: dict) -> bytes:
    return COSIGNATURE_DOMAIN + canon.canon2_bytes({key: cosignature[key] for key in _COSIGNATURE_BODY})


def make_cosignature(witness_key: keys.Signer, statement: dict, time_us: int) -> dict:
    cosignature = {"format": COSIGNATURE_FORMAT, canon.ENCODING_KEY: canon.CANON2,
                   "statement_sha256": statement_hash(statement), "home": statement["home"],
                   "generation": statement["generation"], "floor_sha256": statement["floor_sha256"],
                   "reset_from": statement["reset_from"], "witness_key_id": witness_key.key_id,
                   "witness_public_key": witness_key.public_raw.hex(), "time_us": time_us}
    cosignature["sig"] = witness_key.sign(cosignature_signed_bytes(cosignature)).hex()
    return cosignature


def cosignature_problem(cosignature: Any) -> Optional[str]:
    """Why a home cosignature is not well formed or does not verify under the key it carries, or None."""
    if not isinstance(cosignature, dict) or set(cosignature) != set(_COSIGNATURE_BODY) | {"sig"} \
            or cosignature["format"] != COSIGNATURE_FORMAT or cosignature["encoding"] != canon.CANON2 \
            or not _whole(cosignature["generation"]) or type(cosignature["time_us"]) is not int \
            or not (cosignature["reset_from"] is None or _whole(cosignature["reset_from"])) \
            or not isinstance(cosignature["home"], str) or not _hex(cosignature["floor_sha256"], 32) \
            or not _hex(cosignature["statement_sha256"], 32) or not _hex(cosignature["witness_public_key"], 32) \
            or not _hex(cosignature["sig"], 64):
        return "bad_cosignature"
    if keys.key_id_of(bytes.fromhex(cosignature["witness_public_key"])) != cosignature["witness_key_id"]:
        return "witness_key_id_mismatch"
    try:
        message = cosignature_signed_bytes(cosignature)
    except canon.CanonicalError:
        return "bad_cosignature"
    keys.require()
    if not keys.verify(bytes.fromhex(cosignature["witness_public_key"]), bytes.fromhex(cosignature["sig"]), message):
        return "bad_witness_signature"
    return None


# ------------------------------------------------------------------ the home's check of the witness's answer

def standing(home_id: str, generation: int, floor_digest: str, holds_floor: bool, answer: Optional[dict],
             pinned_witness: bytes) -> Dict[str, Any]:
    """How a home stands against the cosignature its witness holds for it, and `ok`, whether the home may go on.

    `generation` and `floor_digest` are the home's own, `holds_floor` is whether it holds a signed floor at all (a home
    with none is at generation 1), and `answer` is the witness's last cosignature for this home, or None when it holds
    none. The witness's key is the reader's own pin. `cause` is the registered cause of a home found older or emptied.
    A home ahead of the witness is not a rollback: the witness takes the generation at the next write."""
    if answer is None:
        return {"status": NOT_REPORTED, "ok": True, "cause": None,
                "detail": "the witness holds no generation for this home yet"}
    problem = cosignature_problem(answer)
    if problem or answer["witness_key_id"] != keys.key_id_of(pinned_witness):
        return {"status": INVALID, "ok": False, "cause": None,
                "detail": f"the witness's answer does not verify under the pinned witness key "
                          f"({problem or 'another key'})"}
    if answer["home"] != home_id:
        return {"status": INVALID, "ok": False, "cause": None, "detail": "the witness answered for another home"}
    held = answer["generation"]
    if generation > held:
        return {"status": AHEAD, "ok": True, "cause": None,
                "detail": f"the home is at generation {generation} and the witness holds {held}"}
    if generation < held:
        if not holds_floor:
            return {"status": EMPTIED, "ok": False, "cause": EMPTIED_CAUSE,
                    "detail": f"the home holds no floor and the witness holds generation {held} for it, so it was "
                              f"emptied and initialised again"}
        return {"status": OLDER, "ok": False, "cause": OLDER_CAUSE,
                "detail": f"the home is at generation {generation} and the witness holds {held}, so an earlier set "
                          f"of its signed files was put back"}
    if floor_digest != answer["floor_sha256"]:
        return {"status": FORKED, "ok": False, "cause": OLDER_CAUSE,
                "detail": f"the home's floor at generation {generation} is not the floor the witness accepted at "
                          f"that generation"}
    return {"status": AGREES, "ok": True, "cause": None,
            "detail": f"the home is at generation {generation}, as the witness holds it"}
