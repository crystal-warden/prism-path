# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze cross-language vectors for a home's generation held by an outside witness, so a Rust verifier accepts and
refuses the statements Python does and applies the same rule to the same histories.

    python prismpath/portable/gen_home_generation_fixtures.py   ->  conformance/home_generation.json

Every key is a fixed seed and every time a fixed number, so Ed25519 (deterministic) writes the same bytes on every run
and regeneration is byte identical. Each expected answer is computed by RUNNING the Python reference, never written by
hand:

    home_generation.statement_problem, cosignature_problem and standing     for single statements and answers
    witness.Witness.cosign_home                                              for each step of a history, on a real
                                                                             witness with its state on disk

Sections (each case is `{"name", ...inputs, "expect"}`):

    statements      a statement and the pinned authority keys -> the problem word or null
    cosignatures    a home cosignature -> the problem word or null
    histories       the pinned authority keys and a list of steps. Each step is a statement and what the witness did
                    with it: accepted (with the head it then holds and its cosignature) or refused (reason and
                    sentence). The histories hold good, rolled back, emptied and reset sequences.
    standings       a home's own generation and floor, the witness's answer and the reader's pinned witness key -> how
                    the home stands against it, with its registered cause

`prismpath-hotswap-rs/tests/test_home_generation_cross_language.rs` replays the crate copy of this file.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath.ledgers import home_generation as hg  # noqa: E402
from prismpath.ledgers import witness  # noqa: E402
from prismpath.onion import keys  # noqa: E402

OUT = HERE / "conformance" / "home_generation.json"
FORMAT_VERSION = 1
TIME_US = 1762257600000000

AUTHORITY = keys.fixed_signer(bytes([1]) * 32)
OTHER_AUTHORITY = keys.fixed_signer(bytes([2]) * 32)
WITNESS = keys.fixed_signer(bytes([3]) * 32)
OTHER_WITNESS = keys.fixed_signer(bytes([4]) * 32)

FLOOR_A = "aa" * 32
FLOOR_B = "bb" * 32
FLOOR_C = "cc" * 32
EMPTY = hg.EMPTY_FLOOR_SHA256


def flip(text: str) -> str:
    """The same hex with its last digit changed."""
    return text[:-1] + ("0" if text[-1] != "0" else "1")


def statement(generation: int, floor: str = FLOOR_A, signer=AUTHORITY, reset_from=None, reason=None, time_us=None) -> dict:
    return hg.make_statement(signer, generation=generation, floor_digest=floor, reset_from=reset_from, reason=reason,
                             time_us=TIME_US + generation if time_us is None else time_us)


def resigned(doc: dict, signer=AUTHORITY) -> dict:
    """A statement the authority key signs after its content was changed: a lie with a good signature."""
    out = dict(doc)
    out["sig"] = signer.sign(hg.signed_bytes(out)).hex()
    return out


def resigned_cosignature(doc: dict, signer=WITNESS) -> dict:
    out = dict(doc)
    out["sig"] = signer.sign(hg.cosignature_signed_bytes(out)).hex()
    return out


def pins(*signers) -> list:
    return [signer.public_raw.hex() for signer in signers]


def raw(hexes) -> list:
    return [bytes.fromhex(item) for item in hexes]


# ------------------------------------------------------------------------------------ statements

def statement_cases() -> list:
    good = statement(2)
    reset = statement(1, EMPTY, reset_from=3, reason="restored from the backup of Tuesday")
    pinned = pins(AUTHORITY)
    without = lambda doc, key: {name: value for name, value in doc.items() if name != key}  # noqa: E731
    cases = [
        ("good, a plain generation", good, pinned),
        ("good, a reset with its reason", reset, pinned),
        ("good, a reason with letters outside ASCII", statement(4, reset_from=3, reason="déménagé"), pinned),
        ("good, the longest reason", statement(4, reset_from=3, reason="r" * 200), pinned),
        ("good, a reset to the same generation", statement(3, reset_from=3, reason="same"), pinned),
        ("good, among two pinned keys", good, pins(OTHER_AUTHORITY, AUTHORITY)),
        ("signed by a key nobody pinned", statement(2, signer=OTHER_AUTHORITY), pinned),
        ("no key pinned at all", good, []),
        ("signature changed", dict(good, sig=flip(good["sig"])), pinned),
        ("content changed after signing", dict(good, generation=9), pinned),
        ("floor changed after signing", dict(good, floor_sha256=FLOOR_B), pinned),
        ("reason changed after signing", dict(reset, reason="another"), pinned),
        ("another key's signature under this home's name", dict(good, sig=statement(2, signer=OTHER_AUTHORITY)["sig"]),
         pinned),
        ("home is not the key's id", resigned(dict(good, home=OTHER_AUTHORITY.key_id)), pins(AUTHORITY, OTHER_AUTHORITY)),
        ("a member missing", without(good, "time_us"), pinned),
        ("the reset members missing", without(without(good, "reset_from"), "reason"), pinned),
        ("an extra member", resigned(dict(good, extra=1)), pinned),
        ("another format", resigned(dict(good, format="prismpath-home-generation/2")), pinned),
        ("another encoding", resigned(dict(good, encoding="canon/1")), pinned),
        ("generation zero", resigned(dict(good, generation=0)), pinned),
        ("generation negative", resigned(dict(good, generation=-1)), pinned),
        ("generation true", resigned(dict(good, generation=True)), pinned),
        ("generation a string", resigned(dict(good, generation="2")), pinned),
        ("generation a float", dict(good, generation=2.0), pinned),
        ("time a string", resigned(dict(good, time_us="1")), pinned),
        ("floor digest in capitals", resigned(dict(good, floor_sha256=FLOOR_A.upper())), pinned),
        ("floor digest too short", resigned(dict(good, floor_sha256=FLOOR_A[:-2])), pinned),
        ("floor digest not hex", resigned(dict(good, floor_sha256="zz" * 32)), pinned),
        ("public key too short", resigned(dict(good, public_key=good["public_key"][:-2])), pinned),
        ("signature in capitals", dict(good, sig=good["sig"].upper()), pinned),
        ("signature too short", dict(good, sig=good["sig"][:-2]), pinned),
        ("a reset with no reason", resigned(dict(reset, reason=None)), pinned),
        ("a reason with no reset", resigned(dict(good, reason="why")), pinned),
        ("an empty reason", resigned(dict(reset, reason="")), pinned),
        ("a reason past the limit", resigned(dict(reset, reason="r" * 201)), pinned),
        ("a reason with a line feed", resigned(dict(reset, reason="two\nlines")), pinned),
        ("a reason with a delete character", resigned(dict(reset, reason="del\x7f")), pinned),
        ("a reason that is not a string", resigned(dict(reset, reason=7)), pinned),
        ("reset from zero", resigned(dict(reset, reset_from=0)), pinned),
        ("reset from true", resigned(dict(reset, reset_from=True)), pinned),
        ("reset from a string", resigned(dict(reset, reset_from="3")), pinned),
        ("not an object", [1, 2], pinned),
    ]
    return [{"name": name, "statement": doc, "pinned": keys_, "expect": hg.statement_problem(doc, raw(keys_))}
            for name, doc, keys_ in cases]


# ------------------------------------------------------------------------------------ cosignatures

def cosignature_cases() -> list:
    plain = hg.make_cosignature(WITNESS, statement(2), TIME_US + 20)
    reset = hg.make_cosignature(WITNESS, statement(1, EMPTY, reset_from=3, reason="restored"), TIME_US + 21)
    swapped = dict(plain, witness_public_key=OTHER_WITNESS.public_raw.hex(), witness_key_id=OTHER_WITNESS.key_id)
    without = lambda doc, key: {name: value for name, value in doc.items() if name != key}  # noqa: E731
    cases = [
        ("good, a plain generation", plain),
        ("good, a reset", reset),
        ("signed by another key than the one it names", swapped),
        ("signature changed", dict(plain, sig=flip(plain["sig"]))),
        ("generation changed after signing", dict(plain, generation=9)),
        ("floor changed after signing", dict(plain, floor_sha256=FLOOR_B)),
        ("home changed after signing", dict(plain, home=OTHER_AUTHORITY.key_id)),
        ("key id is not the key's", dict(plain, witness_key_id=OTHER_WITNESS.key_id)),
        ("a member missing", without(plain, "time_us")),
        ("an extra member", dict(plain, extra=1)),
        ("another format", dict(plain, format="prismpath-home-witness/2")),
        ("another encoding", dict(plain, encoding="canon/1")),
        ("generation zero", resigned_cosignature(dict(plain, generation=0))),
        ("generation true", resigned_cosignature(dict(plain, generation=True))),
        ("reset from zero", resigned_cosignature(dict(plain, reset_from=0))),
        ("reset from a string", resigned_cosignature(dict(plain, reset_from="3"))),
        ("home not a string", resigned_cosignature(dict(plain, home=5))),
        ("statement hash not hex", dict(plain, statement_sha256="zz" * 32)),
        ("statement hash in capitals", dict(plain, statement_sha256=plain["statement_sha256"].upper())),
        ("floor digest too short", resigned_cosignature(dict(plain, floor_sha256=FLOOR_A[:-2]))),
        ("signature in capitals", dict(plain, sig=plain["sig"].upper())),
        ("signature too short", dict(plain, sig=plain["sig"][:-2])),
        ("time a string", resigned_cosignature(dict(plain, time_us="1"))),
        ("not an object", "plain"),
    ]
    return [{"name": name, "cosignature": doc, "expect": hg.cosignature_problem(doc)} for name, doc in cases]


# ------------------------------------------------------------------------------------ histories

def run_history(state_dir: Path, name: str, pinned_signers, steps: list) -> dict:
    """Play `steps` (statements) against a real witness that pins `pinned_signers` and say what it did with each. Each
    history has a witness of its own, so no head is shared between two."""
    state_dir.mkdir(parents=True, exist_ok=True)
    held = witness.Witness(WITNESS, [], str(state_dir / f"history-{len(list(state_dir.iterdir()))}.json"),
                           [signer.public_raw for signer in pinned_signers])
    out = []
    for index, doc in enumerate(steps):
        try:
            cosignature = held.cosign_home(doc, time_us=TIME_US + 100 + index)
        except witness.Refused as refused:
            out.append({"statement": doc, "expect": {"refused": refused.reason, "message": str(refused)}})
            continue
        entry = held.state[hg.head_key(doc["home"])]
        out.append({"statement": doc, "cosignature": cosignature,
                    "expect": {"accepted": {"generation": entry["generation"], "floor_sha256": entry["floor_sha256"],
                                            "statement_sha256": entry["statement_sha256"],
                                            "resets": entry["resets"]}}})
    return {"name": name, "pinned": pins(*pinned_signers), "steps": out}


def history_cases(state_dir: Path) -> list:
    pinned = (AUTHORITY,)
    first = lambda generation, floor=FLOOR_A: statement(generation, floor)  # noqa: E731
    return [
        run_history(state_dir, "good, a home that only goes forward", pinned,
                    [first(1, EMPTY), first(2, FLOOR_A), first(2, FLOOR_A), first(3, FLOOR_B), first(7, FLOOR_C)]),
        run_history(state_dir, "rolled back, an earlier set put back and written again", pinned,
                    [first(2), first(3, FLOOR_B), first(4, FLOOR_C), first(3, FLOOR_B), first(2), first(4, FLOOR_C)]),
        run_history(state_dir, "rolled back, another floor at a generation the witness holds", pinned,
                    [first(2), first(3, FLOOR_B), first(3, FLOOR_C), first(3, FLOOR_B)]),
        run_history(state_dir, "emptied, a home with no floor initialised again", pinned,
                    [first(1, EMPTY), first(2), first(3, FLOOR_B), first(1, EMPTY), first(2, FLOOR_C), first(2, FLOOR_A)]),
        run_history(state_dir, "reset, a restored backup signed by the authority key", pinned,
                    [first(2), first(3, FLOOR_B), first(4, FLOOR_C),
                     statement(3, FLOOR_B, reset_from=4, reason="restored from the backup of Tuesday"),
                     first(3, FLOOR_B), first(4, FLOOR_C), first(2)]),
        run_history(state_dir, "reset, one that is not from the generation the witness holds", pinned,
                    [first(2), first(3, FLOOR_B),
                     statement(1, EMPTY, reset_from=2, reason="from too low"),
                     statement(1, EMPTY, reset_from=9, reason="from too high"),
                     statement(1, EMPTY, reset_from=3, reason="from the right generation"),
                     statement(1, EMPTY, reset_from=3, reason="played again")]),
        run_history(state_dir, "reset, not signed by a key the witness pins or not signed at all", pinned,
                    [first(2), first(3, FLOOR_B),
                     statement(1, EMPTY, signer=OTHER_AUTHORITY, reset_from=3, reason="a stranger's reset"),
                     dict(statement(1, EMPTY, reset_from=3, reason="forged"),
                          sig=flip(statement(1, EMPTY, reset_from=3, reason="forged")["sig"])),
                     dict(statement(1, EMPTY, reset_from=3, reason="edited"), generation=2)]),
        run_history(state_dir, "reset, badly formed reasons leave the head where it was", pinned,
                    [first(2), first(3, FLOOR_B),
                     resigned(dict(statement(1, EMPTY, reset_from=3, reason="x"), reason="")),
                     resigned(dict(statement(1, EMPTY, reset_from=3, reason="x"), reason="two\nlines")),
                     resigned(dict(statement(1, EMPTY), reason="why")),
                     first(3, FLOOR_B)]),
        run_history(state_dir, "two homes, one head each", (AUTHORITY, OTHER_AUTHORITY),
                    [first(2), statement(5, FLOOR_B, signer=OTHER_AUTHORITY), first(3, FLOOR_B),
                     statement(4, FLOOR_B, signer=OTHER_AUTHORITY), statement(3, FLOOR_C, signer=OTHER_AUTHORITY)]),
        run_history(state_dir, "a witness that pins no key for this home refuses it", (OTHER_AUTHORITY,),
                    [first(1, EMPTY)]),
    ]


# ------------------------------------------------------------------------------------ standings

def standing_cases() -> list:
    home = AUTHORITY.key_id
    held = hg.make_cosignature(WITNESS, statement(3, FLOOR_B), TIME_US + 50)
    other_home = hg.make_cosignature(WITNESS, statement(3, FLOOR_B, signer=OTHER_AUTHORITY), TIME_US + 51)
    under_other_key = hg.make_cosignature(OTHER_WITNESS, statement(3, FLOOR_B), TIME_US + 52)
    forged = dict(held, generation=1)
    broken = dict(held, extra=1)
    witness_pin = WITNESS.public_raw.hex()

    def case(name, generation, floor, holds_floor, answer, pin=witness_pin, who=home):
        result = hg.standing(who, generation, floor, holds_floor, answer, bytes.fromhex(pin))
        return {"name": name, "home": who, "generation": generation, "floor_sha256": floor, "holds_floor": holds_floor,
                "answer": answer, "pinned_witness": pin, "expect": result}

    return [
        case("the witness holds nothing for this home", 3, FLOOR_B, True, None),
        case("the same generation and the same floor", 3, FLOOR_B, True, held),
        case("the home is ahead of the witness", 4, FLOOR_C, True, held),
        case("an earlier set put back", 2, FLOOR_A, True, held),
        case("an earlier set, one generation below", 2, FLOOR_B, True, held),
        case("the same generation under another floor", 3, FLOOR_C, True, held),
        case("emptied, no floor and the first generation", 1, EMPTY, False, held),
        case("no floor at the generation the witness holds", 3, EMPTY, False, held),
        case("no floor and the home is ahead", 4, EMPTY, False, held),
        case("the first generation, agreed", 1, EMPTY, False,
             hg.make_cosignature(WITNESS, statement(1, EMPTY), TIME_US + 53)),
        case("an answer under another witness key", 3, FLOOR_B, True, under_other_key),
        case("an answer for another home", 3, FLOOR_B, True, other_home),
        case("an answer whose content was changed", 3, FLOOR_B, True, forged),
        case("an answer that is not well formed", 3, FLOOR_B, True, broken),
        case("an answer that is not an object", 3, FLOOR_B, True, "held"),
        case("the answer to a reset", 1, EMPTY, False,
             hg.make_cosignature(WITNESS, statement(1, EMPTY, reset_from=3, reason="restored"), TIME_US + 54)),
    ]


# ------------------------------------------------------------------------------------ the file

def build() -> dict:
    with tempfile.TemporaryDirectory(prefix="cw_home_generation_gen_") as scratch:
        return {
            "format_version": FORMAT_VERSION,
            "note": ("Vectors for a home's generation held by an outside witness. Every key is a fixed seed and "
                     "every time a fixed number. Each expect is what the Python reference returned, a witness run on "
                     "the histories. A verifier must give the same word, the same head and the same standing. "
                     "Generated by gen_home_generation_fixtures.py."),
            "keys": {"authority": AUTHORITY.public_raw.hex(), "other_authority": OTHER_AUTHORITY.public_raw.hex(),
                     "witness": WITNESS.public_raw.hex(), "other_witness": OTHER_WITNESS.public_raw.hex()},
            "empty_floor_sha256": EMPTY,
            "statements": statement_cases(),
            "cosignatures": cosignature_cases(),
            "histories": history_cases(Path(scratch)),
            "standings": standing_cases(),
        }


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=True) + "\n"


def main() -> int:
    OUT.write_text(render())
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
