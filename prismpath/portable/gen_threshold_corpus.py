# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The authority threshold cases of the distribution corpus (spec-policy-distribution.md, cases 371 to 376), written by
`gen_distribution_corpus.build` after its own cases and so appended to `distribution.json` and never in among them."""
from __future__ import annotations

from typing import Dict, List, Optional

from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution import verify as verifier
from prismpath.distribution.trust import TrustStore
from prismpath.kernel import canon2
from prismpath.onion import keys as onion_keys
from prismpath.portable.gen_distribution_corpus import (NOT_BEFORE, NOW, QUALIFICATION, STREAM, envelope_doc, image,
                                                        pep_document, public_raw, replay, test_key)


def build_threshold(spec: Dict[int, dict]) -> List[dict]:
    """The threshold cases on a `host` PEP, which Python and Rust replay, then the same on a `mesh` PEP, which Python
    and the C core replay (I1). The host cases come first and keep the names and bytes they had."""
    return build_threshold_on("host", spec) + build_threshold_on("mesh", spec)


def build_threshold_on(kind: str, spec: Dict[int, dict]) -> List[dict]:
    """S4, S5, O2, O5 (cases 371 to 376): a PEP of `kind` whose trust store holds the authority keys A, B and C at a
    threshold of 2 reads releases signed by some of them, a container that repeats a key, an unknown key and a bad
    signature among its entries, and rotations that change the threshold."""
    implementations = {"host": ("P", "R"), "mesh": ("P", "C")}[kind]
    body = image()
    pep = (verifier.PepView(kind, STREAM, qualification=QUALIFICATION) if kind == "host"
           else verifier.PepView(kind, STREAM))                  # only a host admits images under a qualification
    store = TrustStore.with_keys([public_raw(test_key(name)) for name in ("A", "B", "C")], threshold=2)
    release = canon2.dumps(envelope_doc(body, targets=[kind]))
    suffix = "" if kind == "host" else f"_on_{kind}"
    cases: List[dict] = []

    def add(number: int, name: str, expected: Optional[str], sealed: bytes, *, payload: bytes = body,
            trust: TrustStore = store) -> None:
        case = {"case": number, "name": f"{number:03d}_{name}{suffix}",
                "runs_on": [one for one in spec[number]["runs_on"] if one in implementations],
                "trust": trust.document(), "pep": pep_document(pep), "now": NOW, "sealed": sealed.hex(),
                "body": payload.hex()}
        case["expect"] = replay(case)
        assert case["expect"]["cause"] == expected, (case["name"], case["expect"], expected)
        cases.append(case)

    def sealed_by(envelope_bytes: bytes, *names: str) -> bytes:
        return env.seal(envelope_bytes, [test_key(name) for name in names])

    def with_bad_signature(envelope_bytes: bytes, bad: str, *good: str) -> bytes:
        """The container of `good` signers and one entry by `bad` whose signature is another key's."""
        message = env.signed_message(envelope_bytes)
        entries = [(env.key_id(public_raw(test_key(name))), onion_keys.as_signer(test_key(name)).sign(message))
                   for name in good]
        entries.append((env.key_id(public_raw(test_key(bad))), bytes(64)))
        return env.seal_entries(envelope_bytes, sorted(entries))

    add(371, "two_of_three", None, sealed_by(release, "A", "B"))
    add(371, "three_of_three", None, sealed_by(release, "A", "B", "C"))
    add(372, "one_of_three", "dist:below-threshold", sealed_by(release, "A"))
    add(372, "an_unknown_key_alone", "dist:unknown-key", sealed_by(release, "U"))
    entry = env.unseal(sealed_by(release, "A"))[1][0]
    add(373, "a_key_signing_twice", "dist:bad-format", env.seal_entries(release, [entry, entry]))
    add(374, "one_held_key_and_one_unknown", "dist:below-threshold", sealed_by(release, "A", "U"))
    add(374, "two_held_keys_and_one_unknown", None, sealed_by(release, "A", "B", "U"))
    add(375, "two_good_and_one_bad", None, with_bad_signature(release, "C", "A", "B"))
    add(375, "one_good_and_one_bad", "dist:below-threshold", with_bad_signature(release, "C", "A"))

    def rotation(threshold: Optional[int]) -> bytes:
        doc = {canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-rotation/1",
               "add": public_raw(test_key("D")).hex(), "retire": ""}
        if threshold is not None:
            doc["threshold"] = threshold
        return canon.canon2_bytes(doc)

    def rotation_sealed(listed: bytes, *names: str) -> bytes:
        doc = {"artifact": "trust.rotation", "body_sha256": canon.sha256_hex(listed), "body_size": len(listed),
               canon.ENCODING_KEY: canon.CANON2, "expires": 0, "format": env.FORMAT, "meta": {},
               "not_before": NOT_BEFORE, "policy_sha256": env.ZERO_HASH, "release": env.ZERO_HASH, "replaces": "",
               "seq": 1, "stream": env.TRUST_STREAM, "targets": [kind], "widens": False}
        return sealed_by(canon2.dumps(doc), *names)

    raised = rotation(3)
    add(376, "raising_to_three_signed_by_two_and_the_new_key", None, rotation_sealed(raised, "A", "B", "D"), payload=raised)
    add(376, "raising_to_three_with_one_old_signature", "dist:below-threshold", rotation_sealed(raised, "A", "D"),
        payload=raised)
    add(376, "raising_to_three_without_the_new_key", "dist:rotation-invalid", rotation_sealed(raised, "A", "B"),
        payload=raised)
    four = rotation(4)
    add(376, "raising_to_four_signed_three_times", "dist:rotation-invalid", rotation_sealed(four, "A", "B", "D"),
        payload=four)
    five = rotation(5)
    add(376, "raising_to_five", "dist:bad-format", rotation_sealed(five, "A", "B", "D"), payload=five)
    after = store.apply_rotation(env.read(env.unseal(rotation_sealed(raised, "A", "B", "D"))[0]), raised)
    assert after.threshold == 3
    add(376, "a_release_by_two_after_raising_to_three", "dist:below-threshold", sealed_by(release, "A", "B"), trust=after)
    add(376, "a_release_by_three_after_raising_to_three", None, sealed_by(release, "A", "B", "D"), trust=after)
    return cases
