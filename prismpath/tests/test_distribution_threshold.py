# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The authority threshold (spec-policy-distribution.md S4, S5, O2, O5): an envelope is signed when at least the
threshold of distinct trusted keys have valid signatures over it, a rotation can change the threshold, the trust store
and the anchor hold it, and the sealing tool adds one signature at a time. Each test names the case of section 20 it
covers, and cases 371 to 376 are also in the frozen corpus every implementation replays."""
import json

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import kinds, state_record  # noqa: E402
from prismpath.distribution import trust as trust_module  # noqa: E402
from prismpath.distribution.kinds import Refused  # noqa: E402
from prismpath.distribution.trust import TrustStore  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import GEN, trust_statement  # noqa: E402

BELOW = "dist:below-threshold"


def _store(threshold=2, names=("A", "B", "C")):
    return TrustStore.with_keys([GEN.public_raw(GEN.test_key(name)) for name in names], threshold=threshold)


def _message(*names):
    envelope_bytes = b"an envelope"
    return env.signed_message(envelope_bytes), [(_dist.key_id(name), GEN.test_key(name).sign(env.signed_message(envelope_bytes)))
                                                for name in names]


def _cause(store, *names):
    message, entries = _message(*names)
    return store.counting(sorted(entries), message).cause


def test_case_371_the_threshold_of_keys_signs_an_envelope():
    assert _cause(_store(), "A", "B") is None
    assert _cause(_store(), "A", "B", "C") is None
    assert _cause(_store(3), "A", "B") == BELOW
    assert _cause(_store(1), "C") is None


def test_case_372_one_short_is_below_the_threshold_and_no_signature_keeps_its_old_cause():
    assert _cause(_store(), "A") == BELOW
    assert _cause(_store(), "U") == "dist:unknown-key"
    assert _cause(_store(1), "U") == "dist:unknown-key"          # a threshold of 1 never gives the new cause


def test_case_373_a_key_never_counts_twice():
    """S2 refuses a repeated key id before any signature is read, and counting is by distinct key besides."""
    message, entries = _message("A")
    assert _cause(_store(), "A") == BELOW
    sealed = env.seal_entries(b"an envelope", [entries[0], entries[0]])
    with pytest.raises(Refused) as refused:
        env.unseal(sealed)
    assert refused.value.cause == "dist:bad-format"
    assert _store().counting([entries[0], entries[0]], message).cause == BELOW


def test_case_374_an_unknown_key_does_not_count_and_does_not_refuse():
    assert _cause(_store(), "A", "U") == BELOW
    assert _cause(_store(), "A", "B", "U") is None


def test_case_375_a_bad_extra_signature_does_not_count_and_does_not_refuse():
    message, entries = _message("A", "B", "C")
    bad = [(kid, bytes(64)) if kid == _dist.key_id("C") else (kid, signature) for kid, signature in entries]
    assert _store().counting(sorted(bad), message).cause is None
    assert _store().counting(sorted(bad[:1] + bad[2:]), message).cause == BELOW


def test_a_revoked_or_retired_key_does_not_count_toward_the_threshold():
    store = TrustStore.with_keys([GEN.public_raw(GEN.test_key(name)) for name in ("A", "B", "C")], threshold=2,
                                 revoked_keys=frozenset({_dist.key_id("B")}), retired=frozenset({_dist.key_id("C")}))
    assert _cause(store, "A", "B", "C") == BELOW


def test_the_store_holds_a_threshold_its_keys_can_reach():
    assert TrustStore.from_bytes(_store(3).to_bytes()).threshold == 3
    for threshold, names in ((0, ("A",)), (4, ("A", "B", "C")), (5, ("A", "B", "C", "D", "U")), (True, ("A", "B"))):
        doc = _store(1, names).document()
        doc["threshold"] = threshold
        with pytest.raises(Refused):
            TrustStore.from_bytes(canon.canon2_bytes(doc))
    assert TrustStore.from_bytes(_store(4, ("A", "B", "C", "D")).to_bytes()).threshold == 4


def test_the_anchor_names_the_threshold_and_refuses_one_its_keys_cannot_reach():
    keys = [GEN.public_raw(GEN.test_key(name)) for name in ("A", "B", "C")]
    raw = trust_module.anchor_bytes(keys, target="host", stream=_dist.STREAM, threshold=2)
    assert trust_module.read_anchor(raw).store().threshold == 2
    assert trust_module.read_anchor(trust_module.anchor_bytes(keys, target="host", stream=_dist.STREAM)).threshold == 1
    for threshold in (0, 4, 5):
        with pytest.raises(Refused):
            trust_module.anchor_bytes(keys, target="host", stream=_dist.STREAM, threshold=threshold)


def _read(enforcement_point, signed):
    return state_record.read(signed, enforcement_point.key.public_raw)


@pytest.fixture
def enforcement_point(tmp_path):
    return _dist.HostPep(tmp_path / "host", authorities=["A", "B", "C"], authority_threshold=2, controller="CT")


def test_case_376_a_rotation_changes_the_threshold_under_the_old_rule(enforcement_point):
    short = enforcement_point.rotate(1, add="D", signers=("A", "D"), threshold=3)
    assert _read(enforcement_point, short).cause == BELOW
    lacking = enforcement_point.rotate(1, add="D", signers=("A", "B"), threshold=3)
    assert _read(enforcement_point, lacking).cause == "dist:rotation-invalid"
    assert enforcement_point.pep.trust.threshold == 2 and enforcement_point.pep.trust.trust_seq == 0
    record = _read(enforcement_point, enforcement_point.rotate(1, add="D", signers=("A", "B", "D"), threshold=3))
    assert (record.event, record.trust_seq) == ("trust-applied", 1)
    assert TrustStore.load(enforcement_point.pep.store.path("trust.json")).threshold == 3 == enforcement_point.open().trust.threshold


def test_case_376_a_threshold_the_keys_left_cannot_reach_or_cannot_sign_is_refused(enforcement_point):
    assert _read(enforcement_point, enforcement_point.rotate(1, add="D", signers=("A", "B", "D"), threshold=4)).cause == "dist:rotation-invalid"
    leaving = enforcement_point.rotate(1, add="D", retire="A", signers=("A", "B", "D"), threshold=3)
    assert _read(enforcement_point, leaving).cause == "dist:rotation-invalid"           # the retired key's signature is not the new store's
    retiring = enforcement_point.rotate(1, add="D", retire="A", signers=("A", "B", "C", "D"), threshold=3)
    assert _read(enforcement_point, retiring).event == "trust-applied"
    cannot_reach = enforcement_point.rotate(2, add="E", retire="B", signers=("B", "C", "D", "E"), threshold=4)
    assert _read(enforcement_point, cannot_reach).cause == "dist:rotation-invalid"
    reaching = enforcement_point.rotate(2, add="E", signers=("B", "C", "D", "E"), threshold=4)
    assert _read(enforcement_point, reaching).event == "trust-applied"
    assert enforcement_point.pep.trust.threshold == 4


def test_a_rotation_without_a_threshold_leaves_it_and_keeps_its_bytes(enforcement_point):
    body = _dist.rotation("D")
    assert b"threshold" not in body
    assert _read(enforcement_point, enforcement_point.rotate(1, add="D", signers=("A", "B", "D"))).event == "trust-applied"
    assert enforcement_point.pep.trust.threshold == 2
    assert _read(enforcement_point, enforcement_point.rotate(2, add="E", signers=("A", "E"))).cause == BELOW


def test_a_rotation_threshold_outside_one_to_four_does_not_read():
    for bad in (0, 5, "2", True):
        body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ROTATION_FORMAT,
                                   "add": "ab" * 32, "retire": "", "threshold": bad})
        with pytest.raises(Refused) as refused:
            kinds.read_rotation(body)
        assert refused.value.cause in ("dist:bad-format", "document:not-canonical")
    assert kinds.read_rotation(_dist.rotation("D", threshold=4))["threshold"] == 4


def test_a_provisioned_enforcement_point_refuses_one_signature_and_takes_two(tmp_path):
    enforcement_point = _dist.HostPep(tmp_path / "host", authorities=["A", "B"], authority_threshold=2, controller="CT")
    single = _dist.seal("trust.revocation", _dist.revocation(), seq=1, stream="@trust", signer="A")
    assert _read(enforcement_point, enforcement_point.pep.stage(single, _dist.revocation())).cause == BELOW
    both = env.cosign(single, [GEN.test_key("B")])
    assert _read(enforcement_point, enforcement_point.pep.stage(both, _dist.revocation())).event == "trust-applied"


def test_cosign_adds_signatures_one_key_at_a_time_and_refuses_a_repeat_and_a_fifth():
    sealed = _dist.seal("trust.revocation", _dist.revocation(), seq=1, stream="@trust", signer="A")
    twice = env.cosign(sealed, [GEN.test_key("B")])
    assert [kid for kid, _ in env.unseal(twice)[1]] == sorted([_dist.key_id("A"), _dist.key_id("B")])
    assert env.unseal(twice)[0] == env.unseal(sealed)[0]
    assert env.envelope_id(env.unseal(twice)[0]) == env.envelope_id(env.unseal(sealed)[0])
    for name in ("A", "B"):
        with pytest.raises(Refused):
            env.cosign(twice, [GEN.test_key(name)])
    four = env.cosign(twice, [GEN.test_key("C"), GEN.test_key("D")])
    assert len(env.unseal(four)[1]) == 4
    with pytest.raises(Refused):
        env.cosign(four, [GEN.test_key("E")])
    with pytest.raises(Refused):
        env.cosign(sealed, [])


def test_the_sign_command_co_signs_a_file_and_the_anchor_and_rotate_commands_take_the_threshold(tmp_path):
    from cryptography.hazmat.primitives import serialization as ser
    from prismpath import cli

    def pem(name):
        path = tmp_path / f"{name}.pem"
        path.write_bytes(GEN.test_key(name).private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        return str(path)

    def run(*argv):
        args = cli.build_parser().parse_args(["dist", *argv])
        assert args.func(args) == 0
    sealed = tmp_path / "one.sealed"
    sealed.write_bytes(_dist.seal("trust.revocation", _dist.revocation(), seq=1, stream="@trust", signer="A"))
    run("sign", "--sealed", str(sealed), "--key", pem("B"), "--out", str(tmp_path / "two.sealed"))
    assert len(env.unseal((tmp_path / "two.sealed").read_bytes())[1]) == 2
    for name in ("A", "B", "C"):
        (tmp_path / f"{name}.pub").write_bytes(GEN.public_raw(GEN.test_key(name)))
    (tmp_path / "ctl.pub").write_bytes(GEN.public_raw(GEN.test_key("I")))
    (tmp_path / "N1.pub").write_bytes(GEN.public_raw(GEN.test_key("N1")))
    run("anchor", "--pub", str(tmp_path / "A.pub"), "--pub", str(tmp_path / "B.pub"), "--pub", str(tmp_path / "C.pub"),
        "--target", "mesh", "--stream", _dist.STREAM, "--controller", str(tmp_path / "ctl.pub"),
        "--install-pub", str(tmp_path / "N1.pub"), "--threshold", "2", "--out", str(tmp_path / "anchor.json"))
    assert trust_module.read_anchor((tmp_path / "anchor.json").read_bytes()).threshold == 2
    args = cli.build_parser().parse_args(["dist", "anchor", "--pub", str(tmp_path / "A.pub"), "--target", "mesh",
                                          "--stream", _dist.STREAM, "--controller", str(tmp_path / "ctl.pub"),
                                          "--install-pub", str(tmp_path / "N1.pub"), "--threshold", "2",
                                          "--out", str(tmp_path / "bad.json")])
    assert args.func(args) != 0 and not (tmp_path / "bad.json").exists()
