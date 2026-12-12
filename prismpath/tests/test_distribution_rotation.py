# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Authority key rotation (spec-policy-distribution.md, section 11), applied by the enforcement point. Each test
names the conformance case of section 20 it covers."""
import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import state_record  # noqa: E402
from prismpath.distribution.trust import TrustStore  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import rotation, seal, trust_statement  # noqa: E402

OLD, NEW = _dist.image(5), _dist.image(7)
H = canon.sha256_hex


def _read(enforcement_point, signed):
    return state_record.read(signed, enforcement_point.key.public_raw)


@pytest.fixture
def enforcement_point(tmp_path):
    return _dist.HostPep(tmp_path / "host")


def test_case_072_a_rotation_signed_by_the_old_and_the_new_key_then_a_pack_under_the_new_key(enforcement_point):
    """case_072: O1, O2, O3. Applied with no commit and durable before it is reported, then a pack signed only by
    the new key commits."""
    record = _read(enforcement_point, enforcement_point.rotate(1, add="B"))
    assert (record.event, record.trust_seq) == ("trust-applied", 1)
    assert _dist.key_id("B") in TrustStore.load(enforcement_point.pep.store.path("trust.json")).keys
    assert _read(enforcement_point, enforcement_point.commit(OLD, signer="B")).event == "committed"


def test_case_073_a_retired_key_no_longer_counts_and_its_active_release_keeps_deciding(enforcement_point):
    """case_073: O3, S5. Also the retired half of case_013."""
    enforcement_point.commit(OLD, signer="A")
    assert _read(enforcement_point, enforcement_point.rotate(1, add="B", retire="A")).event == "trust-applied"
    assert _dist.key_id("A") in enforcement_point.pep.trust.retired
    assert _read(enforcement_point, enforcement_point.stage(NEW, seq=2, signer="A")).cause == "sig:revoked-key"
    assert enforcement_point.pep.state() == "active" and enforcement_point.pep.refusal() is None
    assert enforcement_point.open().state() == "active"
    assert _read(enforcement_point, enforcement_point.commit(NEW, seq=2, signer="B")).event == "committed"


def test_case_074_a_rotation_signed_only_by_an_unknown_key_or_without_the_new_key(enforcement_point):
    """case_074: O2."""
    assert _read(enforcement_point, enforcement_point.rotate(1, add="B", signers=("B",))).cause == "dist:unknown-key"
    assert _read(enforcement_point, enforcement_point.rotate(1, add="B", signers=("A",))).cause == "dist:rotation-invalid"
    assert _read(enforcement_point, enforcement_point.rotate(1, add="B", signers=("A", "U"))).cause == "dist:rotation-invalid"
    assert enforcement_point.pep.trust.trust_seq == 0 and _dist.key_id("B") not in enforcement_point.pep.trust.keys


def test_case_075_a_rotation_that_names_a_key_it_may_not(enforcement_point):
    """case_075: O3, O4. A retire that names an unknown key, an add that is the PEP's own instance key, and an add
    that the revocation list holds."""
    assert _read(enforcement_point, enforcement_point.rotate(1, add="B", retire="U")).cause == "dist:rotation-invalid"
    instance = enforcement_point.key.public_raw.hex()
    body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-rotation/1",
                               "add": instance, "retire": ""})
    sealed = trust_statement("trust.rotation", body, seq=1, signers=("A", "I"))
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).cause == "dist:rotation-invalid"
    enforcement_point.revoke(1, keys=[_dist.key_id("B")])
    assert _read(enforcement_point, enforcement_point.rotate(2, add="B")).cause == "dist:rotation-invalid"
    assert enforcement_point.pep.trust.trust_seq == 1


def test_case_075_a_rotation_that_adds_a_key_the_store_retired_is_refused(enforcement_point):
    """case_075: O4. A retired key does not come back: a rotation adding it is dist:rotation-invalid and the
    trust sequence does not move."""
    assert _read(enforcement_point, enforcement_point.rotate(1, add="B", retire="A", signers=("A", "B"))).event == "trust-applied"
    assert _read(enforcement_point, enforcement_point.rotate(2, add="A", signers=("B", "A"))).cause == "dist:rotation-invalid"
    assert enforcement_point.pep.trust.trust_seq == 1 and _dist.key_id("A") in enforcement_point.pep.trust.retired


def test_case_076_a_rotation_and_a_revocation_share_one_trust_sequence(enforcement_point):
    """case_076: O1. Whichever comes second at the same seq is dist:trust-replay."""
    enforcement_point.rotate(1, add="B")
    assert _read(enforcement_point, enforcement_point.revoke(1)).cause == "dist:trust-replay"
    other = _dist.HostPep(enforcement_point.state_dir.parent / "other")
    other.revoke(1)
    assert _read(other, other.rotate(1, add="B")).cause == "dist:trust-replay"


def test_case_123_a_rotation_that_skips_a_number_waits_for_the_one_it_skipped(enforcement_point):
    """case_123: O1, R1. Two above the trust sequence is dist:trust-replay, then the one it skipped is applied, then
    the first again is applied, since it is now the next."""
    body = rotation("Q")
    second = trust_statement("trust.rotation", body, seq=2, signers=("A", "Q"))
    assert _read(enforcement_point, enforcement_point.pep.stage(second, body)).cause == "dist:trust-replay"
    assert _read(enforcement_point, enforcement_point.rotate(1, add="B")).event == "trust-applied"
    assert _read(enforcement_point, enforcement_point.pep.stage(second, body)).event == "trust-applied"
    assert enforcement_point.pep.trust.trust_seq == 2 and {_dist.key_id("B"), _dist.key_id("Q")} <= set(enforcement_point.pep.trust.keys)


def test_a_restart_keeps_a_release_under_a_retired_key_and_lapses_one_under_a_revoked_key(tmp_path):
    """O3, R5: the restart check holds the active release to the revocation test. A key only retired still holds
    the release up, and a key revoked does not."""
    enforcement_point = _dist.HostPep(tmp_path / "retired")
    enforcement_point.commit(OLD, signer="A")
    enforcement_point.rotate(1, add="B", retire="A")
    assert enforcement_point.open().state() == "active"
    enforcement_point.pep = enforcement_point.open()
    enforcement_point.revoke(2, signer="B", keys=[_dist.key_id("A")])
    assert enforcement_point.pep.state() == "no-policy" and enforcement_point.open().state() == "no-policy"


def test_case_131_the_trust_store_is_bounded(tmp_path):
    """case_131: K5. A rotation that would make a ninth key is dist:too-large. Seventeen keys retired one after
    another forget the first, and a pack signed by it then reads as signed by an unknown key."""
    enforcement_point = _dist.HostPep(tmp_path / "nine", bounds=False)      # a /1 anchor, whose store holds no controller key
    for index in range(1, 8):
        assert _read(enforcement_point, enforcement_point.rotate(index, add=f"K{index}", signers=("A", f"K{index}"))).event == "trust-applied"
    assert len(enforcement_point.pep.trust.keys) == 8
    assert _read(enforcement_point, enforcement_point.rotate(8, add="K8", signers=("A", "K8"))).cause == "dist:too-large"

    enforcement_point = _dist.HostPep(tmp_path / "retired")
    previous = "A"
    for index in range(1, 18):
        record = _read(enforcement_point, enforcement_point.rotate(index, add=f"R{index}", retire=previous, signers=(previous, f"R{index}")))
        assert record.event == "trust-applied", index
        previous = f"R{index}"
    assert len(enforcement_point.pep.trust.retired) == 16 and _dist.key_id("A") not in enforcement_point.pep.trust.keys
    assert _read(enforcement_point, enforcement_point.stage(OLD, signer="A")).cause == "dist:unknown-key"
    assert _read(enforcement_point, enforcement_point.stage(OLD, signer="R1")).cause == "sig:revoked-key"
    assert enforcement_point.open().trust.retired == enforcement_point.pep.trust.retired


def test_a_rotation_drops_a_staged_release_whose_only_key_it_retires(enforcement_point):
    """O3, S5: only a release already active keeps standing under a retired key. A staged release signed only
    by the key a rotation retires no longer has a counting signature, so it is dropped."""
    enforcement_point.stage(OLD, signer="A")
    assert enforcement_point.pep.staged is not None
    enforcement_point.rotate(1, add="B", retire="A")
    assert enforcement_point.pep.staged is None and enforcement_point.pep.state() == "no-policy"


def test_a_commit_refuses_a_release_without_a_counting_signature(enforcement_point, monkeypatch):
    """C3, S5: the commit checks the staged release's signatures again, so one whose key was retired after staging
    is never made active, even when nothing dropped it on the way."""
    enforcement_point.stage(OLD, signer="A")
    monkeypatch.setattr(enforcement_point.pep.staging, "drop_fallen_staged", lambda: None)
    enforcement_point.rotate(1, add="B", retire="A")
    record = _read(enforcement_point, enforcement_point.pep.commit(_dist.STREAM, 1, H(OLD)))
    assert record.cause == "sig:revoked-key" and enforcement_point.pep.state() == "no-policy" and enforcement_point.pep.staged is None
