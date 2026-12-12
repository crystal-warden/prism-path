# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A run holding receipts of the Rust hook and of the Python hook seals and verifies. Each receipt says who decided it,
the seal records the deciders it saw (`deciders` when there are two, `decider` when there is one, as it always did),
and a run sealed with the one `decider` member still verifies as before."""
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import policy as agent_policy  # noqa: E402
from prismpath.information import fixed as fixed_points  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402
from prismpath.ledgers import core_evidence, root_statement  # noqa: E402
from prismpath.ledgers.run_store import RunStore  # noqa: E402
from prismpath.reading import classifier  # noqa: E402

IMAGE = (Path(__file__).resolve().parents[1] / "agent" / "policy" / "agent_default.core.json").read_bytes().rstrip(b"\n")


def _run(tmp_path, deciders, session="mixed"):
    run = RunStore(tmp_path / "runs").open(session, IMAGE)
    pol = agent_policy.Policy(IMAGE)
    cfg = classifier.Config.for_workspace(run.dir.parent, zones=fixed_points.NO_ZONES)
    for number, decider in enumerate(deciders):
        raw = pol.reading_bytes(classifier.classify({"tool": "read_file", "args": {"path": str(run.dir.parent / f"f{number}")}}, cfg))
        run.append(raw, pol.decide(raw).verdict, decider=decider)
    return run


def _keys(tmp_path):
    keys = tmp_path / "keys"
    core_evidence.ensure_keys(keys)
    return keys


def _manifest(run):
    return canon2.loads((run.dir / "run.json").read_bytes().rstrip(b"\n"))


def _name_again(run, keys, **members):
    """Rewrite run.json's decider members and sign the root statement over it again, so only the deciders are wrong."""
    manifest = _manifest(run)
    manifest.pop("decider", None)
    manifest.pop("deciders", None)
    manifest.update(members)
    manifest_bytes = canon2.dumps(manifest)
    (run.dir / "run.json").write_bytes(manifest_bytes + b"\n")
    leaves = [core_evidence.sha256_hex(line) for line in (run.dir / "receipts.jsonl").read_bytes().split(b"\n")[:-1]]
    instance = root_statement.InstanceKey.load(str(keys / "instance.key"))
    statement = core_evidence.make_root_statement(instance, root_statement.merkle_root(leaves), len(leaves), manifest_bytes)
    (run.dir / "receipts.roots.jsonl").write_bytes(canon2.dumps(statement) + b"\n")


def test_a_run_with_receipts_of_both_hooks_seals_and_verifies(tmp_path):
    run, keys = _run(tmp_path, ["rust", "python", "rust"]), _keys(tmp_path)
    result = run.verify(keys)
    manifest = _manifest(run)
    assert manifest["deciders"] == ["python", "rust"] and "decider" not in manifest
    assert result["receipts"] == 3


def test_a_run_of_one_hook_names_its_one_decider_as_before(tmp_path):
    run, keys = _run(tmp_path, ["rust", "rust"]), _keys(tmp_path)
    run.verify(keys)
    assert _manifest(run)["decider"] == "rust" and "deciders" not in _manifest(run)


def test_a_seal_with_the_single_decider_member_verifies_its_run(tmp_path):
    run, keys = _run(tmp_path, ["python", "python"]), _keys(tmp_path)
    run.seal(keys)
    assert _manifest(run)["decider"] == "python"
    assert run.verify(keys, seal=False)["receipts"] == 2


def test_a_mixed_run_does_not_pass_for_a_run_of_one_decider(tmp_path):
    run, keys = _run(tmp_path, ["rust", "python"]), _keys(tmp_path)
    run.seal(keys)
    core_evidence.check(run.dir, None, None)           # as sealed it holds together
    _name_again(run, keys, decider="python")
    with pytest.raises(core_evidence.Bad):
        core_evidence.check(run.dir, None, None)


def test_a_run_naming_a_decider_no_receipt_names_is_refused(tmp_path):
    run, keys = _run(tmp_path, ["rust", "rust"]), _keys(tmp_path)
    run.seal(keys)
    _name_again(run, keys, deciders=["python", "rust"])
    with pytest.raises(core_evidence.Bad):
        core_evidence.check(run.dir, None, None)


@pytest.mark.parametrize("members", [{"deciders": ["rust"]}, {"deciders": ["rust", "python"]}, {"decider": "rust", "deciders": ["python", "rust"]},
                                     {"deciders": ["python", "rust", "other"]}])
def test_a_manifest_that_names_its_deciders_wrongly_is_refused(tmp_path, members):
    run, keys = _run(tmp_path, ["rust", "python"]), _keys(tmp_path)
    run.seal(keys)
    _name_again(run, keys, **members)
    with pytest.raises(core_evidence.Bad):
        core_evidence.check(run.dir, None, None)


def test_a_run_of_several_deciders_names_only_known_ones(tmp_path):
    run, keys = _run(tmp_path, ["rust", "elsewhere"]), _keys(tmp_path)
    with pytest.raises(core_evidence.Bad):
        run.seal(keys)
