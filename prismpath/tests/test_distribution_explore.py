# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Anti-rollback and state integrity state-machine explorer tests (spec-policy-distribution.md section 21.8).

On every PR, runs a bounded random sample from a seed derived from the commit under test, so a rerun of a commit is
the same run, and prints `PRISMPATH_EXPLORE_SEED=<seed>` so any failure replays deterministically when that
environment variable is set. The sample runs in Python, and sampled clean sequences replay on the C core
(`host_check`) and the Rust host PEP (`explore_replay`), requiring identical answers. On the weekly checkpoint run
(`-m checkpoint`), explores sequences to length six in all three languages, and every sample there draws a fresh
`secrets` seed."""
from __future__ import annotations

import os
import shutil

import pytest

pytest.importorskip("cryptography")

from prismpath.tests import _explore as E  # noqa: E402
from prismpath.tests import test_distribution_c as C  # noqa: E402
from prismpath.tests.test_distribution_c import host_check  # noqa: E402,F401

ROOT = C.ROOT
CARGO = shutil.which("cargo")
REQUIRED = bool(os.environ.get("PRISMPATH_REQUIRE_CROSS_LANGUAGE"))

KIND_SALT = {"host": 0, "mesh": 0x517CC1B727220A95}
CROSS_SALT = {"c": 0x9E3779B97F4A7C15, "rust": 0xBF58476D1CE4E5B9}
CUT_SALT = {"host": 0x94D049BB133111EB, "mesh": 0xD6E8FEB86659FD93, "c": 0xA0761D6478BD642F, "rust": 0xE7037ED1A0B428DB}


MEMORY = "/dev/shm"


@pytest.fixture
def tmp_path(tmp_path, monkeypatch):
    """The explorer's state on a memory file system where the host has one, the Rust replay's scratch too (TMPDIR).
    Its time is the fsync of tens of thousands of state writes, which on a busy disk took 100 seconds a seed and in
    memory takes 13. Every check is the same, since the power cuts and failed writes are made by the explorer's own
    hooks and not by the disk."""
    if not (os.path.isdir(MEMORY) and os.access(MEMORY, os.W_OK)):
        yield tmp_path
        return
    import tempfile
    from pathlib import Path
    work = tempfile.mkdtemp(prefix="pp-explore-", dir=MEMORY)
    monkeypatch.setenv("TMPDIR", work)
    try:
        yield Path(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


def _fail_or_skip(why: str) -> None:
    if REQUIRED:
        pytest.fail(f"PRISMPATH_REQUIRE_CROSS_LANGUAGE is set and {why}")
    pytest.skip(why)


@pytest.fixture(scope="module")
def rust_cargo() -> str:
    if not (ROOT / "prismpath-hotswap-rs" / "Cargo.toml").exists():
        _fail_or_skip("the Rust crate prismpath-hotswap-rs is not present in this tree")
    if CARGO is None:
        _fail_or_skip("no cargo on this host, so the Rust PEP is not built here")
    return CARGO


# ------------------------------------------------------------------ step 1: Python state machine explorer

def test_the_pr_seed_derives_from_the_commit_and_the_checkpoint_draws_fresh(monkeypatch):
    """The PR selection takes PRISMPATH_EXPLORE_SEED when set, otherwise the seed of the commit under test, GITHUB_SHA
    in CI and `git rev-parse HEAD` here, so a rerun is the same run. A checkpoint sample and a run of the weekly
    checkpoint's events draw a fresh seed each time."""
    monkeypatch.delenv(E.SEED_ENV, raising=False)
    monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    monkeypatch.setenv("GITHUB_SHA", "1" * 40)
    assert E.resolve_seed() == E.resolve_seed() == E.commit_seed("1" * 40)
    monkeypatch.setenv("GITHUB_SHA", "2" * 40)
    assert E.resolve_seed() == E.commit_seed("2" * 40) != E.commit_seed("1" * 40)
    assert len({E.resolve_seed(checkpoint=True) for _ in range(4)}) == 4
    for event in E.CHECKPOINT_EVENTS:
        monkeypatch.setenv("GITHUB_EVENT_NAME", event)
        assert len({E.resolve_seed() for _ in range(4)}) == 4
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    assert E.resolve_seed() == E.commit_seed("2" * 40)
    monkeypatch.setenv(E.SEED_ENV, "99")
    assert E.resolve_seed() == E.resolve_seed(checkpoint=True) == 99
    monkeypatch.delenv(E.SEED_ENV)
    monkeypatch.delenv("GITHUB_SHA")
    head = E.commit_id()
    if head is not None:                                     # a checkout with its history, as every PR run has
        assert E.resolve_seed() == E.commit_seed(head)


@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_state_machine_sample(tmp_path, kind):
    """PR sample: sequences of install, provision, ceiling, fallback, restart, lost-file, failed-write and
    power-cut events preserve every anti-rollback and state-integrity invariant in Python."""
    seed = E.resolve_seed()
    print(f"{E.SEED_ENV}={seed} kind={kind}", flush=True)
    docs, findings = E.sample_sequences(
        tmp_path / f"sample_{kind}",
        kind,
        seed=seed ^ KIND_SALT[kind],
        count=24,
        min_len=4,
        max_len=6,
        events=E.ALL_EVENTS,
        include_faults=True,
    )
    assert len(docs) == 24
    assert not findings, E.format_findings(seed, findings)


# Seed 117 of the PR sample sent a change statement that a power cut ended after it was staged, and seed 139 had a
# fault that never fired. Both once read as a statement carried over a provisioning. Seeds 59 and 80 cut a send in a
# domain whose record did not read, which staged nothing, and seeds 49 and 59 put back an install record no write had
# changed since it was kept, which is no older one. Seed 547 lost the record on disk and put back the one the witness
# names, which heals the loss. Seed 829 cut a provisioning after both witness copies were wiped, which may already have
# started the new witness from the anchor (SI3.1).
@pytest.mark.parametrize("seed,kind", [(117, "host"), (139, "mesh"), (49, "mesh"), (59, "host"), (59, "mesh"),
                                       (80, "host"), (547, "mesh"), (829, "mesh")])
def test_python_state_machine_pinned_seeds(tmp_path, seed, kind):
    """A send a cut ended renews its staging tag at the next start in its own domain, an event whose fault never fired
    is observed and recorded as the clean event, and an install record put back that no write changed is not read as
    an older one, so these seeds find nothing."""
    docs, findings = E.sample_sequences(tmp_path / f"seed_{seed}", kind, seed=seed ^ KIND_SALT[kind], count=24,
                                        min_len=4, max_len=6, events=E.ALL_EVENTS, include_faults=True)
    assert len(docs) == 24
    assert not findings, E.format_findings(seed, findings)


def test_python_a_send_a_cut_ended_is_staged_anew_after_the_start(tmp_path):
    """Seed 117's path: the change statement sent again after a provisioning is cut after it is staged, and the start
    in the same domain reads it as staged by that send, not carried over the provisioning (IS4)."""
    ctx = E.run_sequence(tmp_path / "cut_send", "host", "staged",
                         ["prov_olddom", "lose_blobs", "prov_good", "lose_blobs", "lose_blobs", "chg!c4", "startA"],
                         probe_end=False)
    assert ctx.path[-2:] == ["chg!c4", "startA"]
    assert not ctx.violations, ctx.violations


def test_python_the_record_the_witness_names_put_back_heals_its_loss(tmp_path):
    """Seed 547's path: the record and the marks are lost, a fallback set is refused so no write changes the record, and
    the snapshot put back holds the record the witness names. That is no older record, it heals the loss, and the
    clean start that follows is no break."""
    ctx = E.run_sequence(tmp_path / "heal", "mesh", "fresh",
                         ["prov_good", "lose_record_and_marks", "fb_new", "restore_older_install", "startA", "lose_blobs"],
                         probe_end=False)
    assert "restore_older_install" in ctx.path and "startA" in ctx.path
    assert not ctx.violations, ctx.violations


def test_python_a_provisioning_cut_after_the_witness_was_wiped_may_start_the_new_witness(tmp_path):
    """Seed 829's path and its tail: both witness copies are wiped, the start reports the install part lost, and a
    provisioning a failed write ends has already written the new witness from the anchor (SI3.1), so its floors are
    the anchor's. The PEP still refuses everything until a provisioning goes through, and then holds what that one
    gives, which is no lowered floor and no ceiling bypassed."""
    steps = ["restore_older_install", "lose_witness", "ceil_new_nw", "startB", "prov_good!f5", "startB", "rel_over",
             "prov_good", "ceil_new", "rel_over"]
    ctx = E.run_sequence(tmp_path / "wiped", "mesh", "staged", steps, probe_end=False)
    assert "prov_good!f5" in ctx.path and ctx.path.count("prov_good") == 1
    assert not ctx.violations, ctx.violations


@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_case_353_a_start_back_in_the_records_domain_holds_no_set_the_other_domain_dropped(tmp_path, kind):
    """case_353: CL4, IS10, SI4, the path `ceil_new, fb_new, rel_under, startB, startA` with a change statement staged.
    The explorer counts a start in another domain as a new domain generation, so a set held again after it fails. The
    clean path finds nothing and holds neither set at the end, with the ceiling lost. The start in the other domain is
    then cut by a power loss, and fails a write, at every count of its file steps in turn, and the start back in the
    record's domain holds both old sets with nothing lost or neither with the ceiling lost, and nothing staged."""
    clean = E.run_sequence(tmp_path / "clean", kind, "staged", ["startB", "startA"], probe_end=False)
    assert not clean.violations, clean.violations
    installed = clean.pep.installed
    assert installed.held(E.CEILING) is None and installed.held(E.FALLBACK) is None and installed.ceiling_lost
    probe = E.run_sequence(tmp_path / "probe", kind, "staged", [], probe_end=False)
    _out, steps = probe.step("startB!c99")
    assert steps > 2, steps
    for mode in ("c", "f"):
        for at in range(1, steps + 1):
            ctx = E.run_sequence(tmp_path / f"{mode}{at}", kind, "staged", [f"startB!{mode}{at}", "startA"],
                                 probe_end=False)
            assert not ctx.violations, (mode, at, ctx.violations)
            installed = ctx.pep.installed
            held = (installed.held(E.CEILING) is not None, installed.held(E.FALLBACK) is not None)
            assert held in ((True, True), (False, False)), (mode, at, held)
            assert held == (True, True) or (installed.ceiling_lost and not installed.staged), (mode, at)


def _bounds_state(ctx) -> tuple:
    """(ceiling held, fallback policy held, ceiling lost, record lost) of the explorer's live PEP."""
    installed = ctx.pep.installed
    return (installed.held(E.CEILING) is not None, installed.held(E.FALLBACK) is not None, installed.ceiling_lost,
            installed.record_lost)


OLD_STATE, NEW_STATE = (True, True, False, False), (False, False, True, False)


@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_case_353_a_cut_between_the_record_copies_never_brings_the_forgotten_sets_back(tmp_path, kind):
    """case_353: CL4, IS10, SI4. The start in another domain is cut, or fails a write, at every one of its file steps,
    among them the one between the first copy of the record and the second. The PEP then starts built with its own
    domain, loses the first copy of its record (`lose_first_copy`) and starts again. It holds after the loss what it
    held before it, so no old set and no ceiling comes back, and its record never reads as lost."""
    for mode in ("c", "f"):
        for at in range(1, 19):
            ctx = E.run_sequence(tmp_path / f"{mode}{at}", kind, "staged", [f"startB!{mode}{at}", "startA"],
                                 probe_end=False)
            before = _bounds_state(ctx)
            assert before in (OLD_STATE, NEW_STATE), (mode, at, before)
            ctx.step("lose_first_copy")
            ctx.step("startA")
            assert _bounds_state(ctx) == before, (mode, at, _bounds_state(ctx))
            assert not ctx.violations, (mode, at, ctx.violations)


def test_python_case_353_starts_in_another_domain_cut_twice_in_a_row_never_lose_the_record(tmp_path):
    """case_353: CL4, SI4. The start in another domain is cut, or fails a write, at each of its first seven file steps,
    and the start tried again is cut or fails the same way. The PEP then starts built with its own domain. It holds both
    old sets with nothing lost, or neither with the ceiling lost, and its record never reads as lost."""
    for m1 in ("c", "f"):
        for j in range(1, 8):
            for m2 in ("c", "f"):
                for k in range(1, 8):
                    ctx = E.run_sequence(tmp_path / f"{m1}{j}{m2}{k}", "host", "staged",
                                         [f"startB!{m1}{j}", f"startB!{m2}{k}", "startA"], probe_end=False)
                    assert _bounds_state(ctx) in (OLD_STATE, NEW_STATE), (m1, j, m2, k, _bounds_state(ctx))


@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_case_353_an_apply_cut_then_a_start_in_another_domain_cut_never_loses_the_record(tmp_path, kind):
    """case_353: CL4, SI4. A fallback policy at a new `seq` is cut by a power loss at the file steps around its record,
    then the start in another domain is cut at each of its first six file steps, and the PEP starts built with its own
    domain. Its record never reads as lost, so two cuts in a row never take more than either one alone."""
    for k in range(4, 10):
        for j in range(1, 7):
            ctx = E.run_sequence(tmp_path / f"{k}_{j}", kind, "held", [f"fb_new!c{k}", f"startB!c{j}", "startA"],
                                 probe_end=False)
            assert not ctx.pep.installed.record_lost, (k, j)
            assert not ctx.violations, (k, j, ctx.violations)


def test_python_case_353_a_save_after_a_failed_one_names_the_record_on_disk_as_its_prior(tmp_path):
    """case_353: SI4. A fallback policy whose record write fails at any one file step leaves the PEP running, and a
    second fallback policy is then cut by a power loss at each file step. A start reads a record every time, since
    the second write names as the record it replaces the one on disk and not the one the failed write never wrote."""
    for k in range(4, 10):
        for j in range(1, 10):
            ctx = E.run_sequence(tmp_path / f"{k}_{j}", "host", "held", [f"fb_new!f{k}", f"fb_new!c{j}", "startA"],
                                 probe_end=False)
            assert not ctx.pep.installed.record_lost, (k, j)


@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_case_353_a_start_in_another_domain_makes_no_event_for_a_set_it_forgets(tmp_path, kind):
    """case_353: CL4, SI8. A fallback policy at a new `seq` is cut by a power loss at the file steps around its record,
    so its event is owed for a record that never reached the disk or that did. A start built with another domain makes
    no `install-applied` or `install-widened`, since the set it would name is not in force there."""
    for k in range(5, 10):
        ctx = E.run_sequence(tmp_path / f"{k}", kind, "held", [f"fb_new!c{k}"], probe_end=False)
        out, _steps = ctx.step("startB")
        assert "install-applied" not in out and "install-widened" not in out, (k, out)


@pytest.mark.cross_language
def test_c_a_snapshot_taken_by_an_event_that_does_not_apply_reaches_the_replay(host_check, tmp_path):
    """Seed 351's path: `fb_old` takes the snapshot `restore_older_install` puts back and then finds it does not apply.
    Its snapshot goes on the wire with the next recorded event, so the C core puts back the store it copied and starts
    as Python does."""
    ctx = E.run_sequence(tmp_path / "carried", "mesh", "fresh",
                         ["fb_old", "prov_nopart", "restore_older_install", "startA", "prov_disjoint"], probe_end=False)
    doc = ctx.wire_document("fresh")
    ops = [op["op"] for event in doc["events"] for op in event["ops"]]
    assert "fb_old" not in ctx.path and "restore_older_install" in ctx.path
    assert "snap" in ops and ops.index("snap") < ops.index("restore_older_install")
    diffs = E.replay_c(host_check, [doc])
    assert not diffs, diffs


@pytest.mark.cross_language
def test_c_replay_pinned_seeds(host_check, tmp_path):
    """Seed 351 of the C replay sample, whose snapshot an event that did not apply once kept off the wire, replays
    on the C core as Python answers."""
    docs, _findings = E.sample_sequences(tmp_path / "c_351", "mesh", seed=351 ^ CROSS_SALT["c"], count=20, min_len=4,
                                         max_len=6, events=E.CROSS_EVENTS, include_faults=False,
                                         restart_after_loss=True)
    diffs = E.replay_c(host_check, docs)
    assert not diffs, E.format_diffs(351, "C replay", diffs)


def test_python_a_fault_that_never_fires_is_the_clean_event(tmp_path):
    """An event whose fault index is past its file steps runs whole, so the explorer observes it and records it as the
    clean event, and the path it prints replays."""
    ctx = E.run_sequence(tmp_path / "never", "mesh", "staged", [], probe_end=False)
    before = len(ctx.path)
    out, steps = ctx.step("chg!f99")
    assert out is not None and steps < 99
    assert ctx.path[before:] == ["chg"] and ctx.wire_events[-1]["event"] == "chg"
    assert not ctx.violations, ctx.violations


@pytest.mark.checkpoint
@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_state_machine_checkpoint(tmp_path, kind):
    """Weekly checkpoint: BFS exploration to sequence length six in Python."""
    stats, findings, _leaves = E.explore_bfs(
        tmp_path / f"checkpoint_{kind}",
        kind,
        max_depth=6,
        events=E.ALL_EVENTS,
        max_per_level=24,
    )
    assert stats["states"] > 0 and stats["transitions"] > 0
    assert not findings, E.format_findings(None, findings)


# ------------------------------------------------------------------ step 2: cross-language replay (C and Rust)

@pytest.mark.cross_language
def test_c_replay_sample(host_check, tmp_path):
    """PR sample: mesh sequences replayed on the C core (`host_check`) answer identically to Python."""
    seed = E.resolve_seed()
    print(f"{E.SEED_ENV}={seed} replay=c", flush=True)
    docs, _findings = E.sample_sequences(
        tmp_path / "c_sample",
        "mesh",
        seed=seed ^ CROSS_SALT["c"],
        count=20,
        min_len=4,
        max_len=6,
        events=E.CROSS_EVENTS,
        include_faults=False,
        restart_after_loss=True,
    )
    diffs = E.replay_c(host_check, docs)
    assert not diffs, E.format_diffs(seed, "C replay", diffs)


@pytest.mark.cross_language
def test_rust_replay_sample(rust_cargo, tmp_path):
    """PR sample: host sequences replayed on the Rust PEP (`explore_replay`) answer identically to Python."""
    seed = E.resolve_seed()
    print(f"{E.SEED_ENV}={seed} replay=rust", flush=True)
    docs, _findings = E.sample_sequences(
        tmp_path / "rs_sample",
        "host",
        seed=seed ^ CROSS_SALT["rust"],
        count=20,
        min_len=4,
        max_len=6,
        events=E.ALL_EVENTS,
        include_faults=False,
    )
    diffs = E.replay_rust(ROOT, rust_cargo, tmp_path / "rs_work", docs)
    assert not diffs, E.format_diffs(seed, "Rust replay", diffs)


# Seeds 15 and 28 of the old PR sample, where C once cleared its ceiling mark after a withdrawn ceiling, and the
# shortest path of seed 12922233065602680341 without the withdrawal. A ceiling is never withdrawn now (IS6).
MARK_PATHS = [("withdrawal_refused", ["lose_record", "startB", "prov_disjoint", "fb_new"]),
              ("withdrawal_refused", ["lose_record", "startC", "rollback", "prov_up", "rollback"]),
              ("fresh", ["ceil_new", "rel_under", "lose_record", "startA", "prov_up", "prov_low", "prov_nopart",
                         "ceil_old"])]


def _mark_docs(tmp_path, kind: str) -> list:
    docs = []
    for index, (seed_name, steps) in enumerate(MARK_PATHS):
        ctx = E.run_sequence(tmp_path / f"mark_{kind}_{index}", kind, seed_name, steps, probe_end=False)
        assert not ctx.violations, ctx.violations
        empties = [ev["out"] for ev in ctx.wire_events if ev["event"] == "ceil_empty"]
        assert empties == (["refused:dist:bad-format"] if seed_name == "withdrawal_refused" else []), empties
        docs.append(ctx.wire_document(seed_name))
    return docs


@pytest.mark.cross_language
def test_c_ceiling_mark_after_a_refused_withdrawal_matches_python(host_check, tmp_path):
    """The empty ceiling is refused with dist:bad-format (IS6), so the mesh PEP keeps its ceiling and its mark (IS10),
    and after a lost install part, a start and a provisioning the C core answers every step as Python does."""
    diffs = E.replay_c(host_check, _mark_docs(tmp_path, "mesh"))
    assert not diffs, E.format_diffs(None, "C replay", diffs)


@pytest.mark.cross_language
def test_rust_ceiling_mark_after_a_refused_withdrawal_matches_python(rust_cargo, tmp_path):
    """The same paths on the Rust host PEP, which refuses the empty ceiling and answers every step as Python does."""
    docs = _mark_docs(tmp_path, "host")
    rows = E.run_rust_replay(ROOT, rust_cargo, tmp_path / "rs_mark", docs)
    assert [row["path"] for row in rows] == [doc["path"] for doc in docs]
    for row in rows:
        diffs = [item for item in row["results"] if E.norm_answer(item["py"]) != E.norm_answer(item["rs"])]
        assert not diffs, (row["path"], diffs[0])
        empties = [item["rs"] for item in row["results"] if item["event"] == "ceil_empty"]
        assert empties in ([], ["refused:dist:bad-format"]), empties


# Seeds 126 and 129 of the PR sample: a provisioning whose key set shares no key, an older install record put back, and
# another provisioning. Python kept the ceiling mark through the first and C and Rust cleared it. The last path ends
# with a ceiling sent with `widens` false, which only a PEP that kept the mark refuses (IS10, IS12).
KEPT_MARK_PATHS = [("staged", ["prov_up", "prov_disjoint", "restore_older_install", "startC", "prov_up", "rollback"]),
                   ("changed", ["prov_disjoint", "restore_older_install", "startA", "rel_under", "prov_good",
                                "rollback"]),
                   ("staged", ["prov_up", "prov_disjoint", "restore_older_install", "startC", "prov_up",
                               "ceil_new_nw", "rel_under"])]


def _kept_mark_docs(tmp_path, kind: str) -> list:
    docs = []
    for index, (seed_name, steps) in enumerate(KEPT_MARK_PATHS):
        ctx = E.run_sequence(tmp_path / f"kept_{kind}_{index}", kind, seed_name, steps, probe_end=False)
        assert not ctx.violations, ctx.violations
        outs = {ev["event"]: ev["out"] for ev in ctx.wire_events}
        if "rollback" in outs:
            assert outs["rollback"] == "refused:dist:install-lost", outs
        if "ceil_new_nw" in outs:
            assert outs["ceil_new_nw"] == "refused:dist:widening-unsigned", outs
        docs.append(ctx.wire_document(seed_name))
    return docs


@pytest.mark.cross_language
def test_c_keeps_the_ceiling_mark_through_a_provisioning_whose_keys_share_none(host_check, tmp_path):
    """The C core keeps its ceiling mark through a provisioning whose key set shares no key, as Python does, so it
    answers each of these paths as Python does (IS10)."""
    diffs = E.replay_c(host_check, _kept_mark_docs(tmp_path, "mesh"))
    assert not diffs, E.format_diffs(None, "C replay", diffs)


@pytest.mark.cross_language
def test_rust_keeps_the_ceiling_mark_through_a_provisioning_whose_keys_share_none(rust_cargo, tmp_path):
    """The same paths on the Rust host PEP (IS10)."""
    diffs = E.replay_rust(ROOT, rust_cargo, tmp_path / "rs_kept", _kept_mark_docs(tmp_path, "host"))
    assert not diffs, E.format_diffs(None, "Rust replay", diffs)


@pytest.mark.checkpoint
@pytest.mark.cross_language
def test_c_replay_checkpoint(host_check, tmp_path):
    """Weekly checkpoint: mesh BFS leaves to length six replayed on the C core."""
    stats, _findings, leaves = E.explore_bfs(
        tmp_path / "c_ckpt",
        "mesh",
        max_depth=6,
        events=E.CROSS_EVENTS,
        max_per_level=24,
        restart_after_loss=True,
    )
    assert stats["leaves"] > 0
    diffs = E.replay_c(host_check, leaves)
    assert not diffs, E.format_diffs(None, "C checkpoint replay", diffs)


@pytest.mark.checkpoint
@pytest.mark.cross_language
def test_rust_replay_checkpoint(rust_cargo, tmp_path):
    """Weekly checkpoint: host BFS leaves to length six replayed on the Rust PEP."""
    stats, _findings, leaves = E.explore_bfs(
        tmp_path / "rs_ckpt",
        "host",
        max_depth=6,
        events=E.ALL_EVENTS,
        max_per_level=24,
    )
    assert stats["leaves"] > 0
    diffs = E.replay_rust(ROOT, rust_cargo, tmp_path / "rs_ckpt_work", leaves)
    assert not diffs, E.format_diffs(None, "Rust checkpoint replay", diffs)


# ------------------------------------------------------------------ step 3: mid-sequence failed writes and power cuts

def _format_mid_findings(seed: int, label: str, findings: list) -> str:
    ordered = sorted(findings, key=lambda item: (len(item["steps"]), item["where"]))
    lines = [f"{E.SEED_ENV}={seed} {label}: {len(findings)} mid-sequence fault finding(s); shortest first:"]
    for item in ordered[:5]:
        lines.append(f"  seed:{item['seed']} {item['steps']} [{item['where']} / {item['label']}]: {item['what']} ({item['detail']})")
    return "\n".join(lines)


@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_mid_sequence_cuts_sample(tmp_path, kind):
    """PR sample: mid-sequence failed writes and power cuts in Python never leave a state looser than H0 and H1."""
    seed = E.resolve_seed()
    print(f"{E.SEED_ENV}={seed} mid_cut={kind}", flush=True)
    findings = E.run_python_mid_cuts(
        tmp_path / f"py_mid_{kind}",
        kind,
        seed=seed ^ CUT_SALT[kind],
        count=3,
        max_cuts=3,
    )
    assert not findings, _format_mid_findings(seed, f"Python mid-cut ({kind})", findings)


@pytest.mark.cross_language
def test_c_mid_sequence_cuts_sample(host_check, tmp_path):
    """PR sample: mid-sequence failed writes (`wfailat`) and power cuts (`stop`) on C (`host_check`)."""
    seed = E.resolve_seed()
    print(f"{E.SEED_ENV}={seed} mid_cut=c", flush=True)
    findings = E.run_c_mid_cuts(
        host_check,
        tmp_path / "c_mid",
        seed=seed ^ CUT_SALT["c"],
        count=4,
        max_writes=4,
    )
    assert not findings, _format_mid_findings(seed, "C mid-cut", findings)


@pytest.mark.cross_language
def test_rust_mid_sequence_fails_sample(rust_cargo, tmp_path):
    """PR sample: mid-sequence failed writes (`install::fault::fail_write`) and power cuts (`install::fault::cut`) on
    the Rust host PEP."""
    seed = E.resolve_seed()
    print(f"{E.SEED_ENV}={seed} mid_fail=rust", flush=True)
    findings = E.run_rust_mid_fails(
        ROOT,
        rust_cargo,
        tmp_path / "rs_mid",
        seed=seed ^ CUT_SALT["rust"],
        count=2,
        max_writes=3,
    )
    assert not findings, _format_mid_findings(seed, "Rust mid-fail", findings)


# Seed 99 of the PR sample: a provisioning whose install keys share none with the old ones, over a PEP whose ceiling
# was lost to another domain, cut by a power loss after each count of its part writes.
DISJOINT_OVER_LOST = ("moved", ["prov_disjoint", "ceil_narrow", "rel_over"], 0)


@pytest.mark.cross_language
def test_c_a_disjoint_provisioning_cut_at_any_write_keeps_a_lost_ceiling_lost(host_check, tmp_path):
    """A cut at any part write of the provisioning leaves the C core in the old state or the new one, so the ceiling it
    lost stays lost or bound and no release outside it commits (IS10, SI4)."""
    seed_name, steps, target = DISJOINT_OVER_LOST
    findings = E.c_mid_cut_case(host_check, tmp_path / "c_mid_99", seed_name, steps, target, max_writes=20)
    assert not findings, _format_mid_findings(99, "C mid-cut", findings)


@pytest.mark.cross_language
def test_c_a_start_is_cut_by_startstop_and_the_mid_cut_judge_reaches_it(host_check, tmp_path):
    """The harness word `startstop <n>` cuts the restart that follows after n part writes, where `stop` before a
    restart never fires, since a restart brings the power back. A start that writes its refusal after a lost record
    writes nothing under `startstop 0`, and the explorer's mid cut judge cuts a start that way and finds every cut
    leaves the old state or the new one."""
    ctx = E.run_sequence(tmp_path / "start", "mesh", "held", ["lose_record", "startA", "rel_under"], probe_end=False)
    lines, _plan = E.c_lines_of(ctx.wire_document("held"))
    at = max(index for index, line in enumerate(lines) if line.startswith("restart "))

    def written(cut: list) -> int:
        out, err = E.c_run(host_check, lines[:at] + ["written"] + cut + [lines[at], "written"])
        assert out is not None, err
        return int([line for line in out if line.startswith("written ")][-1].split()[1])
    assert written([]) > 0 and written(["stop 0"]) > 0
    assert written(["startstop 0"]) == 0
    findings = E.c_mid_cut_case(host_check, tmp_path / "c_mid_start", "held", ["lose_record", "startA", "rel_under"], 1,
                                max_writes=8)
    assert not findings, _format_mid_findings(0, "C mid-cut of a start", findings)


def test_the_mid_cut_samplers_fault_a_start():
    """CL4: a start in another domain writes the forget, so the mid cut samplers draw a start as the faulted event."""
    assert {"startA", "startB"} <= set(E.MID_WRITING_EVENTS)


@pytest.mark.cross_language
def test_c_case_353_a_start_in_another_domain_cut_or_failed_mid_sequence_leaves_the_old_state_or_the_new(host_check,
                                                                                                         tmp_path):
    """case_353: CL4, SI4, the mesh half of the mid cut judge. The start in another domain of a node holding a ceiling,
    a fallback policy and a release, then a start in its own domain and a release, is failed at each of its first eight
    write calls and cut after each count of its first eight part writes, and the judge finds every one leaves the old
    state or the new one."""
    findings = E.c_mid_cut_case(host_check, tmp_path / "c_mid_353", "held", ["startB", "startA", "rel_under"], 0,
                                max_writes=8)
    assert not findings, _format_mid_findings(0, "C mid-cut of a start in another domain", findings)


@pytest.mark.cross_language
def test_rust_case_353_a_start_in_another_domain_failed_mid_sequence_is_started_again(rust_cargo, tmp_path):
    """case_353: CL4, SI4, the host half of the mid cut judge. The start in another domain of a host PEP holding a
    ceiling, a fallback policy and a release is failed at each of its first six writes and going on, failed and started
    again, and cut, and the Rust replay starts a start that did not open again in its own build domain, as the
    explorer does, so it never runs a step with no PEP. The judge finds every one leaves the old state or the new."""
    findings = E.run_rust_mid_fails(ROOT, rust_cargo, tmp_path / "rs_mid_353", 0, max_writes=6,
                                    cases=[("held", ["startB", "rel_under", "startA"], 0)])
    assert not findings, _format_mid_findings(0, "Rust mid-fail of a start in another domain", findings)


@pytest.mark.cross_language
def test_c_a_disjoint_provisioning_cut_at_any_write_takes_no_ceiling_of_the_old_keys_unsigned(host_check, tmp_path):
    """After a cut at any part write of that provisioning, a ceiling the old install keys signed at a new `seq` with
    `widens` false, listing an image outside every ceiling applied, is refused, and a release of that image does not
    commit. Whole, the provisioning makes it `sig:revoked-key`, and skipped, the lost ceiling makes it
    `dist:widening-unsigned` (IS10, IS12)."""
    from prismpath.distribution import install, kinds
    seed_name, steps, _target = DISJOINT_OVER_LOST
    ctx = E.run_sequence(tmp_path / "run", "mesh", seed_name, steps[:1], probe_end=False)
    doc = ctx.wire_document(seed_name)
    events, at = doc["events"], len(E.SEEDS[seed_name])
    before, _ = E.c_lines_of(dict(doc, events=events[:at]))
    upto, _ = E.c_lines_of(dict(doc, events=events[:at + 1]))
    provisioning = upto[len(before):]
    restart = [f"domain {doc['doms'][E._dom_at_event(doc, at)]}", f"restart {C.N}"]
    base = E.run_sequence(tmp_path / "base", "mesh", seed_name, [], probe_end=False)
    base.enforcement_point.install_keys = base._keys()
    wide = {kinds.POLICY_LIST: install.ceiling_body([E.cached_image(n) for n in E.CEIL] + [E.cached_image(E.OVER)])}
    (sealed, body), = base.enforcement_point.install_set(E.CEILING, wide, base._next_set_seq(E.CEILING), widens=False,
                                              replaces="")
    over = [f"stage {op['sealed']} {op['body'] or '-'} {C.N}" if op["op"] == "stage"
            else f"commit {C.S} {op['seq']} {op['policy']} 0 0 {C.N}" for op in E._over_probe_ops("mesh", 40)[:3]]
    tail = [f"stage {sealed.hex()} {body.hex()} {C.N}", *over]

    def answers(lines):
        raw, err = E.c_run(host_check, lines + tail)
        assert raw is not None, err
        return [E.c_ecs(line) for line in raw[-len(tail):]]

    assert any("dist:widening-unsigned" in one for one in answers(before)[0]), answers(before)
    assert any("sig:revoked-key" in one for one in answers(before + provisioning)[0])
    for k in range(0, 20):
        got = answers(before + [f"stop {k}"] + provisioning + restart)
        assert not any(one.startswith("install-") for one in got[0]), (k, got)
        assert not any(one.startswith("committed") for step in got[1:] for one in step), (k, got)


@pytest.mark.cross_language
def test_rust_a_disjoint_provisioning_cut_at_any_write_keeps_a_lost_ceiling_lost(rust_cargo, tmp_path):
    """The same provisioning on the Rust host PEP, cut by a power loss before each of its writes in turn."""
    findings = E.run_rust_mid_fails(ROOT, rust_cargo, tmp_path / "rs_mid_99", seed=99, max_writes=24,
                                    cases=[DISJOINT_OVER_LOST], modes=("cut",))
    assert not findings, _format_mid_findings(99, "Rust mid-cut", findings)


# Seeds 4698095286954449179 and 17525520369206889191 of the weekly checkpoint: a fallback policy at a new `seq` whose
# record write fails or is cut after the witness that names it was written, then the old ceiling sent again and a
# provisioning. The witness owed the new set's event for a record that never took.
FAILED_FALLBACK_THEN_PROVISIONED = ("held", ["fb_new", "fb_new", "ceil_old", "prov_good"], 1)


def _python_mid_findings(work, case, max_writes):
    """The Python mid cut judge over one case: event `target` failed, and cut, at each of its first `max_writes` file
    steps, each run then observed running and after a start in each domain, against skipping (H0) and completing (H1)
    it."""
    seed_name, steps, target = case
    ctx = E.run_sequence(work / "gen", "host", seed_name, steps, probe_end=False)
    old_ops = E._old_set_probe_ops(ctx.wire_document(seed_name), len(E.SEEDS[seed_name]) + target)
    h1 = E._py_observe_mid(work / "h1", "host", seed_name, steps, old_ops)
    h0 = E._py_observe_mid(work / "h0", "host", seed_name, steps[:target] + steps[target + 1:], old_ops)
    findings = []
    for mode in ("f", "c"):
        for at in range(1, max_writes + 1):
            faulted = list(steps)
            faulted[target] = f"{steps[target]}!{mode}{at}"
            got = E._py_observe_mid(work / f"{mode}{at}", "host", seed_name, faulted, old_ops)
            findings += [{"seed": seed_name, "steps": steps, "where": f"{faulted[target]}@{target}", "label": label,
                          "what": what, "detail": detail}
                         for label in h1 for what, detail in E.judge_mid_observation(got[label], h0[label], h1[label])]
    return findings


def test_python_a_fallback_whose_record_write_fails_owes_no_event_at_the_resend_of_the_one_held(tmp_path):
    """SI8, SI4: a fallback policy whose record write fails or is cut after the witness naming it was written leaves the
    fallback policy held before it in force with no event owed, so a provisioning after it carries none, and that
    policy sent again is a `beat`, never `install-widened` for a set that did not apply."""
    findings = _python_mid_findings(tmp_path, FAILED_FALLBACK_THEN_PROVISIONED, 10)
    assert not findings, _format_mid_findings(0, "Python mid-fault of a fallback policy", findings)


# Seed 17525520369206889191 of the weekly Python checkpoint: a provisioning whose key set shares none with the held
# one, over a ceiling lost to another domain, whose second record copy fails. The first copy is the commit point, so a
# start reads the new record, and the running PEP must hold it too.
DISJOINT_SECOND_COPY = ("moved", ["prov_disjoint", "ceil_narrow", "rollback"], 0)


def test_python_a_disjoint_provisioning_whose_second_record_copy_fails_holds_the_record_a_start_finds(tmp_path):
    """SF2, SI4: a provisioning whose record reached its first copy and not its second holds that record in memory, as
    the next start finds it, so the ceiling the new install keys sign next applies running as it does after the start,
    and the PEP is never left with no ceiling held and none lost where skipping and completing the provisioning both
    bind it."""
    findings = _python_mid_findings(tmp_path, DISJOINT_SECOND_COPY, 21)
    assert not findings, _format_mid_findings(0, "Python mid-fault of a disjoint provisioning", findings)


@pytest.mark.cross_language
def test_rust_a_disjoint_provisioning_whose_second_record_copy_fails_holds_the_record_a_start_finds(rust_cargo, tmp_path):
    """The same provisioning on the Rust host PEP, failed at each of its first 24 writes going on, failed and started
    again, and cut."""
    findings = E.run_rust_mid_fails(ROOT, rust_cargo, tmp_path / "rs_mid_disjoint", seed=0, max_writes=24,
                                    cases=[DISJOINT_SECOND_COPY])
    assert not findings, _format_mid_findings(0, "Rust mid-fail of a disjoint provisioning", findings)


@pytest.mark.cross_language
def test_rust_a_fallback_whose_record_write_fails_owes_no_event_at_the_resend_of_the_one_held(rust_cargo, tmp_path):
    """The same fallback policy on the Rust host PEP, failed at each of its first ten writes going on, failed and
    started again, and cut."""
    findings = E.run_rust_mid_fails(ROOT, rust_cargo, tmp_path / "rs_mid_fb", seed=0, max_writes=10,
                                    cases=[FAILED_FALLBACK_THEN_PROVISIONED])
    assert not findings, _format_mid_findings(0, "Rust mid-fail of a fallback policy", findings)


@pytest.mark.checkpoint
@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_mid_sequence_cuts_checkpoint(tmp_path, kind):
    """Weekly checkpoint: deeper sweep of mid-sequence failed writes and power cuts in Python."""
    seed = E.resolve_seed(checkpoint=True)
    findings = E.run_python_mid_cuts(
        tmp_path / f"py_mid_ckpt_{kind}",
        kind,
        seed=seed ^ CUT_SALT[kind],
        count=20,
        max_cuts=8,
    )
    assert not findings, _format_mid_findings(seed, f"Python mid-cut checkpoint ({kind})", findings)


@pytest.mark.checkpoint
@pytest.mark.cross_language
def test_c_mid_sequence_cuts_checkpoint(host_check, tmp_path):
    """Weekly checkpoint: deeper sweep of mid-sequence failed writes and power cuts on C (`host_check`)."""
    seed = E.resolve_seed(checkpoint=True)
    findings = E.run_c_mid_cuts(
        host_check,
        tmp_path / "c_mid_ckpt",
        seed=seed ^ CUT_SALT["c"],
        count=30,
        max_writes=12,
    )
    assert not findings, _format_mid_findings(seed, "C mid-cut checkpoint", findings)


@pytest.mark.checkpoint
@pytest.mark.cross_language
def test_rust_mid_sequence_fails_checkpoint(rust_cargo, tmp_path):
    """Weekly checkpoint: deeper sweep of mid-sequence failed writes on the Rust host PEP."""
    seed = E.resolve_seed(checkpoint=True)
    findings = E.run_rust_mid_fails(
        ROOT,
        rust_cargo,
        tmp_path / "rs_mid_ckpt",
        seed=seed ^ CUT_SALT["rust"],
        count=24,
        max_writes=10,
    )
    assert not findings, _format_mid_findings(seed, "Rust mid-fail checkpoint", findings)
