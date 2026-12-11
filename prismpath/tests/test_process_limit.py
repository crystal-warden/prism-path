# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The per call sandbox's process limit and the way it is held (prismpath/agent/process_limit.py).

The claim under test is that `policy.max_processes` is the number of tasks the command may have at once, exactly, when
the host gives a cgroup or a systemd scope to count them in, whatever else the user starts and ends while the command
runs, and that the sandbox says which method held it. Without either it is today's RLIMIT_NPROC soft cap.

The behaviour tests need a cgroup the user may write (a delegated subtree under systemd) or the user's systemd manager,
and skip with their reason where the host has neither. The tests of the choice itself run on a made up cgroup tree.
"""
import os
import resource
import subprocess
from pathlib import Path

import pytest

from prismpath.agent import landlock, observe, process_limit, sandbox_exec
from prismpath.agent.profile import Profile
from prismpath.ports.sandbox import SandboxUnavailable

ALLOWANCE = 8
# starts children that wait, until the kernel refuses one, then says how many it got: the count of the command's own
# tasks that fit beside it. It waits first so the user's other tasks have time to end.
COUNT_SCRIPT = """python3 -c "
import os, time
time.sleep(1.2)
release, hold = os.pipe()
started = 0
try:
    while True:
        if os.fork() == 0:
            os.read(release, 1)
            os._exit(0)
        started += 1
except BlockingIOError:
    print('started', started)
"
"""


def _bwrap_ok() -> bool:
    try:
        sandbox_exec.run_sandboxed(["/usr/bin/true"], os.getcwd(), limit_methods=("rlimit",))
        return True
    except SandboxUnavailable:
        return False


REQUIRE = os.environ.get("PRISMPATH_REQUIRE_LANDLOCK") == "1"
needs_landlock = pytest.mark.skipif(landlock.abi_version() < 1 and not REQUIRE, reason="this kernel has no Landlock")
needs_bwrap = pytest.mark.skipif(not _bwrap_ok(), reason="bwrap cannot start here")
needs_cgroup = pytest.mark.skipif(process_limit.cgroup_parent() is None, reason="the user has no delegated cgroup to write here")
needs_scope = pytest.mark.skipif(process_limit._scope_environment() is None or not process_limit._scope_reachable(
    tuple(sorted((process_limit._scope_environment() or {}).items()))), reason="the user's systemd manager cannot be reached here")


class _Churn:
    """Other tasks of this user that come and go while a command runs: a loop starting and ending short lived tasks, and
    a batch of waiting ones that all end a moment after the command began."""
    def __enter__(self):
        self.loop = subprocess.Popen(["bash", "-c", "while :; do sleep 0.005; done"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.batch = [subprocess.Popen(["sleep", "0.7"]) for _ in range(20)]
        return self

    def __exit__(self, *exc):
        self.loop.kill()
        self.loop.wait()
        for child in self.batch:
            child.kill()
            child.wait()


def _ours(parent: Path) -> list:
    """The cgroups below `parent` that this test process made (another test process may be making its own)."""
    return sorted(path.name for path in parent.iterdir() if path.name.startswith(f"{process_limit.CGROUP_NAME_PREFIX}{os.getpid()}-"))


def _started(done) -> int:
    assert done.returncode == 0, done.stderr
    return int(done.stdout.split()[-1])


# ------------------------------------------------------------------------------------------ the choice, on a made up tree
def _fake_tree(tmp_path: Path):
    uid = os.geteuid()
    own = f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-x.scope"
    root = tmp_path / "cgroup"
    (root / own.strip("/")).mkdir(parents=True)
    (root / "cgroup.controllers").write_text("cpu memory pids\n")
    return root, own, uid


def test_candidates_run_from_the_own_cgroup_up_to_the_delegated_service_and_no_further(tmp_path):
    root, own, uid = _fake_tree(tmp_path)
    found = process_limit.candidate_parents(root, own, uid)
    names = [path.name for path in found]
    assert names == ["app-x.scope", "app.slice", f"user@{uid}.service"]


def test_a_cgroup_the_user_does_not_own_is_never_a_candidate(tmp_path):
    root, own, uid = _fake_tree(tmp_path)
    assert process_limit.candidate_parents(root, own, uid + 1) == []


def test_nothing_is_a_candidate_without_a_unified_hierarchy(tmp_path):
    root, own, uid = _fake_tree(tmp_path)
    (root / "cgroup.controllers").unlink()
    assert process_limit.candidate_parents(root, own, uid) == []


def test_a_child_that_does_not_offer_the_pids_controller_is_not_used_and_nothing_is_left(tmp_path):
    root, own, uid = _fake_tree(tmp_path)
    parents = process_limit.candidate_parents(root, own, uid)
    before = {path: sorted(path.iterdir()) for path in parents}
    assert process_limit._make_child(parents[0], 5) is None
    assert {path: sorted(path.iterdir()) for path in parents} == before


def test_a_list_that_ends_with_rlimit_always_holds_and_an_unknown_name_is_refused(tmp_path):
    held = process_limit.acquire(5, 0, ("cgroup", "rlimit"), root=tmp_path / "no-cgroups-here")
    assert held.method == "rlimit" and held.uses_rlimit and held.prefix(join_in_shell=True) == [] and held.procs_file is None
    with pytest.raises(ValueError):
        process_limit.acquire(5, 0, ("nonsense",))
    with pytest.raises(ValueError):
        process_limit.acquire(0, 0)
    with pytest.raises(ValueError):
        process_limit.acquire(5, 0, ("cgroup",), root=tmp_path / "no-cgroups-here")


# ------------------------------------------------------------------------------------------ the cgroup method
@needs_cgroup
def test_the_cgroup_holds_the_allowance_and_a_cgroup_made_is_gone_afterwards():
    parent = process_limit.cgroup_parent()
    before = _ours(parent)
    held = process_limit.acquire(ALLOWANCE, 2, ("cgroup",))
    try:
        assert held.method == "cgroup" and not held.uses_rlimit
        assert (held.cgroup / "pids.max").read_text().strip() == str(ALLOWANCE + 2)
        assert held.cgroup.parent in process_limit.candidate_parents()
    finally:
        held.close()
    assert _ours(parent) == before


@needs_cgroup
@needs_landlock
def test_the_cgroup_gives_landlock_exactly_the_allowance_while_other_tasks_of_the_user_come_and_go(tmp_path):
    with _Churn():
        done = sandbox_exec.run_landlock(COUNT_SCRIPT, tmp_path, Profile(max_processes=ALLOWANCE, timeout_s=30), limit_methods=("cgroup", "rlimit"))
    assert done.limit_method == "cgroup" and done.backend == "landlock"
    assert _started(done) == ALLOWANCE - 1        # the command's own first task and the seven it started are the eight


@needs_cgroup
@needs_bwrap
def test_the_cgroup_gives_bwrap_exactly_the_allowance_while_other_tasks_of_the_user_come_and_go(tmp_path):
    with _Churn():
        done = sandbox_exec.run_sandboxed(["bash", "-c", COUNT_SCRIPT], tmp_path, Profile(max_processes=ALLOWANCE, timeout_s=30), limit_methods=("cgroup", "rlimit"))
    assert done.limit_method == "cgroup" and done.backend == "bwrap"
    assert _started(done) == ALLOWANCE - 1        # the same count as Landlock's, bwrap's own two tasks not counted


@needs_cgroup
@needs_landlock
def test_a_cgroup_call_leaves_no_cgroup_and_no_task_of_the_command_behind(tmp_path):
    parent = process_limit.cgroup_parent()
    before = _ours(parent)
    done = sandbox_exec.run_landlock("(sleep 30 &) ; echo started", tmp_path, Profile(max_processes=ALLOWANCE, timeout_s=30), limit_methods=("cgroup",))
    assert done.returncode == 0
    assert _ours(parent) == before


@needs_cgroup
@needs_landlock
def test_a_cgroup_call_sets_no_rlimit_of_its_own_and_an_rlimit_call_does(tmp_path):
    soft = resource.getrlimit(resource.RLIMIT_NPROC)[0]
    profile = Profile(max_processes=ALLOWANCE, timeout_s=30)
    held = sandbox_exec.run_landlock("ulimit -u", tmp_path, profile, limit_methods=("cgroup",))
    soft_said = held.stdout.decode().strip()
    assert soft_said == ("unlimited" if soft == resource.RLIM_INFINITY else str(soft))
    capped = sandbox_exec.run_landlock("ulimit -u", tmp_path, profile, limit_methods=("rlimit",))
    assert capped.limit_method == "rlimit" and capped.stdout.decode().strip() != soft_said


@needs_cgroup
@needs_bwrap
def test_a_bwrap_call_under_a_cgroup_has_no_ulimit_and_one_under_rlimit_has(tmp_path):
    soft = resource.getrlimit(resource.RLIMIT_NPROC)[0]
    profile = Profile(max_processes=ALLOWANCE, timeout_s=30)
    held = sandbox_exec.run_sandboxed(["bash", "-c", "ulimit -u"], tmp_path, profile, limit_methods=("cgroup",))
    assert held.stdout.decode().strip() == ("unlimited" if soft == resource.RLIM_INFINITY else str(soft))
    capped = sandbox_exec.run_sandboxed(["bash", "-c", "ulimit -u"], tmp_path, profile, limit_methods=("rlimit",))
    assert capped.stdout.decode().strip() == str(ALLOWANCE)


# ------------------------------------------------------------------------------------------ the scope method
@needs_scope
@needs_landlock
def test_a_systemd_scope_gives_landlock_exactly_the_allowance(tmp_path):
    with _Churn():
        done = sandbox_exec.run_landlock(COUNT_SCRIPT, tmp_path, Profile(max_processes=ALLOWANCE, timeout_s=30), limit_methods=("systemd-scope", "rlimit"))
    assert done.limit_method == "systemd-scope"
    assert _started(done) == ALLOWANCE - 1


@needs_scope
@needs_bwrap
def test_a_systemd_scope_gives_bwrap_exactly_the_allowance(tmp_path):
    with _Churn():
        done = sandbox_exec.run_sandboxed(["bash", "-c", COUNT_SCRIPT], tmp_path, Profile(max_processes=ALLOWANCE, timeout_s=30), limit_methods=("systemd-scope", "rlimit"))
    assert done.limit_method == "systemd-scope"
    assert _started(done) == ALLOWANCE - 1


@needs_scope
@needs_bwrap
def test_a_systemd_scope_hands_the_command_none_of_the_callers_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMPATH_LIMIT_SECRET", "kept-out")
    done = sandbox_exec.run_sandboxed(["bash", "-c", "cat /proc/1/environ /proc/self/environ | tr '\\0' '\\n'"], tmp_path,
                                      Profile(max_processes=ALLOWANCE, timeout_s=30), limit_methods=("systemd-scope",))
    assert b"kept-out" not in done.stdout and b"XDG_RUNTIME_DIR" not in done.stdout


# ------------------------------------------------------------------------------------------ the fallback
@needs_landlock
def test_the_rlimit_fallback_is_named_and_still_stops_a_fork_past_it(tmp_path):
    done = sandbox_exec.run_landlock("for i in $(seq 300); do sleep 5 & done; wait", tmp_path,
                                     Profile(max_processes=ALLOWANCE, timeout_s=30), limit_methods=("rlimit",))
    assert done.limit_method == "rlimit"
    assert b"retry" in done.stderr or b"Resource temporarily unavailable" in done.stderr or b"Cannot fork" in done.stderr


@needs_bwrap
def test_the_rlimit_fallback_in_bwrap_is_named_and_still_stops_a_fork_past_it(tmp_path):
    stopped = sandbox_exec.run_sandboxed(["bash", "-c", "for i in $(seq 1 40); do sleep 3 & done; wait"], tmp_path,
                                         Profile(max_processes=10, timeout_s=20), limit_methods=("rlimit",))
    assert stopped.limit_method == "rlimit"
    assert b"Resource temporarily unavailable" in stopped.stderr


@needs_landlock
def test_a_host_with_no_cgroup_and_no_scope_falls_back_by_the_default_order(tmp_path, monkeypatch):
    monkeypatch.setattr(process_limit, "CGROUP_ROOT", tmp_path / "none")
    monkeypatch.setattr(process_limit, "SYSTEMD_RUN", str(tmp_path / "no-systemd-run"))
    done = sandbox_exec.run_landlock("true", tmp_path, Profile(max_processes=ALLOWANCE, timeout_s=30),
                                     limit_methods=("cgroup", "systemd-scope", "rlimit"))
    assert done.limit_method == "rlimit"


# ------------------------------------------------------------------------------------------ the observation
def test_the_observation_names_the_method_that_held_the_limit_and_drops_one_it_does_not_know():
    signals = b"bash: fork: retry: Resource temporarily unavailable\n"
    for method in process_limit.METHODS:
        assert observe.observed(1, signals, False, "landlock", method)["limit_method"] == method
    assert "limit_method" not in observe.observed(1, signals, False, "landlock", "made-up")
    assert "limit_method" not in observe.observed(1, signals, False, "landlock")
