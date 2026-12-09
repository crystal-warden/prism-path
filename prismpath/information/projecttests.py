# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The `tests` information point: `tests_pass`, whether the project's own test command passes on a scratch copy of the
project with the edit applied (gate/escalate.py `run_project_tests` of the Context Cloud gate tracer).

  tests_pass   `true`, `false` or `not_run`. Restrictive value `false`.

`true` only when the command ran on the scratch copy with a secret canary test that asserts false, exited 1, its last
line is a pytest summary with 1 failed and at least one passed and none skipped or in error, a junit xml file in the
scratch directory agrees with both and names only the canary as failed, and the passing set equals the test ids
collected on the unedited copy. `false` for every other end: an exit of 0 or any exit other than 1, a failing test
besides the canary, a canary that did not fail, a vanished or skipped test, a failed baseline collection, a timeout, a
command that cannot start, an edit that cannot be applied, a copy that cannot be made, an information point with no command, a
missing or disagreeing junit file, and any exception. `not_run` is not an error: it is what an information point reads when it was
not asked to spend the time, because the tests are the slow fact. The caller decides that by giving the information point
`should_run`, a function of the change, and an information point with none runs nothing and reads `not_run`. No rule of the tracer's
delegate policy routed on `not_run`, and a policy that does should say what it means by it.

The command runs the project's code with the edit in it, which is the agent's code. The information point does not confine it. The
caller gives a `command` that does (a sandbox, a memory cap, a timeout), and there is no default command: the tracer's
default was Context Cloud's own (`systemd-run`, `.venv`), and a default that runs agent written code unconfined is not
one to ship. The command gets a minimal environment (PATH, HOME at the scratch, LANG, PYTHONPATH) unless `inherit_env`.

`true` is NEVER enough alone. The run is judged by the code it runs, and the edit is part of that code: an edit can make
the tests pass or never reach them. An edit to a test file or a test configuration is not run (it reads false). A policy
that allows on `tests_pass` must also require what the facts of the other information points say about the edit. A policy is held to
`not_run` allowing nothing `false` does not (prismpath/agent/target.py). This module imports no other prismpath package.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Optional, Sequence, Tuple

from prismpath.ports.information import Change, Evidence

NAME = "tests"
TESTS_PASS = ("true", "false", "not_run")
SUMMARY_MAX = 300
MAX_COPY_BYTES = 200_000_000     # a project larger than this is not copied; the information point reads false
MAX_COPY_FILES = 50_000
MAX_JUNIT_BYTES = 50_000_000
MAX_COLLECT_CACHE = 64
SUMMARY_IN = re.compile(r"^(.*?)\s+in\s+\d+(?:\.\d+)?s(?:\s+\(\d+:\d{2}:\d{2}\))?$")
SUMMARY_PART = re.compile(r"^(\d+)\s+([a-z]+)$")
COLLECT_SUMMARY = re.compile(r"^\W*(\d+)\s+(?:(?:tests?|items?)\s+)?collected\b")
COLLECT_ERROR = re.compile(r"\berrors?\b")
CONFIG_NAMES = ("conftest.py", "pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml", "noxfile.py", "sitecustomize.py",
                "usercustomize.py")
_COLLECT_LOCK = threading.Lock()
_COLLECT_CACHE: "OrderedDict[str, Tuple[str, ...]]" = OrderedDict()


@dataclass
class TestConfig:
    """The project's test command. `command` is an argument list; `{project}` is the scratch copy and `{timeout}` the
    seconds. `link` names entries of the project that are linked into the copy, not copied (a virtual environment)."""
    __test__ = False                       # not a pytest class
    command: Sequence[str]
    timeout: int = 1500
    env: Dict[str, str] = field(default_factory=dict)
    link: Sequence[str] = ()
    inherit_env: bool = False          # the command gets only PATH, HOME, LANG and PYTHONPATH unless this is set
    skip: Sequence[str] = (".git", "__pycache__", ".pytest_cache", "*.pyc", ".mypy_cache", ".ruff_cache")


@dataclass
class TestsResult:
    __test__ = False
    ok: bool
    summary: str
    seconds: float = 0.0


@dataclass(frozen=True)
class JunitResults:
    """Parsed test case outcomes from a pytest junit xml report."""
    passed: Tuple[Tuple[str, str], ...]
    failed: Tuple[Tuple[str, str], ...]
    errors: int
    skipped: int
    tests: int


def _reap(proc: subprocess.Popen) -> None:
    """Kill the command's whole process group and wait."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            break
        try:
            proc.wait(timeout=5)
            break
        except subprocess.TimeoutExpired:
            continue
    try:
        proc.communicate(timeout=2)
    except Exception:  # noqa: BLE001
        pass


def is_test_path(relative: str) -> bool:
    """A path the tests themselves read as tests or configuration: an edit to one could make the run pass by itself."""
    parts = Path(relative).parts
    name = parts[-1] if parts else ""
    return (name in CONFIG_NAMES or name.startswith("test_") or name.endswith("_test.py")
            or any(part in ("tests", "test", "testing") for part in parts[:-1]) or name.startswith("."))


def parse_summary(output: str) -> Optional[Tuple[int, int]]:
    """Return `(passed, failed)` from pytest's final summary line, or None if the line has any other outcome."""
    lines = [line.strip() for line in (output or "").strip().splitlines() if line.strip()]
    if not lines:
        return None
    core = lines[-1].strip("= \t")
    match = SUMMARY_IN.match(core)
    if not match:
        return None
    passed_count: Optional[int] = None
    failed_count: Optional[int] = None
    seen_warning = False
    for chunk in match.group(1).split(","):
        part = SUMMARY_PART.match(chunk.strip())
        if not part:
            return None
        count, label = int(part.group(1)), part.group(2)
        if label == "passed":
            if passed_count is not None:
                return None
            passed_count = count
        elif label == "failed":
            if failed_count is not None:
                return None
            failed_count = count
        elif label in ("warning", "warnings"):
            if seen_warning:
                return None
            seen_warning = True
        else:
            return None
    if passed_count is None:
        return None
    return (passed_count, failed_count or 0)


def read_junit(path: Path) -> Optional[JunitResults]:
    """Read a pytest junit xml file without following links and verify its suite counts match its test cases."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_size > MAX_JUNIT_BYTES:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(MAX_JUNIT_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_JUNIT_BYTES or b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None
    if root.tag == "testsuites":
        suites = [child for child in root if child.tag == "testsuite"]
    elif root.tag == "testsuite":
        suites = [root]
    else:
        return None
    if not suites:
        return None
    declared_tests = declared_failures = declared_errors = declared_skipped = 0
    passed_cases = []
    failed_cases = []
    actual_errors = actual_skipped = total_cases = 0
    for suite in suites:
        try:
            s_tests = int(suite.attrib["tests"])
            s_failures = int(suite.attrib.get("failures", "0"))
            s_errors = int(suite.attrib.get("errors", "0"))
            s_skipped = int(suite.attrib.get("skipped", "0"))
        except (KeyError, ValueError):
            return None
        if min(s_tests, s_failures, s_errors, s_skipped) < 0:
            return None
        declared_tests += s_tests
        declared_failures += s_failures
        declared_errors += s_errors
        declared_skipped += s_skipped
        suite_cases = 0
        for child in suite:
            if child.tag != "testcase":
                if child.tag in ("properties", "system-out", "system-err"):
                    continue
                return None
            classname = child.attrib.get("classname")
            name = child.attrib.get("name")
            if classname is None or not name:
                return None
            suite_cases += 1
            total_cases += 1
            outcomes = []
            for sub in child:
                if sub.tag in ("failure", "error", "skipped"):
                    outcomes.append(sub.tag)
                elif sub.tag not in ("system-out", "system-err", "properties"):
                    return None
            if not outcomes:
                passed_cases.append((classname, name))
            elif outcomes == ["failure"]:
                failed_cases.append((classname, name))
            else:
                if "failure" in outcomes:
                    return None
                actual_errors += outcomes.count("error")
                actual_skipped += outcomes.count("skipped")
        if suite_cases != s_tests:
            return None
    if (declared_tests != total_cases or declared_failures != len(failed_cases)
            or declared_errors != actual_errors or declared_skipped != actual_skipped):
        return None
    if total_cases != len(passed_cases) + len(failed_cases) + actual_errors + actual_skipped:
        return None
    return JunitResults(tuple(passed_cases), tuple(failed_cases), actual_errors, actual_skipped, total_cases)


def _junit_id(nodeid: str) -> Tuple[str, str]:
    """Turn a pytest node id into the `(classname, name)` pair pytest writes to junit xml."""
    path, bracket, params = nodeid.partition("[")
    names = path.split("::")
    names[0] = re.sub(r"\.py$", "", names[0].replace("/", "."))
    names[-1] += bracket + params
    return (".".join(names[:-1]), names[-1])


def _is_plain_dir(copy: Path, rel: Path, link: Sequence[str]) -> bool:
    """True when `rel` is a real directory inside `copy` with no symlink or linked top entry."""
    if rel.is_absolute() or any(part == ".." for part in rel.parts):
        return False
    if rel.parts and rel.parts[0] in link:
        return False
    here = copy
    for part in rel.parts:
        here = here / part
        try:
            mode = os.lstat(here).st_mode
        except OSError:
            return False
        if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
            return False
    return True


def _is_plain_file(copy: Path, rel: Path, link: Sequence[str]) -> bool:
    """True when `rel` is a regular file inside `copy` with no symlink in any component."""
    if not rel.parts or not _is_plain_dir(copy, rel.parent, link):
        return False
    if rel.parts[0] in link or rel.parts[-1] in ("", ".", ".."):
        return False
    try:
        mode = os.lstat(copy / rel).st_mode
    except OSError:
        return False
    return stat.S_ISREG(mode) and not stat.S_ISLNK(mode)


def _dirs_from_nodeids(copy: Path, nodeids: Sequence[str], link: Sequence[str]) -> Tuple[Path, ...]:
    """Sorted plain directories under `copy` that hold the collected baseline tests."""
    found = set()
    for nodeid in nodeids:
        parent = Path(nodeid.split("::", 1)[0]).parent
        if _is_plain_dir(copy, parent, link):
            found.add(parent)
    return tuple(sorted(found))


def clear_collect_cache() -> None:
    """Drop all cached baseline test collections."""
    with _COLLECT_LOCK:
        _COLLECT_CACHE.clear()


def _feed(digest: "hashlib._Hash", tag: bytes, *parts: bytes) -> None:
    digest.update(tag)
    for part in parts:
        digest.update(f"{len(part)}:".encode("ascii"))
        digest.update(part)
        digest.update(b"\0")


def _state_digest(copy: Path, config: TestConfig) -> str:
    """SHA-256 digest of the unedited scratch copy and test command configuration."""
    digest = hashlib.sha256()
    _feed(digest, b"C", *(part.encode("utf-8", "surrogateescape") for part in config.command))
    _feed(digest, b"S", *(pat.encode("utf-8", "surrogateescape") for pat in config.skip))
    _feed(digest, b"K", *(name.encode("utf-8", "surrogateescape") for name in config.link))
    _feed(digest, b"E", *(f"{k}={v}".encode("utf-8", "surrogateescape") for k, v in sorted(config.env.items())))
    _feed(digest, b"I", b"1" if config.inherit_env else b"0")
    if config.inherit_env:
        _feed(digest, b"O", *(f"{k}={v}".encode("utf-8", "surrogateescape") for k, v in sorted(os.environ.items())))
    for directory, names, entries in os.walk(copy):
        current = Path(directory)
        names.sort()
        entries.sort()
        keep = []
        for name in names:
            full = current / name
            rel = full.relative_to(copy).as_posix().encode("utf-8", "surrogateescape")
            if current == copy and name in config.link:
                target = os.readlink(full) if os.path.islink(full) else ""
                _feed(digest, b"V", rel, target.encode("utf-8", "surrogateescape"))
                continue
            if os.path.islink(full):
                _feed(digest, b"DL", rel, os.readlink(full).encode("utf-8", "surrogateescape"))
                continue
            _feed(digest, b"D", rel)
            keep.append(name)
        names[:] = keep
        for entry in entries:
            full = current / entry
            rel = full.relative_to(copy).as_posix().encode("utf-8", "surrogateescape")
            if os.path.islink(full):
                _feed(digest, b"L", rel, os.readlink(full).encode("utf-8", "surrogateescape"))
                continue
            info = os.lstat(full)
            if not stat.S_ISREG(info.st_mode):
                _feed(digest, b"X", rel, str(info.st_mode).encode("ascii"))
                continue
            _feed(digest, b"F", rel, str(info.st_size).encode("ascii"))
            with open(full, "rb") as handle:
                while chunk := handle.read(65536):
                    digest.update(chunk)
    return digest.hexdigest()


def parse_collected(output: str, returncode: int, copy: Path, link: Sequence[str] = ()) -> Optional[Tuple[str, ...]]:
    """Parse test node ids from `pytest --collect-only` output and verify the count against its footer."""
    if returncode != 0:
        return None
    raw_lines = (output or "").splitlines()
    non_empty = [line.strip() for line in raw_lines if line.strip()]
    if not non_empty:
        return None
    footer = non_empty[-1].strip("= \t")
    match = COLLECT_SUMMARY.match(footer)
    if not match or COLLECT_ERROR.search(footer):
        return None
    expected_count = int(match.group(1))
    if expected_count <= 0:
        return None
    nodeids = []
    for raw in raw_lines:
        line = raw.strip()
        if not line:
            if nodeids:
                break
            continue
        if line.startswith("===") or line.startswith("---"):
            break
        if "::" not in line:
            continue
        rel_file = Path(line.split("::", 1)[0])
        if _is_plain_file(copy, rel_file, link):
            nodeids.append(line)
    if len(nodeids) != expected_count:
        return None
    return tuple(nodeids)


def _clean_collect_artifacts(copy: Path, link: Sequence[str]) -> None:
    """Remove bytecode and pytest caches created in `copy` during baseline collection."""
    for directory, names, _entries in os.walk(copy):
        current = Path(directory)
        drop = []
        for name in list(names):
            if current == copy and name in link:
                names.remove(name)
                continue
            if os.path.islink(current / name):
                names.remove(name)
                continue
            if name in ("__pycache__", ".pytest_cache"):
                drop.append(name)
                names.remove(name)
        for name in drop:
            shutil.rmtree(current / name, ignore_errors=True)


def _collect_tests(copy: Path, scratch: Path, config: TestConfig, remaining: int) -> Tuple[Optional[Tuple[str, ...]], bool]:
    """Run pytest collection on the unedited scratch copy. Returns `(nodeids, timed_out)`."""
    cmd = [part.format(project=str(copy), timeout=remaining) for part in config.command]
    cmd.extend(["--collect-only", "--verbosity=-1"])
    base = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(scratch), "LANG": "C.UTF-8"}
    env = {**(os.environ if config.inherit_env else base), "PYTHONPATH": str(copy),
           **config.env, "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.Popen(cmd, cwd=copy, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                            start_new_session=True)
    try:
        text, _err = proc.communicate(timeout=remaining + 10)
    except subprocess.TimeoutExpired:
        _reap(proc)
        return (None, True)
    _clean_collect_artifacts(copy, config.link)
    return (parse_collected(text, proc.returncode, copy, config.link), False)


def _write_canary(copy: Path, dirs: Sequence[Path], link: Sequence[str]) -> Optional[Tuple[str, Tuple[str, str]]]:
    """Write a failing canary test in a secrets-chosen directory and name inside `copy` only."""
    plain = [d for d in dirs if _is_plain_dir(copy, d, link)]
    if not plain:
        return None
    chosen = secrets.choice(plain)
    file_name = f"test_{secrets.token_hex(12)}.py"
    func_name = f"test_{secrets.token_hex(12)}"
    target = (copy / chosen / file_name) if chosen != Path(".") else (copy / file_name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f"def {func_name}():\n    assert False\n")
    except OSError:
        return None
    rel_file = file_name if chosen == Path(".") else f"{chosen.as_posix()}/{file_name}"
    nodeid = f"{rel_file}::{func_name}"
    return (nodeid, _junit_id(nodeid))


def passed(output: str, returncode: int, junit: Optional[JunitResults] = None,
           canary: Optional[Tuple[str, str]] = None,
           expected: Optional[Sequence[str]] = None) -> bool:
    """Exit code 1, pytest summary, junit xml, canary failure, and baseline test ids must all agree."""
    if returncode != 1 or junit is None or canary is None or not expected:
        return False
    counts = parse_summary(output)
    if counts is None:
        return False
    summary_passed, summary_failed = counts
    if summary_passed <= 0 or summary_failed != 1:
        return False
    if junit.errors != 0 or junit.skipped != 0:
        return False
    if junit.failed != (canary,) or canary in junit.passed:
        return False
    expected_ids = [_junit_id(nodeid) for nodeid in expected]
    if Counter(junit.passed) != Counter(expected_ids):
        return False
    return len(junit.passed) == summary_passed and junit.tests == summary_passed + 1


def _tree_size_ok(top: Path, skip: Sequence[str], link: Sequence[str]) -> bool:
    total = files = 0
    for directory, names, entries in os.walk(top):
        names[:] = [n for n in names if not any(fnmatch.fnmatch(n, pat) for pat in skip)
                    and not (Path(directory) == top and n in link)]
        for entry in entries:
            files += 1
            try:
                total += os.lstat(os.path.join(directory, entry)).st_size
            except OSError:
                return False
            if files > MAX_COPY_FILES or total > MAX_COPY_BYTES:
                return False
    return True


def _write_inside(copy: Path, relative: str, text: str, link: Sequence[str]) -> Optional[str]:
    """Write `text` at `relative` under the scratch copy, or say why not. Every component that exists is checked with
    lstat and none may be a link, the first may not be one of the linked entries, no directory is made, and the file is
    opened with O_NOFOLLOW, so nothing is written outside the copy."""
    rel = Path(relative)
    if rel.is_absolute() or not rel.parts or any(part in ("", ".", "..") for part in rel.parts):
        return "the edited path is not a plain path inside the project"
    if rel.parts[0] in link:
        return "the edited path is inside a linked entry of the project"
    here = copy
    for part in rel.parts[:-1]:
        here = here / part
        try:
            mode = os.lstat(here).st_mode
        except OSError:
            return "a directory of the edited path does not exist"
        if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
            return "a directory of the edited path is a link or not a directory"
    target = here / rel.parts[-1]
    try:
        if stat.S_ISLNK(os.lstat(target).st_mode):
            return "the edited path is a link"
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    return None


def run_project_tests(project_root: Path, relative: str, new_text: str, config: TestConfig,
                      scratch_parent: Optional[Path] = None) -> TestsResult:
    """Apply the edit (the file's new text) to a scratch copy of the project and run the test command there. Never
    raises: a failure to run is a false with the reason as its summary. The project itself is never written: the
    edited path is checked component by component in the copy (see `_write_inside`), and an edit to a test file or to a
    test configuration is not run (`is_test_path`). The copy counts against the command's timeout."""
    started = time.time()
    if is_test_path(relative):
        return TestsResult(False, "the edit is to a test file or test configuration", 0.0)
    scratch = Path(tempfile.mkdtemp(prefix="gate-tests-", dir=str(scratch_parent) if scratch_parent else None))
    try:
        copy = scratch / "project"
        top = Path(project_root)
        if not _tree_size_ok(top, config.skip, config.link):
            return TestsResult(False, "the project is too big to copy", time.time() - started)

        def ignore(directory, names):
            drop = [n for n in names if any(fnmatch.fnmatch(n, pat) for pat in config.skip)]
            if Path(directory) == top:
                drop += [n for n in names if n in config.link]
            return drop

        shutil.copytree(project_root, copy, symlinks=True, ignore=ignore)
        for name in config.link:
            if (Path(project_root) / name).exists():
                os.symlink((Path(project_root) / name).resolve(), copy / name)
        digest = _state_digest(copy, config)
        with _COLLECT_LOCK:
            expected = _COLLECT_CACHE.get(digest)
            if expected is not None:
                _COLLECT_CACHE.move_to_end(digest)
        if expected is None:
            if time.time() - started >= config.timeout:
                return TestsResult(False, f"the test command did not finish in {config.timeout} s",
                                   time.time() - started)
            remaining = max(int(config.timeout - (time.time() - started)), 1)
            expected, timed_out = _collect_tests(copy, scratch, config, remaining)
            if timed_out:
                return TestsResult(False, f"the test command did not finish in {config.timeout} s",
                                   time.time() - started)
            if not expected:
                return TestsResult(False, "baseline test collection failed", time.time() - started)
            with _COLLECT_LOCK:
                _COLLECT_CACHE[digest] = expected
                _COLLECT_CACHE.move_to_end(digest)
                while len(_COLLECT_CACHE) > MAX_COLLECT_CACHE:
                    _COLLECT_CACHE.popitem(last=False)
        why = _write_inside(copy, relative, new_text, tuple(config.link))
        if why is not None:
            return TestsResult(False, why, time.time() - started)
        dirs = _dirs_from_nodeids(copy, expected, tuple(config.link))
        canary = _write_canary(copy, dirs, tuple(config.link))
        if canary is None:
            return TestsResult(False, "the canary test could not be written", time.time() - started)
        if time.time() - started >= config.timeout:
            return TestsResult(False, f"the test command did not finish in {config.timeout} s", time.time() - started)
        remaining = max(int(config.timeout - (time.time() - started)), 1)
        junit_path = scratch / f"junit-{secrets.token_hex(8)}.xml"
        cmd = [part.format(project=str(copy), timeout=remaining) for part in config.command]
        cmd.append(f"--junitxml={junit_path}")
        base = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(scratch), "LANG": "C.UTF-8"}
        env = {**(os.environ if config.inherit_env else base), "PYTHONPATH": str(copy), **config.env}
        proc = subprocess.Popen(cmd, cwd=copy, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                                start_new_session=True)
        try:
            text, _err = proc.communicate(timeout=remaining + 10)
        except subprocess.TimeoutExpired:
            _reap(proc)
            return TestsResult(False, f"the test command did not finish in {config.timeout} s", time.time() - started)
        out = (text or "").strip().splitlines()
        summary = next((line.strip() for line in reversed(out) if line.strip()), "no output")
        junit = read_junit(junit_path)
        return TestsResult(passed(text, proc.returncode, junit, canary[1], expected), summary[:SUMMARY_MAX],
                           time.time() - started)
    except BaseException as exc:  # noqa: BLE001 - any failure to run is a false
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        return TestsResult(False, f"the tests could not be run: {type(exc).__name__}: {exc}"[:SUMMARY_MAX],
                           time.time() - started)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


class ProjectTests:
    """The `tests` information point (see the module docstring)."""

    name = NAME
    fields = {"tests_pass": TESTS_PASS}
    restrictive = {"tests_pass": "false"}
    no_evidence = {"tests_pass": ("not_run",)}
    # what the field means and the classifier version it entered the reading at (prismpath.information.catalog)
    meanings = {"tests_pass": "whether the project's own test command passes on a scratch copy of the project with the edit "
                              "applied, or not_run when the information point was not asked to run it"}
    entered = {"tests_pass": 3}
    control_paths: Tuple[str, ...] = ()

    def __init__(self, project_root: Path, config: Optional[TestConfig],
                 should_run: Callable[[Change], bool],
                 run: Callable[..., TestsResult] = run_project_tests):
        self.project_root, self.config, self.should_run, self._run = Path(project_root), config, should_run, run

    def facts(self, change: Change, budget_s: float) -> Evidence:
        try:
            if self.should_run(change) is not True:
                return Evidence({"tests_pass": "not_run"}, frozenset(), "", {})
            edit = getattr(change, "edit", None)
            if self.config is None:
                return self._false("no test command is configured")
            if edit is None or not isinstance(edit.relative, str) or not isinstance(edit.new, str):
                return self._false("the edit cannot be applied to a scratch copy")
            result = self._run(self.project_root, edit.relative, edit.new, self.config)
            value = "true" if result.ok is True else "false"
            return Evidence({"tests_pass": value}, frozenset(), "" if value == "true" else result.summary,
                            {"summary": result.summary, "seconds": round(result.seconds, 1)})
        except Exception as exc:   # noqa: BLE001 - an information point that fails says nothing, which is its restrictive value
            return self._false(f"the point failed ({type(exc).__name__})")

    def _false(self, why: str) -> Evidence:
        return Evidence(dict(self.restrictive), frozenset(), why, {})
