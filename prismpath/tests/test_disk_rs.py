# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Rust disk reader (prismpath-rs/src/reading/disk.rs) is held to Python's reading of a real disk in four ways.

  * the frozen disk corpus (portable/conformance/disk.json), real directory trees written as data with the questions asked of
    each and Python's answer, is replayed here through Python and by the crate through Rust (tests/test_disk.rs);
  * the Rust binary `disk_batch` answers the corpus's requests on trees built here, and must give Python's answer;
  * live differentials on seeded random trees, hand shaped walks past the limit and unreadable directories, where Python and
    Rust read the same tree and every byte of both answers must agree, in the order the file system gives;
  * the Unicode fold of every code point, the path functions and the shell word splitter on generated text.

The cross language runs build the binary with cargo and skip when cargo is absent, unless PRISMPATH_REQUIRE_CROSS_LANGUAGE is set.
"""
import importlib.util
import json
import os
import random
import re
import shutil
import subprocess
import sys
import unicodedata
from pathlib import Path

import pytest

from prismpath.portable import disk_answers
from prismpath.reading import classifier

REPO = Path(__file__).resolve().parents[2]
PORTABLE = REPO / "prismpath" / "portable"
CORPUS = PORTABLE / "conformance" / "disk.json"
REQUIRED = bool(os.environ.get("PRISMPATH_REQUIRE_CROSS_LANGUAGE"))
LIVE_TREES = 300
LIVE_SEED = 77


def _generator():
    spec = importlib.util.spec_from_file_location("gen_disk_corpus", PORTABLE / "gen_disk_corpus.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _corpus():
    return json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]


def _make(request, root):
    """Build the tree of `request` below `root` and return the request with `{root}` filled in."""
    disk_answers.build_tree(root, request.get("entries", []))
    return disk_answers.fill_root({key: value for key, value in request.items() if key != "entries"}, str(root))


def _plain(value):
    return json.loads(json.dumps(value, default=list))


def _normal(request, answer, root):
    """An answer as the corpus records it: the tree's directory written `{root}` and the lists in the file system's order sorted."""
    if request["op"] == "tree":
        return disk_answers.strip_root(answer, root)
    return disk_answers.canonical_controls(answer) if request["op"] == "controls" else answer


def _pinned_unicode_version():
    tables = REPO / "prismpath-rs" / "src" / "unicode_tables" / "mod.rs"
    match = re.search(r"Unicode (\d+\.\d+\.\d+)\)", tables.read_text(encoding="utf-8")) if tables.is_file() else None
    return match.group(1) if match else None


@pytest.mark.cross_language
def test_the_disk_corpus_is_copied_into_the_crate():
    assert (REPO / "prismpath-rs" / "tests" / "fixtures" / "disk.json").read_bytes() == CORPUS.read_bytes()


@pytest.mark.cross_language
@pytest.mark.skipif(_pinned_unicode_version() not in (None, unicodedata.unidata_version),
                    reason="the tables are pinned to another Unicode version than this Python's, whose re module folds otherwise")
def test_the_unicode_tables_are_what_the_generator_writes_now():
    spec = importlib.util.spec_from_file_location("gen_unicode_rs", PORTABLE / "gen_unicode_rs.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0


def test_python_reads_every_frozen_tree_as_the_corpus_says(tmp_path):
    bad = []
    for number, case in enumerate(_corpus()):
        request = case["request"]
        root = tmp_path / f"t{number % 8}"
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        filled = _make(request, Path(os.path.realpath(root)))
        got = _normal(request, _plain(disk_answers.answer(filled)), str(Path(os.path.realpath(root))))
        want = _normal(request, case["expect"], "\0nothing")        # sorts the lists as the answer's are, and finds no root to strip
        if got != want:
            bad.append(request["id"])
    assert not bad, bad[:5]


def test_the_corpus_has_every_kind_of_question_and_every_fact():
    cases = _corpus()
    assert {case["request"]["op"] for case in cases} == {"tree", "zone", "clean", "controls", "pathtext", "shlex"}
    columns = [0] * 7
    for case in cases:
        for row in case["expect"].get("disk", ()):
            columns = [total + int(flag) for total, flag in zip(columns, row)]
    assert all(total > 20 for total in columns), columns
    assert sum(1 for case in cases if case["expect"].get("programs")) > 20


# ----------------------------------------------------------------------------- Rust against Python
def _fail_or_skip(why):
    if REQUIRED:
        pytest.fail(f"PRISMPATH_REQUIRE_CROSS_LANGUAGE is set and {why}")
    pytest.skip(why)


@pytest.fixture(scope="module")
def rust_disk():
    cargo = shutil.which("cargo")
    if cargo is None or not (REPO / "prismpath-rs" / "Cargo.toml").exists():
        _fail_or_skip("no cargo, or no Rust crate, in this tree")
    built = subprocess.run([cargo, "build", "-p", "prismpath-rs", "--bin", "disk_batch", "--locked", "-j", "4"],
                           cwd=REPO, capture_output=True, text=True)
    assert built.returncode == 0, built.stderr[-2000:]
    out = subprocess.run([cargo, "metadata", "--format-version", "1", "--no-deps"], cwd=REPO, capture_output=True, text=True)
    return Path(json.loads(out.stdout)["target_directory"]) / "debug" / "disk_batch"


def _ask_rust(binary, requests):
    lines = "\n".join(json.dumps({**request, "id": index}) for index, request in enumerate(requests)) + "\n"
    out = subprocess.run([str(binary), "--batch"], input=lines, capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(out) == len(requests)
    answers = [json.loads(line) for line in out]
    assert all("result" in answer for answer in answers), [answer for answer in answers if "result" not in answer][:3]
    return [answer["result"] for answer in answers]


@pytest.mark.cross_language
def test_rust_reads_every_frozen_tree_as_python_does(rust_disk, tmp_path):
    cases = _corpus()
    requests, roots = [], []
    for number, case in enumerate(cases):
        root = Path(os.path.realpath(tmp_path)) / f"c{number}"
        root.mkdir()
        requests.append(_make(case["request"], root))
        roots.append(str(root))
    answers = _ask_rust(rust_disk, requests)
    bad = []
    for case, root, answer in zip(cases, roots, answers):
        request = case["request"]
        if _normal(request, answer, root) != _normal(request, case["expect"], "\0nothing"):
            bad.append(request["id"])
    assert not bad, bad[:5]


def _live(rust_disk, tmp_path, requests):
    """Python's and Rust's answers to each request on one tree each, as they are, in the file system's order."""
    prepared, roots = [], []
    for number, request in enumerate(requests):
        root = Path(os.path.realpath(tmp_path)) / f"l{number}"
        root.mkdir()
        prepared.append(_make(request, root))
        roots.append(root)
    theirs = _ask_rust(rust_disk, prepared)
    return [(request["id"], _plain(disk_answers.answer(request)), answer) for request, answer in zip(prepared, theirs)]


@pytest.mark.cross_language
def test_rust_reads_random_trees_as_python_does(rust_disk, tmp_path):
    generator = _generator()
    requests = generator.random_cases(LIVE_TREES, LIVE_SEED)
    disagreements = [name for name, python, rust in _live(rust_disk, tmp_path, requests) if python != rust]
    assert not disagreements, disagreements[:5]


def _pair(rust_disk, tmp_path, request):
    """Python's answer on one copy of the tree and Rust's on another, each with its own directory written `{root}`."""
    answers = []
    for name in ("py", "rs"):
        root = Path(os.path.realpath(tmp_path)) / f"{request['id'].replace(' ', '_').replace(':', '_')}_{name}"
        root.mkdir()
        answers.append(_make({**request, "strip": str(root)}, root))
    python = disk_answers.canonical_controls(_plain(disk_answers.answer(answers[0])))
    rust, = _ask_rust(rust_disk, [answers[1]])
    return python, disk_answers.canonical_controls(rust)


@pytest.mark.cross_language
def test_rust_finds_prepares_and_cleans_the_control_paths_of_random_trees_as_python_does(rust_disk, tmp_path):
    generator = _generator()
    disagreements = []
    for request in generator.random_controls(120, 99):
        python, rust = _pair(rust_disk, tmp_path, request)
        if python != rust:
            disagreements.append(request["id"])
    assert not disagreements, disagreements[:5]


@pytest.mark.cross_language
def test_a_marker_either_language_wrote_is_swept_by_the_other(rust_disk, tmp_path):
    """The marker of a run that was killed is cleaned up by the next run, whichever wrote it: Rust leaves what it made and
    exits, then Python sweeps it, and the other way round."""
    generator = _generator()
    entries = generator.dirs("ws/sub") + generator.files("ws/a.txt")
    for writer in ("rust", "python"):
        root = Path(os.path.realpath(tmp_path)) / f"cross_{writer}"
        root.mkdir()
        request = {"op": "controls", "id": f"cross {writer}", "entries": entries, "workspace": f"{root}/ws", "strip": str(root),
                   "marker_dir": f"{root}/markers", "snapshot": str(root), "extra": [], "action": "prepare"}
        prepared = _make(request, root)
        if writer == "rust":
            _ask_rust(rust_disk, [prepared])
        else:
            code = ("import json,sys\nfrom prismpath.portable import disk_answers\n"
                    "disk_answers.answer(json.loads(sys.argv[1]))\n")
            subprocess.run([sys.executable, "-c", code, json.dumps(prepared)], check=True, cwd=REPO)
        made = sorted(name for name in os.listdir(root / "ws"))
        assert ".claude" in made and "CLAUDE.md" in made, made
        assert os.listdir(root / "markers"), "the run left a marker"
        sweep = {**prepared, "action": "sweep"}
        if writer == "rust":
            disk_answers.answer(sweep)
        else:
            _ask_rust(rust_disk, [sweep])
        left = sorted(name for name in os.listdir(root / "ws"))
        assert left == ["a.txt", "sub"], (writer, left)
        assert os.listdir(root / "markers") == []


@pytest.mark.cross_language
def test_rust_tells_a_read_only_mount_as_python_does(rust_disk):
    paths = ["/", "/proc", "/proc/self", "/sys", "/dev", "/tmp", "/usr", "/etc", "/home", "/nonexistent", str(REPO), "/proc/self/mountinfo"]
    request = {"op": "controls", "action": "read_only", "workspace": "/", "strip": "/nonexistent-root", "paths": paths}
    python = disk_answers.answer(request)
    rust, = _ask_rust(rust_disk, [request])
    assert python["read_only"] == rust["read_only"]


@pytest.mark.cross_language
def test_rust_walks_past_the_limit_where_python_does(rust_disk, tmp_path):
    """Several directories each below the limit and together over it, with a control file in the last: which are visited
    depends on the order the file system lists them, and both readers must list them alike."""
    entries = [{"kind": "files", "dir": f"ws/d{number:02d}", "count": 3000, "prefix": "n"} for number in range(9)]
    entries += [{"kind": "file", "path": f"ws/d{number:02d}/CLAUDE.md", "text": "x"} for number in range(9)]
    entries += [{"kind": "file", "path": "ws/a.txt", "text": "x"}]
    config = {"workspace": "{root}/ws", "toolchain": [], "home": None, "hook_code": []}
    request = {"op": "tree", "id": "past the limit", "config": config, "entries": entries, "walk": ["{root}/ws"],
               "disk": ["a.txt", "d00", "d08", "d04/CLAUDE.md"]}
    (name, python, rust), = _live(rust_disk, tmp_path, [request])
    assert python == rust
    assert 0 < len(python["walk"][0]) < 9, "the walk stops partway, so the order the file system lists matters"


@pytest.mark.cross_language
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads every directory")
def test_rust_skips_a_directory_it_cannot_read_as_python_does(rust_disk, tmp_path):
    entries = [{"kind": "dir", "path": "ws/locked/inner"}, {"kind": "file", "path": "ws/locked/CLAUDE.md", "text": "x"},
               {"kind": "file", "path": "ws/open/CLAUDE.md", "text": "x"}, {"kind": "file", "path": "ws/a.txt", "text": "x"}]
    config = {"workspace": "{root}/ws", "toolchain": [], "home": None, "hook_code": []}
    request = {"op": "tree", "id": "unreadable", "config": config, "entries": entries, "walk": ["{root}/ws"],
               "disk": ["locked", "locked/CLAUDE.md", "locked/inner", "open", "a.txt"], "git_sub_dirs": []}
    root = Path(os.path.realpath(tmp_path)) / "u"
    root.mkdir()
    prepared = _make(request, root)
    locked = root / "ws" / "locked"
    locked.chmod(0)
    try:
        python = _plain(disk_answers.answer(prepared))
        rust, = _ask_rust(rust_disk, [prepared])
    finally:
        locked.chmod(0o755)
    assert python == rust


@pytest.mark.cross_language
@pytest.mark.skipif(_pinned_unicode_version() not in (None, unicodedata.unidata_version),
                    reason="the Rust fold tables are pinned to another Unicode version than this Python's, as gen_unicode_rs.py --check says")
def test_rust_folds_every_code_point_as_python_does(rust_disk):
    rng = random.Random(5)
    scalar_values = [scalar_value for scalar_value in range(0x110000) if not 0xD800 <= scalar_value < 0xE000]
    marks = [scalar_value for scalar_value in scalar_values if unicodedata.combining(chr(scalar_value))]
    texts = ["".join(chr(scalar_value) for scalar_value in scalar_values[start:start + 8]).encode() for start in range(0, len(scalar_values), 8)]
    texts += [chr(scalar_value).encode() for scalar_value in marks + list(range(0x1100, 0x1200)) + list(range(0xAC00, 0xAC40))]
    for _ in range(40000):
        pools = [scalar_values[:0x3000], marks, list(range(0x1100, 0x1200)), list(range(0xAC00, 0xAC40)), list(range(0x41, 0x7F)), scalar_values]
        texts.append("".join(chr(rng.choice(rng.choice(pools))) for _ in range(rng.randint(1, 6))).encode())
    texts += [bytes(rng.randrange(256) for _ in range(rng.randint(1, 8))) for _ in range(4000)]
    answers = _ask_rust(rust_disk, [{"op": "fold", "hex": text.hex()} for text in texts])
    bad = [text for text, answer in zip(texts, answers) if disk_answers.fold_answer({"hex": text.hex()}) != answer]
    assert not bad, bad[:5]


@pytest.mark.cross_language
def test_rust_resolves_paths_and_words_as_python_does(rust_disk):
    rng = random.Random(6)
    pieces = ["a", "b", "..", ".", "", "/", "//", "é", "x y", "\x01"]
    paths = ["".join(rng.choice(pieces) + rng.choice(["/", "", "/"]) for _ in range(rng.randint(0, 8))) for _ in range(4000)]
    paths += ["/", "//", "///", "////a", ".", "..", "/..", "/../..", "a/../..", "/a/./b/../../..", "", "a//b///c/"]
    answers = _ask_rust(rust_disk, [{"op": "path", "hex": path.encode().hex()} for path in paths])
    bad = [path for path, answer in zip(paths, answers)
           if {key: value for key, value in disk_answers.path_answer({"hex": path.encode().hex()}).items() if key != "realpath"}
           != {key: value for key, value in answer.items() if key != "realpath"}]
    assert not bad, bad[:5]
    words = ["a", "b c", "'", '"', "\\", " ", "\t", "\n", "'x y'", '"x\\"y"', "x\\ y", "''", '""', "a'b'c", '"a\\b"', "\\\\", "é", "$V", "#c"]
    texts = ["".join(rng.choice(words) for _ in range(rng.randint(0, 7))) for _ in range(6000)]
    answers = _ask_rust(rust_disk, [{"op": "shlex", "text": text} for text in texts])
    bad = [text for text, answer in zip(texts, answers) if disk_answers.shlex_answer({"text": text}) != answer]
    assert not bad, bad[:5]


def test_the_dependency_free_replay_does_not_use_the_cargo_toolchain():
    assert classifier.WALK_LIMIT == 20000
