# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Every cause written as a literal in Python or Rust source is on a list that says why it stays.

The registry (prismpath/kernel/causes.py) is the one place a cause name and number are defined, and the generator
copies it into Rust, Lean and C. A cause spelled again as a string in a refusal site is the same fact written a second
time, in the same language or across two, and nothing but a corpus case notices a misspelling. This scan finds each
such literal outside the registry and its generated outputs. The allow list names every one that exists today and the
reason it stays. A literal that is not on the list fails, and so does a list line whose literal is gone, so the list
only shrinks as sites move to the generated constants.

Three things count as a cause literal. A string that is exactly a registered name. A string shaped like a cause, a
registered prefix, a colon and a kebab case word, that is not registered, which is a reason a reader would take for a
cause. A nonzero integer written beside a key named cause or cause_code. Zero is the clean outcome and is not a cause.
Test code is not scanned, since a test states the expected cause on purpose."""
import os
import re
from pathlib import Path

from prismpath.kernel import causes
from prismpath.tests._repo import repo_file

# The scan walks the Python, Rust, Go and C sources of a repo checkout. An installed wheel carries none of the others
# and no allow list, so the whole module skips there.
REPO = repo_file("pyproject.toml").parent
ALLOW_LIST = Path(__file__).resolve().parent / "cause_literal_allow_list.txt"

# The registry, its generator and the generated Rust copy. They are the definition, so they spell every cause.
DEFINITION_FILES = {
    "prismpath/kernel/causes.py",
    "prismpath/portable/gen_causes_rs.py",
    "prismpath-rs/src/causes.rs",
}
SKIPPED_DIRECTORIES = {".git", "target", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"}
SOURCE_SUFFIXES = (".py", ".rs")

REGISTERED_NAMES = {row[1] for row in causes.REGISTRY}
REGISTERED_PREFIXES = sorted({name.split(":")[0] for name in REGISTERED_NAMES if ":" in name})
CAUSE_SHAPE = re.compile(r"^(?:%s):[a-z0-9][a-z0-9-]*$" % "|".join(re.escape(prefix) for prefix in REGISTERED_PREFIXES))
DOUBLE_QUOTED = re.compile(r'"([^"\\\n]{1,80})"')
SINGLE_QUOTED = re.compile(r"'([^'\\\n]{1,80})'")
NUMBERED_CAUSE = re.compile(r"""\bcause(?:_code)?\b["']?\s*[:=]\s*([1-9][0-9]*)\b""", re.IGNORECASE)

KIND_NAME = "name"
KIND_CODE = "code"


def _is_test_code(relative_path):
    parts = relative_path.split("/")
    return "tests" in parts[:-1] or parts[-1].startswith("test_") or parts[-1] == "conftest.py"


def _source_files():
    for directory, subdirectories, filenames in os.walk(REPO):
        subdirectories[:] = sorted(name for name in subdirectories if name not in SKIPPED_DIRECTORIES)
        for filename in sorted(filenames):
            if not filename.endswith(SOURCE_SUFFIXES):
                continue
            relative_path = Path(directory, filename).relative_to(REPO).as_posix()
            if relative_path in DEFINITION_FILES or _is_test_code(relative_path):
                continue
            yield relative_path


def _literals_in(text, quoted_patterns):
    for pattern in quoted_patterns:
        for match in pattern.finditer(text):
            literal = match.group(1)
            if literal in REGISTERED_NAMES or CAUSE_SHAPE.match(literal):
                yield (KIND_NAME, literal)
    for match in NUMBERED_CAUSE.finditer(text):
        yield (KIND_CODE, match.group(1))


def found_literals():
    """{(path, kind, literal)} for every cause literal in production source outside the definition files."""
    found = set()
    for relative_path in _source_files():
        text = (REPO / relative_path).read_text(encoding="utf-8", errors="ignore")
        patterns = (DOUBLE_QUOTED, SINGLE_QUOTED) if relative_path.endswith(".py") else (DOUBLE_QUOTED,)
        for kind, literal in _literals_in(text, patterns):
            found.add((relative_path, kind, literal))
    return found


def read_allow_list(path=ALLOW_LIST):
    """([(path, kind, literal, reason)], [problem]) from lines of `path | kind | literal | reason`."""
    entries, problems = [], []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = [field.strip() for field in line.split("|", 3)]
        if len(fields) != 4 or not all(fields):
            problems.append(f"line {number} needs `path | kind | literal | reason`, all four filled in")
        elif fields[1] not in (KIND_NAME, KIND_CODE):
            problems.append(f"line {number} has kind {fields[1]!r}, which is neither {KIND_NAME!r} nor {KIND_CODE!r}")
        else:
            entries.append(tuple(fields))
    return entries, problems


def test_every_allow_list_line_is_well_formed_and_gives_a_reason():
    entries, problems = read_allow_list()
    keys = [entry[:3] for entry in entries]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    assert problems == [] and duplicates == [], (problems, duplicates)


def test_no_new_cause_literal_appears_outside_the_registry():
    entries, _problems = read_allow_list()
    allowed = {entry[:3] for entry in entries}
    unlisted = sorted(found_literals() - allowed)
    assert unlisted == [], (
        "a cause is written as a literal outside the registry. Use the registered constant (causes.NAMES, or the "
        "generated causes:: constant in Rust), or register the cause in prismpath/kernel/causes.py. If the literal "
        "must stay, add `path | kind | literal | reason` to prismpath/tests/cause_literal_allow_list.txt. "
        f"Unlisted: {unlisted}")


def _lines_this_tree_can_check(entries):
    """The allow list lines whose file this tree holds. The product export ships fewer files than the research
    repository, so a line for a file it does not carry is not stale there. In the research repository a missing
    file is a stale line, since only the export script is there to tell the two trees apart."""
    if (REPO / "tools" / "export_clean.py").exists():
        return {entry[:3] for entry in entries}
    return {entry[:3] for entry in entries if (REPO / entry[0]).exists()}


def stale_lines(entries, found):
    """The allow list keys with no literal behind them."""
    return sorted(_lines_this_tree_can_check(entries) - found)


def test_no_allow_list_line_outlives_its_literal():
    entries, _problems = read_allow_list()
    stale = stale_lines(entries, found_literals())
    assert stale == [], f"these allow list lines no longer match a literal, so delete them: {stale}"


def test_the_scan_finds_a_cause_shaped_name_and_a_nonzero_code_and_skips_test_files():
    source = 'REASON = "image:digest-mismatch"\nRIGHT = "route:stuck"\nPLAIN = "not a cause"\nCLEAN = {"cause": 0}\nBAD = {"cause": 87}\n'
    assert sorted(_literals_in(source, (DOUBLE_QUOTED,))) == [
        (KIND_CODE, "87"), (KIND_NAME, "image:digest-mismatch"), (KIND_NAME, "route:stuck")]
    assert _is_test_code("prismpath/tests/test_x.py") and _is_test_code("prismpath-rs/tests/fixtures/x.rs")
    assert not _is_test_code("prismpath/agent/commands.py")


def test_a_line_with_no_literal_behind_it_is_stale():
    entries = [("prismpath/canon.py", KIND_NAME, "dist:gone", "a reason")]
    assert stale_lines(entries, set()) == [("prismpath/canon.py", KIND_NAME, "dist:gone")]
    assert stale_lines(entries, {("prismpath/canon.py", KIND_NAME, "dist:gone")}) == []


def test_the_scan_reads_the_files_it_means_to():
    scanned = set(_source_files())
    assert "prismpath/distribution/pep.py" in scanned and "prismpath-hotswap-rs/src/dist/mod.rs" in scanned
    assert not scanned & DEFINITION_FILES
