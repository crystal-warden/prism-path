# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A journal line carries its format, and one reader reads every journal line.

Pinned here: a line written now names `prismpath.journal-line/1`; a run written before journal lines were versioned (no
`format` member) still verifies, seals and exports exactly as it did; a line that names any other format is refused as
unverifiable by the run store and by the Gemara exporter; and no module but the reader parses a journal line, which
the run store, the Gemara exporter and the agent's rule counts all do through `journal_reader`. Mission Control reads
a run only through its sealed evidence, and a test holds it to that."""
import ast
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import commands, policy as agent_policy, zones  # noqa: E402
from prismpath.reading import classifier  # noqa: E402
from prismpath.exports import gemara  # noqa: E402
from prismpath.information import fixed as fixed_points  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402
from prismpath.ledgers import core_evidence, journal_reader  # noqa: E402
from prismpath.ledgers.run_store import Extras, RunCorrupt, RunStore  # noqa: E402

PACKAGE = Path(__file__).resolve().parents[1]
IMAGE = (PACKAGE / "agent" / "policy" / "agent_default.core.json").read_bytes().rstrip(b"\n")
SEAL_TIME_US = 1765000000 * 1_000_000
EXPORT_TIME = "2026-12-06T12:00:00Z"


def _home(tmp_path, monkeypatch):
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(commands.sys, "platform", "linux")
    home = commands.config_dir()
    core_evidence.ensure_keys(home)
    return home


def _append(run, name):
    policy = agent_policy.Policy(IMAGE)
    config = classifier.Config.for_workspace(run.dir.parent, zones=fixed_points.NO_ZONES)
    raw = policy.reading_bytes(classifier.classify({"tool": "read_file", "args": {"path": str(run.dir.parent / name)}}, config))
    return run.append(raw, policy.decide(raw).verdict, extras=Extras())


def _lines(run):
    return (run.dir / "journal.jsonl").read_bytes().split(b"\n")[:-1]


def _rewrite(run, change):
    """Rewrite every journal line of an unsealed run through `change`, and drop the prefix record that vouched for the old bytes."""
    lines = [canon2.dumps(change(canon2.loads(line))) + b"\n" for line in _lines(run)]
    (run.dir / "journal.jsonl").write_bytes(b"".join(lines))
    (run.dir / "journal.prefix").unlink(missing_ok=True)


def _without_format(entry):
    return {key: value for key, value in entry.items() if key != "format"}


def _run(root, versioned, receipts=3):
    run = RunStore(root).open("s1", IMAGE)
    for number in range(receipts):
        _append(run, f"f{number}.txt")
    if not versioned:
        _rewrite(run, _without_format)
    return run


# ------------------------------------------------------------------------------------------------ the format
def test_a_journal_line_written_now_names_its_format(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    run = _run(tmp_path / "runs", versioned=True)
    formats = [canon2.loads(line)["format"] for line in _lines(run)]
    assert formats == ["prismpath.journal-line/1"] * 3 == [journal_reader.JOURNAL_LINE_FORMAT] * 3


def test_the_reader_reads_a_versioned_line_an_unversioned_line_and_refuses_any_other_format():
    versioned = canon2.dumps({"format": journal_reader.JOURNAL_LINE_FORMAT, "i": 0})
    unversioned = canon2.dumps({"i": 0})
    assert journal_reader.format_of(journal_reader.parse_line(versioned)) == "prismpath.journal-line/1"
    assert journal_reader.format_of(journal_reader.parse_line(unversioned)) is None
    for other in ("prismpath.journal-line/2", "prismpath.journal-line/0", "prismpath.journal-line/", "", 1, None, ["x"]):
        with pytest.raises(journal_reader.JournalLineUnreadable):
            journal_reader.parse_line(canon2.dumps({"format": other, "i": 0}))
    for not_an_object in (b"[]", b"3", b"not a line"):
        with pytest.raises(journal_reader.JournalLineUnreadable):
            journal_reader.parse_line(not_an_object)


# ------------------------------------------------------------------------------------------------ old and new runs
def _seal_and_check(run, home):
    summary = run.verify(home)
    assert summary["receipts"] == 3 and summary["disagree"] == 0 and summary["root_statement"] == "signed"
    manifest = json.loads((run.dir / "run.json").read_bytes())
    assert manifest["journal_sha256"] == core_evidence.sha256_hex((run.dir / "journal.jsonl").read_bytes())
    assert run.summary()["seal"] == "sealed" and run.verify(home)["marks"] == "covered"
    return gemara.verify_run(run.dir, home)


def test_a_run_written_before_journal_lines_were_versioned_verifies_and_seals_as_before(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs", versioned=False)
    assert all("format" not in canon2.loads(line) for line in _lines(run))
    assert _seal_and_check(run, home)["journal"] == 3
    assert all("format" not in canon2.loads(line) for line in _lines(run)), "verifying never adds a format to an old line"


def test_a_new_run_verifies_and_seals(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs", versioned=True)
    assert _seal_and_check(run, home)["journal"] == 3


def test_an_old_run_taking_a_new_receipt_keeps_verifying_with_both_kinds_of_line(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs", versioned=False)
    _append(run, "f3.txt")
    kinds = ["format" in canon2.loads(line) for line in _lines(run)]
    assert kinds == [False, False, False, True]
    summary = run.verify(home)
    assert summary["receipts"] == 4 and summary["disagree"] == 0
    assert gemara.verify_run(run.dir, home)["journal"] == 4


def test_an_old_run_and_a_new_run_of_the_same_decisions_export_the_same_evidence(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    bundles = []
    for versioned in (False, True):
        run = _run(tmp_path / ("new" if versioned else "old") / "runs", versioned=versioned)
        bundles.append(gemara.export_run(run.dir, unverified=True, fallback_timestamp=EXPORT_TIME))
    assert json.dumps(bundles[0], sort_keys=True) == json.dumps(bundles[1], sort_keys=True)
    assert bundles[0]["enforcement_log"]["actions"], "the export holds the run's decisions"


# ------------------------------------------------------------------------------------------------ an unknown format
@pytest.mark.parametrize("other", ["prismpath.journal-line/2", "something.else/1", 1, None])
def test_a_line_with_an_unknown_format_is_unverifiable(tmp_path, monkeypatch, other):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs", versioned=True)
    bad = _lines(run)
    bad[1] = canon2.dumps({**canon2.loads(bad[1]), "format": other})
    (run.dir / "journal.jsonl").write_bytes(b"".join(line + b"\n" for line in bad))
    (run.dir / "journal.prefix").unlink(missing_ok=True)
    with pytest.raises(RunCorrupt, match="journal line 1 is damaged"):
        run.summary()
    with pytest.raises(RunCorrupt):
        run.verify(home)
    with pytest.raises(gemara.GemaraExportError, match="not one this reader can verify"):
        gemara.export_run(run.dir, unverified=True, fallback_timestamp=EXPORT_TIME)


def test_a_sealed_run_whose_line_was_changed_to_another_format_does_not_verify(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs", versioned=True)
    run.verify(home)
    changed = _lines(run)
    changed[0] = canon2.dumps({**canon2.loads(changed[0]), "format": "prismpath.journal-line/2"})
    (run.dir / "journal.jsonl").write_bytes(b"".join(line + b"\n" for line in changed))
    (run.dir / "journal.prefix").unlink(missing_ok=True)
    with pytest.raises(gemara.UnverifiedEvidenceError):
        gemara.verify_run(run.dir, home)


def test_a_loose_receipt_document_naming_an_unknown_journal_line_format_is_refused(tmp_path):
    document = {"format": "prismpath.journal-line/2", "i": 0, "reading": "", "receipt": {}}
    path = tmp_path / "loose.jsonl"
    path.write_bytes(canon2.dumps(document) + b"\n")
    with pytest.raises(gemara.GemaraExportError, match="which this reader does not know"):
        gemara.load_receipt_jsonl(path)
    with pytest.raises(gemara.GemaraExportError, match="which this reader does not know"):
        gemara.record_from_dict(document)


# ------------------------------------------------------------------------------------------------ one reader
def test_the_run_store_the_exporter_and_the_rule_counts_parse_journal_lines_only_through_the_reader(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs", versioned=True)
    seen = []
    real = journal_reader.parse_line
    monkeypatch.setattr(journal_reader, "parse_line", lambda line: seen.append(line) or real(line))
    run.summary()
    assert len(seen) == 3, "the run store reads its lines through the reader"
    del seen[:]
    gemara.export_run(run.dir, unverified=True, fallback_timestamp=EXPORT_TIME)
    assert len(seen) == 3, "the exporter reads its lines through the reader"


def _modules_naming_the_journal_file():
    """The package's own sources outside tests that name the journal file, by path under the package."""
    found = set()
    for path in PACKAGE.rglob("*.py"):
        relative = path.relative_to(PACKAGE)
        if "tests" in relative.parts or "comparisons" in relative.parts or relative.parts[0] == "research":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names_file = isinstance(node, ast.Constant) and isinstance(node.value, str) and "journal.jsonl" in node.value
            if names_file and not _is_docstring_or_message(tree, node):
                found.add(str(relative))
    return found


def _is_docstring_or_message(tree, constant):
    """Whether the constant is prose (a docstring, a comment string or part of a message) and not a path to open."""
    for parent in ast.walk(tree):
        if isinstance(parent, ast.Expr) and parent.value is constant:
            return True
        if isinstance(parent, ast.JoinedStr) and constant in parent.values:
            return True
    return False


def test_no_module_but_the_known_readers_opens_the_journal_file():
    # distribution/export_parser.py only names the file in a help string and opens nothing, and exports/gemara_audit.py names it
    # in the description of the file the AuditLog cites by digest, which it hashes and never parses
    # portable/gen_run_store_fixtures.py, portable/gen_hook_io_fixtures.py, portable/gen_agent_proxies_fixtures.py and
    # portable/gateway_corpus_sessions.py write or copy a journal's raw bytes into a frozen corpus for the Rust port to
    # replay, and decide nothing on them
    allowed = {"ledgers/run_store.py", "exports/gemara_record_loading.py", "agent/rules.py", "distribution/export_parser.py",
               "exports/gemara_audit.py", "portable/gen_run_store_fixtures.py", "portable/gen_hook_io_fixtures.py",
               "portable/gen_agent_proxies_fixtures.py", "portable/gateway_corpus_sessions.py"}
    assert _modules_naming_the_journal_file() <= allowed, (
        "a module that opens journal.jsonl reads its lines through prismpath.ledgers.journal_reader")


def _calls_that_parse_a_bare_line(path, function):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == function:
            return [call for call in ast.walk(node) if isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute) and call.func.attr == "loads"
                    and isinstance(call.func.value, ast.Name) and call.func.value.id == "canon2"
                    and call.args and isinstance(call.args[0], ast.Name) and call.args[0].id == "line"]
    raise AssertionError(f"{function} not found in {path}")


def test_the_rule_counts_do_not_parse_a_journal_line_themselves():
    assert not _calls_that_parse_a_bare_line(PACKAGE / "agent" / "rules.py", "_read_runs")


def test_mission_control_reads_a_run_only_through_its_sealed_evidence_and_never_opens_a_journal():
    for path in (PACKAGE / "mission_control").rglob("*"):
        if path.suffix in (".py", ".html", ".js") and "tests" not in path.parts:
            text = path.read_text(encoding="utf-8")
            assert "journal.jsonl" not in text and "journal_line" not in text and "read_journal" not in text, path
