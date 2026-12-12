# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Python half of the proof that the Rust Context Cloud adapter reads as the Python adapter does.

The Rust test (prismpath-hotswap-rs/tests/test_contextcloud_adapter_cross_language.rs) asks this module for a world, a
small project, an index of it in the shape Context Cloud writes and the stand in `contextcloud` program of
test_zones.py. It runs the Rust adapter over the world, then asks this module to run the Python adapter over the same
world and compares every answer. A world is described by JSON, so the Rust side builds its adapter from the same
document, home and options the Python side did.

    python -m prismpath.tests.cc_adapter_probe            reads one JSON command on standard input
      {"op": "worlds"}                                    the names of the worlds
      {"op": "build", "world": name, "root": directory}   makes the world and describes it
      {"op": "python", "description": {...}}              the Python adapter's answers over a described world
      {"op": "python_ask_cached", "description": {...}}   `_ask` over the world's questions with the cache left as it is
      {"op": "reasons"}                                   the closed list of reasons, as Python has it
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from prismpath.agent import zones
from prismpath.information import contextcloud
from prismpath.ports.information import Change
from prismpath.reading import classifier
from prismpath.tests.test_zones import FAKE

IMAGE = b'{"a": "policy the adapter never reads"}'
PROTECTED = ("pkg.secure.check",)
ABSENT = "@absent"           # an edit that is not bound for the path at all


# ------------------------------------------------------------------------------------------------ the world
def _sha(text: bytes) -> str:
    return hashlib.sha256(text).hexdigest()


class Builder:
    """A project and an index, built the way test_zones.World builds them, with the options a world varies."""

    def __init__(self, root: Path, page_size: int = 4096, user_version: int = 9, wal: bool = False):
        self.root = root
        self.project = root / "proj"
        (self.project / "pkg").mkdir(parents=True)
        self.index = root / "index.sqlite"
        self.home = root / "home"
        self.home.mkdir(mode=0o700)
        self.package = root / "ccpackage"
        self.package.mkdir()
        self.answers = root / "answers.json"
        self.log = root / "calls.log"
        self.answers.write_text("{}")
        self.exe = root / "contextcloud"
        self.exe.write_text(FAKE.format(python=sys.executable, answers=str(self.answers), log=str(self.log), index_src=""))
        self.exe.chmod(self.exe.stat().st_mode | stat.S_IXUSR)
        self.db = sqlite3.connect(self.index)
        if page_size != 4096:
            self.db.execute(f"PRAGMA page_size={page_size}")
        if wal:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA wal_autocheckpoint=0")
        self.db.execute("CREATE TABLE files (file TEXT NOT NULL, tier TEXT NOT NULL, module TEXT NOT NULL, sha256 TEXT NOT NULL,"
                        " revision INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (file, tier)) -- the files\n")
        self.db.execute("CREATE TABLE symbols (file TEXT NOT NULL, tier TEXT NOT NULL, symbol TEXT NOT NULL, symbol_kind TEXT NOT NULL,"
                        " line INTEGER)")
        self.db.execute("CREATE TABLE edges (file TEXT, tier TEXT, kind TEXT, subject TEXT, name TEXT, target TEXT)")
        if user_version:
            self.db.execute(f"PRAGMA user_version={user_version}")

    def add(self, rel: str, text: bytes, functions: List[str], module: Optional[str] = None, index_text: Optional[bytes] = None,
            tier: str = "saved", kind: str = "function", on_disk: bool = True) -> None:
        if on_disk:
            path = self.project / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text)
        module = module or rel[:-3].replace("/", ".")
        self.db.execute("INSERT INTO files (file, tier, module, sha256) VALUES (?, ?, ?, ?)",
                        (rel, tier, module, _sha(text if index_text is None else index_text)))
        for name in functions:
            self.db.execute("INSERT INTO symbols VALUES (?, ?, ?, ?, 1)", (rel, tier, f"{module}.{name}", kind))
        self.db.commit()

    def program(self) -> Dict[str, str]:
        return {"path": os.path.realpath(self.exe), "package": str(self.package)}


def _baseline(builder: Builder) -> None:
    builder.add("pkg/__init__.py", b"", [])
    builder.add("pkg/secure.py", b"def check(): pass\ndef other(): pass\n", ["check", "other"])
    builder.add("pkg/mod.py", b"def f(): pass\n", ["f"])
    builder.add("pkg/a.py", b"def f(): pass\ndef g(): pass\n", ["f", "g"])
    builder.add("pkg/stale.py", b"def f(): pass\n", ["f"], index_text=b"an older version\n")
    builder.add("pkg/method.py", b"class K:\n    def m(self): pass\n", ["K.m"], kind="method")
    builder.add("pkg/latin.py", b"# -*- coding: latin-1 -*-\ndef f(): pass\n", ["f"])
    builder.add("pkg/bom.py", b"\xef\xbb\xbfdef f(): pass\n", ["f"])
    builder.add("pkg/cookie8.py", b"# coding: utf8\ndef f(): pass\n", ["f"])
    builder.add("pkg/working.py", b"def w(): pass\n", ["w"], tier="working")
    builder.add("sub/deep/x.py", b"def x(): pass\n", ["x"])
    (builder.project / "pkg" / "unindexed.py").write_text("def h(): pass\n")
    (builder.project / "pkg" / "late.py").write_text("def check(): pass\n")        # could define a protected name
    (builder.project / "README.md").write_text("x")
    os.symlink(builder.exe, builder.project / "pkg" / "link.py")                    # a link out of the project
    (builder.project / ".hidden").mkdir()
    (builder.project / ".hidden" / "skipped.py").write_text("def check(): pass\n")  # hidden: never walked
    (builder.project / "venv").mkdir()
    (builder.project / "venv" / "skipped.py").write_text("def check(): pass\n")      # a dependency tree: never walked


def _queries(extra: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    changed = "def f(): return 1\n"
    out: List[Dict[str, Any]] = []
    for raw in ("pkg/secure.py", "pkg/mod.py", "pkg/a.py", "pkg/stale.py", "pkg/unindexed.py", "pkg/method.py"):
        out.append({"raw": raw, "edit": ABSENT})
        out.append({"raw": raw, "edit": None})
        out.append({"raw": raw, "edit": "@same"})
        out.append({"raw": raw, "edit": changed, "differs": True})
    for raw in ("README.md", "pkg/missing.py", "../outside.py", "/etc/passwd", "pkg/link.py", "pkg", ".", "", "pkg/work\0ing.py",
                "pkg/working.py", "/workspace/pkg/mod.py", "@WS@/pkg/mod.py", "pkg//mod.py", "pkg/./mod.py", "sub/deep/x.py"):
        out.append({"raw": raw, "edit": "@same"})
        out.append({"raw": raw, "edit": ABSENT})
    out += [{"raw": "pkg/latin.py", "edit": "@same"}, {"raw": "pkg/bom.py", "edit": "@same"}, {"raw": "pkg/cookie8.py", "edit": "@same"},
            {"raw": "pkg/latin.py", "edit": "# -*- coding: latin-1 -*-\ndef f(): pass\n"},
            {"raw": "pkg/cookie8.py", "edit": "# coding: utf-8\ndef f(): pass\n"},
            {"raw": "pkg/cookie8.py", "edit": "def f(): pass\n"},
            {"raw": "pkg/mod.py", "edit": "# coding: nosuchcodec\ndef f(): pass\n"},
            {"raw": "pkg/mod.py", "edit": "# coding: ascii\ndef f(): pass\n"},
            {"raw": "pkg/mod.py", "edit": "def f(): pass\r\n"},
            {"raw": "pkg/mod.py", "edit": "\ufeffdef f(): pass\n"}]
    return out + (extra or [])


def _resolved(query: Dict[str, Any], project: Path) -> Dict[str, Any]:
    """A query with its workspace token filled and an `@same` edit replaced by the text the file has now (`x` when it has none)."""
    raw = query["raw"].replace("@WS@", str(project))
    edit = query["edit"]
    if edit == "@same":
        try:
            edit = (project / raw).read_text(encoding="utf-8")
        except (OSError, ValueError):
            edit = "x"
    return {**query, "raw": raw, "edit": edit}


def _finish(builder: Builder, name: str, *, protected=PROTECTED, queries=None, doc_extra=None, host_write=False, unconfined=False,
            required="likely", agreement=1, answers=None, asks=None, ask_budget=20.0, budget=2.0, program="recorded",
            index_path=None, project_doc=None) -> Dict[str, Any]:
    try:
        builder.db.commit()
    except sqlite3.ProgrammingError:     # a world that closed the index to replace it
        pass
    if answers is not None:
        builder.answers.write_text(json.dumps(answers))
    recorded = builder.program() if program == "recorded" else {"path": "/nowhere/contextcloud", "package": str(builder.package)} \
        if program == "other" else {"path": os.path.realpath(builder.exe), "package": str(builder.project / "pkg")} \
        if program == "package_in_project" else None
    index = Path(index_path) if index_path else builder.index
    document = zones.zone_document(protected, builder.project, index, IMAGE, program=recorded)
    document.update(doc_extra or {})
    if recorded is None:
        document.pop("program", None)
    return {"world": name, "document": document, "home": str(builder.home), "executable": str(builder.exe),
            "workspace": str(project_doc or builder.project), "host_write": host_write, "unconfined": unconfined,
            "required_certainty": required, "engine_agreement": agreement, "budget": budget,
            "queries": [_resolved(q, builder.project) for q in (queries if queries is not None else _queries())],
            "asks": asks or [], "ask_budget": ask_budget, "log": str(builder.log), "answers": str(builder.answers)}


# Every world is a function of a directory.
def world_baseline(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "baseline", answers={"pkg.mod.f": "certain"})


def world_module_protected(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "module_protected", protected=("pkg.secure", "pkg.a.g", "pkg.latin"), answers={})


def world_index_in_project(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    builder.db.close()
    inside = builder.project / ".contextcloud"
    inside.mkdir()
    shutil.move(str(builder.index), str(inside / "index.sqlite"))
    builder.db = sqlite3.connect(inside / "index.sqlite")
    return _finish(builder, "index_in_project", index_path=inside / "index.sqlite", answers={})


def world_index_deep(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    builder.db.close()
    deep = builder.project / "a" / "b"
    deep.mkdir(parents=True)
    shutil.move(str(builder.index), str(deep / "index.sqlite"))
    builder.db = sqlite3.connect(deep / "index.sqlite")
    return _finish(builder, "index_deep", index_path=deep / "index.sqlite", answers={})


def world_unconfined(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "unconfined", unconfined=True, answers={})


def world_host_write(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "host_write", host_write=True, answers={})


def world_other_program(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "other_program", program="other", answers={}, queries=_queries()[:6])


def world_no_program_record(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "no_program_record", program=None, answers={}, queries=_queries()[:6])


def world_package_in_project(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "package_in_project", program="package_in_project", answers={}, queries=_queries()[:6])


def world_index_link(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    builder.db.close()
    real = root / "real"
    real.mkdir()
    shutil.move(str(builder.index), str(real / "index.sqlite"))
    link = root / "linked"
    os.symlink(real, link)
    builder.db = sqlite3.connect(real / "index.sqlite")
    return _finish(builder, "index_link", index_path=link / "index.sqlite", answers={}, queries=_queries()[:6])


def world_index_hard_link(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    os.link(builder.index, root / "second-name")
    return _finish(builder, "index_hard_link", answers={}, queries=_queries()[:6])


def world_requirement_certain(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "requirement_certain", required="certain", answers={}, queries=_queries()[:12])


def world_requirement_two_engines(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "requirement_two_engines", agreement=2, answers={}, queries=_queries()[:12])


def world_requirement_bad(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "requirement_bad", required="strict", answers={}, queries=_queries()[:6])


def world_requirement_bad_agreement(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "requirement_bad_agreement", agreement=65, answers={}, queries=_queries()[:6])


def world_contract(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    contract = {"format": 1, "statements": [{"statement": "test_roots", "globs": ["tests/*"]}, {"statement": "no_rebinding"}]}
    return _finish(builder, "contract", doc_extra={"contracts": contract}, answers={}, queries=_queries()[:12])


def world_not_a_database(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    builder.db.close()
    builder.index.write_text("index")
    return _finish(builder, "not_a_database", answers={}, queries=_queries()[:8])


def world_empty_index(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    builder.db.close()
    builder.index.write_bytes(b"")
    return _finish(builder, "empty_index", answers={}, queries=_queries()[:8])


def world_stamped_other_version(root: Path) -> Dict[str, Any]:
    builder = Builder(root, user_version=7)
    _baseline(builder)
    return _finish(builder, "stamped_other_version", answers={}, queries=_queries()[:8])


def world_unstamped(root: Path) -> Dict[str, Any]:
    builder = Builder(root, user_version=0)
    _baseline(builder)
    return _finish(builder, "unstamped", answers={}, queries=_queries()[:12])


def world_missing_column(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    builder.db.execute("DROP TABLE edges")
    builder.db.execute("CREATE TABLE edges (kind TEXT, subject TEXT, name TEXT, tier TEXT)")
    return _finish(builder, "missing_column", answers={}, queries=_queries()[:8])


def world_missing_table(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    builder.db.execute("DROP TABLE symbols")
    return _finish(builder, "missing_table", answers={}, queries=_queries()[:8])


def world_large_index(root: Path) -> Dict[str, Any]:
    """Small pages and many long rows, so the tables are several levels deep and a row spills into overflow pages."""
    builder = Builder(root, page_size=512)
    _baseline(builder)
    for number in range(3000):
        builder.db.execute("INSERT INTO symbols VALUES (?, 'saved', ?, 'function', 1)", ("pkg/mod.py", f"pkg.mod.filler_{number}_{'x' * 3}"))
    for number in range(400):
        builder.db.execute("INSERT INTO files (file, tier, module, sha256) VALUES (?, 'saved', ?, ?)",
                           (f"gen/file_{number}.py", f"gen.file_{number}", _sha(b"x")))
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/mod.py', 'saved', ?, 'function', 1)", ("pkg.mod." + "long_" * 400,))
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/mod.py', 'saved', ?, 'function', 1)", ("pkg.secure.check",))
    return _finish(builder, "large_index", answers={}, queries=_queries()[:24])


def world_wal_index(root: Path) -> Dict[str, Any]:
    """Rows only the log holds: committed after the last checkpoint, with a torn frame after them."""
    builder = Builder(root, wal=True)
    _baseline(builder)
    builder.db.execute("INSERT INTO files (file, tier, module, sha256) VALUES ('pkg/logged.py', 'saved', 'pkg.logged', ?)", (_sha(b"def z(): pass\n"),))
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/logged.py', 'saved', 'pkg.logged.z', 'function', 1)")
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/mod.py', 'saved', 'pkg.secure.check', 'function', 1)")
    (builder.project / "pkg" / "logged.py").write_text("def z(): pass\n")
    builder.db.commit()
    copy = root / "copy"
    copy.mkdir()
    shutil.copy(builder.index, copy / "index.sqlite")
    shutil.copy(str(builder.index) + "-wal", str(copy / "index.sqlite") + "-wal")
    builder.db.close()
    builder.index.unlink()
    for suffix in ("-wal", "-shm"):
        if os.path.exists(str(builder.index) + suffix):
            os.unlink(str(builder.index) + suffix)
    shutil.move(str(copy / "index.sqlite"), str(builder.index))
    shutil.move(str(copy / "index.sqlite") + "-wal", str(builder.index) + "-wal")
    with open(str(builder.index) + "-wal", "ab") as handle:
        handle.write(b"\x00" * 100)                      # a frame that never finished
    builder.db = sqlite3.connect(builder.index)
    queries = [{"raw": "pkg/logged.py", "edit": "@same"}, {"raw": "pkg/mod.py", "edit": "@same"}, {"raw": "pkg/secure.py", "edit": ABSENT}]
    return _finish(builder, "wal_index", answers={}, queries=queries)


ASKS = [["pkg.mod.f", "forward"], ["pkg.mod.f", "reverse"], ["pkg.mod.f", "added"], ["pkg.a.f", "forward"], ["pkg.a.g", "forward"],
        ["pkg.a.g", "reverse"], ["pkg.one", "forward"], ["pkg.two", "forward"], ["pkg.three", "reverse"], ["pkg.err", "forward"],
        ["pkg.four", "forward"], ["pkg.five", "reverse"], ["pkg.six", "forward"], ["pkg.seven", "forward"], ["pkg.eight", "reverse"],
        ["pkg.nine", "forward"], ["pkg.ten", "added"], ["pkg.eleven", "forward"], ["pkg.twelve", "forward"]]


def _engine(verdict: str, engine: str = "scip") -> Dict[str, Any]:
    edge = {"caller": "pkg.a", "call": "b()", "file": "pkg/a.py", "line": 3, "col": 4, "target": "pkg.b"}
    return {"engine": engine, "verdict": verdict, "edges": [edge] if verdict == "disagree" else []}


ANSWERS = {
    "pkg.mod.f": "no", "<-pkg.mod.f": "likely", "<+pkg.mod.f": {"payload": {"certainty": "unknown", "added": True, "reason": "dynamic_code"}},
    "pkg.a.f": "certain", "pkg.a.g": {"payload": {"certainty": "likely", "engines": [_engine("agree"), _engine("disagree", "other"), _engine("no_answer", "third")],
                                              "unknown_calls_in_reach": 2, "reason": "special_method"}},
    "<-pkg.a.g": {"payload": {"certainty": "certain", "engines_agree": 3, "engines_disagree": 1, "unknown_named": 4, "value_calls_in_reach": 1,
                              "unknown_call_names": ["a", "b"], "files": [{"file": "pkg/a.py", "sha256": "ab"}]}},
    "pkg.one": "unknown", "pkg.two": "error", "<-pkg.three": {"payload": {"certainty": "maybe"}},
    "pkg.four": {"payload": {"certainty": "no", "widening_rules": 7}},
    "<-pkg.five": {"payload": {"certainty": "no", "unknown_named": 0, "unknown_unnamed": 1, "value_calls_in_reach": 0, "unknown_call_names": []}},
    "pkg.six": {"payload": {"certainty": "likely", "engines": "none"}},
    "pkg.seven": {"payload": {"certainty": "no", "unknown_calls_in_reach": 3}},
    "<-pkg.eight": {"payload": {"certainty": "likely", "direction": "forward"}},
    "<+pkg.ten": {"payload": {"certainty": "likely", "added": False}},
    "pkg.nine": {"payload": {"certainty": "certain", "engines_agree": 64}},
    "pkg.eleven": {"payload": {"certainty": "certain", "unknown_calls_in_reach": -1}},
    "pkg.twelve": {"payload": {"certainty": "no", "disagreements_absorbed": True, "engines_disagree": 2,
                               "engines": [_engine("disagree", "other")]}},
}


def world_ask_confined(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "ask_confined", answers=ANSWERS, asks=ASKS, queries=[])


def world_ask_unconfined(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "ask_unconfined", unconfined=True, answers=ANSWERS, asks=ASKS, queries=[])


def world_ask_slow(root: Path) -> Dict[str, Any]:
    builder = Builder(root)
    _baseline(builder)
    return _finish(builder, "ask_slow", answers={"pkg.mod.f": "slow", "pkg.a.f": "certain"}, asks=[["pkg.mod.f", "forward"], ["pkg.a.f", "forward"]],
                   ask_budget=0.5, queries=[])


def _edit_generator():
    """The corpus generator (prismpath/portable/gen_edit_reader_fixtures.py), whose hand written and generated edits the
    worlds below put to both adapters."""
    import importlib.util
    path = Path(__file__).resolve().parent.parent / "portable" / "gen_edit_reader_fixtures.py"
    spec = importlib.util.spec_from_file_location("gen_edit_reader_fixtures", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def world_edits(root: Path) -> Dict[str, Any]:
    """A project with classes, class variables, a decorated function, a generator and a hook, an index that names the edges
    between them, and the stand in program answering some functions at each certainty. Every edit of the edit reader's
    hand written corpus, and generated ones, is put to both adapters as a change to `pkg/lib.py`."""
    generator = _edit_generator()
    base = generator.BASE
    builder = Builder(root)
    _baseline(builder)
    builder.add("pkg/lib.py", base.encode(), ["helper", "uses_names", "Box.__init__", "Box.area", "Box.label", "Box.grow"], module="pkg.lib")
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/lib.py', 'saved', 'pkg.lib.Box', 'class', 1)")
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/lib.py', 'saved', 'pkg.lib.Box.kind', 'variable', 1)")
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/lib.py', 'saved', 'pkg.lib.COUNTER', 'variable', 1)")
    builder.add("tests/test_a.py", b"def test_one():\n    pass\n", ["test_one"], module="tests.test_a")
    builder.add("pkg/helper.py", b"class Thing:\n    pass\n\ndef util():\n    pass\n", ["util"], module="pkg.helper")
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/helper.py', 'saved', 'pkg.helper.Thing', 'class', 1)")
    hooks = b"class Hooks:\n    def __getattr__(self, name):\n        return name\n    def __eq__(self, other):\n        return True\n    def gen(self):\n        yield 1\n"
    builder.add("pkg/hooks.py", hooks, ["Hooks.__getattr__", "Hooks.__eq__", "Hooks.gen"], module="pkg.hooks")
    builder.db.execute("INSERT INTO symbols VALUES ('pkg/hooks.py', 'saved', 'pkg.hooks.Hooks', 'class', 1)")
    for kind, subject, name, target in (("decorated_by", "pkg.lib.Box.label", "property", "builtins.property"), ("inherits", "pkg.lib.Box", "Thing", "pkg.helper.Thing"),
                                        ("writes_attribute", "pkg.lib.Box.grow", "size", None), ("calls", "pkg.lib.helper", "len", "builtins.len")):
        builder.db.execute("INSERT INTO edges VALUES ('pkg/lib.py', 'saved', ?, ?, ?, ?)", (kind, subject, name, target))
    queries: List[Dict[str, Any]] = []
    for label, text, patch in generator.HAND:
        if text == base:
            queries.append({"raw": "pkg/lib.py", "edit": generator.apply_patch(base, patch), "label": label})
    edits = generator.Edits(base, generator.Rng(7))
    for _ in range(150):
        found = edits.make(0)
        if found:
            queries.append({"raw": "pkg/lib.py", "edit": generator.apply_patch(base, found[1]), "label": found[0]})
    answers = {"pkg.lib.helper": "likely", "<-pkg.lib.Box.area": "certain", "pkg.hooks.Hooks.__getattr__": "unknown", "<-pkg.lib.uses_names": "likely",
               "<+pkg.lib.helper_two": "likely", "pkg.lib.Box.grow": "error"}
    return _finish(builder, "edits", queries=queries, answers=answers, budget=10.0)


def world_edits_unanswered(root: Path) -> Dict[str, Any]:
    """The same project, every function answered `no`: the general reading, which is evidence and never allows an edit."""
    description = world_edits(root)
    builder_answers = Path(description["answers"])
    builder_answers.write_text("{}")
    return {**description, "world": "edits_unanswered"}


CONTRACT_CHECK = """
if sys.argv[1] == "contracts":
    import hashlib, sqlite3
    rows = sorted(sqlite3.connect(sys.argv[sys.argv.index("--index") + 1]).execute("SELECT file, sha256 FROM files WHERE tier = 'saved'"))
    digest = hashlib.sha256("".join(f + "\\t" + h + "\\n" for f, h in rows).encode()).hexdigest()
    spec = json.loads(sys.stdin.read())
    print(json.dumps({"binding": digest, "statements": [{"statement": s["statement"], "state": "holds"} for s in spec["statements"]]}))
    sys.exit(0)
"""
CONTRACT_USED = """
if "--contract" in sys.argv:
    handed = json.loads(sys.stdin.read())["statements"]
    payload["contracts"] = {"statements": [{"statement": s["statement"], "used": True} for s in handed]}
    if all(s["statement"] != "no_rebinding" for s in handed):      # a walk without that statement reaches more
        payload["certainty"] = "likely"
"""


def world_edits_contract(root: Path) -> Dict[str, Any]:
    """The edits again with a contract in the zone document, and a stand in program that says both statements hold and uses
    each it is handed, so each path reads `zone_contract`, the questions are handed the statements that hold, and the journal
    records what each statement did."""
    description = world_edits(root)
    program = Path(description["executable"])
    text = program.read_text()
    text = text.replace("name = sys.argv[2]\n", CONTRACT_CHECK + "name = sys.argv[2]\n", 1)
    text = text.replace("print(json.dumps(payload))", CONTRACT_USED + "print(json.dumps(payload))", 1)
    program.write_text(text)
    # a statement is bound only when every indexed file is on the disk as the index holds it, so the one stale file is made current
    index = sqlite3.connect(description["document"]["index"])
    stale = Path(description["workspace"]) / "pkg" / "stale.py"
    index.execute("UPDATE files SET sha256 = ? WHERE file = 'pkg/stale.py'", (_sha(stale.read_bytes()),))
    index.commit()
    index.close()
    document = dict(description["document"])
    document["contracts"] = {"format": 1, "statements": [{"statement": "test_roots", "globs": ["tests/**"]}, {"statement": "no_rebinding"}]}
    return {**description, "document": document, "world": "edits_contract"}


DEMO = Path(os.environ.get("PP_DEMO_HOME") or Path.home()) / "contextcloud-demo"      # the caller keeps HOME for a scratch folder
DEMO_PROGRAM = DEMO / "venv" / "bin" / "contextcloud"


def _demo_missing() -> str:
    """Why the PyJWT demo cannot be used here, or the empty text (the same test test_zones.py makes)."""
    import subprocess
    for needed in (DEMO_PROGRAM, DEMO / ".contextcloud" / "index.sqlite", DEMO / "protected.txt", DEMO / "pyjwt" / "jwt" / "utils.py"):
        if not needed.exists():
            return f"{needed} is not there"
    try:
        done = subprocess.run([str(DEMO_PROGRAM), "reaches", "--help"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "the demo's Context Cloud does not run"
    return "" if "--reverse" in done.stdout else "the demo's Context Cloud has no --reverse"


def world_demo(root: Path) -> Dict[str, Any]:
    """The real Context Cloud and the PyJWT demo index at ~/contextcloud-demo, as test_zones.py uses them. Skipped
    where the demo is not."""
    missing = _demo_missing()
    if missing:
        return {"skip": missing}
    home = root / "home"
    home.mkdir(mode=0o700)
    index = root / "index.sqlite"
    index.write_bytes((DEMO / ".contextcloud" / "index.sqlite").read_bytes())
    names = [line.strip() for line in (DEMO / "protected.txt").read_text().split("\n") if line.strip()]
    project = DEMO / "pyjwt"
    document = zones.zone_document(names, project, index, IMAGE, program=zones.find_program(str(DEMO_PROGRAM), home))
    utils = (project / "jwt" / "utils.py").read_text()
    jwt_text = (project / "jwt" / "api_jwt.py").read_text()
    queries = []
    for raw in ("jwt/algorithms.py", "jwt/api_jwt.py", "jwt/utils.py", "jwt/api_jws.py", "jwt/exceptions.py", "tests/test_utils.py", "README.rst", "jwt/missing.py"):
        text = (project / raw).read_text() if (project / raw).is_file() else "x"
        queries += [{"raw": raw, "edit": ABSENT}, {"raw": raw, "edit": text}, {"raw": raw, "edit": text + "\n# edited\n"}]
    queries += [{"raw": "jwt/utils.py", "edit": utils.replace('if marker_type == b"BEGIN":', 'if marker_type == b"BEGIN" :', 1)},
                {"raw": "jwt/utils.py", "edit": utils.replace('if marker_type == b"BEGIN":', 'if marker_type == b"END":', 1)},
                {"raw": "jwt/api_jwt.py", "edit": jwt_text.replace("def decode(", "def decode(  ", 1)}]
    generator = _edit_generator()
    for raw, seed in (("jwt/utils.py", 11), ("jwt/api_jwt.py", 12), ("jwt/exceptions.py", 13), ("jwt/api_jwk.py", 14)):
        text = (project / raw).read_text()
        edits = generator.Edits(text, generator.Rng(seed))
        for _ in range(12):
            found = edits.make(0)
            if found:
                queries.append({"raw": raw, "edit": generator.apply_patch(text, found[1]), "label": found[0]})
    asks = [["jwt.utils.is_pem_format", "forward"], ["jwt.utils.is_pem_format", "reverse"], ["jwt.api_jwt.PyJWT.decode", "forward"],
            ["jwt.api_jwt.PyJWT.decode", "reverse"], ["jwt.algorithms.HMACAlgorithm.verify", "reverse"], ["jwt.utils.no_such_function", "forward"],
            ["jwt.utils.is_pem_format", "added"]]
    return {"world": "demo", "document": document, "home": str(home), "executable": str(DEMO_PROGRAM), "workspace": str(project),
            "host_write": False, "unconfined": False, "required_certainty": "likely", "engine_agreement": 1, "budget": 30.0,
            "queries": queries, "asks": asks, "ask_budget": 180.0, "log": "", "answers": ""}


WORLDS = {name[len("world_"):]: function for name, function in sorted(globals().items()) if name.startswith("world_")}


# ------------------------------------------------------------------------------------------------ the Python adapter
def _plain(value: Any) -> Any:
    """What JSON holds of an answer: tuples as lists, sets sorted."""
    if isinstance(value, (set, frozenset)):
        return sorted(_plain(item) for item in value)
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    return value


def _information_point(description: Dict[str, Any]) -> Any:
    unconfined = bool(description["unconfined"])
    return zones.ContextCloudZones(description["document"], Path(description["home"]), description["executable"],
                                   budget_s=float(description["budget"]), host_write=description["host_write"],
                                   unconfined=lambda: unconfined, required_certainty=description["required_certainty"],
                                   engine_agreement=description["engine_agreement"])


def query_record(information_point: Any, config: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    edit = query["edit"]
    information_point.bind_edits({} if edit == ABSENT else {query["raw"]: edit})
    evidence = information_point.facts(Change(query["raw"], config), information_point.budget_s)
    stats = evidence.stats
    reached = information_point.reach_names(query["raw"], config)
    record = {"readings": evidence.readings, "names": evidence.names,
              "unknown_because": stats.get("unknown_because", []),
              "trust_texts": {key: stats[key] for key in ("untrusted_index", "bad_requirement", "unknown_index_schema") if key in stats},
              "reach_names": [reached[0], sorted(reached[1])], "reach": information_point.reach(query["raw"], config),
              "contract_of": information_point.contract_of(query["raw"]), "unknown_log": information_point.unknown_log,
              "contract_log": information_point.contract_log, "questions": information_point.questions}
    information_point.release_edits()
    return _plain(record)


def python_answers(description: Dict[str, Any]) -> Dict[str, Any]:
    cache = Path(description["home"]) / contextcloud.CACHE_FILE
    cache.unlink(missing_ok=True)
    information_point = _information_point(description)
    config = classifier.Config.for_workspace(description["workspace"])
    out: Dict[str, Any] = {"why": information_point.why, "requirement_why": information_point.requirement_why, "control_paths": list(information_point.control_paths),
                           "queries": [query_record(information_point, config, query) for query in description["queries"]]}
    protected, why = information_point.protected_files()
    out["protected_files"] = [None if protected is None else sorted(protected), why]
    lagging, lag_why = information_point.lagging_files()
    out["lagging_files"] = [None if lagging is None else sorted(lagging), lag_why]
    if description["asks"]:
        out["ask"] = python_ask(description, information_point)
    return _plain(out)


def python_ask(description: Dict[str, Any], information_point: Any) -> Dict[str, Any]:
    """`_ask` over the world's questions, twice: what each answer is, what the cache holds, and whether the second
    round asked the program again."""
    log = Path(description["log"]) if description["log"] else None
    if log:
        log.unlink(missing_ok=True)
    cache = Path(description["home"]) / contextcloud.CACHE_FILE
    cache.unlink(missing_ok=True)
    queries = [(name, direction) for name, direction in description["asks"]]
    budget = float(description["ask_budget"])
    information_point.stats = {}
    started = time.monotonic()
    first = information_point._ask(queries, started, budget)
    first_stats = dict(information_point.stats)
    first_seconds = time.monotonic() - started
    calls_after_first = len(log.read_text().split()) if log and log.exists() else 0
    cache_after_first = json.loads(cache.read_text()) if cache.exists() else None
    information_point.stats = {}
    second = information_point._ask(queries, time.monotonic(), budget)
    calls_after_second = len(log.read_text().split()) if log and log.exists() else 0
    return {"first": _answers(first), "second": _answers(second), "first_cached": first_stats.get("cached"),
            "first_functions": first_stats.get("functions"), "first_timed_out": first_stats.get("timed_out", False),
            "second_cached": information_point.stats.get("cached"), "second_functions": information_point.stats.get("functions"),
            "calls_after_first": calls_after_first, "calls_after_second": calls_after_second, "cache": cache_after_first,
            "first_fast": first_seconds < 3.0}


def python_ask_cached(description: Dict[str, Any]) -> Dict[str, Any]:
    """`_ask` over the world's questions with the cache as it is: what the other adapter wrote is read, not cleared."""
    log = Path(description["log"]) if description["log"] else None
    if log:
        log.unlink(missing_ok=True)
    information_point = _information_point(description)
    information_point.stats = {}
    answers = information_point._ask([(name, direction) for name, direction in description["asks"]], time.monotonic(), float(description["ask_budget"]))
    return {"cached": information_point.stats.get("cached"), "calls": len(log.read_text().split()) if log and log.exists() else 0, "answers": _answers(answers)}


def _answers(answers: Dict[Any, Any]) -> Dict[str, Any]:
    return {f"{name}|{direction}": {"certainty": a.certainty, "agree": a.agree, "disagree": a.disagree, "disagreements": a.disagreements,
                                    "settled": a.settled, "unknown_calls": a.unknown_calls,
                                    "info": {**a.info, **({"files": [list(pair) for pair in a.info["files"]]} if "files" in a.info else {}),
                                             **({"unknown_call_names": list(a.info["unknown_call_names"])} if "unknown_call_names" in a.info else {}),
                                             **({"contracts_used": list(a.info["contracts_used"])} if "contracts_used" in a.info else {})}}
            for (name, direction), a in answers.items()}


# ------------------------------------------------------------------------------------------------ the command line
def main() -> int:
    command = json.loads(sys.stdin.read())
    op = command["op"]
    if op == "worlds":
        out: Any = sorted(WORLDS)
    elif op == "build":
        out = WORLDS[command["world"]](Path(command["root"]))
    elif op == "python":
        out = python_answers(command["description"])
    elif op == "reasons":
        out = list(contextcloud.UNKNOWN_REASONS)
    elif op == "python_ask_cached":
        out = python_ask_cached(command["description"])
    else:
        raise SystemExit(f"no such operation: {op}")
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
