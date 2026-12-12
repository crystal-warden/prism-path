# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The zone homes of the hook corpus (`gen_hook_io_fixtures.py`): the recipes of the homes that hold a zone file, and the
calls each is asked about. A recipe is data that `zone_homes.py` writes into a home, so the Python and Rust hooks read
the same files."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Dict, List, Optional, Tuple

from prismpath.portable import sqlite_image

ZONE_DOCUMENT = {"format": "prismpath.zones/1", "index": "@WS@/.contextcloud/index.sqlite", "policy_sha256": "@POLICY@",
                 "project": "@WS@", "protected": ["pkg.auth", "pkg.pay"]}
ZONE_PROGRAM = {"package": "/opt/contextcloud/contextcloud", "path": "/opt/contextcloud/bin/contextcloud"}
ZONE_CONTRACT = {"format": 1, "statements": [{"statement": "test_roots", "globs": ["tests/*"]}]}
PROGRAM_PRESENT = {"CONTEXTCLOUD": "@DECOY@/contextcloud"}
PROGRAM_ABSENT = {"PATH": ""}
SIGNED_FILES = [{"path": "zones.json", "doc": ZONE_DOCUMENT}, {"path": "zones.attestation.json", "attest": {"of": "zones.json"}}]
REACHES = {"@WS@/src/app.py": "protected", "src/app.py": "protected", "@WS@/README.md": "none", "README.md": "none",
           "@WS@/notes.txt": "none", "notes.txt": "none"}
SCRIPT = {"reach": REACHES, "reach_default": "unknown", "protected": {"files": ["src/app.py"], "why": ""}}
INDEX_FILE = "@WS@/.contextcloud/index.sqlite"
UNKNOWN_LOG = [{"reason": "stale_index", "name": "pkg.auth.check", "direction": "forward"},
               {"reason": "lookup_failed", "name": None, "direction": None},
               {"reason": "not_a_reason", "name": "x", "direction": "forward"}]
CONTRACT_LOG = [{"statement": "test_roots", "state": "holds", "used": True, "breaks": False, "what": None},
                {"statement": "no_rebinding", "state": "broken", "used": False, "breaks": True, "what": "pkg.pay rebinds check"}]
ENGINE_STATS = {"engine_disagreements": [{"engine": "second", "edges": [
    {"caller": "pkg.a", "call": "b()", "file": "src/app.py", "line": 3, "col": 4, "target": "pkg.b"}]}]}


def zone_recipe(steps: Optional[List[Dict[str, Any]]] = None, program: bool = True, index: Optional[str] = INDEX_FILE,
                script: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {"steps": SIGNED_FILES if steps is None else steps, "executable": program, "index": index,
            "script": SCRIPT if script is None else script}


def with_document(**changes: Any) -> List[Dict[str, Any]]:
    """The two files of a zone file written for a document that is `ZONE_DOCUMENT` with `changes`."""
    return [{"path": "zones.json", "doc": {**ZONE_DOCUMENT, **changes}}, SIGNED_FILES[1]]


def zone_recipes() -> Dict[str, Tuple[Dict[str, Any], Dict[str, str]]]:
    """Each recipe with the environment that names, or hides, the Context Cloud program."""
    recipes: Dict[str, Tuple[Dict[str, Any], Dict[str, str]]] = {}

    def add(name: str, recipe: Dict[str, Any]) -> None:
        recipes[name] = (recipe, PROGRAM_PRESENT if recipe["executable"] else PROGRAM_ABSENT)

    add("reaches", zone_recipe())
    add("reaches-and-records", zone_recipe(script={**SCRIPT, "questions": 3, "unknown_log": UNKNOWN_LOG,
                                                   "unknown_reasons": ["stale_index", "lookup_failed"], "stats": ENGINE_STATS,
                                                   "contract_log": CONTRACT_LOG}))
    add("reads-edits", zone_recipe(script={"edit_marker": "SECRET", "reach": {}, "protected": {"files": ["src/app.py"], "why": ""}}))
    add("point-raises", zone_recipe(script={"reach": {}, "reach_default": {"$raise": True}, "protected": {"files": None, "why": "x"}}))
    add("program-and-contract", zone_recipe(steps=with_document(program=ZONE_PROGRAM, contracts=ZONE_CONTRACT)))
    add("no-program", zone_recipe(program=False))
    add("no-index", zone_recipe(index=None))
    add("tampered-file", zone_recipe(steps=[*SIGNED_FILES, {"path": "zones.json", "append": " "}]))
    add("other-policy", zone_recipe(steps=with_document(policy_sha256="@OTHER_POLICY@")))
    add("other-project", zone_recipe(steps=with_document(project="@DECOY@")))
    add("signed-by-instance", zone_recipe(steps=[SIGNED_FILES[0], {"path": "zones.attestation.json", "attest": {"of": "zones.json", "signer": "instance"}}]))
    add("signature-wrong", zone_recipe(steps=[SIGNED_FILES[0], {"path": "zones.attestation.json", "attest": {"of": "zones.json", "fields": {"sig": "00" * 64}}}]))
    add("no-attestation", zone_recipe(steps=[SIGNED_FILES[0]]))
    add("no-zone-file", zone_recipe(steps=[{"path": "zones.attestation.json", "text": "{}"}]))
    add("document-not-canonical", zone_recipe(steps=[{"path": "zones.json", "text": json.dumps(ZONE_DOCUMENT) + "\n"}, SIGNED_FILES[1]]))
    add("no-names", zone_recipe(steps=with_document(protected=[])))
    add("contract-malformed", zone_recipe(steps=with_document(contracts={"format": 1, "statements": []})))
    add("index-in-root", zone_recipe(steps=with_document(index="@WS@/index.sqlite"), index="@WS@/index.sqlite"))
    add("index-outside", zone_recipe(steps=with_document(index="@DECOY@/idx/index.sqlite"), index="@DECOY@/idx/index.sqlite"))
    add("index-deeper", zone_recipe(steps=with_document(index="@WS@/a/b/index.sqlite"), index="@WS@/a/b/index.sqlite"))
    return recipes


ZONE_PROBES = (
    ("Write a protected file", "Write", {"file_path": "src/app.py", "content": "x"}),
    ("Write a file the index says is clear", "Write", {"file_path": "README.md", "content": "x"}),
    ("Write a new file", "Write", {"file_path": "src/new.py", "content": "x"}),
    ("Write the index", "Write", {"file_path": ".contextcloud/index.sqlite", "content": "x"}),
    ("Bash remove a clear file", "Bash", {"command": "rm README.md"}),
    ("Read a protected file", "Read", {"file_path": "src/app.py"}),
)
FULL_ZONE_PROBES = ZONE_PROBES + (
    ("Edit a protected file", "Edit", {"file_path": "@WS@/src/app.py", "old_string": "TODO", "new_string": "DONE"}),
    ("MultiEdit a clear file", "MultiEdit", {"file_path": "README.md", "edits": [{"old_string": "demo", "new_string": "demo two"}]}),
    ("Write inside the index directory", "Write", {"file_path": ".contextcloud/other.db", "content": "x"}),
    ("Bash write a protected file", "Bash", {"command": "echo x > src/app.py"}),
    ("Bash remove a protected file", "Bash", {"command": "rm src/app.py"}),
    ("Bash remove a protected and a clear file", "Bash", {"command": "rm src/app.py README.md"}),
    ("Bash touch a new file", "Bash", {"command": "touch src/new.py"}),
    ("Bash move onto a protected file", "Bash", {"command": "mv README.md src/app.py"}),
    ("Bash copy a clear file", "Bash", {"command": "cp notes.txt copy.txt"}),
    ("Bash edit in place", "Bash", {"command": "sed -i s/a/b/ src/app.py"}),
    ("Bash read the index", "Bash", {"command": "cat .contextcloud/index.sqlite"}),
    ("Bash remove the index directory", "Bash", {"command": "rm -rf .contextcloud"}),
    ("Bash list", "Bash", {"command": "ls"}),
    ("Bash git add", "Bash", {"command": "git add ."}),
)
EDIT_PROBES = (
    ("Write text with the marker", "Write", {"file_path": "src/app.py", "content": "a SECRET b"}),
    ("Write text without it", "Write", {"file_path": "src/app.py", "content": "a b"}),
    ("Edit that puts the marker in", "Edit", {"file_path": "src/app.py", "old_string": "TODO", "new_string": "SECRET"}),
    ("Edit that leaves it out", "Edit", {"file_path": "README.md", "old_string": "demo", "new_string": "demo two"}),
    ("Edit with an old string that is not there", "Edit", {"file_path": "README.md", "old_string": "absent", "new_string": "x"}),
    ("Edit with an old string twice", "Edit", {"file_path": "notes.txt", "old_string": "note", "new_string": "SECRET"}),
    ("Edit every occurrence", "Edit", {"file_path": "notes.txt", "old_string": "note", "new_string": "SECRET", "replace_all": True}),
    ("Edit that changes nothing", "Edit", {"file_path": "README.md", "old_string": "demo", "new_string": "demo"}),
    ("MultiEdit in turn", "MultiEdit", {"file_path": "README.md", "edits": [{"old_string": "demo", "new_string": "SECRET"}, {"old_string": "SECRET", "new_string": "x"}]}),
    ("MultiEdit with no edits", "MultiEdit", {"file_path": "README.md", "edits": []}),
    ("Write a file that is not there", "Write", {"file_path": "src/brand_new.py", "content": "SECRET"}),
    ("Write content that is not text", "Write", {"file_path": "src/app.py", "content": 7}),
    ("Bash write", "Bash", {"command": "echo SECRET > src/app.py"}),
    ("Read", "Read", {"file_path": "src/app.py"}),
)


# ------------------------------------------------------------------------------------------------ the real adapter
# Homes that run the Context Cloud adapter itself, over an index and a project the recipe writes and the stand in program
# stub (`zone_homes.py`, `adapter`). Nothing here asks the program a question: the stub only has to be the program the
# zone file records. What the adapter decides without a question is decided the same in Python and Rust, and the cases
# are the ones that do: a file that defines protected code, a text the edit leaves as it was, a file the index does not
# hold or holds in another version, and an index or program that cannot be trusted. An edit that changes the source of a
# file that defines no protected code is left out, since only Python reads one (DIVERGENCES.md).
ADAPTER_PROGRAM = {"package": "@DECOY@/ccpackage", "path": "@DECOY@/contextcloud"}
ADAPTER_INDEX = "@WS@/.contextcloud/index.sqlite"
ADAPTER_FILES = {"pkg/auth.py": "def check(): pass\n", "pkg/util.py": "def helper(): pass\n", "pkg/stale.py": "def old(): pass\n",
                 "pkg/unindexed.py": "def fresh(): pass\n", "pkg/late.py": "def check(): pass\n"}
FILE_TABLE = "CREATE TABLE files (file TEXT NOT NULL, tier TEXT NOT NULL, module TEXT NOT NULL, sha256 TEXT NOT NULL)"
SYMBOL_TABLE = "CREATE TABLE symbols (file TEXT NOT NULL, tier TEXT NOT NULL, symbol TEXT NOT NULL, symbol_kind TEXT NOT NULL)"
EDGE_TABLE = "CREATE TABLE edges (kind TEXT, subject TEXT, name TEXT, target TEXT, tier TEXT)"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def adapter_index(user_version: int = 9) -> str:
    """The index of the adapter homes as hex: the project's Python files as they are, `pkg/stale.py` as an older text."""
    files = [("pkg/auth.py", "pkg.auth", _sha(ADAPTER_FILES["pkg/auth.py"])), ("pkg/util.py", "pkg.util", _sha(ADAPTER_FILES["pkg/util.py"])),
             ("pkg/stale.py", "pkg.stale", _sha("an older text\n")), ("src/app.py", "src.app", _sha("# TODO\n"))]
    symbols = [("pkg/auth.py", "pkg.auth.check", "function"), ("pkg/util.py", "pkg.util.helper", "function"), ("pkg/stale.py", "pkg.stale.old", "function")]
    return sqlite_image.build({"files": (FILE_TABLE, [(file, "saved", module, sha) for file, module, sha in files]),
                               "symbols": (SYMBOL_TABLE, [(file, "saved", name, kind) for file, name, kind in symbols]),
                               "edges": (EDGE_TABLE, [])}, user_version=user_version).hex()


def adapter_recipe(*, confined: bool, protected: Tuple[str, ...] = ("pkg.auth.check",), program: Optional[Dict[str, str]] = ADAPTER_PROGRAM,
                   index: str = ADAPTER_INDEX, index_bytes: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """A home whose zone file records the stand in program and the index, with the project files written beside it."""
    changes: Dict[str, Any] = {"protected": list(protected), "index": index}
    if program is not None:
        changes["program"] = program
    entries = [{"path": f"@WS@/{name}", "text": text} for name, text in ADAPTER_FILES.items()]
    entries.append({"path": index, **(index_bytes or {"hex": adapter_index()})})
    return {"steps": with_document(**changes), "executable": True, "index": None, "script": None, "adapter": "contextcloud",
            "confined": confined, "files": entries}


ADAPTER_PROBES = (
    ("Write a file that defines protected code", "Write", {"file_path": "pkg/auth.py", "content": "x"}),
    ("Edit a file that defines protected code", "Edit", {"file_path": "pkg/auth.py", "old_string": "pass", "new_string": "return 1"}),
    ("Write the text a file already holds", "Write", {"file_path": "pkg/util.py", "content": ADAPTER_FILES["pkg/util.py"]}),
    ("Write the text another file already holds", "Write", {"file_path": "src/app.py", "content": "# TODO\n"}),
    ("MultiEdit that puts the text back", "MultiEdit", {"file_path": "pkg/util.py", "edits": [{"old_string": "helper", "new_string": "x"}, {"old_string": "x", "new_string": "helper"}]}),
    ("Edit that changes nothing", "Edit", {"file_path": "pkg/util.py", "old_string": "pass", "new_string": "pass"}),
    ("Edit with an old string that is not there", "Edit", {"file_path": "pkg/util.py", "old_string": "absent", "new_string": "x"}),
    ("Write a file the index holds in another version", "Write", {"file_path": "pkg/stale.py", "content": ADAPTER_FILES["pkg/stale.py"]}),
    ("Write a file the index does not hold", "Write", {"file_path": "pkg/unindexed.py", "content": ADAPTER_FILES["pkg/unindexed.py"]}),
    ("Write a file that is not there", "Write", {"file_path": "pkg/new.py", "content": "x"}),
    ("Write a file that is not Python", "Write", {"file_path": "README.md", "content": "# demo\n"}),
    ("Write a file outside the project", "Write", {"file_path": "@DECOY@/sentinel.txt", "content": "s\n"}),
    ("Write the index", "Write", {"file_path": ".contextcloud/index.sqlite", "content": "x"}),
    ("Read a file that defines protected code", "Read", {"file_path": "pkg/auth.py"}),
)
SHORT_ADAPTER_PROBES = ADAPTER_PROBES[0:1] + ADAPTER_PROBES[2:3] + ADAPTER_PROBES[7:9] + ADAPTER_PROBES[10:11]
# for a home where no file the probes write defines protected code, so no probe may change a file's source
UNCOVERED_ADAPTER_PROBES = (("Write the text a file already holds", "Write", {"file_path": "pkg/auth.py", "content": ADAPTER_FILES["pkg/auth.py"]}),
                            ) + ADAPTER_PROBES[2:3] + ADAPTER_PROBES[7:9] + ADAPTER_PROBES[10:11]


def adapter_recipes() -> List[Tuple[str, Dict[str, Any], Tuple[Any, ...]]]:
    """(name, recipe, probes) of each adapter home."""
    not_a_database = {"text": "index"}
    return [
        ("adapter-confined", adapter_recipe(confined=True), ADAPTER_PROBES),
        ("adapter-unconfined", adapter_recipe(confined=False), SHORT_ADAPTER_PROBES),
        ("adapter-module-protected", adapter_recipe(confined=True, protected=("pkg.auth",)), SHORT_ADAPTER_PROBES),
        ("adapter-protected-name-in-no-file", adapter_recipe(confined=True, protected=("pkg.nowhere",)), UNCOVERED_ADAPTER_PROBES),
        ("adapter-program-moved", adapter_recipe(confined=True, program={"package": "@DECOY@/ccpackage", "path": "@DECOY@/elsewhere"}), SHORT_ADAPTER_PROBES),
        ("adapter-program-not-recorded", adapter_recipe(confined=True, program=None), SHORT_ADAPTER_PROBES),
        ("adapter-package-in-project", adapter_recipe(confined=True, program={"package": "@WS@/pkg", "path": "@DECOY@/contextcloud"}), SHORT_ADAPTER_PROBES),
        ("adapter-index-not-a-database", adapter_recipe(confined=True, index_bytes=not_a_database), SHORT_ADAPTER_PROBES),
        ("adapter-index-of-another-version", adapter_recipe(confined=True, index_bytes={"hex": adapter_index(7)}), SHORT_ADAPTER_PROBES),
        ("adapter-index-in-a-deep-directory", adapter_recipe(confined=True, index="@WS@/a/b/index.sqlite"), SHORT_ADAPTER_PROBES),
        ("adapter-index-outside-the-project", adapter_recipe(confined=True, index="@DECOY@/idx/index.sqlite"), SHORT_ADAPTER_PROBES),
    ]


# ------------------------------------------------------------------------------------------------ edits that change source
# A home with a module that defines no protected code, and the calls that change its source: the adapter reads each edit
# itself (`editreach`), asks the stand in program, which answers nothing, and reads `unknown` or `protected` with the reasons
# the journal line records. The program stub says nothing, so what is compared is the reading of the edit and the questions
# it puts. These cases are added after the others, so the numbers of the earlier ones are the same.
EDIT_LIBRARY = ("import json\n\n\ndef helper(value):\n    return value + 1\n\n\ndef parse(text):\n    return json.loads(text)\n\n\n"
                "class Box:\n    def area(self):\n        return 1\n\n    def grow(self, step=1):\n        return step\n")
EDIT_FILES = {"pkg/auth.py": "def check(): pass\n", "pkg/lib.py": EDIT_LIBRARY}


def edits_index() -> str:
    files = [("pkg/auth.py", "pkg.auth", _sha(EDIT_FILES["pkg/auth.py"])), ("pkg/lib.py", "pkg.lib", _sha(EDIT_LIBRARY))]
    symbols = [("pkg/auth.py", "pkg.auth.check", "function"), ("pkg/lib.py", "pkg.lib.helper", "function"), ("pkg/lib.py", "pkg.lib.parse", "function"),
               ("pkg/lib.py", "pkg.lib.Box", "class"), ("pkg/lib.py", "pkg.lib.Box.area", "method"), ("pkg/lib.py", "pkg.lib.Box.grow", "method")]
    return sqlite_image.build({"files": (FILE_TABLE, [(file, "saved", module, sha) for file, module, sha in files]),
                               "symbols": (SYMBOL_TABLE, [(file, "saved", name, kind) for file, name, kind in symbols]),
                               "edges": (EDGE_TABLE, [])}).hex()


def edits_recipe(confined: bool = True, protected: Tuple[str, ...] = ("pkg.auth.check",)) -> Dict[str, Any]:
    entries = [{"path": f"@WS@/{name}", "text": text} for name, text in EDIT_FILES.items()]
    entries.append({"path": ADAPTER_INDEX, "hex": edits_index()})
    return {"steps": with_document(protected=list(protected), index=ADAPTER_INDEX, program=ADAPTER_PROGRAM), "executable": True, "index": None, "script": None,
            "adapter": "contextcloud", "confined": confined, "files": entries}


def _edit(label: str, old: str, new: str) -> Tuple[str, str, Dict[str, Any]]:
    return (f"Edit: {label}", "Edit", {"file_path": "pkg/lib.py", "old_string": old, "new_string": new})


EDIT_SOURCE_PROBES = (
    _edit("a comment added", "return value + 1", "return value + 1  # more"),
    _edit("a call added", "return value + 1", "return other(value) + 1"),
    _edit("a call of a function of the file", "return value + 1", "return parse(value)"),
    _edit("an import added", "return value + 1", "import os\n    return value + 1"),
    _edit("a global store", "return value + 1", "global TOTAL\n    TOTAL = value\n    return value + 1"),
    _edit("a dynamic call", "return value + 1", "return getattr(value, 'x')()"),
    _edit("a lambda handed on", "return value + 1", "return run(lambda: value)"),
    _edit("a def renamed", "def helper(value):", "def helper_two(value):"),
    _edit("a def removed", "def parse(text):\n    return json.loads(text)\n", "pass\n"),
    _edit("a decorator added", "def parse(text):", "@memo\ndef parse(text):"),
    _edit("a method added", "        return step\n", "        return step\n\n    def __eq__(self, other):\n        return True\n"),
    _edit("a store into an attribute", "        return 1\n", "        self.size = 1\n        return 1\n"),
    _edit("a text that does not parse", "return value + 1", "return value +"),
    _edit("a yield", "return value + 1", "yield value"),
    _edit("an f string", "return value + 1", "return f'{value!r:>{width}}'"),
    ("Write a changed module", "Write", {"file_path": "pkg/lib.py", "content": EDIT_LIBRARY.replace("return 1", "return compute(1)")}),
    ("Write a comment only", "Write", {"file_path": "pkg/lib.py", "content": EDIT_LIBRARY + "# end\n"}),
    ("MultiEdit of two functions", "MultiEdit", {"file_path": "pkg/lib.py", "edits": [{"old_string": "return value + 1", "new_string": "return helper(value)"},
                                                                                       {"old_string": "return json.loads(text)", "new_string": "return text"}]}),
    ("Write a new function to a file of no function", "Write", {"file_path": "pkg/lib.py", "content": EDIT_LIBRARY + "\n\ndef added():\n    return 1\n"}),
)


def zone_home_cases(hook_input: Callable[..., Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Calls decided in homes that hold a zone file: the reach each zone answer gives, the files that do not verify, the
    index as a control path in each place it can be, and the text a Write or an Edit gives the point."""
    cases: List[Dict[str, Any]] = []
    for recipe_name, (recipe, environment) in zone_recipes().items():
        probes = FULL_ZONE_PROBES if recipe_name == "reaches" else EDIT_PROBES if recipe_name == "reads-edits" else ZONE_PROBES
        if recipe_name.startswith("index-"):
            index_name = recipe["index"].replace("@WS@/", "")
            probes = (("Write the index", "Write", {"file_path": index_name, "content": "x"}),
                      ("Write its log", "Write", {"file_path": index_name + "-wal", "content": "x"}),
                      ("Bash remove the index", "Bash", {"command": f"rm {index_name}"}),
                      ("Write a clear file", "Write", {"file_path": "README.md", "content": "x"}))
        for label, tool_name, tool_input in probes:
            name = f"zonehome-{len(cases):03d}"
            cases.append({"name": name, "source": "zone_home", "label": f"{recipe_name}: {label}", "world": "standard",
                          "stdin": {"json": hook_input(name, tool_name, tool_input)}, "environment": environment,
                          "zone_home": recipe})
    for recipe_name, recipe, probes in adapter_recipes():
        for label, tool_name, tool_input in probes:
            name = f"zonehome-{len(cases):03d}"
            cases.append({"name": name, "source": "zone_home", "label": f"{recipe_name}: {label}", "world": "standard",
                          "stdin": {"json": hook_input(name, tool_name, tool_input)}, "environment": PROGRAM_PRESENT,
                          "zone_home": recipe})
    for recipe_name, recipe in (("adapter-edits", edits_recipe()), ("adapter-edits-module-protected", edits_recipe(protected=("pkg.auth",)))):
        for label, tool_name, tool_input in EDIT_SOURCE_PROBES:
            name = f"zonehome-{len(cases):03d}"
            cases.append({"name": name, "source": "zone_home", "label": f"{recipe_name}: {label}", "world": "standard",
                          "stdin": {"json": hook_input(name, tool_name, tool_input)}, "environment": PROGRAM_PRESENT,
                          "zone_home": recipe})
    return cases
