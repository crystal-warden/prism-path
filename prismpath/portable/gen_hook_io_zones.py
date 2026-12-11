# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The zone homes of the hook corpus (`gen_hook_io_fixtures.py`): the recipes of the homes that hold a zone file, and the
calls each is asked about. A recipe is data that `zone_homes.py` writes into a home, so the Python and Rust hooks read
the same files."""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional, Tuple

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
    return cases
