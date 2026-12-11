# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The homes of the hook corpus (`gen_hook_io_fixtures.py`, `manifest_homes`) whose policy reads the evidence of the `parse`
information point, `edit_kind` and `behaviour_preserving`.

A policy that reads an information point's evidence is recorded with a manifest that names the point (`policy.points:
parse`), and the home decides it with the policy built for that point (`manifest_home.policy`, `governed`). Both hooks ask the
point once per call (`prismpath/agent/parse_evidence.py`, `agent/parse_evidence.rs`). A Write, Edit or MultiEdit of a Python file
whose text the point can read gets the point's `edit_kind` and `behaviour_preserving`, so a rule that allows on a comment
edit holds for one. Every other call, and any text the point cannot read, keeps the restrictive values `code` and `false`.
Both hooks decide the homes below alike, and the Rust hook refuses, with the words Python uses, what Python refuses: an image whose
rules decide weaker evidence more permissively than stronger, an image with no manifest that names its point, and a manifest
that names another point than the image reads.

A home is made by the real `prismpath agent init --policy NAME.policy.md` from a copy of a starter's manifest, whose rules
source gets the two fields and the rules below and whose image is compiled from it again. A home that shows a refusal is
changed afterwards with the real functions of `manifest_home`, as the other manifest homes are.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

from prismpath.agent import manifest_home
from prismpath.agent.policy import STARTERS
from prismpath.kernel import policy_source

STARTER_SOURCE = Path(__file__).resolve().parent.parent / "agent" / "policy"
PARSE_SESSION = "parse-home-session"

EDIT_KIND_FIELD = "field.edit_kind: category comment|docstring|annotation|code\n"
BEHAVIOUR_FIELD = "field.behaviour_preserving: bool\n"
# an edit that is only a comment, a docstring or an annotation, and changes no behaviour, is allowed. A write that is code asks.
ALLOW_INERT = ('-> allow: when tool == "write_file" and path_scope == "workspace" and edit_kind in ["comment", "docstring", "annotation"] '
               'and behaviour_preserving\n')
ASK_CODE = '-> escalate agent:change-asked: when tool == "write_file" and path_scope == "workspace" and edit_kind == "code"\n'
ASK_UNPROVEN = '-> escalate agent:change-asked: when tool == "write_file" and path_scope == "workspace" and not behaviour_preserving\n'
# a rule that lets the restrictive value through while the stronger ones are asked about, which the check refuses
ALLOW_CODE = '-> allow: when tool == "write_file" and path_scope == "workspace" and edit_kind == "code"\n'
ASK_COMMENT = '-> escalate agent:change-asked: when tool == "write_file" and path_scope == "workspace" and edit_kind == "comment"\n'
ALLOW_UNPROVEN = '-> allow: when tool == "write_file" and path_scope == "workspace" and not behaviour_preserving\n'
ASK_PROVEN = '-> escalate agent:change-asked: when tool == "write_file" and path_scope == "workspace" and behaviour_preserving\n'


def parse_rules(starter: str, fields: str, rules: str) -> str:
    """The rules source of `starter` with `fields` declared and `rules` put before its first allow, after the rules that
    refuse the hazards and ask about the owner's zones."""
    text = (STARTER_SOURCE / f"{STARTERS[starter]}.rules.md").read_text(encoding="utf-8")
    text = text.replace("field.git_op:", fields + "field.git_op:", 1)
    at = text.index("-> allow")
    return text[:at] + "A write the parse point reads as code, or cannot read as inert, is judged by the rules below.\n" + rules + "\n" + text[at:]


def parse_source(directory: Path, starter: str, *, expires: int, fields: str = EDIT_KIND_FIELD + BEHAVIOUR_FIELD,
                 rules: str = ALLOW_INERT + ASK_CODE, information_points: str = "parse") -> Path:
    """A copy of the starter's manifest, rules source and image in `directory`, the rules and image made over with the fields
    and rules, ending at `expires`, and naming `information_points`."""
    base = STARTERS[starter]
    directory.mkdir(parents=True, exist_ok=True)
    text = parse_rules(starter, fields, rules)
    image = policy_source.compile_source(text)
    (directory / f"{base}.rules.md").write_text(text, encoding="utf-8")
    (directory / f"{base}.core.json").write_bytes(image + b"\n")
    manifest = (STARTER_SOURCE / f"{base}.policy.md").read_text(encoding="utf-8")
    manifest = re.sub(r"policy\.rules_sha256: [0-9a-f]{64}", "policy.rules_sha256: " + hashlib.sha256(text.encode("utf-8")).hexdigest(), manifest)
    manifest = re.sub(r"policy\.image_sha256: [0-9a-f]{64}", "policy.image_sha256: " + hashlib.sha256(image).hexdigest(), manifest)
    manifest = re.sub(r"policy\.valid_days: \d+", f"policy.expires: {expires}", manifest)
    manifest = re.sub(r"policy\.seq: \d+", "policy.seq: 1", manifest)
    if information_points:
        manifest = manifest.replace("policy.widens: yes\n", f"policy.widens: yes\npolicy.points: {information_points}\n", 1)
    path = directory / f"{base}.policy.md"
    path.write_text(manifest, encoding="utf-8")
    return path


def parse_inputs(host: Any) -> List[Dict[str, Any]]:
    """The calls a parse home is asked about: reads, a command, and each kind of write to a Python file and to a text file."""
    session = PARSE_SESSION
    call = lambda tool, arguments, use: host.session_input(session, tool, arguments, use)       # noqa: E731
    return [call("Read", {"file_path": "README.md"}, "toolu_read"),
            call("Bash", {"command": "ls"}, "toolu_ls"),
            call("Write", {"file_path": "src/new.py", "content": "x = 1\n"}, "toolu_write_py"),
            call("Write", {"file_path": "notes.md", "content": "# a note\n"}, "toolu_write_md"),
            call("Edit", {"file_path": "src/app.py", "old_string": "# TODO", "new_string": "# DONE"}, "toolu_edit_comment"),
            call("Edit", {"file_path": "src/app.py", "old_string": "TODO", "new_string": "import os"}, "toolu_edit_code"),
            call("MultiEdit", {"file_path": "README.md", "edits": [{"old_string": "demo", "new_string": "demo two"}]}, "toolu_multi"),
            call("Bash", {"command": "echo x > src/new.py"}, "toolu_shell_write"),
            call("Read", {"file_path": "src/app.py"}, "toolu_app"),
            # what the hook reads of an edit to a Python file once it asks the point: src/app.py holds one comment line
            call("Write", {"file_path": "src/app.py", "content": "# DONE\n"}, "toolu_write_comment"),
            call("Write", {"file_path": "src/app.py", "content": "# TODO\nimport os\n"}, "toolu_write_code"),
            call("Write", {"file_path": "src/app.py", "content": '"""A module."""\n# TODO\n'}, "toolu_write_docstring"),
            call("Write", {"file_path": "src/app.py", "content": "x = (\n"}, "toolu_write_unparsable"),
            call("Edit", {"file_path": "src/app.py", "old_string": "# TODO", "new_string": "x = 1"}, "toolu_edit_statement"),
            call("MultiEdit", {"file_path": "src/app.py", "edits": [{"old_string": "TODO", "new_string": "DONE"}]}, "toolu_multi_comment"),
            call("Edit", {"file_path": "src/missing.py", "old_string": "a", "new_string": "b"}, "toolu_edit_missing"),
            {"json": {"session_id": session, "hook_event_name": "SessionEnd", "reason": "other"}}]


def definitions(host: Any, arena: Any) -> List[Tuple[str, str, Callable[[Any], None], List[Dict[str, Any]]]]:
    """(name, what it shows, how it is built from a fresh ManifestHome, the calls it is asked about). `host` is the generator
    of the hook corpus, whose manifest homes these are."""
    inputs = parse_inputs(host)

    def source(home: Any, starter: str, **kwargs: Any) -> Path:
        return parse_source(arena.root / f"source-{home.name}", starter, expires=host.FAR_FUTURE, **kwargs)

    def held(starter: str, **kwargs: Any) -> Callable[[Any], None]:
        def build(home: Any) -> None:
            home.init(source(home, starter, **kwargs))
        return build

    def swap_image(starter: str, fields: str, rules: str) -> Callable[[Any], None]:
        """A home recorded from a valid policy whose image is then made another, which the manifest, the attestation and the
        floor are written to name, so what is wrong with the home is the policy and nothing else."""
        def build(home: Any) -> None:
            held(starter)(home)
            image = policy_source.compile_source(parse_rules(starter, fields, rules))
            (home.agent_dir / "policy.core.json").write_bytes(image)
            sha = hashlib.sha256(image).hexdigest()
            home.record(lambda text: re.sub(r"policy\.image_sha256: [0-9a-f]{64}", "policy.image_sha256: " + sha, text))
        return build

    def edited(starter: str, change: Callable[[str], str], **kwargs: Any) -> Callable[[Any], None]:
        def build(home: Any) -> None:
            held(starter, **kwargs)(home)
            home.record(change)
        return build

    def without_manifest(starter: str) -> Callable[[Any], None]:
        """A home that recorded a plain starter and whose image is then one that reads the parse point, attested with no
        manifest."""
        def build(home: Any) -> None:
            home.init(starter)
            image = policy_source.compile_source(parse_rules(starter, EDIT_KIND_FIELD + BEHAVIOUR_FIELD, ALLOW_INERT + ASK_CODE))
            (home.agent_dir / "policy.core.json").write_bytes(image)
            manifest_home.attest(home.agent_dir, image, "", 1)
        return build

    both_fields = EDIT_KIND_FIELD + BEHAVIOUR_FIELD
    rows = []
    for starter in ("strict", "default", "review", "session"):
        rows.append((f"parse-{starter}", f"a home whose {starter} starter policy reads the parse point, so an edit that only changes a comment is allowed and code is asked about",
                     held(starter), inputs))
    rows += [
        ("parse-edit-kind-only", "a policy that reads edit_kind alone", held("default", fields=EDIT_KIND_FIELD, rules=ASK_CODE), inputs),
        ("parse-behaviour-only", "a policy that reads behaviour_preserving alone", held("default", fields=BEHAVIOUR_FIELD, rules=ASK_UNPROVEN), inputs),
        ("parse-allows-nothing-it-reads", "a policy that allows only what the point reads as inert, which Python never reads",
         held("strict", rules=ALLOW_INERT), inputs),
        ("parse-declared-and-unread", "a policy that declares the two fields and reads neither", held("default", rules=""), inputs),
        ("parse-weaker-edit-kind-allowed", "an image that allows a write read as code and asks about one read as a comment",
         swap_image("default", both_fields, ALLOW_CODE + ASK_COMMENT), inputs),
        ("parse-weaker-behaviour-allowed", "an image that allows a write not read as behaviour preserving and asks about one that is",
         swap_image("default", both_fields, ALLOW_UNPROVEN + ASK_PROVEN), inputs),
        ("parse-no-manifest", "a parse image recorded with no manifest that names its point", without_manifest("default"), inputs),
        ("parse-manifest-names-no-point", "a manifest that names no point for an image that reads the parse point",
         edited("default", lambda text: text.replace("policy.points: parse\n", "")), inputs),
        ("parse-manifest-names-another-point", "a manifest that names another point than the image reads",
         edited("default", lambda text: text.replace("policy.points: parse", "policy.points: tests")), inputs),
        ("parse-manifest-names-two-points", "a manifest that names the point the image reads and another",
         edited("default", lambda text: text.replace("policy.points: parse", "policy.points: parse|tests")), inputs),
    ]
    return rows
