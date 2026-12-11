# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Python's answers to the disk parity requests, in the shape the Rust `disk_batch` answers, and the builder of the trees they ask about.

A request describes a directory tree as data (`build_tree`), the configuration the classifier reads it with, and the questions to
ask: the disk facts of paths, the hook's programs, the control walks, the reading of calls and of hook inputs, and the zone
evidence. The corpus generator (gen_disk_corpus.py) records what this module answers, the test replays the corpus through
it, and the differential test hands the same requests to the Rust binary. Bytes that may not be UTF-8 are written as hex.
"""
from __future__ import annotations

import json
import os
import shlex
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional

from prismpath.agent import claude_code
from prismpath.information import fixed
from prismpath.ports.information import Evidence
from prismpath.reading import classifier

ROOT_MARK = "{root}"


def fill_root(value: Any, root: str) -> Any:
    """`value` with every `{root}` in every string, keys included, replaced by the real directory of the tree."""
    if isinstance(value, str):
        return value.replace(ROOT_MARK, root)
    if isinstance(value, list):
        return [fill_root(item, root) for item in value]
    if isinstance(value, dict):
        return {fill_root(key, root): fill_root(item, root) for key, item in value.items()}
    return value


def _entry_path(root: Path, entry: Dict[str, Any], key: str = "path") -> bytes:
    name = bytes.fromhex(entry[key + "_hex"]) if key + "_hex" in entry else entry[key].encode("utf-8")
    return os.path.join(os.fsencode(root), name)


def build_tree(root: Path, entries: List[Dict[str, Any]]) -> None:
    """Make the tree `entries` describe below `root`, in order. A kind is `dir`, `file` (`text` or `hex`), `symlink`
    (`target`), `hardlink` (`of`), `files` (`count` empty files `prefix`NNNNN in `dir`) or `chain` (`depth`
    nested directories named `name` below `dir`). `{root}` in a file's text or a link's target is the tree's own directory."""
    for entry in entries:
        kind = entry["kind"]
        if kind == "files":
            base = _entry_path(root, entry, "dir")
            os.makedirs(base, exist_ok=True)
            for number in range(entry["count"]):
                open(os.path.join(base, f"{entry.get('prefix', 'f')}{number:05d}".encode()), "wb").close()
            continue
        if kind == "chain":
            base = _entry_path(root, entry, "dir")
            for _ in range(entry["depth"]):
                base = os.path.join(base, entry["name"].encode())
            os.makedirs(base, exist_ok=True)
            continue
        path = _entry_path(root, entry)
        if kind == "dir":
            os.makedirs(path, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if kind == "file":
            data = bytes.fromhex(entry["hex"]) if "hex" in entry else fill_root(entry.get("text", ""), str(root)).encode("utf-8")
            with open(path, "wb") as handle:
                handle.write(data)
        elif kind == "symlink":
            target = fill_root(entry["target"], str(root)).encode("utf-8") if "target_hex" not in entry else bytes.fromhex(entry["target_hex"])
            os.symlink(target, path)
        elif kind == "hardlink":
            os.link(_entry_path(root, entry, "of"), path)
        else:
            raise ValueError(f"unknown tree entry kind {kind}")


class ScriptedPoint:
    """An information point that answers from a table. A table that is None is a method the point does not have, and a
    value `{"$raise": true}` is a call that raises. This is the Python twin of the Rust `ScriptedPoint`."""
    name = "scripted"

    def __init__(self, script: Dict[str, Any]):
        self.script = script
        self.notes: List[str] = []
        self.control_paths = tuple(script.get("control_paths", ()))
        if script.get("contract") is not None:
            self.contract_of = self._contract_of
        if script.get("facts") is not None:
            self.facts = self._facts
        if script.get("names") is not None:
            self.reach_names = self._names

    def _lookup(self, table: str, raw: str, default_key: Optional[str]) -> Any:
        entries = self.script.get(table)
        if raw in entries:
            value = entries[raw]
        elif default_key is not None and default_key in self.script:
            value = self.script[default_key]
        else:
            raise KeyError(raw)
        if isinstance(value, dict) and "$raise" in value:
            raise RuntimeError("the point raised")
        return value

    def reach(self, raw: str, config: Any = None) -> Any:
        return self._lookup("reach", raw, "reach_default")

    def _contract_of(self, raw: str) -> Any:
        return self._lookup("contract", raw, "contract_default")

    def _facts(self, change: Any, budget_s: float) -> Evidence:
        value = self._lookup("facts", change.raw_path, None)
        return Evidence(value.get("readings"), frozenset(), "", value.get("stats"))

    def _names(self, raw: str, config: Any = None) -> Any:
        value = self._lookup("names", raw, None)
        return value.get("reach"), frozenset(value.get("names", ()))

    def note_unknown(self, reason: str) -> None:
        self.notes.append(reason)


def _zones_object(request: Dict[str, Any], point: ScriptedPoint) -> Any:
    mode = request.get("zones")
    return fixed.NO_ZONES if mode == "none" else (point if mode == "point" else None)


def _config(request: Dict[str, Any], point: ScriptedPoint) -> classifier.Config:
    spec = request.get("config", {"workspace": "/"})
    return classifier.Config(Path(spec["workspace"]), tuple(Path(item) for item in spec.get("toolchain", ())), (), (),
                             _zones_object(request, point), Path(spec["home"]) if spec.get("home") else None,
                             tuple(spec.get("hook_code", ())))


def _hex(path: str) -> str:
    return path.encode("utf-8", "surrogateescape").hex()


def _flags(facts: classifier.DiskFacts) -> List[bool]:
    return [facts.inside, facts.toolchain, facts.symlink, facts.control, facts.holder, facts.dependency, facts.git_dir]


def tree_answer(request: Dict[str, Any]) -> Dict[str, Any]:
    point = ScriptedPoint(request.get("point") or {})
    config = _config(request, point)
    answer: Dict[str, Any] = {"disk": [_flags(classifier.disk_facts(raw, config)) for raw in request.get("disk", ())]}
    if request.get("programs"):
        answer["programs"] = [_hex(path) for path in classifier.hook_programs(config)]
    answer["walk"] = [[_hex(path) for path in classifier.walk_names(top)] for top in request.get("walk", ())]
    answer["git_sub_dirs"] = [[[_hex(str(path)), is_worktree] for path, is_worktree in classifier.git_sub_dirs(Path(root))]
                              for root in request.get("git_sub_dirs", ())]
    answer["calls"] = [classifier.classify(call, config) for call in request.get("calls", ())]
    hooks = []
    for hook_input in request.get("hooks", ()):
        env = {"CLAUDE_PROJECT_DIR": hook_input["project_dir"]} if hook_input.get("project_dir") is not None else {}
        hook = claude_code.hook_call(hook_input["input"], env)
        hooks.append({"call": hook.call, "workspace": hook.workspace, "reading": claude_code.hook_reading(hook_input["input"], hook, config)})
    answer["hooks"] = hooks
    answer["notes"] = point.notes
    return answer


HEX_FIELDS = ("programs", "walk", "git_sub_dirs")


def _strip_hex(text: str, root: bytes) -> str:
    return bytes.fromhex(text).replace(root, ROOT_MARK.encode()).hex()


def strip_root(answer: Dict[str, Any], root: str) -> Dict[str, Any]:
    """The answer with the tree's real directory replaced by `{root}` inside every hex path, and the lists whose order is the
    file system's (the walks and the git directories) sorted, so that an answer recorded on one machine holds on another."""
    out = dict(answer)
    base = root.encode()
    if "programs" in out:
        out["programs"] = [_strip_hex(item, base) for item in out["programs"]]
    if "walk" in out:
        out["walk"] = [sorted(_strip_hex(item, base) for item in found) for found in out["walk"]]
    if "git_sub_dirs" in out:
        out["git_sub_dirs"] = [sorted([_strip_hex(path, base), flag] for path, flag in found) for found in out["git_sub_dirs"]]
    if "hooks" in out:
        out["hooks"] = json.loads(json.dumps(out["hooks"]).replace(json.dumps(root)[1:-1], ROOT_MARK))
    return out


def zone_answer(request: Dict[str, Any]) -> Dict[str, Any]:
    point = ScriptedPoint(request.get("point") or {})
    config = _config({**request, "config": {"workspace": "/"}}, point)
    call, reading = request["call"], request["reading"]
    fields, disagreements = classifier.zone_evidence_details(call, reading, config)
    reach, name = classifier.zone_of(call, reading, config)
    return {"evidence": fields, "disagreements": list(disagreements), "zone_of": [reach, name], "notes": point.notes}


def clean_answer(request: Dict[str, Any]) -> Dict[str, Any]:
    raw = request.get("raw")
    return {"engine_disagreements": list(classifier.clean_engine_disagreements(raw)),
            "zone_contracts": list(classifier.clean_zone_contracts(raw)),
            "zone_unknown": list(classifier.clean_zone_unknown(raw, request.get("reasons")))}


def fold_answer(request: Dict[str, Any]) -> Dict[str, Any]:
    text = bytes.fromhex(request["hex"]).decode("utf-8", "surrogateescape")
    return {"hex": unicodedata.normalize("NFC", text).casefold().encode("utf-8", "surrogatepass").hex()}


def path_answer(request: Dict[str, Any]) -> Dict[str, Any]:
    text = bytes.fromhex(request["hex"]).decode("utf-8", "surrogateescape")
    return {"realpath": _hex(os.path.realpath(text)), "normpath": _hex(os.path.normpath(text)), "pure": _hex(str(Path(text)))}


def shlex_answer(request: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return {"words": shlex.split(request["text"])}
    except ValueError:
        return {"error": True}


ANSWERS = {"tree": tree_answer, "zone": zone_answer, "clean": clean_answer, "fold": fold_answer, "path": path_answer,
           "shlex": shlex_answer}


def answer(request: Dict[str, Any]) -> Dict[str, Any]:
    """Python's answer to one request, the `result` of the Rust answer line."""
    return ANSWERS[request["op"]](request)
