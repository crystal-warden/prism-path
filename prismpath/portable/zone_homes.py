# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A home with a zone file, written from data, and the scripted zone information point that stands in for Context Cloud.

The hook corpus (`gen_hook_io_fixtures.py`) and the zone file corpus (`gen_zones_fixtures.py`) both describe a home as a
recipe, so Python writes it here and the Rust tests write it again from the same data. A recipe is

  steps       the files of the agent home, in order. A step is `{"path", ...}` with one of `doc` (the canonical bytes of a
              document and `newlines` line feeds, one by default), `text`, `hex`, `symlink`, `directory` or `append`
              (text added to a file already written), or `{"remove": name}`, or `{"path", "attest": {...}}`: the
              attestation of the file `of`, signed by `signer` (`authority` by default or `instance`), with `fields`
              replacing or, for null, dropping a member of it, `spaced` writing the signature as pairs of digits with a
              space between, and `newlines` line feeds after it.
  executable  whether the Context Cloud program stub exists at `@DECOY@/contextcloud`. The case's environment names it.
  index       the path of the index file to make, or null for none.
  files       more files to make, each `{"path", "mode", "text"}` or `{"path", "directory": true}` or `{"path", "symlink"}`, for a program on a PATH
              or an index that is not a file.
  script      the table the scripted information point answers from, or null for a home with no adapter.
  adapter     `"contextcloud"` runs the real Context Cloud adapter, over the index and the project files the recipe writes
              and the stand in program stub, instead of a scripted point. `confined` says whether the per call sandbox is
              taken to confine the agent in the case (Python's `sandbox_hook.supported`), which decides whether an index
              the agent's user owns can be trusted. The recorded corpus is made with no sandbox, so a recipe that needs a
              trusted index says `confined`. A file entry may hold `hex`, bytes written as they are, for an index.

Tokens are `@WS@`, `@DECOY@` and `@HOME@` as in the hook corpus, `@POLICY@` (the sha256 of the policy the home records)
and `@OTHER_POLICY@` (the sha256 of text no policy has).
"""
from __future__ import annotations

import hashlib
import os
import shutil
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from prismpath.agent import sandbox_hook, zones as zone_module
from prismpath.information.contextcloud import control_paths_of
from prismpath.kernel import canon2
from prismpath.onion import keys as onion_keys
from prismpath.portable.disk_answers import ScriptedInformationPoint

STUB = "@DECOY@/contextcloud"
OTHER_POLICY = hashlib.sha256(b"a policy that is not recorded").hexdigest()


class ScriptedZoneInformationPoint(ScriptedInformationPoint):
    """The Python twin of the Rust scripted zone point: the scripted information point of the disk corpus, which also names
    the files it protects, the files its index lags behind, the text a call gives a file and what a call left to record.
    `control_paths` are the verified document's, as the Context Cloud adapter's are."""

    def __init__(self, script: Dict[str, Any], document: Dict[str, Any]):
        super().__init__(script)
        self.control_paths = control_paths_of(document)
        self.bound: Optional[Dict[str, Optional[str]]] = None
        lagging = script.get("lagging", {"kind": "absent"})
        if lagging["kind"] != "absent":
            self.lagging_files = self._lagging
        if script.get("edit_marker") is not None:
            self.bind_edits = self._bind_edits
            self.release_edits = self._release_edits
        for name in ("stats", "unknown_log", "unknown_reasons", "questions", "contract_log"):
            if name in script:
                setattr(self, name, script[name])

    def reach(self, raw: str, config: Any = None) -> Any:
        marker = self.script.get("edit_marker")
        if marker is None:
            return super().reach(raw, config)
        if self.bound is None or self.bound.get(raw) is None:
            return "unknown"
        return "protected" if marker in self.bound[raw] else "none"

    def _bind_edits(self, texts: Dict[str, Optional[str]]) -> None:
        self.bound = dict(texts)

    def _release_edits(self) -> None:
        self.bound = None

    def protected_files(self):
        protected = self.script.get("protected", {"files": [], "why": ""})
        if protected.get("raises"):
            raise RuntimeError("the index is gone")
        files = protected["files"]
        return (frozenset(files) if files is not None else None), protected.get("why", "")

    def _lagging(self):
        lagging = self.script["lagging"]
        if lagging["kind"] == "raises":
            raise RuntimeError("cannot tell")
        if lagging["kind"] == "unknown":
            return None, "the index is being built"
        return frozenset(lagging["files"]), ""


# ------------------------------------------------------------------------------------------------ writing a home
def expand(value: Any, arena: Any, starter: str, image_sha256: str) -> Any:
    """`value` with the arena's tokens and the policy tokens filled, in keys as well as in text."""
    if isinstance(value, str):
        return arena.fill(value, starter).replace("@POLICY@", image_sha256).replace("@OTHER_POLICY@", OTHER_POLICY)
    if isinstance(value, list):
        return [expand(item, arena, starter, image_sha256) for item in value]
    if isinstance(value, dict):
        return {expand(key, arena, starter, image_sha256): expand(item, arena, starter, image_sha256)
                for key, item in value.items()}
    return value


def agent_dir(arena: Any, starter: str) -> Path:
    return arena.homes[starter] / ".config" / "prismpath" / "agent"


def image_sha256(arena: Any, starter: str) -> str:
    return hashlib.sha256((agent_dir(arena, starter) / "policy.core.json").read_bytes()).hexdigest()


def _attestation_bytes(home: Path, spec: Dict[str, Any]) -> bytes:
    data = (home / spec["of"]).read_bytes()
    role = spec.get("signer", "authority")
    signer = onion_keys.load_signer(str(home / f"{role}.key"))
    authority_id = hashlib.sha256((home / "authority.pub").read_bytes()).hexdigest()
    statement: Dict[str, Any] = {"format": zone_module.ATTESTATION_FORMAT, "key_id": authority_id,
                                 "sig": signer.sign(zone_module.ZONE_DOMAIN + data).hex(),
                                 "zones_sha256": hashlib.sha256(data).hexdigest()}
    if spec.get("spaced"):
        digits = statement["sig"]
        statement["sig"] = " ".join(digits[at:at + 2] for at in range(0, len(digits), 2))
    for name, value in spec.get("fields", {}).items():
        if value is None:
            statement.pop(name, None)
        else:
            statement[name] = value
    return canon2.dumps(statement) + b"\n" * spec.get("newlines", 1)


def write_step(home: Path, step: Dict[str, Any]) -> None:
    if "remove" in step:
        target = home / step["remove"]
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        else:
            target.unlink()
        return
    target = home / step["path"]
    if "attest" in step:
        target.write_bytes(_attestation_bytes(home, step["attest"]))
    elif "doc" in step:
        target.write_bytes(canon2.dumps(step["doc"]) + b"\n" * step.get("newlines", 1))
    elif "text" in step:
        target.write_bytes(step["text"].encode("utf-8"))
    elif "hex" in step:
        target.write_bytes(bytes.fromhex(step["hex"]))
    elif "symlink" in step:
        os.symlink(step["symlink"], target)
    elif "directory" in step:
        target.mkdir()
    elif "append" in step:
        with open(target, "ab") as handle:
            handle.write(step["append"].encode("utf-8"))
    else:
        raise ValueError(f"a step of a zone home that does nothing: {step}")


def apply(arena: Any, starter: str, recipe: Dict[str, Any]) -> List[Path]:
    """Write the recipe's files for `starter`. Returns every path made, to take away again after the case."""
    home = agent_dir(arena, starter)
    sha = image_sha256(arena, starter)
    made: List[Path] = []
    for step in expand(recipe["steps"], arena, starter, sha):
        write_step(home, step)
        if "path" in step:
            made.append(home / step["path"])
    if recipe.get("executable"):
        stub = Path(expand(STUB, arena, starter, sha))
        stub.write_text("#!/bin/sh\n", encoding="utf-8")
        os.chmod(stub, 0o755)
        made.append(stub)
    for entry in expand(recipe.get("files", []), arena, starter, sha):
        target = Path(entry["path"])
        missing = [parent for parent in reversed(target.parents) if not parent.exists()]
        target.parent.mkdir(parents=True, exist_ok=True)
        if entry.get("directory"):
            target.mkdir()
        elif entry.get("symlink"):
            os.symlink(entry["symlink"], target)
        elif "hex" in entry:
            target.write_bytes(bytes.fromhex(entry["hex"]))
            os.chmod(target, entry.get("mode", 0o644))
        else:
            target.write_text(entry.get("text", ""), encoding="utf-8")
            os.chmod(target, entry.get("mode", 0o644))
        made.append(target)
        made.extend(missing)
    if recipe.get("index"):
        index = Path(expand(recipe["index"], arena, starter, sha))
        existing = [parent for parent in reversed(index.parents) if not parent.exists()]
        index.parent.mkdir(parents=True, exist_ok=True)
        index.write_text("index", encoding="utf-8")
        made.append(index)
        made.extend(existing)
    return made


def remove(made: List[Path]) -> None:
    for path in reversed(made):
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)


@contextmanager
def installed(arena: Any, starter: str, recipe: Optional[Dict[str, Any]], adapter: Any = None) -> Iterator[None]:
    """The recipe's home in place, the zone adapter of Python replaced by the scripted point (or by `adapter`, a function
    of the document and the keyword arguments the real one takes), and all of it taken away on the way out. A recipe of
    None is no zone home."""
    if recipe is None:
        yield
        return
    original = zone_module.ContextCloudZones
    original_supported = sandbox_hook.supported
    sha = image_sha256(arena, starter)
    script = expand(recipe["script"], arena, starter, sha) if recipe.get("script") is not None else None
    if adapter is not None:
        zone_module.ContextCloudZones = adapter
    elif script is not None:
        zone_module.ContextCloudZones = lambda document, *args, **kwargs: ScriptedZoneInformationPoint(script, document)
    if recipe.get("adapter") == "contextcloud":
        sandbox_hook.supported = lambda: bool(recipe.get("confined"))
    made = apply(arena, starter, recipe)
    try:
        yield
    finally:
        zone_module.ContextCloudZones = original
        sandbox_hook.supported = original_supported
        remove(made)


def stub_failure_settled(result: Dict[str, Any]) -> Dict[str, Any]:
    """`result` with each journal line's zone_unknown reading a `timeout` as `cc_failed`: the stand in program never
    answers, so whether its failure came back inside the budget is only how loaded the machine was."""
    for line in result.get("journal", ()):
        if line.get("zone_unknown"):
            entries = []
            for entry in line["zone_unknown"]:
                entry = {**entry, "reason": "cc_failed"} if entry["reason"] == "timeout" else entry
                if entry not in entries:
                    entries.append(entry)
            line["zone_unknown"] = sorted(entries, key=lambda e: (e["reason"], e["name"] or "", e["direction"] or ""))
    return result
