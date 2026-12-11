# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the zone hold plan, so the Rust port is held to the Python plan.

`zone_hold.plan` names, for one shell command, the protected files the per call sandbox holds read only: from the
files the zone information point protects and the files its index may lag behind, over a workspace tree that may hold
links. Each case is a tree (directories, files, symbolic links and hard links, all under `{root}`, which the reader
builds in a temporary directory), a zone information point, and what the plan said. A tree is built from a seed, so the
corpus is the same whenever it is written. The file also holds the pure parts of the module: the check that a hold can be
named to the runner, the question's added words, the runner's control paths, and the note on a refused write.

    python prismpath/portable/gen_zone_hold_fixtures.py  ->  conformance/zone_hold.json
"""
from __future__ import annotations

import json
import os
import random
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from prismpath.agent import sandbox_hook, zone_hold  # noqa: E402
from prismpath.information import fixed as fixed_points  # noqa: E402

OUT = HERE / "conformance" / "zone_hold.json"
SEED = 20261211
RANDOM_CASES = 150
WORKSPACE = "work"


class Names:
    """A zone information point that names its files: the stand in for the Context Cloud adapter."""

    def __init__(self, spec: Dict[str, Any]):
        self.spec = spec
        lagging = spec["lagging"]["kind"]
        if lagging != "absent":
            self.lagging_files = self._lagging

    def protected_files(self):
        if self.spec.get("raises"):
            raise RuntimeError("the index is gone")
        files = self.spec["files"]
        return (frozenset(files) if files is not None else None), self.spec["why"]

    def _lagging(self):
        lagging = self.spec["lagging"]
        if lagging["kind"] == "raises":
            raise RuntimeError("cannot tell")
        if lagging["kind"] == "unknown":
            return None, "the index is being built"
        return frozenset(lagging["files"]), ""


class Unreadable:
    """An information point with no way to name its files."""


def _information_point(spec: Dict[str, Any]) -> Any:
    kind = spec["kind"]
    if kind == "undeclared":
        return fixed_points.NO_ZONES
    if kind == "fixed":
        return fixed_points.fixed(spec["answer"])
    if kind == "absent":
        return None
    if kind == "unreadable":
        return Unreadable()
    return Names(spec)


def _build(root: Path, tree: List[Dict[str, str]]) -> None:
    for entry in tree:
        path = root / entry["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        if entry["kind"] == "dir":
            path.mkdir(exist_ok=True)
        elif entry["kind"] == "file":
            path.write_text("x\n", encoding="utf-8")
        elif entry["kind"] == "symlink":
            os.symlink(entry["target"].replace("{root}", str(root)), path)
        elif entry["kind"] == "hardlink":
            os.link(root / entry["of"], path)


def _plan_answer(spec: Dict[str, Any], tree: List[Dict[str, str]]) -> Dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="pp-zone-hold-")).resolve()
    try:
        (root / WORKSPACE).mkdir()
        _build(root, tree)
        plan = zone_hold.plan(_information_point(spec), str(root / WORKSPACE))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return {"state": plan.state, "held": list(plan.held), "linked": [list(pair) for pair in plan.linked],
            "protected": plan.protected, "why": plan.why, "lagging": plan.lagging, "record": plan.record(),
            "link_detail": plan.link_detail()}


def _names(files, why="the index cannot be read", lagging=None, raises=False) -> Dict[str, Any]:
    return {"kind": "names", "files": None if files is None else sorted(files), "why": why, "raises": raises,
            "lagging": lagging or {"kind": "absent"}}


def _file(path: str) -> Dict[str, str]:
    return {"path": f"{WORKSPACE}/{path}", "kind": "file"}


def _dir(path: str) -> Dict[str, str]:
    return {"path": f"{WORKSPACE}/{path}", "kind": "dir"}


def _link(path: str, target: str) -> Dict[str, str]:
    return {"path": f"{WORKSPACE}/{path}", "kind": "symlink", "target": target}


def _hard(path: str, of: str) -> Dict[str, str]:
    return {"path": f"{WORKSPACE}/{path}", "kind": "hardlink", "of": f"{WORKSPACE}/{of}"}


def _handwritten() -> List[Dict[str, Any]]:
    package = [_dir("pkg"), _file("pkg/a.py"), _file("pkg/b.py"), _dir("pkg/sub"), _file("pkg/sub/c.py")]
    cases = [
        ("no zone is declared", [], {"kind": "undeclared"}),
        ("a fixed answer none protects nothing", package, {"kind": "fixed", "answer": "none"}),
        ("a fixed answer protected cannot name its files", package, {"kind": "fixed", "answer": "protected"}),
        ("a fixed answer unknown cannot name its files", package, {"kind": "fixed", "answer": "unknown"}),
        ("no information point at all", package, {"kind": "absent"}),
        ("an information point with no reader", package, {"kind": "unreadable"}),
        ("an information point that fails", package, _names(["pkg/a.py"], raises=True)),
        ("an index that is not trusted", package, _names(None, why="the index   is stale\n  since monday")),
        ("an index that is not trusted and gives no reason", package, _names(None, why="")),
        ("a reason longer than the journal keeps", package, _names(None, why="word " * 200)),
        ("one file", package, _names(["pkg/a.py"])),
        ("a directory whose entries are all protected", package, _names(["pkg/a.py", "pkg/b.py", "pkg/sub/c.py"])),
        ("a directory with an entry that is not protected", package, _names(["pkg/a.py", "pkg/sub/c.py"])),
        ("a file that is absent", package, _names(["pkg/a.py", "pkg/gone.py"])),
        ("only absent files", package, _names(["gone.py"])),
        ("an empty directory is never complete", [_dir("pkg"), _dir("pkg/empty"), _file("pkg/a.py")], _names(["pkg/a.py"])),
        ("the workspace root is never held as one directory", [_file("only.py")], _names(["only.py"])),
        ("a symbolic link is named and never held", package + [_link("pkg/l.py", "a.py")], _names(["pkg/a.py", "pkg/l.py"])),
        ("a link inside a directory stops it being held whole",
         package + [_link("pkg/l.py", "a.py")], _names(["pkg/a.py", "pkg/b.py", "pkg/sub/c.py"])),
        ("a path through a linked directory", package + [_link("alias", "pkg")], _names(["alias/a.py"])),
        ("a hard linked file is held and named", package + [_hard("pkg/h.py", "pkg/a.py")], _names(["pkg/a.py", "pkg/h.py"])),
        ("a protected name that is a directory", package, _names(["pkg", "pkg/a.py"])),
        ("a protected name that is not a plain file", [_dir("d"), _link("dangling", "nowhere")], _names(["d", "dangling"])),
        ("lagging files are held too", package, _names(["pkg/a.py"], lagging={"kind": "files", "files": ["pkg/b.py", "pkg/a.py"]})),
        ("lagging files that complete a directory", package,
         _names(["pkg/a.py"], lagging={"kind": "files", "files": ["pkg/b.py", "pkg/sub/c.py"]})),
        ("an index that cannot say which files lag", package, _names(["pkg/a.py"], lagging={"kind": "unknown"})),
        ("an index that fails when asked which files lag", package, _names(["pkg/a.py"], lagging={"kind": "raises"})),
        ("a dotted path", package, _names(["pkg/./a.py", "pkg/../pkg/b.py"])),
        ("non ASCII names", [_dir("é"), _file("é/ü.py"), _file("日本.py")], _names(["é/ü.py", "日本.py"])),
        ("more linked files than a journal line names",
         [_file(f"f{index:02d}.py") for index in range(20)] + [_link(f"l{index:02d}.py", "f00.py") for index in range(20)],
         _names([f"l{index:02d}.py" for index in range(20)])),
    ]
    return [{"name": name, "tree": tree, "information_point": information_point} for name, tree, information_point in cases]


def _random_cases() -> List[Dict[str, Any]]:
    chooser = random.Random(SEED)
    out = []
    for index in range(RANDOM_CASES):
        directories = ["."] + [f"d{number}" for number in range(chooser.randint(1, 4))]
        tree = [_dir(name) for name in directories if name != "."]
        for name in directories:
            if name != "." and chooser.random() < 0.3:
                tree.append(_dir(f"{name}/inner"))
                directories.append(f"{name}/inner")
        files = []
        for _ in range(chooser.randint(2, 9)):
            directory = chooser.choice(directories)
            path = f"f{len(files)}.py" if directory == "." else f"{directory}/f{len(files)}.py"
            tree.append(_file(path))
            files.append(path)
        for number in range(chooser.randint(0, 3)):
            kind = chooser.choice(("link", "hard", "dirlink", "dangling", "outside"))
            directory = chooser.choice(directories)
            name = f"x{number}" if directory == "." else f"{directory}/x{number}"
            if kind == "link":
                tree.append(_link(name, chooser.choice(files)))
            elif kind == "hard":
                tree.append(_hard(name, chooser.choice(files)))
            elif kind == "dirlink":
                tree.append(_link(name, chooser.choice(directories) if directories != ["."] else "."))
            elif kind == "dangling":
                tree.append(_link(name, "nowhere"))
            else:
                tree.append(_link(name, "{root}"))
            files.append(name)
        named = [path for path in files if chooser.random() < 0.55]
        if chooser.random() < 0.2:
            named.append("absent.py")
        if chooser.random() < 0.15:
            named += [path for path in files if path.startswith(directories[-1] + "/")]
        lagging = chooser.choice(({"kind": "absent"}, {"kind": "files", "files": sorted(chooser.sample(files, min(2, len(files))))},
                                  {"kind": "files", "files": []}))
        out.append({"name": f"generated-{index:03d}", "tree": tree, "information_point": _names(set(named), lagging=lagging)})
    return out


def _plan_cases() -> List[Dict[str, Any]]:
    return [{**case, "answer": _plan_answer(case["information_point"], case["tree"])} for case in _handwritten() + _random_cases()]


def _expand(held: List[Any]) -> List[str]:
    out: List[str] = []
    for item in held:
        out += [f"{item['fill']}{number}" for number in range(item["count"])] if isinstance(item, dict) else [item]
    return out


CHECK_CASES = [
    {"name": "a small hold", "held": ["a.py", "pkg/"], "linked": [], "fields": ["tool"]},
    {"name": "a hold just inside the limit", "held": [{"fill": "directory/protected_module_", "count": 1300}], "linked": [], "fields": []},
    {"name": "a hold past the limit", "held": [{"fill": "directory/protected_module_", "count": 2500}], "linked": [], "fields": []},
    {"name": "a link and a policy that reads zone_hold", "held": ["a.py"], "linked": [["l.py", "is a symbolic link"]], "fields": ["zone_hold"]},
    {"name": "a link and a policy that does not", "held": ["a.py"], "linked": [["l.py", "is a symbolic link"], ["m.py", "has 2 hard links, so another name could write it"]], "fields": ["tool"]},
    {"name": "the limit is checked before the link", "held": [{"fill": "directory/protected_module_", "count": 2500}], "linked": [["l.py", "is a symbolic link"]], "fields": []},
    {"name": "non ASCII paths are counted as characters", "held": [{"fill": "日本語のディレクトリ/保護されたモジュール_", "count": 1500}], "linked": [], "fields": []},
]


def _check_cases() -> List[Dict[str, Any]]:
    out = []
    for case in CHECK_CASES:
        hold = zone_hold.HoldPlan("held", held=tuple(_expand(case["held"])), linked=tuple(tuple(pair) for pair in case["linked"]))
        try:
            zone_hold.check_runnable(hold, case["fields"])
            answer = None
        except sandbox_hook.SandboxRefused as refused:
            answer = str(refused)
        out.append({**case, "answer": answer, "size": zone_hold.held_text_size(hold.held)})
    return out


LINK_CASES = [
    {"reason": "PrismPath asks you to decide this call: cause 135 agent:zone-link-asked. Receipt 3 of session s. If you approve it, it runs inside the PrismPath sandbox.",
     "linked": [["a.py", "is a symbolic link"], ["b.py", "has 2 hard links, so another name could write it"]]},
    {"reason": "", "linked": [["é.py", "goes through a linked directory"]]},
]


def _link_cases() -> List[Dict[str, Any]]:
    out = []
    for case in LINK_CASES:
        hold = zone_hold.HoldPlan("held", linked=tuple(tuple(pair) for pair in case["linked"]))
        answer = {"hookSpecificOutput": {"permissionDecisionReason": case["reason"], "permissionDecision": "ask"}}
        named = zone_hold.name_linked(answer, hold)["hookSpecificOutput"]["permissionDecisionReason"]
        out.append({**case, "answer": named})
    return out


CONTROL_CASES = [
    {"workspace": "/w", "held": ["a.py", "pkg/", "pkg/sub/c.py"]},
    {"workspace": "/w/", "held": ["a//b.py", "x/./y/", "p/../q.py"]},
    {"workspace": "/w", "held": ["../up.py"]}, {"workspace": "/w", "held": ["/abs.py"]},
    {"workspace": "/w", "held": ["a.py", ""]}, {"workspace": "/w", "held": ["."]}, {"workspace": "/w", "held": [".."]},
    {"workspace": "/w", "held": ["p/../../out"]}, {"workspace": "/w", "held": ["dir/.."]}, {"workspace": "/w", "held": ["é/日本.py"]},
    {"workspace": "/w", "held": ["it's.py"]},
]


def _control_cases() -> List[Dict[str, Any]]:
    out = []
    for case in CONTROL_CASES:
        try:
            answer: Any = {"paths": zone_hold.control_paths(case["workspace"], case["held"])}
        except ValueError as error:
            answer = {"error": str(error)}
        out.append({**case, "answer": answer})
    return out


NOTE_CASES = [
    {"held": ["a.py", "pkg/"], "stderr": b"touch: cannot touch 'pkg/new': Read-only file system\n", "returncode": 1},
    {"held": ["a.py", "pkg/"], "stderr": b"rm: cannot remove 'a.py': Permission denied\n", "returncode": 1},
    {"held": ["a.py", "pkg/"], "stderr": b"Operation not permitted", "returncode": 126},
    {"held": ["a.py", "pkg/"], "stderr": b"some other error", "returncode": 1},
    {"held": ["a.py"], "stderr": b"Permission denied: a.py", "returncode": 0},
    {"held": [], "stderr": b"Permission denied", "returncode": 1},
    {"held": ["a.py", "pkg/", "m1.py", "m2.py", "m3.py", "m4.py", "m5.py"], "stderr": b"Device or resource busy", "returncode": 2},
    {"held": ["a.py", "pkg/", "m1.py", "m2.py", "m3.py", "m4.py", "m5.py"], "stderr": b"Permission denied: a.py pkg m1.py m2.py m3.py m4.py m5.py", "returncode": 2},
    {"held": ["src/one.py"], "stderr": b"cannot write one.py: Read-only file system", "returncode": 1},
    {"held": ["src/one.py", "src/two.py"], "stderr": b"\xff\xfe Read-only file system two.py", "returncode": -9},
]


def _note_cases() -> List[Dict[str, Any]]:
    out = []
    for case in NOTE_CASES:
        note = zone_hold.failure_note(case["held"], case["stderr"], case["returncode"])
        out.append({"held": case["held"], "stderr_hex": case["stderr"].hex(), "returncode": case["returncode"], "answer_hex": note.hex()})
    return out


def build() -> Dict[str, Any]:
    return {
        "about": "the zone hold plan and its pure parts, from prismpath/portable/gen_zone_hold_fixtures.py",
        "workspace": WORKSPACE,
        "plan": _plan_cases(),
        "check_runnable": _check_cases(),
        "name_linked": _link_cases(),
        "control_paths": _control_cases(),
        "failure_note": _note_cases(),
    }


def main() -> int:
    OUT.write_text(json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
