# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The owner's protected files, held read only for every shell command the hook rewrites.

The zone information point names the files that define protected code (`protected_files`, the test it makes before
any lookup). The hook hands them to the per call runner (sandbox_hook.py, `--zone-hold`), and the runner holds each one
the way it holds a control path (controls.discover `extra`). Under bubblewrap each file is bound read only and every
directory between the workspace and it is bound onto itself (controls.pin_dirs), so a script can neither write,
rename, remove nor replace the file, and cannot rename a directory above it aside to put a new file in its place.
Under Landlock the file is left out of the write rules, and the directory that holds it takes no new entries
(landlock.workspace_rules), which is the cost of that backend: a build cannot write `__pycache__` or any new file
beside a protected module. The hold sits on the file, so it applies whatever the command is and however the hook
read it. Claude Code's Write and Edit tools write from outside the per call sandbox, so an edit the person approves
still lands.

A hold by path misses two shapes of file. A symbolic link is never bound (controls.discover), and a file with a
second hard link can be written through the other name. A path that goes through a linked directory is no better.
The hook does not run a shell command silently while a protected file has one of these shapes: it asks the person
with cause `agent:zone-link-asked` and names the file (`HoldPlan.linked`). A hard linked file is still held by its
own path; a linked one cannot be.

A directory whose every entry is a protected file, or a directory of the same kind, is held as one directory. That
costs one mount where it would cost one per file, and it also refuses a new file beside them.

The set is unknown when the zone information point cannot name it: a zone file that cannot be used, or an index
that cannot be trusted or read. Then nothing new is held, the hook's reading answers `unknown` as it did before, and
the journal line of the call says why (`HoldPlan.record`).

When a command fails and its standard error shows a write refused, the runner adds a line that names the held files
(`failure_note`), so the agent and the person see a hold and not a bare permission error, and the observation bound
to the receipt (observe.py) records it.

What stays open is stated in SPEC.md: a process started without a tool call (an MCP server, a hook child, a
language server, or any child of a launched program that is not Claude Code), files that reach protected code
without defining it, a new module or package directory that shadows a protected one, and a new file that comes to
define a protected name after the index was built. The runner reports a shadowing module or package when a command
makes one (appeared_paths.py), which shows it and does not stop it.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from prismpath.kernel import causes

LINK_CAUSE = causes.ZONE_LINK_ASKED
# What the held paths may add to the rewritten command. The command reaches a shell as one argument, which Linux
# caps at 128 KiB (MAX_ARG_STRLEN), and Claude Code wraps it further, so a larger set is refused rather than cut.
MAX_HELD_TEXT = 64 * 1024
HARD_LINKED = "has"         # how the reason for a file with more than one hard link begins
MAX_NAMED = 5              # the held files a failure note names before it says how many more there are
MAX_WHY = 300
MAX_LINKED_RECORDED = 16
# what a command's standard error says when the kernel refused a write to a held file or a rename of a pinned directory
REFUSED_WRITE_TEXTS = ("Read-only file system", "Device or resource busy", "Permission denied",
                       "Operation not permitted")


@dataclass(frozen=True)
class HoldPlan:
    """What one shell command holds. `state` is `none` (no zone is declared, nothing to hold), `held` (the set is
    known) or `unknown` (the zone information point cannot name it, `why`). `held` are workspace relative
    paths, a directory with a trailing slash. `linked` are protected files a hold by path does not cover, each with its
    reason. `protected` is how many files the index says define protected code, and `lagging` how many more files
    are held because the index may not describe them as they are now and they could define a protected name."""
    state: str
    held: Tuple[str, ...] = ()
    linked: Tuple[Tuple[str, str], ...] = ()
    protected: int = 0
    why: str = ""
    lagging: int = 0

    def record(self) -> Optional[Dict[str, Any]]:
        """The journal line's `zone_hold`, or None for no zone, so a line with no zone is what it was before."""
        if self.state == "none":
            return None
        if self.state == "unknown":
            return {"state": "unknown", "why": " ".join(self.why.split())[:MAX_WHY] or "the set is not known"}
        return {"state": "held", "protected": self.protected, "lagging": self.lagging, "held": len(self.held),
                "linked": sorted(path for path, _reason in self.linked)[:MAX_LINKED_RECORDED]}

    def link_detail(self) -> str:
        """The linked files and why each is not held, for the question put to the person."""
        return "; ".join(f"{path} {reason}" for path, reason in self.linked)


NOT_DECLARED = HoldPlan("none")


def plan(zone_information_point: Any, workspace: str) -> HoldPlan:
    """The hold for one shell command in `workspace`, from the zone information point the hook read the call with
    (None when no zone information point was built, which is not known)."""
    from prismpath.information import fixed as fixed_points
    if zone_information_point is fixed_points.NO_ZONES:
        return NOT_DECLARED
    reader = getattr(zone_information_point, "protected_files", None)
    if reader is None:
        return HoldPlan("unknown", why="no zone information point could name the protected files for this call")
    try:
        files, why = reader()
    except Exception as exc:    # noqa: BLE001 - a failing zone information point names nothing, so holds nothing new
        return HoldPlan("unknown",
                        why=f"the zone information point failed to name its protected files ({type(exc).__name__})")
    if files is None:
        return HoldPlan("unknown", why=why)
    lagging = _lagging(zone_information_point)
    if lagging is None:
        return HoldPlan("unknown", why="the zone information point could not tell which files the index lags behind")
    root = os.path.realpath(workspace)
    present: Set[str] = set()
    linked: List[Tuple[str, str]] = []
    for rel in sorted(files | lagging):
        reason = link_problem(root, rel)
        if reason == "absent":
            continue
        if reason:
            linked.append((rel, reason))
        if not reason or reason.startswith(HARD_LINKED):     # a hard linked file is still held by its own path
            present.add(rel)
    unlinked = present - {path for path, _reason in linked}
    return HoldPlan("held", held=tuple(collapse(root, present, unlinked)), linked=tuple(linked), protected=len(files),
                    lagging=len(lagging - files))


def _lagging(zone_information_point: Any) -> Optional[frozenset]:
    """The files the zone information point's index may not describe as they are now and that could define a
    protected name, an empty set for a zone information point that has no index to lag (a fixed answer names no file
    at all), None when it cannot tell."""
    reader = getattr(zone_information_point, "lagging_files", None)
    if reader is None:
        return frozenset()
    try:
        files, _why = reader()
    except Exception:   # noqa: BLE001 - a failing zone information point cannot say which files lag
        return None
    return files


def name_linked(answer: Dict[str, Any], hold: HoldPlan) -> Dict[str, Any]:
    """The hook's question with the protected files that are links named after the cause, so the person sees which
    file the sandbox cannot hold. The decision and its cause stay the policy's, as the receipt records them."""
    output = dict(answer["hookSpecificOutput"])
    reason = output.get("permissionDecisionReason", "")
    output["permissionDecisionReason"] = (f"{reason} The sandbox cannot hold these protected files read only: "
                                          f"{hold.link_detail()}.")
    return {"hookSpecificOutput": output}


def check_runnable(hold: HoldPlan, fields: Iterable[str]) -> None:
    """Raise SandboxRefused, before any receipt is written, when a shell command cannot run with this hold: the held
    paths are too many to name on the command line, or a protected file is a link and the policy in force does not read
    `zone_hold`, so it cannot ask about it and the command would run with that file unheld."""
    from prismpath.agent.sandbox_hook import SandboxRefused
    if held_text_size(hold.held) > MAX_HELD_TEXT:
        raise SandboxRefused(f"the owner's zone protects {len(hold.held)} files and directories, more than a shell "
                             "command can name to the per call sandbox, so the command was not run; protect whole "
                             "modules or packages so they are held as directories")
    if hold.linked and "zone_hold" not in fields:
        raise SandboxRefused(f"a protected file cannot be held read only ({hold.link_detail()}) and the recorded "
                             "policy does not read zone_hold, so it cannot ask about it; the command was not run. "
                             "Record a current starter or add the zone_hold rule")


def link_problem(root: str, rel: str) -> str:
    """Why a hold by path does not cover the file `rel` below `root`: '' when it does, `absent` when there is no
    such file, else a reason the person is shown."""
    path = os.path.join(root, rel)
    try:
        status = os.lstat(path)
    except OSError:
        return "absent"
    if stat.S_ISLNK(status.st_mode):
        return "is a symbolic link"
    if os.path.realpath(path) != path:
        return "goes through a linked directory"
    if not stat.S_ISREG(status.st_mode):
        return "is not a plain file"
    if status.st_nlink != 1:
        return f"{HARD_LINKED} {status.st_nlink} hard links, so another name could write it"
    return ""


def collapse(root: str, files: Set[str], whole: Set[str]) -> List[str]:
    """`files` as the paths to hold, with every directory whose entries are all in `whole` (protected files a hold
    by path covers) or are directories of the same kind held as one directory, slash ended. The workspace root
    is never one, since holding it would hold the whole project."""
    directories: Set[str] = set()
    for rel in whole:
        parent = os.path.dirname(rel)
        while parent:
            directories.add(parent)
            parent = os.path.dirname(parent)
    complete: Set[str] = set()
    for directory in sorted(directories, key=lambda name: name.count("/"), reverse=True):
        if _complete(root, directory, whole, complete):
            complete.add(directory)
    held = [directory + "/" for directory in sorted(complete) if not _under(directory, complete)]
    held += [rel for rel in sorted(files) if not _under(rel, complete)]
    return held


def _complete(root: str, directory: str, whole: Set[str], complete: Set[str]) -> bool:
    """Whether every entry of `directory` is a protected file a hold covers or a directory already found complete."""
    try:
        with os.scandir(os.path.join(root, directory)) as entries:
            names = [(entry.name, entry.is_symlink(), entry.is_dir(follow_symlinks=False)) for entry in entries]
    except OSError:
        return False
    if not names:
        return False
    for name, is_link, is_dir in names:
        rel = f"{directory}/{name}"
        if is_link or not (rel in complete if is_dir else rel in whole):
            return False
    return True


def _under(rel: str, directories: Set[str]) -> bool:
    parent = os.path.dirname(rel)
    while parent:
        if parent in directories:
            return True
        parent = os.path.dirname(parent)
    return False


def held_text_size(held: Sequence[str]) -> int:
    """About what `held` adds to the rewritten command: each path, its flag and the quoting around it."""
    return sum(len(rel) + len(" --zone-hold ''") for rel in held)


def control_paths(workspace: str, held: Iterable[str]) -> List[str]:
    """The runner's absolute control paths for the workspace relative `held`. Raises ValueError for one that is not
    a plain relative path below the workspace, so a forged argument holds nothing outside it and runs nothing."""
    out = []
    for rel in held:
        directory = rel.endswith("/")
        normal = os.path.normpath(rel)
        if not rel or os.path.isabs(rel) or normal in (".", "..") or normal.startswith("../"):
            raise ValueError(f"{rel!r} is not a path below the workspace")
        out.append(os.path.join(workspace, normal) + ("/" if directory else ""))
    return out


def failure_note(held: Sequence[str], stderr: bytes, returncode: int) -> bytes:
    """A line for standard error when a command failed and said a write was refused while protected files were
    held, naming the held files its error text names, else the first few held. Empty otherwise."""
    if returncode == 0 or not held:
        return b""
    text = stderr.decode("utf-8", "replace")
    if not any(refused in text for refused in REFUSED_WRITE_TEXTS):
        return b""
    named = [rel for rel in held if rel.rstrip("/") in text or os.path.basename(rel.rstrip("/")) in text]
    shown = named or list(held)
    listed = ", ".join(shown[:MAX_NAMED]) + (f" and {len(shown) - MAX_NAMED} more" if len(shown) > MAX_NAMED else "")
    pronoun = "it" if len(shown) == 1 else "them"
    return (f"PrismPath holds {listed} read only for shell commands because the owner's zone protects {pronoun}; "
            "change a protected file with the Write or Edit tool, which asks the person\n").encode("utf-8")
