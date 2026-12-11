# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The workspace's control paths, found in one place for every layer that has to keep them read only.

A control path is a file or directory whose content the agent harness reads as instructions or hooks, or that holds a
fact the policy relies on: the zone index (`.contextcloud/` by default, named by the signed zone file, zones.py), which
`discover` takes as `extra` and the hook reads off the zone information point's `control_paths`. The fixed ones are `.claude/`, `.mcp.json`, CLAUDE.md, CLAUDE.local.md and AGENTS.md at any depth (placeholders are created only at the workspace root, never for missing nested ones), `.git` when it is a file
(a gitdir pointer), `.gitmodules`, the git control files and trees under `.git/`, `.git/worktrees/*/` and
`.git/modules/*/` (`config`, `config.worktree`, `commondir`, `gitdir`, `objects/info/alternates`,
`objects/info/http-alternates`, `shallow`, `hooks/`, `info/`, `branches/`, `remotes/`, `refs/replace/`), and workspace
tool configuration files (`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.pnpmfile.cjs`, `.cargo/config`, `.cargo/config.toml`,
`.vscode/{settings,tasks,launch,extensions}.json`, `.envrc`, `.pre-commit-config.yaml`, `pip.conf`, `pip.ini`,
`.pypirc`, `pyvenv.cfg`, `.idea/workspace.xml`, `uv.toml`, `rust-toolchain`, `rust-toolchain.toml`, `.gdbinit`,
`.gdbearlyinit`, `.vimrc`, `.exrc`, `.gvimrc`, `sitecustomize.py`, `usercustomize.py`; the classifier's
`CONTROL_NAMES`, `GIT_CONTROL_FILES`, `GIT_CONTROL_TREES`, `TOOL_CONTROL_NAMES`, `TOOL_CONTROL_FILES` and walkers
decide which names count, so this list cannot drift from the hook's own rule). The
launcher binds them read only over the writable workspace for the whole run (launcher.prepare_controls), and the per
call sandbox does so for each call, with bubblewrap by a bind mount and with Landlock by leaving them out of the write
rules (landlock.py, `workspace_rules`), because a Landlock rule can only add access to a tree, never take it away.

A read only bind holds a file's content but not its name: a directory above a bound file can still be renamed, and a
script that renames `.git` aside and makes a new one has planted a git configuration the owner's next `git status`
runs. So bubblewrap also binds every directory between the workspace root and a control path, and every git
directory, onto itself (`pins`), read write, before the read only binds. A directory that is a mount point cannot be
renamed, moved or removed, and what is inside it stays as writable as it was. Landlock needs no pins: a directory with
a control path below it takes no new entries and loses none (landlock.py, `workspace_rules`).

`discover` only looks. It returns every control path that exists (a link is never bound, and its target is bound
in its place when that lies below the workspace, `held_path`) and what would have to be
created to bind the root ones that are missing, so that a script cannot create `.claude/settings.json` where there is
none. `Controls` records what a caller created, to remove what is still empty afterwards. What it creates is also
written to a marker file in a private directory outside the workspace (`marker_dir`), named for the workspace and the
creating process, so that a run that was killed before it could clean up is cleaned up by the next one (`sweep_stale`).
The sweep removes only what a marker lists, only while it is still empty, and only when the process that wrote the
marker is gone. A file or directory that someone else made, or that has content, is never touched.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from prismpath.reading import classifier

ROOT_CONTROL_NAMES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md")
_COMMONDIR_PLACEHOLDERS = (b".\n", b"../..\n")


def _removable_file(path: Path) -> bool:
    """True when `path` is still an empty placeholder or a commondir placeholder PrismPath created."""
    size = path.stat().st_size
    if size == 0:
        return True
    if path.name == "commondir" and size <= 8:
        return path.read_bytes() in _COMMONDIR_PLACEHOLDERS
    return False


@dataclass
class Controls:
    """The workspace's control paths: what to bind read only, and what the caller created to bind it."""
    binds: List[str] = field(default_factory=list)
    created_files: List[Path] = field(default_factory=list)
    created_dirs: List[Path] = field(default_factory=list)
    marker: Optional[Path] = None
    pins: List[str] = field(default_factory=list)

    def remove_created(self) -> None:
        for path in self.created_files:
            try:
                if path.is_file() and not path.is_symlink() and _removable_file(path):
                    path.unlink()
            except OSError:
                pass
        for path in reversed(self.created_dirs):
            try:
                path.rmdir()
            except OSError:
                pass
        if self.marker is not None:
            try:
                self.marker.unlink()
            except OSError:
                pass
            self.marker = None


def marker_dir() -> Path:
    """The private directory the markers live in, outside every workspace."""
    return Path(tempfile.gettempdir()) / f"prismpath-controls-{os.getuid()}"


def _workspace_key(workspace: Path) -> str:
    return hashlib.sha256(os.path.realpath(workspace).encode("utf-8", "surrogateescape")).hexdigest()[:24]


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _private(directory: Path) -> bool:
    """Whether the marker directory is a real directory this user owns that no one else can write or read. Anything
    else (a link, another user's directory made first in a shared temp, a loose mode) is not trusted with markers."""
    try:
        st = os.lstat(directory)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077


def _sweepable(workspace: Path, extra: Sequence[str] = ()) -> set:
    """The only paths a sweep may remove: the control paths `discover` can create at this workspace's root, in its
    tool config directories, in existing `.venv`/`venv`, and in its `.git` (never `.git` itself), whatever a marker
    says."""
    root = Path(os.path.realpath(workspace))
    names = [root / n for n in (".claude", ".mcp.json", ".gitmodules") + ROOT_CONTROL_NAMES]
    tool_files = [root / n for n in classifier.TOOL_CONTROL_NAMES if n not in classifier.TOOL_PLACEHOLDER_SKIP]
    tool_dirs = [root / d for d in classifier.TOOL_CONTROL_DIRS]
    tool_sub_files = [root / f for f in classifier.TOOL_CONTROL_FILES]
    venv_files = [root / v / n for v in (".venv", "venv") for n in ("pip.conf", "pip.ini")]
    named = [Path(os.path.realpath(Path(e.rstrip("/")).parent)) / Path(e.rstrip("/")).name for e in extra]
    git_paths: List[Path] = []
    git_root = root / ".git"
    gitdirs = [git_root] + [sub for sub, _is_wt in classifier.git_sub_dirs(git_root)]
    for gitdir in gitdirs:
        git_paths.extend(gitdir / name for name in classifier.GIT_CONTROL_FILES)
        git_paths.extend(gitdir / tree for tree in classifier.GIT_CONTROL_TREES)
        git_paths.extend(gitdir / anc for anc in classifier.GIT_CONTROL_ANCESTORS)
    return set(names + tool_files + tool_dirs + tool_sub_files + venv_files + named + git_paths)


def _in(path: Path, allowed: set) -> bool:
    return Path(os.path.realpath(path.parent)) / path.name in allowed


def sweep_stale(workspace: Path, directory: Optional[Path] = None, extra: Sequence[str] = ()) -> None:
    """Remove what an earlier run of this workspace created and did not clean up, when it is provably still ours: a
    marker in the private marker directory, written by a process that no longer exists, lists it, it is one of the
    workspace's own control paths, and it is still an empty file or an empty directory."""
    directory = directory or marker_dir()
    if not _private(directory):
        return
    key = _workspace_key(workspace)
    allowed = _sweepable(workspace, extra)
    try:
        markers = [m for m in directory.iterdir() if m.name.startswith(key + ".") and m.name.endswith(".json")]
    except OSError:
        return
    for marker in markers:
        try:
            record = json.loads(marker.read_text(encoding="utf-8"))
            pid = int(record["pid"])
            if pid == os.getpid() or _alive(pid):
                continue
            Controls(created_files=[Path(p) for p in record["files"] if _in(Path(p), allowed)],
                     created_dirs=[Path(p) for p in record["dirs"] if _in(Path(p), allowed)]).remove_created()
        except (OSError, ValueError, KeyError, TypeError):
            pass
        try:
            marker.unlink()
        except OSError:
            pass


def _write_marker(out: "Controls", workspace: Path, directory: Optional[Path], files, dirs) -> None:
    """Record, before it is created, what is about to be, so that a crash cannot lose it."""
    directory = directory or marker_dir()
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not _private(directory):
            out.marker = None
            return
        if out.marker is None:
            out.marker = directory / f"{_workspace_key(workspace)}.{os.getpid()}.{id(out):x}.json"
        out.marker.write_text(json.dumps({"pid": os.getpid(), "workspace": str(workspace),
                                          "files": [str(p) for p in files], "dirs": [str(p) for p in dirs]}), encoding="utf-8")
    except OSError:
        out.marker = None       # no marker means no later sweep, and the caller still removes its own


@dataclass
class Found:
    """`binds` are the control paths to protect (existing ones and the ones `create_*` would make), `create_files` and
    `create_dirs` are the root and git ones that are missing, and `seed_bytes` holds non-empty placeholder bytes
    (`.\\n` for a missing `commondir`, so git keeps working while the bind holds it read only). `pins` are the
    directories to bind onto themselves so that they cannot be renamed (`pin_dirs`), parents first."""
    binds: List[str] = field(default_factory=list)
    create_files: List[Path] = field(default_factory=list)
    create_dirs: List[Path] = field(default_factory=list)
    seed_bytes: Dict[Path, bytes] = field(default_factory=dict)
    workspace: str = ""
    pins: List[str] = field(default_factory=list)


def _discover_gitdir(gitdir: Path, found: Found, is_worktree: bool = False) -> None:
    """Collect every git control file and tree under `gitdir` (`.git`, a linked worktree, or a submodule gitdir),
    scheduling missing ones to be materialized so bubblewrap can bind them read only."""
    def bind(path: Path) -> None:
        if not path.is_symlink():
            found.binds.append(str(path))

    def ensure_parent(parent: Path) -> bool:
        if parent == gitdir:
            return True
        if parent.is_symlink():
            return False
        if parent.is_dir():
            return True
        if os.path.lexists(parent):
            return False
        if not ensure_parent(parent.parent):
            return False
        if parent not in found.create_dirs:
            found.create_dirs.append(parent)
        return True

    def ensure_file(rel: str, seed: Optional[bytes] = None) -> None:
        path = gitdir / rel
        if path.is_symlink():
            return
        if not os.path.lexists(path):
            if not ensure_parent(path.parent):
                return
            if path not in found.create_files:
                found.create_files.append(path)
            if seed is not None:
                found.seed_bytes[path] = seed
        bind(path)

    def ensure_dir(rel: str) -> None:
        path = gitdir / rel
        if path.is_symlink():
            return
        if not os.path.lexists(path):
            if not ensure_parent(path.parent):
                return
            if path not in found.create_dirs:
                found.create_dirs.append(path)
        bind(path)

    for name in classifier.GIT_CONTROL_FILES:
        if name == "gitdir" and not is_worktree and not os.path.lexists(gitdir / name):
            continue        # `gitdir` lives in linked worktrees; protect in main `.git` only if already present
        if is_worktree and name.startswith("objects/") and not (gitdir / "objects").is_dir():
            continue        # linked worktrees share the common object store
        seed = (b"../..\n" if is_worktree else b".\n") if name == "commondir" else None
        ensure_file(name, seed=seed)

    for tree in classifier.GIT_CONTROL_TREES:
        if is_worktree and tree.startswith("refs/") and not (gitdir / "refs").is_dir():
            continue
        ensure_dir(tree)

    if not is_worktree:
        worktrees = gitdir / "worktrees"
        if not os.path.lexists(worktrees):
            ensure_dir("worktrees")
        elif worktrees.is_dir() and not worktrees.is_symlink():
            wt_dirs = [p for p in sorted(worktrees.iterdir(), key=lambda p: p.name)
                       if p.is_dir() and not p.is_symlink()]
            if not wt_dirs:
                bind(worktrees)
            else:
                for wt in wt_dirs:
                    _discover_gitdir(wt, found, is_worktree=True)

        modules = gitdir / "modules"
        if not os.path.lexists(modules):
            ensure_dir("modules")
        elif modules.is_dir() and not modules.is_symlink():
            sub_mods = [sub for sub, is_wt in classifier.git_sub_dirs(gitdir)
                        if not is_wt and str(sub).startswith(str(modules).rstrip("/") + "/")]
            if not sub_mods:
                bind(modules)
            else:
                for sub in sub_mods:
                    _discover_gitdir(sub, found, is_worktree=False)


def extra_path(named: str, workspace: Path):
    """(the path, its parent) of an extra control path when it names something directly or deeper below the workspace,
    else (None, None): one outside is left to the sandbox's own read only view. A directory is named with a trailing
    slash."""
    path = Path(named.rstrip("/") or "/")
    parent = Path(os.path.realpath(path.parent))
    root = os.path.realpath(workspace).rstrip("/") + "/"
    if not (str(parent).rstrip("/") + "/").startswith(root):
        return None, None
    return path, parent


def held_path(path: Path, workspace: Path) -> Optional[str]:
    """What a bind holds for the control path `path`: the path itself, or for a symbolic link the target it resolves
    to when that exists strictly below the workspace, so a `.claude` that links to another directory of the workspace
    is held where its content lives. A link to a target outside the workspace, or to nothing, gives None and is left
    to the sandbox's own view of that place, since binding an outside path in would show the command something the
    profile does not mount. The link itself cannot be bound, so a command can still replace it, which the runner
    reports (appeared_paths.py)."""
    if not path.is_symlink():
        return str(path)
    target = os.path.realpath(path)
    root = os.path.realpath(workspace).rstrip("/") + "/"
    return target if target.startswith(root) and os.path.exists(target) else None


def _discover_tool_configs(workspace: Path, existing: Dict[str, str], found: Found) -> None:
    """Collect the tool configuration files that already exist at the root, inside tool config directories and inside
    an existing `.venv` or `venv`, so bwrap holds them read only. It creates no placeholder for a missing one: dozens of
    empty files in the owner's tree on every call would themselves change what the owner's tools do, and a placeholder
    at the root would not stop one being created deeper. The hook refuses a Write or Edit of one at any depth; a shell
    command that creates a new one inside the sandbox is a stated limit (SPEC.md),
    which the runner reports on the call's observation (appeared_paths.py)."""
    def bind(path: Path) -> None:
        held = held_path(path, workspace)
        if held is not None:
            found.binds.append(held)

    for name in classifier.TOOL_CONTROL_NAMES:
        folded = classifier.fold(name)
        if folded in existing:
            bind(workspace / existing[folded])

    tool_files_by_dir: Dict[str, List[str]] = {}
    for entry in classifier.TOOL_CONTROL_FILES:
        parent_name, child_name = entry.split("/", 1)
        tool_files_by_dir.setdefault(parent_name, []).append(child_name)

    for dir_name, children in tool_files_by_dir.items():
        folded_dir = classifier.fold(dir_name)
        if folded_dir not in existing:
            continue
        linked = held_path(workspace / existing[folded_dir], workspace)
        if linked is None or not os.path.isdir(linked):
            continue
        parent_path = Path(linked)
        if dir_name == ".cargo" or on_read_only_mount(str(parent_path)):
            # Holding `.cargo/` itself read only protects existing `config.toml` without creating an empty
            # `.cargo/config` that Cargo would load instead of `config.toml`, and a directory already on a
            # read only mount (such as an empty directory bound by the outer launcher) needs no child placeholders.
            bind(parent_path)
            continue
        try:
            sub_existing = {classifier.fold(n): n for n in sorted(os.listdir(parent_path), key=os.fsencode)}
        except OSError:
            continue
        for child in children:
            folded_child = classifier.fold(child)
            if folded_child in sub_existing:
                bind(parent_path / sub_existing[folded_child])

    for venv_name in (".venv", "venv"):
        actual_venv = existing.get(venv_name)
        if not actual_venv:
            continue
        venv_path = workspace / actual_venv
        if venv_path.is_symlink() or not venv_path.is_dir():
            continue
        try:
            venv_entries = {classifier.fold(n): n for n in sorted(os.listdir(venv_path), key=os.fsencode)}
        except OSError:
            continue
        if "pyvenv.cfg" in venv_entries:
            bind(venv_path / venv_entries["pyvenv.cfg"])
        for pip_cfg in ("pip.conf", "pip.ini"):
            if pip_cfg in venv_entries:
                bind(venv_path / venv_entries[pip_cfg])


def discover(workspace: Path, extra: Sequence[str] = ()) -> Found:
    """Look at `workspace` and list its control paths, creating nothing. `extra` are further control paths the owner's
    signed files name (the directory of the zone index, zones.py `control_paths`): each one that exists below the
    workspace is bound like the fixed ones, and one outside the workspace is left to the sandbox's own read only view."""
    workspace = Path(workspace)
    found = Found(workspace=str(workspace))

    def bind(path: Path) -> None:
        held = held_path(path, workspace)
        if held is not None:
            found.binds.append(held)

    existing = {classifier.fold(n): n for n in sorted(os.listdir(workspace), key=os.fsencode)}
    for name in (".claude", ".mcp.json") + ROOT_CONTROL_NAMES:
        if classifier.fold(name) not in existing:
            path = workspace / name
            (found.create_dirs if name == ".claude" else found.create_files).append(path)
            existing[classifier.fold(name)] = name
        bind(workspace / existing[classifier.fold(name)])
    _discover_tool_configs(workspace, existing, found)
    git_name = existing.get(".git")
    git = (workspace / git_name) if git_name else (workspace / ".git")
    if git_name and not git.is_symlink() and (git.is_dir() or git.is_file()):
        if ".gitmodules" not in existing:
            gm = workspace / ".gitmodules"
            found.create_files.append(gm)
            existing[".gitmodules"] = ".gitmodules"
        bind(workspace / existing[".gitmodules"])
        if git.is_file():
            bind(git)
        else:
            _discover_gitdir(git, found, is_worktree=False)
    elif ".gitmodules" in existing:
        bind(workspace / existing[".gitmodules"])
    for named in extra:
        path, parent = extra_path(named, workspace)
        if path is None:
            continue
        if not os.path.lexists(path):       # a missing one is made empty to be bound, as a missing `.claude/` is
            if not parent.is_dir():
                continue
            (found.create_dirs if named.endswith("/") else found.create_files).append(path)
        bind(path)
    bound_dirs = set(found.binds)
    for hit in classifier.walk_names(str(workspace)):
        path = Path(hit)
        if path.parent != workspace and not any(str(parent) in bound_dirs for parent in path.parents):
            bind(path)
    found.binds = list(dict.fromkeys(found.binds))
    gitdirs: List[Path] = []
    if git_name and git.is_dir() and not git.is_symlink():
        gitdirs = [git] + [sub for sub, _is_wt in classifier.git_sub_dirs(git)]
    found.pins = pin_dirs(workspace, found.binds, gitdirs)
    return found


def pin_dirs(workspace: Path, binds: Sequence[str], gitdirs: Sequence[Path] = ()) -> List[str]:
    """The directories bubblewrap binds onto themselves so that none can be renamed, moved or removed from inside the
    sandbox: every directory strictly between the workspace root and a path of `binds`, and every directory of
    `gitdirs` (the git directory, its linked worktree and submodule git directories) with those between it and the
    root, so that `.git` is held even when it holds no control file that can be bound. A directory that is itself
    bound, or lies inside one that is, is left out (the bind already holds it), and so is one reached through a link.
    Parents come before their children, so that each bind lands on the mount above it."""
    root = os.path.normpath(str(workspace))
    held = {os.path.normpath(b) for b in binds}
    wanted: Dict[str, None] = {}

    def climb(directory: str) -> None:
        chain = []
        while directory != root and directory.startswith(root.rstrip("/") + "/"):
            chain.append(directory)
            directory = os.path.dirname(directory)
        for here in reversed(chain):
            wanted.setdefault(here, None)

    for path in binds:
        climb(os.path.dirname(os.path.normpath(path)))
    for gitdir in gitdirs:
        climb(os.path.normpath(str(gitdir)))

    def covered(directory: str) -> bool:
        while directory != root and directory.startswith(root.rstrip("/") + "/"):
            if directory in held:
                return True
            directory = os.path.dirname(directory)
        return False

    pins = [d for d in wanted if not covered(d) and os.path.realpath(d) == d]
    return sorted(pins, key=lambda d: d.count("/"))


def materialize(found: Found, out: Controls, directory: Optional[Path] = None) -> Controls:
    """Create what `found` says is missing (empty, or `seed_bytes`), so that it can be bound, and record it in `out`
    as it goes. The marker is written before the creating, so that a crash cannot lose what was made."""
    planned_dirs: List[Path] = []
    will_exist = set()
    for p in found.create_dirs:
        if p.parent.is_dir() or p.parent in will_exist:
            planned_dirs.append(p)
            will_exist.add(p)
    planned_files = [p for p in found.create_files if p.parent.is_dir() or p.parent in will_exist]
    workspace = Path(found.workspace) if found.workspace else None
    if workspace is not None and (planned_files or planned_dirs):
        _write_marker(out, workspace, directory, planned_files, planned_dirs)
    for path in planned_dirs:
        if path.parent.is_dir():
            path.mkdir(exist_ok=True)
            out.created_dirs.append(path)
    for path in planned_files:
        if path.parent.is_dir():
            seed = found.seed_bytes.get(path)
            if seed is not None:
                path.write_bytes(seed)
            else:
                path.touch()
            out.created_files.append(path)
    out.binds = list(found.binds)
    out.pins = list(found.pins)
    return out


def on_read_only_mount(path: str) -> bool:
    """True when `path` is under a read only mount already (the launcher's bind), so nothing more is needed for it."""
    try:
        return bool(os.statvfs(path).f_flag & os.ST_RDONLY)
    except OSError:
        return False


def prepare(workspace: Path, out: Controls, directory: Optional[Path] = None, extra: Sequence[str] = ()) -> Found:
    """`sweep_stale`, then `discover`, then `materialize` into `out`, in that order, so that what a killed run left is
    gone before the control paths are looked at. Returns what was found."""
    sweep_stale(workspace, directory, extra)
    found = discover(workspace, extra)
    materialize(found, out, directory)
    return found
