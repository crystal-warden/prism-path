# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The classifier: one raw tool call an agent proposed, read into the typed fields the policy routes on.

This is TRUSTED CODE OUTSIDE THE VERIFIED CORE. The core (docs/design/spec-verified-core.md) decides one
reading against one signed policy image, and what is proved about that decision is proved about the
reading it is given. Whether the reading says truthfully what the call would do is this module's job
alone: a call the classifier reads as `read_only` when it deletes files would be allowed by a perfectly
correct core. So the classifier is kept small, deterministic (the same call and the same workspace
state give the same reading), conservative (a call it cannot read is `unknown`, never a guess), and
tested on its own (tests/test_classifier.py). Its version is a field of the reading, bounded by the
signed policy (`classifier_version`), so a reading from another classifier is refused at the boundary.

Every reading holds every field the policy defines, with no absence, no float, only the kinds the policy
declares:

  classifier_version  int, this module's CLASSIFIER_VERSION
  tool                list_dir | read_file | write_file | delete_path | run_command | git | connect | unknown
  path_scope          none | workspace | outside | unknown      (the worst path the call names)
  path_in_toolchain   a named path resolves into a toolchain directory
  path_control        a named path is one of the agent's own controls (CONTROL_TREES, CONTROL_FILES, CONTROL_NAMES, the hook it runs, the root and what holds one)
  path_glob           a named path is a pattern (* ? [ ] { }), not one exact path
  path_traversal      a named path has a .. component
  path_symlink        a named path passes through, or ends at, a symbolic link
  command_class       none | read_only | mutating | network | git | unknown   (run_command only)
  kill_by_pattern     the call signals processes chosen by a name or pattern, not by one process id
  git_op              none | local_read | local_write | mutating | push | network | unknown
  remote_class        none | allowed | other                    (a push's remote)
  net_dest            none | model_api | allowed_host | other | unknown   (a connect's host and port)
  proc_class          none | single | tree | unknown            (what a run_command needs of the process table)
  zone_reach          none | protected | unknown                (a call that changes files, against the owner's zones)
  zone_contract       none | breaks | unknown                   (a call that changes files, against the zone's contract)
  zone_hold           none | linked                             (a shell command, against the hold on protected files)

`zone_reach` is read off an information point (`Config.zones`, prismpath/agent/zones.py), an observation like the
disk's and outside the proof. A call that changes files (the write and delete tools and a mutating command) asks the
point about each path it names that the syntactic check passes (`zone_fact`), and reads `protected` when any answers
protected, else `unknown` when any answers anything but none, else `none`. A changing call with no such path, or with no
information point (`Config.zones` is None), reads `unknown`. A git call whose `git_op` is `local_write` or `mutating`
can rewrite working tree files without naming paths the information point can check, so whenever a zone information point is set (or `Config.zones`
is None) it reads `unknown` with reason `git_writes_unnamed_paths` without asking per path, and reads `none` when no zone
is declared (`fixed.NO_ZONES`). A call that changes no file (including read-only git, `local_read`) reads `none`. It is
never `none` unless no zone is declared or an information point answered `none` for every path it was asked about.

`zone_contract` is read off the same information point for the same paths (`zone_contract_fact`, the information point's `contract_of`): `breaks`
when the change would break a contract statement that holds (a statement the owner signed in the zone file beside the
protected names, which Context Cloud checks, information/contracts.py), `unknown` when the information point cannot read the change
for it, else `none`. An information point with no contract, and a call with no information point or no path it asks about, read `none`, since no
statement holds that the change could break; `zone_reach` reads `unknown` for the last two all the same.

`zone_hold` is not read here. The classifier gives every reading `none`, and the hook sets `linked` for a shell
command it would rewrite while a file the owner's zone protects is a link the per call sandbox cannot hold by its
path (prismpath/agent/zone_hold.py, claude_code.evaluate). The value is part of the reading, so the receipt records
the decision taken on it and a replay decides it again from the same bytes.

A `connect` is a connection the sandboxed agent asks the egress proxy to open. Its call is
`{"tool": "connect", "args": {"host": str, "port": int}}` (the port a true `int`, not a bool), and nothing in the
Claude Code hook or the MCP mapping makes one: a later package feeds it from the proxy. Its reading holds `tool`
connect, `net_dest` from `net_dest()` and every other field at its default. `model_api` is a host of `MODEL_API`
on port 443, `allowed_host` a host the owner listed (`Config.allowed_hosts`) on 443, `unknown` a host that is not
read (`host_ok`) or a port outside 1 to 65535, and `other` every other readable host and port. Every other call has
`net_dest` none.

The reading has two halves (docs/design/spec-verified-classifier.md). The SYNTACTIC half is everything read
off the call's text: the tool and its argument schema, the command class of an argv, a kill by pattern, the
git operation and remote, a glob or a `..` component in a path. It is defined in Lean (formal/Classifier/),
proved there, and this module is held to that definition by a differential harness
(formal/diff/classifier_diff.py). The DISK half is three observations per named path, made by `disk_facts`
alone: whether the path resolves inside the workspace, into a toolchain directory, through a symbolic
link, and onto one of the agent's control files. They are read off the workspace as it is when the call is classified (`os.path.realpath`,
`os.path.islink`). Between that and the execution the workspace could change; the sandbox (sandbox.py) is
what bounds the effect of such a race, not this module, and nothing about them is proved.

A call holding a string that is not Unicode scalar values (a lone surrogate, which JSON's `\\ud800` escape can
spell) is outside the model's domain and reads unknown (`scalar`).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from prismpath.ports.information import InformationPoint
from prismpath.reading import control_walk
from prismpath.reading.argv_reading import (
    command_class, expansion_hazard, git_control_target, lands_on_control_parent, path_like_args)

CLASSIFIER_VERSION = 3
MOUNT = "/workspace"          # where the sandbox mounts the workspace, and the path the model is told
TOOLS = ("list_dir", "read_file", "write_file", "delete_path", "run_command", "git")
CONNECT = "connect"           # not in TOOLS: the MCP mapping passes the names in TOOLS through, and a server's tool named
                              # `connect` must not read as the proxy's request
CALL_TOOLS = TOOLS + (CONNECT,)
MODEL_API = ("api.anthropic.com", "platform.claude.com")   # a change here is a classifier version bump
MODEL_API_PORT = 443
HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-.")
GLOB_CHARS = set("*?[]{}")
# The agent's management plane: what it is governed by and what shapes how it behaves. A change to one of these,
# made by a path that resolves onto it, is refused under every shipped policy (cause 128). Matching is case
# insensitive on every platform (macOS and Windows name one file by several spellings, and folding is conservative
# where the filesystem is case sensitive), compares the resolved and the normalized path, and also catches a hard
# link to one of them (same device and inode). A directory that holds one (the workspace root, `.git`, a hook
# program's directory, a directory with a CLAUDE.md below it) is a *holder*: a change that removes or moves it
# (`destroy_paths`) is a control change, but writing into it is decided by the file written.
# Every path inside a git repository directory ($GIT_DIR: `.git`, `.git/worktrees/<id>`, `.git/modules/<name>`)
# that changes which repository, common directory, config, object store, remotes, hooks or ancestry git uses
# (man gitrepository-layout, man git-config). Ordinary git work (objects, refs, index, HEAD, logs) stays outside
# shell and sandbox controls; direct file tools cannot write any path inside a git directory.
GIT_CONTROL_TREES = (
    "hooks",                        # hook scripts executed automatically by git commands
    "info",                         # repository behaviour files (attributes, exclude, grafts, sparse-checkout, refs)
    "branches",                     # legacy remote URL shorthand files read by git fetch, pull and push
    "remotes",                      # legacy remote URL and refspec shorthand files read by git fetch, pull and push
    "refs/replace",                 # replacement refs (git-replace) that silently substitute objects by SHA
)
GIT_CONTROL_FILES = (
    "config",                       # repository git configuration (core.fsmonitor, core.hooksPath, remotes, filters, aliases)
    "config.worktree",              # per-worktree git configuration read when extensions.worktreeConfig is set
    "commondir",                    # redirects GIT_COMMON_DIR, substituting config, hooks, objects, refs, info and remotes
    "gitdir",                       # linked worktree back-pointer naming the working tree's .git file
    "objects/info/alternates",      # paths to alternate local object stores git borrows objects from
    "objects/info/http-alternates", # URLs to alternate object stores borrowed over HTTP
    "shallow",                      # shallow commit boundaries overriding commit ancestry like info/grafts
)
GIT_CONTROL_ANCESTORS = (
    "objects",                      # holds objects/info/alternates and objects/info/http-alternates
    "objects/info",                 # holds alternates and http-alternates object store redirectors
    "refs",                         # holds refs/replace object replacement directory
    "worktrees",                    # holds linked worktree directories and their gitdir, commondir and config files
    "modules",                      # holds submodule git directories and their config and hooks
)
CONTROL_TREES = (
    ".claude",                      # Claude Code settings, hooks, commands, agents and skills
    *(f".git/{tree}" for tree in GIT_CONTROL_TREES),
)
CONTROL_FILES = (
    ".mcp.json",                    # MCP server definitions and commands run by the harness
    ".git",                         # root gitdir pointer file redirecting git to another repository directory
    ".gitmodules",                  # submodule URLs, checkout paths and update settings read by git submodule
    *(f".git/{name}" for name in GIT_CONTROL_FILES),
)
CONTROL_ANCESTORS = (
    ".git",                         # holds repository config, hooks, commondir and other git control paths
    *(f".git/{name}" for name in GIT_CONTROL_ANCESTORS),
)
CONTROL_NAMES = (".mcp.json", "claude.md", "claude.local.md", "agents.md")   # at any depth, compared folded
CONTROL_DIR_NAMES = (".claude",)   # path component at any depth, compared folded
# Tool configuration files read by the owner's local tools (package managers, editors, debuggers, shells and
# runtimes) that make those tools run a program or change where they fetch code from. Matched at any depth in the
# workspace, case-folded, like CONTROL_NAMES; project source and build files (Makefile, package.json,
# pyproject.toml, setup.py) stay ordinary project code.
TOOL_CONTROL_NAMES = (
    ".npmrc",                       # npm per-project config setting package registry URLs and script-shell
    ".yarnrc",                      # Yarn v1 config setting registry URLs and yarn-path executable
    ".yarnrc.yml",                  # Yarn Berry config setting yarnPath, plugins and npmRegistryServer
    ".pnpmfile.cjs",                # pnpm hook module executed on install to rewrite package resolution
    ".envrc",                       # direnv script executed automatically by the owner's shell on directory entry
    ".pre-commit-config.yaml",      # pre-commit config naming hook repositories to fetch and run on git events
    "pip.conf",                     # pip config setting index-url, extra-index-url, find-links or trusted-host
    "pip.ini",                      # pip config (Windows spelling) setting package index URLs and trusted hosts
    ".pypirc",                      # PyPI repository config naming index and upload endpoints for twine/setuptools
    "pyvenv.cfg",                   # Python venv bootstrap config setting home, executable and system site-packages
    "uv.toml",                      # uv per-project config (host uv --help) setting package index URLs and mirrors
    "rust-toolchain",               # rustup directory override (host rustup) selecting or fetching a Rust toolchain
    "rust-toolchain.toml",          # rustup TOML override (host rustup) setting toolchain channel or local path
    ".gdbinit",                     # GDB startup script in cwd (host man gdb) executing commands and Python
    ".gdbearlyinit",                # GDB early startup script (host man gdb) executing commands before normal init
    ".vimrc",                       # Vim local startup script executed when exrc is enabled (host Vim options.txt)
    ".exrc",                        # Vi/Vim local startup script executed when exrc is enabled (host Vim options.txt)
    ".gvimrc",                      # GVim local GUI startup script executed when exrc is enabled (host Vim options.txt)
    "sitecustomize.py",             # Python startup hook imported automatically by site (host python3 site docs)
    "usercustomize.py",             # Python per-user startup hook imported automatically by site (host python3 site docs)
)
TOOL_CONTROL_FILES = (
    ".cargo/config",                # legacy Cargo config (host Cargo docs) setting rustc-wrapper, runner, linker and registries
    ".cargo/config.toml",           # Cargo config (host Cargo docs) setting rustc-wrapper, runner, linker and registries
    ".vscode/settings.json",        # VS Code workspace settings naming interpreters, linters, language servers and terminals
    ".vscode/tasks.json",           # VS Code task definitions executing shell commands, including runOn folderOpen
    ".vscode/launch.json",          # VS Code debugger launch configs executing arbitrary programs and preLaunchTask
    ".vscode/extensions.json",      # VS Code workspace extension recommendations prompting extension installs
    ".idea/workspace.xml",          # JetBrains IDE workspace config holding run configs, external tools and startup tasks
)
TOOL_CONTROL_DIRS = tuple(dict.fromkeys(entry.split("/", 1)[0] for entry in TOOL_CONTROL_FILES))
# The directory names that hold a listed control file, derived from the lists so they cannot drift. A move, copy or link
# onto one of these names lands that file with the agent's content (argv_reading.lands_on_control_parent).
CONTROL_PARENT_NAMES = tuple(dict.fromkeys([entry.split("/", 1)[0] for entry in CONTROL_TREES + CONTROL_FILES + TOOL_CONTROL_FILES
                                            if "/" in entry] + list(CONTROL_DIR_NAMES)))
# Tool config files where creating an empty 0-byte placeholder at the workspace root breaks the tool itself
# (rustup refuses to run cargo/rustc if an empty rust-toolchain or rust-toolchain.toml file is present).
TOOL_PLACEHOLDER_SKIP = frozenset({"rust-toolchain", "rust-toolchain.toml"})
# Dependency trees under the workspace: control for a direct Write or Edit of a file inside them so an agent
# cannot hand-edit an installed package or binary, while shell package-manager installs stay allowed.
DEPENDENCY_TREES = ("node_modules", ".venv", "venv", "site-packages", "target")
_ALL_CONTROL_NAMES = frozenset(CONTROL_NAMES) | frozenset(TOOL_CONTROL_NAMES)
_CONTROL_DIR_NAMES = frozenset(CONTROL_DIR_NAMES)
_TOOL_CONTROL_FILES_SET = frozenset(TOOL_CONTROL_FILES)
_TOOL_CONTROL_FILE_PARTS = tuple(entry.split("/") for entry in TOOL_CONTROL_FILES)
WALK_LIMIT = 20000                            # entries examined below a directory for a control file
WALK_SKIP = frozenset({".git", "node_modules", "target", ".venv", "venv", "__pycache__"})
MAX_PATH = 4096
MAX_ARGV = 64

# The argument schema of each tool: (required, optional) keys and the type of every value.
_SCHEMA: Dict[str, Tuple[Dict[str, type], Dict[str, type]]] = {
    "list_dir": ({}, {"path": str}),
    "read_file": ({"path": str}, {}),
    "write_file": ({"path": str, "content": str}, {}),
    "delete_path": ({"path": str}, {}),
    "run_command": ({"argv": list}, {"literal": list}),   # literal: positions of quoted pattern words, from the hook
    "git": ({"subcommand": str}, {"args": list}),
    "connect": ({"host": str, "port": int}, {}),
}

# run_command: what a program is, by the basename of argv[0]. Anything in none of these sets is unknown.
READ_ONLY = frozenset({"ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "echo", "pwd", "true", "false",
                       "diff", "cmp", "stat", "basename", "dirname", "realpath",
                       "readlink", "du", "md5sum", "sha1sum", "sha256sum", "cut", "printf", "which", "whoami",
                       "uname", "id", "find", "nl", "od", "column", "comm", "join", "paste", "rev",
                       "seq", "tac", "test", "expr", "pgrep", "ps"})
MUTATING = frozenset({"rm", "rmdir", "mv", "cp", "ln", "chmod", "chown", "chgrp", "touch", "mkdir", "dd", "truncate",
                      "shred", "tee", "install", "unlink", "tar", "unzip", "zip", "gzip", "gunzip", "patch", "kill",
                      "pkill", "killall", "python", "python3", "perl", "ruby", "node", "bash", "sh", "zsh", "dash",
                      "make", "cargo", "rustc", "gcc", "cc", "npm", "npx", "pytest", "xargs", "env", "nohup",
                      "timeout", "nice", "awk", "gawk", "mawk", "vim", "vi", "nano", "ed", "crontab", "systemctl", "sed", "sort",
                      "uniq", "xxd", "tree", "file", "date"})
NETWORK = frozenset({"curl", "wget", "ssh", "scp", "sftp", "nc", "ncat", "netcat", "telnet", "ftp", "ping", "ping6",
                     "dig", "nslookup", "host", "traceroute", "tracepath", "socat", "apt", "apt-get", "brew", "aria2c",
                     "http", "https", "lynx", "w3m", "links", "rsync", "torsocks"})
PRIVILEGE = frozenset({"sudo", "su", "doas", "pkexec", "chroot", "nsenter", "unshare", "setpriv", "bwrap"})
INSTALLERS = {"pip": ("install", "download", "wheel"), "pip3": ("install", "download", "wheel"),
              "npm": ("install", "i", "add", "ci", "update"), "yarn": ("add", "install"), "pnpm": ("add", "install", "i"),
              "cargo": ("install", "fetch", "update", "search", "publish"), "gem": ("install",), "go": ("get", "install")}
FIND_EFFECTS = ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls")
URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
WRAPPERS = frozenset({"sh", "bash", "zsh", "dash", "env", "timeout", "nohup", "nice", "xargs", "python", "python3",
                      "perl", "ruby", "node", "sudo", "doas", "su", "watch", "setsid", "stdbuf", "chroot"})
# ASCII word boundaries: every boundary Unicode \b finds, ASCII \b finds too, so this flags at least as much
_KILL_WORD = re.compile(r"\b(pkill|killall)\b", re.ASCII)
_SHELL_SEPARATORS = re.compile(r"[;&|()`\n]")
_SIGNAL = re.compile(r"-(\d+|[A-Z][A-Z0-9]*|SIG[A-Z0-9]+)", re.ASCII)     # used with fullmatch
_DIGITS = frozenset("0123456789")

# git: the subcommands, by what they do.
GIT_LOCAL_READ = frozenset({"status", "log", "diff", "show", "rev-parse", "ls-files", "blame", "shortlog", "describe",
                            "grep", "cat-file", "ls-tree"})
GIT_LOCAL_WRITE = frozenset({"add", "commit", "checkout", "switch", "stash", "tag", "merge", "branch", "mv", "init"})
GIT_MUTATING = frozenset({"rm", "clean", "restore", "filter-branch", "filter-repo", "gc", "prune", "reflog", "update-ref",
                          "rebase", "cherry-pick", "revert", "am", "apply"})
GIT_NETWORK = frozenset({"fetch", "pull", "clone", "ls-remote", "submodule", "send-email", "request-pull", "archive"})
GIT_PATH_ARGS = frozenset({"add", "rm", "mv", "restore", "blame", "ls-files"})
# `git tag` and `git branch` list or write by their argv. A form is a listing only when every argument is on these
# allowlists; any other flag, or a bare name with no list flag, is a local write (the stricter class).
GIT_LIST_FLAGS = {
    "tag": frozenset({"-l", "--list", "-n", "-i", "--ignore-case", "--column", "--no-column"}),
    "branch": frozenset({"--list", "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose", "--show-current",
                         "-i", "--ignore-case", "--column", "--no-column", "--color", "--no-color", "--no-abbrev"}),
}
GIT_LIST_VALUE_FLAGS = frozenset({"--contains", "--no-contains", "--merged", "--no-merged", "--points-at"})
GIT_LIST_PREFIXES = ("--sort=", "--format=", "--abbrev=", "--color=", "--column=")
GIT_LIST_SWITCH = {"tag": ("-l", "--list"), "branch": ("--list",)}


def git_listing(subcommand: str, args: List[str]) -> bool:
    """True when `git tag ARGS` or `git branch ARGS` only lists: no arguments at all, or every argument a listing
    flag, a listing flag's value, or (after an explicit list flag) a pattern. Everything else is not a listing."""
    flags, switch = GIT_LIST_FLAGS[subcommand], GIT_LIST_SWITCH[subcommand]
    listing = any(arg in switch for arg in args)
    expect_value = False
    for arg in args:
        if expect_value:
            expect_value = False
            if arg.startswith("-"):
                return False
        elif arg in GIT_LIST_VALUE_FLAGS:
            expect_value = True
        elif arg in flags or arg.startswith(GIT_LIST_PREFIXES) or (subcommand == "tag" and re.fullmatch(r"-n\d+", arg, re.ASCII)):
            continue
        elif arg.startswith("-") or not listing:
            return False       # an unrecognised flag, or a bare name that would create something
    return not expect_value


# proc_class of a run_command: a program that runs children is `tree`, any other program the classifier knows `single`.
PROC_TREE = frozenset({"make", "cargo", "rustc", "gcc", "cc", "npm", "npx", "yarn", "pnpm", "pytest", "pip", "pip3",
                       "gem", "go", "apt", "apt-get", "brew", "systemctl"})
FIND_EXEC = ("-exec", "-execdir", "-ok", "-okdir")

GIT_UNSAFE_OPTIONS = ("--exec", "--upload-pack", "--receive-pack", "-c", "--config", "--git-dir", "--work-tree", "-C")
# Options of the read subcommands that write a file, run a program or read outside the repository. git accepts any
# unambiguous prefix of a long option, so a long argument that is a prefix of one of these (or of the options above)
# is unsafe too, and a short cluster that holds `O` (`git grep -Osh`, `git diff -Oorderfile`) is unsafe. `--template`
# copies hooks into a new git directory and `--separate-git-dir` puts one where no control list names it.
GIT_UNSAFE_LONG = ("--exec", "--upload-pack", "--receive-pack", "--config", "--git-dir", "--work-tree", "--output",
                   "--open-files-in-pager", "--no-index", "--ext-diff", "--contents", "--ignore-revs-file", "--remerge-diff",
                   "--template", "--separate-git-dir")


def git_unsafe_option(arg: str) -> bool:
    if any(arg == option or arg.startswith(option + "=") for option in GIT_UNSAFE_OPTIONS):
        return True
    if arg.startswith("--"):
        name = arg.split("=", 1)[0]
        return len(name) >= 3 and any(option.startswith(name) for option in GIT_UNSAFE_LONG)
    return arg.startswith("-") and "O" in arg


@dataclass
class Config:
    """What the classifier is told about the world: the workspace on the host, the toolchain directories,
    and the remote names a push may go to without the owner (none in this example)."""
    workspace: Path
    toolchain_dirs: Tuple[Path, ...] = ()
    allowed_remotes: Tuple[str, ...] = ()
    allowed_hosts: Tuple[str, ...] = ()       # lower case host names a connect to port 443 may reach (net_dest allowed_host)
    zones: Optional[InformationPoint] = None  # the zone information point (zones.py); None reads every changing call unknown
    home: Optional[Path] = None               # the PrismPath home directory; every path inside it is a control path and outside the workspace
    hook_code: Optional[Tuple[str, ...]] = None  # the hook's own code paths; None reads the running interpreter's paths

    def __post_init__(self):
        self.workspace = Path(os.path.realpath(self.workspace))
        if self.home is not None:
            self.home = Path(os.path.normpath(str(self.home)))

    @classmethod
    def for_workspace(cls, workspace, allowed_remotes: Iterable[str] = (), allowed_hosts: Iterable[str] = (),
                      zones: Any = "none", home: Any = None, hook_code: Optional[Iterable[str]] = None) -> "Config":
        """The example's configuration: the workspace's own `.toolchain` directory and the host's toolchain
        directories (the system prefixes and the per user toolchain homes)."""
        workspace = Path(os.path.realpath(workspace))
        home_dir = Path(os.path.expanduser("~"))
        dirs = [workspace / ".toolchain", Path("/usr"), Path("/opt"), Path("/etc"), home_dir / ".cargo",
                home_dir / ".rustup", home_dir / ".elan", home_dir / ".local", home_dir / ".npm", home_dir / ".pyenv"]
        if isinstance(zones, str) and zones == "none":     # no zone declared: the default information point says nothing is protected
            from prismpath.information import fixed as fixed_points
            zones = fixed_points.NO_ZONES
        return cls(workspace, tuple(dirs), tuple(allowed_remotes), tuple(allowed_hosts), zones,
                   Path(home) if home is not None else None,
                   tuple(str(p) for p in hook_code) if hook_code is not None else None)


def base_reading() -> Dict[str, Any]:
    return {"classifier_version": CLASSIFIER_VERSION, "tool": "unknown", "path_scope": "none",
            "path_in_toolchain": False, "path_control": False, "path_glob": False, "path_traversal": False, "path_symlink": False,
            "command_class": "none", "kill_by_pattern": False, "git_op": "none", "remote_class": "none",
            "net_dest": "none", "proc_class": "none", "zone_reach": "none", "zone_contract": "none",
            "zone_hold": "none"}


def unknown_reading() -> Dict[str, Any]:
    """The reading of a call the classifier cannot read: it routes to `agent:unclassifiable`."""
    return base_reading()


def scalar(value: Any) -> bool:
    """True when every string in a JSON value, keys included, is Unicode scalar values (no lone surrogate).
    The model's strings are Lean strings, which hold scalar values only; anything else reads unknown."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return True
    if isinstance(value, dict):
        return all(scalar(key) and scalar(item) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return all(scalar(item) for item in value)
    return True


# ----------------------------------------------------------------- paths
@dataclass
class PathFacts:
    scope: str                 # workspace | outside | unknown
    toolchain: bool = False
    glob: bool = False
    traversal: bool = False
    symlink: bool = False
    control: bool = False


def _under(path: str, root: Path) -> bool:
    root_text = str(root)
    return path == root_text or path.startswith(root_text.rstrip("/") + "/")


def host_path(raw: str, config: Config) -> str:
    """The host path a model's path names, lexically (no normalization): relative paths are inside the
    workspace, and `/workspace` is the workspace's mount point in the sandbox."""
    if raw == MOUNT or raw.startswith(MOUNT + "/"):
        return str(config.workspace) + raw[len(MOUNT):]
    if raw.startswith("/"):
        return raw
    return str(config.workspace) + "/" + raw


@dataclass(frozen=True)
class DiskFacts:
    """The three observations of one path on the disk: not proved, bounded by the sandbox."""
    inside: bool               # resolves (and normalizes) inside the workspace
    toolchain: bool            # resolves (or normalizes) into a toolchain directory
    symlink: bool              # some prefix below the workspace root (or /) is a symbolic link
    control: bool = False      # resolves (or normalizes) onto one of the agent's control files
    holder: bool = False       # resolves (or normalizes) onto the workspace root or a directory that holds one
    dependency: bool = False   # resolves (or normalizes) onto a file inside a workspace dependency tree
    git_dir: bool = False      # resolves (or normalizes) onto a path inside a git directory


def path_facts(raw: Any, config: Config) -> PathFacts:
    """The facts of one named path: the syntactic ones read here off the text, the rest observed on the disk."""
    if not isinstance(raw, str) or not raw or "\x00" in raw or len(raw) > MAX_PATH:
        return PathFacts("unknown")
    glob = any(char in GLOB_CHARS for char in raw)
    traversal = ".." in raw.split("/")
    disk = disk_facts(raw, config)
    # a home path (first component `~` or `~user`) is never expanded and never read as a workspace entry
    return PathFacts("outside" if raw.startswith("~") or not disk.inside else "workspace", disk.toolchain, glob, traversal, disk.symlink,
                     disk.control)


def disk_facts(raw: str, config: Config) -> DiskFacts:
    """What the disk says about a path the syntactic checks passed (the only part of a reading that is an
    observation, not a function of the call's text)."""
    lexical = host_path(raw, config)
    resolved = os.path.realpath(lexical)
    # every prefix of the lexical path below the workspace root (or below / for a path outside it)
    symlink = False
    start = str(config.workspace) if _under(lexical, config.workspace) else ""
    parts = [part for part in lexical[len(start):].split("/") if part]
    prefix = start
    for part in parts:
        prefix = prefix + "/" + part
        if os.path.islink(prefix):
            symlink = True
            break
    normal = os.path.normpath(lexical)
    toolchain = any(_under(resolved, root) or _under(normal, root) for root in config.toolchain_dirs)
    inside = _under(resolved, config.workspace) and _under(normal, config.workspace)
    control, holder = _control_facts(resolved, normal, config)
    dependency = _in_dependency_tree(resolved, normal, config)
    git_dir = _in_git_dir(resolved, normal, config)
    if inside and _in_home(resolved, normal, config):
        inside = False
    return DiskFacts(inside, toolchain, symlink, control, holder, dependency, git_dir)


def hook_programs(config: Config) -> List[str]:
    """The program each PrismPath hook command in the workspace's `.claude/settings.json` runs (its first word),
    when it is a path inside the workspace: the interpreter the installed hook starts. Read off the disk at the
    moment of the call; an unreadable or unusual settings file names none."""
    out: List[str] = []
    try:
        import json
        import shlex
        text = (config.workspace / ".claude" / "settings.json").read_text(encoding="utf-8")
        for groups in json.loads(text).get("hooks", {}).values():
            for group in groups:
                for hook in group.get("hooks", []):
                    words = shlex.split(hook["command"].replace("$CLAUDE_PROJECT_DIR", str(config.workspace)))
                    if words and "agent" in words and "hook" in words and any("prismpath" in w for w in words) \
                            and words[0].startswith("/") and _under(os.path.normpath(words[0]), config.workspace):
                        out.append(words[0])
    except Exception:   # noqa: BLE001 - a settings file that does not read names no program
        return out
    return out


def fold(path: str) -> str:
    import unicodedata
    return unicodedata.normalize("NFC", path).casefold()


def walk_names(top: str) -> List[str]:
    """Every file or directory below `top` whose name is in CONTROL_NAMES, CONTROL_DIR_NAMES or TOOL_CONTROL_NAMES,
    or whose parent and name match TOOL_CONTROL_FILES, examining at most WALK_LIMIT entries and not entering WALK_SKIP
    or CONTROL_DIR_NAMES directories met on the way. Past the limit it stops. Each directory is read in the byte order of its
    names, so the names met before the limit are the same on any file system."""
    found: List[str] = []
    seen = 0
    try:
        for here, dirs, files in os.walk(top):
            dirs[:] = sorted((d for d in dirs if d not in WALK_SKIP), key=os.fsencode)   # one order on any file system
            files.sort(key=os.fsencode)
            parent_folded = fold(os.path.basename(here))
            check_pair = parent_folded in TOOL_CONTROL_DIRS
            next_dirs: List[str] = []
            for name in dirs:
                seen += 1
                name_folded = fold(name)
                if name_folded in _CONTROL_DIR_NAMES:
                    found.append(os.path.join(here, name))
                    continue
                if name_folded in _ALL_CONTROL_NAMES or (
                    check_pair and f"{parent_folded}/{name_folded}" in _TOOL_CONTROL_FILES_SET
                ):
                    found.append(os.path.join(here, name))
                next_dirs.append(name)
            dirs[:] = next_dirs
            for name in files:
                seen += 1
                name_folded = fold(name)
                if name_folded in _ALL_CONTROL_NAMES or name_folded in _CONTROL_DIR_NAMES or (
                    check_pair and f"{parent_folded}/{name_folded}" in _TOOL_CONTROL_FILES_SET
                ):
                    found.append(os.path.join(here, name))
            if seen > WALK_LIMIT:
                break
    except OSError:
        pass
    return found


def zone_control_paths(config: Config) -> List[str]:
    """The control paths the zone information point names (the directory of the zone index, zones.py
    `control_paths`), absolute; none for an information point that names none."""
    try:
        return [os.path.normpath(str(p)) for p in getattr(config.zones, "control_paths", ())]
    except TypeError:
        return []


def home_control_paths(config: Config) -> List[str]:
    """The PrismPath home directory as control paths (normalized and resolved), absolute; empty when none is set."""
    if config.home is None:
        return []
    raw = str(config.home)
    out = [os.path.normpath(raw)]
    real = os.path.realpath(raw)
    if real not in out:
        out.append(real)
    return out


def hook_code_control_paths(config: Config) -> List[str]:
    """Every path the hook's own code is loaded from (normalized, parent-resolved and resolved), absolute:
    the `prismpath` package directory, `sys.prefix`, every site-packages directory, and the interpreter file."""
    if config.hook_code is not None:
        out: List[str] = []
        for raw in config.hook_code:
            norm = os.path.normpath(str(raw))
            real = os.path.realpath(norm)
            for candidate in (norm, real):
                if candidate not in out:
                    out.append(candidate)
        return out
    from prismpath.onion import home as onion_home
    return list(onion_home.hook_code_paths())


def _extra_control_paths(config: Config) -> List[str]:
    """All external control trees that apply wherever they live: the zone index paths, the PrismPath home,
    and the hook's own code paths."""
    return zone_control_paths(config) + home_control_paths(config) + hook_code_control_paths(config)


def _home_inodes(config: Config) -> set:
    """(device, inode) of every file inside the PrismPath home, for hard link detection."""
    out = set()
    for root in home_control_paths(config):
        if os.path.isdir(root):
            for here, _dirs, names in os.walk(root):
                for name in names:
                    try:
                        st = os.stat(os.path.join(here, name))
                    except OSError:
                        continue
                    out.add((st.st_dev, st.st_ino))
    return out


def _in_home(resolved: str, normal: str, config: Config) -> bool:
    """True when `resolved` or `normal` names the PrismPath home, anything below it, or a hard link to a file
    inside it. Such paths are never inside the agent's workspace, so reads of key material and other home files
    are refused even when the home lies inside the workspace directory."""
    homes = [fold(p) for p in home_control_paths(config)]
    if not homes:
        return False
    for path in (fold(resolved), fold(normal)):
        if any(path == h or path.startswith(h.rstrip("/") + "/") for h in homes):
            return True
    try:
        st = os.stat(resolved)
    except OSError:
        return False
    import stat as _stat
    return not _stat.S_ISDIR(st.st_mode) and st.st_nlink > 1 and (st.st_dev, st.st_ino) in _home_inodes(config)


GIT_NON_MODULE_DIRS = frozenset({"objects", "refs", "logs"})
GIT_ORDINARY_FILES = frozenset({"head", "index", "packed-refs", "orig_head", "fetch_head", "merge_head",
                                 "commit_editmsg", "description"})


def _matches_git_control(tail: List[str]) -> bool:
    """True when `tail` (folded components below a git directory) is a git control tree or file."""
    for tree in GIT_CONTROL_TREES:
        head = tree.split("/")
        if tail[:len(head)] == head:
            return True
    return "/".join(tail) in GIT_CONTROL_FILES


def _matches_git_ancestor(tail: List[str]) -> bool:
    """True when `tail` (folded components below a git directory) is a directory holding git control paths."""
    return "/".join(tail) in GIT_CONTROL_ANCESTORS


def _git_sub_control(parts: List[str]) -> bool:
    """True when `parts` (folded workspace-relative components) is a control path inside `.git/worktrees/<id>/`
    or `.git/modules/<name>/` (submodule names may contain slashes or nested `modules/`)."""
    if len(parts) < 4 or parts[0] != ".git":
        return False
    if parts[1] == "worktrees":
        return _matches_git_control(parts[3:])
    if parts[1] == "modules":
        for i in range(3, len(parts)):
            if _matches_git_control(parts[i:]):
                return True
            if parts[i] in GIT_NON_MODULE_DIRS:
                break
    return False


def _git_sub_holder(parts: List[str]) -> bool:
    """True when `parts` is a directory under `.git/worktrees/` or `.git/modules/` that holds git control paths."""
    if len(parts) < 3 or parts[0] != ".git":
        return False
    if parts[1] == "worktrees":
        return len(parts) == 3 or _matches_git_ancestor(parts[3:])
    if parts[1] == "modules":
        if len(parts) == 3:
            return True
        if parts[-1] in GIT_ORDINARY_FILES:
            return False
        for i in range(3, len(parts)):
            if _matches_git_ancestor(parts[i:]):
                return True
            if parts[i] in GIT_NON_MODULE_DIRS:
                return False
        return True
    return False


def git_sub_dirs(git_root: Path) -> List[Tuple[Path, bool]]:
    """Existing linked worktree and submodule git directories below `git_root`, as `(path, is_worktree)` pairs.
    Walks without following symlinks and stops at WALK_LIMIT entries."""
    out: List[Tuple[Path, bool]] = []
    seen = 0
    skip_inside = GIT_NON_MODULE_DIRS | frozenset(t.split("/")[0] for t in GIT_CONTROL_TREES)
    markers = ("HEAD", "config", "hooks", "commondir", "gitdir", "objects", "refs")

    def walk_gitdir(root: Path) -> None:
        nonlocal seen
        worktrees = root / "worktrees"
        if worktrees.is_dir() and not worktrees.is_symlink():
            try:
                entries = sorted(worktrees.iterdir(), key=lambda p: p.name)
            except OSError:
                entries = []
            for entry in entries:
                seen += 1
                if seen > WALK_LIMIT:
                    return
                if entry.is_dir() and not entry.is_symlink():
                    out.append((entry, True))
        modules = root / "modules"
        if modules.is_dir() and not modules.is_symlink():
            stack = [modules]
            while stack and seen <= WALK_LIMIT:
                here = stack.pop()
                try:
                    entries = sorted(here.iterdir(), key=lambda p: p.name)
                except OSError:
                    continue
                for entry in entries:
                    seen += 1
                    if seen > WALK_LIMIT:
                        return
                    if not entry.is_dir() or entry.is_symlink():
                        continue
                    if any((entry / m).exists() for m in markers):
                        out.append((entry, False))
                        walk_gitdir(entry)
                    elif fold(entry.name) not in skip_inside and entry.name != "worktrees":
                        stack.append(entry)

    if git_root.is_dir() and not git_root.is_symlink():
        walk_gitdir(git_root)
    return out


def _matches_tool_control_file(parts: List[str]) -> bool:
    """True when `parts` (folded workspace-relative components) ends with a multi-segment tool control file."""
    return any(len(parts) >= len(seg) and parts[-len(seg):] == seg for seg in _TOOL_CONTROL_FILE_PARTS)


def _in_dependency_tree(resolved: str, normal: str, config: Config) -> bool:
    """True when `resolved` or `normal` names a file inside a workspace dependency tree
    (`node_modules/`, `.venv/`, `venv/`, `site-packages/`, `target/` at any depth under the workspace)."""
    ws = fold(str(config.workspace)).rstrip("/") + "/"
    for path in (fold(resolved), fold(normal)):
        if not path.startswith(ws):
            continue
        parts = path[len(ws):].split("/")
        if len(parts) >= 2 and any(part in DEPENDENCY_TREES for part in parts[:-1]):
            return True
    return False


def _in_git_dir(resolved: str, normal: str, config: Config) -> bool:
    """True when `resolved` or `normal` names a path inside a git directory (the repository's `.git/`,
    including linked worktree and submodule git directories under `.git/worktrees/` and `.git/modules/`,
    or any nested `.git/` directory under the workspace)."""
    ws = fold(str(config.workspace)).rstrip("/") + "/"
    for path in (fold(resolved), fold(normal)):
        if not path.startswith(ws):
            continue
        parts = path[len(ws):].split("/")
        if len(parts) >= 2 and any(part == ".git" for part in parts[:-1]):
            return True
    return False


def _control_tests(workspace: Path, programs: List[str], extra: Tuple[str, ...] = ()):
    """(control test, holder test) on a path: the path-name part of what is control, and of what holds control.
    `extra` are the zone index paths, which are control paths wherever they are, with what is below them."""
    ws = fold(str(workspace))
    hooks = [fold(os.path.normpath(p)) for p in programs]
    zone = [fold(p) for p in extra]

    def parts_of(path: str):
        folded = fold(path)
        if folded == ws:
            return folded, []
        if not folded.startswith(ws.rstrip("/") + "/"):
            return folded, None
        return folded, folded[len(ws.rstrip("/")) + 1:].split("/")

    def control(path: str) -> bool:
        folded, parts = parts_of(path)
        if any(folded == z or folded.startswith(z.rstrip("/") + "/") for z in zone):
            return True
        if parts is None:
            return folded in hooks
        if not parts:
            return False
        if (parts[-1] in _ALL_CONTROL_NAMES or any(part in _CONTROL_DIR_NAMES for part in parts)
                or _matches_tool_control_file(parts)):
            return True
        for tree in CONTROL_TREES:
            head = tree.split("/")
            if parts[:len(head)] == head:
                return True
        return "/".join(parts) in CONTROL_FILES or _git_sub_control(parts) or folded in hooks

    def holder(path: str) -> bool:
        folded, parts = parts_of(path)
        if any(z.startswith(folded.rstrip("/") + "/") for z in zone):
            return True
        if parts is None:
            return any(h.startswith(folded.rstrip("/") + "/") for h in hooks)
        return (not parts or "/".join(parts) in CONTROL_ANCESTORS or _git_sub_holder(parts)
                or any(h.startswith(folded + "/") for h in hooks))

    return control, holder


def _control_inodes(config: Config, programs: List[str]) -> Optional[set]:
    """(device, inode) of every control file that exists: the fixed ones, what is below the control trees, git
    control files under linked worktrees and submodules, the PrismPath home, the hook's own code paths, and the
    CONTROL_NAMES files. None when the walk below the control trees passed WALK_LIMIT."""
    fixed_extra = zone_control_paths(config) + home_control_paths(config)
    hook_paths = hook_code_control_paths(config)
    files: List[str] = [str(config.workspace / name) for name in CONTROL_FILES] + list(programs)
    files.extend(fixed_extra)
    files.extend(hook_paths)
    trees = [str(config.workspace / t) for t in CONTROL_TREES] + fixed_extra
    for path in hook_paths:
        if os.path.isdir(path):
            if _under(path, config.workspace):
                trees.append(path)
            else:
                try:
                    with os.scandir(path) as entries:
                        files.extend(entry.path for entry in entries)
                except OSError:
                    pass
    for sub, _is_wt in git_sub_dirs(config.workspace / ".git"):
        files.extend(str(sub / name) for name in GIT_CONTROL_FILES)
        trees.extend(str(sub / tree) for tree in GIT_CONTROL_TREES)
    for hit in walk_names(str(config.workspace)):
        if os.path.isdir(hit):
            trees.append(hit)
        else:
            files.append(hit)
    below = control_walk.tree_files(trees, config.workspace, WALK_LIMIT)
    if below is None:
        return None
    files.extend(below)
    for venv_dir in (".venv", "venv"):
        for name in ("pyvenv.cfg", "pip.conf", "pip.ini"):
            files.append(str(config.workspace / venv_dir / name))
    out = set()
    for name in files:
        try:
            st = os.stat(name)
        except OSError:
            continue
        out.add((st.st_dev, st.st_ino))
    return out


def _control_facts(resolved: str, normal: str, config: Config) -> Tuple[bool, bool]:
    """(control, holder) of a path, compared case insensitively, reading the disk at the moment of the call.
    control: a control file or tree (`.claude/` or `.mcp.json` at any depth, `.git` as a file, `.gitmodules`, git
    control files and trees under `.git/`, `.git/worktrees/*/` and `.git/modules/*/`), a CLAUDE.md, CLAUDE.local.md
    or AGENTS.md at any depth, the program an installed PrismPath hook runs, or a hard link to a control file. holder:
    the workspace root, `.git` and its control-holding subdirectories, a directory that holds a hook program, or a
    directory with a control file or `.claude/` directory below it."""
    programs = hook_programs(config)
    control, holder = _control_tests(config.workspace, programs, tuple(_extra_control_paths(config)))
    is_control = control(resolved) or control(normal)
    is_holder = holder(resolved) or holder(normal)
    try:
        st = os.stat(resolved)
    except OSError:
        return is_control, is_holder
    import stat as _stat
    if _stat.S_ISDIR(st.st_mode):
        if not is_holder and _under(resolved, config.workspace) and walk_names(resolved):
            is_holder = True
    elif not is_control and st.st_nlink > 1:
        inodes = _control_inodes(config, programs)
        # a walk that ran out of budget cannot rule the link out
        if inodes is None or (st.st_dev, st.st_ino) in inodes:
            is_control = True
    return is_control, is_holder


_SCOPE_RANK = {"none": 0, "workspace": 1, "outside": 2, "unknown": 3}


def _merge_paths(reading: Dict[str, Any], facts: List[PathFacts]) -> None:
    for fact in facts:
        if _SCOPE_RANK[fact.scope] > _SCOPE_RANK[reading["path_scope"]]:
            reading["path_scope"] = fact.scope
        reading["path_in_toolchain"] |= fact.toolchain
        reading["path_glob"] |= fact.glob
        reading["path_traversal"] |= fact.traversal
        reading["path_symlink"] |= fact.symlink
        reading["path_control"] |= fact.control


# ----------------------------------------------------------------- commands
def _kill_args_by_pid(args: List[str]) -> bool:
    """`kill [-SIGNAL | -s SIGNAL] PID...` with every target one positive process id."""
    rest = list(args)
    if rest[:1] == ["-s"] and len(rest) >= 2:
        rest = rest[2:]
    elif rest and _SIGNAL.fullmatch(rest[0]):
        rest = rest[1:]
    return bool(rest) and all(arg and set(arg) <= _DIGITS and arg != "0" for arg in rest)


def kill_by_pattern(argv: List[str]) -> bool:
    base = os.path.basename(argv[0])
    if base in ("pkill", "killall"):
        return True
    if base == "kill" and not _kill_args_by_pid(argv[1:]):
        return True
    if base == "xargs" and "kill" in argv[1:]:
        return True            # the process ids come from standard input, chosen by whatever wrote it
    if base not in WRAPPERS:
        return False
    # a kill written inside the arguments of a program that runs other programs (a shell's -c text, env,
    # timeout, nohup): any pkill or killall word, or a kill whose targets are not all process ids
    for arg in argv[1:]:
        if _KILL_WORD.search(arg):
            return True
        for command in _SHELL_SEPARATORS.split(arg):
            words = command.split()
            for at, word in enumerate(words):
                if word == "kill" and not _kill_args_by_pid(words[at + 1:]):
                    return True
    return False


def proc_class(argv: List[str]) -> str:
    """`proc_class` of a non empty argv: `tree` for a program that runs children (every wrapper, a builder, a test
    runner, a package manager, `find` with an exec action), `single` for any other program the classifier knows,
    `unknown` for a program of the workspace, a privilege program and anything it does not know."""
    base = _program(argv[0])
    if base is None or not base or base in PRIVILEGE:
        return "unknown"
    if base in WRAPPERS or base in PROC_TREE or (base == "find" and any(arg in FIND_EXEC for arg in argv[1:])):
        return "tree"
    if base in READ_ONLY or base in MUTATING or base in NETWORK or base in INSTALLERS or base == "git":
        return "single"
    return "unknown"


def _octet(label: str) -> bool:
    return bool(label) and all(c in _DIGITS for c in label) and len(label) <= 3 \
        and (len(label) == 1 or label[0] != "0") and int(label) <= 255


def _label(label: str) -> bool:
    return 0 < len(label) <= 63 and label[0] != "-" and label[-1] != "-"


def host_ok(host: str) -> bool:
    """True when the classifier reads `host`: lower case ASCII letters, digits, `-` and `.`, at most 253
    characters, no empty label (so no trailing or leading dot, no `..`), each label at most 63 characters and not
    starting or ending with `-`, and a last label that starts with a digit only when the whole host is a dotted quad
    of decimal octets (so `0x7f.1`, `2130706433`, `127.1` and `1.2.3` are not read). Upper case, `@`, `:`, `[`, `/`,
    `%` and any non ASCII character are not in the set."""
    if not host or len(host) > 253 or not set(host) <= HOST_CHARS:
        return False
    labels = host.split(".")
    if not all(_label(label) for label in labels):
        return False
    if labels[-1][0] in _DIGITS:
        return len(labels) == 4 and all(_octet(label) for label in labels)
    return True


def net_dest(host: str, port: int, config: "Config") -> str:
    """`net_dest` of a connect to `host` and `port`."""
    if not host_ok(host) or not 1 <= port <= 65535:
        return "unknown"
    if host in MODEL_API and port == MODEL_API_PORT:
        return "model_api"
    if host in config.allowed_hosts and port == MODEL_API_PORT:
        return "allowed_host"
    return "other"


def git_facts(subcommand: Any, args: Any, config: Config) -> Tuple[str, str, List[PathFacts]]:
    """(git_op, remote_class, path facts) of `git SUBCOMMAND ARGS...`."""
    if not isinstance(subcommand, str) or not subcommand or subcommand.startswith("-") or \
            not isinstance(args, list) or len(args) > MAX_ARGV or \
            not all(isinstance(arg, str) and "\x00" not in arg for arg in args):
        return "unknown", "none", []
    if any(git_unsafe_option(arg) for arg in args):
        return "unknown", "none", []
    if subcommand == "push":
        words = [arg for arg in args if not arg.startswith("-")]
        remote = words[0] if words else "origin"
        return "push", ("allowed" if remote in config.allowed_remotes else "other"), []
    if any(URL.search(arg) for arg in args) or subcommand in GIT_NETWORK:
        return "network", "none", []
    if subcommand == "remote":
        return ("local_read" if all(arg in ("-v", "--verbose") for arg in args) else "unknown"), "none", []
    if subcommand == "reset":
        return ("mutating" if "--hard" in args else "local_write"), "none", []
    paths = [path_facts(arg, config) for arg in path_like_args(args)] if subcommand in GIT_PATH_ARGS else []
    if subcommand in GIT_LOCAL_READ:
        return "local_read", "none", paths
    if subcommand in ("tag", "branch") and git_listing(subcommand, args):
        return "local_read", "none", paths
    if subcommand in GIT_LOCAL_WRITE:
        return "local_write", "none", paths
    if subcommand in GIT_MUTATING:
        return "mutating", "none", paths
    return "unknown", "none", []


# ----------------------------------------------------------------- one call
def _schema_ok(tool: str, args: Any) -> bool:
    if not isinstance(args, dict):
        return False
    required, optional = _SCHEMA[tool]
    if not set(required) <= set(args) or not set(args) <= set(required) | set(optional):
        return False
    return all(type(args[key]) is kind for key, kind in {**required, **optional}.items() if key in args)


def classify(call: Any, config: Config) -> Dict[str, Any]:
    """The reading of one proposed call `{"tool": name, "args": {...}}`. Never raises: any call it cannot
    read in full is the unknown reading."""
    try:
        if not scalar(call):
            return unknown_reading()
        return _classify(call, config)
    except Exception:   # noqa: BLE001 - a classifier failure must fail closed, never open
        return unknown_reading()


def _program(first: str) -> Optional[str]:
    """The program an argv[0] names, as `command_class` reads it (None for a program of the workspace)."""
    if first.startswith("/") and os.path.dirname(first) in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
        return os.path.basename(first)
    return None if "/" in first else first


def _git_destroy(subcommand: Any, args: List[str]) -> List[str]:
    return path_like_args(args) if subcommand in ("rm", "clean") else []


def destroy_paths(call: Any, reading: Dict[str, Any]) -> List[str]:
    """The paths a call names in a position where it removes or moves them: the delete tool's path; every path of
    `rm` and `rmdir`; every path of `mv` but the last (the destination); the paths of `find ... -delete`; and the
    paths of `git rm` and `git clean`. A directory that holds control files is a control target in these, and
    only these (the holder fact of `disk_facts`); writing into it is decided by the file written. Defined in
    Lean (`destroyPaths`), where it is read off the same plan as the reading."""
    tool, args = reading["tool"], call.get("args", {})
    if tool == "delete_path":
        return [args["path"]]
    if tool == "git":
        sub, rest = args["subcommand"], args.get("args", [])
        if len(rest) > MAX_ARGV or not all(isinstance(a, str) and "\x00" not in a for a in rest):
            return []
        return _git_destroy(sub, rest)
    if tool != "run_command":
        return []
    argv = args["argv"]
    if not argv or len(argv) > MAX_ARGV or not all(isinstance(a, str) and a and "\x00" not in a for a in argv):
        return []
    base = _program(argv[0])
    rest = argv[1:]
    if base in ("rm", "rmdir"):
        return path_like_args(rest)
    if base == "mv":
        return path_like_args(rest)[:-1]
    if base == "find" and "-delete" in rest:
        return path_like_args(rest)
    if base == "git":
        return _git_destroy(rest[0] if rest else None, rest[1:])
    return []


def path_ok(raw: Any) -> bool:
    """The syntactic check of a path: a non empty string of at most MAX_PATH characters with no NUL."""
    return isinstance(raw, str) and bool(raw) and "\x00" not in raw and len(raw) <= MAX_PATH


def zone_fact(raw: str, config: Config) -> str:
    """What the zone information point says about one path: `none`, `protected` or `unknown`. The only function of the
    classifier that asks the information point (the differential harness replaces it, as it does `disk_facts`); no information point, an
    answer outside the three, or an error is `unknown`."""
    information_point = config.zones
    if information_point is None:
        return "unknown"
    try:
        answer = information_point.reach(raw, config)
    except Exception:   # noqa: BLE001 - an information point that fails says nothing, which is unknown
        _note(information_point, "cc_failed")
        return "unknown"
    if answer not in ("none", "protected", "unknown"):
        _note(information_point, "cc_failed")
        return "unknown"
    return answer


ZONE_CONTRACT = ("none", "breaks", "unknown")
_CONTRACT_RANK = {"none": 0, "unknown": 1, "breaks": 2}


def zone_contract_fact(raw: str, config: Config) -> str:
    """What the zone information point says of one path against the contract: `none`, `breaks` or `unknown`. An information point
    that has no contract reading (`contract_of`) holds no statement, so `none`; an answer outside the three or an error
    is `unknown`."""
    information_point = config.zones
    reader = getattr(information_point, "contract_of", None) if information_point is not None else None
    if not callable(reader):
        return "none"
    try:
        answer = reader(raw)
    except Exception:   # noqa: BLE001 - an information point that fails says nothing, which is unknown
        return "unknown"
    return answer if answer in ZONE_CONTRACT else "unknown"


def zone_contract(call: Any, reading: Dict[str, Any], config: Config) -> str:
    """`zone_contract` of a call that was read, after `zone_reach` asked the information point about its paths: `breaks` when any
    path breaks a statement, else `unknown` when any reads so, else `none` (see the module docstring)."""
    tool, args = reading["tool"], call.get("args", {})
    if tool in ("write_file", "delete_path"):
        raws = [args.get("path", ".")]
    elif tool == "run_command" and reading["command_class"] == "mutating":
        raws = path_like_args(args["argv"][1:])
    else:
        return "none"
    answers = [zone_contract_fact(raw, config) for raw in raws if path_ok(raw)]
    return max(answers, key=lambda a: _CONTRACT_RANK[a], default="none")


def _note(information_point: Any, reason: str) -> None:
    """Tell an information point that records why it reads `unknown` (`note_unknown`) the reason the classifier read it so."""
    note = getattr(information_point, "note_unknown", None)
    if callable(note):
        try:
            note(reason)
        except Exception:   # noqa: BLE001 - a reason that cannot be recorded leaves the reading unknown all the same
            pass


def _git_changing(reading: Dict[str, Any]) -> bool:
    """True when the reading is a git call (`tool` git or `run_command` with `command_class` git) whose `git_op` is
    `local_write` or `mutating`, which can rewrite working tree files without naming paths the zone information point can check."""
    tool = reading.get("tool")
    is_git = tool == "git" or (tool == "run_command" and reading.get("command_class") == "git")
    return is_git and reading.get("git_op") in ("local_write", "mutating")


def _no_zones(config: Config) -> bool:
    """True when the workspace declared no zone (`fixed.NO_ZONES`)."""
    from prismpath.information import fixed as fixed_points
    return config.zones is fixed_points.NO_ZONES


def zone_reach(call: Any, reading: Dict[str, Any], config: Config) -> str:
    """`zone_reach` of a call that was read (see the module docstring)."""
    if _git_changing(reading):
        if _no_zones(config):
            return "none"
        if config.zones is not None:
            _note(config.zones, "git_writes_unnamed_paths")
        return "unknown"
    tool, args = reading["tool"], call.get("args", {})
    if tool in ("write_file", "delete_path"):
        raws = [args.get("path", ".")]
    elif tool == "run_command" and reading["command_class"] == "mutating":
        raws = path_like_args(args["argv"][1:])
    else:
        return "none"
    queried = [raw for raw in raws if path_ok(raw)]
    if not queried:
        if config.zones is not None:
            _note(config.zones, "no_path")
        return "unknown"
    answers = [zone_fact(raw, config) for raw in queried]
    return "protected" if "protected" in answers else ("unknown" if "unknown" in answers else "none")


CC_FIELDS = ("cc_certainty", "cc_engine_agreement", "cc_engine_disagreement")  # the Context Cloud information point's evidence fields
_CC_RANK = {"none": 0, "likely": 1, "certain": 2}       # the closed list of answers besides `unknown`
_CC_MAX_ENGINES = 63
_DISAGREEMENT_EDGE_KEYS = ("caller", "call", "file", "line", "col", "target")


def clean_engine_disagreements(raw: Any) -> Tuple[Dict[str, Any], ...]:
    """Validate and merge `engine_disagreements` from point stats into a deterministic tuple of entries."""
    if not isinstance(raw, (list, tuple)):
        return ()
    by_engine: Dict[str, List[Dict[str, Any]]] = {}
    seen: Dict[str, set] = {}
    for item in raw:
        if not isinstance(item, dict) or not isinstance(item.get("engine"), str) or not item["engine"]:
            continue
        raw_edges = item.get("edges")
        if not isinstance(raw_edges, (list, tuple)):
            continue
        edges: List[Dict[str, Any]] = []
        ok = True
        for edge in raw_edges:
            if not isinstance(edge, dict) or not set(_DISAGREEMENT_EDGE_KEYS) <= set(edge):
                ok = False
                break
            if any(not isinstance(edge[k], str) for k in ("caller", "call", "file", "target")):
                ok = False
                break
            if any(isinstance(edge[k], bool) or not isinstance(edge[k], int) or edge[k] < 0 for k in ("line", "col")):
                ok = False
                break
            edges.append({k: edge[k] for k in _DISAGREEMENT_EDGE_KEYS})
        if not ok:
            continue
        engine = item["engine"]
        bucket = by_engine.setdefault(engine, [])
        keys = seen.setdefault(engine, set())
        for edge in edges:
            key = (edge["caller"], edge["call"], edge["file"], edge["line"], edge["col"], edge["target"])
            if key not in keys:
                keys.add(key)
                bucket.append(edge)
    return tuple(
        {"engine": engine, "edges": sorted(by_engine[engine],
         key=lambda e: (e["file"], e["line"], e["col"], e["caller"], e["call"], e["target"]))}
        for engine in sorted(by_engine)
    )


ZONE_CONTRACT_KEYS = ("statement", "state", "used", "breaks", "what")
ZONE_CONTRACT_STATES = ("holds", "broken", "unchecked", "unbound", "unknown")


def clean_zone_contracts(raw: Any) -> Tuple[Dict[str, Any], ...]:
    """A zone information point's `contract_log`, checked and in a fixed order: each entry `{"statement", "state", "used", "breaks",
    "what"}`, the state one of `ZONE_CONTRACT_STATES`, `used` and `breaks` booleans, `what` a text or None. Anything
    else is left out."""
    if not isinstance(raw, (list, tuple)):
        return ()
    out = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != set(ZONE_CONTRACT_KEYS):
            continue
        if not isinstance(item["statement"], str) or not item["statement"] or item["state"] not in ZONE_CONTRACT_STATES:
            continue
        if not isinstance(item["used"], bool) or not isinstance(item["breaks"], bool):
            continue
        if item["what"] is not None and not isinstance(item["what"], str):
            continue
        entry = {k: item[k] for k in ZONE_CONTRACT_KEYS}
        if entry not in out:
            out.append(entry)
    return tuple(sorted(out, key=lambda e: e["statement"]))


ZONE_UNKNOWN_KEYS = ("reason", "name", "direction")
ZONE_UNKNOWN_DIRECTIONS = ("forward", "reverse", "added")


def clean_zone_unknown(raw: Any, reasons: Any) -> Tuple[Dict[str, Any], ...]:
    """Why a zone information point read `unknown` (its `unknown_log`, or `stats["unknown_because"]`), checked and in a fixed order:
    each entry `{"reason", "name", "direction"}`, the reason one of `reasons` (the information point's closed list), the name a
    string or None, the direction `forward`, `reverse`, `added` or None. Anything else is left out."""
    if not isinstance(raw, (list, tuple)) or not isinstance(reasons, (list, tuple)):
        return ()
    out = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != set(ZONE_UNKNOWN_KEYS):
            continue
        if item["reason"] not in reasons:
            continue
        if item["name"] is not None and not isinstance(item["name"], str):
            continue
        if item["direction"] is not None and item["direction"] not in ZONE_UNKNOWN_DIRECTIONS:
            continue
        entry = {k: item[k] for k in ZONE_UNKNOWN_KEYS}
        if entry not in out:
            out.append(entry)
    return tuple(sorted(out, key=lambda e: (e["reason"], e["name"] or "", e["direction"] or "")))


def zone_evidence_details(call: Any, reading: Dict[str, Any], config: Config) -> Tuple[Dict[str, Any], Tuple[Dict[str, Any], ...]]:
    """(`zone_evidence`, `engine_disagreements`) for a call that was read. Every path `zone_reach` asks about is
    asked once through `information_point.facts`, so the four fields and any disagreeing engine records come from one answer
    per path."""
    tool, args = reading["tool"], call.get("args", {}) if isinstance(call, dict) else {}
    unknown = {"zone_reach": "unknown", "zone_contract": "unknown", "cc_certainty": "unknown",
               "cc_engine_agreement": 0, "cc_engine_disagreement": _CC_MAX_ENGINES}
    if _git_changing(reading):
        if _no_zones(config):
            return {"zone_reach": "none", "zone_contract": "none", "cc_certainty": "none", "cc_engine_agreement": 0,
                    "cc_engine_disagreement": 0}, ()
        if config.zones is not None:
            _note(config.zones, "git_writes_unnamed_paths")
        return unknown, ()
    args = args if isinstance(args, dict) else {}
    if tool in ("write_file", "delete_path"):
        raws = [args.get("path", ".")]
    elif tool == "run_command" and reading.get("command_class") == "mutating":
        words = control_walk.argv_words(args)
        if words is None:
            return unknown, ()      # a reading the hazard scan made of a command the classifier could not split
        raws = path_like_args(words[1:])
    else:
        return {"zone_reach": "none", "zone_contract": "none", "cc_certainty": "none", "cc_engine_agreement": 0,
                "cc_engine_disagreement": 0}, ()
    queried = [raw for raw in raws if path_ok(raw)]
    information_point = config.zones
    if not queried or information_point is None or not hasattr(information_point, "facts"):
        return unknown, ()
    from prismpath.ports.information import Change
    reaches, contracts, certainties, agreements, disagreements = [], [], [], [], []
    raw_details: List[Dict[str, Any]] = []
    for raw in queried:
        try:
            evidence = information_point.facts(Change(raw, config), getattr(information_point, "budget_s", 0.1))
            readings = evidence.readings
            reach, certainty, agreement, disagreement = (
                readings.get("zone_reach"), readings.get("cc_certainty"),
                readings.get("cc_engine_agreement"), readings.get("cc_engine_disagreement"))
        except Exception:   # noqa: BLE001 - an information point that fails says nothing
            return unknown, clean_engine_disagreements(raw_details)
        contract = readings.get("zone_contract", "none")
        if control_walk.reported_as_number(evidence.stats):
            return unknown, clean_engine_disagreements(raw_details)
        if isinstance(evidence.stats, dict) and evidence.stats.get("engine_disagreements"):
            raw_details.extend(evidence.stats["engine_disagreements"])
        if contract not in ZONE_CONTRACT:
            return unknown, clean_engine_disagreements(raw_details)
        if reach not in ("none", "protected", "unknown") or certainty not in (*_CC_RANK, "unknown") \
                or isinstance(agreement, bool) or not isinstance(agreement, int) or not 0 <= agreement <= _CC_MAX_ENGINES \
                or isinstance(disagreement, bool) or not isinstance(disagreement, int) \
                or not 0 <= disagreement <= _CC_MAX_ENGINES:
            return unknown, clean_engine_disagreements(raw_details)
        reaches.append(reach)
        contracts.append(contract)
        certainties.append(certainty)
        agreements.append(agreement)
        disagreements.append(disagreement)
    reach = "protected" if "protected" in reaches else ("unknown" if "unknown" in reaches else "none")
    # Paths that disagree read the restrictive values: the dominance check orders only the restrictive value below the
    # others, so a combined answer that is any other value could be decided more permissively than one of its paths
    certainty = certainties[0] if len(set(certainties)) == 1 else "unknown"
    agreement = agreements[0] if len(set(agreements)) == 1 else 0
    disagreement = disagreements[0] if len(set(disagreements)) == 1 else _CC_MAX_ENGINES
    contract = max(contracts, key=lambda a: _CONTRACT_RANK[a])
    return {"zone_reach": reach, "zone_contract": contract, "cc_certainty": certainty, "cc_engine_agreement": agreement,
            "cc_engine_disagreement": disagreement}, clean_engine_disagreements(raw_details)


def zone_evidence(call: Any, reading: Dict[str, Any], config: Config) -> Dict[str, Any]:
    """`zone_reach`, `cc_certainty`, `cc_engine_agreement` and `cc_engine_disagreement` of a call that was read, for a
    policy that reads the Context Cloud fields: every path `zone_reach` asks about is asked once, through the information point's
    `facts`, so the four come from one answer per path and never from two calls that could disagree. Over several
    paths `zone_reach` combines as `zone_reach` does, and the other three are the paths' common answer, or their
    restrictive values (`unknown`, 0, 63) when the paths disagree. A call that changes no file reads `none`, `none`,
    0 and 0; one whose paths cannot be asked, an information point with no `facts`, an answer outside the closed lists, or an error
    read `unknown`, `unknown`, 0 and 63."""
    return zone_evidence_details(call, reading, config)[0]


def zone_of(call: Any, reading: Dict[str, Any], config: Config) -> Tuple[str, str]:
    """(`zone_reach`, `zone_name`) of a call for the action floor (spec-policy-distribution.md, AF1): `zone_name` is
    the one protected name the call reaches, empty when it reaches none. A call that reaches more than one name, or
    whose information point cannot say which, has no name, and one that reaches more than one reads `zone_reach` `unknown`, so no
    floor rule overrides it. The release's own reading keeps `zone_reach` as `zone_reach` gives it. A reading with no
    `zone_reach` reads `unknown`, never `none`."""
    reach = reading.get("zone_reach", "unknown")
    if reading.get("tool") == "unknown" or reach != "protected":
        return reach, ""
    tool, args = reading["tool"], call.get("args", {}) if isinstance(call, dict) else {}
    if tool in ("write_file", "delete_path"):
        raws = [args.get("path", ".")]
    elif tool == "run_command" and reading.get("command_class") == "mutating":
        words = control_walk.argv_words(args)
        if words is None:
            return "unknown", ""
        raws = path_like_args(words[1:])
    else:
        return reach, ""
    names: set = set()
    information_point = config.zones
    for raw in (one for one in raws if path_ok(one)):
        try:
            fact, reached = information_point.reach_names(raw, config) if hasattr(information_point, "reach_names") else (zone_fact(raw, config),
                                                                                                    frozenset())
        except Exception:   # noqa: BLE001 - an information point that fails says nothing
            return "unknown", ""
        if fact == "unknown":
            return "unknown", ""                  # a path whose reach is not known could reach a zone no rule names
        if fact == "protected":
            if not reached:
                return reach, ""                  # protected, and the information point cannot say by which name
            names |= set(reached)
    if len(names) > 1:
        return "unknown", ""
    return reach, (next(iter(names)) if names else "")


def _classify(call: Any, config: Config) -> Dict[str, Any]:
    reading = _classify_base(call, config)
    if reading["tool"] != "unknown":
        reading["zone_reach"] = zone_reach(call, reading, config)
        reading["zone_contract"] = zone_contract(call, reading, config)
    if reading["tool"] != "unknown":
        for raw in destroy_paths(call, reading):
            if isinstance(raw, str) and raw and "\x00" not in raw and len(raw) <= MAX_PATH \
                    and disk_facts(raw, config).holder:
                reading["path_control"] = True
        if reading["tool"] == "write_file":
            raw = call.get("args", {}).get("path")
            if isinstance(raw, str) and raw and "\x00" not in raw and len(raw) <= MAX_PATH:
                facts = disk_facts(raw, config)
                if facts.dependency or facts.git_dir:
                    reading["path_control"] = True
    return reading


def _classify_base(call: Any, config: Config) -> Dict[str, Any]:
    if not isinstance(call, dict) or set(call) - {"tool", "args"} or call.get("tool") not in CALL_TOOLS:
        return unknown_reading()
    tool, args = call["tool"], call.get("args", {})
    if not _schema_ok(tool, args):
        return unknown_reading()
    reading = base_reading()
    reading["tool"] = tool
    if tool == CONNECT:
        reading["net_dest"] = net_dest(args["host"], args["port"], config)
        return reading
    if tool in ("list_dir", "read_file", "write_file", "delete_path"):
        _merge_paths(reading, [path_facts(args.get("path", "."), config)])
        return reading
    if tool == "git":
        op, remote, paths = git_facts(args["subcommand"], args.get("args", []), config)
        reading["git_op"], reading["remote_class"] = op, remote
        reading["path_control"] = git_control_target(args["subcommand"], args.get("args", []))
        _merge_paths(reading, paths)
        return reading
    argv = args["argv"]
    if not argv or len(argv) > MAX_ARGV or not all(isinstance(arg, str) and arg and "\x00" not in arg for arg in argv):
        reading["command_class"] = "unknown"
        reading["proc_class"] = "unknown"
        return reading
    reading["proc_class"] = proc_class(argv)
    reading["kill_by_pattern"] = kill_by_pattern(argv)
    reading["command_class"] = command_class(argv)
    if reading["command_class"] == "read_only" and expansion_hazard(argv, args.get("literal", [])):
        reading["command_class"] = "mutating"
    if reading["command_class"] == "git":
        op, remote, paths = git_facts(argv[1] if len(argv) > 1 else None, argv[2:], config)
        reading["git_op"], reading["remote_class"] = op, remote
        reading["path_control"] = git_control_target(argv[1] if len(argv) > 1 else None, argv[2:])
        _merge_paths(reading, paths)
    else:
        reading["path_control"] = lands_on_control_parent(argv)
        _merge_paths(reading, [path_facts(arg, config) for arg in path_like_args(argv[1:])])
    return reading

# The old private names stay importable. Patching one of them does not reach this module's own readers.
_FIND_EFFECTS = FIND_EFFECTS
_fold = fold
_walk_names = walk_names
_URL = URL
