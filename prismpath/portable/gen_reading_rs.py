# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Generate the Rust classifier's word lists and control path tables from the Python classifier, so the two cannot drift.

    python prismpath/portable/gen_reading_rs.py          writes prismpath-rs/src/reading/tables.rs
    python prismpath/portable/gen_reading_rs.py --check  exits 1 if that file is not what the classifier modules
                                                         (prismpath/reading, prismpath/agent/claude_code.py) produce now

`prismpath-rs/src/reading/tables.rs` holds every constant the Rust reading reads off a word list: the program sets of
`run_command` (READ_ONLY, MUTATING, NETWORK, PRIVILEGE, INSTALLERS, FIND_EFFECTS, WRAPPERS), the git subcommand sets and
listing flags, the control path tables (the git control trees, files and ancestors, the tool configuration names, the
dependency trees), the glob characters, the plain word grammar of the Claude Code adapter and the hazard scan's lists,
and the MCP filesystem tool table. Nothing in this file lists a word by hand. `prismpath/tests/test_reading_rs.py` fails
when the committed file is not what this generator writes now, and the Rust crate replays the frozen reading corpus
(`prismpath/portable/conformance/reading.json`) against Python's reading.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, List

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath.agent import claude_code  # noqa: E402
from prismpath.reading import argv_reading, classifier, controls, mcp_map  # noqa: E402

RUST_OUT = REPO / "prismpath-rs" / "src" / "reading" / "tables.rs"


def _literal(text: str) -> str:
    """A Rust string literal for `text`: printable ASCII as it is, everything else as a `\\u{...}` escape."""
    out = []
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif " " <= char <= "~":
            out.append(char)
        else:
            out.append("\\u{%x}" % ord(char))
    return '"' + "".join(out) + '"'


def _words(values: Any) -> List[str]:
    """The words of a tuple in its written order, or of a set in sorted order, so the output is the same every run."""
    return list(values) if isinstance(values, (tuple, list)) else sorted(values)


def _list(name: str, doc: str, values: Any) -> List[str]:
    words = _words(values)
    out = [f"/// {doc}", f"pub const {name}: &[&str] = &["]
    for start in range(0, len(words), 6):
        out.append("    " + ", ".join(_literal(word) for word in words[start:start + 6]) + ",")
    out.append("];")
    out.append("")
    return out


def _chars(name: str, doc: str, values: Any) -> List[str]:
    text = "".join(sorted(values)) if not isinstance(values, str) else values
    return [f"/// {doc}", f"pub const {name}: &str = {_literal(text)};", ""]


def _number(name: str, doc: str, value: int) -> List[str]:
    return [f"/// {doc}", f"pub const {name}: usize = {value};", ""]


def _text(name: str, doc: str, value: str) -> List[str]:
    return [f"/// {doc}", f"pub const {name}: &str = {_literal(value)};", ""]


def _table(name: str, doc: str, mapping: Any) -> List[str]:
    out = [f"/// {doc}", f"pub const {name}: &[(&str, &[&str])] = &["]
    for key, words in mapping.items():
        out.append(f"    ({_literal(key)}, &[{', '.join(_literal(word) for word in _words(words))}]),")
    out += ["];", ""]
    return out


def _ranks(name: str, doc: str, mapping: Any) -> List[str]:
    out = [f"/// {doc}", f"pub const {name}: &[(&str, u8)] = &["]
    for key, rank in mapping.items():
        out.append(f"    ({_literal(key)}, {rank}),")
    out += ["];", ""]
    return out


def _filesystem_tools(name: str, doc: str, mapping: Any) -> List[str]:
    out = [f"/// {doc}", f"pub const {name}: &[(&str, &str, &[&str], &[&str])] = &["]
    for key, (tool, required, optional) in mapping.items():
        out.append(f"    ({_literal(key)}, {_literal(tool)}, &[{', '.join(_literal(w) for w in required)}], "
                   f"&[{', '.join(_literal(w) for w in optional)}]),")
    out += ["];", ""]
    return out


def build_rust() -> str:
    out = ["// SPDX-License-Identifier: Apache-2.0",
           "// Copyright 2026 Crystal Warden Supply Chain Labs LLC",
           "//! The classifier's word lists and control path tables.",
           "//!",
           "//! GENERATED from `prismpath/reading/classifier.py`, `argv_reading.py`, `mcp_map.py` and",
           "//! `prismpath/agent/claude_code.py` by `prismpath/portable/gen_reading_rs.py`. Do not edit by hand:",
           "//! `prismpath/tests/test_reading_rs.py` fails when this file is not what the generator writes now, so the",
           "//! lists cannot drift from the Python classifier.",
           ""]
    c = classifier
    out += _text("MOUNT", "Where the sandbox mounts the workspace.", c.MOUNT)
    out += _list("TOOLS", "The tools of a call, without `connect`.", c.TOOLS)
    out += _list("MODEL_API", "The model's own API hosts.", c.MODEL_API)
    out += _number("MODEL_API_PORT", "The one port a connect to the model's API reads on.", c.MODEL_API_PORT)
    out += _chars("HOST_CHARS", "The characters a host the classifier reads may hold.", c.HOST_CHARS)
    out += _chars("GLOB_CHARS", "The pattern characters of a path.", c.GLOB_CHARS)
    out += _number("MAX_PATH", "The longest path, in characters, the classifier reads.", c.MAX_PATH)
    out += _number("MAX_ARGV", "The most words an argv or a git argument list may hold.", c.MAX_ARGV)
    out += _number("CLASSIFIER_VERSION", "The classifier's version, a field of every reading.", c.CLASSIFIER_VERSION)
    out += _list("GIT_CONTROL_TREES", "Directories below a git directory that change what git runs or reads.",
                 c.GIT_CONTROL_TREES)
    out += _list("GIT_CONTROL_FILES", "Files below a git directory that change what git runs or reads.", c.GIT_CONTROL_FILES)
    out += _list("GIT_CONTROL_ANCESTORS", "Directories that hold git control paths.", c.GIT_CONTROL_ANCESTORS)
    out += _list("CONTROL_TREES", "Control directories, as workspace relative paths.", c.CONTROL_TREES)
    out += _list("CONTROL_FILES", "Control files, as workspace relative paths.", c.CONTROL_FILES)
    out += _list("CONTROL_ANCESTORS", "Directories that hold a control path.", c.CONTROL_ANCESTORS)
    out += _list("CONTROL_NAMES", "Control file names at any depth, compared folded.", c.CONTROL_NAMES)
    out += _list("CONTROL_DIR_NAMES", "Control directory names at any depth, compared folded.", c.CONTROL_DIR_NAMES)
    out += _list("TOOL_CONTROL_NAMES", "Tool configuration file names at any depth, compared folded.", c.TOOL_CONTROL_NAMES)
    out += _list("TOOL_CONTROL_FILES", "Tool configuration files named with their directory.", c.TOOL_CONTROL_FILES)
    out += _list("TOOL_CONTROL_DIRS", "The directory names that hold a tool configuration file.", c.TOOL_CONTROL_DIRS)
    out += _list("CONTROL_PARENT_NAMES", "The directory names that hold a listed control file.", c.CONTROL_PARENT_NAMES)
    out += _list("DEPENDENCY_TREES", "Dependency trees a direct write may not reach into.", c.DEPENDENCY_TREES)
    out += _list("GIT_NON_MODULE_DIRS", "Directories of a git directory that are not submodule names.", c.GIT_NON_MODULE_DIRS)
    out += _list("GIT_ORDINARY_FILES", "Ordinary files of a git directory.", c.GIT_ORDINARY_FILES)
    out += _number("WALK_LIMIT", "The entries a walk below a directory examines for a control file before it stops.", c.WALK_LIMIT)
    out += _list("WALK_SKIP", "Directory names a walk for control files does not enter.", c.WALK_SKIP)
    out += _list("TOOL_PLACEHOLDER_SKIP", "Tool configuration files that get no empty placeholder.", c.TOOL_PLACEHOLDER_SKIP)
    out += _list("ROOT_CONTROL_NAMES", "Control file names the sandbox holds at the workspace root.", controls.ROOT_CONTROL_NAMES)
    out += _list("READ_ONLY", "Programs that write nothing and run nothing.", c.READ_ONLY)
    out += _list("MUTATING", "Programs that change files or run others.", c.MUTATING)
    out += _list("NETWORK", "Programs that reach the network.", c.NETWORK)
    out += _list("PRIVILEGE", "Programs that raise privilege or leave the sandbox.", c.PRIVILEGE)
    out += _table("INSTALLERS", "Package managers and the first words that make them fetch.", c.INSTALLERS)
    out += _list("FIND_EFFECTS", "The options of find that write, delete or run a program.", c.FIND_EFFECTS)
    out += _list("FIND_EXEC", "The options of find that run a program.", c.FIND_EXEC)
    out += _list("WRAPPERS", "Programs that run other programs.", c.WRAPPERS)
    out += _list("PROC_TREE", "Programs that run children.", c.PROC_TREE)
    out += _list("GIT_LOCAL_READ", "git subcommands that read the repository only.", c.GIT_LOCAL_READ)
    out += _list("GIT_LOCAL_WRITE", "git subcommands that write the repository.", c.GIT_LOCAL_WRITE)
    out += _list("GIT_MUTATING", "git subcommands that cannot be undone.", c.GIT_MUTATING)
    out += _list("GIT_NETWORK", "git subcommands that reach the network.", c.GIT_NETWORK)
    out += _list("GIT_PATH_ARGS", "git subcommands whose arguments may name paths.", c.GIT_PATH_ARGS)
    out += _list("GIT_UNSAFE_OPTIONS", "git options that run a program or leave the repository.", c.GIT_UNSAFE_OPTIONS)
    out += _list("GIT_UNSAFE_LONG", "Long git options that write, run or read outside the repository.", c.GIT_UNSAFE_LONG)
    out += _table("GIT_LIST_FLAGS", "Flags that keep `git tag` or `git branch` a listing.", c.GIT_LIST_FLAGS)
    out += _list("GIT_LIST_VALUE_FLAGS", "Listing flags that take a value.", c.GIT_LIST_VALUE_FLAGS)
    out += _list("GIT_LIST_PREFIXES", "Prefixes of listing flags that carry their value.", c.GIT_LIST_PREFIXES)
    out += _table("GIT_LIST_SWITCH", "The flags that make `git tag` or `git branch` a listing.", c.GIT_LIST_SWITCH)
    out += _list("EXPANSION_HAZARD_PROGRAMS", "Read only programs with an option that writes or runs.",
                 argv_reading.EXPANSION_HAZARD_PROGRAMS)
    out += _list("LANDING_PROGRAMS", "Programs that put a file at a name another word gives.", argv_reading.LANDING_PROGRAMS)
    out += _list("SYSTEM_DIRS", "The directories whose programs are read by base name.", argv_reading.SYSTEM_DIRS)
    out += _list("MCP_RESOURCE_METHODS", "MCP requests that read a resource.", mcp_map.RESOURCE_METHODS)
    out += _filesystem_tools("MCP_FILESYSTEM_TOOLS", "The reference filesystem server's tools and what each reads as.",
                             mcp_map.FILESYSTEM_TOOLS)
    k = claude_code
    out += _chars("SHELL_OPERATORS", "Characters that put a Bash command outside the plain word grammar.", k.SHELL_OPERATORS)
    out += _chars("PLAIN", "Characters of a plain word.", k.PLAIN)
    out += _chars("QUOTED", "Characters allowed inside quotes besides the other quote.", k.QUOTED)
    out += _list("WRITE_TOOLS", "Claude Code tools that write a file.", k.WRITE_TOOLS)
    out += _chars("HAZARD_STRIP", "Characters the hazard scan removes before it reads the text.", k.STRIP)
    out += _chars("HAZARD_TOKEN_SEPARATORS", "Characters besides white space that end a hazard scan token.", k.TOKEN_SEPS)
    out += _chars("HAZARD_GLOB", "Pattern characters of the hazard scan.", k.SCAN_GLOB)
    out += _table("SCAN_INSTALLERS", "Installers and fetch words of the hazard scan.", k.SCAN_INSTALLERS)
    out += _list("SCAN_WRITERS", "Programs the hazard scan reads as changing files.", k.SCAN_WRITERS)
    out += _list("GIT_WRITE_WORDS", "git words the hazard scan reads as changing files.", k.GIT_WRITE_WORDS)
    out += _ranks("GIT_RANK", "How severe a git operation is for the hazard scan.", k.GIT_RANK)
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    text = build_rust()
    if args.check:
        if not RUST_OUT.exists() or RUST_OUT.read_text(encoding="utf-8") != text:
            print(f"{RUST_OUT.relative_to(REPO)}: not what the Python classifier generates now")
            return 1
        return 0
    RUST_OUT.parent.mkdir(parents=True, exist_ok=True)
    RUST_OUT.write_text(text, encoding="utf-8")
    print(f"wrote {RUST_OUT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
