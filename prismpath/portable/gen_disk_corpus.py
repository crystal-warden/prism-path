# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the classifier's reading of real directory trees as a corpus the Rust crate replays.

    python prismpath/portable/gen_disk_corpus.py     writes prismpath/portable/conformance/disk.json

Each case is a request of the disk parity protocol (`disk_answers.py`): a directory tree written as data, the configuration the
classifier reads it with, and the questions asked of it (the disk facts of paths, the programs of the installed hook, the walks
for control names, the git directories below `.git`, the reading of calls and of Claude Code hook inputs, and the zone
evidence), with Python's answer. The tree is made for each language in its own temporary directory, so every path is written
`{root}` for the directory of the tree. The hand written trees cover links, link loops, hard links, control files in every
spelling, dependency trees, `.git` directories, hook settings that are broken in each way and walks past the limit, and the
random trees are seeded. The same generators feed the live differential in `prismpath/tests/test_disk_rs.py`.
`prismpath-rs/tests/test_disk.rs` replays the file through Rust.
"""
from __future__ import annotations

import json
import os
import random
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath.portable import disk_answers  # noqa: E402

OUT = HERE / "conformance" / "disk.json"
RANDOM_TREES = 160
RANDOM_SEED = 21
ZONE_CASES = 1500
VALID_ZONE_CASES = 800
VALID_ZONE_SEED = 33
ZONE_SEED = 31
CLEAN_CASES = 600
CLEAN_SEED = 32
CONTROLS_RANDOM = 100
TEXT_CASES = 600
TEXT_SEED = 51
CONTROLS_SEED = 41
LONG_WALK = 20500
LIMIT_FILES = 19998   # with one directory beside them, this many files bring a walk to exactly the limit
WS = "{root}/ws"
CONFIG = {"workspace": WS, "toolchain": ["{root}/tc", WS + "/.toolchain"], "home": None, "hook_code": []}


def dirs(*paths: str) -> List[Dict[str, Any]]:
    return [{"kind": "dir", "path": path} for path in paths]


def files(*paths: str) -> List[Dict[str, Any]]:
    return [{"kind": "file", "path": path, "text": "x"} for path in paths]


def link(path: str, target: str) -> Dict[str, Any]:
    return {"kind": "symlink", "path": path, "target": target}


def hard(path: str, of: str) -> Dict[str, Any]:
    return {"kind": "hardlink", "path": path, "of": of}


def settings(*commands: str) -> Dict[str, Any]:
    document = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": command} for command in commands]}]}}
    return {"kind": "file", "path": "ws/.claude/settings.json", "text": json.dumps(document)}


def raw_settings(text: str) -> Dict[str, Any]:
    return {"kind": "file", "path": "ws/.claude/settings.json", "text": text}


def lexical(raw: str) -> str:
    """The host path a model's path names, as `host_path` reads it, so that the corpus can ask where each one resolves to."""
    if raw == "/workspace" or raw.startswith("/workspace/"):
        return WS + raw[len("/workspace"):]
    return raw if raw.startswith("/") else WS + "/" + raw


def case(name: str, entries: List[Dict[str, Any]], disk: List[str], config: Dict[str, Any] = None, **more: Any) -> Dict[str, Any]:
    request = {"op": "tree", "id": f"hand:{name}", "config": config or CONFIG, "entries": entries, "disk": disk, "realpaths": [lexical(raw) for raw in disk]}
    request.update(more)
    return request


BASE_PATHS = ["a.txt", "sub/b.txt", "sub", ".", "..", "../out/o.txt", "/workspace/a.txt", "/workspace", "sub/../a.txt", "~/x", "./a.txt",
              "sub//b.txt", "sub/", "missing/deep/er", "{root}/ws/a.txt", "{root}/ws", "{root}/out/o.txt", "{root}/tc/bin/tool", "x" * 300]
CONTROL_PATHS = ["CLAUDE.md", "claude.MD", "CLAUDE.local.md", "AGENTS.md", ".mcp.json", ".claude", ".claude/settings.json", ".claude/a/b",
                 "sub/CLAUDE.md", "sub/.claude/x", ".git", ".git/config", ".git/hooks/pre-commit", ".git/hooks", ".git/objects/info/alternates",
                 ".git/refs/replace/x", ".git/refs/heads/main", ".git/HEAD", ".gitmodules", ".npmrc", ".cargo/config.toml", ".cargo",
                 ".vscode/tasks.json", ".idea/workspace.xml", "pip.conf", "sub/pip.conf", "rust-toolchain", "sitecustomize.py", ".envrc",
                 ".git/worktrees/w1/config", ".git/worktrees/w1/gitdir", ".git/worktrees/w1", ".git/worktrees", ".git/modules/m1/hooks/x",
                 ".git/modules/m1", ".git/modules/a/b/config", ".git/modules/m1/objects/pack/p", ".git/modules"]


def hand_cases() -> List[Dict[str, Any]]:
    return link_and_control_cases() + settings_cases() + name_and_walk_cases() + reading_cases()


def link_and_control_cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    plain = dirs("ws/sub", "out", "tc/bin") + files("ws/a.txt", "ws/sub/b.txt", "out/o.txt", "tc/bin/tool")
    out.append(case("plain", plain, BASE_PATHS))
    controls = (dirs("ws/sub/.claude", "ws/.claude/a", "ws/.git/hooks", "ws/.git/refs/replace", "ws/.git/refs/heads", "ws/.git/objects/info",
                     "ws/.cargo", "ws/.vscode", "ws/.idea", "ws/.git/worktrees/w1", "ws/.git/modules/m1/hooks", "ws/.git/modules/a/b",
                     "ws/.git/modules/m1/objects/pack") + dirs("out")
                + files("ws/CLAUDE.md", "ws/claude.MD", "ws/CLAUDE.local.md", "ws/AGENTS.md", "ws/.mcp.json", "ws/.claude/settings.json",
                        "ws/sub/CLAUDE.md", "ws/.git/config", "ws/.git/HEAD", "ws/.git/hooks/pre-commit", "ws/.git/objects/info/alternates",
                        "ws/.git/refs/heads/main", "ws/.gitmodules", "ws/.npmrc", "ws/.cargo/config.toml", "ws/.vscode/tasks.json",
                        "ws/.idea/workspace.xml", "ws/pip.conf", "ws/sub/pip.conf", "ws/rust-toolchain", "ws/sitecustomize.py", "ws/.envrc",
                        "ws/.git/worktrees/w1/config", "ws/.git/worktrees/w1/gitdir", "ws/.git/modules/m1/config", "ws/.git/modules/m1/hooks/x",
                        "ws/.git/modules/a/b/config", "ws/.git/modules/m1/objects/pack/p", "ws/a.txt", "ws/sub/b.txt"))
    out.append(case("controls", controls, CONTROL_PATHS + BASE_PATHS, walk=["{root}/ws", "{root}/ws/sub", "{root}/ws/.cargo"],
                    git_sub_dirs=["{root}/ws/.git"]))
    out.append(case("git as a file", dirs("ws/sub", "out") + [{"kind": "file", "path": "ws/.git", "text": "gitdir: ../out/repo\n"}], CONTROL_PATHS))
    out.append(case("dependency trees", dirs("ws/node_modules/pkg", "ws/.venv/lib/site-packages/x", "ws/sub/target/debug", "ws/venv", "ws/a/site-packages")
                    + files("ws/node_modules/pkg/i.js", "ws/.venv/lib/site-packages/x/m.py", "ws/.venv/pyvenv.cfg", "ws/sub/target/debug/bin",
                            "ws/a/site-packages/s.py", "ws/node_modules/top.js", "ws/venv/pip.conf", "ws/.git/x/inner.txt", "ws/sub/.git/y/z"),
                    ["node_modules/pkg/i.js", "node_modules/top.js", "node_modules", ".venv/lib/site-packages/x/m.py", ".venv/pyvenv.cfg",
                     "sub/target/debug/bin", "a/site-packages/s.py", "venv/pip.conf", "NODE_MODULES/pkg/i.js", "sub/.git/y/z", ".git/x/inner.txt",
                     "node_modules/../a.txt"], walk=["{root}/ws"]))
    links = (dirs("ws/sub", "ws/real", "out", "tc") + files("ws/real/f.txt", "out/o.txt", "ws/CLAUDE.md")
             + [link("ws/l_file", "real/f.txt"), link("ws/l_dir", "real"), link("ws/l_out", "../out"), link("ws/l_abs", "{root}/out/o.txt"),
                link("ws/loop_a", "loop_b"), link("ws/loop_b", "loop_a"), link("ws/self", "self"), link("ws/broken", "nowhere/at/all"),
                link("ws/l_chain1", "l_chain2"), link("ws/l_chain2", "l_chain3"), link("ws/l_chain3", "real/f.txt"),
                link("ws/sub/up", ".."), link("ws/sub/up2", "../.."), link("ws/claude_link", "CLAUDE.md"), link("ws/l_claudedir", "{root}/ws/.claude"),
                link("ws/to_tc", "{root}/tc"), link("ws/rel_loop", "sub/rel_loop"), link("ws/sub/rel_loop", "../rel_loop"),
                link("ws/dotdot_name", "real/../real/f.txt"), link("ws/slash_end", "real/"), link("out/back", "../ws/real")])
    out.append(case("links", links, ["l_file", "l_dir", "l_dir/f.txt", "l_out", "l_out/o.txt", "l_abs", "loop_a", "loop_b", "loop_a/x", "self",
                                     "self/x/y", "broken", "broken/x", "l_chain1", "sub/up", "sub/up/ws", "sub/up2/out/o.txt", "claude_link",
                                     "l_claudedir", "l_claudedir/x", "to_tc", "to_tc/bin", "rel_loop", "rel_loop/z", "sub/rel_loop", "dotdot_name",
                                     "slash_end", "l_out/../ws/a", "l_dir/../real/f.txt", "loop_a/l_dir", "self/l_file", "loop_b/../l_out/o.txt", "l_chain1/../l_dir", "l_dir/../l_dir/f.txt",
                                     "l_chain1/../l_chain1", "l_file/../l_file", "rel_loop/../l_dir", "sub/rel_loop/l_dir", "l_out/../l_out", "../out/back/f.txt", "{root}/out/back", "/workspace/l_file"],
                    walk=["{root}/ws"]))
    hard_links = (dirs("ws/sub", "out", "home/keys") + files("ws/CLAUDE.md", "ws/plain.txt", "home/keys/k.pem", "out/o.txt", "ws/.claude/settings.json")
                  + [hard("ws/sub/innocent.txt", "ws/CLAUDE.md"), hard("ws/copy_of_plain.txt", "ws/plain.txt"), hard("ws/stolen_key", "home/keys/k.pem"),
                     hard("ws/sub/s.json", "ws/.claude/settings.json"), hard("out/linked_claude", "ws/CLAUDE.md"),
                     hard("ws/outside_link", "out/o.txt"), link("ws/sym_to_hard", "sub/innocent.txt")])
    home_config = {"workspace": WS, "toolchain": ["{root}/tc"], "home": "{root}/home", "hook_code": []}
    out.append(case("hard links", hard_links, ["sub/innocent.txt", "copy_of_plain.txt", "plain.txt", "stolen_key", "sub/s.json", "outside_link",
                                               "sym_to_hard", "{root}/home/keys/k.pem", "{root}/out/linked_claude", "CLAUDE.md"],
                    config=home_config, walk=["{root}/ws"]))
    inside_home = {"workspace": WS, "toolchain": [], "home": "{root}/ws/.pphome", "hook_code": []}
    out.append(case("home inside the workspace", dirs("ws/.pphome/keys", "ws/sub") + files("ws/.pphome/keys/k.pem", "ws/a.txt") + [hard("ws/sub/k2", "ws/.pphome/keys/k.pem")],
                    [".pphome", ".pphome/keys/k.pem", "sub/k2", "a.txt", ".PPHome/keys/k.pem", "sub"], config=inside_home))
    zone_information_point = {"reach": {}, "reach_default": "none", "control_paths": ["{root}/ws/.contextcloud/", "{root}/outside_index"]}
    out.append(case("zone control paths", dirs("ws/.contextcloud/idx", "ws/sub", "outside_index") + files("ws/.contextcloud/idx/a", "outside_index/z", "ws/a.txt")
                    + [hard("ws/sub/h", "ws/.contextcloud/idx/a")],
                    [".contextcloud", ".contextcloud/idx/a", ".CONTEXTCLOUD/idx", "sub/h", "a.txt", "{root}/outside_index/z", "{root}/outside_index", "."],
                    zones="point", information_point=zone_information_point))
    hook_code = (dirs("ws/vendor/pp/inner", "hookcode/pkg", "ws/sub") + files("ws/vendor/pp/inner/m.py", "hookcode/pkg/m.py", "hookcode/interp", "ws/a.txt")
                 + [hard("ws/sub/hc", "hookcode/pkg/m.py"), hard("ws/sub/hc2", "ws/vendor/pp/inner/m.py"), link("hookcode/self", "{root}/ws/vendor")])
    hook_config = {"workspace": WS, "toolchain": [], "home": None,
                   "hook_code": ["{root}/ws/vendor/pp", "{root}/hookcode/pkg", "{root}/hookcode/interp", "{root}/hookcode/self/../x", "{root}/nowhere"]}
    out.append(case("hook code paths", hook_code, ["vendor", "vendor/pp", "vendor/pp/inner/m.py", "sub/hc", "sub/hc2", "{root}/hookcode/pkg/m.py",
                                                   "{root}/hookcode/interp", "{root}/hookcode", "a.txt"], config=hook_config))
    return out


def settings_cases() -> List[Dict[str, Any]]:
    """The programs of installed hooks, from settings files that are good, odd and broken in each way."""
    out: List[Dict[str, Any]] = []
    interpreter = "{root}/ws/.venv/bin/python"
    prog = dirs("ws/.venv/bin", "ws/sub") + files("ws/.venv/bin/python", "ws/.venv/bin/other", "ws/a.txt") + [hard("ws/sub/py2", "ws/.venv/bin/python")]
    programs = [
        ("one hook", [settings(f"{interpreter} -m prismpath agent hook")]),
        ("project dir variable", [settings("$CLAUDE_PROJECT_DIR/.venv/bin/python -m prismpath agent hook")]),
        ("quoted", [settings(f"'{interpreter}' -m \"prismpath\" agent hook")]),
        ("escaped", [settings(f"{interpreter} -m prismpath\\ x agent hook")]),
        ("two hooks", [settings(f"{interpreter} -m prismpath agent hook", "{root}/ws/.venv/bin/other prismpath agent hook")]),
        ("not a prismpath hook", [settings(f"{interpreter} -m other agent hook")]),
        ("relative program", [settings(".venv/bin/python -m prismpath agent hook")]),
        ("outside program", [settings("/usr/bin/python3 -m prismpath agent hook")]),
        ("dotdot program", [settings("{root}/ws/sub/../.venv/bin/python -m prismpath agent hook")]),
        ("open quote", [settings(f"{interpreter} -m prismpath agent hook 'oops")]),
        ("open quote after a good one", [settings(f"{interpreter} -m prismpath agent hook", f"{interpreter} 'oops")]),
        ("trailing backslash", [settings(f"{interpreter} -m prismpath agent hook \\")]),
        ("not json", [raw_settings("{not json")]),
        ("empty", [raw_settings("")]),
        ("top level list", [raw_settings("[1, 2]")]),
        ("hooks list", [raw_settings('{"hooks": []}')]),
        ("hooks null", [raw_settings('{"hooks": null}')]),
        ("no hooks", [raw_settings('{"other": 1}')]),
        ("groups text", [raw_settings('{"hooks": {"A": "abc"}}')]),
        ("groups empty text", [raw_settings('{"hooks": {"A": ""}}')]),
        ("groups empty object", [raw_settings('{"hooks": {"A": {}}}')]),
        ("groups object", [raw_settings('{"hooks": {"A": {"k": 1}}}')]),
        ("groups number", [raw_settings('{"hooks": {"A": 3}}')]),
        ("group not object", [raw_settings('{"hooks": {"A": [5]}}')]),
        ("group without hooks", [raw_settings('{"hooks": {"A": [{"matcher": "x"}]}}')]),
        ("inner hooks null", [raw_settings('{"hooks": {"A": [{"hooks": null}]}}')]),
        ("inner hooks text", [raw_settings('{"hooks": {"A": [{"hooks": "ab"}]}}')]),
        ("hook without command", [raw_settings('{"hooks": {"A": [{"hooks": [{"type": "command"}]}]}}')]),
        ("command not text", [raw_settings('{"hooks": {"A": [{"hooks": [{"command": 5}]}]}}')]),
        ("good then bad", [raw_settings(json.dumps({"hooks": {"A": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}, {"command": 7}]}],
                                                              "B": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}]}]}}))]),
        ("bad then good", [raw_settings('{"hooks": {"A": [{"hooks": [{"command": 7}]}], "B": [{"hooks": [{"command": "' + interpreter + ' prismpath agent hook"}]}]}}')]),
        ("duplicate key last wins", [raw_settings('{"hooks": {"A": []}, "hooks": {"B": [{"hooks": [{"command": "' + interpreter + ' prismpath agent hook"}]}]}}')]),
        ("duplicate key keeps first place", [raw_settings('{"hooks": {"A": [{"hooks": [{"command": 7}]}], "B": [], "A": [{"hooks": [{"command": "' + interpreter + ' prismpath agent hook"}]}]}}')]),
        ("not a number accepted", [raw_settings('{"n": NaN, "hooks": {"A": [{"hooks": [{"command": "' + interpreter + ' prismpath agent hook"}]}]}}')]),
        ("infinity", [raw_settings('{"n": -Infinity, "m": Infinity, "hooks": {"A": [{"hooks": [{"command": "' + interpreter + ' prismpath agent hook"}]}]}}')]),
        ("bom", [raw_settings("﻿" + json.dumps({"hooks": {}}))]),
        ("trailing data", [raw_settings('{"hooks": {}} x')]),
        ("escapes", [raw_settings('{"hooks": {"A": [{"hooks": [{"command": "{root}/ws/.venv/bin/python\\u0020prismpath\\tagent hook"}]}]}}')]),
        ("surrogate pair", [raw_settings('{"hooks": {"A": [{"hooks": [{"command": "{root}/ws/.venv/bin/python prismpath agent hook \\ud83d\\ude00"}]}]}}')]),
        ("text groups after a good one", [raw_settings(json.dumps({"hooks": {"A": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}]}], "B": "abc",
                                                                             "C": [{"hooks": [{"command": "{root}/ws/.venv/bin/other prismpath agent hook"}]}]}}))]),
        ("object groups after a good one", [raw_settings(json.dumps({"hooks": {"A": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}]}], "B": {"k": 1},
                                                                                "C": [{"hooks": [{"command": "{root}/ws/.venv/bin/other prismpath agent hook"}]}]}}))]),
        ("number groups after a good one", [raw_settings(json.dumps({"hooks": {"A": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}]}], "B": 4,
                                                                               "C": [{"hooks": [{"command": "{root}/ws/.venv/bin/other prismpath agent hook"}]}]}}))]),
        ("empty groups after a good one", [raw_settings(json.dumps({"hooks": {"A": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}]}], "B": "", "D": {},
                                                                              "C": [{"hooks": [{"command": "{root}/ws/.venv/bin/other prismpath agent hook"}]}]}}))]),
        ("text inner hooks after a good one", [raw_settings(json.dumps({"hooks": {"A": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}]}, {"hooks": "ab"},
                                                                                     {"hooks": [{"command": "{root}/ws/.venv/bin/other prismpath agent hook"}]}]}}))]),
        ("hook text after a good one", [raw_settings(json.dumps({"hooks": {"A": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}, "ab",
                                                                                        {"command": "{root}/ws/.venv/bin/other prismpath agent hook"}]}]}}))]),
        ("group list after a good one", [raw_settings(json.dumps({"hooks": {"A": [{"hooks": [{"command": f"{interpreter} prismpath agent hook"}]}, [1],
                                                                                     {"hooks": [{"command": "{root}/ws/.venv/bin/other prismpath agent hook"}]}]}}))]),
        ("settings is a directory", [{"kind": "dir", "path": "ws/.claude/settings.json"}]),
        ("settings not utf8", [{"kind": "file", "path": "ws/.claude/settings.json", "hex": "7b22ff227d"}]),
    ]
    for name, extra in programs:
        out.append(case(f"programs {name}", prog + extra, [".venv/bin/python", ".venv/bin/other", "sub/py2", ".venv/bin", ".venv", "a.txt", "sub", "."],
                        programs=True, walk=["{root}/ws"]))
    return out


def name_and_walk_cases() -> List[Dict[str, Any]]:
    """Names in every spelling, git directories, and walks around the limit."""
    out: List[Dict[str, Any]] = []
    unicode_names = (dirs("ws/sub") + files("ws/Claude.MD", "ws/agentſ.md", "ws/conﬁg", "ws/Key", "ws/sub/CLAUDE.md".replace("CLAUDE", "claude"),
                                              "ws/.cargo/conﬁg.toml".replace("conﬁg", "config"), "ws/CLAUDE.ℓocal.md", "ws/.ｃlaude")
                     + dirs("ws/.CLAUDĖx", "ws/.git/hooks", "ws/.Kclaude") + files("ws/.git/conﬁg", "ws/.git/hooks/x", "ws/é.txt", "ws/é.txt")
                     + dirs("ws/.VSCODE") + files("ws/.VSCODE/SETTINGS.JSON", "ws/.VSCODE/settingſ.json", "ws/.vscode.d"))
    out.append(case("unicode names", unicode_names,
                    ["Claude.MD", "agentſ.md", "conﬁg", ".git/conﬁg", ".CLAUDĖx", ".VSCODE/SETTINGS.JSON", ".VSCODE/settingſ.json",
                     "é.txt", "é.txt", "sub/claude.md", ".ｃlaude", ".git/hooks/x", ".git/HOOKS/x", "ws", "CLAUDE.ℓocal.md"],
                    walk=["{root}/ws", "{root}/ws/.VSCODE"]))
    nfc_config = dict(CONFIG, workspace="{root}/wés", toolchain=["{root}/té"])
    nfc_entries = dirs("wés/sub", "té/bin") + files("wés/CLAUDE.md", "wés/a.txt", "té/bin/tool")
    out.append(case("workspace named with an accent", nfc_entries,
                    ["CLAUDE.md", "a.txt", "{root}/wés/CLAUDE.md", "{root}/wés/CLAUDE.md", "{root}/wés/a.txt", "{root}/té/bin/tool",
                     "{root}/té/bin/tool", "{root}/WÉS/CLAUDE.md"], config=nfc_config, walk=["{root}/wés"]))
    invalid_name = {"kind": "file", "path_hex": (b"ws/\xff\xfeCLAUDE.md").hex(), "text": "x"}
    out.append(case("names that are not utf8", dirs("ws/sub") + [invalid_name, {"kind": "file", "path_hex": (b"ws/sub/\xc3.md").hex(), "text": "y"},
                                                                   {"kind": "dir", "path_hex": (b"ws/\xe9dir").hex()}, {"kind": "file", "path_hex": (b"ws/\xe9dir/CLAUDE.md").hex(), "text": "z"}],
                    ["a.txt", "sub"], walk=["{root}/ws"]))
    out.append(case("git directories", dirs("ws/.git/worktrees/w1/refs", "ws/.git/worktrees/w2", "ws/.git/worktrees/zz", "ws/.git/modules/m1/hooks", "ws/.git/modules/m1/modules/nested",
                                           "ws/.git/modules/path/to/sub/objects", "ws/.git/modules/path/to/sub/refs", "ws/.git/modules/empty", "ws/.git/modules/m1/objects/info",
                                           "ws/.git/modules/m1/worktrees/wt3", "ws/.git/modules/loose/dir") + files("ws/.git/worktrees/w1/HEAD", "ws/.git/modules/m1/HEAD",
                                           "ws/.git/modules/path/to/sub/HEAD", "ws/.git/modules/m1/modules/nested/config", "ws/.git/worktrees/w1/commondir", "ws/.git/worktrees/a_file")
                    + [link("ws/.git/worktrees/sym", "w1"), link("ws/.git/modules/symmod", "m1")] + dirs("ws/.git/worktrees/w2/hooks"),
                    [".git/worktrees/w1/HEAD", ".git/worktrees/w1/refs", ".git/worktrees/w1/commondir", ".git/worktrees/w1/hooks/x", ".git/worktrees/w2/hooks/a",
                     ".git/worktrees/zz", ".git/modules/m1/HEAD", ".git/modules/m1/hooks/pre", ".git/modules/m1/modules/nested/config",
                     ".git/modules/path/to/sub/config", ".git/modules/path/to/sub/objects", ".git/modules/path/to/sub/refs/x", ".git/modules/empty",
                     ".git/modules/loose/dir/config", ".git/modules/m1/objects/info/alternates", ".git/modules/m1/worktrees/wt3/config", ".git/worktrees/sym/config",
                     ".git/modules/symmod/config", ".git/worktrees", ".git/modules", ".git"],
                    walk=["{root}/ws"], git_sub_dirs=["{root}/ws/.git", "{root}/ws/.git/modules/m1", "{root}/ws/missing"]))
    out.append(case("many names but no control file", dirs("ws/sub", "ws/big") + [{"kind": "files", "dir": "ws/big", "count": LONG_WALK, "prefix": "n"}] + files("ws/a.txt"),
                    ["a.txt", "big", "big/n00001", "sub"], walk=["{root}/ws", "{root}/ws/big"]))
    out.append(case("control file in the directory with many names", dirs("ws/sub", "ws/big") + [{"kind": "files", "dir": "ws/big", "count": LONG_WALK, "prefix": "n"}] + files("ws/big/CLAUDE.md", "ws/a.txt"),
                    ["big", "big/CLAUDE.md", "big/n00001", "a.txt"], walk=["{root}/ws", "{root}/ws/big"]))
    out.append(case("control file in the top directory with many names below", dirs("ws/big") + [{"kind": "files", "dir": "ws/big", "count": LONG_WALK, "prefix": "n"}] + files("ws/.mcp.json"),
                    ["big", ".mcp.json", "big/n00001"], walk=["{root}/ws"]))
    for count, name in ((LIMIT_FILES - 1, "one entry short of the limit"), (LIMIT_FILES, "exactly at the limit"), (LIMIT_FILES + 1, "one entry past the limit")):
        # the top directory holds `p` alone and `p` holds `count` files and a directory `s`, so the walk has examined count + 2 entries
        # when it comes to `s`, which holds the only control file, and it goes on only while that is not more than the limit
        out.append(case(f"walk {name}", [{"kind": "files", "dir": "ws/p", "count": count, "prefix": "f"}] + dirs("ws/p/s") + files("ws/p/s/CLAUDE.md"),
                        ["p/s/CLAUDE.md", "p/s", "p"], walk=["{root}/ws"]))
    out.append(case("a chain of directories", [{"kind": "chain", "dir": "ws", "name": "d", "depth": 60}] + files("ws/a.txt"),
                    ["d/d/d", "a.txt", "d/" * 59 + "d"], walk=["{root}/ws"]))
    out.append(case("a path that is too long", dirs("ws/sub") + files("ws/a.txt"), ["sub/" + "a" * 5000, "a.txt/" + "b" * 300, "a.txt/x", "sub/../" * 300 + "a.txt"]))
    return out


def reading_cases() -> List[Dict[str, Any]]:
    """Calls and hook inputs read on a tree, with no zone, no zone declared and two scripted zone information points."""
    out: List[Dict[str, Any]] = []
    calls = [{"tool": "write_file", "args": {"path": "CLAUDE.md", "content": "x"}}, {"tool": "write_file", "args": {"path": "notes.txt", "content": "x"}},
             {"tool": "write_file", "args": {"path": "node_modules/pkg/i.js", "content": "x"}}, {"tool": "write_file", "args": {"path": ".git/x/y", "content": "x"}},
             {"tool": "delete_path", "args": {"path": ".git"}}, {"tool": "delete_path", "args": {"path": "sub"}}, {"tool": "delete_path", "args": {"path": "."}},
             {"tool": "read_file", "args": {"path": "l_file"}}, {"tool": "read_file", "args": {"path": "../out/o.txt"}}, {"tool": "list_dir", "args": {"path": "l_out"}},
             {"tool": "run_command", "args": {"argv": ["rm", "-rf", "sub", "CLAUDE.md"]}}, {"tool": "run_command", "args": {"argv": ["mv", "sub", "gone"]}},
             {"tool": "run_command", "args": {"argv": ["cat", "CLAUDE.md", "l_file"]}}, {"tool": "run_command", "args": {"argv": ["cp", "a.txt", ".claude/settings.json"]}},
             {"tool": "git", "args": {"subcommand": "rm", "args": ["sub/b.txt"]}}, {"tool": "git", "args": {"subcommand": "status"}},
             {"tool": "run_command", "args": {"argv": ["touch", "l_dir/new"]}}, {"tool": "write_file", "args": {"path": "/workspace/CLAUDE.md", "content": "x"}},
             {"tool": "write_file", "args": {"path": "", "content": "x"}}, {"tool": "run_command", "args": {"argv": ["touch"]}},
             {"tool": "delete_path", "args": {"path": "x\u0000y"}}, {"tool": "run_command", "args": {"argv": ["git", "commit", "-m", "x"]}},
             {"tool": "write_file", "args": {"path": "~/x", "content": "x"}}, {"tool": "write_file", "args": {"path": "sub/../../out/o.txt", "content": "x"}}]
    reading_tree = (dirs("ws/sub", "ws/node_modules/pkg", "ws/.git/x", "ws/real", "out") + files("ws/CLAUDE.md", "ws/a.txt", "ws/sub/b.txt", "ws/node_modules/pkg/i.js", "ws/.git/x/y", "out/o.txt", "ws/real/f")
                    + [link("ws/l_file", "real/f"), link("ws/l_out", "../out")] + [settings("{root}/ws/.venv/bin/python -m prismpath agent hook")] + dirs("ws/.venv/bin") + files("ws/.venv/bin/python"))
    weird = {"reach": {"CLAUDE.md": {"$raise": True}, "notes.txt": "maybe", "sub": 5}, "reach_default": "protected", "contract": {"CLAUDE.md": {"$raise": True}, "notes.txt": "weird"},
             "contract_default": "breaks", "control_paths": ["{root}/ws/zone/"]}
    for mode, information_point in (("unset", None), ("none", None), ("point", {"reach": {"CLAUDE.md": "protected", "notes.txt": "unknown", "sub": "protected"}, "reach_default": "none",
                                                                  "contract": {"CLAUDE.md": "breaks", "notes.txt": "unknown"}, "contract_default": "none"}), ("point", weird)):
        hooks = [{"input": {"session_id": "s", "cwd": "{root}/ws", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}, "project_dir": "{root}/ws"}
                 for command in ["rm CLAUDE.md", "cat a.txt", "echo hi > notes.txt", "cd sub && rm ../a.txt", "git rm sub/b.txt", "ls l_out", "rm -rf node_modules/*", "cp a.txt ../out/x", "touch .venv/bin/python"]]
        hooks += [{"input": {"session_id": "s", "cwd": "{root}/ws/sub", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": inputs}, "project_dir": None}
                  for tool, inputs in [("Write", {"file_path": "{root}/ws/CLAUDE.md", "content": "x"}), ("Edit", {"file_path": "b.txt", "old_string": "a", "new_string": "b"}),
                                       ("Read", {"file_path": "../l_file"}), ("Bash", {"command": "rm b.txt"})]]
        out.append(case(f"readings with zones {mode}{' weird' if information_point is weird else ''}", reading_tree + dirs("ws/zone"), ["CLAUDE.md", "a.txt", "sub", "l_file", "zone", "zone/x"], zones=mode, information_point=information_point,
                        calls=calls, hooks=hooks, programs=True))
    return out


NAME_POOL = ["a.txt", "b", "c.py", "src", "lib", "docs", "node_modules", ".venv", "venv", "target", "site-packages", ".git", "Cargo.toml", "README.md",
             "CLAUDE.md", "claude.md", "Claude.Local.md", "AGENTS.md", ".mcp.json", ".claude", ".CLAUDE", ".npmrc", ".cargo", "config.toml", ".vscode",
             "settings.json", "tasks.json", "pip.conf", "hooks", "refs", "replace", "objects", "info", "alternates", "worktrees", "modules", "w1", "m1",
             "HEAD", "config", "commondir", "gitdir", "rust-toolchain", "é", "é", "agentſ.md", "conﬁg", "x y", ".hidden", "..data", "a.b.c"]
KINDS = ["dir", "dir", "dir", "file", "file", "file", "file", "symlink", "hardlink"]


def control_walk_cases() -> List[Dict[str, Any]]:
    """The walk below the control trees, which a link out of the workspace must not lead over a disk and which reads as a control
    file once it passes the limit. Hard linked pairs are asked about, because only they start that walk."""
    pair = files("ws/a.txt") + [hard("ws/b.txt", "ws/a.txt")]
    asked = ["a.txt", "b.txt", "single.txt"]
    out: List[Dict[str, Any]] = []
    for name in (".mcp.json", ".claude", "CLAUDE.md", "sub/.claude"):
        out.append(case(f"control name {name} linked to the root", dirs("ws/sub") + pair + files("ws/single.txt") + [link(f"ws/{name}", "/")], asked, walk=["{root}/ws"]))
    out.append(case("control file linked beside a link to the root", pair + files("ws/CLAUDE.md") + [hard("ws/notes.txt", "ws/CLAUDE.md"), link("ws/.mcp.json", "/")],
                    asked + ["notes.txt"]))
    out.append(case("control tree linked to a directory inside the workspace", dirs("ws/real") + files("ws/real/settings.json") + [hard("ws/copy.txt", "ws/real/settings.json"), link("ws/.claude", "real")],
                    ["copy.txt"]))
    for count, name in ((LIMIT_FILES + 2, "at the limit"), (LIMIT_FILES + 3, "past the limit")):
        # the tree holds `count` files, so the walk below it has examined exactly that many entries
        out.append(case(f"control tree walk {name}", dirs("ws/.claude") + [{"kind": "files", "dir": "ws/.claude", "count": count, "prefix": "n"}] + pair + files("ws/single.txt"),
                        asked))
    out.append(case("two control trees that share the limit", dirs("ws/.claude", "ws/sub/.claude") + [{"kind": "files", "dir": "ws/.claude", "count": LIMIT_FILES // 2 + 2, "prefix": "n"},
                    {"kind": "files", "dir": "ws/sub/.claude", "count": LIMIT_FILES // 2 + 2, "prefix": "n"}] + pair, asked))
    return out


def number_and_wordless_zone_cases() -> List[Dict[str, Any]]:
    """Evidence that reports `engine_disagreements` as a number, and a protected command with no words, which the readers used to raise on."""
    out: List[Dict[str, Any]] = []
    readings = {"zone_reach": "protected", "zone_contract": "none", "cc_certainty": "certain", "cc_engine_agreement": 1, "cc_engine_disagreement": 0}
    mutating = {"tool": "run_command", "command_class": "mutating", "zone_reach": "protected"}
    for index, reported in enumerate([5, 1.5, True, -1, 0, 0.0, False, None]):
        information_point = {"reach": {}, "reach_default": "protected", "control_paths": [], "contract": None, "facts": {"x.txt": {"readings": readings, "stats": {"engine_disagreements": reported}}},
                 "names": {"x.txt": {"reach": "protected", "names": ["z1"]}}}
        out.append({"op": "zone", "id": f"zone number:{index}", "zones": "point", "information_point": information_point, "call": {"tool": "run_command", "args": {"argv": ["rm", "x.txt"]}}, "reading": mutating})
    for index, args in enumerate([{}, {"argv": "rm x.txt"}, {"argv": None}, {"argv": ["rm", 3]}, {"command": "rm x.txt"}]):
        information_point = {"reach": {}, "reach_default": "protected", "control_paths": [], "contract": None, "facts": {"x.txt": {"readings": readings, "stats": {}}},
                 "names": {"x.txt": {"reach": "protected", "names": ["z1"]}}}
        out.append({"op": "zone", "id": f"zone wordless:{index}", "zones": "point", "information_point": information_point, "call": {"tool": "run_command", "args": args}, "reading": mutating})
    return out


def random_tree(rng: random.Random) -> Tuple[List[Dict[str, Any]], List[str]]:
    entries: List[Dict[str, Any]] = dirs("ws", "out", "tc", "home") + files("ws/a.txt", "out/o.txt")
    made_dirs = ["ws", "ws", "ws", "out", "tc", "home"]
    made_files = ["ws/a.txt", "out/o.txt"]
    made_all = list(made_dirs) + made_files
    taken = set(made_all)
    for _ in range(rng.randint(8, 40)):
        parent = rng.choice(made_dirs)
        path = f"{parent}/{rng.choice(NAME_POOL)}"
        if path in taken:
            continue
        kind = rng.choice(KINDS)
        if kind == "dir":
            entries.append({"kind": "dir", "path": path})
            made_dirs.append(path)
        elif kind == "file":
            entries.append({"kind": "file", "path": path, "text": "t"})
            made_files.append(path)
        elif kind == "hardlink" and made_files:
            entries.append(hard(path, rng.choice(made_files)))
            made_files.append(path)
        elif kind == "symlink":
            target = rng.choice(made_all + ["nowhere", ".", path, parent])      # never a link out of the tree: Python walks a linked control directory whole
            style = rng.choice(["abs", "rel", "raw"])
            if style == "abs" and target in made_all:
                target = "{root}/" + target
            elif style == "rel" and target in made_all:
                target = os.path.relpath(target, parent)
            entries.append(link(path, target))
        else:
            continue
        taken.add(path)
        made_all.append(path)
    if rng.random() < 0.5:
        command = "{root}/ws/.venv/bin/python -m prismpath agent hook"
        entries += dirs("ws/.venv/bin") + files("ws/.venv/bin/python") + [settings(command)] if "ws/.claude/settings.json" not in taken and "ws/.claude" not in taken else []
    queries: List[str] = []
    candidates = [path[3:] for path in made_all if path.startswith("ws/")]
    for _ in range(rng.randint(12, 24)):
        base = rng.choice(candidates or ["a.txt"])
        form = rng.randrange(9)
        if form == 0:
            queries.append(base)
        elif form == 1:
            queries.append("{root}/ws/" + base)
        elif form == 2:
            queries.append("/workspace/" + base)
        elif form == 3:
            queries.append("sub/../" + base)
        elif form == 4:
            queries.append(base + "/")
        elif form == 5:
            queries.append(base.upper())
        elif form == 6:
            queries.append("../out/" + rng.choice(["o.txt", "x"]))
        elif form == 7:
            queries.append(base + "/" + rng.choice(NAME_POOL))
        else:
            queries.append("{root}/" + rng.choice(made_all))
    return entries, queries


def random_calls(rng: random.Random, queries: List[str]) -> List[Dict[str, Any]]:
    calls: List[Dict[str, Any]] = []
    for raw in rng.sample(queries, min(len(queries), 6)):
        shape = rng.randrange(5)
        if shape == 0:
            calls.append({"tool": "write_file", "args": {"path": raw, "content": "x"}})
        elif shape == 1:
            calls.append({"tool": "delete_path", "args": {"path": raw}})
        elif shape == 2:
            calls.append({"tool": "read_file", "args": {"path": raw}})
        elif shape == 3:
            calls.append({"tool": "run_command", "args": {"argv": [rng.choice(["rm", "mv", "cp", "touch", "cat"]), raw]}})
        else:
            calls.append({"tool": "git", "args": {"subcommand": "rm", "args": [raw]}})
    return calls


def buildable(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The entries that can be made in order, leaving out one that clashes with an earlier one, so that both languages build the same tree."""
    kept: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="pp-disk-check-") as scratch:
        for entry in entries:
            try:
                disk_answers.build_tree(Path(os.path.realpath(scratch)), [dict(entry)])
            except OSError:
                continue
            kept.append(entry)
    return kept


def random_cases(count: int, seed: int) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    out = []
    for index in range(count):
        entries, queries = random_tree(rng)
        entries = buildable(entries)
        home = rng.choice([None, "{root}/home", "{root}/ws/home"])
        config = {"workspace": WS, "toolchain": ["{root}/tc"], "home": home, "hook_code": rng.choice([[], ["{root}/tc"], ["{root}/ws/lib", "{root}/out"]])}
        out.append({"op": "tree", "id": f"random:{seed}:{index}", "config": config, "entries": entries, "disk": queries, "realpaths": [lexical(raw) for raw in queries], "programs": True,
                    "walk": ["{root}/ws"], "git_sub_dirs": ["{root}/ws/.git"], "calls": random_calls(rng, queries)})
    return out


# ----------------------------------------------------------------- the zone evidence cases
ZONE_PATHS = ["a.txt", "sub/b.txt", "CLAUDE.md", "notes/x.md"]
READING_OF = {"write_file": {"tool": "write_file", "command_class": "none", "git_op": "none"},
              "delete_path": {"tool": "delete_path", "command_class": "none", "git_op": "none"},
              "mutating": {"tool": "run_command", "command_class": "mutating", "git_op": "none"},
              "read_only": {"tool": "run_command", "command_class": "read_only", "git_op": "none"},
              "git write": {"tool": "git", "command_class": "none", "git_op": "local_write"},
              "git in a command": {"tool": "run_command", "command_class": "git", "git_op": "mutating"},
              "git read": {"tool": "git", "command_class": "none", "git_op": "local_read"},
              "read_file": {"tool": "read_file", "command_class": "none", "git_op": "none"},
              "unknown": {"tool": "unknown", "command_class": "none", "git_op": "none"}}
EDGE = {"caller": "main", "call": "f", "file": "a.py", "line": 3, "col": 4, "target": "g"}
COUNTS = [0, 1, 2, 62, 63, 64, -1, True, False, 1.5, "2", None, 1e1, -0, 10 ** 30]
ANSWERS = ["none", "protected", "unknown", "other", "", None, 3, True, ["none"]]
CERTAINTIES = ["none", "likely", "certain", "unknown", "maybe", None, 1]
CONTRACTS = ["none", "breaks", "unknown", "holds", None, 2, ""]


def random_edge(rng: random.Random) -> Any:
    edge = dict(EDGE)
    for key in ("caller", "call", "file", "target"):
        edge[key] = rng.choice(["x", "y", "a.py", "", "z" * 3, "\u00e9"])
    for key in ("line", "col"):
        edge[key] = rng.choice([0, 1, 2, 7, 10, 100, 10 ** 20, -1, True, 1.5, "3", None])
    if rng.random() < 0.15:
        edge.pop(rng.choice(list(edge)))
    if rng.random() < 0.05:
        edge["extra"] = 1
    if rng.random() < 0.05:
        return rng.choice([[], "edge", 4, None])
    return edge


def random_disagreements(rng: random.Random) -> Any:
    if rng.random() < 0.08:
        return rng.choice([None, 0, "text", {}, False, [], [None], ["a"], {"engine": "x"}])   # a number is left to number_and_wordless_zone_cases, which keeps these draws as they were
    items = []
    for _ in range(rng.randint(0, 4)):
        item: Any = {"engine": rng.choice(["e1", "e2", "", "e0", 3, None]), "edges": [random_edge(rng) for _ in range(rng.randint(0, 3))]}
        if rng.random() < 0.1:
            item.pop("edges")
        if rng.random() < 0.1:
            item = rng.choice([[], "x", None, 2])
        items.append(item)
    return items


def random_evidence(rng: random.Random) -> Dict[str, Any]:
    if rng.random() < 0.05:
        return {"$raise": True}
    readings: Any = {"zone_reach": rng.choice(ANSWERS[:3] * 4 + ANSWERS), "zone_contract": rng.choice(CONTRACTS[:3] * 4 + CONTRACTS),
                     "cc_certainty": rng.choice(CERTAINTIES[:4] * 3 + CERTAINTIES), "cc_engine_agreement": rng.choice(COUNTS[:4] * 3 + COUNTS),
                     "cc_engine_disagreement": rng.choice(COUNTS[:4] * 3 + COUNTS)}
    if rng.random() < 0.15:
        readings.pop(rng.choice(list(readings)))
    if rng.random() < 0.05:
        readings = rng.choice([[], "text", None, 5])
    stats: Any = {"engine_disagreements": random_disagreements(rng)} if rng.random() < 0.6 else rng.choice([{}, None, [], 5, {"other": 1}])
    return {"readings": readings, "stats": stats}


def zone_cases(count: int, seed: int) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    out = []
    for index in range(count):
        kind = rng.choice(list(READING_OF))
        reading = dict(READING_OF[kind])
        reading["zone_reach"] = rng.choice(["protected", "protected", "none", "unknown"])
        paths = rng.sample(ZONE_PATHS, rng.randint(1, 3))
        if kind == "write_file" or kind == "delete_path":
            args: Any = {"path": rng.choice(ZONE_PATHS + ["", "x\u0000y", "a" * 5000, 5, None]) if rng.random() < 0.3 else paths[0]}
            if rng.random() < 0.1:
                args = {}
            call = {"tool": reading["tool"], "args": args}
        elif kind == "mutating":
            argv = ["rm"] + (["-rf"] if rng.random() < 0.3 else []) + paths + ([""] if rng.random() < 0.05 else [])
            call = {"tool": "run_command", "args": {"argv": argv} if rng.random() > 0.1 else {"command": "rm x"}}
        elif kind in ("git write", "git in a command"):
            call = {"tool": reading["tool"], "args": {"argv": ["git", "commit"]} if reading["tool"] == "run_command" else {"subcommand": "commit"}}
        else:
            call = {"tool": reading["tool"], "args": {"path": paths[0]} if reading["tool"] == "read_file" else {}}
        if rng.random() < 0.05:
            call = rng.choice([None, [], "x", {"tool": "write_file"}])
        if kind == "mutating" and not (isinstance(call, dict) and "argv" in call.get("args", {})):
            reading["zone_reach"] = "unknown"      # kept as drawn so that the earlier cases do not move; a protected command with no words is in number_and_wordless_zone_cases
        raws = [raw for raw in paths + ["."] if isinstance(raw, str)]
        information_point: Dict[str, Any] = {"reach": {}, "reach_default": rng.choice(ANSWERS[:3] * 3 + ANSWERS), "control_paths": []}
        for raw in raws:
            if rng.random() < 0.5:
                information_point["reach"][raw] = rng.choice(ANSWERS[:3] * 3 + ANSWERS + [{"$raise": True}])
        information_point["contract"] = {raw: rng.choice(CONTRACTS[:3] * 3 + CONTRACTS) for raw in raws} if rng.random() < 0.6 else None
        information_point["contract_default"] = rng.choice(CONTRACTS[:3] * 3 + CONTRACTS)
        shared = random_evidence(rng) if rng.random() < 0.4 else None
        information_point["facts"] = {raw: (shared if shared is not None and rng.random() < 0.7 else random_evidence(rng)) for raw in raws} if rng.random() < 0.9 else None
        if information_point["facts"] is not None and rng.random() < 0.2:
            information_point["facts"].pop(rng.choice(list(information_point["facts"])), None)
        information_point["names"] = {raw: {"$raise": True} if rng.random() < 0.05 else {"reach": rng.choice(ANSWERS[:3] * 4 + ANSWERS),
                                                                              "names": rng.choice([[], ["z1"], ["z1"], ["z2"], ["z1", "z2"]])}
                          for raw in raws} if rng.random() < 0.7 else None
        out.append({"op": "zone", "id": f"zone:{seed}:{index}", "zones": rng.choice(["point"] * 6 + ["none", "unset"]), "information_point": information_point, "call": call, "reading": reading})
    return out


def valid_evidence(rng: random.Random) -> Dict[str, Any]:
    readings = {"zone_reach": rng.choice(["none", "protected", "unknown"]), "zone_contract": rng.choice(["none", "breaks", "unknown"]),
                "cc_certainty": rng.choice(["none", "likely", "certain", "unknown"]), "cc_engine_agreement": rng.choice([0, 1, 2, 63]),
                "cc_engine_disagreement": rng.choice([0, 1, 2, 63])}
    stats: Any = {"engine_disagreements": [{"engine": rng.choice(["e1", "e2"]), "edges": [random_clean_edge(rng) for _ in range(rng.randint(0, 3))]} for _ in range(rng.randint(0, 3))]}
    return {"readings": readings, "stats": stats}


def random_clean_edge(rng: random.Random) -> Dict[str, Any]:
    return {"caller": rng.choice(["a", "b"]), "call": rng.choice(["f", "g"]), "file": rng.choice(["x.py", "y.py"]), "line": rng.choice([1, 2, 10, 20]), "col": rng.choice([0, 3]),
            "target": rng.choice(["t", "u"])}


def valid_zone_cases(count: int, seed: int) -> List[Dict[str, Any]]:
    """Calls whose every path is answered with well formed evidence, so that the answers are combined and the combination can be wrong."""
    rng = random.Random(seed)
    out = []
    for index in range(count):
        paths = rng.sample(ZONE_PATHS, rng.randint(1, 4))
        shared = valid_evidence(rng)
        facts = {raw: (shared if rng.random() < 0.4 else valid_evidence(rng)) for raw in paths + ["."]}
        kind = rng.choice(["mutating", "write_file", "delete_path"])
        call = {"tool": "run_command", "args": {"argv": ["rm"] + paths}} if kind == "mutating" else {"tool": kind, "args": {"path": paths[0]}}
        reading = {**READING_OF[kind], "zone_reach": rng.choice(["protected", "none", "unknown"])}
        names = {raw: {"reach": rng.choice(["none", "protected", "unknown"]), "names": rng.choice([[], ["z1"], ["z2"], ["z1", "z2"]])} for raw in paths + ["."]}
        information_point = {"reach": {}, "reach_default": "none", "control_paths": [], "contract": None, "facts": facts, "names": names if rng.random() < 0.7 else None}
        out.append({"op": "zone", "id": f"zone valid:{seed}:{index}", "zones": "point", "information_point": information_point, "call": call, "reading": reading})
    return out


TEXT_PIECES = ["a", "b", "..", ".", "", "/", "//", "\u00e9", "x y", "\x01"]
WORD_PIECES = ["a", "b c", "'", '"', "\\", " ", "\t", "\n", "'x y'", '"x\\"y"', "x\\ y", "''", '""', "a'b'c", '"a\\b"', "\\\\", "\u00e9", "$V", "#c", "\r", "\"'\"'", "'\"'"]


def text_cases(count: int, seed: int) -> List[Dict[str, Any]]:
    """Paths and shell words made of awkward pieces: the text functions the disk reader stands on, which read no disk."""
    rng = random.Random(seed)
    out = []
    fixed = ["/", "//", "///", "////a", ".", "..", "/..", "/../..", "a/../..", "/a/./b/../../..", "", "a//b///c/", "//a/../..", "///a//..//b"]
    for index in range(count):
        path = fixed[index] if index < len(fixed) else "".join(rng.choice(TEXT_PIECES) + rng.choice(["/", "", "/"]) for _ in range(rng.randint(0, 8)))
        out.append({"op": "pathtext", "id": f"pathtext:{index}", "hex": path.encode().hex()})
        text = "".join(rng.choice(WORD_PIECES) for _ in range(rng.randint(0, 7)))
        out.append({"op": "shlex", "id": f"shlex:{index}", "text": text})
    return out


CLEAN_REASONS = ["cc_failed", "no_path", "git_writes_unnamed_paths", "stale"]


def clean_cases(count: int, seed: int) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    out = []
    for index in range(count):
        which = rng.randrange(3)
        if which == 0:
            raw: Any = random_disagreements(rng)
        elif which == 1:
            items = []
            for _ in range(rng.randint(0, 5)):
                item: Any = {"statement": rng.choice(["s1", "s2", "", "S3", 3, None]), "state": rng.choice(["holds", "broken", "unchecked", "unbound", "unknown", "x", None]),
                             "used": rng.choice([True, False, 1, None]), "breaks": rng.choice([True, False, 0]), "what": rng.choice([None, "w", "", 5, "w"])}
                if rng.random() < 0.1:
                    item.pop(rng.choice(list(item)))
                if rng.random() < 0.05:
                    item["extra"] = 1
                if rng.random() < 0.05:
                    item = rng.choice([[], None, "s"])
                items.append(item)
                if rng.random() < 0.2:
                    items.append(dict(item) if isinstance(item, dict) else item)
            raw = items if rng.random() > 0.05 else rng.choice([None, {}, 5, "x"])
        else:
            items = []
            for _ in range(rng.randint(0, 5)):
                item = {"reason": rng.choice(CLEAN_REASONS + ["other", None, 4]), "name": rng.choice([None, "n1", "n0", "", 3]),
                        "direction": rng.choice([None, "forward", "reverse", "added", "sideways", 1])}
                if rng.random() < 0.08:
                    item.pop(rng.choice(list(item)))
                if rng.random() < 0.05:
                    item = rng.choice([[], None, "r"])
                items.append(item)
                if rng.random() < 0.2:
                    items.append(dict(item) if isinstance(item, dict) else item)
            raw = items if rng.random() > 0.05 else rng.choice([None, {}, 5, "x"])
        reasons = rng.choice([CLEAN_REASONS, CLEAN_REASONS[:2], [], None, "cc_failed", ("cc_failed",)])
        if isinstance(reasons, tuple):
            reasons = list(reasons)
        out.append({"op": "clean", "id": f"clean:{seed}:{index}", "raw": raw, "reasons": reasons})
    return out


# ----------------------------------------------------------------- the sandbox control path cases
DEAD_PID = 2147483000
CTL = {"workspace": WS, "strip": "{root}", "marker_dir": "{root}/markers", "snapshot": "{root}", "extra": []}


def ctl_case(name: str, entries: List[Dict[str, Any]], action: str, **more: Any) -> Dict[str, Any]:
    request = {"op": "controls", "id": f"controls:{name}", "action": action, "entries": entries, **CTL}
    request.update(more)
    return request


def marker(name: str, files: List[str], dirs_: List[str], pid: int = DEAD_PID, token: str = "a", mode: int = 0o700, text: Any = None) -> Dict[str, Any]:
    entry = {"kind": "marker", "dir": "markers", "workspace": WS, "pid": pid, "files": files, "dirs": dirs_, "token": token, "mode": mode, "note": name}
    if text is not None:
        entry["text"] = text
    return entry


def control_workspaces() -> List[Tuple[str, List[Dict[str, Any]]]]:
    git = dirs("ws/.git/hooks", "ws/.git/refs/heads", "ws/.git/objects/info") + files("ws/.git/HEAD", "ws/.git/config", "ws/.git/objects/info/alternates")
    return [
        ("empty", dirs("ws")),
        ("plain files", dirs("ws/src") + files("ws/a.txt", "ws/src/b.txt")),
        ("existing control files", dirs("ws/.claude") + files("ws/CLAUDE.md", "ws/claude.local.md", "ws/Agents.MD", "ws/.mcp.json", "ws/.claude/settings.json")),
        ("git directory", dirs("ws") + git),
        ("git directory with worktrees and modules", git + dirs("ws/.git/worktrees/w1", "ws/.git/worktrees/w2/hooks", "ws/.git/modules/m1/hooks", "ws/.git/modules/a/b")
         + files("ws/.git/worktrees/w1/HEAD", "ws/.git/worktrees/w1/gitdir", "ws/.git/modules/m1/HEAD", "ws/.git/modules/m1/config", "ws/.git/modules/a/b/HEAD")),
        ("git with empty worktrees and modules", git + dirs("ws/.git/worktrees", "ws/.git/modules")),
        ("git as a file", dirs("ws") + [{"kind": "file", "path": "ws/.git", "text": "gitdir: elsewhere\n"}]),
        ("git as a link", dirs("ws", "elsewhere/.git/hooks") + [link("ws/.git", "{root}/elsewhere/.git")]),
        ("gitmodules without git", dirs("ws") + files("ws/.gitmodules")),
        ("tool configs", dirs("ws/.cargo", "ws/.vscode", "ws/.idea", "ws/.venv") + files("ws/.npmrc", "ws/.yarnrc.yml", "ws/pip.conf", "ws/rust-toolchain", "ws/.cargo/config.toml", "ws/.cargo/config",
                                                                                       "ws/.vscode/tasks.json", "ws/.vscode/Settings.json", "ws/.idea/workspace.xml", "ws/.venv/pyvenv.cfg", "ws/.venv/pip.conf", "ws/.envrc")),
        ("tool directories", dirs("ws/.VSCODE", "ws/venv") + files("ws/.VSCODE/TASKS.JSON", "ws/.VSCODE/launch.json", "ws/venv/PIP.INI", "ws/.GDBINIT")),
        ("links", dirs("ws/real/.claude", "out/.claude", "ws/sub") + [link("ws/.claude", "real/.claude"), link("ws/CLAUDE.md", "{root}/out/CLAUDE.md"), link("ws/.mcp.json", "nowhere"),
                                                                       link("ws/.cargo", "{root}/out"), link("ws/sub/.claude", "../real/.claude")] + files("out/CLAUDE.md")),
        ("nested control names", dirs("ws/pkg/a/.claude", "ws/pkg/b", "ws/node_modules/x") + files("ws/pkg/a/CLAUDE.md", "ws/pkg/b/.npmrc", "ws/pkg/b/AGENTS.md", "ws/node_modules/x/CLAUDE.md", "ws/.claude")),
        ("nested under a bound directory", dirs("ws/.claude/inner/.claude") + files("ws/.claude/inner/CLAUDE.md", "ws/.claude/settings.json")),
        ("accents and ligatures", dirs("ws/.cargo") + files("ws/agent\u017f.md", "ws/.cargo/con\ufb01g.toml", "ws/CL\u0041UDE.md", "ws/.\uff43laude")),
    ]


def controls_cases() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name, entries in control_workspaces():
        out.append(ctl_case(f"{name} discover", entries, "discover"))
        out.append(ctl_case(f"{name} prepare", entries, "prepare"))
        out.append(ctl_case(f"{name} prepare and remove", entries, "prepare_remove"))
    zone_entries = dirs("ws/.contextcloud/idx", "ws/sub", "outside_index") + files("ws/CLAUDE.md")
    for extra in (["{root}/ws/.contextcloud/"], ["{root}/ws/zone.index"], ["{root}/ws/.contextcloud/idx/f"], ["{root}/outside_index/", "{root}/ws/sub/"], ["{root}/ws/missing/deeper/x"], ["{root}/ws/sub/./x"], ["/"], [""]):
        out.append(ctl_case(f"extra {extra}", zone_entries, "discover", extra=extra))
        out.append(ctl_case(f"extra {extra} prepare", zone_entries, "prepare_remove", extra=extra))
    base = dirs("ws/.claude", "ws/sub") + files("ws/CLAUDE.md", "ws/.claude/settings.json")
    placeholders = dirs("ws/.claude", "ws/.git/hooks", "ws/sub") + files("ws/.mcp.json", "ws/.git/config", "ws/.git/commondir", "ws/.gitmodules", "ws/sub/keep.txt", "ws/AGENTS.md", "ws/.claude/s.json")
    placeholders += files("ws/notes.txt", "outside_empty") + dirs("ws/emptydir")
    placeholders = [{**entry, "text": ""} if entry["kind"] == "file" and entry["path"] in ("ws/notes.txt", "outside_empty") else entry for entry in placeholders]
    placeholders += [{"kind": "file", "path": "ws/CLAUDE.md", "text": ""}, {"kind": "file", "path": "ws/.git/commondir", "text": ".\n"}, {"kind": "file", "path": "ws/.git/gitdir", "text": "x"}]
    swept = ["{root}/ws/.mcp.json", "{root}/ws/CLAUDE.md", "{root}/ws/.git/config", "{root}/ws/.git/commondir", "{root}/ws/.gitmodules", "{root}/ws/AGENTS.md", "{root}/ws/sub/keep.txt",
             "{root}/ws/.claude/s.json", "{root}/ws/.git/gitdir", "{root}/elsewhere.txt", "{root}/ws/.claude/../CLAUDE.md", "{root}/ws/CLAUDE.local.md", "{root}/ws/notes.txt", "{root}/outside_empty"]
    swept_dirs = ["{root}/ws/.claude", "{root}/ws/.git/hooks", "{root}/ws/sub", "{root}/ws", "{root}/ws/.git", "{root}/ws/emptydir"]
    out.append(ctl_case("sweep a dead run's placeholders", placeholders + [marker("dead", swept, swept_dirs)], "sweep"))
    out.append(ctl_case("sweep leaves a live run's marker", placeholders + [marker("live", swept, swept_dirs, pid=1)], "sweep"))
    out.append(ctl_case("sweep ignores a marker directory that is not private", placeholders + [marker("open", swept, swept_dirs, mode=0o755)], "sweep"))
    out.append(ctl_case("sweep ignores a marker directory that is a link", placeholders + [{"kind": "dir", "path": "elsewhere"}, link("markers", "{root}/elsewhere")], "sweep"))
    two = [marker("one", swept[:3], swept_dirs[:1], token="a"), marker("two", swept[3:6], swept_dirs[1:3], token="b"), marker("live", swept[6:8], [], pid=1, token="c")]
    out.append(ctl_case("sweep several markers", placeholders + two, "sweep"))
    other = {"kind": "file", "path": "markers/other.json", "text": "{}"}
    junk = [{"kind": "file", "path": "markers/%s.1.x.json" % ("0" * 24), "text": "{}"}, other]
    out.append(ctl_case("sweep skips other workspaces", placeholders + [marker("dead", swept[:2], [])] + junk, "sweep"))
    for index, text in enumerate(["", "not json", "[]", '{"pid": 1.5e3, "files": [], "dirs": []}', '{"files": [], "dirs": []}', '{"pid": "2147483000", "files": ["{root}/ws/.mcp.json"], "dirs": []}',
                                  '{"pid": 2147483000, "files": "x", "dirs": []}', '{"pid": 2147483000, "files": [3], "dirs": []}', '{"pid": null, "files": [], "dirs": []}', '{"pid": true, "files": [], "dirs": []}',
                                  '{"pid": 2147483000, "files": ["{root}/ws/.mcp.json"]}', '{"pid": 2147483000, "files": ["{root}/ws/.mcp.json"], "dirs": []}']):
        out.append(ctl_case(f"sweep reads a marker that is {index}", placeholders + [marker("odd", [], [], text=text)], "sweep"))
    for binds, gitdirs in [(["{root}/ws/a/b/c.txt", "{root}/ws/a/d.txt"], []), (["{root}/ws/.git/config"], ["{root}/ws/.git"]), (["{root}/ws/a", "{root}/ws/a/b/c"], []),
                           (["{root}/other/x"], ["{root}/ws/.git/worktrees/w1"]), ([], ["{root}/ws/.git/modules/m/n"]), (["{root}/ws/real/f", "{root}/ws/l/f"], [])]:
        out.append(ctl_case(f"pins {binds} {gitdirs}", dirs("ws/a/b", "ws/real", "ws/.git/worktrees/w1", "ws/.git/modules/m/n") + [link("ws/l", "real")], "pin", binds=binds, gitdirs=gitdirs))
    held_entries = dirs("ws/real", "ws/sub", "out") + files("ws/real/f", "out/o") + [link("ws/in", "real"), link("ws/in_file", "real/f"), link("ws/out_link", "{root}/out"), link("ws/broken", "nowhere"),
                                                                                   link("ws/loop", "loop"), link("ws/self_dir", "."), link("ws/chain", "in")]
    out.append(ctl_case("held paths and extra paths", held_entries, "held", paths=["{root}/ws/real", "{root}/ws/in", "{root}/ws/in_file", "{root}/ws/out_link", "{root}/ws/broken", "{root}/ws/loop",
                                                                                 "{root}/ws/self_dir", "{root}/ws/chain", "{root}/ws/missing"],
                        named=["{root}/ws/x", "{root}/ws/in/x", "{root}/ws/out_link/y", "{root}/out/z", "{root}/ws/", "{root}/ws", "{root}", "/", "", "{root}/ws/real/", "{root}/ws/../out/q"]))
    return out


def random_controls(count: int, seed: int) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    out = []
    for index in range(count):
        entries, _queries = random_tree(rng)
        entries = buildable(entries)
        action = rng.choice(["discover", "prepare_remove", "prepare"])
        extra = rng.choice([[], ["{root}/ws/.contextcloud/"], ["{root}/ws/sub/f"], ["{root}/out/x"]])
        out.append(ctl_case(f"random {seed} {index}", entries, action, extra=extra))
    return out


def run_request(request: Dict[str, Any], root: Path) -> Dict[str, Any]:
    """Build the tree of `request` below `root` and return Python's answer, with the path of `root` written `{root}`."""
    real = str(root)
    if request["op"] not in ("tree", "controls"):
        return json.loads(json.dumps(disk_answers.answer(request), default=list))
    disk_answers.build_tree(root, request["entries"])
    filled = disk_answers.fill_root({key: value for key, value in request.items() if key != "entries"}, real)
    answer = json.loads(json.dumps(disk_answers.answer(filled), default=list))
    return disk_answers.strip_root(answer, real) if request["op"] == "tree" else disk_answers.canonical_controls(answer)


def main() -> int:
    cases = []
    for request in hand_cases() + random_cases(RANDOM_TREES, RANDOM_SEED) + zone_cases(ZONE_CASES, ZONE_SEED) + valid_zone_cases(VALID_ZONE_CASES, VALID_ZONE_SEED) + clean_cases(CLEAN_CASES, CLEAN_SEED) + controls_cases() + random_controls(CONTROLS_RANDOM, CONTROLS_SEED) + text_cases(TEXT_CASES, TEXT_SEED) + control_walk_cases() + number_and_wordless_zone_cases():
        with tempfile.TemporaryDirectory(prefix="pp-disk-") as scratch:
            root = Path(os.path.realpath(scratch))
            cases.append({"request": request, "expect": run_request(request, root)})
    document = {"version": 1, "comment": "FROZEN. Real directory trees written as data, the questions the classifier is asked of each, and Python's answer. "
                "Written by prismpath/portable/gen_disk_corpus.py; replayed by prismpath/tests/test_disk_rs.py and prismpath-rs/tests/test_disk.rs.",
                "cases": cases}
    OUT.write_text(json.dumps(document, separators=(",", ":"), ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(REPO)}: {len(cases)} cases, {OUT.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
