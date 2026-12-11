# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the pure data of the OS sandbox bindings, so the Rust port is held to the Python words.

What a kernel does with a sandbox cannot be a corpus, and `prismpath-hotswap-rs/tests/test_sandbox_cross_language.rs`
checks that by running commands. What the sandbox is built from can: the seccomp program of the Landlock backend, the
rights it handles at each ABI, the rules it makes for a workspace tree, the bubblewrap command line of the per call
sandbox, the relay and process limit wrappers, and the command the Claude Code hook rewrites a Bash call into.

A case that needs a tree names it as `tree` entries, and every path in a case or an answer is spelled with `{root}`
(the temporary directory the reader builds the tree in) and `{ws}` (the workspace, `{root}/work`), so the file holds
no machine path. The two host facts the bubblewrap line reads (`/usr/lib64` and `/workspace`) are named in the case.

    python prismpath/portable/gen_sandbox_fixtures.py  ->  conformance/sandbox.json
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from prismpath.agent import landlock, sandbox_exec, sandbox_hook  # noqa: E402
from prismpath.agent.profile import Profile, ProfileError         # noqa: E402

OUT = HERE / "conformance" / "sandbox.json"

TREE = [
    {"path": "work", "kind": "dir"},
    {"path": "work/.claude", "kind": "dir"},
    {"path": "work/.claude/settings.json", "kind": "file"},
    {"path": "work/.git", "kind": "dir"},
    {"path": "work/.git/config", "kind": "file"},
    {"path": "work/.git/hooks", "kind": "dir"},
    {"path": "work/.git/hooks/pre-commit", "kind": "file"},
    {"path": "work/CLAUDE.md", "kind": "file"},
    {"path": "work/src", "kind": "dir"},
    {"path": "work/src/main.py", "kind": "file"},
    {"path": "work/src/deep", "kind": "dir"},
    {"path": "work/src/deep/leaf.txt", "kind": "file"},
    {"path": "work/zone", "kind": "dir"},
    {"path": "work/zone/held.txt", "kind": "file"},
    {"path": "work/zone/free.txt", "kind": "file"},
    {"path": "work/link-in", "kind": "symlink", "target": "src"},
    {"path": "work/link-out", "kind": "symlink", "target": "{root}/outside"},
    {"path": "work/.toolchain", "kind": "dir"},
    {"path": "outside", "kind": "dir"},
    {"path": "outside/file.txt", "kind": "file"},
    {"path": "proxy.sock", "kind": "file"},
    {"path": "ws-link", "kind": "symlink", "target": "work"},
]


def _expand(text: str, root: str) -> str:
    return text.replace("{root}", root).replace("{ws}", root + "/work")


def _spell(text: str, root: str) -> str:
    """`text` with the tree's real paths written as the placeholders (the workspace first, since it is below the root)."""
    return text.replace(root + "/work", "{ws}").replace(root, "{root}")


def _build(tree: List[Dict[str, str]], root: str) -> None:
    for entry in tree:
        path = Path(root) / entry["path"]
        if entry["kind"] == "dir":
            path.mkdir(parents=True, exist_ok=True)
        elif entry["kind"] == "file":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x", encoding="utf-8")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(_expand(entry["target"], root), path)


def _profile(fields: Dict[str, Any]) -> Profile:
    return Profile(**{**{"ro_mounts": ("/usr",)}, **{k: (tuple(v) if k == "ro_mounts" else v) for k, v in fields.items()}})


# ------------------------------------------------------------------------------------------------ the cases
def _seccomp() -> Dict[str, str]:
    return {machine: landlock.seccomp_program(machine).hex() for machine in ("x86_64", "aarch64")}


def _handled() -> List[Dict[str, int]]:
    return [{"abi": abi, "fs": landlock.handled_fs(abi), "net": landlock.handled_net(abi), "scope": landlock.handled_scope(abi)}
            for abi in range(0, 11)]


RULE_CASES = [
    {"name": "no holes", "holes": [], "ro_mounts": ["/usr"], "host_write": False, "scratch": None, "proc": True},
    {"name": "control holes", "holes": ["{ws}/.claude", "{ws}/CLAUDE.md", "{ws}/.git/config", "{ws}/.git/hooks"],
     "ro_mounts": ["/usr", "/etc"], "host_write": False, "scratch": "{root}/scratch", "proc": True},
    {"name": "zone file hole", "holes": ["{ws}/zone/held.txt"], "ro_mounts": ["/usr"], "host_write": False,
     "scratch": "{root}/scratch", "proc": False},
    {"name": "missing hole and toolchain", "holes": ["{ws}/.mcp.json", "{ws}/.toolchain", "{ws}/src/deep"],
     "ro_mounts": ["/usr"], "host_write": False, "scratch": None, "proc": True},
    {"name": "host write", "holes": ["{ws}/CLAUDE.md"], "ro_mounts": ["/"], "host_write": True,
     "scratch": "{root}/scratch", "proc": True},
    {"name": "host read only", "holes": ["{ws}/src/main.py"], "ro_mounts": ["/", "/usr"], "host_write": False,
     "scratch": None, "proc": True},
    {"name": "unnormalised holes", "holes": ["{ws}//.claude/", "{ws}/src/../CLAUDE.md"], "ro_mounts": ["/usr"],
     "host_write": False, "scratch": None, "proc": True},
]


def _rule_case(case: Dict[str, Any]) -> Dict[str, Any]:
    root = os.path.realpath(tempfile.mkdtemp(prefix="pp-sbx-corpus-"))
    try:
        _build(TREE, root)
        holes = [_expand(hole, root) for hole in case["holes"]]
        scratch = _expand(case["scratch"], root) if case["scratch"] else None
        rules = landlock.rules_for(case["ro_mounts"], case["host_write"], root + "/work", scratch, proc=case["proc"], holes=holes)
        mask = (1 << 64) - 1
        answer = sorted([_spell(rule.path, root), rule.access & mask] for rule in rules)
        return {**case, "answer": answer}
    finally:
        shutil.rmtree(root, ignore_errors=True)


ARGV_CASES: List[Dict[str, Any]] = [
    {"name": "strictest", "profile": {}, "cwd": ""},
    {"name": "strictest with lib64", "profile": {}, "cwd": "", "host": {"usr_lib64": True, "workspace_dir": False}},
    {"name": "host network", "profile": {"network": True}, "cwd": "src"},
    {"name": "two mounts and a limit", "profile": {"ro_mounts": ["/usr", "/etc"], "max_processes": 7}, "cwd": "/src/deep/"},
    {"name": "proxy model", "profile": {"net": "proxy_model"}, "proxy_socket": "{root}/proxy.sock", "cwd": ""},
    {"name": "proxy allow through a link", "profile": {"net": "proxy_allow"}, "proxy_socket": "{ws}/link-in/../../proxy.sock",
     "cwd": ""},
    {"name": "proxy without a socket", "profile": {"net": "proxy_model"}, "cwd": "", "error": True},
    {"name": "whole host read only no workspace dir", "profile": {"ro_mounts": ["/"]}, "cwd": ""},
    {"name": "whole host read only with workspace dir", "profile": {"ro_mounts": ["/", "/usr"]}, "cwd": "src",
     "host": {"usr_lib64": False, "workspace_dir": True}},
    {"name": "whole host read write", "profile": {"ro_mounts": ["/"], "host_write": True}, "cwd": ""},
    {"name": "whole host with a custom mount", "profile": {"ro_mounts": ["/"]}, "mount": "/work", "cwd": ""},
    {"name": "custom mount", "profile": {}, "mount": "/mnt/job", "cwd": "src"},
    {"name": "control binds and dirs", "profile": {}, "cwd": "",
     "control_dirs": ["{ws}/.claude", "{ws}/.git", "{ws}/.git/hooks"],
     "control_binds": ["{ws}/.claude/settings.json", "{ws}/CLAUDE.md", "{ws}/.git/config", "{ws}/.git/hooks/pre-commit"]},
    {"name": "control entries that are skipped", "profile": {}, "cwd": "",
     "control_dirs": ["{ws}", "{ws}/link-in", "{ws}/link-out", "{root}/outside", "{ws}/missing", "{ws}/CLAUDE.md"],
     "control_binds": ["{root}/outside/file.txt", "{ws}/missing", "{ws}/link-out", "{ws}"]},
    {"name": "toolchain", "profile": {}, "cwd": "", "toolchain": True},
    {"name": "extra arguments and mounts", "profile": {}, "cwd": "", "extra_args": ["--ro-bind", "/etc/hosts", "/etc/hosts"],
     "extra_ro_binds": [["/opt/a", "/opt/a"], ["{root}/outside", "/outside"]],
     "env": [["FOO", "bar baz"], ["PATH", "/opt/bin"]]},
    {"name": "workspace through a link", "profile": {}, "workspace": "{root}/ws-link", "cwd": ""},
    {"name": "a workspace that does not exist", "profile": {}, "workspace": "{root}/not-there/deeper/../x", "cwd": ""},
]


def _argv_case(case: Dict[str, Any]) -> Dict[str, Any]:
    root = os.path.realpath(tempfile.mkdtemp(prefix="pp-sbx-corpus-"))
    try:
        tree = [entry for entry in TREE if case.get("toolchain") or entry["path"] != "work/.toolchain"]
        _build(tree, root)
        host = case.get("host", {"usr_lib64": False, "workspace_dir": False})
        profile = _profile(case["profile"])
        workspace = _expand(case.get("workspace", "{ws}"), root)
        mounts = sandbox_exec.Mounts(
            extra_ro_binds=[(_expand(a, root), _expand(b, root)) for a, b in case.get("extra_ro_binds", [])],
            mount=case.get("mount", sandbox_exec.MOUNT),
            control_binds=[_expand(path, root) for path in case.get("control_binds", [])],
            extra_args=list(case.get("extra_args", [])),
            control_dirs=[_expand(path, root) for path in case.get("control_dirs", [])])
        real = os.path.isdir

        def isdir(path):
            if path == "/usr/lib64":
                return host["usr_lib64"]
            if path == "/workspace":
                return host["workspace_dir"]
            return real(path)
        os.path.isdir = isdir
        try:
            command = ["/usr/bin/bash", "-c", "echo hi"]
            try:
                argv = sandbox_exec.bwrap_argv(Path(workspace), profile, command, mounts, cwd=case["cwd"],
                                               proxy_socket=_expand(case.get("proxy_socket", ""), root),
                                               env=[tuple(pair) for pair in case.get("env", [])])
                answer: Any = [_spell(word, root) for word in argv]
            except sandbox_exec.SandboxUnavailable as exc:
                answer = {"unavailable": str(exc)}
        finally:
            os.path.isdir = real
        out = {key: value for key, value in case.items() if key != "error"}
        out["host"] = host
        out["tree"] = tree
        out["answer"] = answer
        return out
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _wrappers() -> Dict[str, Any]:
    command = ["/usr/bin/bash", "-c", "echo 'a b'"]
    return {
        "limited": [{"command": command, "max_processes": count, "answer": sandbox_exec.limited(command, count)} for count in (1, 64, 4096)],
        "relay": [{"command": command, "model_port": port, "answer": sandbox_exec.with_relay(command, port)} for port in (0, 11434)],
    }


# ---------------------------------------------------------------------------------------------- the hook
PROFILES = [
    {},
    {"network": True, "max_processes": 5, "timeout_s": 9},
    {"ro_mounts": ["/usr", "/etc", "/opt/été"], "host_write": False},
    {"ro_mounts": ["/"], "host_write": True},
    {"net": "proxy_allow"},
    {"ro_mounts": ["/usr", "/data/\U0001f600/x"], "net": "proxy_model", "timeout_s": 120},
]
COMMANDS = ["ls", "", "echo 'it'\"'\"'s'", "cat a;b && c | d", "echo $(id) `id` $HOME", "line one\nline two\n", "grep -r é中 .",
            "python -c \"print('x')\"", "x" * 300, "it's", "back\\slash", "tab\tsep", "~/a b/*.txt"]


def _profile_cases() -> List[Dict[str, Any]]:
    out = []
    for fields in PROFILES:
        profile = _profile(fields)
        out.append({"profile": profile.to_object(), "hash": profile.hash(), "canonical": profile.canonical().hex(),
                    "json": json.dumps(profile.to_object(), sort_keys=True, separators=(",", ":"))})
    return out


def _rewrite_cases() -> List[Dict[str, Any]]:
    cases = []
    for index, command in enumerate(COMMANDS):
        fields = PROFILES[index % len(PROFILES)]
        case: Dict[str, Any] = {"command": command, "workspace": "/home/user/my project" if index % 3 == 0 else "/w", "cwd": "src" if index % 2 else "",
                                "profile": fields, "python": "/usr/bin/python3", "runner": "/opt/pp/sandbox_exec.py"}
        if index % 2 == 0:
            case["timeout_s"] = 30 + index
        if index % 4 == 1:
            case["backend"] = "landlock"
        if index % 5 == 0:
            case["control_paths"] = [".contextcloud", "/abs/it's"]
            case["held"] = ["zone/held.txt", "dir/"]
        if index % 6 == 2:
            case["observe"] = {"run_dir": "/run/pp one", "session": "s-1", "receipt": 41 + index, "image_sha256": "a" * 64,
                               "profile_sha256": "b" * 64}
        if index % 6 == 4:
            case["observe"] = {"socket": "/tmp/.pp-decider.sock", "session": "s-2", "receipt": index, "image_sha256": "c" * 64,
                               "profile_sha256": "d" * 64}
        observe = case.get("observe")
        if observe is not None:
            observe = dict(observe)
        case["answer"] = sandbox_hook.rewrite_command(command, case["workspace"], case["cwd"] or case["workspace"], _profile(fields),
                                                      python=case["python"], timeout_s=case.get("timeout_s"), observe=observe,
                                                      runner=case["runner"], backend=case.get("backend"),
                                                      control_paths=case.get("control_paths", ()), held=case.get("held", ()))
        cases.append(case)
    return cases


TIMEOUT_INPUTS = [None, 0, -5, 1, 999, 1000, 1001, 120000, 599999, 600000, 600001, 9_999_999_999, 0.5, 1.5, 2500.0, -1.0, True, False,
                  "5", [], {}]


def _timeout_cases() -> List[Dict[str, Any]]:
    out = []
    for value in TIMEOUT_INPUTS:
        tool_input: Dict[str, Any] = {} if value is None else {"timeout": value}
        out.append({"tool_input": tool_input, "answer": sandbox_hook.call_timeout_s(tool_input)})
    return out


INPUT_CASES = [
    {"hook_input": {"tool_input": {"command": "ls -la", "timeout": 5000, "description": "list", "run_in_background": False}, "cwd": "/w/src"}, "workspace": "/w"},
    {"hook_input": {"tool_input": {"command": "pwd"}}, "workspace": "/w"},
    {"hook_input": {"tool_input": {"command": "pwd"}, "cwd": ""}, "workspace": "/w"},
    {"hook_input": {"tool_input": {"command": 5}}, "workspace": "/w", "refused": True},
    {"hook_input": {"tool_input": "ls"}, "workspace": "/w", "refused": True},
    {"hook_input": {}, "workspace": "/w", "refused": True},
]


def _input_cases() -> List[Dict[str, Any]]:
    out = []
    for case in INPUT_CASES:
        entry = dict(case)
        try:
            entry["answer"] = sandbox_hook.sandbox_input(case["hook_input"], case["workspace"], _profile({}), python="/usr/bin/python3",
                                                         runner="/opt/pp/sandbox_exec.py")
        except sandbox_hook.SandboxRefused as exc:
            entry["answer"] = {"refused": str(exc)}
        out.append(entry)
    return out


PROFILE_TEXTS = [
    json.dumps(_profile({}).to_object()),
    json.dumps(_profile({"net": "proxy_model"}).to_object()),
    json.dumps({**_profile({}).to_object(), "net": "none"}),
    json.dumps({**_profile({"net": "proxy_model"}).to_object(), "format": "prismpath.profile/1"}),
    json.dumps({**_profile({}).to_object(), "format": "prismpath.profile/" + "9"}),
    json.dumps({**_profile({"net": "proxy_model"}).to_object(), "network": True}),
    json.dumps({**_profile({}).to_object(), "net": "elsewhere", "format": "prismpath.profile/2"}),
    json.dumps([]),
    "not json",
]


def _profile_text_cases() -> List[Dict[str, Any]]:
    out = []
    for text in PROFILE_TEXTS:
        try:
            answer: Any = sandbox_exec.profile_from_json(text).to_object()
        except (ValueError, KeyError, TypeError, ProfileError):
            answer = {"refused": True}
        out.append({"text": text, "answer": answer})
    return out


def build() -> Dict[str, Any]:
    return {
        "about": "pure data of the OS sandbox bindings, from prismpath/portable/gen_sandbox_fixtures.py",
        "tree": TREE,
        "seccomp": _seccomp(),
        "landlock_handled": _handled(),
        "landlock_rules": [_rule_case(case) for case in RULE_CASES],
        "bwrap_argv": [_argv_case(case) for case in ARGV_CASES],
        "wrappers": _wrappers(),
        "profiles": _profile_cases(),
        "profile_texts": _profile_text_cases(),
        "hook_rewrite": _rewrite_cases(),
        "hook_timeout": _timeout_cases(),
        "hook_input": _input_cases(),
    }


def main() -> int:
    OUT.write_text(json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
