# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The path filter of .github/workflows/formal.yml covers every repository file the Lean proofs and their
differential harnesses stand on.

The Lean job is large, so it runs only when a filtered path changes. A file that moves out of the filter stops the
proof job running on its edits and nothing says so. This test names the files from the two places that depend on
them, the repository paths written in the Lean sources and the prismpath modules the Python harnesses in formal/
import, and fails one the filter does not cover."""
import ast
import re
from pathlib import Path

import pytest
import yaml

from tools import arch_guard

ROOT = Path(arch_guard.ROOT)
PATH_IN_LEAN = re.compile(r"\b((?:prismpath|integrations)/[A-Za-z0-9_./-]+)")


def filter_patterns(workflow_text, event):
    """The `paths` list of one trigger of the workflow. YAML reads the key `on` as the boolean True."""
    triggers = yaml.safe_load(workflow_text)[True]
    return triggers[event]["paths"]


def glob_to_regex(pattern):
    """A GitHub path glob as a regular expression: `**` crosses directories, `*` and `?` stay in one."""
    out, index = "", 0
    while index < len(pattern):
        if pattern.startswith("**", index):
            out += ".*"
            index += 2
        elif pattern[index] == "*":
            out += "[^/]*"
            index += 1
        elif pattern[index] == "?":
            out += "[^/]"
            index += 1
        else:
            out += re.escape(pattern[index])
            index += 1
    return re.compile("^" + out + "$")


def uncovered(paths, patterns):
    expressions = [glob_to_regex(pattern) for pattern in patterns]
    return sorted(path for path in paths if not any(expression.match(path) for expression in expressions))


def lean_paths(root):
    """Each existing file or directory a Lean source names, as a repository path. A name ending in a dot or a slash
    in prose is cut back to the path."""
    found = set()
    for source in sorted((root / "formal").rglob("*.lean")):
        if ".lake" in source.parts:
            continue
        for match in PATH_IN_LEAN.findall(source.read_text(encoding="utf-8")):
            candidate = match.rstrip(".,;:)")
            if (root / candidate).is_dir():
                found.add(candidate.rstrip("/") + "/")        # a directory is covered by a filter that reaches into it
            elif (root / candidate).exists():
                found.add(candidate)
    return found


def harness_imports(root):
    """The prismpath module files the Python files under formal/ import, as repository paths."""
    found = set()
    for source in sorted((root / "formal").rglob("*.py")):
        if ".lake" in source.parts:
            continue
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "prismpath":
                names = [node.module] + [f"{node.module}.{alias.name}" for alias in node.names]
            elif isinstance(node, ast.Import):
                names = [alias.name for alias in node.names if alias.name.split(".")[0] == "prismpath"]
            for dotted in names:
                relative = dotted.replace(".", "/")
                for candidate in (relative + ".py", relative + "/__init__.py"):
                    if (root / candidate).is_file():
                        found.add(candidate)
                        break
    return found


WORKFLOW = ROOT / ".github" / "workflows" / "formal.yml"


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_the_filter_covers_every_file_the_lean_sources_name(event):
    patterns = filter_patterns(WORKFLOW.read_text(encoding="utf-8"), event)
    assert lean_paths(ROOT), "the Lean sources name no repository path, so the reader no longer finds them"
    assert uncovered(lean_paths(ROOT), patterns) == []


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_the_filter_covers_every_module_the_harnesses_import(event):
    patterns = filter_patterns(WORKFLOW.read_text(encoding="utf-8"), event)
    assert harness_imports(ROOT), "the harnesses import no prismpath module, so the reader no longer finds them"
    assert uncovered(harness_imports(ROOT), patterns) == []


def test_a_path_outside_the_filter_is_named_and_a_path_inside_is_not():
    patterns = ["prismpath/kernel/**", "prismpath/agent/**", "formal/**", "prismpath/telemetry/quantizer.py"]
    paths = ["prismpath/kernel/causes.py", "prismpath/reading/classifier.py", "prismpath/telemetry/quantizer.py",
             "prismpath/telemetry/spiral.py", "prismpath/agent/classifier.py"]
    assert uncovered(paths, patterns) == ["prismpath/reading/classifier.py", "prismpath/telemetry/spiral.py"]


def test_the_two_triggers_of_the_workflow_filter_the_same_paths():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert filter_patterns(text, "push") == filter_patterns(text, "pull_request")
