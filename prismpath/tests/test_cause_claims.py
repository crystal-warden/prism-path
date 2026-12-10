# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A branch does not register a cause number that main already registered under another name.

Two branches that each append the next free number collide when both reach main, and the second one's receipts would
then carry a number that means something else. Main's registry is read with git and each of its numbers must mean the
same cause on the branch. Where git or origin/main is not there, as in an installed wheel, the check skips."""
import ast
import shutil
import subprocess
from pathlib import Path

import pytest

from prismpath.kernel import causes

REPO = Path(__file__).resolve().parents[2]
REGISTRY_PATH = "prismpath/kernel/causes.py"


def main_registry_source() -> str:
    git = shutil.which("git")
    if git is None or not (REPO / ".git").exists():
        pytest.skip("git or a repo checkout is not available")
    result = subprocess.run(
        [git, "show", f"origin/main:{REGISTRY_PATH}"], cwd=REPO, capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        pytest.skip("origin/main is not available")
    return result.stdout


def registry_names(source: str) -> dict:
    """The number to name map written in a causes.py source, read without importing it."""
    for node in ast.parse(source).body:
        target = node.target if isinstance(node, ast.AnnAssign) else None
        if target is not None and getattr(target, "id", "") == "REGISTRY":
            return {entry[0]: entry[1] for entry in ast.literal_eval(node.value)}
    raise AssertionError("no REGISTRY in the source")


def double_claims(main_names: dict, branch_names: dict) -> list:
    return [
        f"{code} is {name} on main and {branch_names[code]} on this branch"
        for code, name in sorted(main_names.items())
        if code in branch_names and branch_names[code] != name
    ]


def test_branch_does_not_reuse_a_number_main_gave_another_cause():
    branch_names = {code: cause_name for code, cause_name, *_rest in causes.REGISTRY}
    assert double_claims(registry_names(main_registry_source()), branch_names) == []


def test_a_double_claim_is_reported():
    assert double_claims({173: "dist:bounds-missing"}, {173: "agent:zone-contract-asked"}) == [
        "173 is dist:bounds-missing on main and agent:zone-contract-asked on this branch"
    ]
