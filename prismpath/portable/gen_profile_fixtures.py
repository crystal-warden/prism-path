# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the profile compile, so the Rust port is held to the Python walk.

`compile_profile` projects a policy image onto the sandbox profile it needs by walking the image's finite reading domain
(prismpath/agent/profile.py, profile_search.py). It is pure data in and out, so this corpus holds it: the inputs are the
ones prismpath/tests/test_profile_search.py already holds to the full walk (the four starters, its named test policies and
its seeded sample of generated policies), plus images that cannot be compiled, each compiled for both roles; and the
answers of `partial_holds`, the three valued reading of a rule at a partly assigned reading, over the same generated
policies.

An image is not stored whole. It is a starter, its rules, and the fields it adds, which the reader rebuilds with its own
canon/2 writer, and `sha256` says the rebuilt bytes are the ones compiled here.

    python prismpath/portable/gen_profile_fixtures.py  ->  conformance/profile.json
"""
from __future__ import annotations

import hashlib
import itertools
import json
import random
import sys
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from prismpath.agent import profile  # noqa: E402
from prismpath.agent.policy import STARTERS, Policy, starter_path  # noqa: E402
from prismpath.agent.profile_search import partial_holds  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402
from prismpath.reading.fields import KNOWN_CATEGORIES  # noqa: E402
from prismpath.tests.test_agent_profile import variant  # noqa: E402
from prismpath.tests.test_profile_search import BOOLS, GENERATED, SEED, TEST_POLICIES, _generated_images  # noqa: E402

OUT = HERE / "conformance" / "profile.json"
BASE = "default"


def _starter_doc(name: str) -> Dict[str, Any]:
    return canon2.loads(starter_path(name).read_bytes().rstrip(b"\n"))


def _recipe(name: str, base: str, image: bytes) -> Dict[str, Any]:
    """The image as its base starter plus the rules it carries and the fields it adds or changes."""
    doc = canon2.loads(image)
    start = _starter_doc(base)
    added = {field: text for field, text in doc["fields"].items() if start["fields"].get(field) != text}
    removed = sorted(set(start["fields"]) - set(doc["fields"]))
    recipe = {"name": name, "base": base, "rules": doc["rules"], "fields_added": added, "fields_removed": removed,
              "sha256": hashlib.sha256(image).hexdigest()}
    rebuilt = _rebuild(recipe)
    assert rebuilt == image, name
    return recipe


def _rebuild(recipe: Dict[str, Any]) -> bytes:
    doc = _starter_doc(recipe["base"])
    doc["rules"] = recipe["rules"]
    doc["fields"].update(recipe["fields_added"])
    for field in recipe["fields_removed"]:
        del doc["fields"][field]
    return canon2.dumps(doc)


def _images() -> List[Dict[str, Any]]:
    out = [_recipe(f"starter-{name}", name, starter_path(name).read_bytes().rstrip(b"\n")) for name in sorted(STARTERS)]
    for name in sorted(TEST_POLICIES):
        out.append(_recipe(f"test-{name}", BASE, variant(rules=TEST_POLICIES[name])))
    for index, image in enumerate(_generated_images(GENERATED, SEED)):
        out.append(_recipe(f"generated-{index:03d}", BASE, image))
    return out


def _broken_images() -> List[Dict[str, Any]]:
    """Images the compile refuses: a field the profile is projected from that is not defined, a field with no finite
    domain that a rule reads, and an int field too wide to list."""
    out = []
    for name, base in (("no-git-op", "strict"), ("no-path-scope", "strict")):
        doc = _starter_doc(base)
        field = "git_op" if name == "no-git-op" else "path_scope"
        doc["rules"] = [{"target": "allow", "when": ["cmp", "tool", "==", ["str", "read_file"]]}]
        del doc["fields"][field]
        out.append({"name": name, "base": base, "rules": doc["rules"], "fields_added": {}, "fields_removed": [field],
                    "sha256": hashlib.sha256(canon2.dumps(doc)).hexdigest()})
    # an image that does not define `tool` at all: the bash role compiles it, and a call it allows outside the workspace
    # may change something, since no tool is known to be a read
    notool = _starter_doc("strict")
    notool["rules"] = [{"target": "allow", "when": ["cmp", "path_scope", "==", ["str", "outside"]]},
                       {"target": "allow", "when": ["cmp", "path_scope", "==", ["str", "workspace"]]}]
    del notool["fields"]["tool"]
    out.append({"name": "no-tool-field", "base": "strict", "rules": notool["rules"], "fields_added": {}, "fields_removed": ["tool"],
                "sha256": hashlib.sha256(canon2.dumps(notool)).hexdigest()})
    # an image that reads the evidence of the parse information point: the sandbox profile is compiled from the image alone, with
    # no information point built, so the evidence is outside the domain and the image does not load, as it does not for the hook
    parse = _starter_doc("default")
    parse["fields"]["edit_kind"] = "category"
    parse["fields"]["behaviour_preserving"] = "bool"
    parse["rules"] = [{"target": "escalate_127", "when": ["and", ["cmp", "tool", "==", ["str", "write_file"]], ["cmp", "edit_kind", "==", ["str", "code"]]]}] + parse["rules"]
    out.append({"name": "reads-parse-evidence", "base": "default", "rules": parse["rules"],
                "fields_added": {"edit_kind": parse["fields"]["edit_kind"], "behaviour_preserving": "bool"}, "fields_removed": [],
                "sha256": hashlib.sha256(canon2.dumps(parse)).hexdigest()})
    wide = _starter_doc("strict")
    wide["fields"]["budget"] = "int min=0 max=1000"
    wide["rules"] = [{"target": "allow", "when": ["cmp", "budget", "==", ["num", 5]]}] + wide["rules"]
    out.append({"name": "wide-int", "base": "strict", "rules": wide["rules"], "fields_added": {"budget": "int min=0 max=1000"},
                "fields_removed": [], "sha256": hashlib.sha256(canon2.dumps(wide)).hexdigest()})
    return out


def _answer(image: bytes, role: str) -> Dict[str, Any]:
    try:
        compiled = profile.compile_profile(image, role)
    except profile.ProfileError as error:
        return {"error": str(error)}
    except ValueError as error:
        return {"error": str(error)}
    return {"profile": compiled.to_object(), "canonical": compiled.canonical().decode("ascii"), "hash": compiled.hash()}


def _compile_cases(images: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for recipe in images:
        try:
            image = _rebuild(recipe)
        except KeyError:
            continue
        for role in profile.ROLES:
            out.append({"image": recipe["name"], "role": role, "answer": _answer(image, role)})
    return out


HAND = [
    ('when (tool == "run_command" and path_scope == "outside") or kill_by_pattern',
     {"kill_by_pattern": True}, ["tool", "path_scope"]),
    ('when (tool == "run_command" and path_scope == "outside") or kill_by_pattern',
     {"kill_by_pattern": False, "tool": "read_file"}, ["path_scope"]),
    ('when (tool == "run_command" and path_scope == "outside") or kill_by_pattern',
     {"kill_by_pattern": False, "tool": "run_command"}, ["path_scope"]),
    ('when not (path_scope == "outside")', {}, ["path_scope"]),
    ("always", {}, []), ("never", {}, []), ("else", {}, []), ("route this to the writer", {}, []),
    ("when tool ==", {}, ["tool"]), ("when tool == 1 2", {"tool": "x"}, []),
    ('when tool in ["read_file", "write_file"] and not path_control', {"tool": "read_file"}, ["path_control"]),
    ('when path_scope != "workspace" or not kill_by_pattern', {}, ["path_scope", "kill_by_pattern"]),
    ('when 1 < 2', {}, []), ('when missing == 3', {}, []), ('when missing', {}, ["missing"]),
]


def _partial_cases() -> List[Dict[str, Any]]:
    """Each rule of the first generated policies at partly assigned readings, as test_profile_search draws them, and a
    few written by hand for the keyword rules and the conditions the screen does not read."""
    chooser = random.Random(SEED)
    fields = list(profile.NEED_FIELDS) + list(BOOLS)
    domains = {name: [False, True] if name in BOOLS else list(KNOWN_CATEGORIES[name]) for name in fields}
    out = [{"condition": condition, "reading": reading, "unknown": sorted(unknown),
            "answer": partial_holds(condition, reading, frozenset(unknown))} for condition, reading, unknown in HAND]
    for image in _generated_images(8, SEED + 1):
        policy = Policy(image)
        for _target, condition in policy.graph.nodes[policy.graph.start].edges:
            for _ in range(20):
                unknown = frozenset(chooser.sample(fields, chooser.randint(0, 2)))
                known = {name: chooser.choice(domains[name]) for name in fields if name not in unknown}
                out.append({"condition": condition, "reading": known, "unknown": sorted(unknown),
                            "answer": partial_holds(condition, known, unknown)})
    return out


def build() -> Dict[str, Any]:
    images = _images() + _broken_images()
    return {
        "about": "the sandbox profile compile and the three valued rule reading, from prismpath/portable/gen_profile_fixtures.py",
        "starters": {name: starter_path(name).name for name in sorted(STARTERS)},
        "images": images,
        "compile": _compile_cases(images),
        "partial_holds": _partial_cases(),
    }


def main() -> int:
    OUT.write_text(json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
