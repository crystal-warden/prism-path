# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The pruned walk of the profile compiler (prismpath/agent/profile_search.py) gives the profile the full walk gave.

Each policy here is compiled both ways, by `profile.needs_all` (the pruned walk every compile uses) and by
`_needs_by_every_combination` (the walk it replaced, kept here as it was, which decides every combination whose needs
are not all found yet), for both roles, and the needs and the canonical profile bytes must be equal. The starters take
the full walk seconds to a minute each, and so do the test policies of test_agent_profile.py, which keep every field of
a starter, so both comparisons are checkpoint tests; on every push the same comparison runs over a seeded sample of
generated policies small enough to walk in full, and between them those reach every need a profile can carry."""
import functools
import hashlib
import itertools
import random
import time

import pytest

from prismpath.agent import profile
from prismpath.agent.policy import STARTERS, Policy, starter_path
from prismpath.agent.profile_search import partial_holds
from prismpath.kernel import canon2, predicates
from prismpath.kernel import domain as kernel_domain
from prismpath.reading.fields import KNOWN_CATEGORIES
from prismpath.tests.test_agent_profile import NETWORK, OUTSIDE_READ, OUTSIDE_WRITE, variant
from prismpath.tests.test_agent_cli import _agent_dir, _hook, _init, world  # noqa: F401
from prismpath.tests.test_sandbox_adversary import RUN_SCRIPT, _install
from prismpath.tests.test_sandbox_hook import _bash, needs_bwrap

pytestmark = pytest.mark.fresh_needs        # every walk here is the real one, never the shared answer
ROLES = profile.ROLES
GIT_NETWORK = {"target": "allow", "when": ["cmp", "git_op", "==", ["str", "network"]]}
CONNECT_ANY = {"target": "allow", "when": ["cmp", "tool", "==", ["str", "connect"]]}
OUTSIDE_ANY = {"target": "allow", "when": ["cmp", "path_scope", "==", ["str", "outside"]]}
TEST_POLICIES = {"network": [NETWORK], "outside read": [OUTSIDE_READ], "outside write": [OUTSIDE_WRITE],
                 "git network": [GIT_NETWORK], "connect any": [CONNECT_ANY], "outside any": [OUTSIDE_ANY],
                 "run script": [RUN_SCRIPT], "everything": [{"target": "allow", "when": ["always"]}]}


def _needs_by_every_combination(policy, read_also=()):
    """`profile.needs_all` by the walk it replaced, unchanged but for public names: every combination of classes whose
    needs are not all found yet is decided. It takes seconds to a minute a starter."""
    names, constant, groups = kernel_domain.domain_classes([policy.doc], policy.domain, read_also)
    found = [False] * 5
    for combo in itertools.product(*groups):
        if profile.unproduced(names, combo):
            continue
        gave = [False] * 5
        for members in itertools.product(*combo):
            reading = dict(zip(names, members), **constant)
            gave = [had or has for had, has in zip(gave, profile.reading_needs(reading))]
        if all(had or not has for had, has in zip(found, gave)):
            continue
        reading = dict(zip(names, (group[0] for group in combo)), **constant)
        if profile.reading_allowed(policy, reading):
            found = [had or has for had, has in zip(found, gave)]
    return tuple(found)


def _both_ways(image: bytes, role: str, monkeypatch):
    """[(needs, profile bytes) by the pruned walk, the same by the full walk]: each compile walks once, and the walk's
    answer is kept as it passes."""
    results = []
    for walk in (profile.needs_all, _needs_by_every_combination):
        seen = []

        def kept(policy, read_also=(), walk=walk, seen=seen):
            seen.append(walk(policy, read_also))
            return seen[-1]
        monkeypatch.setattr(profile, "needs_all", kept)
        compiled = profile.compile_profile(image, role).canonical()
        results.append((seen, compiled))
    return results


@pytest.mark.checkpoint
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("starter", sorted(STARTERS))
def test_every_starter_compiles_to_the_same_bytes_both_ways(starter, role, monkeypatch):
    pruned, full = _both_ways(starter_path(starter).read_bytes(), role, monkeypatch)
    assert pruned == full


@pytest.mark.checkpoint
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("name", sorted(TEST_POLICIES))
def test_every_test_policy_compiles_to_the_same_bytes_both_ways(name, role, monkeypatch):
    pruned, full = _both_ways(variant(rules=TEST_POLICIES[name]), role, monkeypatch)
    assert pruned == full


# ------------------------------------------------------------------------------------------ generated
TARGETS = ("allow", "allow", "allow", "refuse_104", "refuse_111", "escalate_125", "escalate_124")
BOOLS = ("kill_by_pattern", "path_control", "path_glob", "path_symlink")
SEED = 20261210
GENERATED = 120


def _atom(chooser: random.Random, fields):
    name = chooser.choice(fields)
    if name in BOOLS:
        return ["truthy", name]
    values = list(KNOWN_CATEGORIES[name])
    if chooser.random() < 0.5:
        return ["cmp", name, chooser.choice(("==", "!=")), ["str", chooser.choice(values)]]
    picked = chooser.sample(values, chooser.randint(1, min(3, len(values))))
    return [chooser.choice(("in", "not in")), name, [["str", value] for value in picked]]


def _condition(chooser: random.Random, fields, depth: int = 0):
    roll = chooser.random()
    if depth >= 2 or roll < 0.4:
        return _atom(chooser, fields)
    if roll < 0.5:
        return ["not", _condition(chooser, fields, depth + 1)]
    return [chooser.choice(("and", "or")), *(_condition(chooser, fields, depth + 1)
                                            for _ in range(chooser.randint(2, 3)))]


@functools.lru_cache(maxsize=None)
def _generated_images(count: int, seed: int):
    """Policies over a few fields each, so the full walk finishes in a moment: the five a profile reads and one to
    three others, a handful of rules with targets that allow, refuse and escalate. Only those the core loads are kept."""
    chooser = random.Random(seed)
    base = canon2.loads(starter_path("default").read_bytes().rstrip(b"\n"))
    images = []
    while len(images) < count:
        fields = list(profile.NEED_FIELDS) + chooser.sample(BOOLS + ("remote_class", "zone_reach"), chooser.randint(1, 3))
        doc = {**base, "rules": [{"target": chooser.choice(TARGETS), "when": _condition(chooser, fields)}
                                 for _ in range(chooser.randint(2, 6))]}
        image = canon2.dumps(doc)
        try:
            Policy(image)
        except (ValueError, profile.ProfileError):
            continue
        images.append(image)
    return images


@pytest.mark.parametrize("index", range(GENERATED))
def test_a_generated_policy_compiles_to_the_same_bytes_both_ways(index, monkeypatch):
    image = _generated_images(GENERATED, SEED)[index]
    for role in ROLES:
        pruned, full = _both_ways(image, role, monkeypatch)
        assert pruned == full, (role, canon2.loads(image)["rules"])


def test_the_generated_sample_reaches_every_need():
    # the sample is only worth its time if between them its policies need each thing a profile can carry
    reached = [False] * 5
    for image in _generated_images(GENERATED, SEED):
        reached = [had or has for had, has in zip(reached, profile.needs_all(Policy(image), ("tool", "net_dest")))]
    assert all(reached), reached


class _Recording(dict):
    """A reading that remembers every field asked of it."""

    def __init__(self, *args):
        super().__init__(*args)
        self.asked = set()

    def __getitem__(self, name):
        self.asked.add(name)
        return super().__getitem__(name)

    def get(self, name, default=None):
        self.asked.add(name)
        return super().get(name, default)


def test_reading_needs_reads_only_the_need_fields():
    # the pruned walk knows a combination's needs once the need fields are assigned, so nothing else may be read
    chooser = random.Random(SEED)
    for _ in range(300):
        reading = _Recording({name: chooser.choice(list(KNOWN_CATEGORIES[name]) + [None]) for name in profile.NEED_FIELDS})
        reading.update({name: chooser.choice((False, True)) for name in BOOLS})
        profile.reading_needs(reading)
        assert reading.asked <= set(profile.NEED_FIELDS), reading.asked


# ------------------------------------------------------------------------------------- partial truth
def test_partial_holds_settles_only_what_every_completion_agrees_on():
    condition = 'when (tool == "run_command" and path_scope == "outside") or kill_by_pattern'
    assert partial_holds(condition, {"kill_by_pattern": True}, frozenset({"tool", "path_scope"})) is True
    assert partial_holds(condition, {"kill_by_pattern": False, "tool": "read_file"}, frozenset({"path_scope"})) is False
    assert partial_holds(condition, {"kill_by_pattern": False, "tool": "run_command"}, frozenset({"path_scope"})) is None
    assert partial_holds('when not (path_scope == "outside")', {}, frozenset({"path_scope"})) is None
    assert partial_holds("always", {}, frozenset()) is True and partial_holds("never", {}, frozenset()) is False
    assert partial_holds("route this to the writer", {}, frozenset()) is False      # the screen skips it


def test_partial_holds_agrees_with_holds_on_every_completion():
    # for each generated rule and partial reading, a settled answer is what `holds` gives every completion
    chooser = random.Random(SEED)
    fields = list(profile.NEED_FIELDS) + list(BOOLS)
    domains = {name: [False, True] if name in BOOLS else list(KNOWN_CATEGORIES[name]) for name in fields}
    for image in _generated_images(8, SEED + 1):
        policy = Policy(image)
        for _target, condition in policy.graph.nodes[policy.graph.start].edges:
            for _ in range(20):
                unknown = frozenset(chooser.sample(fields, chooser.randint(0, 2)))
                known = {name: chooser.choice(domains[name]) for name in fields if name not in unknown}
                settled = partial_holds(condition, known, unknown)
                if settled is None:
                    continue
                for values in itertools.product(*(domains[name] for name in sorted(unknown))):
                    full = {**known, **dict(zip(sorted(unknown), values))}
                    assert predicates.holds(condition, full) is settled, (condition, full)


# ------------------------------------------------------------------------------------------- the time
STARTER_COMPILE_BOUND_S = 2.0      # the full walk took 5 to 60 s; the pruned one takes about 0.05 s here


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("starter", sorted(STARTERS))
def test_a_starter_compiles_well_inside_the_bound(starter, role):
    began = time.monotonic()
    profile.compile_profile(starter_path(starter).read_bytes(), role)
    assert time.monotonic() - began < STARTER_COMPILE_BOUND_S


HOOK_CALL_BOUND_S = 5.0     # a cold call was about 14 s here and over 30 s on a loaded CI runner; it is now under 1 s


@needs_bwrap
def test_a_cold_hook_call_compiles_the_new_policy_inside_the_bound(world):
    # a newly recorded image has no cached profile, so the first allowed Bash call compiles it
    _init(world)
    image = _install(world, [RUN_SCRIPT])
    cache = _agent_dir(world["home"]) / "profiles" / f"{hashlib.sha256(image).hexdigest()}.json"
    assert not cache.exists()
    began = time.monotonic()
    answer = _hook(world["home"], _bash(world, "python3 tool.py"))["hookSpecificOutput"]
    cold = time.monotonic() - began
    assert answer["permissionDecision"] == "allow" and "updatedInput" in answer
    assert cache.exists() and cold < HOOK_CALL_BOUND_S, cold
    began = time.monotonic()
    _hook(world["home"], _bash(world, "python3 tool.py"))
    assert time.monotonic() - began < HOOK_CALL_BOUND_S
