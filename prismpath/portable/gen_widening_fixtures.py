# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze cross-language vectors for the widening comparators of `policy.core`, `egress.hosts` and `agent.zones`.

The Python reference (`prismpath.distribution.widening.compare_policies` and the agent kind's `compare_hosts` and
`compare_zones`) answers `larger`, `not-larger` or `cannot-decide`. Every port that decides W1 for these artifacts
must answer the same, so this writes seeded pairs and records what the reference answers by RUNNING it:

    python prismpath/portable/gen_widening_fixtures.py   ->  conformance/widening_compare.json

  domains   each reading domain a policy is built under, as the ports read it (the shape of core_image.json)
  policies  pairs of `policy.core` bodies: the base images of core_image.json that the agent kind builds, each
            beside variants with a rule retargeted, a rule dropped or an allow everything rule added, both ways
            round, and pairs of unrelated images. `bodies` names, by SHA-256, the domain the agent kind builds each
            body under, or that it refuses the body, which a port holds as `cannot-decide`
  hosts     pairs of `egress.hosts` bodies, valid and not
  zones     pairs of `agent.zones` bodies, an absent file among them

The seed is fixed, so regeneration is byte identical. `prismpath/tests/test_widening_corpus.py` regenerates the set
and refuses drift; `prismpath-hotswap-rs/tests/test_widening_compare.rs` replays its crate copy.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath.kernel import canon2  # noqa: E402

OUT = HERE / "conformance" / "widening_compare.json"
CORE_IMAGE = HERE / "conformance" / "core_image.json"
SEED = 20261211
BASES = 36
TARGETS = ("allow", "refuse_104", "escalate_175")
ANSWERS = {"larger": "larger", "not-larger": "not-larger", "cannot-decide": "cannot-decide"}


def _images_generator():
    spec = importlib.util.spec_from_file_location("gen_core_image_fixtures", HERE / "gen_core_image_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _answer(value):
    from prismpath.distribution import adapters
    return {adapters.LARGER: "larger", adapters.NOT_LARGER: "not-larger", adapters.CANNOT_DECIDE: "cannot-decide"}[value]


def _variants(rng, base):
    """Bodies near `base`: a rule retargeted, a rule dropped, a rule added that allows everything."""
    doc = canon2.loads(base)
    out = []
    rules = doc.get("rules", [])
    for index in range(min(len(rules), 4)):
        for target in TARGETS:
            if rules[index]["target"] != target:
                changed = json.loads(json.dumps(doc))
                changed["rules"][index]["target"] = target
                out.append(changed)
        dropped = json.loads(json.dumps(doc))
        del dropped["rules"][index]
        out.append(dropped)
    allowed = json.loads(json.dumps(doc))
    allowed["rules"] = allowed["rules"] + [{"target": "allow", "when": ["always"]}]
    out.append(allowed)
    rng.shuffle(out)
    return [canon2.dumps(variant) for variant in out[:6]]


def _built(body, named):
    """The domain the agent kind builds `body` under, noted in `named`, or None for a body it refuses."""
    from prismpath.distribution import kinds
    from prismpath.distribution.kinds import Refused
    try:
        policy = kinds.kind_policy(kinds.FALLBACK_DOMAIN_KIND, body)
    except (Refused, ValueError):
        return None
    named[policy.domain.name] = policy.domain
    return policy.domain.name


def _policy_rows(rng, images, named):
    from prismpath.distribution import widening
    corpus = json.loads(CORE_IMAGE.read_text(encoding="utf-8"))
    bases = [bytes.fromhex(case["image"]) for case in corpus["images"]
             if case["domain"] == "agent" and case["build"]["result"] == "accepted"]
    rng.shuffle(bases)
    bases = bases[:BASES]
    pairs = []
    for base in bases:
        pairs.append((base, base))
        for variant in _variants(rng, base):
            pairs += [(base, variant), (variant, base)]
    for _ in range(40):
        pairs.append((rng.choice(bases), rng.choice(bases)))
    refused = [bytes.fromhex(case["image"]) for case in corpus["images"] if case["build"]["result"] != "accepted"][:6]
    pairs += [(bases[0], refused[0]), (refused[1], bases[0]), (refused[2], refused[3])]
    rows, bodies = [], {}
    for active, staged in pairs:
        for body in (active, staged):
            bodies.setdefault(hashlib.sha256(body).hexdigest(), _built(body, named))
        rows.append({"active": active.hex(), "staged": staged.hex(), "answer": _answer(widening.compare_policies(active, staged))})
    return rows, bodies


def _canon(doc):
    return canon2.dumps(doc)


def _host_rows(rng):
    from prismpath.agent import dist_kind
    names = ["a.example", "b.example", "c.example", "d.example", "localhost", "x.test"]
    lists = [[], names[:1], names[:2], names[:3], names[1:3], names[2:], names, sorted(names[:5])]
    bodies = [_canon(one) for one in lists]
    bodies += [_canon(["b", "a"]), _canon(["a", "a"]), _canon("a.example"), _canon({"a": 1}), _canon([1, 2]), _canon(["a.example", 1]),
               b"not canon", b'[ "a.example" ]', b""]
    rows = []
    for active in bodies:
        for staged in bodies:
            rows.append({"active": active.hex(), "staged": staged.hex(), "answer": _answer(dist_kind.compare_hosts(active, staged))})
    rng.shuffle(rows)
    return rows[:160]


def _zone_rows(rng):
    from prismpath.agent import dist_kind

    def zones(names):
        return _canon({"encoding": "canon/2", "format": "prismpath.dist-zones/1", "protected": names})

    docs = [None, zones([]), zones(["a"]), zones(["a", "b"]), zones(["b"]), zones(["a", "b", "c"]), zones(["z"]),
            _canon({"protected": ["a"]}), _canon({"protected": [1, True]}), _canon({"protected": [1]}), _canon({"protected": [[1]]}),
            _canon({"protected": "a"}), _canon({"other": ["a"]}), _canon([]), b"not canon", b""]
    rows = []
    for active in docs:
        for staged in docs:
            rows.append({"active": None if active is None else active.hex(), "staged": None if staged is None else staged.hex(),
                         "answer": _answer(dist_kind.compare_zones(active, staged))})
    rng.shuffle(rows)
    return rows


def build():
    import prismpath.agent.dist_kind  # noqa: F401 - registers the agent kind, whose domain every policy is walked in
    import prismpath.gateway.dist_kind  # noqa: F401
    rng = random.Random(SEED)
    named = {}
    images = _images_generator()
    policies, bodies = _policy_rows(rng, images, named)
    return {
        "domains": {name: images.domain_json(domain) for name, domain in sorted(named.items())},
        "bodies": dict(sorted(bodies.items())),
        "policies": policies,
        "hosts": _host_rows(rng),
        "zones": _zone_rows(rng),
        "note": "written by prismpath/portable/gen_widening_fixtures.py by running the Python comparators",
    }


def render():
    return json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    doc = json.loads(OUT.read_text(encoding="utf-8"))
    from collections import Counter
    print(f"wrote {OUT.relative_to(REPO)}:", {part: dict(Counter(row["answer"] for row in doc[part])) for part in ("policies", "hosts", "zones")},
          "domains", sorted(doc["domains"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
