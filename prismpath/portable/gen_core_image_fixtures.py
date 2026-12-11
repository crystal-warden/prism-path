# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze cross-language vectors for the core image library: the reading domain walk and the one decision API.

Every port that loads a policy image under a target kind's reading domain (`prismpath.kernel.decision.Policy`,
`prismpath_hotswap_rs::core_image::Policy`) must build it or refuse it the same way, walk its reading domain the
same way (`prismpath.kernel.domain`) and give every reading the same decision. This writes seeded policy images over
three reading domains (the agent's, the gateway's and a small one of its own that has a name field, a limit on a
name's length, defaults and an unproduced combination), with readings drawn from the images' own constants, from
the domain and from outside both, and records what the Python reference answers by RUNNING it:

    python prismpath/portable/gen_core_image_fixtures.py   ->  conformance/core_image.json

  domains       each reading domain as the ports read it (`name`, `categories`, `unproduced`, `name_field`,
                `name_max`, `defaults`), and `kinds`, the domain each target kind of the distribution machine is
                checked under (`distribution.kinds.reading_domain`)
  distribution  the policy.core cases of distribution.json that name a value outside a domain (case 323): the domain
                each is built under and the cause `check_policy_core` gives, and `adapter_checked`, the cases whose
                expected cause is the kind adapter's own check, which the core image does not make
  definitions   `domain.field_values` of every field definition of field_definitions.json, and of some of its own
  images        per image: how `Policy` builds it (accepted, or the cause and sentence of its refusal), the
                sentence of `outside_domain` and of `reading_outside_domain`, and per reading the decision, the
                kind `kind_of` gives, and the canonical bytes `reading_bytes` writes
  walks         `domain_classes` over one or two images, with and without the boundary walk, or its DomainError, and
                for each walk `unproduced` of its first 80 combinations of classes

The seed is fixed, so regeneration is byte identical. `prismpath/tests/test_core_image_corpus.py` regenerates the set
and refuses drift; `prismpath-hotswap-rs/tests/test_core_image.rs` replays its crate copy.
"""
from __future__ import annotations

import itertools
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath.kernel import canon2, causes, core_policy, core_render  # noqa: E402
from prismpath.kernel import decision as kernel_decision  # noqa: E402
from prismpath.kernel import domain as kernel_domain  # noqa: E402
from prismpath.kernel.domain import DomainError, ReadingDomain  # noqa: E402

OUT = HERE / "conformance" / "core_image.json"
DISTRIBUTION = HERE / "conformance" / "distribution.json"
FIELD_DEFINITIONS = HERE / "conformance" / "field_definitions.json"
SEED = 20261210
IMAGE_COUNT = 330
UNPRODUCED_SAMPLE = 80

PLAIN_DOMAIN = ReadingDomain(
    name="plain",
    categories={"color": ("red", "green", "blue", "unknown"), "size": ("small", "medium", "large"), "shape": ("round", "flat")},
    unproduced=(("size", "small", "color", ("red", "unknown")),),
    name_field="label",
    name_max=8,
    defaults={"seen": "many"},
)


def domains():
    """The three reading domains of the corpus, by name."""
    from prismpath.distribution import kinds
    import prismpath.agent.dist_kind  # noqa: F401 - registers the agent kind
    import prismpath.gateway.dist_kind  # noqa: F401 - registers the gateway kind
    return {"agent": kinds.reading_domain("agent"), "gateway": kinds.reading_domain("gateway"), "plain": PLAIN_DOMAIN}


def domain_json(domain):
    return {"name": domain.name, "categories": {name: list(values) for name, values in sorted(domain.categories.items())},
            "unproduced": [[name, empty, gate, list(values)] for name, empty, gate, values in domain.unproduced],
            "name_field": domain.name_field, "name_max": domain.name_max, "defaults": dict(sorted(domain.defaults.items()))}


INTEGRATION_KINDS = frozenset({"cfs"})


def kind_domains():
    from prismpath.distribution import kinds
    import prismpath.agent.dist_kind  # noqa: F401
    import prismpath.gateway.dist_kind  # noqa: F401
    # The cfs kind registers from integrations/cfs beside the package, and only when something imports it, so a
    # test run that loaded it would otherwise change the vectors. The vectors hold the kinds the package registers.
    return {kind: kinds.reading_domain(kind).name for kind in sorted(kinds.KINDS) if kind not in INTEGRATION_KINDS}


# ----------------------------------------------------------------- the images

REFUSE_CODES = sorted(code for code in range(104, 176) if causes.name(code) is not None)


def _target(rng):
    pick = rng.random()
    if pick < 0.45:
        return "allow"
    if pick < 0.75:
        return f"refuse_{rng.choice(REFUSE_CODES)}"
    if pick < 0.985:
        return f"escalate_{rng.choice(REFUSE_CODES)}"
    return rng.choice(["deny", "refuse_9999", "refuse_", "allow2"])


class Builder:
    """Builds one random image over a domain's fields, remembering the constants its rules use."""

    def __init__(self, rng, domain):
        self.rng, self.domain = rng, domain
        self.fields = {}
        self.kind = {}
        self.ranges = {}
        self.constants = {}
        self.absent_fields = []

    def declare(self):
        rng, domain = self.rng, self.domain
        names = sorted(domain.categories)
        for name in rng.sample(names, rng.randint(1, min(4, len(names)))):
            absent = " absent=allowed" if rng.random() < 0.12 else ""
            self.fields[name] = "category" + absent
            self.kind[name] = "category"
            if absent:
                self.absent_fields.append(name)
        if domain.name_field and domain.name_field not in self.fields and rng.random() < 0.6:
            self.fields[domain.name_field] = "category"
            self.kind[domain.name_field] = "category"
        for name in rng.sample(["flag", "armed", "seen"], rng.randint(0, 2)):
            self.fields[name] = "bool"
            self.kind[name] = "bool"
        for name in rng.sample(["count", "depth", "level"], rng.randint(0, 2)):
            low = rng.choice([0, 0, 1, -3, 5])
            width = rng.choice([1, 3, 10, 40, 63, 64, 200, 100000])
            absent = " absent=allowed" if rng.random() < 0.15 else ""
            self.fields[name] = f"int min={low} max={low + width - 1}{absent}"
            self.kind[name] = "int"
            self.ranges[name] = (low, low + width - 1)
            if absent:
                self.absent_fields.append(name)
        if rng.random() < 0.06:
            self.fields["ratio"] = "fixed scale=100 rounding=floor min=0 max=1000"
            self.kind["ratio"] = "fixed"
        if rng.random() < 0.05:
            self.fields["mood"] = "category"
            self.kind["mood"] = "category"
        if not self.fields:
            self.fields["flag"] = "bool"
            self.kind["flag"] = "bool"

    def value(self, name, inside=True):
        rng = self.rng
        kind = self.kind[name]
        if kind == "category":
            listed = list(self.domain.categories.get(name, ("odd",)))
            if name == self.domain.name_field:
                return rng.choice(["zone_a", "zone_b", "x", "workspace", "a" * (self.domain.name_max + 1), "", "a/b", "..", "née"])
            return rng.choice(listed) if inside or rng.random() < 0.8 else rng.choice(["unlisted", "Other", ""])
        if kind == "bool":
            return rng.choice([True, False])
        low, high = self.ranges.get(name, (0, 10))
        if inside or rng.random() < 0.7:
            return rng.randint(low, min(high, low + 300)) if rng.random() < 0.6 else rng.choice([low, high, low + 1, high - 1])
        return rng.choice([low - 1, high + 1, high + 100])

    def constant(self, name, value):
        kind = self.kind[name]
        if self.rng.random() < 0.04:
            # a constant of another kind than the field's: the core refuses the image, but the walk still reads it
            return self.rng.choice([["num", 3], ["str", "x"], ["bool", True], ["none"], ["num", "1.5"], ["list", ["str", "a"]]])
        if kind == "bool":
            return ["bool", bool(value)]
        if kind == "int" or kind == "fixed":
            return ["num", value if isinstance(value, int) and not isinstance(value, bool) else 1]
        return ["str", value]

    def atom(self):
        rng = self.rng
        name = rng.choice(sorted(self.fields))
        kind = self.kind[name]
        pick = rng.random()
        if name in self.absent_fields and pick < 0.2:
            return ["cmp", name, rng.choice(["==", "!="]), ["none"]]
        if pick < 0.2 and kind in ("bool", "int"):
            return ["truthy", name]
        if pick < 0.55 or kind == "bool":
            ops = ["==", "!="] if kind in ("category", "bool") else ["==", "!=", "<", "<=", ">", ">="]
            value = self.value(name, rng.random() < 0.93)
            self.constants.setdefault(name, []).append(value)
            return ["cmp", name, rng.choice(ops), self.constant(name, value)]
        listed = [self.value(name, rng.random() < 0.93) for _ in range(rng.randint(1, 3))]
        self.constants.setdefault(name, []).extend(listed)
        return [rng.choice(["in", "not in"]), name, [self.constant(name, value) for value in listed]]

    def condition(self, depth=0):
        rng = self.rng
        pick = rng.random()
        if depth >= 2 or pick < 0.5:
            return self.atom()
        if pick < 0.62:
            return ["not", self.condition(depth + 1)]
        operands = [self.condition(depth + 1) for _ in range(rng.randint(2, 3))]
        return [rng.choice(["and", "and", "or"]), *operands]

    def rules(self):
        rng = self.rng
        rules = []
        for _ in range(rng.randint(1, 5)):
            rules.append({"target": _target(rng), "when": self.condition()})
        # a field that may be absent has to be tested for absence, or the core refuses the image
        for name in self.absent_fields:
            if rng.random() < 0.9:
                rules.append({"target": _target(rng), "when": ["cmp", name, "==", ["none"]]})
        if rng.random() < 0.7:
            rules.append({"target": "allow" if rng.random() < 0.5 else _target(rng), "when": ["always"]})
        return rules

    def zone_rules(self):
        """Rules over the name field in the shapes the domain does and does not read."""
        rng, field_name = self.rng, self.domain.name_field
        if field_name not in self.fields:
            return []
        out = []
        for _ in range(rng.randint(1, 3)):
            name = self.value(field_name)
            shape = rng.random()
            if shape < 0.5:
                when = ["cmp", field_name, "==", ["str", name]]
            elif shape < 0.6:
                when = ["cmp", field_name, "!=", ["str", name]]
            elif shape < 0.7:
                when = ["in", field_name, [["str", name], ["str", "zone_c"]]]
            elif shape < 0.8:
                when = ["or", ["cmp", field_name, "==", ["str", name]], ["truthy", "flag" if "flag" in self.fields else field_name]]
            else:
                when = ["and", ["cmp", field_name, "==", ["str", name]], self.atom()]
            out.append({"target": _target(rng), "when": when})
        return out

    def document(self):
        self.declare()
        rules = self.rules()
        if self.domain.name_field in self.fields and self.rng.random() < 0.7:
            rules = self.zone_rules() + rules
        return {"format": "prismpath.core/1", "fields": dict(self.fields), "rules": rules}

    def reading(self, document):
        rng = self.rng
        reading = {}
        for name in document["fields"]:
            pick = rng.random()
            if pick < 0.03:
                continue
            if pick < 0.08 and name in self.absent_fields:
                reading[name] = None
                continue
            if pick < 0.11:
                reading[name] = rng.choice([7, "text", True, ["a"]])
                continue
            if self.constants.get(name) and rng.random() < 0.5:
                reading[name] = rng.choice(self.constants[name])
            else:
                reading[name] = self.value(name, rng.random() < 0.9)
        if rng.random() < 0.05:
            reading["extra_field"] = "x"
        for name in self.domain.defaults:
            if rng.random() < 0.5:
                reading.pop(name, None)
        return reading


ODD_READINGS = [b"", b"[]", b"7", b'{"a": 1}', b'{"b":1,"a":2}', b'{"a":1.5}', b'{"a":1,"a":2}', b"\xff", b"{}"]


def _decision_json(decision):
    verdict = dict(decision.verdict)
    return {"kind": decision.kind, "cause": decision.cause, "cause_code": decision.cause_code, "verdict": verdict}


def _build(image, domain):
    """How `Policy` takes the image: ("ok", policy) or (kind of failure, cause, sentence)."""
    try:
        return "ok", kernel_decision.Policy(image, domain)
    except kernel_decision.OutsideDomain as error:
        return "outside-domain", str(error).split("policy:out-of-domain: ", 1)[1]
    except core_render.Unrenderable:
        return "unrenderable", None
    except ValueError as error:
        refusal = core_policy.load_policy(image.rstrip(b"\n") if image.endswith(b"\n") else image)
        if refusal is not None:
            return "refused", refusal[0]
        return "unreadable", str(error)


def _verdict_shape(policy, raw):
    """The decision with the one piece Python spells that the ports do not: the verdict's own dict."""
    decision = policy.decide(raw)
    verdict = decision.verdict
    assert verdict.get("cause") != "crash", verdict
    return _decision_json(decision)


def image_case(rng, domain_name, domain, number):
    builder = Builder(rng, domain)
    document = builder.document()
    image = canon2.dumps(document)
    entry = {"id": number, "domain": domain_name, "image": image.hex(), "walks": []}
    kind, detail = _build(image, domain)[0], _build(image, domain)[1]
    if kind == "ok":
        policy = detail
        entry["build"] = {"result": "accepted", "stateful": policy.stateful}
        readings = [builder.reading(document) for _ in range(rng.randint(3, 8))]
        entry["readings"] = []
        for reading in readings:
            raw = canon2.dumps(reading)
            row = {"raw": raw.hex(), "reading": reading, "decision": _verdict_shape(policy, raw),
                   "kind_of": kernel_decision.kind_of(policy, reading), "reading_bytes": policy.reading_bytes(reading).hex()}
            entry["readings"].append(row)
        for odd in rng.sample(ODD_READINGS, 2):
            entry["readings"].append({"raw": odd.hex(), "reading": None, "decision": _verdict_shape(policy, odd)})
    else:
        entry["build"] = {"result": kind, "detail": detail}
    doc = canon2.loads(image)
    entry["outside_domain"] = _outside(doc, domain)
    entry["reading_outside"] = []
    for _ in range(3):
        reading = builder.reading(document)
        entry["reading_outside"].append({"reading": reading, "result": kernel_domain.reading_outside_domain(doc["fields"], reading, domain)})
    return entry, doc


def _outside(doc, domain):
    """The sentence of `outside_domain`, None, or {"crash"} where the reference raises (a list as a constant)."""
    try:
        return kernel_domain.outside_domain(doc, domain)
    except Exception as error:  # noqa: BLE001 - the reference raises where a port refuses (DIVERGENCES.md)
        return {"crash": type(error).__name__}


def _walk(docs, domain, boundary):
    try:
        names, constant, groups = kernel_domain.domain_classes(docs, domain, boundary_ints=boundary)
    except DomainError as error:
        return {"error": str(error)}
    except Exception as error:  # noqa: BLE001 - the reference raises where a port refuses (DIVERGENCES.md)
        return {"crash": type(error).__name__}
    # whether the first combinations of classes, in order, are ones the producer of readings never gives
    combinations = itertools.islice(itertools.product(*groups), UNPRODUCED_SAMPLE)
    flags = [kernel_domain.unproduced(names, combination, domain) for combination in combinations]
    return {"names": names, "constant": constant, "groups": groups, "unproduced": flags}


def distribution_rows(named):
    """The policy.core cases of the distribution corpus that name a value outside a reading domain (case 323): the domain
    the PEP's kind builds the policy under, what `kinds.check_policy_core` answers, and the cases whose expected cause
    comes from the kind's own adapter check instead (a gateway reading a field its reading does not have)."""
    import hashlib
    from prismpath.agent import manifest_home
    from prismpath.distribution import kinds
    from prismpath.reading.fields import agent_domain
    corpus = json.loads(DISTRIBUTION.read_text(encoding="utf-8"))
    rows, adapter_checked = {}, []
    for case in corpus["cases"]:
        if case.get("case") != 323:
            continue
        body, kind = bytes.fromhex(case["body"]), case["pep"]["kind"]
        domain = agent_domain(manifest_home.implied_information_points(body)) if kind == "agent" else kinds.reading_domain(kind)
        named[domain.name] = domain

        class Envelope:
            policy_sha256 = hashlib.sha256(body).hexdigest()

        class Pep:
            install = None

        Pep.kind = kind
        cause = kinds.check_policy_core(Envelope, body, Pep)
        rows[case["name"]] = {"domain": domain.name, "cause": cause}
        if cause != case["expect"]["cause"]:
            adapter_checked.append(case["name"])
    return rows, sorted(adapter_checked)


def definition_rows(domain):
    """`field_values` of every definition the field definition vectors hold, and of some of its own."""
    corpus = json.loads(FIELD_DEFINITIONS.read_text(encoding="utf-8"))
    texts = {row["definition"] for row in corpus["conversion"]}
    for policy in corpus["policies"]:
        for line in policy["flow"].split("\n"):
            if line.startswith("field.") and ":" in line:
                texts.add(line.split(":", 1)[1].strip())
    texts |= {"", "int", "int min=0", "int min=0 max=63", "int min=0 max=64", "int min=+3 max=5_0", "int min=1__0 max=20",
              "int min=5 max=3", "int min=-2 max=2 absent=allowed", "bool absent=allowed", "bool", "category", "category absent=allowed",
              "str", "fixed scale=10 rounding=floor", "int  min=1\tmax=4", "int min=0 max=2 max=4", "list"}
    rows = []
    for text in sorted(texts):
        for name in ("color", "free"):
            try:
                values = kernel_domain.field_values(name, text, domain)
                rows.append({"field": name, "definition": text, "values": values})
            except DomainError as error:
                rows.append({"field": name, "definition": text, "error": str(error)})
    return rows


def build():
    rng = random.Random(SEED)
    named = domains()
    cases, docs_by_domain = [], {name: [] for name in named}
    order = ["agent"] * 5 + ["gateway"] * 2 + ["plain"] * 3
    for number in range(IMAGE_COUNT):
        name = order[number % len(order)]
        entry, doc = image_case(rng, name, named[name], number)
        cases.append(entry)
        docs_by_domain[name].append((number, doc))
    walks = []
    for name, held in docs_by_domain.items():
        for number, doc in held:
            for boundary in (False, True):
                walks.append({"images": [number], "domain": name, "boundary_ints": boundary, "result": _walk([doc], named[name], boundary)})
        for first, second in zip(held[::2], held[1::2]):
            same = first[1]["fields"] == second[1]["fields"]
            if same:
                walks.append({"images": [first[0], second[0]], "domain": name, "boundary_ints": False,
                              "result": _walk([first[1], second[1]], named[name], False)})
    # two images over the same fields, so the walks of two documents are not left to chance
    for name in ("agent", "plain"):
        base = {"format": "prismpath.core/1", "fields": {"tool": "category", "flag": "bool", "count": "int min=0 max=9"},
                "rules": [{"target": "allow", "when": ["cmp", "tool", "==", ["str", "read_file"]]}]}
        other = dict(base, rules=[{"target": "refuse_104", "when": ["and", ["truthy", "flag"], ["cmp", "count", ">=", ["num", 4]]]}])
        if name == "plain":
            base["fields"]["tool"] = other["fields"]["tool"] = "category"
        for pair in ([base, other], [other, base]):
            image_numbers = []
            for doc in pair:
                number = len(cases)
                image = canon2.dumps(doc)
                kind, _detail = _build(image, named[name])
                cases.append({"id": number, "domain": name, "image": image.hex(), "walks": [],
                              "build": {"result": "accepted" if kind == "ok" else kind}, "readings": [],
                              "outside_domain": _outside(doc, named[name]), "reading_outside": []})
                image_numbers.append(number)
            walks.append({"images": image_numbers, "domain": name, "boundary_ints": False, "result": _walk(pair, named[name], False)})
    for case in cases:
        case.pop("walks")
    distribution, adapter_checked = distribution_rows(named)
    return {
        "note": "Cross-language vectors for the core image library, generated by prismpath/portable/gen_core_image_fixtures.py by "
                "running the Python reference. Every port that loads an image under a reading domain replays them.",
        "domains": {name: domain_json(domain) for name, domain in sorted(named.items())},
        "kinds": kind_domains(),
        "distribution": distribution,
        "adapter_checked": adapter_checked,
        "definitions": definition_rows(PLAIN_DOMAIN),
        "images": cases,
        "walks": walks,
    }


def render():
    return json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    doc = json.loads(OUT.read_text(encoding="utf-8"))
    accepted = sum(1 for case in doc["images"] if case["build"]["result"] == "accepted")
    print(f"wrote {OUT.relative_to(REPO)}: {len(doc['images'])} images ({accepted} accepted), {len(doc['walks'])} walks, "
          f"{len(doc['definitions'])} definitions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
