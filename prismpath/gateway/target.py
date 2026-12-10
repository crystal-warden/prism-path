# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The checks `prismpath policy compile --target gateway` runs on a compiled image, before anything records it.

The core accepts any image that is well formed. The gateway needs more, and until now it found out late: a policy whose
fields are not the gateway reading's is refused when the home is made (`gateway init`, `Gateway.__init__`), and a rule
that names a value the reading never gives decides nothing. Each check here is the gateway's own (prismpath/reading/
http_request.py), run on the image the compiler just made, so the author learns it with the line it is about.

  fields          the seven fields of the reading, with `workload` and `agent` when the policy reads them, and no
                  other
  kinds           each field is declared as the kind the reading gives it, and `http_reading_version` holds the
                  version the reading carries
  outside domain  every rule is asked `outside_domain` on its own, under the classes the reading gives, so each
                  value is named on its rule's line
  listed values   a category whose `a|b|c` list is not the reading's classes
  loading         the image loads under the policy the gateway decides with (`onion.home.policy_of`)

`path_class`, `workload` and `agent` take the classes of the owner's route table, identity map and agent enrollment,
so no list is held for them.
A finding is (field or rule index, message), and the compiler turns a field into its declaration line and a rule into
its rule line. The gateway kind registers these checks with the kind registry (prismpath/gateway/dist_kind.py).
"""
from __future__ import annotations

from typing import List, Tuple, Union

from prismpath.reading import http_request

Where = Union[None, str, int]       # a field name, a rule index, or the whole policy

CLASSES = {"method_class": http_request.METHOD_CLASSES, "body_class": http_request.BODY_CLASSES,
           "content_class": http_request.CONTENT_CLASSES, "query": http_request.QUERY_CLASSES, "grant": http_request.GRANT_STATES}
KINDS = {name: "category" for name in http_request.ALL_FIELDS}
KINDS["http_reading_version"] = "int"


def domain():
    """The reading domain of a gateway: the classes of each category the reading gives, and none for `path_class`,
    `workload` and `agent`, whose classes are the owner's."""
    from prismpath.kernel.domain import ReadingDomain
    return ReadingDomain(name="gateway", categories=dict(CLASSES))


def check(image: bytes) -> List[Tuple[Where, str]]:
    """What stops a gateway from running this image as its policy, in source order. Empty when nothing does."""
    from prismpath.kernel import canon2
    from prismpath.kernel import decision as kernel_decision
    from prismpath.kernel import domain as kdomain

    doc = canon2.loads(image)
    declared = doc["fields"]
    found: List[Tuple[Where, str]] = []
    for name, text in declared.items():
        if name not in KINDS:
            found.append((name, f"the gateway's reading has no field {name}, so every request would be refused as a "
                                f"contract violation (route:contract-violation)"))
        elif text.split()[:1] != [KINDS[name]]:
            found.append((name, f"the gateway's reading gives {name} as a {KINDS[name]}, not a "
                                f"{(text.split() or ['nothing'])[0]}"))
    for name in http_request.FIELDS:
        if name not in declared:
            found.append((None, f"the policy declares no {name} field, which every gateway policy reads"))
    version = declared.get("http_reading_version")
    if version is not None and version.split()[:1] == ["int"]:
        try:
            options = dict(word.split("=", 1) for word in version.split()[1:])
            low, high = int(options["min"]), int(options["max"])
        except (KeyError, ValueError):
            low = high = None
        if low is None or not low <= http_request.READING_VERSION <= high:
            found.append(("http_reading_version", f"the gateway's reading carries http_reading_version "
                                                  f"{http_request.READING_VERSION}, which this definition does not hold"))
    rule_domain = domain()
    for index, rule in enumerate(doc["rules"]):
        outside = kdomain.outside_domain({"fields": declared, "rules": [rule]}, rule_domain)
        if outside is not None:
            found.append((index, f"{outside} (policy:out-of-domain)"))
    for index, rule in enumerate(doc["rules"]):
        if kernel_decision.target_decision(rule["target"]) is None:
            found.append((index, f"the gateway acts on allow, refuse and escalate only, not the route {rule['target']}"))
    if found:
        return found                   # the load below needs a policy that reads the gateway's fields
    from prismpath.onion import home as onion_home
    try:
        loaded = onion_home.policy_of("gateway", image)
    except (ValueError, onion_home.AgentError) as error:
        return [(None, f"the gateway cannot load this policy ({error})")]
    if not http_request.fields_ok(loaded.fields):
        return [(None, f"the policy's fields {loaded.fields} are not the gateway reading's {sorted(http_request.FIELDS)}, "
                       f"with or without {' and '.join(http_request.OPTIONAL)}")]
    return found


def check_listed(values) -> List[Tuple[Where, str]]:
    """A category whose source lists values other than the classes the reading gives, named on its declaration. The
    list never reaches the image, so this runs on the source (`Compiled.values`)."""
    found: List[Tuple[Where, str]] = []
    for name, listed in values.items():
        known = CLASSES.get(name)
        if known is not None and tuple(listed) != known:
            found.append((name, f"{name} lists {'|'.join(listed)}, but the gateway's reading gives {'|'.join(known)}"))
    return found


def compile_checks(image: bytes, values) -> list:
    """`prismpath policy compile --target gateway`: the listed values of the source, then the image's own checks."""
    return check_listed(values) + check(image)
