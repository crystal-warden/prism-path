# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The checks `prismpath policy compile --target cfs` runs on a compiled image, before anything records it.

The core accepts any image that is well formed. The cFS app needs more, and until now a table built from an image it
cannot hold was refused when it was built (`gen_image.build`) or by the app when it was loaded (`image:truncated-header`,
or a layout hash that no reading matches). Each check here is the table generator's own, run on the image the compiler
just made, so the author learns it with the line it is about.

  fields      each declared field is a field of the app's reading layout (`fsw/inc/prismpath_app_layout.h`), as the
              kind it is there (a bool, or an int with the layout's min and max), and every field of the layout is
              declared, since the table's layout hash covers them all
  rules       every rule acts as allow, refuse or escalate, as the app's rule table holds only those, and there are
              no more than the table's `RULES_MAX`
  the table   the image builds a table (`gen_image.build`): the compiled image, the core image and its flow are
              inside the table's bounds, and the policy interns no string, since the cFS reading has bool and int
              fields only

A finding is (field or rule index, message), and the compiler turns a field into its declaration line and a rule into
its rule line. The cfs kind registers these checks with the kind registry (integrations/cfs/dist_kind.py).
"""
from __future__ import annotations

from typing import List, Tuple, Union

from integrations.cfs.ground import table
from integrations.cfs.prismpath_app.policy import gen_image

Where = Union[None, str, int]       # a field name, a rule index, or the whole policy
LAYOUT_KIND = {"INT": "int", "BOOL": "bool", "MONITOR": "bool"}


def layout() -> dict:
    """The app's reading layout: each field to (kind, min, max)."""
    return {name: (LAYOUT_KIND[kind], lo, hi) for _reg, name, kind, _off, _width, lo, hi, _role in gen_image.layout_rows()}


def _declared(text: str):
    """(kind, min, max) a field definition gives, or None when it is neither a bool nor an int with its bounds."""
    words = text.split()
    if words[:1] == ["bool"]:
        return "bool", 0, 1
    if words[:1] == ["int"]:
        try:
            options = dict(word.split("=", 1) for word in words[1:])
            return "int", int(options["min"]), int(options["max"])
        except (KeyError, ValueError):
            return None
    return None


def check(image: bytes) -> List[Tuple[Where, str]]:
    """What stops the cFS app from running this image as its table's policy, in source order. Empty when nothing does."""
    from prismpath.agent import policy as agent_policy
    from prismpath.kernel import canon2

    doc = canon2.loads(image)
    declared = doc["fields"]
    held = layout()
    found: List[Tuple[Where, str]] = []
    for name, text in declared.items():
        have = _declared(text)
        if name not in held:
            found.append((name, f"the cFS app's reading layout has no field {name}, so a table built from this policy "
                                f"is refused for its layout hash"))
        elif have is None:
            found.append((name, f"the cFS app reads only bool and int fields, not {text.split()[0] if text.split() else 'nothing'}"))
        elif have != held[name]:
            kind, lo, hi = held[name]
            want = "bool" if kind == "bool" else f"int min={lo} max={hi}"
            found.append((name, f"the cFS app's layout gives {name} as `{want}`, not `{text}`"))
    for name in held:
        if name not in declared:
            found.append((None, f"the policy declares no {name} field, which the cFS app's reading layout holds"))
    for index, rule in enumerate(doc["rules"]):
        if agent_policy.target_decision(rule["target"]) is None:
            found.append((index, f"the cFS app acts on allow, refuse and escalate only, not the route {rule['target']}"))
        elif index >= table.RULES_MAX:
            found.append((index, f"the table holds {table.RULES_MAX} rules and this is rule {index + 1}"))
    if found:
        return found                   # the table below is built from fields the layout holds
    try:
        gen_image.build(image)
    except (ValueError, KeyError) as error:
        return [(None, f"no table can be built from this policy, because {error}")]
    return found


def compile_checks(image: bytes, values, information_points=()) -> list:
    """`prismpath policy compile --target cfs`: the image's own checks. A category's list cannot arise, since the app
    reads no category, and the app reads no information point."""
    if information_points:
        return [(None, "the cFS app reads no information point, so `policy.points` does not apply to it")]
    return check(image)
