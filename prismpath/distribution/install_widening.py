# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""IS12: whether an install set allows more than the one it follows (spec-policy-distribution.md, section 21.4).
"""
from __future__ import annotations

from typing import Any, Mapping, Optional, Tuple

from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution import kinds
from prismpath.distribution.adapters import NOT_LARGER
from prismpath.distribution.install_record import CEILING, FLOOR, UNSIGNED, HeldSet

from prismpath.distribution.reconcile import reconcile_longer


def _rates(envelopes: Mapping[str, Any]) -> Tuple[Any, Any]:
    first = next(iter(envelopes.values()), None) if envelopes else None
    meta = first.meta if first is not None else {}
    return meta.get("rate"), meta.get("answer_rate")


def looser(old: Any, new: Any) -> bool:
    """AF8, IS12: a rate is looser when it is removed, or allows more in a window or has a shorter window. Two rates
    that differ both ways are looser, since a burst of the new one passes what the old one held."""
    if old is None:
        return False
    if new is None:
        return True
    return new["allows"] > old["allows"] or new["window"] < old["window"]


def resends(lost: Optional[HeldSet], bodies: Mapping[str, bytes]) -> bool:
    """IS10, IS12: `bodies` are byte for byte the bodies of `lost`, the set the install record names and no copy reads,
    as the body hashes the record keeps for it show. With no set named nothing is a resend."""
    if lost is None or lost.empty:
        return False
    return {name: canon.sha256_hex(body) for name, body in bodies.items()} == \
        {name: one[2] for name, one in lost.statements.items()}


def set_larger(kind: str, install_kind: str, held: Optional[HeldSet], bodies: Mapping[str, bytes],
               envelopes: Optional[Mapping[str, Any]] = None, *, change: bool = False, lost: bool = False,
               lost_set: Optional[HeldSet] = None) -> Optional[bool]:
    """IS12: whether the set `bodies` allows or escalates more than `held`, the set it follows or None, or None when
    the PEP cannot tell. A first action floor and a first fallback policy widen, the empty one does not; a first
    ceiling does not, the empty ceiling does, and a ceiling that allows more does. A list that holds a hash the one
    before did not is larger, and every PEP compares two lists. On a kind that can decide the sets are compared by
    section 9.4, and on `host` and `mesh` a table that is not byte for byte the held one is larger. A `cfs` PEP
    cannot tell for a table, and takes the signer's word (H13). With `change`, an install change statement from the
    held set's policy hash stands for the tables of a floor or a fallback policy on `host` and `mesh` (IS15): their
    bytes are not compared, and everything else is, the rates and a floor's `layout` and `command` included.

    With `lost` the PEP held a ceiling whose set it no longer reads, `lost_set` the set its install record names or
    None when only the mark of IS10 says so. Every ceiling but a byte for byte resend of that set is then larger,
    the empty one too, since the PEP cannot tell what the lost one allowed (IS10, IS12)."""
    from prismpath.distribution import widening
    empty = set(bodies) == {kinds.NONE}
    if lost and install_kind == CEILING:
        return not resends(lost_set, bodies)
    before = None if held is None or held.empty else dict(held.bodies)
    if install_kind == CEILING:
        if empty:
            return before is not None
        if before is None:
            return False
        if kinds.POLICY_LIST in bodies:
            if kinds.POLICY_LIST not in before:
                return True
            old = set(kinds.read_ceiling_list(before[kinds.POLICY_LIST])["bodies"])
            return not set(kinds.read_ceiling_list(bodies[kinds.POLICY_LIST])["bodies"]) <= old
    elif empty:
        return False
    elif before is None:
        return True
    if install_kind == FLOOR and envelopes is not None:
        (rate, answers), (new_rate, new_answers) = _rates(held.envelopes), _rates(envelopes)
        if looser(rate, new_rate) or looser(answers, new_answers) or reconcile_longer(held.envelopes, envelopes):
            return True                                # IS12: a looser `rate` or a removed one widens
    if kinds.TARGETS[kind].decides:
        return widening.compare_release(before, dict(bodies)) != NOT_LARGER
    if kinds.registered(kind).change_statements:
        if change and install_kind in kinds.CHANGES_SETS and envelopes is not None and held is not None:
            # IS15: the change statement stands for the tables, and only when the set holds the same artifacts and a
            # floor reads its table with the same layout and command register as the one before (AF9, AF10)
            return set(before) != set(bodies) or _reading(held.envelopes) != _reading(envelopes)
        return {name: bytes(body) for name, body in before.items()} != {name: bytes(body) for name, body in bodies.items()}
    return None


def _reading(envelopes: Mapping[str, Any]) -> Tuple[Any, Any]:
    """AF9, AF10: the `layout` and the `command` register a table floor is read with."""
    first = next(iter(envelopes.values()), None) if envelopes else None
    meta = first.meta if first is not None else {}
    return meta.get("layout"), meta.get("command")


def widens_ok(kind: str, install_kind: str, held: Optional[HeldSet], bodies: Mapping[str, bytes], *, widens: bool,
              replaces: str, envelopes: Optional[Mapping[str, Any]] = None,
              change: Optional[bytes] = None, lost: bool = False,
              lost_set: Optional[HeldSet] = None) -> Tuple[Optional[str], bool]:
    """IS12: (cause, stands out) of a set whose signer said `widens` and `replaces`. A set the PEP computes as larger
    whose `widens` is false is `dist:widening-unsigned`. A PEP that cannot decide also takes `widens` false only when
    `replaces` is the policy hash of the set it holds, the empty string when it holds none. A set stands out, with
    event `install-widened`, when its `widens` is true or the PEP computes it as larger. A kind the empty set withdrew
    holds none, so the set after it names the empty string (IS6). `change` is the body of the install change statement
    staged before the set, or None. On `host` and `mesh` it stands for a floor's or a fallback policy's tables when
    its `from` is the held set's policy hash, its `set` is `install_kind`, and the set says it does not widen and
    replaces that hash (IS15), so the set is applied with event `install-applied`.

    A ceiling sent while the held one is lost (`lost`, `lost_set` as `set_larger` takes them) is larger unless it is
    a byte for byte resend, and on every kind it is taken with `widens` false only when it is that resend and its
    `replaces` is the policy hash the install record names for the lost set. With no set named no `replaces` passes,
    so such a ceiling stands out and needs `widens` true."""
    if lost and install_kind == CEILING:
        if widens:
            return None, True
        if set_larger(kind, install_kind, None, bodies, lost=True, lost_set=lost_set) \
                or lost_set is None or replaces != lost_set.policy_sha256:
            return UNSIGNED, True
        return None, False
    held_policy = held.policy_sha256 if held is not None and not held.empty else ""
    carried = (change is not None and not widens and held_policy != "" and replaces == held_policy
               and changes_set(change, install_kind, held_policy))
    larger = set_larger(kind, install_kind, held, bodies, envelopes, change=carried)
    if widens:
        return None, True
    if larger:
        return UNSIGNED, True
    if not kinds.TARGETS[kind].decides:
        if replaces != held_policy:
            return UNSIGNED, True
    return None, False


def changes_set(change: Optional[bytes], install_kind: str, held_policy: Optional[str]) -> bool:
    """IS15: an install change statement stands for a set of `install_kind` on a PEP whose held set of that kind has
    the policy hash `held_policy`. A PEP that holds no set of the kind has none, so none stands for a first set."""
    if change is None or not held_policy or held_policy == env.ZERO_HASH:
        return False
    doc = kinds.read_install_change(change)
    return doc["set"] == install_kind and doc["from"] == held_policy
