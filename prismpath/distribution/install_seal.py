# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The sealing tool of the install statements: the sets, the change statement and the trust statement an install
signer seals.
"""
from __future__ import annotations

from typing import Any, Iterable, List, Mapping, Optional, Sequence, Tuple

from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution import kinds
from prismpath.distribution.kinds import Refused
from prismpath.distribution import reconcile as reconcile_rule
from prismpath.distribution.install_record import (CHANGE, FLOOR, ROTATION_INVALID, TRUST, UNKNOWN_KEY, Record,
                                                  trust_widens)

def seal_set(install_kind: str, bodies: Mapping[str, bytes], *, stream: str, seq: int, target: str, signers,
             policy_sha256: Optional[str] = None, replaces: str = "", widens: bool = False,
             metas: Optional[Mapping[str, Mapping[str, Any]]] = None, not_before: int = 0,
             rate: Optional[Mapping[str, int]] = None, answer_rate: Optional[Mapping[str, int]] = None,
             layout: Optional[bytes] = None, purpose: Optional[Mapping[str, str]] = None,
             reconcile: Optional[int] = None, check: bool = True) -> List[Tuple[bytes, bytes]]:
    """The (sealed, body) pairs of one install set of `install_kind` for a PEP of kind `target`, signed by every key in
    `signers`. `bodies` maps each artifact `as` to its body, `{"none": b""}` for the empty set. `metas` gives the
    `meta` members of each artifact beyond `as`. The policy hash is the set's `policy.core` or the table's, the list's
    hash for a policy list, and 64 zeros for the empty set, unless given. An action floor carries `rate`,
    `answer_rate`, `purpose`, and `reconcile` on every statement, and a table floor names `layout` by its hash. With
    `check` the tool refuses an action floor that is not narrow, whose rule carries no signed purpose, or that can
    escalate with no `answer_rate`."""
    from prismpath.distribution import floor
    names = sorted(bodies)
    floor_meta = reconcile_rule.build_floor_meta(
        install_kind, FLOOR, rate=rate, answer_rate=answer_rate, purpose=purpose, layout=layout, reconcile=reconcile)
    if install_kind == FLOOR and check and names != [kinds.NONE]:
        for name in names:
            meta = {**floor_meta, **dict((metas or {}).get(name, {}))}
            if floor.needs_answer_rate(target, name, bodies[name], meta) and "answer_rate" not in meta:
                raise Refused(kinds.BAD_FORMAT, "an action floor that can escalate carries answer_rate")
            cause = floor.narrow(target, name, bodies[name], meta, layout)
            if cause is not None:
                raise Refused(cause, f"the action floor {name} is not narrow")
            purpose_cause = floor.purpose_problem(target, name, bodies[name], meta)
            if purpose_cause is not None:
                raise Refused(purpose_cause, f"every action floor rule in {name} requires a signed purpose")
    release = env.install_release_id([(name, canon.sha256_hex(bodies[name])) for name in names])
    if policy_sha256 is None:
        if names == [kinds.NONE]:
            policy_sha256 = env.ZERO_HASH
        else:
            primary = next((name for name in ("policy.core", "policy.ppt", kinds.POLICY_LIST) if name in bodies), None)
            if primary is None and "cfs.table" in bodies:
                from integrations.cfs.ground import table
                policy_sha256 = canon.sha256_hex(table.core_of(bodies["cfs.table"]))
            else:
                policy_sha256 = canon.sha256_hex(bodies[primary or names[0]])
    out = []
    for name in names:
        meta = {"as": name, **floor_meta, **dict((metas or {}).get(name, {}))}
        envelope_bytes = env.build(install_kind, bodies[name], stream=stream, seq=seq, targets=[target],
                                   not_before=not_before, expires=0, policy_sha256=policy_sha256, release=release,
                                   replaces=replaces, widens=widens, meta=meta)
        out.append((env.seal(envelope_bytes, signers), bytes(bodies[name])))
    return out


def change_body(install_kind: str, source: str) -> bytes:
    """IS14: the canon/2 body of an install change statement for a set of `install_kind` that replaces the set whose
    policy hash is `source`, resting on the table comparator."""
    body = canon.canon2_bytes({"basis": kinds.CHANGE_BASIS, canon.ENCODING_KEY: canon.CANON2,
                               "format": kinds.INSTALL_CHANGE_FORMAT, "from": source, "set": install_kind})
    kinds.read_install_change(body)
    return body


def seal_change(set_sealed: bytes, signers) -> Tuple[bytes, bytes]:
    """IS14: the (sealed, body) of the install change statement for the set one of whose statements is `set_sealed`.
    It shares the set's stream, target, `seq`, policy hash, release id, `replaces` and `widens`, which is false, and is
    signed by the install keys in `signers`. `Refused` for a set it can never stand for: a ceiling, the empty set, a
    first set, a set that says it widens, or a target other than `host` and `mesh`."""
    first = env.read(env.unseal(set_sealed)[0])
    if (first.artifact not in kinds.CHANGES_SETS or first.widens or not first.replaces
            or first.policy_sha256 == env.ZERO_HASH or len(first.targets) != 1 or not kinds.registered(first.targets[0]).change_statements):
        raise Refused(kinds.BAD_FORMAT, "an install change statement is for a host or mesh floor or fallback policy "
                                        "that replaces one and does not widen (IS14)")
    body = change_body(first.artifact, first.replaces)
    envelope_bytes = env.build(CHANGE, body, stream=first.stream, seq=first.seq, targets=list(first.targets),
                               not_before=first.not_before, expires=0, policy_sha256=first.policy_sha256,
                               release=first.release, replaces=first.replaces, widens=False)
    return env.seal(envelope_bytes, signers), body


def trust_body(keys: Sequence[bytes], *, threshold: int, operators: Sequence[bytes] = ()) -> bytes:
    """IS11: the canon/2 body of an install trust statement."""
    body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.INSTALL_TRUST_FORMAT,
                               "keys": sorted(bytes(one).hex() for one in keys),
                               "operators": sorted(bytes(one).hex() for one in operators), "threshold": threshold})
    kinds.read_install_trust(body)
    return body


def seal_trust(record: Record, body: bytes, *, stream: str, seq: int, targets: Sequence[str], signers,
               not_before: int = 0, retired: Iterable[str] = (), widens: Optional[bool] = None) -> bytes:
    """IS11, K4: the sealed `install.trust`, written only when it can be accepted. It is signed under the install key
    set as it is now at the threshold as it is now and by every key it adds, a sealed envelope holds four
    signatures (S2), and no key it adds was ever retired in any role: `retired` is every id the engineer's tool keeps,
    which outlasts what a PEP remembers. `Refused` otherwise."""
    from prismpath.onion import keys
    keys.require()
    doc = kinds.read_install_trust(body)
    added = {env.key_id(bytes.fromhex(one)) for one in doc["keys"] + doc["operators"]} - set(record.keys) - set(record.operators)
    if added & (set(retired) | set(record.retired)):
        raise Refused(ROTATION_INVALID, "the statement adds a key that was retired (K4)")
    signer_ids = {env.key_id(keys.public_raw_of(key)) for key in signers}
    current = signer_ids & set(record.keys)
    if len(current) < record.threshold or not added <= signer_ids:
        need = record.threshold + len(added)
        raise Refused(UNKNOWN_KEY if len(current) < record.threshold else ROTATION_INVALID,
                      f"the statement needs {need} signatures: the threshold of current keys and every key it adds")
    if record.threshold + len(added) > env.MAX_ENTRIES:
        raise Refused("dist:too-large", f"the statement needs {record.threshold + len(added)} signatures and a sealed "
                                        f"envelope holds {env.MAX_ENTRIES} (S2); drop a key or lower the threshold first")
    if widens is None:
        widens = trust_widens(record, body)
    envelope_bytes = env.build(TRUST, body, stream=stream, seq=seq, targets=targets, not_before=not_before, expires=0,
                               policy_sha256=env.ZERO_HASH, release=env.ZERO_HASH, widens=widens)
    return env.seal(envelope_bytes, signers)
