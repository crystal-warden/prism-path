# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The grant section of the gateway corpus: the grant header of a request read by a verifier, to a state and a record."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import List
from prismpath.distribution import envelope as env
from prismpath.distribution.trust import TrustStore
from prismpath.gateway import grants
from prismpath.kernel import canon2
from prismpath.portable.gateway_corpus_common import b64url, DIST, NOW, policy_image, sha, START


def _grant_cases_part1(context):
    """Part 1 of `grant_cases`: what it builds goes on the shared context."""
    authority = DIST.test_key("A")
    stranger = DIST.test_key("U")
    other = DIST.test_key("B")
    pub = DIST.public_raw(authority)
    policy = sha(policy_image())
    cases: List[dict] = []

    def body_of(paths=("admin",), methods=("read",)) -> bytes:
        return grants.grant_body(paths, methods)

    def sealed_grant(*, body=None, key=authority, stream="gateway", seq=1, not_before=START, expires=START + 7200,
                     policy_sha=policy, targets=("gateway",), artifact="grant", signers=None) -> bytes:
        body = body_of() if body is None else body
        raw = env.build(artifact, body, stream=stream, seq=seq, policy_sha256=policy_sha,
                        release=env.release_id([(artifact, sha(body))]), targets=targets, not_before=not_before,
                        expires=expires)
        return env.seal(raw, signers or [key])

    def header(sealed: bytes, body: bytes) -> str:
        return b64url(sealed) + "." + b64url(body)

    def local(name, values, path="admin", method="read", *, now=NOW, revoked=None, policy_sha=policy):
        """A home that holds its own authority key. `revoked` is the text of grants.revoked, or None for no file."""
        with tempfile.TemporaryDirectory() as directory:
            revoked_path = Path(directory) / "grants.revoked"
            if revoked is not None:
                revoked_path.write_bytes(revoked.encode("utf-8"))
            log = Path(directory) / "audit.log"
            verifier = grants.Verifier(pub, policy_sha, revoked_path, clock=lambda: now, legacy_log=log)
            state, record = verifier.read(list(values), path, method)
            events = len(log.read_text().splitlines()) if log.exists() else 0
        cases.append({"name": name, "mode": "local", "authority": pub.hex(), "policy_sha256": policy_sha, "now": now,
                      "revoked": revoked, "values": list(values), "path_class": path, "method_class": method,
                      "expect": {"state": state, "record": record, "legacy_events": events}})

    def following(name, values, path="admin", method="read", *, now=NOW, trust=None, stream="gateway/demo"):
        store = trust if trust is not None else TrustStore.with_keys([pub])
        verifier = grants.Verifier(None, policy, clock=lambda: now, trust=store, stream=stream)
        state, record = verifier.read(list(values), path, method)
        cases.append({"name": name, "mode": "following", "trust": store.document() if store.readable else None,
                      "stream": stream, "policy_sha256": policy, "now": now, "values": list(values),
                      "path_class": path, "method_class": method, "expect": {"state": state, "record": record}})

    body = body_of(("admin", "orders"), ("read", "write"))
    good = sealed_grant(body=body)
    good_header = header(good, body)
    local("none", [])
    local("valid", [good_header])
    local("valid the second before it expires", [good_header], now=START + 7199)
    local("expired at its expiry", [good_header], now=START + 7200)
    local("expired long after", [good_header], now=START + 99999)
    local("expired for another class is invalid", [good_header], path="other", now=START + 8000)
    local("in force within the skew but before not_before is invalid", [header(sealed_grant(body=body, not_before=NOW + 100,
          expires=NOW + 9000), body)])
    local("too early by more than the skew", [header(sealed_grant(body=body, not_before=NOW + 1000, expires=NOW + 9000), body)])
    local("covers the other path class", [good_header], path="orders", method="write")
    local("another path class", [good_header], path="other")
    local("another method class", [good_header], method="delete")
    local("another policy", [good_header], policy_sha="ab" * 32)
    local("two headers", [good_header, good_header])
    local("an empty value", [""])
    local("a value too long", ["a" * 5000])
    local("no dot", [b64url(good)])
    local("an empty second part", [b64url(good) + "."])
    local("not base64url", ["!!!." + b64url(body)])
    local("padding is not canonical", [good_header + "="])
    local("spaces around the value", ["  " + good_header + "  "])
    local("a newline inside is not canonical", [good_header[:20] + "\n" + good_header[20:]])
    local("signed by a key the store does not hold", [header(sealed_grant(body=body, key=stranger), body)])
    local("signed by another key of the same role the store does not hold", [header(sealed_grant(body=body, key=other), body)])
    local("a body that is not the one signed", [header(good, body_of(("admin",), ("read",)))])
    local("a body that is not a grant body", [header(sealed_grant(body=b"{}"), b"{}")])
    local("a lifetime past the limit", [header(sealed_grant(body=body, expires=START + grants.MAX_LIFETIME + 1), body)])
    local("the longest lifetime", [header(sealed_grant(body=body, expires=START + grants.MAX_LIFETIME), body)], now=START + 5)
    local("a seq other than 1", [header(sealed_grant(body=body, seq=2), body)])
    local("for another target", [header(sealed_grant(body=body, targets=("host",)), body)])
    local("for another stream", [header(sealed_grant(body=body, stream="gateway/demo"), body)])
    local("another artifact", [header(sealed_grant(body=body, artifact="policy.core"), body)])
    local("a bad container", [b64url(b"PPDE" + b"\x00" * 40) + "." + b64url(body)])
    local("signed by two keys one of which counts", [header(sealed_grant(body=body, signers=[authority, other]), body)])
    envelope_id = env.envelope_id(env.unseal(good)[0])
    local("revoked by envelope id", [good_header], revoked=envelope_id + "\n")
    local("revoked among others", [good_header], revoked="0" * 64 + "\n" + envelope_id + "\n" + "1" * 32 + "\n")
    local("an empty revocation list", [good_header], revoked="")
    local("a revocation list that does not read", [good_header], revoked="not an id\n")
    context.authority = authority
    context.body = body
    context.body_of = body_of
    context.cases = cases
    context.envelope_id = envelope_id
    context.following = following
    context.good = good
    context.good_header = good_header
    context.header = header
    context.local = local
    context.other = other
    context.policy = policy
    context.pub = pub
    context.sealed_grant = sealed_grant
    context.stranger = stranger


def grant_cases() -> dict:
    context = SimpleNamespace()
    _grant_cases_part1(context)
    authority, body, cases, envelope_id, following, good_header, header, local, other, policy, pub, sealed_grant = context.authority, context.body, context.cases, context.envelope_id, context.following, context.good_header, context.header, context.local, context.other, context.policy, context.pub, context.sealed_grant
    local("a revocation list with a short id", [good_header], revoked="abc\n")
    local("a revocation list that is not ASCII", [good_header], revoked="é\n")
    local("a revoked grant that is expired reads invalid", [good_header], now=START + 8000, revoked=envelope_id + "\n")
    # the older form, prismpath.grant/1 (L3)
    key_id = sha(pub)

    def older(*, policy_sha=policy, paths=("admin",), methods=("read",), not_before=START, expires=START + 7200,
              signer=authority, grant_id="1" * 32, key=key_id, extra=None, spelled=None) -> str:
        doc = {"expires": expires, "format": grants.FORMAT, "grant_id": grant_id, "key_id": key,
               "method_classes": list(methods), "not_before": not_before, "path_classes": list(paths),
               "policy_sha256": policy_sha}
        doc.update(extra or {})
        raw = spelled if spelled is not None else canon2.dumps(doc)
        signature = signer.sign(grants.GRANT_DOMAIN + raw)
        return b64url(raw) + "." + b64url(signature)

    local("older form valid", [older()])
    local("older form expired", [older()], now=START + 7200)
    local("older form not yet", [older(not_before=NOW + 5, expires=NOW + 500)])
    local("older form another policy", [older(policy_sha="cd" * 32)])
    local("older form another class", [older()], path="orders")
    local("older form signed by another key", [older(signer=other)])
    local("older form of another key id", [older(key="ee" * 32)])
    local("older form revoked by its id", [older()], revoked="1" * 32 + "\n")
    local("older form with an unreadable revocation list", [older()], revoked="zz\n")
    local("older form with a long lifetime", [older(expires=START + grants.MAX_LIFETIME + 1)])
    local("older form with an extra member", [older(extra={"extra": 1})])
    local("older form not canonical", [older(spelled=json.dumps({"a": 1}, indent=1).encode())])
    local("older form with two path classes", [older(paths=("admin", "orders"))], path="orders")
    local("older form with unsorted classes", [older(paths=("orders", "admin"))])
    local("older form with a reserved class", [older(paths=("other",))], path="other")
    local("older form that is not a document", [b64url(b"hello") + "." + b64url(b"x" * 64)])
    # a home that follows a stream (GR3, L2)
    stream = "gateway/demo"
    sealed = sealed_grant(body=body, stream=stream)
    following("following valid", [header(sealed, body)])
    following("following another stream", [header(sealed, body)], stream="gateway/other")
    following("following the stream the local verifier uses", [good_header])
    revoked_store = TrustStore.with_keys([pub], revoked_envelopes=frozenset({env.envelope_id(env.unseal(sealed)[0])}))
    following("following revoked in the store", [header(sealed, body)], trust=revoked_store)
    revoked_policy = TrustStore.with_keys([pub], revoked_policies=frozenset({policy}))
    following("following revoked policy", [header(sealed, body)], trust=revoked_policy)
    revoked_key = TrustStore.with_keys([pub], revoked_keys=frozenset({env.key_id(pub)}))
    following("following revoked key", [header(sealed, body)], trust=revoked_key)
    following("following an unreadable store", [header(sealed, body)], trust=TrustStore(readable=False))
    following("following refuses the older form", [older()])
    floor_store = TrustStore.with_keys([pub], time_floor=START + 9000)
    following("following the time floor ends a grant", [header(sealed, body)], trust=floor_store)
    following("following expired", [header(sealed, body)], now=START + 7300)
    following("following expired and revoked", [header(sealed, body)], now=START + 7300, trust=revoked_store)
    following("following none", [])
    return {"authority": pub.hex(), "cases": cases}
