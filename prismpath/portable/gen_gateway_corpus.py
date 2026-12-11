# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the gateway corpus: what the gateway reads and decides, as bytes in and a result out, so Python and Rust
replay one file (`prismpath/gateway/`, spec-policy-distribution.md section 13).

    python prismpath/portable/gen_gateway_corpus.py   ->  conformance/gateway.json

Every key comes from a fixed seed and every clock is a fixed number, so the Ed25519 and ECDSA signatures, the
certificates, the envelopes and the file are the same on every run. ECDSA signs deterministically (RFC 6979), and each
certificate has a fixed serial number. The sections, each a list of cases that hold what the Python reference gave:

  grants       the grant header of a request, read by a verifier of a home that holds its own authority key or one that
               follows a stream, to a state and the record the journal line keeps
  identity     SPIFFE IDs, identity maps and bundles, and the workload a client certificate header reads as
  agents       enrollments and bindings, the signature of a request read against them, and the broker's record
  kind         the gateway kind's readers, comparators and checks (`gateway.routes`, the identity artifacts, `policy.core`)
  target       the checks `prismpath policy compile --target gateway` makes of an image
  sessions     a scripted client and a scripted service through a gateway: each request, what the service saw, what the
               client got, and the run's journal bytes
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import importlib.util
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath import canon, kinds_builtin  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution.trust import TrustStore  # noqa: E402
from prismpath.gateway import agents, dist_kind, grants, identity, target  # noqa: E402
from prismpath.kernel import canon2, policy_source  # noqa: E402

kinds_builtin.load()

OUT = HERE / "conformance" / "gateway.json"
POLICY_DIR = REPO / "prismpath" / "gateway" / "policy"
FORMAT = "prismpath.gateway-corpus/" + "1"
NOW = 1_800_003_600
START = 1_800_000_000


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


DIST = _load("gen_distribution_corpus")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def policy_image() -> bytes:
    raw = (POLICY_DIR / "demo.core.json").read_bytes()
    return raw[:-1] if raw.endswith(b"\n") else raw


def routes_body() -> bytes:
    return _routes().canonical()


def _routes():
    from prismpath.reading.http_request import Routes
    return Routes.load(POLICY_DIR / "demo.routes.json")


# ------------------------------------------------------------------ grants

def grant_cases() -> dict:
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
        return grants._b64(sealed) + "." + grants._b64(body)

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
    local("no dot", [grants._b64(good)])
    local("an empty second part", [grants._b64(good) + "."])
    local("not base64url", ["!!!." + grants._b64(body)])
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
    local("a bad container", [grants._b64(b"PPDE" + b"\x00" * 40) + "." + grants._b64(body)])
    local("signed by two keys one of which counts", [header(sealed_grant(body=body, signers=[authority, other]), body)])
    envelope_id = env.envelope_id(env.unseal(good)[0])
    local("revoked by envelope id", [good_header], revoked=envelope_id + "\n")
    local("revoked among others", [good_header], revoked="0" * 64 + "\n" + envelope_id + "\n" + "1" * 32 + "\n")
    local("an empty revocation list", [good_header], revoked="")
    local("a revocation list that does not read", [good_header], revoked="not an id\n")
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
        return grants._b64(raw) + "." + grants._b64(signature)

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
    local("older form that is not a document", [grants._b64(b"hello") + "." + grants._b64(b"x" * 64)])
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


# ------------------------------------------------------------------ identity

def ec_key(name: str):
    from cryptography.hazmat.primitives.asymmetric import ec
    order = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    value = int.from_bytes(hashlib.sha256(f"prismpath.gateway test key {name}".encode()).digest(), "big") % (order - 1) + 1
    return ec.derive_private_key(value, ec.SECP256R1())


def at(offset: int) -> datetime.datetime:
    return datetime.datetime.fromtimestamp(NOW + offset, datetime.timezone.utc)


_SERIAL = [1000]


def make_cert(key, issuer_key, issuer_name, *, subject="", ca=False, uris=(), dns=(), usage="auto", constraints=True,
              start=-3600, end=86400, path_length=None, critical_san=None):
    """A certificate for `key` signed by `issuer_key` with a fixed serial and a deterministic signature: a CA with
    keyCertSign when `ca`, else a leaf with digitalSignature, its SANs the URIs and DNS names given. `usage` None
    leaves the key usage out."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    ca_usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
    leaf_usage = x509.KeyUsage(True, False, False, False, False, False, False, False, False)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]) if subject else x509.Name([])
    _SERIAL[0] += 1
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name or name)
               .public_key(key.public_key()).serial_number(_SERIAL[0]).not_valid_before(at(start)).not_valid_after(at(end)))
    if constraints:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
    chosen = (ca_usage if ca else leaf_usage) if usage == "auto" else usage
    if chosen is not None:
        builder = builder.add_extension(chosen, critical=True)
    names = [x509.UniformResourceIdentifier(uri) for uri in uris] + [x509.DNSName(entry) for entry in dns]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=(not subject) if critical_san is None else critical_san)
    builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    return builder.sign(issuer_key, hashes.SHA256(), ecdsa_deterministic=True)


class Authority:
    """A trust domain's root CA, which issues leaves and intermediates."""

    def __init__(self, domain: str, label: str = "", **kw):
        self.domain, self.key = domain, ec_key(f"ca {domain} {label}")
        kw.setdefault("uris", (f"spiffe://{domain}",))
        self.cert = make_cert(self.key, self.key, None, subject=f"{domain} root", ca=True, **kw)

    @property
    def der(self) -> bytes:
        from cryptography.hazmat.primitives import serialization
        return self.cert.public_bytes(serialization.Encoding.DER)

    def leaf(self, path="/billing/api", *, uris=None, label="leaf", **kw):
        return make_cert(ec_key(f"{label} {self.domain}{path}"), self.key, self.cert.subject,
                         uris=(f"spiffe://{self.domain}{path}",) if uris is None else uris, **kw)

    def intermediate(self, label="mid", **kw):
        sub = Authority.__new__(Authority)
        sub.domain, sub.key = self.domain, ec_key(f"{label} {self.domain} {self.cert.serial_number}")
        sub.cert = make_cert(sub.key, self.key, self.cert.subject, subject=f"{self.domain} {label}", ca=True, **kw)
        return sub


def pem_header(*certs) -> str:
    from urllib.parse import quote
    from cryptography.hazmat.primitives import serialization
    return quote("".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in certs), safe="")


def bundle_bytes(doc) -> bytes:
    return canon.canon2_bytes({"domains": doc, "encoding": "canon/2", "format": identity.BUNDLE_FORMAT})


def map_bytes(entries) -> bytes:
    return canon.canon2_bytes({"encoding": "canon/2", "entries": entries, "format": identity.MAP_FORMAT})


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


SPIFFE_IDS = ["spiffe://example.org/billing/api", "spiffe://example.org", "spiffe://example.org/", "spiffe://Example.org/a",
              "spiffe://example.org/a/b/c", "spiffe://example.org/a//b", "spiffe://example.org/a/", "spiffe://example.org/./a",
              "spiffe://example.org/../a", "spiffe://example.org/a/..", "spiffe://example.org/a%41", "spiffe://example.org:80/a",
              "spiffe://user@example.org/a", "spiffe://example.org/a?x", "spiffe://example.org/a#x", "spiffe://example.org/a b",
              "spiffe:///a", "spiffe://", "spiffe:/example.org/a", "SPIFFE://example.org/a", "http://example.org/a",
              "spiffe://exa_mple.org/a", "spiffe://example.org/A_b-c.d", "spiffe://" + "a" * 255 + "/x",
              "spiffe://" + "a" * 256 + "/x", "spiffe://example.org/" + "a" * 2030, "spiffe://example.org/" + "a" * 2040,
              "spiffe://caf\u00e9.org/a", "spiffe://example.org/caf\u00e9", "", "spiffe://example.org/a\n", "spiffe://a.b/c.d"]


def identity_cases() -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography import x509
    org, other = Authority("example.org"), Authority("other.test")
    stranger, rogue = Authority("stranger.test"), Authority("example.org", "rogue")
    spiffe = []
    for text in SPIFFE_IDS:
        parsed = identity.parse_id(text)
        spiffe.append({"text": text, "expect": None if parsed is None else [parsed[0], list(parsed[1])]})

    rows = [{"match": "spiffe://example.org/ops/admin", "class": "admin"}, {"match": "spiffe://example.org/ops/*", "class": "ops"},
            {"match": "spiffe://example.org/billing/*", "class": "billing"}, {"match": "spiffe://other.test/*", "class": "partner"}]
    maps = []

    def add_map(name: str, body: bytes, ids=()):
        try:
            entries = dist_kind.read_identity_map(body)
            expect = {"entries": [[e.domain, list(e.segments), e.prefix, e.name] for e in entries],
                      "classes": identity.classes(entries),
                      "classified": [[one, identity.classify(entries, one)] for one in ids]}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        maps.append({"name": name, "body": body.hex(), "expect": expect})

    ids = ["spiffe://example.org/ops/admin", "spiffe://example.org/ops/x", "spiffe://example.org/ops", "spiffe://example.org/billing",
           "spiffe://example.org/billing/a/b", "spiffe://example.org/other", "spiffe://other.test/anything", "spiffe://other.test",
           "spiffe://elsewhere.test/x", "not an id", "spiffe://example.org"]
    add_map("a map", map_bytes(rows), ids)
    add_map("the first match wins", map_bytes(rows[1:] + rows[:1]), ids)
    add_map("a trust domain with a star", map_bytes([{"match": "spiffe://example.org/*", "class": "all"}]), ids)
    for name, row in [("a match that is not an id", {"match": "http://x/y", "class": "a"}),
                      ("a trust domain alone", {"match": "spiffe://example.org", "class": "a"}),
                      ("a star that does not close", {"match": "spiffe://example.org/a*", "class": "a"}),
                      ("a star in the middle", {"match": "spiffe://example.org/*/a", "class": "a"}),
                      ("a dot dot segment", {"match": "spiffe://example.org/../a", "class": "a"}),
                      ("a trailing slash", {"match": "spiffe://example.org/a/", "class": "a"}),
                      ("a percent escape", {"match": "spiffe://example.org/a%20b", "class": "a"}),
                      ("a capital in the trust domain", {"match": "spiffe://Example.org/a", "class": "a"}),
                      ("a port", {"match": "spiffe://example.org:80/a", "class": "a"}),
                      ("a user", {"match": "spiffe://u@example.org/a", "class": "a"}),
                      ("a reserved class none", {"match": "spiffe://example.org/a", "class": "none"}),
                      ("a reserved class other", {"match": "spiffe://example.org/a", "class": "other"}),
                      ("a reserved class invalid", {"match": "spiffe://example.org/a", "class": "invalid"}),
                      ("a reserved class unknown", {"match": "spiffe://example.org/a", "class": "unknown"}),
                      ("a class with a capital", {"match": "spiffe://example.org/a", "class": "Ops"}),
                      ("a class with a dash", {"match": "spiffe://example.org/a", "class": "ops-x"}),
                      ("a class of 32", {"match": "spiffe://example.org/a", "class": "a" * 32}),
                      ("a class of 33", {"match": "spiffe://example.org/a", "class": "a" * 33}),
                      ("a class that starts with a digit", {"match": "spiffe://example.org/a", "class": "1a"}),
                      ("an extra member", {"match": "spiffe://example.org/a", "class": "a", "x": 1}),
                      ("a missing member", {"match": "spiffe://example.org/a"}),
                      ("a match that is a number", {"match": 5, "class": "a"}),
                      ("a class that is a number", {"match": "spiffe://example.org/a", "class": 5})]:
        add_map(name, map_bytes([row]), ["spiffe://example.org/a"])
    add_map("a match listed twice", map_bytes([rows[0], rows[0]]))
    add_map("no entries", map_bytes([]))
    add_map("a thousand entries", map_bytes([{"match": f"spiffe://example.org/n{n}", "class": "a"} for n in range(1000)]))
    add_map("a thousand and one", map_bytes([{"match": f"spiffe://example.org/n{n}", "class": "a"} for n in range(1001)]))
    add_map("not an object", canon.canon2_bytes([]))
    add_map("not canon", b'{"entries": []}')
    add_map("another format", canon.canon2_bytes({"encoding": "canon/2", "entries": [], "format": "x/1"}))
    add_map("another encoding", canon.canon2_bytes({"encoding": "canon/1", "entries": rows, "format": identity.MAP_FORMAT}))

    # the bundle (ID1)
    bundles = []

    def add_bundle(name: str, domains: dict):
        body = bundle_bytes(domains)
        try:
            read = dist_kind.read_identity_bundle(body)
            expect = {"domains": {domain: list(cas) for domain, cas in sorted(read.items())}}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        bundles.append({"name": name, "body": body.hex(), "expect": expect})

    plain = Authority("other.test", "plain", uris=())
    no_sign = Authority("example.org", "nosign", usage=x509.KeyUsage(False, False, False, False, False, False, True, False, False))
    wrong_san = Authority("example.org", "wrongsan", uris=("spiffe://other.test",))
    two_sans = Authority("example.org", "twosans", uris=("spiffe://example.org", "spiffe://example.org"))
    path_san = Authority("example.org", "pathsan", uris=("spiffe://example.org/x",))
    dns_san = Authority("example.org", "dnssan", uris=(), dns=("example.org",))
    no_constraints = Authority("example.org", "noconstraints", constraints=False)
    leaf_der = org.leaf("/x").public_bytes(serialization.Encoding.DER)
    add_bundle("two trust domains", {"example.org": [b64(org.der)], "other.test": [b64(other.der)]})
    add_bundle("a CA with no URI SAN", {"other.test": [b64(plain.der)]})
    add_bundle("a leaf", {"example.org": [b64(leaf_der)]})
    add_bundle("a CA without keyCertSign", {"example.org": [b64(no_sign.der)]})
    add_bundle("a CA of another trust domain", {"example.org": [b64(wrong_san.der)]})
    add_bundle("a CA with two URI SANs", {"example.org": [b64(two_sans.der)]})
    add_bundle("a CA whose URI SAN has a path", {"example.org": [b64(path_san.der)]})
    add_bundle("a CA with a DNS SAN only", {"example.org": [b64(dns_san.der)]})
    add_bundle("a CA with no basic constraints", {"example.org": [b64(no_constraints.der)]})
    add_bundle("unsorted", {"example.org": sorted([b64(org.der), b64(rogue.der)], reverse=True)})
    add_bundle("sorted", {"example.org": sorted([b64(org.der), b64(rogue.der)])})
    add_bundle("a repeat", {"example.org": [b64(org.der), b64(org.der)]})
    add_bundle("empty list", {"example.org": []})
    add_bundle("no trust domains", {})
    add_bundle("a capital in the trust domain", {"Example.org": [b64(org.der)]})
    add_bundle("a trust domain that is empty", {"": [b64(org.der)]})
    add_bundle("not canonical base64", {"example.org": [b64(org.der).rstrip("=") + "AA"]})
    add_bundle("base64 without padding", {"example.org": [b64(org.der).rstrip("=")] if b64(org.der).endswith("=") else [b64(org.der)[:-1]]})
    add_bundle("base64 with a newline", {"example.org": [b64(org.der)[:10] + "\n" + b64(org.der)[10:]]})
    add_bundle("not a certificate", {"example.org": [b64(b"not a certificate")]})
    add_bundle("empty certificate", {"example.org": [""]})
    add_bundle("trailing bytes", {"example.org": [b64(org.der + b"\x00")]})
    add_bundle("a number", {"example.org": [5]})
    add_bundle("a certificate too large", {"example.org": [b64(org.der + b"\x00" * 9000)]})
    add_bundle("seventeen trust domains", {f"d{n}.test": [b64(Authority(f"d{n}.test").der)] for n in range(17)})
    add_bundle("sixteen trust domains", {f"d{n}.test": [b64(Authority(f"d{n}.test").der)] for n in range(16)})
    bundles.append({"name": "not an object", "body": canon.canon2_bytes([]).hex(), "expect": {"cause": "dist:bad-format"}})
    bundles.append({"name": "an extra member", "body": canon.canon2_bytes(
        {"domains": {"example.org": [b64(org.der)]}, "encoding": "canon/2", "format": identity.BUNDLE_FORMAT, "x": 1}).hex(),
        "expect": {"cause": "dist:bad-format"}})
    bundles.append({"name": "not canon", "body": b'{"domains": {}}'.hex(), "expect": {"cause": "dist:bad-format"}})
    for entry in bundles[-3:]:
        try:
            dist_kind.read_identity_bundle(bytes.fromhex(entry["body"]))
        except dist_kind.Refused as refused:
            entry["expect"] = {"cause": refused.cause}

    # the reading of a header (ID4, ID5)
    reads = []
    bundle = bundle_bytes({"example.org": [b64(org.der)], "other.test": [b64(other.der)]})
    mapping = map_bytes([{"match": "spiffe://example.org/ops/*", "class": "ops"}, {"match": "spiffe://example.org/billing/*", "class": "billing"},
                         {"match": "spiffe://other.test/ops/admin", "class": "ops"}])
    header_name = "X-Client-Cert"

    def add_read(name: str, values, *, peer="127.0.0.1", front=("127.0.0.1",), now=NOW, bundle=bundle, mapping=mapping,
                 header=header_name, headers=None):
        setting = identity.Setting.of(header, list(front))
        reader = identity.Identity.from_bodies(bundle, mapping, setting, clock=lambda: now)
        lower = {header.lower(): values if isinstance(values, list) else [values]} if values is not None else {}
        try:
            workload = reader.read(lower, peer)
        except UnicodeDecodeError:
            workload = "error"        # the gateway reads a request that raises as one it cannot read
        reads.append({"name": name, "bundle": bundle.hex(), "map": mapping.hex(), "header": header, "front": list(front),
                      "now": now, "values": [] if values is None else (values if isinstance(values, list) else [values]),
                      "peer": peer, "expect": workload})

    good = org.leaf("/billing/api")
    add_read("a billing leaf", pem_header(good))
    add_read("an ops leaf through an intermediate", pem_header(org.intermediate().leaf("/ops/x"), org.intermediate().cert))
    mid = org.intermediate()
    add_read("an ops leaf through an intermediate of its own", pem_header(mid.leaf("/ops/x"), mid.cert))
    add_read("a leaf the map does not name", pem_header(org.leaf("/web")))
    add_read("no header", None)
    add_read("a leaf of the other trust domain", pem_header(other.leaf("/ops/admin")))
    add_read("a leaf of the other trust domain not named", pem_header(other.leaf("/ops/other")))
    add_read("the front proxy is an IPv6 address", pem_header(good), peer="::1", front=("::1",))
    add_read("the same address spelled long", pem_header(good), peer="0:0:0:0:0:0:0:1", front=("::1",))
    add_read("an IPv4 mapped address", pem_header(good), peer="::ffff:127.0.0.1", front=("::ffff:7f00:1",))
    add_read("a peer that is not the front proxy", pem_header(good), peer="192.0.2.7")
    add_read("a peer that is not an address", pem_header(good), peer="localhost")
    add_read("no header from a stranger", None, peer="192.0.2.7")
    add_read("two headers", [pem_header(good), pem_header(good)])
    add_read("two uris", pem_header(org.leaf(uris=("spiffe://example.org/a", "spiffe://example.org/b"))))
    add_read("no san", pem_header(org.leaf(uris=(), subject="x")))
    add_read("dns only", pem_header(org.leaf(uris=(), dns=("web.example.org",))))
    add_read("not spiffe", pem_header(org.leaf(uris=("https://example.org/web",))))
    add_read("no path", pem_header(org.leaf(uris=("spiffe://example.org",))))
    add_read("a leaf that is a CA", pem_header(org.leaf(ca=True, usage=x509.KeyUsage(True, False, False, False, False, False, False, False, False))))
    add_read("no constraints", pem_header(org.leaf(constraints=False)))
    add_read("no usage", pem_header(org.leaf(usage=None)))
    add_read("cert sign", pem_header(org.leaf(usage=x509.KeyUsage(True, False, False, False, False, True, False, False, False))))
    add_read("crl sign", pem_header(org.leaf(usage=x509.KeyUsage(True, False, False, False, False, False, True, False, False))))
    add_read("no signature use", pem_header(org.leaf(usage=x509.KeyUsage(False, False, True, False, False, False, False, False, False))))
    add_read("expired", pem_header(org.leaf(start=-7200, end=-60)))
    add_read("not yet", pem_header(org.leaf(start=60, end=7200)))
    add_read("valid at its first second", pem_header(org.leaf(start=0, end=7200)))
    add_read("valid at its last second", pem_header(org.leaf(start=-7200, end=0)))
    add_read("another domain's ca", pem_header(make_cert(ec_key("x"), other.key, other.cert.subject, uris=("spiffe://example.org/web",))))
    add_read("a rogue ca", pem_header(rogue.leaf("/ops/admin")))
    add_read("an unknown domain", pem_header(stranger.leaf("/web")))
    add_read("self signed", pem_header(make_cert(ec_key("self"), ec_key("self"), None, uris=("spiffe://example.org/web",))))
    der = bytearray(good.public_bytes(serialization.Encoding.DER))
    der[-3] ^= 1
    add_read("tampered", pem_header(good).replace("%0A", "%0A") if False else __import__("urllib.parse").parse.quote(
        "-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(bytes(der)).decode() + "-----END CERTIFICATE-----\n", safe=""))
    middle_key = ec_key("middle")
    not_ca = make_cert(middle_key, org.key, org.cert.subject, subject="mid", uris=("spiffe://example.org/mid",))
    add_read("an intermediate that is not a CA", pem_header(make_cert(ec_key("below"), middle_key, not_ca.subject,
                                                                       uris=("spiffe://example.org/web",)), not_ca))
    chain = [org.intermediate()]
    for _ in range(3):
        chain.append(chain[-1].intermediate())
    long_leaf = make_cert(ec_key("longleaf"), chain[-1].key, chain[-1].cert.subject, uris=("spiffe://example.org/ops/web",))
    add_read("a chain of five", pem_header(long_leaf, *[ca.cert for ca in reversed(chain)]))
    add_read("a chain of four", pem_header(long_leaf, *[ca.cert for ca in reversed(chain[:2])]) if False else
             pem_header(make_cert(ec_key("fourleaf"), chain[1].key, chain[1].cert.subject, uris=("spiffe://example.org/ops/web",)),
                        chain[1].cert, chain[0].cert))
    add_read("a chain of three", pem_header(make_cert(ec_key("threeleaf"), chain[0].key, chain[0].cert.subject,
                                                       uris=("spiffe://example.org/ops/web",)), chain[0].cert))
    add_read("a chain of four ending at the root", pem_header(
        make_cert(ec_key("fourleaf2"), chain[1].key, chain[1].cert.subject, uris=("spiffe://example.org/ops/web",)),
        chain[1].cert, chain[0].cert, org.cert))
    add_read("an intermediate with a path length of zero under a second one",
             pem_header(make_cert(ec_key("pl"), org.intermediate("pl0", path_length=0).intermediate("below").key, org.cert.subject,
                                  uris=("spiffe://example.org/web",))))
    zero = org.intermediate("zero", path_length=0)
    under_zero = zero.intermediate("underzero")
    add_read("a path length of zero violated", pem_header(make_cert(ec_key("pl2"), under_zero.key, under_zero.cert.subject,
                                                                    uris=("spiffe://example.org/ops/web",)), under_zero.cert, zero.cert))
    add_read("a path length of zero held", pem_header(make_cert(ec_key("pl3"), zero.key, zero.cert.subject,
                                                                uris=("spiffe://example.org/ops/web",)), zero.cert))
    expired_mid = org.intermediate("expired", start=-7200, end=-60)
    add_read("an expired intermediate", pem_header(make_cert(ec_key("e1"), expired_mid.key, expired_mid.cert.subject,
                                                             uris=("spiffe://example.org/ops/web",)), expired_mid.cert))
    unnamed = Authority("example.org", "unnamed")
    add_read("an intermediate the root did not sign", pem_header(make_cert(ec_key("e2"), unnamed.key, unnamed.cert.subject,
                                                                          uris=("spiffe://example.org/ops/web",)), unnamed.cert))
    add_read("garbled", "not%20pem")
    add_read("trailing text", pem_header(good) + "junk")
    add_read("a bad escape", pem_header(good).replace("%0A", "%0", 1))
    add_read("a lone percent", pem_header(good) + "%")
    add_read("an escape that is not UTF-8", pem_header(good) + "%FF")
    add_read("raw base64", base64.b64encode(good.public_bytes(serialization.Encoding.DER)).decode())
    add_read("a header over the limit", pem_header(good) + "%20" * 6000)
    add_read("not ASCII", "caf\u00e9")
    add_read("a header with spaces around it", "  " + pem_header(good) + "  ")
    add_read("an empty header", "")
    add_read("the clock after the leaf expires", pem_header(good), now=NOW + 90000)
    add_read("the clock before the leaf starts", pem_header(good), now=NOW - 90000)
    return {"spiffe": spiffe, "maps": maps, "bundles": bundles, "reads": reads,
            "settings": identity_setting_cases()}


def identity_setting_cases() -> list:
    cases = []
    for header, front in [("X-Client-Cert", ["127.0.0.1"]), ("x-xfcc", ["::1", "10.0.0.1"]), ("Accept", ["127.0.0.1"]),
                          ("content-type", ["127.0.0.1"]), ("X-PrismPath-Grant", ["127.0.0.1"]), ("Host", ["127.0.0.1"]),
                          ("Connection", ["127.0.0.1"]), ("Content-Length", ["127.0.0.1"]), ("Transfer-Encoding", ["127.0.0.1"]),
                          ("User-Agent", ["127.0.0.1"]), ("Accept-Language", ["127.0.0.1"]), ("bad name", ["127.0.0.1"]),
                          ("", ["127.0.0.1"]), ("a" * 65, ["127.0.0.1"]), ("a" * 64, ["127.0.0.1"]), ("X-Cert", []),
                          ("X-Cert", ["not an address"]), ("X-Cert", ["127.0.0.1", "127.0.0.1"]), ("X-Cert", ["::FFFF:127.0.0.1"]),
                          ("X-Cert", ["2001:db8:0:0:1:0:0:1"]), ("X-Cert", ["2001:0db8:0000:0000:0000:0000:0000:0001"]),
                          ("X-Cert", ["::"]), ("X-Cert", ["1::"]), ("X-Cert", ["1:0:0:2:0:0:0:3"]), ("X-Cert", ["01.2.3.4"]),
                          (None, []), (None, ["127.0.0.1"])]:
        try:
            setting = identity.Setting.of(header, front)
            expect = None if setting is None else {"header": setting.header, "front": sorted(setting.front)}
            cases.append({"header": header, "front": front, "expect": expect})
        except identity.IdentityError:
            cases.append({"header": header, "front": front, "expect": "error"})
    return cases


# ------------------------------------------------------------------ agents

def sign_deterministically(key, message: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def point_of(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def signed_header(key, method, target, body, created, nonce, *, keyid=None, signature_of=None) -> str:
    keyid = keyid or agents.key_id(point_of(key))
    base = agents.signature_base(method, target, body, keyid, created, nonce)
    signature = sign_deterministically(key, base if signature_of is None else signature_of)
    return (f'keyid="{keyid}";created={created};nonce="{nonce}";alg="{agents.ALG}";sig=:'
            f'{base64.b64encode(signature).decode("ascii")}:')


def agent_images() -> dict:
    """The demo policy, and the demo policy under a reading that adds `workload`, `agent` or both."""
    source = (POLICY_DIR / "demo.rules.md").read_text(encoding="utf-8")
    head = source.split("---\n## ")[0]
    out = {"demo": policy_image()}
    out["workload"] = policy_source.compile_source(head.replace("field.grant: category", "field.grant: category\nfield.workload: category")
                                                   + "---\n## core_decision\n-> allow: when workload == \"ops\"\n-> refuse gateway:request-refused: always\n")
    out["agent"] = policy_source.compile_source(head.replace("field.grant: category", "field.grant: category\nfield.agent: category")
                                                + "---\n## core_decision\n-> allow: when agent == \"deployer\"\n-> refuse gateway:request-refused: always\n")
    out["both"] = policy_source.compile_source(
        head.replace("field.grant: category", "field.grant: category\nfield.workload: category\nfield.agent: category")
        + "---\n## core_decision\n-> allow: when agent == \"deployer\" and workload == \"ops\"\n-> refuse gateway:request-refused: always\n")
    out["extra"] = policy_source.compile_source(head.replace("field.grant: category", "field.grant: category\nfield.tool: category")
                                                + "---\n## core_decision\n-> allow: when tool == \"x\"\n-> refuse gateway:request-refused: always\n")
    out["missing"] = policy_source.compile_source("---\nname: m\nstart: core_decision\nfield.method_class: category\n---\n## core_decision\n"
                                                  "-> allow: when method_class == \"read\"\n-> refuse gateway:request-refused: always\n")
    return {name: image[:-1] if image.endswith(b"\n") else image for name, image in out.items()}


_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_TRAILING = {c: _ALPHABET[_ALPHABET.index(c) ^ 1] for c in _ALPHABET}      # the last character of a 64 byte signature holds 4 spare bits


def agent_cases() -> dict:
    deployer, reader, stranger = ec_key("agent deployer"), ec_key("agent reader"), ec_key("agent stranger")
    revoked_key = ec_key("agent revoked")
    expires = NOW + 86400
    enrolled = [agents.Enrolled("deployer", point_of(deployer), expires), agents.Enrolled("reader", point_of(reader), expires)]

    def enrollment(rows=None, revoked=(), **doc) -> bytes:
        rows = enrolled if rows is None else rows
        body = {"agents": sorted((entry.row() for entry in rows), key=lambda row: (row["name"], row["key"])),
                "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": sorted(revoked)}
        body.update(doc)
        return canon.canon2_bytes(body)

    def binding(**doc) -> bytes:
        body = {"agents": {"deployer": ["deploy", "viewer"], "reader": ["viewer"]}, "encoding": "canon/2",
                "format": agents.BINDING_FORMAT,
                "roles": {"deploy": [{"route": "admin", "secret": "admin_token"}, {"route": "orders", "secret": "orders_key"}],
                          "viewer": [{"route": "admin", "secret": "admin_token"}]},
                "secrets": {"admin_token": "authorization", "orders_key": "x-orders-key"}}
        body.update(doc)
        return canon.canon2_bytes(body)

    enrollments, bindings = [], []

    def add_enrollment(name: str, body: bytes):
        try:
            read = dist_kind.read_agent_enrollment(body)
            expect = {"agents": [[e.name, e.key_id, e.expires, e.attestation] for e in read.agents], "revoked": sorted(read.revoked),
                      "classes": agents.classes(read)}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        enrollments.append({"name": name, "body": body.hex(), "expect": expect})

    row = enrolled[0].row()
    add_enrollment("two agents", enrollment())
    add_enrollment("none enrolled", enrollment([]))
    add_enrollment("a revoked key", enrollment(revoked=[agents.key_id(point_of(revoked_key))]))
    add_enrollment("a key listed and revoked", enrollment(revoked=[enrolled[0].key_id]))
    add_enrollment("the same key twice", enrollment([enrolled[0], enrolled[0]]))
    add_enrollment("two keys of one agent", enrollment([enrolled[0], agents.Enrolled("deployer", point_of(stranger), expires)]))
    add_enrollment("unsorted agents", canon.canon2_bytes({"agents": [enrolled[1].row(), enrolled[0].row()], "encoding": "canon/2",
                                                         "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("a revoked list unsorted", enrollment(revoked=["f" * 64, "0" * 64]) if False else canon.canon2_bytes(
        {"agents": [], "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": ["f" * 64, "0" * 64]}))
    add_enrollment("a revoked id with a capital", canon.canon2_bytes(
        {"agents": [], "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": ["F" * 64]}))
    add_enrollment("a revoked id repeated", canon.canon2_bytes(
        {"agents": [], "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": ["a" * 64, "a" * 64]}))
    add_enrollment("a key that is not a point", canon.canon2_bytes({"agents": [dict(row, key=base64.b64encode(b"\x04" + b"\x01" * 64).decode())],
                                                                    "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("a compressed point", canon.canon2_bytes({"agents": [dict(row, key=base64.b64encode(b"\x02" + point_of(deployer)[1:33]).decode())],
                                                             "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("a key that is not canonical base64", canon.canon2_bytes({"agents": [dict(row, key=row["key"][:-2] + "AA")],
                                                                             "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("an attestation that is not none", canon.canon2_bytes({"agents": [dict(row, attestation="tpm")], "encoding": "canon/2",
                                                                          "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    for label, value in [("zero", 0), ("negative", -1), ("2^53 minus one", 2 ** 53 - 1), ("a string", "1"), ("true", True)]:
        add_enrollment(f"an expiry of {label}", canon.canon2_bytes({"agents": [dict(row, expires=value)], "encoding": "canon/2",
                                                                    "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    for label, value in [("a reserved name", "none"), ("a reserved name other", "other"), ("a capital", "Deployer"), ("empty", ""),
                         ("a long name", "a" * 33), ("a name of 32", "a" * 32), ("a digit first", "1a")]:
        add_enrollment(f"an agent with {label}", canon.canon2_bytes({"agents": [dict(row, name=value)], "encoding": "canon/2",
                                                                    "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("an extra member of a row", canon.canon2_bytes({"agents": [dict(row, x=1)], "encoding": "canon/2",
                                                                   "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("an extra member", enrollment(x=1))
    add_enrollment("another format", enrollment(format="x/1"))
    add_enrollment("another encoding", enrollment(encoding="canon/1"))
    add_enrollment("not canon", b"{}")
    add_enrollment("a thousand and one agents", canon.canon2_bytes({"agents": [dict(row, name=f"a{n:04d}") for n in range(1001)],
                                                                    "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []}))

    def add_binding(name: str, body: bytes):
        try:
            read = dist_kind.read_agent_binding(body)
            expect = {"agents": {k: list(v) for k, v in sorted(read.agents.items())},
                      "roles": {k: [list(pair) for pair in v] for k, v in sorted(read.roles_of.items())},
                      "secrets": dict(sorted(read.secrets.items())), "routes": sorted(read.routes()), "headers": sorted(read.headers())}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        bindings.append({"name": name, "body": body.hex(), "expect": expect})

    add_binding("a binding", binding())
    add_binding("a role no agent holds", binding(roles={"deploy": [{"route": "admin", "secret": "admin_token"}], "viewer": [{"route": "admin", "secret": "admin_token"}],
                                                       "spare": [{"route": "orders", "secret": "orders_key"}]}))
    add_binding("no agents", binding(agents={}))
    add_binding("no roles", binding(agents={}, roles={}, secrets={}))
    add_binding("an agent with an undefined role", binding(agents={"deployer": ["nothing"]}))
    add_binding("an agent with no roles", binding(agents={"deployer": []}))
    add_binding("an agent with unsorted roles", binding(agents={"deployer": ["viewer", "deploy"]}))
    add_binding("an agent with a repeated role", binding(agents={"deployer": ["deploy", "deploy"]}))
    add_binding("an agent with a reserved name", binding(agents={"none": ["viewer"]}))
    add_binding("a role with no rows", binding(roles={"viewer": []}, agents={}))
    add_binding("a role with unsorted rows", binding(roles={"viewer": [{"route": "orders", "secret": "orders_key"}, {"route": "admin", "secret": "admin_token"}]},
                                                     agents={}))
    add_binding("a role with a repeated row", binding(roles={"viewer": [{"route": "admin", "secret": "admin_token"}] * 2}, agents={}))
    add_binding("a role with an unknown secret", binding(roles={"viewer": [{"route": "admin", "secret": "nope"}]}, agents={}))
    add_binding("a route class other", binding(roles={"viewer": [{"route": "other", "secret": "admin_token"}]}, agents={}))
    add_binding("a route class unknown", binding(roles={"viewer": [{"route": "unknown", "secret": "admin_token"}]}, agents={}))
    add_binding("a route class with a capital", binding(roles={"viewer": [{"route": "Admin", "secret": "admin_token"}]}, agents={}))
    add_binding("a row with an extra member", binding(roles={"viewer": [{"route": "admin", "secret": "admin_token", "x": 1}]}, agents={}))
    add_binding("two secrets in one header on one route", binding(
        roles={"viewer": [{"route": "admin", "secret": "admin_token"}, {"route": "admin", "secret": "orders_key"}]},
        secrets={"admin_token": "authorization", "orders_key": "authorization"}, agents={"reader": ["viewer"]}))
    add_binding("two secrets in one header on different routes", binding(
        roles={"viewer": [{"route": "admin", "secret": "admin_token"}, {"route": "orders", "secret": "orders_key"}]},
        secrets={"admin_token": "authorization", "orders_key": "authorization"}, agents={"reader": ["viewer"]}))
    add_binding("one secret in two roles in one header", binding(
        roles={"a": [{"route": "admin", "secret": "admin_token"}], "b": [{"route": "admin", "secret": "admin_token"}]},
        agents={"reader": ["a", "b"]}))
    for held in ["accept", "content-type", "host", "connection", "content-length", "transfer-encoding", "user-agent", "accept-language",
                 "x-prismpath-grant", "x-prismpath-agent-signature", "x-prismpath-run", "x-prismpath-receipt", "x-prismpath-anything",
                 "Authorization", "has space", "", "a" * 65, "a" * 64, "x-ok", "authorization"]:
        add_binding(f"a secret header {held!r}", binding(secrets={"admin_token": held, "orders_key": "x-orders-key"}))
    for name in ["Admin", "a" * 33, "1a", "none", "x-y"]:
        add_binding(f"a secret named {name!r}", binding(secrets={name: "authorization"}, roles={"viewer": [{"route": "admin", "secret": name}]}, agents={}))
    add_binding("an extra member", binding(x=1))
    add_binding("another format", binding(format="x/1"))
    add_binding("not canon", b"{}")

    # the signature of a request
    checks = []
    nonce = "n" * 16

    def add_check(name: str, steps: list, *, now=NOW, started=NOW - 1000, enrollment_body=None, binding_body=None):
        enrollment_body = enrollment() if enrollment_body is None else enrollment_body
        binding_body = binding() if binding_body is None else binding_body
        reader_ = agents.Agents.from_docs(dist_kind.read_agent_enrollment(enrollment_body), dist_kind.read_agent_binding(binding_body),
                                          clock=lambda: now)
        nonces = agents.Nonces(lambda: now)
        nonces.started = started
        results = []
        for step in steps:
            headers = {agents.HEADER.lower(): step["values"]} if step["values"] else {}
            check = reader_.read(headers, step["method"], step["target"], bytes.fromhex(step["body"]), nonces)
            results.append({"agent": check.agent, "why": check.why, "key": check.key, "attestation": check.attestation})
        checks.append({"name": name, "enrollment": enrollment_body.hex(), "binding": binding_body.hex(), "now": now, "started": started,
                       "steps": [dict(step, expect=result) for step, result in zip(steps, results)]})

    def step(key=deployer, method="GET", target="/admin/x", body=b"", created=NOW, nonce_=nonce, **kw) -> dict:
        values = kw.pop("values", None)
        if values is None:
            values = [signed_header(key, method, target, body, created, nonce_, **kw)]
        return {"method": method, "target": target, "body": body.hex(), "values": values}

    add_check("a signed request", [step()])
    add_check("a post with a body", [step(method="POST", target="/api/orders/7?x=1", body=b'{"a":1}', nonce_="p" * 20)])
    add_check("no header", [step(values=[])])
    add_check("two headers", [step(values=[step()["values"][0], step()["values"][0]])])
    add_check("a replay", [step(), step()])
    add_check("a replay after the window", [step()], now=NOW)
    add_check("the same nonce for another key", [step(), step(key=reader)])
    add_check("a stranger's key", [step(key=stranger)])
    add_check("a revoked key", [step(key=revoked_key)], enrollment_body=enrollment(revoked=[agents.key_id(point_of(revoked_key))]))
    add_check("an enrolled key that expired", [step()], now=expires)
    add_check("the last second before expiry", [step(created=expires - 1)], now=expires - 1, started=0)
    add_check("a created time 31 seconds old", [step(created=NOW - 31)])
    add_check("a created time 30 seconds old", [step(created=NOW - 30)])
    add_check("a created time 31 seconds ahead", [step(created=NOW + 31)])
    add_check("a created time 30 seconds ahead", [step(created=NOW + 30)])
    add_check("made before the gateway started", [step(created=NOW - 5)], started=NOW - 2)
    add_check("made at the gateway's start", [step(created=NOW - 2)], started=NOW - 2)
    add_check("another method", [dict(step(), method="POST")])
    add_check("another target", [dict(step(), target="/admin/y")])
    add_check("another body", [dict(step(body=b"a"), body=b"b".hex())])
    add_check("a signature of other bytes", [step(signature_of=b"other")])
    add_check("another key id", [step(keyid=agents.key_id(point_of(reader)))])
    good = step()["values"][0]
    for label, value in [("a nonce of 15", good.replace(nonce, "n" * 15)), ("a nonce of 64", good.replace(nonce, "n" * 64)),
                         ("a nonce of 65", good.replace(nonce, "n" * 65)), ("another algorithm", good.replace(agents.ALG, "ecdsa-p384-sha384")),
                         ("a capital in the key id", good.replace("keyid=\"", "keyid=\"A", 1)), ("a created of 17 digits", good.replace(f"created={NOW}", "created=" + "1" * 17)),
                         ("a created of 16 digits", good.replace(f"created={NOW}", "created=1800003600000000")),
                         ("no quotes", good.replace('"', "")), ("trailing text", good + "x"), ("leading text", "x" + good),
                         ("surrounding spaces", "  " + good + "  "), ("a short signature", good[:-6] + ":"),
                         ("a signature with other trailing bits", good[:-4] + _TRAILING[good[-4]] + "==:"),
                         ("an empty value", ""), ("a tab inside", good.replace(";created", ";\tcreated"))]:
        add_check(label, [step(values=[value])])
    add_check("a nonce with a dash and underscore", [step(nonce_="a-b_c" * 4)])
    add_check("an unusual method token", [step(method="M-SEARCH")])
    add_check("a method that is not a token", [{"method": "A B", "target": "/x", "body": "", "values": [good]}])
    add_check("a target with a space", [{"method": "GET", "target": "/a b", "body": "", "values": [good]}])
    add_check("a target of 8192", [step(target="/" + "a" * 8191)])
    add_check("a target of 8193", [step(target="/" + "a" * 8192)])
    add_check("an empty target", [{"method": "GET", "target": "", "body": "", "values": [good]}])

    # the broker's record (section 13.3)
    brokers = []

    def add_broker(name: str, secrets, requests: list, *, binding_body=None):
        binding_body = binding() if binding_body is None else binding_body
        read = dist_kind.read_agent_binding(binding_body)
        results = []

        class Store:
            failure = None if secrets is not None else "cannot be read"

            def value(self, key):
                return secrets[key]

        for item in requests:
            check = None if item["check"] is None else agents.Check(item["check"]["agent"], item["check"]["why"], item["check"].get("key"),
                                                                     item["check"].get("attestation"))
            roles = read.roles(check.agent) if check is not None and check.why == "ok" else frozenset()
            from prismpath.gateway.proxy import Broker
            broker = Broker(Store() if secrets is not None or item.get("store") else None, check, item["route"],
                            read.plan(roles, item["route"]), read.needs(item["route"]), read.headers())
            record = broker.record(SimpleNamespace(kind=item["decision"]))
            results.append({"record": record, "values": dict(sorted(broker.values.items())), "refused": broker.refused})
        brokers.append({"name": name, "binding": binding_body.hex(), "secrets": secrets,
                        "requests": [dict(item, expect=result) for item, result in zip(requests, results)]})

    key = agents.key_id(point_of(deployer))
    ok_deployer = {"agent": "deployer", "why": "ok", "key": key, "attestation": "none"}
    ok_reader = {"agent": "reader", "why": "ok", "key": agents.key_id(point_of(reader)), "attestation": "none"}
    both = {"admin_token": "Bearer a1", "orders_key": "k2"}
    add_broker("an allowed request with its secrets", both, [
        {"check": ok_deployer, "route": "admin", "decision": "allow"}, {"check": ok_deployer, "route": "orders", "decision": "allow"},
        {"check": ok_reader, "route": "admin", "decision": "allow"}, {"check": ok_reader, "route": "orders", "decision": "allow"},
        {"check": ok_deployer, "route": "other", "decision": "allow"}, {"check": ok_deployer, "route": "admin", "decision": "refuse"},
        {"check": ok_deployer, "route": "admin", "decision": "escalate"},
        {"check": {"agent": "invalid", "why": "bad-signature", "key": key, "attestation": "none"}, "route": "admin", "decision": "allow"},
        {"check": {"agent": "none", "why": "none"}, "route": "admin", "decision": "allow"},
        {"check": {"agent": "none", "why": "none"}, "route": "other", "decision": "allow"},
        {"check": {"agent": "invalid", "why": "unknown-key", "key": "e" * 64}, "route": "orders", "decision": "refuse"},
        {"check": None, "route": "unknown", "decision": "refuse"}, {"check": None, "route": "admin", "decision": "allow"}])
    add_broker("a secret the store lacks", {"admin_token": "Bearer a1"}, [
        {"check": ok_deployer, "route": "orders", "decision": "allow"}, {"check": ok_deployer, "route": "admin", "decision": "allow"}])
    add_broker("a store that cannot be read", None, [
        {"check": ok_deployer, "route": "admin", "decision": "allow"}, {"check": ok_deployer, "route": "admin", "decision": "refuse"},
        {"check": ok_deployer, "route": "other", "decision": "allow"}])
    return {"enrollments": enrollments, "bindings": bindings, "checks": checks, "brokers": brokers,
            "enrollment": enrollment().hex(), "binding": binding().hex()}


# ------------------------------------------------------------------ the gateway kind and its checks

def finding(found) -> list:
    out = []
    for where, message in found:
        out.append(["policy", None, message] if where is None else ["rule", where, message] if isinstance(where, int) else ["field", where, message])
    return out


def kind_cases(identity_part: dict, agent_part: dict) -> dict:
    from prismpath.ports.target import CANNOT_DECIDE, LARGER, NOT_LARGER
    images = agent_images()
    routes_cases = []

    def add_routes(name: str, body: bytes):
        try:
            read = dist_kind.read_routes(body)
            expect = {"entries": [[base, prefix, cls] for base, prefix, cls in read.entries], "classes": read.classes(), "digest": read.digest()}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        routes_cases.append({"name": name, "body": body.hex(), "expect": expect})

    from prismpath.reading.http_request import Routes
    table = lambda rows: Routes.from_doc({"routes": rows}).canonical()                 # noqa: E731
    add_routes("the demo routes", routes_body())
    add_routes("no routes", table([]))
    add_routes("a root prefix", table([{"match": "/*", "class": "all"}]))
    add_routes("a root path", table([{"match": "/", "class": "root"}]))
    add_routes("a capital kept lower", canon.canon2_bytes({"routes": [{"class": "a", "match": "/Admin/*"}]}))
    add_routes("not the canonical spelling", b'{"routes":[{"class":"a","match":"/a"}]}')
    add_routes("a pretty spelling", json.dumps({"routes": [{"class": "a", "match": "/a"}]}, indent=1).encode())
    for name, rows in [("a match that is not a path", [{"match": "a", "class": "a"}]), ("a double slash", [{"match": "/a//b", "class": "a"}]),
                       ("a trailing slash", [{"match": "/a/", "class": "a"}]), ("a star in the middle", [{"match": "/a/*/b", "class": "a"}]),
                       ("a class other", [{"match": "/a", "class": "other"}]), ("a class unknown", [{"match": "/a", "class": "unknown"}]),
                       ("a class with a capital", [{"match": "/a", "class": "A"}]), ("a path with a percent", [{"match": "/a%20", "class": "a"}]),
                       ("a path with an extra member", [{"match": "/a", "class": "a", "x": 1}]), ("a path of numbers", [{"match": 1, "class": "a"}]),
                       ("a class of 33", [{"match": "/a", "class": "a" * 33}]), ("a class of 32", [{"match": "/a", "class": "a" * 32}]),
                       ("a path with a dot", [{"match": "/a.b/c-d_e~f+g=h@i:j,k", "class": "a"}]), ("a path with a bracket", [{"match": "/a[", "class": "a"}])]:
        add_routes(name, canon.canon2_bytes({"routes": rows}))
    add_routes("an extra member", canon.canon2_bytes({"routes": [], "x": 1}))
    add_routes("not an object", canon.canon2_bytes([]))

    # the comparators (W1)
    comparators = []

    def compare(kind: str, name: str, active: bytes, staged: bytes):
        function = {"routes": dist_kind.compare_routes, "bundle": dist_kind.compare_bundles, "map": dist_kind.compare_maps,
                    "enrollment": dist_kind.compare_enrollments, "binding": dist_kind.compare_bindings}[kind]
        answer = {LARGER: "larger", NOT_LARGER: "not_larger", CANNOT_DECIDE: "cannot_decide"}[function(active, staged)]
        comparators.append({"kind": kind, "name": name, "active": active.hex(), "staged": staged.hex(), "expect": answer})

    org, second, other = Authority("example.org", "one"), Authority("example.org", "two"), Authority("other.test")
    plain = Authority("other.test", "plain", uris=())
    both = bundle_bytes({"example.org": sorted([b64(org.der), b64(second.der)]), "other.test": [b64(other.der)]})
    only_org = bundle_bytes({"example.org": [b64(org.der)]})
    compare("bundle", "a CA and a trust domain dropped", both, only_org)
    compare("bundle", "the same", both, both)
    compare("bundle", "a CA added", only_org, both)
    compare("bundle", "a CA moved to another trust domain", bundle_bytes({"example.org": [b64(plain.der)], "other.test": [b64(org.der)]}),
            bundle_bytes({"example.org": [b64(plain.der), b64(org.der)] if False else [b64(plain.der)], "other.test": [b64(org.der)]}))
    compare("bundle", "a CA moved between domains", bundle_bytes({"other.test": [b64(plain.der)]}), bundle_bytes({"example.org": [b64(plain.der)]}))
    compare("bundle", "a staged bundle that does not read", both, b"{}")
    compare("bundle", "an active bundle that does not read", b"{}", both)
    rows = [{"match": "spiffe://example.org/ops/admin", "class": "admin"}, {"match": "spiffe://example.org/ops/*", "class": "ops"},
            {"match": "spiffe://example.org/billing/*", "class": "billing"}]
    full = map_bytes(rows)
    compare("map", "the first entry dropped", full, map_bytes(rows[1:]))
    compare("map", "the last entry dropped", full, map_bytes(rows[:2]))
    compare("map", "a middle entry dropped", full, map_bytes(rows[:1] + rows[2:]))
    compare("map", "moved", full, map_bytes([rows[0], rows[2], rows[1]]))
    compare("map", "an entry added", full, map_bytes(rows + [{"match": "spiffe://a.test/*", "class": "a"}]))
    compare("map", "another class", full, map_bytes([dict(rows[0], **{"class": "ops"})] + rows[1:]))
    compare("map", "the same", full, full)
    compare("map", "everything dropped but one", full, map_bytes(rows[2:]))
    compare("map", "a prefix dropped under a longer one", map_bytes([rows[0], rows[1]]), map_bytes([rows[0]]))
    compare("map", "a longer one dropped under a prefix", map_bytes([rows[1], {"match": "spiffe://example.org/ops/x", "class": "x"}]), map_bytes([rows[1]]))
    compare("map", "a staged map that does not read", full, b"{}")
    compare("routes", "the same", routes_body(), routes_body())
    compare("routes", "another table", routes_body(), table([{"match": "/a", "class": "a"}]))
    compare("routes", "bytes that are not a table", b"x", b"x")
    compare("routes", "bytes that are not a table and differ", b"x", b"y")
    enrollment_body = bytes.fromhex(agent_part["enrollment"])
    reader_key = ec_key("agent reader")
    deployer_key = ec_key("agent deployer")
    expires = NOW + 86400

    def enrollment_of(rows, revoked=()):
        return canon.canon2_bytes({"agents": sorted((e.row() for e in rows), key=lambda r: (r["name"], r["key"])), "encoding": "canon/2",
                                   "format": agents.ENROLLMENT_FORMAT, "revoked": sorted(revoked)})

    deployer = agents.Enrolled("deployer", point_of(deployer_key), expires)
    reader = agents.Enrolled("reader", point_of(reader_key), expires)
    compare("enrollment", "the same", enrollment_body, enrollment_body)
    compare("enrollment", "a key dropped", enrollment_body, enrollment_of([deployer]))
    compare("enrollment", "a key added", enrollment_of([deployer]), enrollment_body)
    compare("enrollment", "a key that expires sooner", enrollment_body, enrollment_of([deployer, agents.Enrolled("reader", reader.key, expires - 1)]))
    compare("enrollment", "a key that expires later", enrollment_body, enrollment_of([deployer, agents.Enrolled("reader", reader.key, expires + 1)]))
    compare("enrollment", "a key given to another agent", enrollment_body, enrollment_of([deployer, agents.Enrolled("other", reader.key, expires)]))
    revoked_id = agents.key_id(point_of(ec_key("agent revoked")))
    compare("enrollment", "a revoked key dropped from the list", enrollment_of([deployer], [revoked_id]), enrollment_of([deployer]))
    compare("enrollment", "a key revoked", enrollment_of([deployer]), enrollment_of([deployer], [revoked_id]))
    compare("enrollment", "a key moved to the revoked list", enrollment_body, enrollment_of([deployer], [reader.key_id]))
    compare("enrollment", "a staged enrollment that does not read", enrollment_body, b"{}")
    binding_body = bytes.fromhex(agent_part["binding"])
    base = json.loads(binding_body)

    def binding_of(**changes):
        return canon.canon2_bytes({**base, **changes})

    compare("binding", "the same", binding_body, binding_body)
    compare("binding", "an agent with fewer roles", binding_body, binding_of(agents={"deployer": ["viewer"], "reader": ["viewer"]}))
    compare("binding", "an agent given a role", binding_of(agents={"deployer": ["viewer"], "reader": ["viewer"]}), binding_body)
    compare("binding", "an agent dropped", binding_body, binding_of(agents={"reader": ["viewer"]}))
    compare("binding", "an agent added", binding_of(agents={"reader": ["viewer"]}), binding_body)
    compare("binding", "a role with a pair dropped", binding_body, binding_of(roles={**base["roles"], "deploy": base["roles"]["deploy"][:1]}))
    compare("binding", "a role with a pair added", binding_of(roles={**base["roles"], "deploy": base["roles"]["deploy"][:1]}), binding_body)
    compare("binding", "a secret moved to another header", binding_body, binding_of(secrets={**base["secrets"], "admin_token": "x-other"}))
    compare("binding", "a secret dropped", binding_of(agents={}, roles={}), binding_of(agents={}, roles={}, secrets={}))
    compare("binding", "a staged binding that does not read", binding_body, b"{}")

    # what a release carries (ID3, section 13.3)
    refusals = []
    bodies_of = {"bundle": bytes.fromhex(identity_part["bundles"][0]["body"]), "map": bytes.fromhex(identity_part["maps"][0]["body"])}
    org_only_map = map_bytes([{"match": "spiffe://example.org/ops/*", "class": "ops"}])
    stranger_map = map_bytes([{"match": "spiffe://stranger.test/*", "class": "ops"}])
    route_body = routes_body()
    admin_binding = binding_body
    for policy_name in ("demo", "workload", "agent", "both", "extra", "missing"):
        for held_name, held in [
                ("nothing", {}), ("bundle and map", {"identity.bundle": bodies_of["bundle"], "identity.map": org_only_map}),
                ("map only", {"identity.map": org_only_map}), ("bundle only", {"identity.bundle": bodies_of["bundle"]}),
                ("a map naming a domain the bundle lacks", {"identity.bundle": bodies_of["bundle"], "identity.map": stranger_map}),
                ("an unreadable bundle", {"identity.bundle": b"{}", "identity.map": org_only_map}),
                ("an unreadable map", {"identity.bundle": bodies_of["bundle"], "identity.map": b"{}"}),
                ("enrollment and binding", {"identity.enrollment": enrollment_body, "identity.binding": admin_binding, "gateway.routes": route_body}),
                ("enrollment and binding without routes", {"identity.enrollment": enrollment_body, "identity.binding": admin_binding}),
                ("enrollment only", {"identity.enrollment": enrollment_body, "gateway.routes": route_body}),
                ("binding only", {"identity.binding": admin_binding, "gateway.routes": route_body}),
                ("a binding of a route the table lacks", {"identity.enrollment": enrollment_body, "identity.binding": admin_binding,
                                                           "gateway.routes": table([{"match": "/api/*", "class": "orders"}])}),
                ("a binding of an agent not enrolled", {"identity.enrollment": enrollment_of([deployer]), "identity.binding": admin_binding,
                                                         "gateway.routes": route_body}),
                ("an unreadable enrollment", {"identity.enrollment": b"{}", "identity.binding": admin_binding, "gateway.routes": route_body}),
                ("all four", {"identity.bundle": bodies_of["bundle"], "identity.map": org_only_map, "identity.enrollment": enrollment_body,
                              "identity.binding": admin_binding, "gateway.routes": route_body})]:
            held = dict(held)
            held.setdefault("gateway.routes", route_body)
            refusals.append({"policy": policy_name, "held": held_name, "image": images[policy_name].hex(),
                             "bodies": {name: body.hex() for name, body in sorted(held.items())},
                             "identity": dist_kind.identity_refusal(images[policy_name], held),
                             "agent": dist_kind.agent_refusal(images[policy_name], held)})

    # V11 of a gateway's policy.core
    policy_core = []
    pep = SimpleNamespace(kind="gateway", install=None)
    for name, image in sorted(images.items()):
        for label, claimed in [("its own hash", sha(image)), ("another hash", "ab" * 32)]:
            envelope = SimpleNamespace(policy_sha256=claimed, artifact="policy.core")
            policy_core.append({"name": f"{name} with {label}", "image": image.hex(), "policy_sha256": claimed,
                                "expect": dist_kind.check_policy_core(envelope, image, pep)})
    broken = [("not canon", b"{}"), ("not an image", canon.canon2_bytes({"a": 1})), ("empty", b""),
              ("an unknown target", canon.canon2_bytes({"fields": {"method_class": "category", "path_class": "category", "body_class": "category",
                                                                 "content_class": "category", "query": "category", "grant": "category",
                                                                 "http_reading_version": "int min=1 max=1"},
                                                       "format": "prismpath.core/1", "rules": [{"target": "nonsense", "when": ["cmp", "grant", "==", ["str", "none"]]}]})),
              ("a value outside the domain", canon.canon2_bytes({"fields": {"method_class": "category", "path_class": "category", "body_class": "category",
                                                                          "content_class": "category", "query": "category", "grant": "category",
                                                                          "http_reading_version": "int min=1 max=1"},
                                                                "format": "prismpath.core/1",
                                                                "rules": [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "fetch"]]}]})),
              ("a trailing line feed", images["demo"] + b"\n")]
    for name, image in broken:
        envelope = SimpleNamespace(policy_sha256=sha(image), artifact="policy.core")
        policy_core.append({"name": name, "image": image.hex(), "policy_sha256": sha(image),
                            "expect": dist_kind.check_policy_core(envelope, image, pep)})

    # derive: the bodies of a release from a manifest's files
    derives = []

    def add_derive(name: str, policy: str, files: dict):
        release = SimpleNamespace(image=images[policy], files=files)
        try:
            bodies = dist_kind.derive(release)
            expect = {"bodies": {key: value.hex() for key, value in sorted(bodies.items())}}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        derives.append({"name": name, "image": images[policy].hex(), "files": {key: value.hex() for key, value in sorted(files.items())},
                        "expect": expect})

    add_derive("routes only", "demo", {"routes": route_body})
    add_derive("no routes", "demo", {})
    add_derive("bad routes", "demo", {"routes": b"{}"})
    add_derive("identity files and a policy that reads workload", "workload", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": org_only_map})
    add_derive("identity files and a policy that does not", "demo", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": org_only_map})
    add_derive("a policy that reads workload and no identity files", "workload", {"routes": route_body})
    add_derive("a bad bundle", "workload", {"routes": route_body, "identity_bundle": b"{}", "identity_map": org_only_map})
    add_derive("a bad map", "workload", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": b"{}"})
    add_derive("a map naming a domain the bundle lacks", "workload", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": stranger_map})
    add_derive("a policy that reads agent", "agent", {"routes": route_body})
    add_derive("a policy that reads both", "both", {"routes": route_body, "identity_bundle": bodies_of["bundle"], "identity_map": org_only_map})

    # the checks `policy compile --target gateway` makes
    compile_checks = []

    def add_compile(name: str, image: bytes, values=None, points=()):
        compile_checks.append({"name": name, "image": image.hex(), "values": values or {}, "points": list(points),
                               "expect": finding(dist_kind.compile_checks(image, values or {}, points))})

    for name, image in sorted(images.items()):
        add_compile(f"the {name} policy", image)
    add_compile("a point named", images["demo"], points=["zone"])
    classes_ = {"method_class": list(("read", "write", "delete", "other", "unknown")), "body_class": ["none", "small", "large", "oversize", "unknown"]}
    add_compile("the listed values the reading gives", images["demo"], classes_)
    add_compile("a listed value that differs", images["demo"], {"method_class": ["read", "write"], "grant": ["none", "valid", "invalid", "expired"]})
    add_compile("a listed value out of order", images["demo"], {"query": ["present", "none", "unknown"]})
    add_compile("a list for a field with no classes", images["demo"], {"path_class": ["a"]})
    base_fields = {"method_class": "category", "path_class": "category", "body_class": "category", "content_class": "category",
                   "query": "category", "grant": "category", "http_reading_version": "int min=1 max=1"}

    def image_of(fields: dict, rules: list) -> bytes:
        return canon.canon2_bytes({"fields": fields, "format": "prismpath.core/1", "rules": rules})

    tests = [("a field the reading has not", {**base_fields, "colour": "category"}, [{"target": "allow", "when": ["cmp", "grant", "==", ["str", "valid"]]}]),
             ("a field declared as a bool", {**base_fields, "grant": "bool"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a field missing", {k: v for k, v in base_fields.items() if k != "grant"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a version the reading does not carry", {**base_fields, "http_reading_version": "int min=2 max=3"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a version with no bounds", {**base_fields, "http_reading_version": "int"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a version with bounds that are not numbers", {**base_fields, "http_reading_version": "int min=a max=b"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a version declared as a category", {**base_fields, "http_reading_version": "category"}, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a value outside the domain", base_fields, [{"target": "allow", "when": ["cmp", "method_class", "==", ["str", "fetch"]]},
                                                          {"target": "allow", "when": ["cmp", "query", "==", ["str", "present"]]},
                                                          {"target": "allow", "when": ["in", "grant", [["str", "none"], ["str", "maybe"]]]}]),
             ("a rule with a target the gateway does not act on", base_fields, [{"target": "route_x", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("an escalation", base_fields, [{"target": "escalate_175", "when": ["cmp", "method_class", "==", ["str", "read"]]}]),
             ("a refusal", base_fields, [{"target": "refuse_131", "when": ["cmp", "method_class", "==", ["str", "read"]]}])]
    for name, fields, rules in tests:
        try:
            image = image_of(fields, rules)
            add_compile(name, image)
        except Exception as error:             # noqa: BLE001 - an image the writer will not write is no case
            print("skipped", name, error)
    return {"routes": routes_cases, "comparators": comparators, "refusals": refusals, "policy_core": policy_core, "derive": derives,
            "compile": compile_checks}


# ------------------------------------------------------------------ sessions: a scripted client and service through a gateway

SESSION = "corpus"


class Service:
    """A scripted service: each request that arrives is recorded as the bytes received, and answered with the next
    scripted answer, as bytes, and the connection closed."""

    def __init__(self, answers: List[bytes], unix_path: Optional[str] = None):
        import socket
        import threading
        self.answers, self.seen, self.stopped = list(answers), [], False
        family = socket.AF_UNIX if unix_path else socket.AF_INET
        self.listener = socket.socket(family, socket.SOCK_STREAM)
        if unix_path:
            self.listener.bind(unix_path)
            import os
            os.chmod(unix_path, 0o600)
            self.port = None
        else:
            self.listener.bind(("127.0.0.1", 0))
            self.port = self.listener.getsockname()[1]
        self.listener.listen(8)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _read_request(self, connection) -> bytes:
        data = b""
        connection.settimeout(5)
        while b"\r\n\r\n" not in data:
            chunk = connection.recv(65536)
            if not chunk:
                return data
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value.strip() or 0)
        while len(rest) < length:
            chunk = connection.recv(65536)
            if not chunk:
                break
            rest += chunk
        return head + b"\r\n\r\n" + rest

    def _run(self):
        while not self.stopped:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                try:
                    request = self._read_request(connection)
                    self.seen.append(request)
                    answer = self.answers.pop(0) if self.answers else b""
                    connection.sendall(answer)
                except OSError:
                    pass

    def close(self):
        self.stopped = True
        try:
            self.listener.close()
        except OSError:
            pass


def talk(port: int, data: bytes, half_close: bool) -> bytes:
    import socket
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(data)
        if half_close:
            connection.shutdown(socket.SHUT_WR)
        connection.settimeout(3)
        out = b""
        try:
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                out += chunk
        except socket.timeout:
            pass
        return out


def without_path(response: bytes, path: Optional[str]) -> bytes:
    """The response with a temporary socket path named in its body written as SOCKET, and its Content-Length set again."""
    import re
    if not path or path.encode() not in response:
        return response
    head, separator, body = response.partition(b"\r\n\r\n")
    body = body.replace(path.encode(), b"SOCKET")
    return re.sub(rb"Content-Length: \d+", b"Content-Length: %d" % len(body), head, count=1) + separator + body


def without_date(response: bytes) -> bytes:
    import re
    return re.sub(rb"\r\nDate: [^\r]*", b"", response, count=1)


def fixed_home(home: Path) -> bytes:
    """A gateway home with the authority and instance keys of the corpus' fixed seeds, and the demo policy recorded."""
    from cryptography.hazmat.primitives import serialization
    from prismpath.gateway import cli as gateway_cli
    from prismpath.onion import home as onion_home
    import os
    onion_home.make_dir(home)
    for role, name in (("authority", "A"), ("instance", "I")):
        private = DIST.test_key(name)
        key_path, pub_path = onion_home.key_paths(home, role)
        key_path.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        pub_path.write_bytes(DIST.public_raw(private))
        os.chmod(key_path, 0o600)
        os.chmod(pub_path, 0o600)
    with open(os.devnull, "w") as quiet:
        assert gateway_cli.init(home, None, out=quiet) == 0
    return DIST.public_raw(DIST.test_key("A"))


def following_home(home: Path, setup: dict, image: bytes, table) -> list:
    """Make the gateway at `home` read its state as a home that follows a stream does, without a PEP: the policy, the route
    table, a grant verifier over a trust store, and the agent reader over the enrollment and binding come from `setup`.
    Returns the functions that put what was changed back."""
    from prismpath.onion import home as onion_home
    from prismpath.gateway import secret_store
    restores = []

    def patch(owner, name, value):
        held = getattr(owner, name)
        setattr(owner, name, value)
        restores.append(lambda: setattr(owner, name, held))

    patch(onion_home, "clock", lambda: NOW)
    patch(onion_home, "is_distributed", lambda home_: True)
    policy = onion_home.policy_of("gateway", image)
    pub = DIST.public_raw(DIST.test_key("A"))
    stream = setup["stream"]
    enrollment = dist_kind.read_agent_enrollment(setup["enrollment"])
    binding = dist_kind.read_agent_binding(setup["binding"])

    class Following:
        def __init__(self, home_, setting=None):
            self.state = dist_kind.State(policy, table, grants.Verifier(None, sha(image), trust=TrustStore.with_keys([pub]), stream=stream,
                                                                        clock=lambda: onion_home.clock()),
                                         {}, None, agents.Agents.from_docs(enrollment, binding, clock=lambda: onion_home.clock()))

        def current(self):
            return self.state

    patch(dist_kind, "Following", Following)
    if setup.get("secrets") is not None:
        secret_store.write(home, setup["secrets"])
    return restores


def session_cases() -> list:
    import http.client
    import threading
    from prismpath.gateway import proxy
    from prismpath.onion import home as onion_home
    image = policy_image()
    image_sha = sha(image)
    results = []

    def run(name: str, requests: list, answers: List[bytes], *, unix=False, options=None, policy=None, routes=None,
            home_setup=None, identity_setup=None, agent_setup=None):
        options = dict(options or {})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "home"
            fixed_home(home)
            if policy is not None:
                (home / onion_home.POLICY_FILE).write_bytes(policy)
                (home / onion_home.ATTESTATION_FILE).write_bytes(onion_home.attestation(home, policy, "gateway"))
            if home_setup:
                home_setup(home)
            socket_path = str(root / "service.sock") if unix else None
            service = Service(answers, socket_path)
            upstream = f"unix:{socket_path}" if unix else f"http://127.0.0.1:{service.port}"
            table = routes or _routes()
            patched = []
            if agent_setup is not None:
                patched = following_home(home, agent_setup, policy or image, table)
            identity_bodies = identity_setup["bodies"] if identity_setup else None
            identity_setting = identity.Setting.of(identity_setup["header"], identity_setup["front"]) if identity_setup else None
            gateway = proxy.Gateway(upstream, None if agent_setup is not None else table, home, session=SESSION,
                                    identity_setting=identity_setting, identity_bodies=identity_bodies, **options)
            if gateway.failure:
                raise SystemExit(f"{name}: {gateway.failure}")
            if agent_setup is None:
                gateway.grants.clock = lambda: NOW
            if gateway.identity is not None:
                object.__setattr__(gateway.identity, "clock", lambda: NOW)
            server = proxy.make_server(gateway, "127.0.0.1", 0)
            port = server.server_address[1]
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                exchanges = []
                for request in requests:
                    if request.get("before") == "unsafe-socket":
                        os_chmod(socket_path, 0o666)
                    raw = bytes.fromhex(request["raw"])
                    answer = talk(port, raw, request.get("half_close", False))
                    exchanges.append({"raw": request["raw"], "half_close": request.get("half_close", False),
                                      **({"before": request["before"]} if "before" in request else {}),
                                      "response": without_path(without_date(answer), socket_path).hex()})
                run_dir = home / "runs" / SESSION
                journal = (run_dir / "journal.jsonl").read_bytes() if (run_dir / "journal.jsonl").exists() else b""
                prefix = (run_dir / "journal.prefix").read_bytes() if (run_dir / "journal.prefix").exists() else b""
            finally:
                server.shutdown()
                server.server_close()
                service.close()
                for restore in reversed(patched):
                    restore()
            marker = f"127.0.0.1:{service.port}".encode() if service.port else None
            seen = [(request.replace(marker, b"UPSTREAM") if marker else request).hex() for request in service.seen]
        results.append({"name": name, "policy": (policy or image).hex(), "routes": table.canonical().hex(), "unix": unix,
                        "options": options, "answers": [answer.hex() for answer in answers],
                        **({"agents": {key: (value.hex() if isinstance(value, bytes) else value) for key, value in agent_setup.items()
                                       if key in ("enrollment", "binding", "secrets", "stream", "forward")}} if agent_setup else {}),
                        **({"identity": {"bundle": identity_setup["bodies"][0].hex(), "map": identity_setup["bodies"][1].hex(),
                                         "header": identity_setup["header"], "front": identity_setup["front"]}} if identity_setup else {}),
                        "exchanges": exchanges, "upstream_saw": seen, "journal": journal.hex(), "prefix": prefix.hex()})

    def os_chmod(path, mode):
        import os
        os.chmod(path, mode)

    def request(method="GET", target="/api/orders/7", headers=(), body=b"", version="HTTP/1.1", **extra) -> dict:
        headers = list(headers)
        if body and not any(name.lower() == "content-length" for name, _ in headers):
            headers.append(("Content-Length", str(len(body))))
        lines = [f"{method} {target} {version}".encode("latin-1")] + [f"{k}: {v}".encode("latin-1") for k, v in headers]
        raw = b"\r\n".join(lines) + b"\r\n\r\n" + body
        return {"raw": raw.hex(), **extra}

    def answer(status=200, reason="OK", headers=(("Content-Type", "text/plain"),), body=b"order", length=True) -> bytes:
        lines = [f"HTTP/1.1 {status} {reason}".encode()] + [f"{k}: {v}".encode() for k, v in headers]
        if length is True:
            lines.append(f"Content-Length: {len(body)}".encode())
        return b"\r\n".join(lines) + b"\r\n\r\n" + body

    def grant_for(home_key: bytes, paths, methods, now_start=START, ttl=7200, stream=grants.LOCAL_STREAM) -> str:
        """A grant header signed by the corpus' authority key, from the home's own key file."""
        body = grants.grant_body(paths, methods)
        raw = env.build("grant", body, stream=stream, seq=1, policy_sha256=image_sha, release=env.release_id([("grant", sha(body))]),
                        targets=("gateway",), not_before=now_start, expires=now_start + ttl)
        return grants._b64(env.seal(raw, [DIST.test_key("A")])) + "." + grants._b64(body)

    admin_grant = grant_for(b"", ["admin"], ["read"])
    write_grant = grant_for(b"", ["orders"], ["write"])
    expired_grant = grant_for(b"", ["admin"], ["read"], now_start=START - 99999, ttl=100)
    kept = (("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("ETag", '"v1"'), ("Last-Modified", "Mon, 01 Jan 2026 00:00:00 GMT"),
            ("Content-Language", "en"), ("Set-Cookie", "secret=1"), ("X-Internal", "1"), ("Server", "upstream"))
    json_body = b'{"id":7}'
    flow = [
        request(headers=[("Accept", "text/plain"), ("Cookie", "s=1"), ("Authorization", "Bearer x"), ("X-Other", "1"), ("User-Agent", "probe/1")]),
        request("POST", "/api/orders", [("Content-Type", "application/json")], json_body),
        request("POST", "/api/orders", [("Content-Type", "application/json"), ("X-PrismPath-Grant", write_grant)], json_body),
        request("GET", "/admin/users"),
        request("GET", "/admin/users", [("X-PrismPath-Grant", admin_grant), ("Accept-Language", "en")]),
        request("GET", "/admin/users", [("X-PrismPath-Grant", expired_grant)]),
        request("GET", "/admin/users", [("X-PrismPath-Grant", "not a grant")]),
        request("DELETE", "/api/orders/7"),
        request("HEAD", "/health"),
        request("GET", "/health?x=1&y=2"),
        request("GET", "/health?x=1%202"),
        request("OPTIONS", "/health"),
        request("GET", "/a/../b"),
        request("GET", "//health"),
        request("GET", "/%61dmin"),
        request("GET", "/ADMIN/users", [("X-PrismPath-Grant", admin_grant)]),
        request("PUT", "/api/orders/7", [("Content-Type", "application/json")], json_body),
        request("GET", "/health", [("Content-Length", "2000000")]),
        request("GET", "/health", [("Transfer-Encoding", "chunked")]),
        request("GET", "/health", [("Content-Length", "1"), ("Content-Length", "1")], b"x"),
        request("GET", "/health", [("Accept", "a"), ("Accept", "b")]),
        request("POST", "/api/orders", [("Content-Length", "10"), ("Content-Type", "application/json")], b"abc", half_close=True),
    ]
    head_only = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\n"
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n"
    until_close = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil close"
    answers = [answer(headers=kept, body=json_body), answer(201, "Created", kept, b"{}"), answer(headers=kept, body=b"users"), head_only, chunked,
               answer(299, "Weird", (("Content-Type", "text/plain"),), b"w"), answer(404, "Not Found", (), b"none"),
               answer(500, "Internal Server Error", (("Content-Type", "text/plain"),), b"boom"), until_close]
    run("the demo gateway over TCP", flow, answers)

    parser = [
        {"raw": b"GET /health HTTP/1.1\r\nAccept: x\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.0\r\n\r\n".hex()},
        {"raw": b"GET /health\r\n".hex(), "half_close": True},
        {"raw": b"GET /health HTTP/1.1".hex(), "half_close": True},
        {"raw": b"\r\n".hex()},
        {"raw": b"".hex(), "half_close": True},
        {"raw": b"FOO /health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"CONNECT /health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/2.0\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.2\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1 extra\r\n\r\n".hex()},
        {"raw": b"GET /health HTX/1.1\r\n\r\n".hex()},
        {"raw": b"GET  /health   HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\nAccept: lf\n\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nAccept: first\r\nNot a header\r\nContent-Type: application/json\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nAccept: folded\r\n continued\r\nUser-Agent:   spaced   \r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\n continued first\r\nAccept: x\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\n:novalue\r\nAccept: x\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nAccept: caf\xe9\r\n\r\n".hex()},
        {"raw": (b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n").hex()},
        {"raw": (b"GET /health HTTP/1.1\r\nAccept: " + b"a" * 70000 + b"\r\n\r\n").hex()},
        {"raw": (b"GET /health HTTP/1.1\r\n" + b"".join(b"X-%d: 1\r\n" % n for n in range(99)) + b"\r\n").hex()},
        {"raw": (b"GET /health HTTP/1.1\r\n" + b"".join(b"X-%d: 1\r\n" % n for n in range(100)) + b"\r\n").hex()},
        {"raw": b"GET /health HTTP/1.1\r\nX-PrismPath-Grant: a\r\nX-PrismPath-Grant: b\r\n\r\n".hex()},
        {"raw": b"get /health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"GET health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"GET *  HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"TRACE /health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"PATCH /api/orders/1 HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: 0\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: abc\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n".hex(), "half_close": True},
        {"raw": b"POST /api/orders HTTP/1.1\r\nContent-Length: 10\r\nContent-Type: application/json\r\n\r\n0123456789".hex()},
    ]
    plain = answer()
    run("the parser", parser, [plain] * len(parser))
    failures = [request(), request(), request(), request(), request("GET", "/health"), request("HEAD", "/health")]
    run("a service that fails", failures, [b"", b"nonsense", answer(body=b"abc").replace(b"Content-Length: 3", b"Content-Length: 10"),
                                           answer(body=b"x" * 200), answer(body=b"y" * 100), head_only],
        options={"max_response": 100})
    forwarded = [request(headers=[("X-Extra", "1"), ("X-Second", "2"), ("Accept", "a")]),
                 request(headers=[("x-extra", "1"), ("X-EXTRA", "2")])]
    run("headers named to be forwarded", forwarded, [plain, plain], options={"forward_headers": ["X-Extra", "accept"]})
    # a policy that reads the workload, behind a front proxy on loopback (ID6)
    org, other = Authority("example.org"), Authority("other.test")
    bundle = bundle_bytes({"example.org": [b64(org.der)], "other.test": [b64(other.der)]})
    mapping = map_bytes([{"match": "spiffe://example.org/ops/*", "class": "ops"}, {"match": "spiffe://example.org/billing/*", "class": "billing"}])
    mid = org.intermediate()
    workload_requests = [
        request(headers=[("X-Client-Cert", pem_header(org.leaf("/ops/a")))]), request(headers=[("X-Client-Cert", pem_header(org.leaf("/billing/a")))]),
        request(headers=[("X-Client-Cert", pem_header(mid.leaf("/ops/b"), mid.cert))]), request(),
        request(headers=[("X-Client-Cert", pem_header(org.leaf("/web")))]), request(headers=[("X-Client-Cert", pem_header(other.leaf("/ops/a")))]),
        request(headers=[("X-Client-Cert", "garbled")]), request(headers=[("X-Client-Cert", pem_header(org.leaf("/ops/a"))), ("X-Client-Cert", pem_header(org.leaf("/ops/a")))]),
        request(headers=[("X-Client-Cert", pem_header(org.leaf("/ops/a")) + "%FF")]),
        request(headers=[("X-Client-Cert", pem_header(org.leaf("/ops/c", start=-7200, end=-60)))])]
    run("a policy that reads the workload", workload_requests, [plain] * 4, policy=agent_images()["workload"],
        identity_setup={"bodies": (bundle, mapping), "header": "X-Client-Cert", "front": ["127.0.0.1"]})
    run("a certificate header from a peer that is not the front proxy", workload_requests[:2], [plain] * 2, policy=agent_images()["workload"],
        identity_setup={"bodies": (bundle, mapping), "header": "X-Client-Cert", "front": ["192.0.2.7"]})
    # a policy that reads the agent, in a home that follows a stream: the signature of a request, the secrets attached
    deployer_key, reader_key, stranger_key = ec_key("agent deployer"), ec_key("agent reader"), ec_key("agent stranger")
    expires = NOW + 86400
    agent_enrollment = canon.canon2_bytes({"agents": sorted((entry.row() for entry in (
        agents.Enrolled("deployer", point_of(deployer_key), expires), agents.Enrolled("reader", point_of(reader_key), expires))),
        key=lambda row: (row["name"], row["key"])), "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []})
    agent_binding = canon.canon2_bytes({
        "agents": {"deployer": ["deploy", "viewer"], "reader": ["viewer"]}, "encoding": "canon/2", "format": agents.BINDING_FORMAT,
        "roles": {"deploy": [{"route": "admin", "secret": "admin_token"}, {"route": "orders", "secret": "orders_key"}],
                  "viewer": [{"route": "admin", "secret": "admin_token"}]},
        "secrets": {"admin_token": "authorization", "orders_key": "x-orders-key"}})
    source = (POLICY_DIR / "demo.rules.md").read_text(encoding="utf-8")
    both_agents = policy_source.compile_source(source.split("---\n## ")[0].replace("field.grant: category", "field.grant: category\nfield.agent: category")
                                               + "---\n## core_decision\n-> refuse gateway:request-refused: when agent == \"invalid\" or path_class == \"unknown\" or method_class == \"unknown\" or body_class in [\"unknown\", \"oversize\"]"
                                               "\n-> allow: when agent in [\"deployer\", \"reader\"] and method_class == \"read\" and body_class == \"none\"\n"
                                               "-> allow: when path_class == \"other\" and method_class == \"read\" and body_class == \"none\"\n"
                                               "-> refuse gateway:request-refused: always\n")
    both_agents = both_agents[:-1] if both_agents.endswith(b"\n") else both_agents

    def signed(key, method="GET", target="/admin/x", body=b"", created=NOW, nonce_="a1b2c3d4e5f6a7b8", headers=(), **kw):
        value = signed_header(key, method, target, body, created, nonce_, **kw)
        return request(method, target, list(headers) + [(agents.HEADER, value)], body)

    agent_requests = [
        signed(deployer_key, headers=[("Authorization", "spoofed"), ("Accept", "text/plain")]),
        signed(deployer_key, "GET", "/api/orders/7", nonce_="b" * 16, headers=[("X-Orders-Key", "spoofed")]),
        signed(deployer_key, "GET", "/health", nonce_="c" * 16),
        request("GET", "/admin/x"),
        signed(reader_key, "GET", "/admin/x", nonce_="d" * 16),
        signed(reader_key, "GET", "/api/orders/7", nonce_="e" * 16),
        signed(deployer_key, nonce_="a1b2c3d4e5f6a7b8"),
        signed(deployer_key, nonce_="f" * 16, created=NOW - 40),
        signed(stranger_key, nonce_="g" * 16),
        signed(deployer_key, nonce_="h" * 16, signature_of=b"other"),
        request("GET", "/admin/x", [(agents.HEADER, "keyid=nonsense")]),
        request("GET", "/admin/x", [(agents.HEADER, "a"), (agents.HEADER, "b")]),
        signed(deployer_key, "GET", "/admin/y", nonce_="i" * 16),
        signed(reader_key, "GET", "/health", nonce_="j" * 16)]
    echo = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nBearer a1"
    agent_answers = [plain, plain, plain, echo, plain, plain]
    agent_setup = {"enrollment": agent_enrollment, "binding": agent_binding, "stream": "gateway/demo",
                   "secrets": {"admin_token": "Bearer a1", "orders_key": "k-orders-2"}}
    run("a policy that reads the agent", agent_requests, agent_answers, policy=both_agents, agent_setup=agent_setup,
        options={"forward_headers": ["authorization", "x-orders-key"]})
    run("a secret store that lacks a secret", agent_requests[:3], [plain] * 3, policy=both_agents,
        agent_setup=dict(agent_setup, secrets={"admin_token": "Bearer a1"}), options={"forward_headers": ["authorization"]})
    run("no secret store", agent_requests[:3], [plain] * 3, policy=both_agents, agent_setup=dict(agent_setup, secrets=None))
    run("over a unix socket", flow[:2] + flow[8:10] + flow[3:5], [plain] * 6, unix=True)
    run("over a unix socket that others can open", [flow[0], dict(flow[0], before="unsafe-socket"), flow[0]], [plain, plain, plain], unix=True)
    return results


def main() -> None:
    corpus = {"format": FORMAT, "note": __doc__.split("\n\n")[0], "now": NOW, "grants": grant_cases(), "identity": identity_cases(),
              "agents": agent_cases(), "sessions": session_cases()}
    corpus["kind"] = kind_cases(corpus["identity"], corpus["agents"])
    OUT.write_text(json.dumps(corpus, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    counts = {name: ({part: len(items) for part, items in section.items() if isinstance(items, list)} if isinstance(section, dict) else len(section))
              for name, section in corpus.items() if isinstance(section, (dict, list))}
    print(f"{OUT}: {counts}")


if __name__ == "__main__":
    main()
