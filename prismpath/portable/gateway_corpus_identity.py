# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The identity section of the gateway corpus: SPIFFE IDs, identity maps and bundles, and the workload a client certificate
header reads as."""
from __future__ import annotations

import base64
from types import SimpleNamespace
from prismpath import canon
from prismpath.gateway import dist_kind
from prismpath.distribution.kinds import BAD_FORMAT
from prismpath.gateway import identity
from prismpath.portable.gateway_corpus_common import Authority, NOW, b64, bundle_bytes, ec_key, make_cert, map_bytes, pem_header


SPIFFE_IDS = ["spiffe://example.org/billing/api", "spiffe://example.org", "spiffe://example.org/", "spiffe://Example.org/a",
              "spiffe://example.org/a/b/c", "spiffe://example.org/a//b", "spiffe://example.org/a/", "spiffe://example.org/./a",
              "spiffe://example.org/../a", "spiffe://example.org/a/..", "spiffe://example.org/a%41", "spiffe://example.org:80/a",
              "spiffe://user@example.org/a", "spiffe://example.org/a?x", "spiffe://example.org/a#x", "spiffe://example.org/a b",
              "spiffe:///a", "spiffe://", "spiffe:/example.org/a", "SPIFFE://example.org/a", "http://example.org/a",
              "spiffe://exa_mple.org/a", "spiffe://example.org/A_b-c.d", "spiffe://" + "a" * 255 + "/x",
              "spiffe://" + "a" * 256 + "/x", "spiffe://example.org/" + "a" * 2030, "spiffe://example.org/" + "a" * 2040,
              "spiffe://caf\u00e9.org/a", "spiffe://example.org/caf\u00e9", "", "spiffe://example.org/a\n", "spiffe://a.b/c.d"]


def _identity_cases_part1(context):
    """Part 1 of `identity_cases`: what it builds goes on the shared context."""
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
    context.add_bundle = add_bundle
    context.add_map = add_map
    context.bundles = bundles
    context.dns_san = dns_san
    context.ids = ids
    context.leaf_der = leaf_der
    context.maps = maps
    context.name = name
    context.no_constraints = no_constraints
    context.no_sign = no_sign
    context.org = org
    context.other = other
    context.parsed = parsed
    context.path_san = path_san
    context.plain = plain
    context.rogue = rogue
    context.row = row
    context.rows = rows
    context.serialization = serialization
    context.spiffe = spiffe
    context.stranger = stranger
    context.text = text
    context.two_sans = two_sans
    context.wrong_san = wrong_san
    context.x509 = x509


def _identity_cases_part2(context):
    """Part 2 of `identity_cases`: what it builds goes on the shared context."""
    add_bundle, bundles, dns_san, no_constraints, no_sign, org, other, path_san, rogue, two_sans, wrong_san, x509 = context.add_bundle, context.bundles, context.dns_san, context.no_constraints, context.no_sign, context.org, context.other, context.path_san, context.rogue, context.two_sans, context.wrong_san, context.x509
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
    bundles.append({"name": "not an object", "body": canon.canon2_bytes([]).hex(), "expect": {"cause": BAD_FORMAT}})
    bundles.append({"name": "an extra member", "body": canon.canon2_bytes(
        {"domains": {"example.org": [b64(org.der)]}, "encoding": "canon/2", "format": identity.BUNDLE_FORMAT, "x": 1}).hex(),
        "expect": {"cause": BAD_FORMAT}})
    bundles.append({"name": "not canon", "body": b'{"domains": {}}'.hex(), "expect": {"cause": BAD_FORMAT}})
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
    context.add_read = add_read
    context.bundle = bundle
    context.entry = entry
    context.good = good
    context.header_name = header_name
    context.mapping = mapping
    context.mid = mid
    context.reads = reads


def identity_cases() -> dict:
    context = SimpleNamespace()
    _identity_cases_part1(context)
    _identity_cases_part2(context)
    add_read, bundles, good, maps, org, other, reads, rogue, serialization, spiffe, stranger = context.add_read, context.bundles, context.good, context.maps, context.org, context.other, context.reads, context.rogue, context.serialization, context.spiffe, context.stranger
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
