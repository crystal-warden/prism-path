# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What the gateway corpus generators share: the fixed keys, the deterministic certificates, the signed headers, the policies and
the route table the cases are made from (see gen_gateway_corpus.py)."""
from __future__ import annotations

import base64
import datetime
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath import canon  # noqa: E402
from prismpath import kinds_builtin  # noqa: E402
from prismpath.gateway import agents  # noqa: E402
from prismpath.gateway import identity  # noqa: E402
from prismpath.kernel import policy_source  # noqa: E402

kinds_builtin.load()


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
    return demo_routes().canonical()


def demo_routes():
    from prismpath.reading.http_request import Routes
    return Routes.load(POLICY_DIR / "demo.routes.json")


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


def b64url(raw: bytes) -> str:
    """The URL safe base64 of `raw` without padding, which is how a grant header spells its two parts."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def sign_deterministically(key, message: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def key_bytes_of(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def signed_header(key, method, target, body, created, nonce, *, keyid=None, signature_of=None) -> str:
    keyid = keyid or agents.key_id(key_bytes_of(key))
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


def finding(found) -> list:
    out = []
    for where, message in found:
        out.append(["policy", None, message] if where is None else ["rule", where, message] if isinstance(where, int) else ["field", where, message])
    return out
