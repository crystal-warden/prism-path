# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""`prismpath dist rotate` and `prismpath dist sign`, and the sealing of a trust statement (spec-policy-distribution.md,
sections 10 and 11). `trust_statement` seals a revocation list or a rotation on `@trust` at the next trust sequence
and writes it beside its body. `rotate` also sets the authority threshold when asked (O5), and `sign` adds signatures
to a sealed envelope, so a threshold above one is met one key at a time (S4). `add_parsers` takes the `<action>`
group of `prismpath dist` and the shared trust flags, so the commands are registered in one place (`cli.py`).
"""
from __future__ import annotations

import json
import os
import sys
import time
from typing import Optional

from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution import kinds
from prismpath.distribution.kinds import Refused
from prismpath.distribution.seal import build_sealed, held_controller


def add_parsers(commands, add_trust_args) -> None:
    """`rotate` and `sign` under the `dist` command's action group. `add_trust_args` adds the flags every trust
    statement takes (`--seq`, `--target`, `--key`, `--held`, `--not-before`, `--out`)."""
    rotate = commands.add_parser('rotate', help='seal a key rotation, signed by a trusted key and the new one')
    rotate.add_argument('--new', required=True, metavar='PEM', help='the new authority private key')
    rotate.add_argument('--retire', default='', metavar='KEY_ID', help='a trusted key id to retire')
    rotate.add_argument('--threshold', type=int, default=None,
                        help='the authority threshold the rotation sets, 1 to 4; without it the threshold stays (O5)')
    add_trust_args(rotate)
    rotate.set_defaults(func=rotate_cmd)

    sign = commands.add_parser('sign', help='add a signature to a sealed envelope, so an authority threshold above one '
                                            'is met one key at a time (S4)')
    sign.add_argument('--sealed', required=True, metavar='FILE', help='the sealed envelope to co-sign')
    sign.add_argument('--key', action='append', required=True, metavar='PEM', help='an authority private key (repeatable)')
    sign.add_argument('--out', required=True, metavar='FILE', help='the envelope with the added signatures')
    sign.set_defaults(func=sign_cmd)


def _fail(cause: str, detail: str = "") -> int:
    print(f"refused: {cause}" + (f": {detail}" if detail else ""), file=sys.stderr)
    return 1


def _signers(paths) -> list:
    from prismpath.onion import keys
    return [keys.load_signer(path) for path in paths]


def trust_statement(args, artifact: str, body: bytes, signers: list) -> int:
    controller = held_controller(args.held)
    if artifact == "trust.revocation" and set(kinds.read_revocation(body)["keys"]) & controller.install_key_ids():
        return _fail("dist:rotation-invalid", "a revocation list never names an install or an operator key id (IS7)")
    if artifact == "trust.rotation":
        added = env.key_id(bytes.fromhex(kinds.read_rotation(body)["add"]))
        if added in controller.retired_authority() | controller.install_key_ids():
            return _fail("dist:rotation-invalid", "the rotation adds a key that was retired or is held in another "
                                                  "role (K4)")
    targets = args.target or sorted({anchor["target"] for anchor in controller.anchors.values()})
    if not targets:
        return _fail("dist:target-mismatch", "the controller serves no stream, so name --target")
    seq = args.seq if args.seq is not None else controller.trust_seq() + 1
    try:
        sealed = build_sealed(artifact, body, stream=env.TRUST_STREAM, seq=seq, targets=targets, signers=signers,
                              not_before=args.not_before or int(time.time()), expires=0, held=args.held)
    except Refused as refused:
        return _fail(refused.cause, str(refused))
    canon.atomic_write_bytes(args.out, sealed)
    body_path = os.path.splitext(args.out)[0] + ".body"
    canon.atomic_write_bytes(body_path, body)
    print(json.dumps({"sealed": args.out, "body": body_path, "seq": seq,
                      "envelope_id": env.envelope_id(env.unseal(sealed)[0])}, indent=1, sort_keys=True))
    return 0


def rotation_body(new_private, retire: str = "", threshold: Optional[int] = None) -> bytes:
    """The canon/2 body of a rotation that adds the public key of `new_private` and retires the key id `retire`. With
    `threshold` it sets the authority threshold (O5). Without, the member is left out and the bytes are the older ones."""
    from prismpath.onion import keys
    doc = {canon.ENCODING_KEY: canon.CANON2, "format": kinds.ROTATION_FORMAT,
           "add": keys.public_raw_of(new_private).hex(), "retire": retire}
    if threshold is not None:
        doc["threshold"] = threshold
    return canon.canon2_bytes(doc)


def rotate_cmd(args) -> int:
    new = _signers([args.new])[0]
    body = rotation_body(new, args.retire, args.threshold)
    try:
        kinds.read_rotation(body)
    except Refused as refused:
        return _fail(refused.cause, str(refused))
    return trust_statement(args, "trust.rotation", body, _signers(args.key) + [new])


def sign_cmd(args) -> int:
    try:
        with open(args.sealed, "rb") as handle:
            sealed = env.cosign(handle.read(), _signers(args.key))
    except Refused as refused:
        return _fail(refused.cause, str(refused))
    canon.atomic_write_bytes(args.out, sealed)
    print(json.dumps({"sealed": args.out, "signatures": len(env.unseal(sealed)[1]),
                      "envelope_id": env.envelope_id(env.unseal(sealed)[0])}, indent=1, sort_keys=True))
    return 0
