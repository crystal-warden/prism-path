#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Provision a staged cFS build with the app's keys, its trust anchor and a boot release.

    python -m integrations.cfs.ground.provision --exe-dir <cFS>/build-native_std/exe/cpu1 --keys KEYS [--threshold K]

It makes (when absent) the test keys a core run and a distribution stream name, with the repository's own
generators (`prismpath.ledgers.core_evidence.ensure_keys`, `root_statement.keygen`): the authority key, which says
which policy may run, the instance key, which signs what the app recorded and every state record it sends, the
controller key the anchor names (K6), and two install keys, `install1` and `install2`, which sign the bounds
(section 21). Into the build's `cf/` it writes

  pp_authority.pub   the authority's raw 32 byte public key, the key the core run's image attestations are under
  pp_instance.key    the instance key's raw 32 byte Ed25519 seed
  pp_trust.anchor    the trust anchor of P2 step 3, `prismpath.dist-trust/2` (`anchor_document`): the authority key,
                     the controller key, `fresh` 0, the target kind `cfs` and the stream, and the `install` member
                     with the install keys at threshold 2, whose domain is the SHA-256 of the app's layout document
                     (CL4, AF10)
  pp_bring0.pps ...  the ceiling and the action floor the caller gives (`--ceiling-table`, `--floor-table`), signed
                     by both install keys, which the app takes with the anchor (P2 step 3). The app is built with a
                     layout, so it takes no release until it holds both (IS3). Without them it says so and writes none
  pp_boot0.pps,      the boot release: the example table's widening statement and its sealed envelope with the
  pp_boot1.pps       table's image attestation, which the app stages and commits as if offered when it starts with
                     no release active (a first start, or after a lost record under MINIMUM; a power on reset of a
                     provisioned app reads its record from its file and carries on)

`--threshold K` makes the anchor trust K authority keys (`authority`, then `authority2` to `authorityK`, made when absent) and
require K of them on every release, as `prismpath dist anchor --threshold` does. All K sign the boot release, so a fleet
provisioned at K above 1 admits it at once. The bounds are signed by the install keys, whose threshold is the install
threshold and not this one. K is 1 to 4.

and signs `cf/pp_app_policy.tbl` in place (integrations/cfs/ground/table.py), which the app no longer loads at start.
The ground keeps `KEYS`, and pins its `authority.pub` and `instance.pub` when it verifies a downlinked run.

These are test keys in a file system the flight software can read. A mission builds the anchor into its boot image
and provisions the instance key per vehicle in protected storage; nothing here is a deployment's key.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from integrations.cfs.ground import table
from prismpath.ledgers import core_evidence


def instance_seed(instance_key: Path) -> bytes:
    """The raw 32 byte seed of an instance key (PKCS8 PEM), the form Monocypher signs with."""
    from cryptography.hazmat.primitives import serialization as ser
    private = ser.load_pem_private_key(Path(instance_key).read_bytes(), password=None)
    return private.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())


ANCHOR_FORMAT = "prismpath.dist-trust/2"
MAX_AUTHORITY_KEYS = 4                              # S4: the most authority keys one anchor holds


def anchor_document(authority_publics, *, controller_public: bytes, stream: str, target: str = "cfs",
                    install_publics=(), threshold: int = 2, operator_publics=(), seq: int = 0,
                    domain: str = "", authority_threshold: int = 1) -> bytes:
    """The trust anchor of P4, `prismpath.dist-trust/2`, in canon/2: the authority keys (every entry in the role
    `authority`), the threshold of S4 as `authority_threshold` (`threshold` is the install threshold), the controller key (K6), `fresh` 0, the PEP's target kind and stream, and,
    when install keys are given, the `install` member with those keys, their threshold, the operator keys, the
    install trust sequence and the hash of the reading domain the PEP was built with (CL4)."""
    from prismpath import canon
    if not 1 <= authority_threshold <= len(authority_publics) <= MAX_AUTHORITY_KEYS:
        raise ValueError(f"an anchor holds 1 to {MAX_AUTHORITY_KEYS} authority keys at a threshold from 1 to their number (S4)")
    keys = {canon.sha256_hex(bytes(raw)): {"public": bytes(raw).hex(), "role": "authority"} for raw in authority_publics}
    doc = {"controller": bytes(controller_public).hex(), "encoding": "canon/2", "format": ANCHOR_FORMAT, "fresh": 0,
           "keys": keys, "stream": stream, "target": target, "threshold": authority_threshold}
    if install_publics:
        if not 1 <= threshold <= len(install_publics) <= 4 or len(operator_publics) > 4 or len(domain) != 64:
            raise ValueError("an install member holds 1 to 4 install keys at a threshold from 1 to their number, at "
                             "most 4 operator keys and the SHA-256 of the domain (P4, IS11)")
        doc["install"] = {"domain": domain, "keys": sorted(bytes(raw).hex() for raw in install_publics),
                          "operators": sorted(bytes(raw).hex() for raw in operator_publics), "seq": seq,
                          "threshold": threshold}
    roles = [canon.sha256_hex(bytes(raw)) for raw in (*authority_publics, controller_public, *install_publics,
                                                       *operator_publics)]
    if len(set(roles)) != len(roles):
        raise ValueError("no key is held in two roles (K4)")
    return canon.canon2_bytes(doc)


def app_layout(monitor_stale: int = 0) -> list:
    """The app's layout labels as (register, name, role, min, max, stale) rows, from its layout header, the monitor's field
    independent with the build's staleness bound and the proposer's in a build with no monitor (AF10)."""
    from integrations.cfs.prismpath_app.policy import gen_image
    roles = {"COMMAND": table.COMMAND, "PARAMETER": table.PARAMETER, "INDEPENDENT": table.INDEPENDENT,
             "PROPOSER": table.PROPOSER}
    rows = []
    for reg, name, _kind, _off, _width, low, high, role in gen_image.layout_rows():
        role = roles[role]
        if role == table.INDEPENDENT and monitor_stale == 0:
            role = table.PROPOSER
        rows.append((reg, name, role, low, high, monitor_stale if role == table.INDEPENDENT else 0))
    return rows


def domain(monitor_stale: int = 0) -> str:
    """CL4 on cfs: the domain the app was built for is its layout, so the anchor names its layout document's hash."""
    import hashlib
    return hashlib.sha256(table.layout_document(app_layout(monitor_stale))).hexdigest()


def public_raw(private) -> bytes:
    from cryptography.hazmat.primitives import serialization as ser
    return private.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def boot_release(data: bytes, authority_keys, *, seq: int = 1, stream: str = table.STREAM, now: int = None,
                 days: int = 365) -> list:
    """The statement files of a first release of the table `data`: its widening statement, then its envelope with the
    table's image attestation. Both are signed by every key in `authority_keys` (S4, as many as the anchor's
    threshold needs). Its `not_before` is 0, so a vehicle whose clock has not been set yet (a cFE that counts from its
    epoch) still admits it, and it expires `days` after the ground's `now`."""
    import time
    from prismpath.hotswap import policy_pack
    now = int(time.time()) if now is None else now
    sealed = table.seal_table(data, [policy_pack._load_private(str(key)) for key in authority_keys], seq=seq, stream=stream,
                              not_before=0, expires=now + 86400 * days, widens=True, froms=[])
    return [table.statement_file(*sealed[0]), table.statement_file(*sealed[1], table.image_sig(data))]


INSTALL_KEYS = ("install1", "install2")             # section 21: the test install keys, at threshold 2


def floor_table(command: int) -> bytes:
    """AF9: the body of a narrow action floor for the app, a `cfs.table` that allows the command class `command` with
    both of its parameters bounded and nothing else."""
    from integrations.cfs.prismpath_app.policy import gen_image
    from prismpath.kernel import canon2
    fields = {name: "bool" if kind != "INT" else f"int min={low} max={high}"
              for _reg, name, kind, _off, _width, low, high, _role in gen_image.layout_rows()}

    def cmp(field: str, op: str, value: int) -> list:
        return ["cmp", field, op, ["num", value]]
    rule = {"target": "allow", "when": ["and", cmp("cmd_class", "==", command), cmp("slew_deg", ">=", 0),
                                        cmp("slew_deg", "<=", 10), cmp("thrust_pct", ">=", 0),
                                        cmp("thrust_pct", "<=", 10)]}
    core = canon2.dumps({"fields": fields, "format": "prismpath.core/1", "rules": [rule]})
    return table.body_of(table.pack(gen_image.build(core)))


def bounds(keys: Path, ceiling_tables, floor: bytes, *, stream: str = table.STREAM, monitor_stale: int = 0,
           seq: int = 1) -> list:
    """IS3, CL1, AF10: the statement files of a ceiling that lists the table bodies `ceiling_tables` and `floor`, and of
    the action floor `floor`, a `cfs.table` body that names the app's layout and command register, each at install
    sequence `seq` and signed by both install keys in `keys`. Their `not_before` is 0, as the boot release's is."""
    from integrations.cfs import dist_kind  # noqa: F401  (registers the cfs kind, whose table floor is read to name its purposes)
    from prismpath.distribution import floor as floors, install, kinds
    from prismpath.hotswap import policy_pack
    signers = [policy_pack._load_private(str(Path(keys) / f"{name}.key")) for name in INSTALL_KEYS]
    import hashlib
    layout = hashlib.sha256(table.layout_document(app_layout(monitor_stale))).hexdigest()
    command = next(reg for reg, _name, role, *_rest in app_layout(monitor_stale) if role == table.COMMAND)
    pairs = install.seal_set(install.CEILING, {kinds.POLICY_LIST: install.ceiling_body([*ceiling_tables, floor])},
                             stream=stream, seq=seq, target="cfs", signers=signers)
    # the app holds the floor to AF9 and AF10 against the layout it is built with, which the hash names
    pairs += install.seal_set(install.FLOOR, {"cfs.table": floor}, stream=stream, seq=seq, target="cfs",
                              signers=signers, widens=True, check=False,
                              purpose=floors.default_purposes("cfs", {"cfs.table": floor}, "safe"),
                              metas={"cfs.table": {"command": command, "layout": layout}})
    return [table.statement_file(sealed, body) for sealed, body in pairs]


def provision(exe_dir: Path, keys: Path, *, stream: str = table.STREAM, monitor_stale: int = 0,
              operator_publics=(), boot: bool = True, now: int = None, ceiling_tables=(),
              floor: bytes = None, authority_threshold: int = 1) -> dict:
    """Provision the build at `exe_dir` with the keys in `keys`, made when absent. The app takes the ceiling that lists
    `ceiling_tables` and `floor`, and the action floor `floor`, with the anchor. It invents no bounds, so without
    `floor` it brings none and says the app takes no release until they arrive (IS3). `authority_threshold` K above 1
    makes the anchor trust K authority keys, `authority` and the K minus 1 named `authority2` and up, made when absent."""
    from prismpath.ledgers import root_statement
    if not 1 <= authority_threshold <= MAX_AUTHORITY_KEYS:
        raise ValueError(f"the authority threshold is 1 to {MAX_AUTHORITY_KEYS} (S4)")
    keys = Path(keys)
    authority_key, authority_pub, instance_key, _instance_pub = core_evidence.ensure_keys(keys)
    for name in ("controller", *INSTALL_KEYS):
        if not (keys / f"{name}.pub").exists():
            root_statement.keygen(str(keys), name)
    install_publics = [(keys / f"{name}.pub").read_bytes() for name in INSTALL_KEYS]
    extra_authorities = [f"authority{number}" for number in range(2, authority_threshold + 1)]
    for name in extra_authorities:
        if not (keys / f"{name}.pub").exists():
            root_statement.keygen(str(keys), name)
    authority_keys = [authority_key] + [keys / f"{name}.key" for name in extra_authorities]
    authority_publics = [authority_pub.read_bytes()] + [(keys / f"{name}.pub").read_bytes() for name in extra_authorities]
    cf = Path(exe_dir) / "cf"
    (cf / "pp_authority.pub").write_bytes(authority_pub.read_bytes())
    seed = cf / "pp_instance.key"
    seed.write_bytes(instance_seed(instance_key))
    seed.chmod(0o600)
    anchor = anchor_document(authority_publics, controller_public=(keys / "controller.pub").read_bytes(),
                             stream=stream, install_publics=install_publics, threshold=len(INSTALL_KEYS),
                             operator_publics=operator_publics, domain=domain(monitor_stale),
                             authority_threshold=authority_threshold)
    (cf / "pp_trust.anchor").write_bytes(anchor)
    for old in cf.glob("pp_bring*.pps"):
        old.unlink()
    brought = []
    if floor is not None:
        for k, data in enumerate(bounds(keys, ceiling_tables, floor, stream=stream, monitor_stale=monitor_stale)):
            (cf / f"pp_bring{k}.pps").write_bytes(data)
            brought.append(str(cf / f"pp_bring{k}.pps"))
    else:
        print("warning: no ceiling and action floor given, so the app takes no release until they arrive (IS3)",
              file=sys.stderr)
    tbl = cf / "pp_app_policy.tbl"
    tbl.write_bytes(table.signed_file(tbl.read_bytes(), authority_key))
    for k in range(2):
        (cf / f"pp_boot{k}.pps").unlink(missing_ok=True)
    if boot:
        for k, data in enumerate(boot_release(table.split(tbl.read_bytes())[1], authority_keys, stream=stream, now=now)):
            (cf / f"pp_boot{k}.pps").write_bytes(data)
    return {"authority": str(cf / "pp_authority.pub"), "instance": str(seed), "table": str(tbl),
            "anchor": str(cf / "pp_trust.anchor"), "bounds": brought}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--exe-dir", type=Path, required=True, help="the staged cpu1 directory (holds core-cpu1)")
    parser.add_argument("--keys", type=Path, required=True, help="the ground's key directory (made when absent)")
    parser.add_argument("--ceiling-table", type=Path, action="append", default=[], metavar="TBL",
                        help="a signed table file the ceiling lists, repeatable")
    parser.add_argument("--floor-table", type=Path, default=None, metavar="TBL",
                        help="the signed table file of the action floor, which the ceiling lists too")
    parser.add_argument("--threshold", type=int, default=1,
                        help="how many of the authority keys must sign a release (S4); the anchor trusts that many")
    args = parser.parse_args(argv)
    floor = table.body_of(table.split(args.floor_table.read_bytes())[1]) if args.floor_table else None
    tables = [table.body_of(table.split(path.read_bytes())[1]) for path in args.ceiling_table]
    for name, path in provision(args.exe_dir, args.keys, ceiling_tables=tables, floor=floor,
                                authority_threshold=args.threshold).items():
        print(f"{name}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
