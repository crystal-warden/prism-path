# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A cFS fleet provisioned at an authority threshold above one takes its boot release. The ground tool signs the boot
release with every authority key the anchor trusts, so an enforcement point that holds the provisioned anchor passes
every signature check of the release and is stopped only by the bounds this model of the app does not hold (IS3),
where a release signed by one key falls below the threshold first (S4). The app itself is not run here."""
import struct

import pytest

pytest.importorskip("cryptography")

from integrations.cfs import dist_kind  # noqa: E402
from integrations.cfs.ground import provision, table  # noqa: E402
from integrations.cfs.prismpath_app.policy import gen_image  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution.pep import Pep  # noqa: E402
from prismpath.distribution import state_record  # noqa: E402
from prismpath.tests import _dist  # noqa: E402

NOW = 1_800_000_000


def _statement(raw: bytes):
    """(sealed, body) of a statement file the app reads (`table.statement_file`)."""
    assert raw[:4] == b"PPST"
    sealed_length = struct.unpack("<I", raw[4:8])[0]
    sealed = raw[8:8 + sealed_length]
    body_length = struct.unpack("<I", raw[8 + sealed_length:12 + sealed_length])[0]
    return sealed, raw[12 + sealed_length:12 + sealed_length + body_length]


def _provisioned(tmp_path, threshold):
    exe_dir, keys = tmp_path / "exe", tmp_path / "keys"
    (exe_dir / "cf").mkdir(parents=True)
    core = gen_image.CORE.read_bytes().rstrip(b"\n")
    headers = bytearray(table.HEADERS)
    headers[64:76] = struct.pack(">III", 0, 0, table.SIZE)
    (exe_dir / "cf" / "pp_app_policy.tbl").write_bytes(bytes(headers) + bytes(table.pack(gen_image.build(core))))
    provision.provision(exe_dir, keys, authority_threshold=threshold, now=NOW,
                        floor=provision.floor_table(10), ceiling_tables=[])
    return exe_dir / "cf", keys


KEY = _dist.instance_key()


def _stage(pep, statement):
    """The state record of staging one statement file, read."""
    return state_record.read(pep.stage(*_statement(statement)), KEY.public_raw)


def _pep_of(tmp_path, cf):
    clock = _dist.Clock(now=NOW)
    adapter = dist_kind.CfsAdapter()
    adapter.domain = table.layout_document(provision.app_layout())      # the app is built with a layout, and the anchor names its hash (CL4)
    pep = Pep(str(tmp_path / "state"), adapter, KEY, clock)
    pep.confirm(pep.provision((cf / "pp_trust.anchor").read_bytes()))
    return pep


@pytest.mark.parametrize("threshold", [2, 3])
def test_a_fleet_provisioned_above_one_takes_its_boot_release(tmp_path, threshold):
    cf, _keys = _provisioned(tmp_path, threshold)
    pep = _pep_of(tmp_path, cf)
    for name in ("pp_boot0.pps", "pp_boot1.pps"):
        sealed, _body = _statement((cf / name).read_bytes())
        assert len(env.unseal(sealed)[1]) == threshold          # every authority key signed it
        assert _stage(pep, (cf / name).read_bytes()).cause == "dist:bounds-missing", name


def test_a_boot_release_signed_by_one_authority_key_falls_below_the_threshold(tmp_path):
    cf, keys = _provisioned(tmp_path, 2)
    pep = _pep_of(tmp_path, cf)
    data = table.split((cf / "pp_app_policy.tbl").read_bytes())[1]
    one = provision.boot_release(data, [keys / "authority.key"], now=NOW)
    assert [_stage(pep, statement).cause for statement in one] == ["dist:below-threshold"] * len(one)


def test_a_fleet_provisioned_at_one_keeps_signing_with_the_one_key(tmp_path):
    cf, _keys = _provisioned(tmp_path, 1)
    sealed, _body = _statement((cf / "pp_boot1.pps").read_bytes())
    assert len(env.unseal(sealed)[1]) == 1
