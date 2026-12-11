# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A cFS fleet provisioned at an authority threshold above one reaches its committed boot release. The ground tool
signs the boot release with every authority key the anchor trusts and writes the bounds the app takes with the anchor
(IS3). The Python model of the cfs kind is the app built with no layout, as the other cfs tests model it, so it takes
the ceiling and no action floor, whose layout hash only an app built with the layout can hold. The action floor and
the C app are held in prismpath/tests/test_distribution_c_cfs.py."""
import hashlib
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
    packed = table.pack(gen_image.build(core))
    (exe_dir / "cf" / "pp_app_policy.tbl").write_bytes(bytes(headers) + bytes(packed))
    provision.provision(exe_dir, keys, authority_threshold=threshold, now=NOW,
                        floor=provision.floor_table(10), ceiling_tables=[table.body_of(packed)])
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
    pep.confirm(pep.provision((cf / "pp_trust.anchor").read_bytes(), _brought(cf)))
    return pep


def _brought(cf):
    """The ceiling statement the ground tool wrote, which the layoutless model takes with its anchor."""
    return [_statement((cf / "pp_bring0.pps").read_bytes())]


def _boot_policy(cf):
    return hashlib.sha256(table.core_of(table.split((cf / "pp_app_policy.tbl").read_bytes())[1])).hexdigest()


def _provisioned_pep(tmp_path, threshold):
    cf, keys = _provisioned(tmp_path, threshold)
    pep = _pep_of(tmp_path, cf)
    return cf, keys, pep


@pytest.mark.parametrize("threshold", [1, 2, 3])
def test_a_fleet_provisioned_at_a_threshold_commits_its_boot_release_with_its_bounds_held(tmp_path, threshold):
    cf, _keys, pep = _provisioned_pep(tmp_path, threshold)
    assert pep.bounds_missing() is None
    for name in ("pp_boot0.pps", "pp_boot1.pps"):
        sealed, _body = _statement((cf / name).read_bytes())
        assert len(env.unseal(sealed)[1]) == threshold          # every authority key signed it
        assert _stage(pep, (cf / name).read_bytes()).cause is None, name
    committed = state_record.read(pep.commit(table.STREAM, 1, _boot_policy(cf)), KEY.public_raw)
    assert (committed.event, committed.state, committed.cause) == ("committed", "active", None)


@pytest.mark.parametrize("threshold", [2, 3])
def test_a_boot_release_signed_by_fewer_keys_than_the_threshold_falls_below_it(tmp_path, threshold):
    cf, keys, pep = _provisioned_pep(tmp_path, threshold)
    data = table.split((cf / "pp_app_policy.tbl").read_bytes())[1]
    fewer = provision.boot_release(data, [keys / "authority.key"], now=NOW)
    assert [_stage(pep, statement).cause for statement in fewer] == ["dist:below-threshold"] * len(fewer)


def test_a_fleet_whose_bounds_were_not_brought_refuses_with_bounds_missing(tmp_path):
    cf, _keys = _provisioned(tmp_path, 2)
    clock = _dist.Clock(now=NOW)
    adapter = dist_kind.CfsAdapter()
    adapter.domain = table.layout_document(provision.app_layout())
    pep = Pep(str(tmp_path / "bare"), adapter, KEY, clock)
    pep.confirm(pep.provision((cf / "pp_trust.anchor").read_bytes()))
    assert pep.bounds_missing() == "dist:bounds-missing"
    assert _stage(pep, (cf / "pp_boot0.pps").read_bytes()).cause == "dist:bounds-missing"


def test_a_fleet_provisioned_at_one_keeps_signing_with_the_one_key(tmp_path):
    cf, _keys = _provisioned(tmp_path, 1)
    sealed, _body = _statement((cf / "pp_boot1.pps").read_bytes())
    assert len(env.unseal(sealed)[1]) == 1
