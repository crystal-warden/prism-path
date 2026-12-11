# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The cFS ground tool provisions an anchor at a threshold of authority keys, as `prismpath dist anchor --threshold`
does. At 1 the anchor is the one the tool always wrote. At K above 1 it trusts K authority keys and names K."""
import struct

import pytest

pytest.importorskip("cryptography")

from integrations.cfs.ground import provision, table  # noqa: E402
from integrations.cfs.prismpath_app.policy import gen_image  # noqa: E402
from prismpath import canon  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402
from prismpath.tests._repo import repo_file  # noqa: E402

PUBLICS = [bytes([number]) * 32 for number in range(1, 5)]
CONTROLLER = bytes([9]) * 32


def _anchor(**more) -> dict:
    raw = provision.anchor_document(more.pop("publics", PUBLICS[:1]), controller_public=CONTROLLER, stream="cfs-test", **more)
    return canon2.loads(raw)


def test_an_anchor_with_no_threshold_given_holds_one_authority_key_at_one():
    document = _anchor()
    assert document["threshold"] == 1 and len(document["keys"]) == 1


def test_an_anchor_names_the_threshold_it_is_given_over_that_many_keys():
    document = _anchor(publics=PUBLICS[:3], authority_threshold=2)
    assert document["threshold"] == 2 and len(document["keys"]) == 3


@pytest.mark.parametrize("threshold, count", [(0, 2), (3, 2), (5, 5), (-1, 1)])
def test_a_threshold_its_keys_cannot_reach_is_refused(threshold, count):
    publics = [bytes([number]) * 32 for number in range(1, count + 1)]
    with pytest.raises(ValueError):
        provision.anchor_document(publics, controller_public=CONTROLLER, stream="cfs-test", authority_threshold=threshold)


def _table_file(destination):
    core = repo_file("integrations", "cfs", "prismpath_app", "policy", "example.core.json").read_bytes()[:-1]
    headers = bytearray(table.HEADERS)             # the cFE file header and the table header, which only the byte count is read from
    headers[64:76] = struct.pack(">III", 0, 0, table.SIZE)
    destination.write_bytes(bytes(headers) + bytes(table.pack(gen_image.build(core))))


@pytest.mark.parametrize("threshold", [1, 2, 3])
def test_provision_writes_one_authority_key_per_threshold_step_and_names_the_threshold(tmp_path, threshold, capsys):
    exe_dir, keys = tmp_path / "exe", tmp_path / "keys"
    (exe_dir / "cf").mkdir(parents=True)
    _table_file(exe_dir / "cf" / "pp_app_policy.tbl")
    provision.provision(exe_dir, keys, authority_threshold=threshold, now=1_800_000_000)
    document = canon2.loads((exe_dir / "cf" / "pp_trust.anchor").read_bytes())
    assert document["threshold"] == threshold and len(document["keys"]) == threshold
    held = {path.name for path in keys.glob("authority*.pub")}
    assert held == {"authority.pub", *(f"authority{number}.pub" for number in range(2, threshold + 1))}
    assert "authority signatures" not in capsys.readouterr().err      # the boot release carries all of them now


def test_the_command_line_passes_the_threshold_on(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(provision, "provision", lambda exe_dir, keys, **more: seen.update(more) or {})
    provision.main(["--exe-dir", str(tmp_path), "--keys", str(tmp_path), "--threshold", "3"])
    assert seen["authority_threshold"] == 3
    provision.main(["--exe-dir", str(tmp_path), "--keys", str(tmp_path)])
    assert seen["authority_threshold"] == 1


def test_a_threshold_above_four_is_refused_before_any_key_is_made(tmp_path):
    with pytest.raises(ValueError):
        provision.provision(tmp_path / "exe", tmp_path / "keys", authority_threshold=5)
    assert not (tmp_path / "keys").exists()


def test_the_ground_tool_writes_the_bounds_in_a_process_that_loaded_nothing_else(tmp_path):
    """The bounds name the purposes of the action floor, which reads the cfs kind's table form, so the tool registers
    that kind itself. A fresh interpreter that only imports the tool, as the command line does, must write both."""
    import subprocess
    import sys
    root = repo_file("integrations").parent
    exe_dir = tmp_path / "exe"
    (exe_dir / "cf").mkdir(parents=True)
    _table_file(exe_dir / "cf" / "pp_app_policy.tbl")
    script = ("import sys; from pathlib import Path\n"
              "from integrations.cfs.ground import provision\n"
              "paths = provision.provision(Path(sys.argv[1]), Path(sys.argv[2]), authority_threshold=2, "
              "floor=provision.floor_table(10), ceiling_tables=[])\n"
              "print(len(paths['bounds']))\n")
    done = subprocess.run([sys.executable, "-c", script, str(exe_dir), str(tmp_path / "keys")], cwd=root,
                          capture_output=True, text=True, env={**__import__("os").environ, "PYTHONPATH": str(root),
                                                              "HOME": str(tmp_path)})
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip() == "2"
