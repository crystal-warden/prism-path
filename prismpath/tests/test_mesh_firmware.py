# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The mesh firmware's own logic (prismpath-hw/mesh/main/mesh_node.c over the C core) on the host, three simulated
nodes on one in-memory radio (prismpath-hw/mesh/host/), with no ESP-IDF and no board.

The seven checks the boards run in the board validation pass (prismpath-hw/mesh/mesh_checks.py, through board_run.py)
run here first, frame by frame, with releases and statements written by prismpath/distribution/frames.py and the
mesh's signer: a release staged and committed on all three, a bad signature refused, a replay refused across a
reset, a widening refused without its statement, a revocation, and expiry refused by default and held on a node
built with HOLD. Beyond them: controller statements in frames of type 6, an action floor over the radio with the
mesh layout (AF9, AF10), the install parts read from their second copy (IS10), the NVS partition table against the
largest durable state the core allows, and the build settings."""
import hashlib
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1].parent
MESH = ROOT / "prismpath-hw" / "mesh"
if not (MESH / "main" / "mesh_node.c").exists():
    pytest.skip("the mesh firmware is in prismpath-hw, which this tree does not carry", allow_module_level=True)
pytest.importorskip("cryptography")
for path in (str(MESH), str(MESH / "host"), str(ROOT / "prismpath-hw")):
    if path not in sys.path:
        sys.path.insert(0, path)

import mesh_checks as checks  # noqa: E402
import gen_mesh_tables as tables  # noqa: E402
import sim_fleet as sim  # noqa: E402
from prismpath import canon  # noqa: E402
from prismpath.distribution import frames  # noqa: E402
from prismpath.kernel import causes  # noqa: E402
from prismpath.tests._dist import GEN  # noqa: E402

SEEDS = [hashlib.sha256(f"node {k}".encode()).digest() for k in range(3)]
ALLOW, REFUSE = checks.ALLOW, checks.REFUSE
BASIS_FLOOR = 2
TABLE_A, TABLE_B = tables.tables()
H_A, H_B = canon.sha256_hex(TABLE_A), canon.sha256_hex(TABLE_B)


def _pub(name: str) -> bytes:
    return GEN.public_raw(GEN.test_key(name))


INSTALL = ("J", "K")                               # the install keys the simulated nodes are built with
THRESHOLD = 2                                      # both sign, so install statements travel by message


def _signer(**args) -> tables.Signer:
    return tables.Signer(authority=GEN.test_key("A"), controller=GEN.test_key("C"), **args)


def _installer() -> tables.Signer:
    """The signer of a fleet built with INSTALL, which seals its floor and ceiling with those keys."""
    return _signer(install=[GEN.test_key(name) for name in INSTALL])


@pytest.fixture(scope="module")
def binary(tmp_path_factory):
    if shutil.which("cc") is None:
        pytest.skip("no C compiler (cc) on this host, so the mesh firmware is not built here")
    return sim.build(tmp_path_factory.mktemp("mesh_sim"))


def _fleet(binary, *, fresh=0, install=(), holds=(0, 0, 0)) -> sim.SimFleet:
    keys = [_pub(name) for name in install]
    lines = sim.anchor_lines(_pub("A"), _pub("C"), fresh=fresh, domain=tables.domain_sha256(),
                             layout=tables.layout_sha256(), fields=tables.LAYOUT, install=keys,
                             threshold=THRESHOLD,
                             fingerprint=tables.anchor_fingerprint(_pub("A"), _pub("C"), fresh, keys, THRESHOLD)
                             if keys else "")
    return sim.SimFleet(binary, lines, SEEDS, holds)


@pytest.fixture(scope="module")
def seven(binary):
    fleet = _fleet(binary, install=INSTALL)       # IS3: built with the layout, so it needs bounds before a release
    try:
        yield checks.run_checks(fleet, _installer(), after_flash=fleet.booted), fleet
    finally:
        fleet.close()


def _passed(result: dict, nodes: int = 3) -> None:
    assert result["passed"] is True and len(result["boards"]) == nodes, result


def test_the_simulated_checks_are_the_board_checks():
    """One list of checks: board_run.py runs checks.run_checks on the boards, and these tests run it here."""
    import board_run
    assert board_run.checks is checks
    assert checks.CHECKS == ["flashed", "release_b_committed", "bad_signature_refused", "replay_refused_across_a_reset",
                             "widening_refused", "revocation_applied_then_refused", "expiry_refused_by_default",
                             "hold_keeps_deciding", "hold_dropped_on_revocation", "nvs_within_partition"]


def test_check_1_every_node_starts_from_one_build_with_its_own_instance_key(seven):
    out, fleet = seven
    _passed(out["flashed"])
    assert len(set(fleet.public.values())) == 3


def test_check_2_release_b_is_staged_and_committed_on_all_three_which_flip_together(seven):
    out, fleet = seven
    _passed(out["release_b_committed"])
    assert all(detail.endswith("A answered 1, B answers 2") for detail in out["release_b_committed"]["detail"].values())
    assert all(heard > 0 for heard in fleet.heard.values())        # each node hears the others' state frames


def test_check_3_a_bad_signature_is_refused_on_all_three(seven):
    _passed(seven[0]["bad_signature_refused"])


def test_check_4_a_replay_is_refused_before_and_after_a_reset(seven):
    _passed(seven[0]["replay_refused_across_a_reset"])


def test_check_5_a_widening_without_its_statement_is_refused(seven):
    _passed(seven[0]["widening_refused"])


def test_check_6_a_revocation_is_applied_and_the_revoked_release_refused(seven):
    _passed(seven[0]["revocation_applied_then_refused"])


def test_check_7_expiry_is_refused_by_default_and_held_on_the_hold_build_until_a_revocation(seven):
    out, fleet = seven
    _passed(out["expiry_refused_by_default"], 2)
    _passed(out["hold_keeps_deciding"], 1)
    _passed(out["hold_dropped_on_revocation"], 1)
    assert fleet.holds == [0, 0, 1]


def test_check_8_each_record_writes_its_counter_part_and_no_write_fails_inside_both_partitions(seven):
    out, _fleet_of_seven = seven
    _passed(out["nvs_within_partition"])
    assert all("1 record wrote 24 bytes of 24 each; 0 failed writes" in detail
               for detail in out["nvs_within_partition"]["detail"].values())


def test_check_8_fails_a_node_whose_writes_do_not_take(binary):
    """The eighth check reads the failures and the bytes the node reports: node 0, whose NVS writes fail, fails it and
    the other two nodes pass."""
    signer = _installer()
    fleet = _fleet(binary, install=INSTALL)
    try:
        checks.deliver_bounds(fleet, signer)
        fleet.lines(["wfail 0 1"])
        result = checks.nvs_report(fleet, signer, TABLE_A, 3, "")
        assert result["boards"] == {"node0": False, "node1": True, "node2": True}, result
    finally:
        fleet.close()


class _ReportedStore:
    """A fleet of one node whose store reports `before` and then `after`, to hold each part of the eighth check on
    its own."""
    ids = ["node0"]

    def __init__(self, before: dict, after: dict, records: int = 1):
        self._reports = [before, after]
        self._records = records

    def nvs(self, node_id):
        return self._reports.pop(0)

    def deliver(self, sealed, body):
        return {"node0": [object()] * self._records}


_CLEAN = {"nvs_written": 1000, "nvs_failures": 0, "used": 10, "free": 90, "copy_used": 5, "copy_free": 45}


@pytest.mark.parametrize("change,passes", [
    ({}, True),
    ({"nvs_written": 1023}, False),                # one record wrote less than its counter part
    ({"nvs_written": 1025}, False),                # or more
    ({"nvs_failures": 1}, False),                  # a write did not take
    ({"free": 0}, False),                          # `nvs` is full
    ({"copy_free": 0}, False),                     # `nvs_copy` is full
])
def test_check_8_holds_each_part_of_what_the_store_reports(change, passes):
    after = {**_CLEAN, "nvs_written": _CLEAN["nvs_written"] + checks.RECORD_WRITE_BYTES, **change}
    result = checks.nvs_report(_ReportedStore(dict(_CLEAN), after), _installer(), TABLE_A, 3, "")
    assert result["passed"] is passes, result


def test_check_8_fails_a_node_that_made_no_record_to_measure():
    result = checks.nvs_report(_ReportedStore(dict(_CLEAN), dict(_CLEAN), records=0), _installer(), TABLE_A, 3, "")
    assert result["passed"] is False, result


def test_check_8_counts_the_entries_a_node_uses_against_its_partition_table(seven):
    out, fleet = seven
    report = fleet.nvs("node0")
    table = sim.partitions(MESH / "partitions.csv")
    assert report["used"] + report["free"] == (table["nvs"][3] // sim.NVS_PAGE - 1) * sim.NVS_ENTRIES
    assert report["copy_used"] + report["copy_free"] == (table["nvs_copy"][3] // sim.NVS_PAGE - 1) * sim.NVS_ENTRIES
    assert report["used"] > 0 and report["copy_used"] > 0


def _commit(fleet, signer, table, seq, replaces=""):
    checks.deliver_all(fleet, signer.release_with_statement(table, seq, replaces=replaces))
    return checks.commit(fleet, signer.stream, seq, canon.sha256_hex(table))


def test_controller_statements_in_frames_of_type_6_set_the_epoch_and_freshness_lapses(binary):
    """H9, H15, H16 on the firmware: each node takes a statement of its stream under the controller key and reports
    its epoch id, takes nothing from one signed by the authority key or naming another stream and sends no record
    for either, reports epoch 0 after a reset, and with `fresh` 3600 lapses 300 seconds after its fresh statement's
    `expires` (X1)."""
    fleet, signer = _fleet(binary, fresh=3600, install=INSTALL), _installer()
    try:
        checks.deliver_bounds(fleet, signer)        # IS3: the bounds before the first release
        _commit(fleet, signer, TABLE_A, 1)
        now = fleet.time()
        sent = fleet.control(frames.encode(frames.Epoch(1, signer.statement(7, fresh=True, stream_seq=1,
                                                                           expires=now + 3600))))
        forged = fleet.control(frames.encode(frames.Epoch(2, signer.statement(9, key=GEN.test_key("A")))))
        other = fleet.control(frames.encode(frames.Epoch(3, signer.statement(9, stream="mesh/other"))))
        assert all(records == [] for answer in (sent, forged, other) for records in answer.values())
        assert all(record.epoch == 7 for records in fleet.beat().values() for record in records)
        assert all(record.epoch == 0 for records in fleet.reset().values() for record in records)
        assert all(record.epoch == 0 for records in fleet.beat().values() for record in records)
        lapsed = fleet.wait(3901)
        assert {node_id: [(record.event, record.cause) for record in records] for node_id, records in lapsed.items()} \
            == {node_id: [("lapsed", "dist:expired")] for node_id in fleet.ids}
    finally:
        fleet.close()


def test_an_action_floor_over_the_radio_decides_under_the_mesh_layout(binary):
    """Section 21, AF9, AF10 on the firmware's layout: command 0, its parameter level 1 and the node's own reading
    clear 2, stale after 5 seconds. A narrow floor signed by both install keys is applied on all three and allows
    command 2 at level 15 while clear is fresh, is silent when clear is stale or the level is out of its bounds, and
    a floor that bounds the level from one side only is refused with dist:floor-broad. A table whose fields the
    compiler would number otherwise than the layout is refused before it is sealed. A ceiling that lists both floors is
    delivered first, since a floor answers nothing on a node that holds none (IS3)."""
    signer = _installer()
    fleet = _fleet(binary, install=INSTALL)
    try:
        broad_table = tables.compile_policy("when command == 2 and level >= 10 and clear == 1")
        fleet.deliver(*signer.ceiling([tables.floor_table(), broad_table]))
        applied = fleet.deliver(*signer.floor(tables.floor_table()))
        assert all([record.event for record in records] == ["staged", "install-widened"] for records in applied.values())
        floor_allowed = causes.NAMES["dist:floor-allowed"]
        assert set(fleet.ask(tables.regs(2, 15, 1), "-,-,1").values()) == {(ALLOW, floor_allowed, BASIS_FLOOR, 0)}
        lapsed = causes.NAMES["dist:policy-lapsed"]
        assert set(fleet.ask(tables.regs(2, 15, 1), "-,-,9").values()) == {(REFUSE, lapsed, 0, 0)}
        assert set(fleet.ask(tables.regs(2, 25, 1), "-,-,1").values()) == {(REFUSE, lapsed, 0, 0)}
        broad = fleet.deliver(*signer.floor(broad_table, seq=2))
        assert all([(record.event, record.cause) for record in records] == [("refused", "dist:floor-broad")]
                   for records in broad.values())
        with pytest.raises(ValueError):
            tables.compile_policy("when command == 2 and clear == 1")       # clear would be register 1
    finally:
        fleet.close()


def test_the_install_parts_are_read_from_their_second_copy(binary):
    """IS10 on the firmware's two NVS partitions: a node whose first copy of the install record and of its floor
    no longer reads starts from the second and still decides under the floor, and a node that holds neither copy
    reports dist:install-lost. Each node holds a ceiling that lists the floor, delivered first (IS3)."""
    signer = _installer()
    fleet = _fleet(binary, install=INSTALL)
    try:
        fleet.deliver(*signer.ceiling([tables.floor_table()]))
        fleet.deliver(*signer.floor(tables.floor_table()))
        index = {part: k for k, part in enumerate(["anchor", "counter", "trust", "floor", "active", "previous", "staged",
                                                   "pending", "install", "rates", "set_floor", "set_fallback",
                                                   "set_ceiling", "fresh"])}
        fleet.lines([f"corrupt 0 0 {index['install']}", f"corrupt 0 0 {index['set_floor']}",
                     f"corrupt 1 0 {index['install']}", f"corrupt 1 1 {index['install']}"])
        restarted = fleet.reset()
        assert restarted["node0"] == [] and restarted["node2"] == []
        assert [(record.event, record.cause) for record in restarted["node1"]] == [("refused", "dist:install-lost")]
        answers = fleet.ask(tables.regs(2, 15, 1), "-,-,1")
        assert answers["node0"][:3] == answers["node2"][:3] == (ALLOW, causes.NAMES["dist:floor-allowed"], BASIS_FLOOR)
        assert answers["node1"][0] == REFUSE
    finally:
        fleet.close()


def test_a_node_that_lost_its_anchor_part_is_locked_and_never_provisioned_again(binary):
    """P1, IS9, IS10, the review's reproduction. The anchor part holds the marks of IS9 and IS10 and is kept on both
    NVS partitions. Node 0 loses its whole `nvs` partition and node 1 its anchor part on both: neither is provisioned
    again from the anchor baked into the build, which would have made a new PEP over what it holds. Both are locked,
    node 1 reports dist:install-lost, the second copy of the install record is not written over, and the floor
    each holds still decides (AF1). Each node holds a ceiling that lists the floor, delivered first (IS3)."""
    signer = _installer()
    fleet = _fleet(binary, install=INSTALL)
    try:
        fleet.deliver(*signer.ceiling([tables.floor_table()]))
        fleet.deliver(*signer.floor(tables.floor_table()))
        fleet.lines(["erase 0 0", "drop 1 0 0", "drop 1 1 0"])
        copies = [line.split()[3] for line in fleet.lines(["nvs 0", "nvs 1"])]
        restarted = fleet.reset()
        assert all(record.event != "provisioned" for records in restarted.values() for record in records)
        assert [(record.event, record.cause) for record in restarted["node1"]] == [("refused", "dist:install-lost")]
        assert [fleet.statuses[node][0] for node in fleet.ids] == ["locked", "locked", "no-policy"]
        assert [line.split()[3] for line in fleet.lines(["nvs 0", "nvs 1"])] == copies    # nothing on `nvs_copy`
        floor_allowed = causes.NAMES["dist:floor-allowed"]
        assert set(fleet.ask(tables.regs(2, 15, 1), "-,-,1").values()) == {(ALLOW, floor_allowed, BASIS_FLOOR, 0)}
    finally:
        fleet.close()


def test_a_node_whose_write_did_not_take_does_not_act_on_the_override(binary):
    """AF8 on the firmware. An override's count is written to NVS before the node acts on it. On node 0, whose NVS
    writes fail, the floor refuses it with dist:save-failed; the others allow it under the floor, and node 0 does once
    its writes take again. Each node holds a ceiling that lists the floor, delivered first (IS3)."""
    signer = _installer()
    fleet = _fleet(binary, install=INSTALL)
    try:
        fleet.deliver(*signer.ceiling([tables.floor_table()]))
        fleet.deliver(*signer.floor(tables.floor_table(), rate={"allows": 3, "window": 60}))
        floor_allowed, unsaved = causes.NAMES["dist:floor-allowed"], causes.NAMES["dist:save-failed"]
        fleet.lines(["wfail 0 1"])
        answers = fleet.ask(tables.regs(2, 15, 1), "-,-,1")
        assert answers["node0"] == (REFUSE, unsaved, BASIS_FLOOR, 0)
        assert answers["node1"] == answers["node2"] == (ALLOW, floor_allowed, BASIS_FLOOR, 0)
        fleet.lines(["wfail 0 0"])
        assert fleet.ask(tables.regs(2, 15, 1), "-,-,1")["node0"] == (ALLOW, floor_allowed, BASIS_FLOOR, 0)
    finally:
        fleet.close()


def test_the_nvs_partitions_hold_the_largest_durable_state_the_core_allows(binary):
    """The review's finding: the default NVS partition of 24 kB is too small. partitions.csv gives `nvs` 128 kB and
    `nvs_copy` 64 kB. At the bounds of pp_dist.h every part takes 69,930 bytes with the instance key's seed, and the
    anchor part and the install parts 28,641 bytes on the second medium. Each partition holds them, PHY calibration (1,904 bytes, on
    `nvs`), room to write its largest part again and the one free page NVS keeps."""
    fleet = _fleet(binary)
    try:
        sizes = {int(words[1]): int(words[2]) for words in (line.split() for line in fleet.lines(["bounds"]))}
    finally:
        fleet.close()
    copied = [sizes[part] for part in (1, 256, 512, 1024, 2048, 4096)]      # PP_PART_COPIED
    main = [*sizes.values(), 32]
    # the anchor part holds the witness of SI2, 200 bytes more than before it
    assert (len(sizes), sum(main), sum(copied), sizes[2]) == (14, 70134, 28841, 24)
    table = sim.partitions(MESH / "partitions.csv")
    assert table["nvs"][3] == 0x20000 and table["nvs_copy"][3] == 0x10000
    assert sim.nvs_pages(main, extra_entries=sim.nvs_entries(1904) + 1) <= table["nvs"][3] // sim.NVS_PAGE
    assert sim.nvs_pages(copied) <= table["nvs_copy"][3] // sim.NVS_PAGE
    assert sim.nvs_pages(main, extra_entries=sim.nvs_entries(1904) + 1) > 0x6000 // sim.NVS_PAGE    # 24 kB is not
    spans = sorted((offset, offset + size) for _kind, _sub, offset, size in table.values())
    assert all(end <= start for (_s, end), (start, _e) in zip(spans, spans[1:]))                     # no overlap
    assert table["factory"][2] % 0x10000 == 0 and spans[-1][1] <= 0x200000                             # 2 MB flash


def test_one_build_runs_on_every_crystal_with_the_partition_table():
    """The ESP32 classic boards run one build: the crystal is detected (CONFIG_XTAL_FREQ_AUTO), and the build takes
    partitions.csv. A built sdkconfig beside the project holds the same, as fleet/run.py checks after each build."""
    defaults = (MESH / "sdkconfig.defaults").read_text(encoding="utf-8").splitlines()
    assert {"CONFIG_XTAL_FREQ_AUTO=y", "CONFIG_PARTITION_TABLE_CUSTOM=y",
            'CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions.csv"'} <= set(defaults)
    from fleet import run
    for built in (MESH / "sdkconfig", MESH / "sdkconfig.default", MESH / "sdkconfig.hold"):
        if built.exists():
            run.check_settings(built, {"CONFIG_XTAL_FREQ_AUTO": "y", "CONFIG_PARTITION_TABLE_CUSTOM": "y"})


def test_the_firmware_carries_the_layout_and_domain_its_generator_writes():
    """AF10, CL4: main/tables.h holds the layout hash and the domain hash gen_mesh_tables.py computes, and the
    anchor names a controller key, as P4 lets a `/2` anchor."""
    text = (MESH / "main" / "tables.h").read_text(encoding="utf-8")
    array = lambda hex_text: ", ".join(f"0x{byte:02x}" for byte in bytes.fromhex(hex_text))  # noqa: E731
    assert array(tables.layout_sha256()) in text and array(tables.domain_sha256()) in text
    assert ".has_controller = 1" in text and '.stream = "mesh/demo"' in text
    assert tables.header(_pub("A"), _pub("C")).count("MESH_LAYOUT") == 1


def test_the_committed_tables_header_holds_the_layout_block_the_generator_writes_and_keeps_its_anchor():
    """AF10: `gen_mesh_tables.py --check` holds main/tables.h, whose layout block is the one the generator writes, and
    `kept_anchor_text` changes nothing from the domain on, so a change of layout never re-keys the firmware."""
    text = (MESH / "main" / "tables.h").read_text(encoding="utf-8")
    assert tables.kept_anchor_text(text) == text
    other = text.replace("MESH_LAYOUT = {", "MESH_LAYOUT = { /* stale */")
    assert tables.kept_anchor_text(other) == text and other != text
    assert tables.main(["--check"]) == 0


def test_the_tables_header_bakes_two_install_keys_at_threshold_two_and_the_board_signer_holds_them(tmp_path,
                                                                                                    monkeypatch):
    """IS3, P4: a mesh node takes no release until install keys sign its ceiling and its action floor, so
    `gen_mesh_tables.py` makes two install keys on first run and bakes them into the anchor of main/tables.h at
    threshold 2, and the signer the board pass builds (`install_keys`) holds both."""
    (tmp_path / "main").mkdir()
    monkeypatch.setattr(tables, "HERE", tmp_path)
    monkeypatch.setattr(tables, "KEYS", {name: tmp_path / path.name for name, path in tables.KEYS.items()})
    assert tables.main([]) == 0
    text = (tmp_path / "main" / "tables.h").read_text()
    assert ".install = &MESH_INSTALL" in text and ".n_keys = 2, .threshold = 2" in text
    made = tables.install_keys()
    for key in made:
        assert ", ".join(f"0x{byte:02x}" for byte in tables.public_raw(key)) in text
    assert len(tables.Signer(install=made).ceiling([TABLE_A])[0]) > 0


def test_mesh_status_line_sets_floor_unable_flag_and_emits_event_15(binary):
    """When a matched mesh action floor rule cannot answer because its independent sensor is stale, the node sets the
    floor_unable flag on its status line and emits state record event 15 with cause dist:floor-unable."""
    fleet, signer = _fleet(binary, install=INSTALL), _installer()
    try:
        fleet.deliver(*signer.ceiling([tables.floor_table(), TABLE_A]))
        fleet.deliver(*signer.floor(tables.floor_table()))
        _commit(fleet, signer, TABLE_A, 1)
        before_status = fleet.lines(["status 0 1000"])
        assert "floor_unable=0" in before_status[0]
        fleet.ask(tables.regs(2, 15, 1), "-,-,31")
        after_status = fleet.lines(["status 0 2000"])
        assert "floor_unable=1" in after_status[0]
        unable_events = [rec for rec in fleet.records["node0"] if rec.event == "floor-unable"]
        assert len(unable_events) >= 1 and unable_events[0].cause == "dist:floor-unable"
        assert unable_events[0].install.unable == 1
    finally:
        fleet.close()
