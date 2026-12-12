#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the telemetry tools corpus: the five parts of the Facet side that no other corpus holds.

Run as `python -m prismpath.telemetry.gen_telemetry_tools_corpus`. The Python modules are the reference
and the Rust crates replay what they answered:

  profile       the predicate profile behind a symbol (`predicate_profile.cell_profile`) and its wire cost,
                with the refusals it raises for a field the policy never routes on, a symbol outside the
                partition, and an atom that cannot be compared with an absent cell.
  spiral_pack   the baked sidecar (`spiral_pack.serialize_layouts`, `parse_sidecar`) byte for byte, what the
                builder refuses, how a damaged sidecar reads, and what the referee finds in a tampered one.
  epoch_journal scripted histories of the durable epoch journal. Each step is a call or a file written by
                hand to stand in for a crash, and each records the directory's files, the chain, the
                retained readings, the gaps, the acknowledgment state and the recovery report.
  canary        `canary_verify.main` on a pair of captures: its exit status, its Markdown and its JSON.
  preflight     `preflight.main` on a sample: its exit status, its Markdown and its JSON, with the
                `--privacy` audit on and off.

The corpus is its own file because the other telemetry corpora are frozen: a new case in one of them would
change its bytes and so its spec version. Regenerating this file is a spec change and must be reviewed as
one.
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from prismpath import canon
from prismpath.kernel import analysis
from prismpath.kernel.parser import parse
from prismpath.telemetry import ackchannel, canary_verify, epoch_journal, predicate_profile, preflight
from prismpath.telemetry import quantizer, spiral_pack
from prismpath.telemetry import zeckendorf

HERE = Path(__file__).resolve().parent
CORPUS = HERE / "conformance" / "telemetry_tools.json"
ACK_SECRET = b"shared"


# ------------------------------------------------------------------------------------------ profile
PROFILE_PLAIN_FLOW = """---
name: profile_plain
start: decide
---
## decide
-> high: when level >= 1631
-> mid: when level >= 665
-> low: when armed
-> reject: when kind == "bad"
-> other: when kind in ["x", "y"] or level in [3, 5]
## high
## mid
## low
## reject
## other
"""

PROFILE_DEFINED_FLOW = """---
name: profile_defined
start: classify
field.load: fixed scale=100 unit=ratio rounding=floor min=0 max=100
field.zone: category absent=allowed
---
## classify
-> critical: when load >= 0.9
-> unzoned: when zone == None
-> warn: when load >= 0.5 and zone == "a"
-> ok: else
## critical
## unzoned
## warn
## ok
"""

PROFILE_ABSENT_NUMBER_FLOW = """---
name: profile_absent_number
start: classify
field.load: fixed scale=100 unit=ratio rounding=floor min=0 max=100 absent=allowed
---
## classify
-> unread: when load == None
-> critical: when load >= 0.9
-> ok: else
## unread
## critical
## ok
"""


PROFILE_OPERATORS_FLOW = """---
name: profile_operators
start: decide
---
## decide
-> low: when level <= 3 or level < 2
-> high: when level > 9000 or level >= 9500
-> odd: when level != 7 and level not in [11, 13]
-> listed: when level in [5, 6] or level == True
-> mark: when kind != "bad" and kind not in ["x", "y"]
-> flagged: when armed == False
-> pinned: when level >= 20 and level <= 20 and level > 19 and level < 21
-> above: when level > 30 and level == 30
-> rest: else
## pinned
## above
## low
## high
## odd
## listed
## mark
## flagged
## rest
"""


def profile_cases():
    flows = []
    for name, text in (("plain", PROFILE_PLAIN_FLOW), ("operators", PROFILE_OPERATORS_FLOW),
                       ("defined", PROFILE_DEFINED_FLOW), ("absent_number", PROFILE_ABSENT_NUMBER_FLOW)):
        graph = parse(text)
        parts = quantizer.build_partitions(graph)
        probes = [(field, symbol) for field in sorted(parts) for symbol in range(-1, parts[field].n + 1)]
        probes.append(("never_routed", 0))
        cases = []
        for field, symbol in probes:
            case = {"field": field, "symbol": symbol}
            try:
                profile = predicate_profile.cell_profile(graph, parts, field, symbol)
            except (KeyError, IndexError, TypeError) as error:
                case["error"] = type(error).__name__
            else:
                case["profile"] = profile
                case["wire_bytes"] = predicate_profile.profile_wire_bytes(profile)
            cases.append(case)
        flows.append({"name": name, "flow": text, "cases": cases})
    return {"flows": flows}


# ----------------------------------------------------------------------------------- spiral pack
SPIRAL_FUSION_FLOW = """---
name: fusion
start: decide
packing: spiral
---
## decide
-> alarm: when range < 200 and level >= 300
-> warn: when level >= 300
-> notice: when range < 200
-> ok: else
## alarm
## warn
## notice
## ok
"""

SPIRAL_TWO_NODE_FLOW = """---
name: two_nodes
start: first
packing: spiral
---
## first
-> hot: when temp >= 90
-> armed_warm: when temp >= 50 and armed
-> ok: else
## hot
-> second: always
## armed_warm
## ok
## second
-> seen: when count > 4
-> quiet: else
## seen
## quiet
"""

SPIRAL_NEGATIVE_FLOW = """---
name: signed_cells
start: decide
packing: spiral
---
## decide
-> cold: when delta < -20
-> hot: when delta >= 40 and armed
-> same: else
## cold
## hot
## same
"""

SPIRAL_CATEGORY_FLOW = """---
name: category_cells
start: decide
packing: spiral
---
## decide
-> bad: when kind == "bad"
-> ok: else
## bad
## ok
"""

SPIRAL_ABSENT_FLOW = """---
name: absent_cells
start: decide
packing: spiral
field.load: fixed scale=100 unit=ratio rounding=floor min=0 max=100 absent=allowed
---
## decide
-> bad: when load == None
-> hot: when load >= 0.9
-> ok: else
## bad
## hot
## ok
"""

SPIRAL_WIDE_BOUND_FLOW = """---
name: wide_bound
start: decide
packing: spiral
---
## decide
-> hot: when level >= 3000000000
-> ok: else
## hot
## ok
"""

SPIRAL_LONG_NAME_FLOW = SPIRAL_WIDE_BOUND_FLOW.replace("level", "f" * 300)

SPIRAL_UNPACKED_FLOW = SPIRAL_FUSION_FLOW.replace("packing: spiral\n", "")

SPIRAL_NO_FIELDS_FLOW = """---
name: no_fields
start: decide
packing: spiral
---
## decide
-> a: always
## a
"""


def _lint_errors(graph):
    return [f"{finding.code}@{finding.node}" for finding in analysis.analyze(graph) if finding.severity == "error"]


def _parse_for_corpus(data):
    parsed = spiral_pack.parse_sidecar(data)
    return {"version": parsed["version"], "nodes": parsed["nodes"]}


def spiral_pack_cases():
    bake = []
    bakes = (("fusion", SPIRAL_FUSION_FLOW, None), ("fusion_one_node", SPIRAL_FUSION_FLOW, ["decide"]),
             ("two_nodes", SPIRAL_TWO_NODE_FLOW, None), ("two_nodes_chosen_order", SPIRAL_TWO_NODE_FLOW, ["second", "first"]),
             ("signed_cells", SPIRAL_NEGATIVE_FLOW, None),
             ("category_refused", SPIRAL_CATEGORY_FLOW, None), ("not_declared", SPIRAL_UNPACKED_FLOW, None),
             ("no_packable_node", SPIRAL_NO_FIELDS_FLOW, None),
             ("absent_numeric_refused", SPIRAL_ABSENT_FLOW, None),
             ("bound_beyond_32_bits_refused", SPIRAL_WIDE_BOUND_FLOW, None),
             ("name_over_255_bytes_refused", SPIRAL_LONG_NAME_FLOW, None))
    for name, text, nodes in bakes:
        graph = parse(text)
        case = {"name": name, "flow": text, "nodes": nodes, "lint_errors": _lint_errors(graph)}
        try:
            blob = spiral_pack.serialize_layouts(graph, nodes)
        except ValueError as refusal:
            case["refused"] = str(refusal)
        else:
            case["sidecar_hex"] = blob.hex()
            case["sha256"] = hashlib.sha256(blob).hexdigest()
            case["parsed"] = _parse_for_corpus(blob)
            case["referee"] = spiral_pack.verify_derived_equals_baked(graph, blob)
        bake.append(case)
    # the builder refuses a flow whose lint fails, which only Python's analyzer can say: the findings are
    # recorded with the flow so a port that has no analyzer is handed them
    lint_flow = SPIRAL_FUSION_FLOW.replace("-> ok: else\n", "")
    lint_flow = lint_flow.replace("-> alarm: when range < 200 and level >= 300",
                                  "-> ok: else\n-> alarm: when range < 200 and level >= 300")
    lint_graph = parse(lint_flow)
    lint_case = {"name": "lint_error", "flow": lint_flow, "nodes": None, "lint_errors": _lint_errors(lint_graph)}
    try:
        spiral_pack.serialize_layouts(lint_graph)
    except ValueError as refusal:
        lint_case["refused"] = str(refusal)
    bake.append(lint_case)

    good = spiral_pack.serialize_layouts(parse(SPIRAL_FUSION_FLOW))
    two = spiral_pack.serialize_layouts(parse(SPIRAL_TWO_NODE_FLOW))
    damaged = []

    def damage(name, data, flow=SPIRAL_FUSION_FLOW):
        case = {"name": name, "flow": flow, "data_hex": data.hex()}
        try:
            case["parsed"] = _parse_for_corpus(data)
        except ValueError as error:
            case["parse_error"] = "bad_magic" if "magic" in str(error) else "bad_version"
        except Exception as error:
            case["parse_error"] = {"error": "truncated", "UnicodeDecodeError": "bad_text"}.get(type(error).__name__, "truncated")
        else:
            try:
                case["referee"] = spiral_pack.verify_derived_equals_baked(parse(flow), data)
            except ValueError:
                case["referee_error"] = True
        damaged.append(case)

    damage("intact", good)
    damage("bad_magic", b"\x00" + good[1:])
    damage("bad_version", good[:4] + b"\x02\x00" + good[6:])
    damage("empty", b"")
    damage("cut_in_the_cell_map", good[:-3])
    damage("cut_in_the_header", good[:5])
    damage("cut_after_the_node_name", good[:12])
    damage("trailing_bytes_are_ignored", good + b"\x01\x02")
    damage("last_cell_flipped", good[:-1] + bytes([good[-1] ^ 0x01]))
    damage("first_cell_flipped", good[:-4 * 24] + bytes([good[-4 * 24] ^ 0x01]) + good[-4 * 24 + 1:])
    flipped = bytearray(good)
    flipped[15] ^= 0x20
    damage("a_byte_flipped_in_the_node_table", bytes(flipped))
    damage("two_nodes_intact", two, SPIRAL_TWO_NODE_FLOW)
    damage("two_nodes_cut", two[:len(two) // 2], SPIRAL_TWO_NODE_FLOW)
    other_flow = spiral_pack.serialize_layouts(parse(SPIRAL_NEGATIVE_FLOW))
    damage("a_sidecar_of_another_flow", other_flow, SPIRAL_FUSION_FLOW)
    return {"bake": bake, "damaged": damaged}


# -------------------------------------------------------------------------------------- epoch journal
def _bits(seed):
    return zeckendorf.encode_stream(list(range(1 + seed, 40 + seed)))


def _directory_files(directory):
    files = {}
    for root, _directories, names in os.walk(directory):
        for name in names:
            path = os.path.join(root, name)
            files[os.path.relpath(path, directory).replace(os.sep, "/")] = Path(path).read_bytes().decode("utf-8")
    return dict(sorted(files.items()))


def _journal_state(journal, directory):
    return {"files": _directory_files(directory), "chain": journal.chain(), "verify_chain": journal.verify_chain(),
            "gaps": journal.gaps(), "retained": {str(key): value for key, value in journal.retained().items()},
            "last_seq": journal.last_seq, "acked_through": journal.acked_through,
            "recovery": journal.recovery_report()}


def _chain_line(record):
    return canon.canon2_bytes(canon.tagged(record)).decode() + "\n"


class _Script:
    """One journal history: the steps are what the Rust side replays, the states are what Python saw."""

    def __init__(self, name, block_bits=64, max_data_epochs=5, max_bytes=None):
        self.name = name
        self.options = {"block_bits": block_bits, "max_data_epochs": max_data_epochs, "max_bytes": max_bytes}
        self.root = tempfile.mkdtemp()
        self.directory = os.path.join(self.root, "journal")
        self.journal = None
        self.steps = []

    def _open(self):
        return epoch_journal.EpochJournal(self.directory, block_bits=self.options["block_bits"],
                                          max_data_epochs=self.options["max_data_epochs"],
                                          max_bytes=self.options["max_bytes"])

    def open(self, **options):
        self.options.update(options)
        step = {"op": "open", **self.options}
        try:
            self.journal = self._open()
        except epoch_journal.JournalCorrupt:
            step["error"] = "JournalCorrupt"
            self.journal = None
        else:
            step["state"] = _journal_state(self.journal, self.directory)
        self.steps.append(step)
        return self

    def seal(self, seed):
        bits = _bits(seed)
        self.journal.seal(bits)
        self.steps.append({"op": "seal", "bits": bits, "state": _journal_state(self.journal, self.directory)})
        return self

    def ack(self, epoch, seq, tag="valid"):
        root = self.journal.chain()[epoch] if isinstance(epoch, int) else epoch
        good = ackchannel.sign_ack(ACK_SECRET, root, seq)
        sent = {"valid": good, "forged": "0" * 64, "upper": good.upper()}[tag]
        answer = epoch_journal.DurableAckReceiver(self.journal, ACK_SECRET).on_ack(root, seq, sent)
        self.steps.append({"op": "ack", "root": root, "seq": seq, "tag": sent, "answer": answer,
                           "state": _journal_state(self.journal, self.directory)})
        return self

    def write(self, relative, text):
        path = os.path.join(self.directory, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Path(path).write_bytes(text.encode("utf-8"))
        self.steps.append({"op": "write", "path": relative, "text": text})
        return self

    def remove(self, relative):
        os.remove(os.path.join(self.directory, relative))
        self.steps.append({"op": "remove", "path": relative})
        return self

    def read(self, relative):
        return Path(os.path.join(self.directory, relative)).read_bytes().decode("utf-8")

    def done(self):
        shutil.rmtree(self.root, ignore_errors=True)
        return {"name": self.name, "steps": self.steps}


def _a_chain_line_with(script, index, **changes):
    lines = script.read("chain.jsonl").splitlines()
    record = canon.loads_document(lines[index])
    record.pop("encoding")
    record.update(changes)
    lines[index] = _chain_line(record).rstrip("\n")
    return "".join(line + "\n" for line in lines)


def _vouched_data(script, epoch, text):
    """Write `text` as an epoch's data file and give its chain line the file's hash and length, so only the shape of
    what the file holds is wrong."""
    data = text.encode("utf-8")
    script.write(f"epochs/{epoch}.json", text)
    script.write("chain.jsonl", _a_chain_line_with(script, epoch, data_sha256=hashlib.sha256(data).hexdigest(),
                                                   data_length=len(data)))
    return script


def _a_journal_whose_files_are_not_what_the_writer_wrote():
    cases = []
    for name, text in (("a_data_file_that_is_not_a_list_of_blocks_is_corrupt", '{"a":1}'),
                       ("a_data_file_with_a_block_that_is_not_text_is_corrupt", '["0101",7]'),
                       ("a_data_file_that_is_not_canon_2_is_corrupt", '["0101", "1100"]')):
        script = _Script(name).open().seal(0).seal(1)
        cases.append(_vouched_data(script, 1, text).open().done())
    script = _Script("a_file_in_the_epochs_directory_not_named_for_an_epoch_is_corrupt").open().seal(0)
    script.write("epochs/notes.json", "[]")
    cases.append(script.open().done())
    script = _Script("an_acknowledgment_state_of_the_wrong_type_is_corrupt").open().seal(0)
    script.write("acks.json", canon.canon2_bytes(canon.tagged({"acked_through": 5, "last_seq": 1})).decode())
    cases.append(script.open().done())
    script = _Script("a_sequence_that_is_a_boolean_is_corrupt").open().seal(0)
    script.write("acks.json", canon.canon2_bytes(canon.tagged({"acked_through": None, "last_seq": True})).decode())
    cases.append(script.open().done())
    script = _Script("a_gap_line_with_no_epoch_is_corrupt").open().seal(0)
    script.write("gaps.jsonl", _chain_line({"reason": "pressure"}))
    cases.append(script.open().done())
    script = _Script("a_chain_line_with_no_chained_root_is_corrupt").open().seal(0).seal(1)
    lines = script.read("chain.jsonl").splitlines()
    record = canon.loads_document(lines[1])
    record.pop("encoding")
    record.pop("chained_root")
    script.write("chain.jsonl", lines[0] + "\n" + _chain_line(record))
    cases.append(script.open().done())
    return cases


def epoch_journal_cases():
    cases = []
    cases.append(_Script("a_restart_keeps_everything").open().seal(0).seal(1).seal(2).open().done())
    cases.append(_Script("a_reopen_of_an_empty_directory").open().open().done())

    script = _Script("an_interrupted_seal_leaves_an_orphan_that_is_removed").open().seal(0)
    script.write("epochs/1.json", canon.canon2_bytes(["0101", "1100"]).decode())
    cases.append(script.open().seal(1).done())

    script = _Script("a_torn_chain_line_is_discarded_and_the_seal_goes_on").open().seal(0).seal(1)
    script.write("chain.jsonl", script.read("chain.jsonl") + '{"chained_root":"ab')
    cases.append(script.open().seal(2).open().done())

    script = _Script("a_torn_gap_line_is_discarded").open().seal(0)
    script.write("gaps.jsonl", '{"epoch_id":0,"rea')
    cases.append(script.open().done())

    script = _Script("a_hole_in_the_chain_refuses_to_open").open().seal(0).seal(1).seal(2)
    lines = script.read("chain.jsonl").splitlines()
    lines[1] = "garbage"
    script.write("chain.jsonl", "\n".join(lines) + "\n")
    cases.append(script.open().done())

    script = _Script("a_broken_chain_link_refuses_to_open").open().seal(0).seal(1).seal(2)
    script.write("chain.jsonl", _a_chain_line_with(script, 1, chained_root="0" * 64))
    cases.append(script.open().done())

    script = _Script("a_legacy_untagged_line_is_corrupt_not_torn").open().seal(0).seal(1)
    lines = script.read("chain.jsonl").splitlines()
    record = canon.loads_document(lines[1])
    record.pop("encoding")
    script.write("chain.jsonl", lines[0] + "\n" + json.dumps(record, sort_keys=True) + "\n")
    cases.append(script.open().done())

    script = _Script("a_complete_last_line_in_another_spelling_is_corrupt").open().seal(0).seal(1)
    lines = script.read("chain.jsonl").splitlines()
    script.write("chain.jsonl", lines[0] + "\n" + lines[1].replace(",", ", ") + "\n")
    cases.append(script.open().done())

    script = _Script("a_line_python_reads_as_json_is_never_a_torn_write").open().seal(0)
    script.write("chain.jsonl", script.read("chain.jsonl") + "NaN\n")
    cases.append(script.open().done())

    script = _Script("an_empty_line_in_the_chain_is_a_hole").open().seal(0).seal(1)
    lines = script.read("chain.jsonl").splitlines()
    script.write("chain.jsonl", lines[0] + "\n\n" + lines[1] + "\n")
    cases.append(script.open().done())

    cases.extend(_acknowledgment_histories())
    cases.extend(_pressure_and_damage_histories())
    cases.extend(_a_journal_whose_files_are_not_what_the_writer_wrote())
    return {"secret_hex": ACK_SECRET.hex(), "cases": cases}


def _acknowledgment_histories():
    cases = []
    script = _Script("an_acknowledgment_is_replayed_forged_and_checked_across_a_restart")
    script.open().seal(0).seal(1).seal(2).seal(3)
    script.ack(0, 1)
    script.open().ack(2, 1)
    script.ack(2, 2, "forged").ack(2, 2, "upper").ack(2, 2)
    script.ack("f" * 64, 3)
    script.open()
    cases.append(script.done())

    script = _Script("an_acknowledgment_for_a_root_not_in_the_chain_deletes_nothing").open().seal(0).seal(1)
    cases.append(script.ack("e" * 64, 1).done())

    script = _Script("an_interrupted_acknowledgment_finishes_on_recovery").open().seal(0).seal(1).seal(2)
    root = script.journal.chain()[1]
    script.write("acks.json", canon.canon2_bytes(canon.tagged({"last_seq": 4, "acked_through": root})).decode())
    cases.append(script.open().seal(3).done())

    script = _Script("an_interrupted_deletion_finishes_on_recovery").open().seal(0).seal(1).seal(2)
    root = script.journal.chain()[1]
    script.write("acks.json", canon.canon2_bytes(canon.tagged({"last_seq": 1, "acked_through": root})).decode())
    script.remove("epochs/0.json")
    cases.append(script.open().done())

    script = _Script("an_acknowledged_epoch_with_no_data_file_is_not_a_finding").open().seal(0).seal(1)
    script.ack(0, 1).open()
    cases.append(script.done())

    return cases


def _pressure_and_damage_histories():
    cases = []
    script = _Script("the_retention_cap_records_each_gap_before_the_bytes_go", max_data_epochs=2)
    script.open().seal(0).seal(1).seal(2).seal(3)
    script.ack(1, 1)
    script.seal(4).open()
    cases.append(script.done())

    script = _Script("the_byte_cap_forces_the_oldest_data_out", max_bytes=600).open()
    for seed in range(4):
        script.seal(seed)
    cases.append(script.open().done())

    script = _Script("a_pressure_drop_interrupted_before_its_delete_finishes_on_recovery").open().seal(0).seal(1)
    script.write("gaps.jsonl", _chain_line({"epoch_id": 0, "reason": "pressure"}))
    cases.append(script.open().done())

    script = _Script("a_gap_for_an_acknowledged_epoch_is_ignored").open().seal(0).seal(1)
    script.ack(0, 1)
    script.write("gaps.jsonl", _chain_line({"epoch_id": 0, "reason": "pressure"}))
    cases.append(script.open().done())

    script = _Script("a_corrupt_data_file_is_a_named_loss").open().seal(0).seal(1)
    script.write("epochs/0.json", '["11"]')
    cases.append(script.open().open().done())

    script = _Script("a_data_file_one_byte_short_is_a_named_loss").open().seal(0).seal(1)
    script.write("epochs/1.json", script.read("epochs/1.json")[:-1])
    cases.append(script.open().done())

    script = _Script("a_missing_data_file_of_an_unacknowledged_epoch_is_not_a_gap").open().seal(0).seal(1)
    script.remove("epochs/0.json")
    cases.append(script.open().done())

    script = _Script("a_corrupt_acknowledgment_state_refuses_to_open").open().seal(0)
    script.write("acks.json", "{")
    cases.append(script.open().done())

    script = _Script("an_acknowledgment_state_in_another_spelling_refuses_to_open").open().seal(0)
    script.write("acks.json", '{"acked_through": null, "encoding": "canon/2", "last_seq": 3}')
    cases.append(script.open().done())

    script = _Script("the_signed_statements_file_is_not_read_by_recovery").open().seal(0)
    script.write("roots.jsonl", "anything at all\n")
    cases.append(script.open().seal(1).open().done())

    script = _Script("a_smaller_cap_on_a_later_open_trims_the_retained_data").open().seal(0).seal(1).seal(2)
    cases.append(script.open(max_data_epochs=1).done())
    return cases


# ------------------------------------------------------------------------------------------ canary
CANARY_FLOW = """---
name: canary_guard
start: classify
---
## classify
-> critical: when temp >= 90 and armed
-> warn: when temp >= 50
-> ok: else
## critical
## warn
## ok
"""

CANARY_ROUTES = ["critical", "warn", "ok"]
CANARY_RAW = [{"temp": 95, "armed": True, "id": "a"}, {"temp": 60, "armed": False, "id": "b"},
              {"temp": 10, "armed": True, "id": "c"}]


def _ndjson(events):
    return "".join(json.dumps(event) + "\n" for event in events)


def _decoded(routes, identities=None, field="facet_route"):
    events = []
    for index, route in enumerate(routes):
        event = {field: route}
        if identities is not None:
            event["id"] = identities[index]
        events.append(event)
    return events


def _run_tool(main, argv, directory, files):
    for name, text in files.items():
        (Path(directory) / name).write_text(text, encoding="utf-8")
    previous = os.getcwd()
    output = io.StringIO()
    os.chdir(directory)
    try:
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            old_argv, sys.argv = sys.argv, ["tool", *argv]
            try:
                status = main()
            except SystemExit as stop:
                status = stop.code
            finally:
                sys.argv = old_argv
    finally:
        os.chdir(previous)
    report = None
    if "report.json" in os.listdir(directory):
        report = json.loads((Path(directory) / "report.json").read_text(encoding="utf-8"))
        os.remove(Path(directory) / "report.json")
    text = output.getvalue()
    if "\n\nwrote report.json\n" in text:
        text = text.replace("\n\nwrote report.json\n", "")
    return status, text.rstrip("\n"), report


def canary_cases():
    many = [{"temp": 95, "armed": True, "id": f"e{index}"} for index in range(14)]
    cases = [
        ("parity", [], CANARY_RAW, _decoded(CANARY_ROUTES)),
        ("a_skewed_position", [], CANARY_RAW, _decoded(["critical", "ok", "ok"])),
        ("count_drift", [], CANARY_RAW, _decoded(CANARY_ROUTES[:2])),
        ("more_decoded_than_raw", [], CANARY_RAW, _decoded(CANARY_ROUTES + ["ok"])),
        ("the_encoder_dropped_an_event", [], [CANARY_RAW[0], {"temp": 60}, CANARY_RAW[2]], _decoded(["critical", "ok"])),
        ("a_fraction_has_no_decoded_twin", [], [CANARY_RAW[0], {"temp": 49.9, "armed": True}, CANARY_RAW[2]],
         _decoded(["critical", "ok"])),
        ("a_numeric_string_has_no_decoded_twin", [], [CANARY_RAW[0], {"temp": "60", "armed": True}, CANARY_RAW[2]],
         _decoded(["critical", "ok"])),
        ("map_reaches_a_nested_field", ["--map", "temp=sensor.temp"],
         [{"sensor": {"temp": 95}, "armed": True}, {"sensor": {"temp": 10}, "armed": False}], _decoded(["critical", "ok"])),
        ("another_route_field", ["--route-field", "route"], CANARY_RAW, _decoded(CANARY_ROUTES, field="route")),
        ("the_route_field_is_absent", [], CANARY_RAW, [{"other": 1}, {"other": 2}, {"other": 3}]),
        ("a_route_that_matches_no_edge", [], [CANARY_RAW[0]], _decoded(["(no match)"])),
        ("more_than_ten_mismatches", [], many, _decoded(["warn"] * 14)),
        ("exactly_ten_mismatches", [], many[:10], _decoded(["warn"] * 10)),
        ("strict_identities_match", ["--id-field", "id"], CANARY_RAW, _decoded(CANARY_ROUTES, ["a", "b", "c"])),
        ("a_duplicate_stands_in_for_a_lost_event", ["--id-field", "id"],
         [CANARY_RAW[0], CANARY_RAW[0] | {"id": "b"}, CANARY_RAW[0] | {"id": "c"}],
         _decoded(["critical"] * 3, ["a", "a", "c"])),
        ("identities_out_of_sequence", ["--id-field", "id"], CANARY_RAW, _decoded(CANARY_ROUTES, ["b", "a", "c"])),
        ("an_event_without_identity", ["--id-field", "id"], [CANARY_RAW[0], {"temp": 60, "armed": False}, CANARY_RAW[2]],
         _decoded(CANARY_ROUTES, ["a", None, "c"])),
        ("a_decoded_identity_field_of_its_own", ["--id-field", "meta.key", "--decoded-id-field", "id"],
         [{"temp": 95, "armed": True, "meta": {"key": 1}}, {"temp": 10, "armed": True, "meta": {"key": 2}}],
         _decoded(["critical", "ok"], [1, 2])),
        ("many_missing_identities", ["--id-field", "id"], [{"temp": 95, "armed": True, "id": f"x{n}"} for n in range(12)],
         _decoded(["critical"] * 12, ["z"] * 12)),
        ("an_empty_raw_leg", [], [], []),
        ("an_unknown_route_node", ["--route-node", "nowhere"], CANARY_RAW, _decoded(CANARY_ROUTES)),
    ]
    out = []
    for name, extra, raw, decoded in cases:
        argv = ["flow.md", "--raw", "raw.ndjson", "--decoded", "decoded.ndjson", "--route-node", "classify", "--json", "report.json"]
        if "--route-node" in extra:
            argv = [word for word in argv[:5]] + extra + ["--json", "report.json"]
            argv = ["flow.md", "--raw", "raw.ndjson", "--decoded", "decoded.ndjson"] + extra + ["--json", "report.json"]
        else:
            argv += extra
        files = {"flow.md": CANARY_FLOW, "raw.ndjson": _ndjson(raw), "decoded.ndjson": _ndjson(decoded)}
        out.append(_canary_case(name, argv, files))
    # captures that are not clean NDJSON, which the tool counts and refuses
    dirty = {"flow.md": CANARY_FLOW, "raw.ndjson": _ndjson(CANARY_RAW) + "not json\n[1, 2]\n\n",
             "decoded.ndjson": _ndjson(_decoded(CANARY_ROUTES)) + "{broken\n"}
    out.append(_canary_case("unparseable_lines", ["flow.md", "--raw", "raw.ndjson", "--decoded", "decoded.ndjson",
                                                  "--route-node", "classify", "--json", "report.json"], dirty))
    out.extend(_canary_refusals())
    return {"flow": CANARY_FLOW, "cases": out}


CANARY_UNCARRIED_FLOW = """---
name: uncarried
start: classify
---
## classify
-> unread: when temp == None
-> ok: else
## unread
## ok
"""


def _canary_refusals():
    """Input the tool cannot compare. It prints the reason and exits 1, where it once ended in a traceback."""
    argv = ["flow.md", "--raw", "raw.ndjson", "--decoded", "decoded.ndjson", "--route-node", "classify"]
    legs = {"raw.ndjson": _ndjson(CANARY_RAW), "decoded.ndjson": _ndjson(_decoded(CANARY_ROUTES))}
    listed = [{"temp": 95, "armed": True, "id": ["a"]}, *CANARY_RAW[1:]]
    return [
        _canary_case("a_raw_capture_that_is_not_there", argv, {"flow.md": CANARY_FLOW, "decoded.ndjson": legs["decoded.ndjson"]}),
        _canary_case("a_flow_that_is_not_there", argv, dict(legs)),
        _canary_case("a_flow_the_codec_cannot_carry", argv, {"flow.md": CANARY_UNCARRIED_FLOW, **legs}),
        _canary_case("an_identity_that_is_a_list_has_none_to_compare", argv + ["--id-field", "id"],
                     {"flow.md": CANARY_FLOW, "raw.ndjson": _ndjson(listed), "decoded.ndjson": legs["decoded.ndjson"]}),
    ]


def _canary_case(name, argv, files):
    with tempfile.TemporaryDirectory() as directory:
        status, text, report = _run_tool(canary_verify.main, argv, directory, files)
    if report is not None:
        report["flow"] = "flow.md"
    return {"name": name, "argv": argv, "files": files, "status": status, "markdown": text, "report": report}


# ------------------------------------------------------------------------------------- preflight
PREFLIGHT_FLOW = """---
name: preflight_guard
start: classify
---
## classify
-> critical: when temp >= 90 and armed
-> warn: when temp >= 50
-> ok: else
## critical
## warn
## ok
"""

PREFLIGHT_FUSION_FLOW = """---
name: fusion_privacy
start: classify
---
## classify
-> alarm: when range < 200 and level >= 300
-> warn: when level >= 300
-> notice: when range < 200
-> ok: else
## alarm
-> escalate: when mode == "armed" or mode == "test"
-> log: else
## warn
## notice
## ok
## escalate
## log
"""

PREFLIGHT_TIE_FLOW = """---
name: ties
start: classify
---
## classify
-> up: when a >= 1
-> side: when b >= 1
-> down: else
## up
## side
## down
"""

PREFLIGHT_SAME_TARGET_FLOW = """---
name: same_target
start: classify
---
## classify
-> seen: when x >= 5
-> seen: else
## seen
"""

PREFLIGHT_DEFINED_FLOW = """---
name: defined_privacy
start: classify
field.load: fixed scale=100 unit=ratio rounding=floor min=0 max=100
field.zone: category absent=allowed
---
## classify
-> critical: when load >= 0.9
-> unzoned: when zone == None
-> warn: when load >= 0.5 and zone == "a"
-> ok: else
## critical
## unzoned
## warn
## ok
"""


PREFLIGHT_ABSENT_NUMBER_FLOW = """---
name: absent_number
start: classify
field.load: fixed scale=100 unit=ratio rounding=floor min=0 max=100 absent=allowed
---
## classify
-> unread: when load == None
-> critical: when load >= 0.9
-> ok: else
## unread
## critical
## ok
"""


def _large_flow():
    names = [f"f{index:02d}" for index in range(10)]
    edges = "".join(f"-> n{index}: when {name} >= 10 and {name} >= 20 or {name} >= 30\n" for index, name in enumerate(names))
    edges += "-> base: else\n"
    return ("---\nname: large_space\nstart: classify\n---\n## classify\n" + edges
            + "## base\n" + "".join(f"## n{index}\n" for index in range(len(names))))


def _preflight_case(name, flow, events, extra=(), raw_lines=None):
    sample = raw_lines if raw_lines is not None else _ndjson(events)
    argv = ["flow.md", "sample.ndjson", *extra, "--json", "report.json"]
    with tempfile.TemporaryDirectory() as directory:
        status, text, report = _run_tool(preflight.main, argv, directory, {"flow.md": flow, "sample.ndjson": sample})
    if report is not None:
        report["flow"], report["sample"] = "flow.md", "sample.ndjson"
    return {"name": name, "argv": argv, "files": {"flow.md": flow, "sample.ndjson": sample},
            "status": status, "markdown": text, "report": report}


def preflight_cases():
    plain = [{"temp": 95, "armed": True}, {"temp": 10, "armed": False}]
    fusion = [{"range": 100, "level": 400, "mode": "armed"}, {"range": 100, "level": 400, "mode": "idle"},
              {"range": 500, "level": 10, "mode": "x"}, {"range": 100, "level": 10, "mode": "test"}]
    cases = [
        _preflight_case("plain_without_privacy", PREFLIGHT_FLOW, plain),
        _preflight_case("plain_with_privacy", PREFLIGHT_FLOW, plain, ["--privacy"]),
        _preflight_case("fusion_with_privacy", PREFLIGHT_FUSION_FLOW, fusion, ["--privacy"]),
        _preflight_case("fusion_with_privacy_on_one_node", PREFLIGHT_FUSION_FLOW, fusion, ["--privacy", "--route-node", "alarm"]),
        _preflight_case("tied_routes_keep_first_seen_order", PREFLIGHT_TIE_FLOW, [{"a": 1, "b": 1}], ["--privacy"]),
        _preflight_case("a_node_with_one_target_has_no_aggregation", PREFLIGHT_SAME_TARGET_FLOW, [{"x": 9}], ["--privacy"]),
        _preflight_case("a_joint_space_too_large_to_enumerate", _large_flow(), [{f"f{index:02d}": 5 for index in range(10)}],
                        ["--privacy"]),
        _preflight_case("privacy_with_nothing_encoded", PREFLIGHT_FLOW, [{"temp": "hot", "armed": True}], ["--privacy"]),
        _preflight_case("privacy_on_a_defined_flow_with_an_absent_category", PREFLIGHT_DEFINED_FLOW,
                        [{"load": 95, "zone": "a"}, {"load": 60}, {"load": 10, "zone": "b"}], ["--privacy"]),
        _preflight_case("privacy_on_a_numeric_field_that_allows_absence_is_refused", PREFLIGHT_ABSENT_NUMBER_FLOW,
                        [{"load": 95}, {"load": 10}], ["--privacy"]),
        _preflight_case("a_numeric_field_that_allows_absence_without_privacy", PREFLIGHT_ABSENT_NUMBER_FLOW,
                        [{"load": 95}, {"load": 10}]),
        _preflight_case("a_limit_and_a_map_with_privacy", PREFLIGHT_FLOW,
                        [{"sensor": {"temp": 95}, "armed": True}, {"sensor": {"temp": 5}, "armed": False},
                         {"sensor": {"temp": 70}, "armed": True}], ["--privacy", "--map", "temp=sensor.temp", "--limit", "2"]),
        _preflight_case("bad_lines_with_privacy", PREFLIGHT_FLOW, [], ["--privacy"],
                        raw_lines=_ndjson(plain) + "not json\n[1]\n"),
        _preflight_case("a_missing_field_skipped_with_privacy", PREFLIGHT_FLOW, [{"temp": 95, "armed": True}, {"temp": 60}],
                        ["--privacy", "--on-missing", "skip"]),
    ]
    return {"cases": cases}


def build_corpus():
    """The corpus as the Python reference answers it now, which the frozen file must equal."""
    return {
        "comment": "FROZEN. The telemetry tools: the predicate profile, the baked spiral sidecar, the durable epoch "
                   "journal, the canary verifier and the preflight privacy audit, each as the Python reference "
                   "answered it. Both implementation twins replay this file.",
        "profile": profile_cases(),
        "spiral_pack": spiral_pack_cases(),
        "epoch_journal": epoch_journal_cases(),
        "canary": canary_cases(),
        "preflight": preflight_cases(),
    }


def main():
    corpus = build_corpus()
    CORPUS.write_text(json.dumps(corpus, indent=1, sort_keys=True, ensure_ascii=True) + "\n")
    print(f"wrote {CORPUS}: {sum(len(flow['cases']) for flow in corpus['profile']['flows'])} profile probes, "
          f"{len(corpus['spiral_pack']['bake'])} bakes, {len(corpus['spiral_pack']['damaged'])} sidecars, "
          f"{len(corpus['epoch_journal']['cases'])} journal histories, {len(corpus['canary']['cases'])} canaries, "
          f"{len(corpus['preflight']['cases'])} preflight runs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
