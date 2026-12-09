# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Go core's cause table and the eBPF cause define carry the registry's numbers.

Both are read here straight from their source text, not through the generator, so a wrong number written by hand or
left behind by a registry change fails this test whether or not the generator has run. The Go conformance test only
checks that a cause is in the Go table, and the differential harness drops the code, so without this a wrong number in
either place would ship unseen."""
import importlib.util
import re
from pathlib import Path

import pytest

from prismpath.kernel import causes
from prismpath.tests._repo import repo_file

GO_TABLE_FILE = repo_file("prismpath-go", "field_definitions.go")
EBPF_HEADER_FILE = repo_file("prismpath-ebpf", "ppt_common.h")

GO_TABLE = re.compile(r"var coreCauseCodes = map\[string\]int\{(.*?)\n\}", re.DOTALL)
GO_PAIR = re.compile(r'"([^"]+)":\s*(\d+)')
EBPF_DEFINE = re.compile(r"^#define\s+(PPT_CAUSE_[A-Z0-9_]+)\s+(\d+)\b", re.MULTILINE)

# Each eBPF define and the registered cause it stands for. A define missing here fails, so a new one names its cause.
EBPF_CAUSE_NAMES = {"PPT_CAUSE_MIGRATION_RESET": "state:migration-reset"}


def go_causes():
    match = GO_TABLE.search(GO_TABLE_FILE.read_text(encoding="utf-8"))
    assert match, "prismpath-go/field_definitions.go no longer holds `var coreCauseCodes = map[string]int{...}`"
    return [(name, int(code)) for name, code in GO_PAIR.findall(match.group(1))]


def ebpf_causes():
    return {define: int(code) for define, code in EBPF_DEFINE.findall(EBPF_HEADER_FILE.read_text(encoding="utf-8"))}


def test_the_go_table_is_not_empty_and_has_no_name_twice():
    names = [name for name, _code in go_causes()]
    assert len(names) >= 19 and len(names) == len(set(names))


def go_disagreements(pairs):
    """(name, go code, registry code) for each Go pair the registry does not hold with that number."""
    return [(name, code, causes.code(name)) for name, code in pairs if causes.code(name) != code]


def ebpf_disagreements(defines):
    """(define, header code, registry code) for each eBPF define whose number is not its registered cause's number."""
    return [(define, defines.get(define), causes.code(name)) for define, name in EBPF_CAUSE_NAMES.items()
            if defines.get(define) != causes.code(name)]


def test_a_wrong_or_unregistered_go_or_ebpf_cause_is_reported():
    assert go_disagreements([("policy:shape", 90), ("policy:none", 97)]) == []
    assert go_disagreements([("policy:shape", 91), ("policy:made-up", 5)]) == [
        ("policy:shape", 91, 90), ("policy:made-up", 5, None)]
    assert ebpf_disagreements({"PPT_CAUSE_MIGRATION_RESET": 66}) == []
    assert ebpf_disagreements({"PPT_CAUSE_MIGRATION_RESET": 67}) == [("PPT_CAUSE_MIGRATION_RESET", 67, 66)]
    assert ebpf_disagreements({}) == [("PPT_CAUSE_MIGRATION_RESET", None, 66)]


def test_every_go_cause_is_registered_with_the_number_the_go_table_gives_it():
    wrong = go_disagreements(go_causes())
    assert wrong == [], f"Go table disagrees with the registry as (name, go code, registry code): {wrong}"


def test_every_ebpf_cause_define_is_registered_with_the_number_the_header_gives_it():
    defines = ebpf_causes()
    assert defines["PPT_CAUSE_NONE"] == causes.CAUSE_NONE
    unnamed = sorted(set(defines) - set(EBPF_CAUSE_NAMES) - {"PPT_CAUSE_NONE"})
    assert unnamed == [], f"name the registered cause of each new eBPF define in EBPF_CAUSE_NAMES: {unnamed}"
    wrong = ebpf_disagreements(defines)
    assert wrong == [], f"eBPF header disagrees with the registry as (define, header code, registry code): {wrong}"


# ---- the generator writes both places, so the numbers are never typed by hand
GENERATOR_FILE = Path(__file__).resolve().parents[1] / "portable" / "gen_causes_rs.py"


def _generator():
    spec = importlib.util.spec_from_file_location("gen_causes_rs", GENERATOR_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_go_and_ebpf_blocks_are_what_the_generator_writes_now():
    generator = _generator()
    go_text = GO_TABLE_FILE.read_text(encoding="utf-8")
    ebpf_text = EBPF_HEADER_FILE.read_text(encoding="utf-8")
    assert go_text == generator.splice_block(go_text, generator.GO_BEGIN, generator.GO_END, generator.build_go_block(), "Go")
    assert ebpf_text == generator.splice_block(
        ebpf_text, generator.EBPF_BEGIN, generator.EBPF_END, generator.build_ebpf_block(), "eBPF")


def test_the_generated_go_table_holds_the_names_the_generator_lists_and_the_ebpf_defines_match_the_test():
    generator = _generator()
    assert [name for name, _code in go_causes()] == list(generator.GO_CORE_CAUSE_NAMES)
    assert dict(generator.EBPF_CAUSE_DEFINES) == EBPF_CAUSE_NAMES


def test_the_check_fails_when_a_number_in_either_file_is_edited_by_hand(tmp_path, monkeypatch):
    generator = _generator()
    go_copy = tmp_path / "field_definitions.go"
    ebpf_copy = tmp_path / "ppt_common.h"
    go_copy.write_text(GO_TABLE_FILE.read_text(encoding="utf-8").replace('"policy:shape": 90', '"policy:shape": 91'), encoding="utf-8")
    ebpf_copy.write_text(EBPF_HEADER_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(generator, "GO_OUT", go_copy)
    monkeypatch.setattr(generator, "EBPF_OUT", ebpf_copy)
    assert generator.main(["--check"]) == 1


def test_a_name_that_is_not_registered_cannot_be_written_and_a_missing_marker_is_refused():
    generator = _generator()
    original = generator.GO_CORE_CAUSE_NAMES
    generator.GO_CORE_CAUSE_NAMES = original + ("policy:not-a-cause",)
    with pytest.raises(AssertionError):
        generator.build_go_block()
    with pytest.raises(SystemExit):
        generator.splice_block("no markers here", generator.GO_BEGIN, generator.GO_END, "x", "Go")
