# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Go core's cause table and the eBPF cause define carry the registry's numbers.

Both are read here straight from their source text, not through the generator, so a wrong number written by hand or
left behind by a registry change fails this test whether or not the generator has run. The Go conformance test only
checks that a cause is in the Go table, and the differential harness drops the code, so without this a wrong number in
either place would ship unseen."""
import re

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


def test_every_go_cause_is_registered_with_the_number_the_go_table_gives_it():
    wrong = [(name, code, causes.code(name)) for name, code in go_causes() if causes.code(name) != code]
    assert wrong == [], f"Go table disagrees with the registry as (name, go code, registry code): {wrong}"


def test_every_ebpf_cause_define_is_registered_with_the_number_the_header_gives_it():
    defines = ebpf_causes()
    assert defines["PPT_CAUSE_NONE"] == causes.CAUSE_NONE
    unnamed = sorted(set(defines) - set(EBPF_CAUSE_NAMES) - {"PPT_CAUSE_NONE"})
    assert unnamed == [], f"name the registered cause of each new eBPF define in EBPF_CAUSE_NAMES: {unnamed}"
    wrong = [(define, defines.get(define), causes.code(name)) for define, name in EBPF_CAUSE_NAMES.items()
             if defines.get(define) != causes.code(name)]
    assert wrong == [], f"eBPF header disagrees with the registry as (define, header code, registry code): {wrong}"
