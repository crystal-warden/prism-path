# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Audit reasons are not causes, and the one the Python and Rust hot swap hosts share is one checked fact.

A cause is a registered `class:detail` name (prismpath/kernel/causes.py). An audit reason explains an audit event or a
console finding and never a decision, so it is not written in a cause's shape: a reader who meets `state:missing`
takes it for a registered cause. The reasons that looked like causes were renamed to a prefix no cause class uses
(`state-dir:missing`, `image-file:unreadable`). One stays: the hot swap host's `image:digest-mismatch`, which the host
trace corpus holds byte for byte. Python's `policy_host.ACTIVE_IMAGE_DIGEST_MISMATCH` is its authority, and the Rust
host's constant is checked against it here."""
import json
import re

from prismpath.hotswap import policy_host
from prismpath.kernel import causes
from prismpath.tests._repo import repo_file

REGISTERED_NAMES = {row[1] for row in causes.REGISTRY}
CAUSE_PREFIXES = sorted({name.split(":")[0] for name in REGISTERED_NAMES if ":" in name})
CAUSE_SHAPE = re.compile(r"^(?:%s):[a-z0-9][a-z0-9-]*$" % "|".join(re.escape(prefix) for prefix in CAUSE_PREFIXES))
QUOTED = re.compile(r"""["']([^"'\\\n]{1,80})["']""")
RUST_CONSTANT = re.compile(r'pub const ACTIVE_IMAGE_DIGEST_MISMATCH: &str = "([^"]*)";')

# The files whose audit reasons were renamed out of the cause shape, and the one literal each may keep.
AUDIT_REASON_FILES = {
    ("prismpath", "mission_control", "policy.py"): set(),
    ("prismpath-ebpf", "net_from_policy.py"): {"flow:sha256-not-signed", "image:not-the-source"},
    ("prismpath", "hotswap", "policy_host.py"): {policy_host.ACTIVE_IMAGE_DIGEST_MISMATCH},
}


def unregistered_cause_shapes(text):
    """Every quoted literal in `text` that has a cause's shape and is not a registered cause."""
    return {literal for literal in QUOTED.findall(text) if CAUSE_SHAPE.match(literal) and literal not in REGISTERED_NAMES}


def test_the_rust_host_reads_the_digest_mismatch_reason_from_its_one_checked_constant():
    source = repo_file("prismpath-hotswap-rs", "src", "host.rs").read_text(encoding="utf-8")
    constants = RUST_CONSTANT.findall(source)
    assert constants == [policy_host.ACTIVE_IMAGE_DIGEST_MISMATCH]
    # The constant is the only spelling, so the reason site cannot drift from it.
    assert source.count(f'"{policy_host.ACTIVE_IMAGE_DIGEST_MISMATCH}"') == 1


def test_the_kept_reason_is_the_one_the_host_trace_corpus_holds_byte_for_byte():
    corpus = json.loads(repo_file("prismpath", "portable", "conformance", "host_trace.json").read_text(encoding="utf-8"))
    assert f'"reason": "{policy_host.ACTIVE_IMAGE_DIGEST_MISMATCH}"' in json.dumps(corpus)
    assert policy_host.ACTIVE_IMAGE_DIGEST_MISMATCH not in REGISTERED_NAMES


def test_no_audit_reason_in_these_files_looks_like_a_cause_but_the_ones_a_test_or_corpus_holds():
    for parts, kept in AUDIT_REASON_FILES.items():
        found = unregistered_cause_shapes(repo_file(*parts).read_text(encoding="utf-8"))
        assert found == kept, ("/".join(parts), sorted(found - kept), sorted(kept - found))


def test_the_shape_check_finds_a_planted_cause_shaped_reason_and_passes_a_renamed_one():
    assert unregistered_cause_shapes('reason = "state:missing"\nother = "state-dir:missing"\n') == {"state:missing"}
