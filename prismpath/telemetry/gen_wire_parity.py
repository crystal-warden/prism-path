#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the Python reference's wire bits for every reading of the decisions corpus, so the Rust
crate's `test_xwire_parity` can hold Rust byte identical to Python (the cross implementation
property). Run after `gen_decisions_corpus.py`.

Usage: python -m prismpath.telemetry.gen_wire_parity   # writes prismpath-telemetry-rs/tests/fixtures/wire_parity.json
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent

from prismpath.telemetry import quantizer          # noqa: E402
from prismpath.telemetry import wire              # noqa: E402
from prismpath.kernel.parser import parse  # noqa: E402


OUT = REPO / "prismpath-telemetry-rs" / "tests" / "fixtures" / "wire_parity.json"


def render() -> str:
    corpus = json.loads((HERE / "conformance" / "decisions.json").read_text())
    out = {}
    for case in corpus["cases"]:
        parts = quantizer.build_partitions(parse(case["flow"]))
        out[case["name"]] = [wire.encode_reading(parts, entry["reading"]) for entry in case["readings"]]
    return json.dumps(out, indent=1) + "\n"


def main() -> int:
    OUT.write_text(render())
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
