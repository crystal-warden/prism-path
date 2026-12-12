# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Rust tables written from Python modules are what those modules say now.

Each generator has a `--check` that compares the committed Rust file with what it would write. A table that nothing checked
would drift the next time its Python source changes, so a named test runs each check here. The identifier table is written
from the Unicode version of Python 3.12, and its check skips under another Python.
"""
from __future__ import annotations

import subprocess
import sys

import pytest

from prismpath.tests._repo import repo_file

# Each generator and the Rust file it writes, which only a repository checkout holds (the wheel ships no crate source).
GENERATORS = {"gen_identifier_chars_rs.py": ("prismpath-hotswap-rs", "src", "agent", "contextcloud", "pyast", "identifier_tables.rs"),
              "gen_parsefacts_rs.py": ("prismpath-hotswap-rs", "src", "agent", "parsefacts", "tables.rs")}


@pytest.mark.parametrize("generator", GENERATORS)
def test_the_rust_table_is_what_its_python_source_says(generator):
    repo_file(*GENERATORS[generator])
    script = repo_file("prismpath", "portable", generator)
    done = subprocess.run([sys.executable, str(script), "--check"], capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr
