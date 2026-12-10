# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The bare word scan of the architecture guard for Rust sources: the identifiers of a Rust file, with comments and
string literals taken out, checked against the `bare_words` of docs/vocabulary.json."""
import os
import re


def rust_files(root, rust_roots):
    """The Rust sources under each root, skipping build output."""
    for rust_root in rust_roots:
        for directory, subdirectories, files in os.walk(os.path.join(root, rust_root)):
            subdirectories[:] = [name for name in subdirectories if name not in ("target", ".git")]
            for name in files:
                if name.endswith(".rs"):
                    yield os.path.relpath(os.path.join(directory, name), root).replace(os.sep, "/")


RUST_PROSE = re.compile(r"""//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\.|[^'\\\n])'""", re.S)
RUST_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def rust_identifiers(text):
    """(line, name) for every identifier of Rust source text. Comments, string literals and character literals are
    prose, so they are blanked first with their newlines kept, which keeps the line numbers true."""
    code = RUST_PROSE.sub(lambda match: re.sub(r"[^\n]", " ", match.group(0)), text)
    for line_number, line in enumerate(code.split("\n"), 1):
        for match in RUST_IDENTIFIER.finditer(line):
            yield line_number, match.group(0)


def scan_bare_words_in_rust(root, rust_roots, vocabulary, bare_word_in, path_is_under):
    """[(file, line, word, identifier)] for a Rust identifier that holds a banned bare word, under the same
    qualifiers and allowed paths as the Python scan, whose two checks the guard hands in."""
    certified = vocabulary.get("certified", {}).get("paths", [])
    findings = set()
    for relative_path in rust_files(root, rust_roots):
        if path_is_under(relative_path, certified):
            continue
        wanted = [entry for entry in vocabulary.get("bare_words", []) if not path_is_under(relative_path, entry.get("allowed_paths", []))]
        if not wanted:
            continue
        with open(os.path.join(root, relative_path), encoding="utf-8") as handle:
            text = handle.read()
        for line_number, name in rust_identifiers(text):
            for entry in wanted:
                if bare_word_in(name, entry["word"], set(entry.get("qualifiers", []))):
                    findings.add((relative_path, line_number, entry["word"], name))
    return sorted(findings)
