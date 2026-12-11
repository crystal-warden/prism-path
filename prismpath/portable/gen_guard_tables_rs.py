# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Generate the Unicode tables of the Rust guard from the Python interpreter that is the reference.

    python prismpath/portable/gen_guard_tables_rs.py          writes prismpath-rs/src/guard/unicode_tables.rs
    python prismpath/portable/gen_guard_tables_rs.py --check  exits 1 if the file is not what this interpreter generates

The guard folds text with Python's own Unicode behaviour: `str.casefold`, the NFD, NFKD and NFC forms, the
canonical combining class, and the word, space and decimal classes a `re` pattern reads for `\\w`, `\\s` and `\\d`.
Rust's standard library has none of the normalization forms and a different casefold, so the tables are taken from
the interpreter itself and the Rust code only applies them. A different Unicode version changes a table, and the
check above says so. Nothing in this file lists a character by hand.
"""
from __future__ import annotations

import argparse
import sys
import unicodedata
from pathlib import Path

import _sre
from re import _casefix

OUT = Path(__file__).resolve().parents[2] / "prismpath-rs" / "src" / "guard" / "unicode_tables.rs"
HANGUL_FIRST, HANGUL_LAST = 0xAC00, 0xD7A3
SURROGATE_FIRST, SURROGATE_LAST = 0xD800, 0xDFFF


def _scalar_values():
    for code in range(0x110000):
        if SURROGATE_FIRST <= code <= SURROGATE_LAST:
            continue
        yield code


def _ranges(codes):
    """Maximal runs of consecutive code points, as (first, last)."""
    runs = []
    for code in codes:
        if runs and runs[-1][1] + 1 == code:
            runs[-1][1] = code
        else:
            runs.append([code, code])
    return runs


def _string_literal(text):
    return '"' + "".join("\\u{%x}" % ord(char) for char in text) + '"'


def _range_table(name, doc, codes):
    rows = ",\n".join(f"    (0x{first:x}, 0x{last:x})" for first, last in _ranges(codes))
    return f"/// {doc}\npub static {name}: &[(u32, u32)] = &[\n{rows},\n];\n"


def _pair_table(name, doc, pairs):
    rows = ",\n".join(f"    (0x{key:x}, 0x{value:x})" for key, value in pairs)
    return f"/// {doc}\npub static {name}: &[(u32, u32)] = &[\n{rows},\n];\n"


def _string_table(name, doc, pairs):
    rows = ",\n".join(f"    (0x{key:x}, {_string_literal(value)})" for key, value in pairs)
    return f"/// {doc}\npub static {name}: &[(u32, &str)] = &[\n{rows},\n];\n"


def _combining_classes():
    runs = []
    for code in _scalar_values():
        klass = unicodedata.combining(chr(code))
        if not klass:
            continue
        if runs and runs[-1][1] + 1 == code and runs[-1][2] == klass:
            runs[-1][1] = code
        else:
            runs.append([code, code, klass])
    rows = ",\n".join(f"    (0x{first:x}, 0x{last:x}, {klass})" for first, last, klass in runs)
    return ("/// Canonical combining class by range, for every code point whose class is not zero.\n"
            f"pub static COMBINING_CLASS: &[(u32, u32, u8)] = &[\n{rows},\n];\n")


def _compositions():
    """Primary composites: the pairs whose canonical composition is one character (composition exclusions drop out
    because the interpreter does not compose them back)."""
    rows = []
    for code in _scalar_values():
        if HANGUL_FIRST <= code <= HANGUL_LAST:
            continue
        decomposition = unicodedata.decomposition(chr(code))
        if not decomposition or decomposition.startswith("<"):
            continue
        parts = [int(part, 16) for part in decomposition.split()]
        if len(parts) != 2:
            continue
        if unicodedata.normalize("NFC", chr(parts[0]) + chr(parts[1])) == chr(code):
            rows.append((parts[0], parts[1], code))
    rows.sort()
    body = ",\n".join(f"    (0x{first:x}, 0x{second:x}, 0x{composite:x})" for first, second, composite in rows)
    return ("/// Canonical composition pairs (first, second, composite), sorted for binary search.\n"
            f"pub static COMPOSITIONS: &[(u32, u32, u32)] = &[\n{body},\n];\n")


def build_rust():
    canonical, compatibility, casefold, lower, upper = [], [], [], [], []
    for code in _scalar_values():
        char = chr(code)
        if not HANGUL_FIRST <= code <= HANGUL_LAST:
            nfd = unicodedata.normalize("NFD", char)
            nfkd = unicodedata.normalize("NFKD", char)
            if nfd != char:
                canonical.append((code, nfd))
            if nfkd != nfd:
                compatibility.append((code, nfkd))
        folded = char.casefold()
        if folded != char:
            casefold.append((code, folded))
        simple_lower = _sre.unicode_tolower(code)
        if simple_lower != code:
            lower.append((code, simple_lower))
        full_upper = char.upper()
        if full_upper != char and len(full_upper) == 1:
            upper.append((code, ord(full_upper)))
    extra_cases = sorted((key, ) + tuple(values) for key, values in _casefix._EXTRA_CASES.items())
    extra_rows = ",\n".join("    &[" + ", ".join(f"0x{member:x}" for member in row) + "]" for row in extra_cases)
    parts = [
        "// SPDX-License-Identifier: Apache-2.0\n"
        "// Copyright 2026 Crystal Warden Supply Chain Labs LLC\n"
        "// GENERATED by prismpath/portable/gen_guard_tables_rs.py from the Python interpreter that is the reference\n"
        f"// (Python {sys.version_info.major}.{sys.version_info.minor}, Unicode {unicodedata.unidata_version}). Do not edit by hand.\n"
        "//! The Unicode tables the guard folds text with, as the Python reference reads them.\n",
        _string_table("CANONICAL_DECOMPOSITION", "Full canonical decomposition (NFD) of each character it changes, Hangul syllables aside.", canonical),
        _string_table("COMPATIBILITY_DECOMPOSITION", "Full compatibility decomposition (NFKD) of each character it changes beyond its NFD, Hangul syllables aside.", compatibility),
        _combining_classes(),
        _compositions(),
        _string_table("CASEFOLD", "`str.casefold` of each character it changes.", casefold),
        _pair_table("SIMPLE_LOWER", "The simple lower case mapping `re` uses to match a pattern ignoring case, for each character it changes.", lower),
        _pair_table("SIMPLE_UPPER", "The single character upper case mapping of each character that has one.", upper),
        f"/// The extra case equivalences `re` adds when ignoring case: each row is a set of lowered characters that match one another.\npub static EXTRA_CASES: &[&[u32]] = &[\n{extra_rows},\n];\n",
        _range_table("WORD", "Characters `\\w` matches: `str.isalnum` or an underscore.", [c for c in _scalar_values() if chr(c).isalnum() or c == 0x5f]),
        _range_table("SPACE", "Characters `\\s` matches: `str.isspace`.", [c for c in _scalar_values() if chr(c).isspace()]),
        _range_table("NOT_PRINTABLE", "Characters `str.isprintable` refuses, which `repr` writes as an escape.", [c for c in _scalar_values() if not chr(c).isprintable()]),
        _range_table("DECIMAL", "Characters `\\d` matches: `str.isdecimal`.", [c for c in _scalar_values() if chr(c).isdecimal()]),
    ]
    return "\n".join(parts)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    text = build_rust()
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT}: not what this interpreter generates now")
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
