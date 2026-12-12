# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Generate the Unicode tables of the Rust crate from the Python interpreter that is the reference.

    python prismpath/portable/gen_unicode_rs.py          writes the files of prismpath-rs/src/unicode_tables/
    python prismpath/portable/gen_unicode_rs.py --check  exits 1 if the file is not what this interpreter generates

The guard and the classifier's name fold both read these tables, through `prismpath-rs/src/unicode.rs`. They fold text
with Python's own Unicode behaviour: `str.casefold`, the NFD, NFKD and NFC forms, the canonical combining class, and
the word, space and decimal classes a `re` pattern reads for `\\w`, `\\s` and `\\d`.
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

OUT_DIR = Path(__file__).resolve().parents[2] / "prismpath-rs" / "src" / "unicode_tables"
LINE_WIDTH = 118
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


def _packed(entries):
    """The entries as comma separated rows no wider than the line width, so a large table stays a few hundred lines."""
    lines, current = [], "   "
    for entry in entries:
        piece = f" {entry},"
        if len(current) + len(piece) > LINE_WIDTH and current.strip():
            lines.append(current)
            current = "   "
        current += piece
    if current.strip():
        lines.append(current)
    return "\n".join(lines)


def _table(name, doc, element_type, entries):
    return f"/// {doc}\npub static {name}: &[{element_type}] = &[\n{_packed(entries)}\n];\n"


def _range_table(name, doc, codes):
    return _table(name, doc, "(u32, u32)", [f"(0x{first:x}, 0x{last:x})" for first, last in _ranges(codes)])


def _mapping_tables(name, doc, pairs):
    """A mapping to text, split in two: the characters that map to one character, as number pairs, and the rest, as text."""
    single = [(key, ord(value)) for key, value in pairs if len(value) == 1]
    multiple = [(key, value) for key, value in pairs if len(value) != 1]
    return (_table(f"{name}_SINGLE", f"{doc} The ones that map to one character.", "(u32, u32)", [f"(0x{key:x}, 0x{value:x})" for key, value in single])
            + "\n"
            + _table(f"{name}_TEXT", f"{doc} The ones that map to more than one.", "(u32, &str)", [f"(0x{key:x}, {_string_literal(value)})" for key, value in multiple]))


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
    return _table("COMBINING_CLASS", "Canonical combining class by range, for every code point whose class is not zero.", "(u32, u32, u8)",
                  [f"(0x{first:x}, 0x{last:x}, {klass})" for first, last, klass in runs])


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
    return _table("COMPOSITIONS", "Canonical composition pairs (first, second, composite), sorted for binary search.", "(u32, u32, u32)",
                  [f"(0x{first:x}, 0x{second:x}, 0x{composite:x})" for first, second, composite in rows])


HEADER = ("// SPDX-License-Identifier: Apache-2.0\n"
          "// Copyright 2026 Crystal Warden Supply Chain Labs LLC\n"
          "// GENERATED by prismpath/portable/gen_unicode_rs.py from the Python interpreter that is the reference\n"
          f"// (Python {sys.version_info.major}.{sys.version_info.minor}, Unicode {unicodedata.unidata_version}). Do not edit by hand.\n")


def build_files():
    """The generated files, by name: the module that re-exports them and one file per family of tables."""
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
    extra = _table("EXTRA_CASES", "The extra case equivalences `re` adds when ignoring case: each row is a set of lowered characters that match one another.",
                   "&[u32]", ["&[" + ", ".join(f"0x{member:x}" for member in row) + "]" for row in extra_cases])
    lower_pairs = [(code, chr(value)) for code, value in lower]
    upper_pairs = [(code, chr(value)) for code, value in upper]
    files = {
        "canonical.rs": "\n".join([
            HEADER + "//! Full canonical (NFD) decompositions, Hangul syllables aside.\n",
            _mapping_tables("CANONICAL_DECOMPOSITION", "Full canonical decomposition of each character it changes.", canonical)]),
        "compatibility.rs": "\n".join([
            HEADER + "//! Full compatibility (NFKD) decompositions, Hangul syllables aside.\n",
            _mapping_tables("COMPATIBILITY_DECOMPOSITION", "Full compatibility decomposition of each character it changes beyond its NFD.", compatibility)]),
        "composition.rs": "\n".join([HEADER + "//! Canonical combining classes and composition pairs.\n", _combining_classes(), _compositions()]),
        "case.rs": "\n".join([
            HEADER + "//! Case folding and the case mappings `re` reads when it ignores case.\n",
            _mapping_tables("CASEFOLD", "`str.casefold` of each character it changes.", casefold),
            _table("SIMPLE_LOWER", "The simple lower case mapping `re` uses to match a pattern ignoring case, for each character it changes.", "(u32, u32)",
                   [f"(0x{key:x}, 0x{ord(value):x})" for key, value in lower_pairs]),
            _table("SIMPLE_UPPER", "The single character upper case mapping of each character that has one.", "(u32, u32)",
                   [f"(0x{key:x}, 0x{ord(value):x})" for key, value in upper_pairs]),
            extra]),
        "classes.rs": "\n".join([
            HEADER + "//! The character classes a Python `re` pattern and `repr` read.\n",
            _range_table("WORD", "Characters `\\w` matches: `str.isalnum` or an underscore.", [c for c in _scalar_values() if chr(c).isalnum() or c == 0x5f]),
            _range_table("SPACE", "Characters `\\s` matches: `str.isspace`.", [c for c in _scalar_values() if chr(c).isspace()]),
            _range_table("DECIMAL", "Characters `\\d` matches: `str.isdecimal`.", [c for c in _scalar_values() if chr(c).isdecimal()]),
            _range_table("NOT_PRINTABLE", "Characters `str.isprintable` refuses, which `repr` writes as an escape.", [c for c in _scalar_values() if not chr(c).isprintable()])]),
    }
    files["mod.rs"] = (HEADER + "//! The Unicode tables the crate folds text with, as the Python reference reads them.\n\n"
                       + "".join(f"mod {name[:-3]};\n" for name in sorted(files)) + "\n"
                       + "".join(f"pub use {name[:-3]}::*;\n" for name in sorted(files)))
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    files = build_files()
    if args.check:
        stale = [name for name, text in files.items() if not (OUT_DIR / name).exists() or (OUT_DIR / name).read_text(encoding="utf-8") != text]
        for name in stale:
            print(f"{OUT_DIR / name}: not what this interpreter generates now")
        return 1 if stale else 0
    OUT_DIR.mkdir(exist_ok=True)
    for name, text in files.items():
        (OUT_DIR / name).write_text(text, encoding="utf-8")
        print(f"wrote {OUT_DIR / name} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
