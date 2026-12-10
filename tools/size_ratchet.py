#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The size ratchet: a module over 1000 lines or a function over 120 lines may not grow, and nothing new may cross.

The coding standard asks for one responsibility per module and per function, and the readability review measured
modules and functions far past the limits. Splitting them is slow work done in steps, so this check holds the line
while it happens. tools/size_baseline.json records every module and function over its limit today with its size.
The check fails on three things, each with the file and what to do.
  * a module or function over the limit that is not in the baseline, a new crossing;
  * a module or function in the baseline that is now longer than the baseline records, which is growth;
  * a source file that cannot be read as the language it claims to be, since a file the check cannot measure is a file
    it cannot hold.
A module or function that shrank passes and is reported. The baseline never changes by itself. After a split, run
`python tools/size_ratchet.py --shrink-baseline` to lower the recorded sizes and delete the entries that are now under
the limit. That flag never adds an entry and never raises a number.

Python is measured with the syntax tree, Rust with a small scanner that blanks comments and string literals and then
matches braces. A function is measured from its `def` or `fn` line to its last line, so a decorator or attribute is not
counted. Test code is not measured, since a long test table is not a long decision. Dependency free (stdlib only).

Run: python tools/size_ratchet.py [--root DIR] [--baseline FILE] [--shrink-baseline | --regenerate-baseline].
Exit 1 on any failure."""
import argparse
import ast
import json
import os
import re
import sys

MODULE_LINE_LIMIT = 1000
FUNCTION_LINE_LIMIT = 120
SOURCE_SUFFIXES = (".py", ".rs")
SKIPPED_DIRECTORIES = {".git", "target", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "build"}
DEFAULT_BASELINE = os.path.join("tools", "size_baseline.json")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

RUST_FUNCTION = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
RUST_RAW_STRING_START = re.compile(r'b?r(#*)"')


def is_test_code(relative_path):
    parts = relative_path.split("/")
    return "tests" in parts[:-1] or parts[-1].startswith("test_") or parts[-1] == "conftest.py"


def source_files(root):
    """Relative paths, with forward slashes, of every Python and Rust source file that is not test code."""
    found = []
    for directory, subdirectories, filenames in os.walk(root):
        subdirectories[:] = sorted(name for name in subdirectories if name not in SKIPPED_DIRECTORIES)
        for filename in sorted(filenames):
            relative_path = os.path.relpath(os.path.join(directory, filename), root).replace(os.sep, "/")
            if filename.endswith(SOURCE_SUFFIXES) and not is_test_code(relative_path):
                found.append(relative_path)
    return found


# ---- Python

def python_function_lengths(source):
    """[(qualified name, length)] for every function and method, the name qualified by its enclosing classes and
    functions. Raises SyntaxError for source Python cannot parse."""
    lengths = []

    def visit(node, qualifier):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{qualifier}.{child.name}" if qualifier else child.name
                if not isinstance(child, ast.ClassDef):
                    lengths.append((name, child.end_lineno - child.lineno + 1))
                visit(child, name)
            else:
                visit(child, qualifier)

    visit(ast.parse(source), "")
    return lengths


# ---- Rust

def blank_rust_comments_and_strings(source):
    """The source with comments and the inside of string and character literals replaced by spaces. Newlines stay, so a
    line number in the result is the line number in the source, and the braces left are code."""
    out = []
    index, length = 0, len(source)

    def blank(text):
        return "".join(character if character == "\n" else " " for character in text)

    while index < length:
        pair = source[index:index + 2]
        raw = RUST_RAW_STRING_START.match(source, index)
        if pair == "//":
            end = source.find("\n", index)
            end = length if end < 0 else end
            out.append(blank(source[index:end]))
            index = end
        elif pair == "/*":
            depth, end = 1, index + 2
            while end < length and depth:
                if source[end:end + 2] == "/*":
                    depth, end = depth + 1, end + 2
                elif source[end:end + 2] == "*/":
                    depth, end = depth - 1, end + 2
                else:
                    end += 1
            out.append(blank(source[index:end]))
            index = end
        elif raw and (index == 0 or not (source[index - 1].isalnum() or source[index - 1] == "_")):
            closing = '"' + raw.group(1)
            end = source.find(closing, raw.end())
            end = length if end < 0 else end + len(closing)
            out.append(blank(source[index:end]))
            index = end
        elif source[index] == '"':
            end = index + 1
            while end < length and source[end] != '"':
                end += 2 if source[end] == "\\" else 1
            out.append(blank(source[index:end + 1]))
            index = end + 1
        elif source[index] == "'":
            end = rust_character_literal_end(source, index)
            if end:
                out.append(blank(source[index:end]))
                index = end
            else:                      # a lifetime such as 'a, which has no closing quote
                out.append("'")
                index += 1
        else:
            out.append(source[index])
            index += 1
    return "".join(out)


def rust_character_literal_end(source, index):
    """The index after a character literal that starts at `index`, or 0 when the quote starts a lifetime."""
    if source[index + 1:index + 2] == "\\":
        end = source.find("'", index + 3)
        return end + 1 if 0 < end - index <= 12 else 0
    if source[index + 2:index + 3] == "'" and source[index + 1:index + 2] not in ("'", "\n"):
        return index + 3
    return 0


def rust_body_end(blanked, start):
    """The index of the brace that closes the body of the function whose signature starts at `start`, or -1 for a
    function with no body, such as a trait method that ends in a semicolon."""
    parentheses = 0
    index = start
    while index < len(blanked):
        character = blanked[index]
        if character in "([":
            parentheses += 1
        elif character in ")]":
            parentheses -= 1
        elif character == ";" and parentheses == 0:
            return -1
        elif character == "{" and parentheses == 0:
            return matching_brace(blanked, index)
        index += 1
    return -1


def matching_brace(blanked, opening):
    depth = 0
    for index in range(opening, len(blanked)):
        if blanked[index] == "{":
            depth += 1
        elif blanked[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    raise ValueError("a brace is never closed")


def rust_function_lengths(source):
    """[(name, length)] for every function with a body. A name used twice in a file gets `#2`, `#3` in file order."""
    blanked = blank_rust_comments_and_strings(source)
    lengths, seen = [], {}
    for match in RUST_FUNCTION.finditer(blanked):
        end = rust_body_end(blanked, match.end())
        if end < 0:
            continue
        first_line = blanked.count("\n", 0, match.start()) + 1
        last_line = blanked.count("\n", 0, end) + 1
        seen[match.group(1)] = seen.get(match.group(1), 0) + 1
        name = match.group(1) if seen[match.group(1)] == 1 else f"{match.group(1)} #{seen[match.group(1)]}"
        lengths.append((name, last_line - first_line + 1))
    return lengths


# ---- the measurement, the baseline and the comparison

def measure(root):
    """({module path: lines}, {path::function: lines}, [problem]), keeping only what is over its limit."""
    modules, functions, problems = {}, {}, []
    for relative_path in source_files(root):
        with open(os.path.join(root, relative_path), encoding="utf-8", errors="replace") as handle:
            source = handle.read()
        line_count = len(source.splitlines())
        if line_count > MODULE_LINE_LIMIT:
            modules[relative_path] = line_count
        try:
            lengths = python_function_lengths(source) if relative_path.endswith(".py") else rust_function_lengths(source)
        except (SyntaxError, ValueError) as error:
            problems.append(f"{relative_path} cannot be measured ({error}); fix the file so the size check can hold it")
            continue
        seen = {}
        for name, length in lengths:
            seen[name] = seen.get(name, 0) + 1
            key = f"{relative_path}::{name}" if seen[name] == 1 else f"{relative_path}::{name} #{seen[name]}"
            if length > FUNCTION_LINE_LIMIT:
                functions[key] = length
    return modules, functions, problems


def read_baseline(path):
    if not os.path.exists(path):
        return {"modules": {}, "functions": {}}
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    return {"modules": dict(data.get("modules", {})), "functions": dict(data.get("functions", {}))}


def write_baseline(path, modules, functions):
    """Sorted, one entry to a line, so two branches that shrink different entries merge by line."""
    doc = (f"The size ratchet. Every module over {MODULE_LINE_LIMIT} lines and every function over "
           f"{FUNCTION_LINE_LIMIT} lines, with its size today. tools/size_ratchet.py fails when one of these grows or "
           "when anything else crosses its limit. Lower the numbers with python tools/size_ratchet.py "
           "--shrink-baseline after a split. The file only shrinks.")
    lines = ["{", f'  "_doc": {json.dumps(doc)},']
    for section, entries in (("modules", modules), ("functions", functions)):
        keys = sorted(entries)
        lines.append(f'  "{section}": {{' + ("}" if not keys else ""))
        for position, key in enumerate(keys):
            lines.append(f"    {json.dumps(key)}: {entries[key]}" + ("," if position < len(keys) - 1 else ""))
        if keys:
            lines.append("  }")
        lines[-1] += "," if section == "modules" else ""
    lines.append("}")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def compare(found, baseline, kind, limit):
    """([failure], [shrunk note]) for one section, `found` and `baseline` being {name: lines}."""
    failures, shrunk = [], []
    for name in sorted(found):
        if name not in baseline:
            failures.append(f"{name}: {found[name]} lines, a new {kind} over {limit}. Split it before it lands; "
                            f"the baseline does not take new entries")
        elif found[name] > baseline[name]:
            failures.append(f"{name}: grew from {baseline[name]} to {found[name]} lines, over the limit of {limit}. "
                            f"Move the new code into its own {kind}")
        elif found[name] < baseline[name]:
            shrunk.append(f"{name}: {baseline[name]} to {found[name]}")
    shrunk += [f"{name}: {baseline[name]} to under {limit}" for name in sorted(set(baseline) - set(found))]
    return failures, shrunk


def shrink(found, baseline):
    """The baseline with each recorded size lowered to today's, and each entry that is under its limit deleted."""
    return {name: min(size, found[name]) for name, size in baseline.items() if name in found}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=ROOT, help="the repository root (default: this checkout)")
    parser.add_argument("--baseline", default=None, help=f"the baseline file (default: {DEFAULT_BASELINE} under the root)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--shrink-baseline", action="store_true",
                      help="lower recorded sizes to today's and delete entries now under the limit. It never adds or raises")
    mode.add_argument("--regenerate-baseline", action="store_true",
                      help="write the baseline whole from the tree. Only the change that adds this check uses it")
    args = parser.parse_args(argv)
    baseline_path = args.baseline or os.path.join(args.root, DEFAULT_BASELINE)
    modules, functions, problems = measure(args.root)
    if args.regenerate_baseline and not problems:
        write_baseline(baseline_path, modules, functions)
        print(f"baseline written: {len(modules)} modules, {len(functions)} functions")
        return 0
    baseline = read_baseline(baseline_path)
    if args.shrink_baseline and not problems:
        kept_modules, kept_functions = shrink(modules, baseline["modules"]), shrink(functions, baseline["functions"])
        write_baseline(baseline_path, kept_modules, kept_functions)
        print(f"baseline shrunk: modules {len(baseline['modules'])} to {len(kept_modules)}, "
              f"functions {len(baseline['functions'])} to {len(kept_functions)}")
        baseline = {"modules": kept_modules, "functions": kept_functions}
    module_failures, module_shrunk = compare(modules, baseline["modules"], "module", MODULE_LINE_LIMIT)
    function_failures, function_shrunk = compare(functions, baseline["functions"], "function", FUNCTION_LINE_LIMIT)
    failures = problems + module_failures + function_failures
    for line in failures:
        print("FAIL " + line)
    shrunk = module_shrunk + function_shrunk
    if shrunk:
        print(f"{len(shrunk)} entries shrank. Run python tools/size_ratchet.py --shrink-baseline to keep the gain:")
        for line in shrunk:
            print("  " + line)
    print(f"size ratchet: {'FAIL' if failures else 'PASS'} ({len(modules)} modules over {MODULE_LINE_LIMIT}, "
          f"{len(functions)} functions over {FUNCTION_LINE_LIMIT})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
