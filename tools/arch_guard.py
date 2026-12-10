#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The architecture guard: the Dictionary's enforceable contract, checked, plus the adapter scorecard.

Nine things fail the build, each with the file, the line and what to do. The first four are the original contract.
  * a domain noun or an adapter import inside a CORE module (the hexagonal bright line, Signal 1);
  * a declared path that does not exist: a core module, an adapter's code or flow, an orchestration
    module, the console. A checker that skips a missing module is a checker that can be silenced by
    deleting the module, so absence is an error, never a skip;
  * a deprecated identifier used outside the paths that keep it alive on purpose (a shim that warns,
    the test that pins the warning) and outside certified paths, which never move;
  * vocabulary drift: a term named in docs/vocabulary.json with no entry in docs/DICTIONARY.md, or a
    domain the dictionary does not name, so the two files cannot part ways silently;
  * a banned bare word in an identifier (`bare_words` of docs/vocabulary.json): a Python or Rust name, attribute, parameter,
    keyword, function, class or type one of whose words is the banned word with no qualifier the entry allows just before it,
    outside the paths that use the word in another field's sense and outside certified paths (Dictionary rule 15
    bans a bare `point`, so `point` and `points` must be `information_point` or `enforcement_point`);
  * a production file that is in no layer, or in two, or a declared one that is gone (S1);
  * a wrong way import between layers, function level imports included, an adapter importing another adapter
    package, another module's private name used, a file outside the onion that both calls a `decide` and calls an
    `append` of two arguments (S2, S3, S5, S7), or a function outside the onion and tooling whose decision, followed
    through its names and the package's functions, reaches a journal append or another write, or steers an act no
    receipt follows (`decision_flows`, one numbered line per site). Each is one line of tools/arch_baseline.json. A
    line that is not there fails, and so does a line there that is gone (--shrink-baseline deletes, nothing adds);
  * a target kind name written as a string literal in the generic enforcement point machinery, since every such
    literal is knowledge of one kind that belongs in that kind's row of the kind table (`kind_names`, one numbered
    line per site, tools/arch_kind_names.py);
  * on a branch named refactor-*, a path of tools/frozen_paths.txt that is modified, deleted or renamed against
    the merge base with main (G8).

The domain nouns, the deprecated identifiers and the certified paths come from docs/vocabulary.json,
the structured half of the Dictionary; the prose explains, this file enforces. Two trend signals are
reported and not gated: core churn since a baseline (Signal 3) and the marginal cost of each adapter
with its share of logic in Markdown (Signal 7).

Run: python tools/arch_guard.py [--baseline REF] [--shrink-baseline]. Dependency free (stdlib and git). Writes
docs/design/arch-scorecard.md (git ignored) and tools/arch_scorecard.json; exit 1 on any hard failure.
"""
import argparse
import ast
import json
import os
import re
import subprocess
import sys

try:                                              # run as a script (tools/ on the path) or imported as a package
    import arch_baseline_file
    import arch_kind_names
except ImportError:
    from tools import arch_baseline_file, arch_kind_names

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def loc(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as handle:
            return handle.read().splitlines()
    except OSError:
        return []


def noun_pattern(noun):
    """A noun written with its own \\b markers is a regex; a plain word gets word boundaries."""
    if "\\b" in noun:
        return re.compile(noun, re.I)
    return re.compile(r"\b" + re.escape(noun) + r"\b", re.I)


def scan_domain_nouns(path, domains):
    """[(line, domain, noun, text)] for every domain noun in the file, case insensitive."""
    compiled = [(domain, noun, noun_pattern(noun)) for domain, entry in domains.items() for noun in entry["nouns"]]
    hits = []
    for line_number, line in enumerate(read_lines(path), 1):
        for domain, noun, pattern in compiled:
            if pattern.search(line):
                hits.append((line_number, domain, noun, line.strip()[:80]))
    return hits


def scan_adapter_imports(path, adapter_code_modules):
    """[(line, module)] where the file imports an adapter code module."""
    stems = [os.path.splitext(os.path.basename(module_path))[0] for module_path in adapter_code_modules]
    if not stems:
        return []
    alternatives = "|".join(map(re.escape, stems))
    pattern = re.compile(r"^\s*(?:from\s+[\w.]*?\b(" + alternatives + r")\b|import\s+[\w.]*?\b(" + alternatives + r")\b)")
    hits = []
    for line_number, line in enumerate(read_lines(path), 1):
        if pattern.search(line):
            hits.append((line_number, next(stem for stem in stems if stem in line)))
    return hits


def python_files(root, scan_roots):
    for scan_root in scan_roots:
        base = os.path.join(root, scan_root)
        for directory, subdirectories, files in os.walk(base):
            subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".venv", "node_modules", "target")]
            for name in files:
                if name.endswith(".py"):
                    yield os.path.relpath(os.path.join(directory, name), root).replace(os.sep, "/")


def path_is_under(relative_path, prefixes):
    return any(relative_path == prefix or relative_path.startswith(prefix.rstrip("/") + "/") or
               (prefix.endswith("/") and relative_path.startswith(prefix)) for prefix in prefixes)


def scan_deprecated(root, scan_roots, vocabulary):
    """[(file, line, identifier, canonical, text)] for a deprecated identifier outside its allowed
    paths and outside the certified paths."""
    certified = vocabulary.get("certified", {}).get("paths", [])
    findings = []
    entries = [(entry, re.compile(entry["identifier"] if "\\b" in entry["identifier"] else r"\b" + re.escape(entry["identifier"]) + r"\b"))
               for entry in vocabulary.get("deprecated", [])]
    for relative_path in python_files(root, scan_roots):
        if path_is_under(relative_path, certified):
            continue
        lines = None
        for entry, pattern in entries:
            if path_is_under(relative_path, entry.get("allowed_paths", [])):
                continue
            if lines is None:
                lines = read_lines(os.path.join(root, relative_path))
            for line_number, line in enumerate(lines, 1):
                if pattern.search(line):
                    findings.append((relative_path, line_number, entry["identifier"], entry["canonical"], line.strip()[:80]))
    return findings


def identifier_words(identifier):
    """The lower case words of an identifier, split at underscores and at a lower to upper case step, so
    `information_point_for`, `INFORMATION_POINTS` and `RecordingInformationPoint` each give their words."""
    return [word.lower() for word in re.split(r"_+|(?<=[a-z0-9])(?=[A-Z])", identifier) if word]


def bare_word_in(identifier, word, qualifiers):
    """True when one of the identifier's words is `word` or its plural and the word before it is not a qualifier."""
    words = identifier_words(identifier)
    return any(each in (word, word + "s") and (index == 0 or words[index - 1] not in qualifiers)
               for index, each in enumerate(words))


def names_in(tree):
    """(line, name) for every name a Python tree binds or reads: a variable, an attribute, a parameter, a keyword
    argument, a function, a class and an import alias. Strings and comments are prose, which this does not read."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.lineno, node.id
        elif isinstance(node, ast.arg):
            yield node.lineno, node.arg
        elif isinstance(node, ast.Attribute):
            yield node.lineno, node.attr
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield node.lineno, node.name
        elif isinstance(node, ast.keyword) and node.arg:
            yield node.lineno, node.arg
        elif isinstance(node, ast.alias):
            yield node.lineno, node.asname or node.name.split(".")[-1]


def qualified_names(word, vocabulary):
    """The qualified forms the Dictionary gives a banned word, as identifiers (`information_point`)."""
    for entry in vocabulary.get("bare_words", []):
        if entry["word"] == word:
            return [term.replace(" ", "_") for term in entry.get("terms", [])] or [word]
    return [word]


def scan_bare_words(root, scan_roots, vocabulary):
    """[(file, line, word, identifier)] for an identifier that holds a banned bare word, outside the entry's allowed
    paths and the certified paths. A file that does not parse is skipped here, since the layer checks report it."""
    certified = vocabulary.get("certified", {}).get("paths", [])
    entries = vocabulary.get("bare_words", [])
    findings = []
    for relative_path in python_files(root, scan_roots):
        if path_is_under(relative_path, certified):
            continue
        wanted = [entry for entry in entries if not path_is_under(relative_path, entry.get("allowed_paths", []))]
        if not wanted:
            continue
        try:
            tree = ast.parse("\n".join(read_lines(os.path.join(root, relative_path))))
        except SyntaxError:
            continue
        seen = set()
        for line_number, name in names_in(tree):
            for entry in wanted:
                key = (line_number, name, entry["word"])
                if key not in seen and bare_word_in(name, entry["word"], set(entry.get("qualifiers", []))):
                    seen.add(key)
                    findings.append((relative_path, line_number, entry["word"], name))
    return sorted(findings)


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


def scan_bare_words_in_rust(root, rust_roots, vocabulary):
    """[(file, line, word, identifier)] for a Rust identifier that holds a banned bare word, under the same
    qualifiers and allowed paths as the Python scan."""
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


def dictionary_terms(dictionary_path):
    """The set of entry names in the dictionary, the bold term before the colon."""
    return {match.group(1) for match in re.finditer(r"^\*\*([^*]+)\*\*:", "\n".join(read_lines(dictionary_path)), re.M)}


def vocabulary_drift(vocabulary, dictionary_path):
    """Every term the vocabulary names must be a dictionary entry, and every domain must be named in
    the dictionary's domain paragraph, so an enforced word is always an explained word."""
    text = "\n".join(read_lines(dictionary_path))
    terms = dictionary_terms(dictionary_path)
    problems = []
    for entry in vocabulary.get("deprecated", []) + vocabulary.get("certified", {}).get("identifiers", []):
        if entry.get("term") not in terms:
            problems.append(f"vocabulary names the term {entry.get('term')!r} for {entry['identifier']!r}, and the dictionary has no such entry")
    for entry in vocabulary.get("bare_words", []):
        for term in entry.get("terms", []):
            if term not in terms:
                problems.append(f"vocabulary bans the bare word {entry['word']!r} in favour of the term {term!r}, and the dictionary has no such entry")
    for domain in vocabulary.get("domains", {}):
        if not re.search(r"\b" + re.escape(domain) + r"\b", text):
            problems.append(f"vocabulary declares the domain {domain!r} and the dictionary never names it")
    if "docs/vocabulary.json" not in text:
        problems.append("the dictionary does not name docs/vocabulary.json as its enforceable half")
    return problems


def missing_declared_paths(root, package_directory, config):
    """Every declared path, relative to the package directory, that does not exist."""
    declared = list(config.get("core_modules", []))
    for adapter in config.get("adapters", {}).values():
        declared += adapter.get("code", []) + adapter.get("flows", [])
    declared += config.get("orchestration_fallback", []) + config.get("console", [])
    return [path for path in declared if not os.path.exists(os.path.join(package_directory, path))]


def git_core_churn(root, package_directory, core_modules, baseline):
    if not baseline:
        return None
    paths = [os.path.join(package_directory, module) for module in core_modules]
    try:
        out = subprocess.run(["git", "-C", root, "diff", "--numstat", baseline, "--", *paths],
                             capture_output=True, text=True, timeout=30)
        if out.returncode != 0:
            return {"error": out.stderr.strip()[:120]}
        added = removed = files = 0
        for line in out.stdout.splitlines():
            columns = line.split("\t")
            if len(columns) >= 3 and columns[0].isdigit():
                added += int(columns[0])
                removed += int(columns[1]) if columns[1].isdigit() else 0
                files += 1
        return {"baseline": baseline, "core_files_changed": files, "lines_added": added, "lines_removed": removed}
    except Exception as error:
        return {"error": str(error)[:120]}


# ---- layers, import direction, private use, the governor rule, the baseline and the frozen paths (R0) ----

LAYER_RANK = {"kernel": 0, "ports": 1, "onion": 2, "adapter": 3, "surface": 4, "tooling": 5}
# importer layer -> the layers it may import. An adapter may import another adapter only inside its own package.
ALLOWED = {
    "kernel": {"kernel"},
    "ports": {"kernel", "ports"},
    "onion": {"kernel", "ports", "onion"},
    "adapter": {"kernel", "ports", "onion", "adapter"},
    "surface": {"kernel", "ports", "onion", "adapter", "surface"},
    "tooling": set(LAYER_RANK),
}
BASELINE_SECTIONS = arch_baseline_file.BASELINE_SECTIONS
read_baseline, write_baseline = arch_baseline_file.read_baseline, arch_baseline_file.write_baseline
compare_baseline = arch_baseline_file.compare_baseline


def production_files(package_directory, exempt_directories):
    """Every .py file under the package, relative to it, outside the exempt directory names."""
    found = []
    for directory, subdirectories, files in os.walk(package_directory):
        subdirectories[:] = sorted(name for name in subdirectories if name != "__pycache__" and name not in exempt_directories)
        for name in sorted(files):
            if name.endswith(".py"):
                found.append(os.path.relpath(os.path.join(directory, name), package_directory).replace(os.sep, "/"))
    return sorted(found)


def declared_layers(config):
    """({file: layer}, [problems]). A file declared twice is a problem."""
    table, problems = {}, []
    for layer, files in config.get("layers", {}).items():
        if layer not in LAYER_RANK:
            problems.append(f"the layer {layer!r} is not one of {', '.join(LAYER_RANK)}")
        for path in files:
            if path in table:
                problems.append(f"{path} is declared in two layers, {table[path]} and {layer}")
            table[path] = layer
    return table, problems


def layer_problems(package_directory, config):
    """(layer table, [problems]): a production file in no layer, and a declared file that is gone."""
    table, problems = declared_layers(config)
    present = production_files(package_directory, set(config.get("layer_exempt_dirs", ["tests"])))
    problems += [f"{path} is in no layer; declare it in tools/arch_guard.config.json" for path in present if path not in table]
    problems += [f"{path} is declared in a layer and does not exist; remove it from the config in the change that removes the file"
                 for path in sorted(table) if path not in set(present)]
    return table, problems


class Resolver:
    """Dotted module name to file, and the alias modules that only re export a moved module."""

    def __init__(self, package_directory, files):
        self.package_directory = package_directory
        self.files = set(files)
        self.aliases = {}

    def file_of(self, dotted):
        """The file of a dotted module name under prismpath, or None."""
        if dotted != "prismpath" and not dotted.startswith("prismpath."):
            return None
        relative = dotted[len("prismpath"):].lstrip(".").replace(".", "/")
        for candidate in ((relative + ".py") if relative else None, (relative + "/__init__.py") if relative else "__init__.py"):
            if candidate and candidate in self.files:
                return self.follow(candidate)
        return None

    def follow(self, path):
        """The file an alias module stands for, so an import of the old name is judged as the new one."""
        if path not in self.aliases:
            self.aliases[path] = None
            target = self.alias_target(path)
            self.aliases[path] = target
        return self.aliases[path] or path

    def alias_target(self, path):
        if "/" in path:
            return None
        try:
            with open(os.path.join(self.package_directory, path), encoding="utf-8") as handle:
                source = handle.read()
        except OSError:
            return None
        if "_sys.modules[__name__] = _m" not in source:
            return None
        match = re.search(r"^from (prismpath(?:\.\w+)*) import (\w+) as _m$", source, re.M)
        if not match:
            return None
        return self.file_of(match.group(1) + "." + match.group(2))

    def is_alias(self, path):
        self.follow(path)
        return self.aliases.get(path) is not None


def _is_type_checking(test):
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or \
           (isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")


def _is_main_guard(test):
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"
            and len(test.comparators) == 1 and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value == "__main__")


def live_nodes(tree):
    """Every node of the tree except the body of `if TYPE_CHECKING:` and of `if __name__ == "__main__":` (S8).
    Function level imports are live."""
    stack = [tree]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, ast.If) and (_is_type_checking(node.test) or _is_main_guard(node.test)):
            stack.append(node.test)
            stack.extend(node.orelse)
            continue
        stack.extend(ast.iter_child_nodes(node))


def _package_of(path):
    """The dotted package a file's relative imports start from."""
    parts = ["prismpath"] + path.split("/")[:-1]
    return parts


def import_targets(resolver, path, node):
    """[(file, bound name or None, module file or None)] for one Import or ImportFrom node. The third item is the
    module a bound name stands for, for the private use check."""
    out = []
    if isinstance(node, ast.Import):
        for item in node.names:
            target = resolver.file_of(item.name)
            if target is not None:
                bound = item.asname or item.name.split(".")[0]
                out.append((target, bound if item.asname else item.name, target))
        return out
    if node.level:
        base = _package_of(path)[:len(_package_of(path)) - (node.level - 1)]
        module = ".".join(base + ([node.module] if node.module else []))
    else:
        module = node.module or ""
    if not (module == "prismpath" or module.startswith("prismpath.")):
        return out
    base_file = resolver.file_of(module)
    for item in node.names:
        sub = resolver.file_of(module + "." + item.name) if item.name != "*" else None
        if sub is not None and sub != base_file:
            out.append((sub, item.asname or item.name, sub))
        elif base_file is not None:
            out.append((base_file, None, None))
    return out


def file_imports(resolver, path, tree):
    """(set of imported files, module aliases {name: file}) over the live nodes of one file."""
    imported, bound = set(), {}
    for node in live_nodes(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for target, name, module in import_targets(resolver, path, node):
                imported.add(target)
                if name is not None and module is not None:
                    bound[name] = module
    return imported, bound


def _is_private(name):
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def dotted_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def private_uses(resolver, path, tree, bound):
    """[(target file, private name)] for every use of another module's private name in one file."""
    uses = []
    for node in live_nodes(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                base = _package_of(path)[:len(_package_of(path)) - (node.level - 1)]
                module_name = ".".join(base + ([node.module] if node.module else []))
            else:
                module_name = node.module or ""
            base_file = resolver.file_of(module_name)
            for item in node.names:
                if not _is_private(item.name):
                    continue
                target = resolver.file_of(module_name + "." + item.name) or base_file
                if target is not None and target != path:
                    uses.append((target, item.name))
        elif isinstance(node, ast.Attribute) and _is_private(node.attr):
            dotted = dotted_name(node.value)
            if dotted is None:
                continue
            target = bound.get(dotted) or resolver.file_of(dotted if dotted.startswith("prismpath") else "")
            if target is not None and target != path:
                uses.append((target, node.attr))
    return uses


def decides_outside_onion(tree):
    """True when one file both asks a policy to decide and appends to a run, which is the governor's sequence."""
    decides = appends = False
    for node in live_nodes(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "decide":
                decides = True
            elif node.func.attr == "append" and len(node.args) + len(node.keywords) >= 2:
                appends = True
    return decides and appends


# ------------------------------------------------------------------ a decision followed to what it does
# The rule above is a name match in one file. The rule below follows each decision made outside the onion through
# the code that holds it, within its function, through the functions of the package it is handed to, and through the
# functions that hand one back. A decision is the value of a `.decide(...)` call on anything that is not the onion's
# governor, or the value of a function that returns one. Whether a receiver is the governor is worked out from the
# code and not from its name: an instance of `onion/governor.py`'s `Governor`, or of a package class whose own
# `decide` calls that governor, known from a constructor call, an annotation, or an attribute the file sets from
# one. Handing the decision to that governor is the one way through, and a `Proposal` counts only when it is passed
# to the governor or returned (to a `govern` that asks for it).
#
# Each scope gives one baseline line per site, numbered as `private_use` numbers its sites, so a decision or a write
# added to a scope already in the baseline is a new line, and one taken away is a stale line.
#   `decides #n`               each decision made in a scope that has one of the findings below
#   `appends a receipt #n`     a decision or its reading reaches `append` or `record` of two arguments, the journal's
#                              receipt write (`Run.append`, `EpisodeRun.record`), outside the governor
#   `writes a file #n`         a decision or its reading reaches any other write (`write`, `write_bytes`, a helper of
#                              the package that writes what it is handed). That is any file, a spool as much as a
#                              receipt, so this rule does not tell the action floor's receipt from its spool line.
#                              `test_an_egress_floor_allow_opens_on_the_floor_receipt_alone` pins that receipt
#   `acts with no receipt`     a decision steers an `if`, `while` or `a if t else b`, never leaves the scope (returned,
#                              kept on an object, handed to the governor) and has no `appends a receipt` beside it
# The body of `if __name__ == "__main__":` is scanned too. What it misses is written as tests that assert the miss
# (tools/tests/test_arch_guard.py, `KNOWN_GAPS`).

#: the journal's receipt writes, with the fewest arguments each takes. An `append` or `record` of one argument is a
#: list's or a set's
JOURNAL_SINKS = {"append": 2, "record": 2}
#: the other writes a decision can reach
FILE_SINKS = {"write": 1, "writelines": 1, "write_bytes": 1, "write_text": 1}
RECEIPT_SINKS = {**JOURNAL_SINKS, **FILE_SINKS}
#: the streams a write to answers the caller (the hook's standard output, an HTTP handler's `wfile`), which is the
#: act a receipt comes before and not a receipt
ANSWER_STREAMS = {"stdout", "stderr", "wfile"}
#: the governor's file, its class and the proposal a `govern` asks for
GOVERNOR_FILES = ("onion/governor.py",)
GOVERNOR_CLASS, PROPOSAL_CLASS = "Governor", "Proposal"
#: what a call on a name does to that name, so `found.append(decision)` makes `found` hold a decision
_MUTATORS = {"append", "extend", "add", "update", "insert", "setdefault"}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _terminal(node):
    """The last name of a callee or a receiver: `b` of `a.b`, `f` of `f`, and of `G(...)` the name of `G`."""
    if isinstance(node, ast.Call):
        return _terminal(node.func)
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _scope_nodes(node):
    """The nodes of one scope. A function's scope holds its nested functions and lambdas, so a closure sees what it
    closes over. The module's scope stops at every function and class, each of which is its own."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        child = stack.pop()
        yield child
        if isinstance(node, ast.Module) and isinstance(child, _FUNCTIONS + (ast.ClassDef,)):
            continue
        stack.extend(ast.iter_child_nodes(child))


def _scopes(tree):
    """[(qualified name, node, enclosing class name or None)] for the module and every function not inside another
    function, methods named Class.method."""
    out = [("<module>", tree, None)]

    def visit(node, prefix, klass):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _FUNCTIONS):
                out.append((prefix + child.name, child, klass))
            elif isinstance(child, ast.ClassDef):
                visit(child, prefix + child.name + ".", child.name)
            else:
                visit(child, prefix, klass)
    visit(tree, "", None)
    return out


def _data_nodes(expr):
    """The nodes whose value can become `expr`'s value. The test of `a if t else b` steers and is not data."""
    stack = [expr]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, ast.IfExp):
            stack.extend((node.body, node.orelse))
            continue
        stack.extend(ast.iter_child_nodes(node))


def _target_names(target):
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for item in target.elts for name in _target_names(item)]
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _arguments(call):
    return list(call.args) + [keyword.value for keyword in call.keywords]


class _Types:
    """The classes one file's expressions stand for, as far as the code says: a class named where it is defined or
    imported from, an instance made by calling it, a parameter or a variable annotated with it, and an attribute the
    file sets from one of these (`self.gateway = gateway` with `gateway: Gateway`)."""

    def __init__(self, path, tree, bound):
        self.path, self.bound = path, bound
        self.classes = {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}
        self.attributes = {}
        for _round in range(2):
            for _name, scope, _klass in _scopes(tree):
                if not isinstance(scope, _FUNCTIONS):
                    continue
                env = self.env(scope)
                for node in _scope_nodes(scope):
                    if isinstance(node, ast.Assign):
                        for target in node.targets:
                            pairs = [(target, node.value)]
                            if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple) \
                                    and len(target.elts) == len(node.value.elts):
                                pairs = list(zip(target.elts, node.value.elts))     # `self.a, self.b = a, b`
                            for one, value in pairs:
                                if isinstance(one, ast.Attribute):
                                    self._learn(one.attr, self.instance(value, env))
                    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Attribute):
                        self._learn(node.target.attr, self.reference(node.annotation))
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    for item in node.body:
                        if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                            self._learn(item.target.id, self.reference(item.annotation))

    def _learn(self, attribute, kind):
        if kind is None:
            return
        if self.attributes.get(attribute, kind) != kind:
            self.attributes[attribute] = False          # two classes set under one name: not known
        else:
            self.attributes.setdefault(attribute, kind)

    def reference(self, node):
        """(file, class) a class expression names, or None."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except SyntaxError:
                return None
        if isinstance(node, ast.Name):
            if node.id in self.bound and self.bound[node.id][1] is not None:
                return self.bound[node.id]
            if node.id in self.classes:
                return (self.path, node.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in self.bound:
            target, name = self.bound[node.value.id]
            if name is None:
                return (target, node.attr)
        return None

    def instance(self, node, env):
        """(file, class) of the instance an expression stands for, or None."""
        if isinstance(node, ast.Call):
            return self.reference(node.func)
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            kind = self.attributes.get(node.attr)
            return kind or None
        return None

    def env(self, scope):
        """{name: (file, class)} of a function's parameters and variables, read off annotations and assignments."""
        env = {}
        arguments = scope.args
        for argument in arguments.posonlyargs + arguments.args + arguments.kwonlyargs:
            if argument.annotation is not None:
                kind = self.reference(argument.annotation)
                if kind is not None:
                    env[argument.arg] = kind
        for _round in range(2):
            for node in _scope_nodes(scope):
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    kind = self.instance(node.value, env)
                    if kind is not None:
                        env[node.targets[0].id] = kind
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    kind = self.reference(node.annotation)
                    if kind is not None:
                        env[node.target.id] = kind
        return env


class _Flow:
    """What the decisions of one scope reach. `known` answers, for a call, whether its callee returns a decision
    (`"returns"`, or `"receipted"` when it wrote a receipt first), appends what it is handed (`"appends"`), writes
    it (`"writes"`), is the governor's (`"governed"`) or is unknown (None). `governed` says whether a receiver
    expression is the governor or an instance of a class whose `decide` is the governor's."""

    def __init__(self, node, klass, known, governed, params_hold=False):
        self.node, self.klass, self.known, self.governed = node, klass, known, governed
        self.decided, self.read, self.aliases = set(), set(), {}
        self.fresh = set()          # the names that hold a decision no callee has written a receipt for
        self.appends, self.writes, self.steers, self.sources = [], [], [], []
        self.leaves = self.handed = False
        self.effects = []           # lines where a decision steers a call made for its effect, or a return without it
        self._handed = set()        # the ids of the nodes inside a call to the governor, or returned
        if params_hold and isinstance(node, _FUNCTIONS):
            arguments = node.args
            names = [a.arg for a in arguments.posonlyargs + arguments.args + arguments.kwonlyargs]
            names += [a.arg for a in (arguments.vararg, arguments.kwarg) if a is not None]
            self.decided |= {name for name in names if name not in ("self", "cls")}
            self.fresh |= self.decided
        self._run()

    @property
    def decides(self):
        return bool(self.sources)

    def _governed_call(self, call):
        return isinstance(call.func, ast.Attribute) and call.func.attr in ("decide", "govern") \
            and self.governed(call.func.value, self.node)

    def _source(self, call):
        if isinstance(call.func, ast.Attribute) and call.func.attr == "decide":
            return not self.governed(call.func.value, self.node)
        return self.known(call, self.klass) in ("returns", "receipted")

    def _holds(self, expr, which):
        for node in _data_nodes(expr):
            if isinstance(node, ast.Name) and node.id in which:
                return True
            if which is self.decided and isinstance(node, ast.Call) and self._source(node):
                return True
            if which is self.fresh and isinstance(node, ast.Call) and self._source(node) \
                    and self.known(node, self.klass) != "receipted":
                return True
        return False

    def _carries(self, expr):
        return self._holds(expr, self.decided) or self._holds(expr, self.read)

    def _run(self):
        nodes = list(_scope_nodes(self.node))
        for node in nodes:
            if isinstance(node, ast.Call) and self._source(node):
                self.sources.append(node.lineno)
                if isinstance(node.func, ast.Attribute) and node.func.attr == "decide":
                    for argument in _arguments(node):
                        self.read |= {n.id for n in _data_nodes(argument)
                                      if isinstance(n, ast.Name) and n.id not in ("self", "cls")}
        if not self.sources and not self.decided:
            return
        for node in nodes:
            if isinstance(node, ast.Call) and self._governed_call(node):
                self._handed |= {id(inner) for argument in _arguments(node) for inner in ast.walk(argument)}
            elif isinstance(node, ast.Return) and node.value is not None:
                self._handed |= {id(inner) for inner in ast.walk(node.value)}
        changed = True
        while changed:              # flow insensitive: a name holds a decision when any assignment gives it one
            changed = False
            for node in nodes:
                pairs = []
                if isinstance(node, ast.Assign):
                    pairs = [(target, node.value) for target in node.targets]
                elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                    pairs = [(node.target, node.value)]
                elif isinstance(node, ast.NamedExpr):
                    pairs = [(node.target, node.value)]
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    pairs = [(node.target, node.iter)]
                elif isinstance(node, (ast.With, ast.AsyncWith)):
                    pairs = [(item.optional_vars, item.context_expr) for item in node.items if item.optional_vars is not None]
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr in _MUTATORS and isinstance(node.func.value, ast.Name):
                    pairs = [(node.func.value, argument) for argument in node.args]
                for target, value in pairs:
                    for which in (self.decided, self.read, self.fresh):
                        if self._holds(value, which):
                            for name in _target_names(target):
                                if name not in which:
                                    which.add(name)
                                    changed = True
                    if isinstance(target, ast.Name) and isinstance(value, ast.Attribute) \
                            and value.attr in RECEIPT_SINKS and target.id not in self.aliases:
                        self.aliases[target.id] = value.attr        # `append = run.append`
                        changed = True
        for node in nodes:
            if isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)) and node.value is not None \
                    and self._holds(node.value, self.decided):
                self.leaves = True
            elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(isinstance(t, (ast.Attribute, ast.Subscript)) for t in targets) and self._holds(node.value, self.decided):
                    self.leaves = True                                      # kept on an object, for whoever reads it
            elif isinstance(node, (ast.If, ast.While, ast.IfExp)) and self._holds(node.test, self.fresh):
                self.steers.append(node.lineno)
                if self._effect(node):
                    self.effects.append(node.lineno)
            elif isinstance(node, ast.Call):
                self._call(node)

    def _effect(self, steer):
        """True when a branch the decision steers makes a call for its effect (`forward(raw)`, or a call that is a
        branch of `a if t else b`), or returns a value that does not hold the decision (`return True, "allow"`)."""
        if isinstance(steer, ast.IfExp):
            return any(isinstance(n, ast.Call) for branch in (steer.body, steer.orelse) for n in ast.walk(branch))
        for statement in steer.body + steer.orelse:
            for n in ast.walk(statement):
                if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and not self._governed_call(n.value):
                    return True
                if isinstance(n, ast.Return) and (n.value is None or not self._holds(n.value, self.decided)):
                    return True
        return False

    def _call(self, node):
        arguments = _arguments(node)
        if not any(self._carries(argument) for argument in arguments):
            return
        kind = self.known(node, self.klass)
        if self._governed_call(node) or kind == "governed":
            self.leaves = self.handed = True                                # handed to the governor
            return
        if kind == "proposal":
            if id(node) in self._handed:
                self.leaves = self.handed = True                            # a proposal the governor is given
            return
        if isinstance(node.func, ast.Attribute) and _terminal(node.func.value) in ANSWER_STREAMS:
            return                                                          # the answer to the caller, not a receipt
        name = _terminal(node.func)
        if isinstance(node.func, ast.Attribute) and node.func.attr in RECEIPT_SINKS:
            sink = node.func.attr
        elif isinstance(node.func, ast.Name) and node.func.id in self.aliases:
            sink = self.aliases[node.func.id]
        elif kind == "appends":
            self.appends.append(node.lineno)
            return
        elif kind == "writes" or (kind is None and isinstance(node.func, ast.Name) and name in RECEIPT_SINKS):
            self.writes.append(node.lineno)
            return
        else:
            return
        if len(arguments) >= RECEIPT_SINKS[sink]:
            (self.appends if sink in JOURNAL_SINKS else self.writes).append(node.lineno)


def _bindings(resolver, path, tree):
    """{name: (file, function name or None)} for every name one file imports from the package: a module bound to
    its file, a function or class imported by name bound to its file and name."""
    bound = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                target = resolver.file_of(item.name)
                if target is not None:
                    bound[item.asname or item.name] = (target, None)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = _package_of(path)[:len(_package_of(path)) - (node.level - 1)]
                module = ".".join(base + ([node.module] if node.module else []))
            else:
                module = node.module or ""
            base_file = resolver.file_of(module)
            for item in node.names:
                sub = resolver.file_of(module + "." + item.name) if item.name != "*" else None
                if sub is not None:
                    bound[item.asname or item.name] = (sub, None)
                elif base_file is not None and item.name != "*":
                    bound[item.asname or item.name] = (base_file, item.name)
    return bound


def decision_flows(files, resolver=None, layers=None, passes=3):
    """[(file, scope, what, line)], one per site, for every scope outside the onion and tooling whose decision
    reaches a write or steers what the scope does and never leaves it. `what` is `decides`, `appends a receipt`,
    `writes a file` or `acts with no receipt` (see the comment above).

    `files` is {file: parsed tree}, `resolver` the module resolver, `layers` {file: layer}. Summaries of every
    function (does it return a decision, does it append or write what it is handed) are worked out over `passes`
    rounds, so a decision is followed through helpers in other files and back out of the functions that return one."""
    layers = layers or {}
    governor_files = {path for path in files if path in GOVERNOR_FILES}
    bindings = {path: (_bindings(resolver, path, tree) if resolver is not None else {}) for path, tree in files.items()}
    scopes = {path: _scopes(tree) for path, tree in files.items()}
    types = {path: _Types(path, tree, bindings[path]) for path, tree in files.items()}
    governors = {(path, GOVERNOR_CLASS) for path in governor_files}
    summary = {}                    # (file, qualified name) -> "returns", "receipted", "appends", "writes" or None
    envs = {}

    def env_of(path, scope):
        if isinstance(scope, _FUNCTIONS):
            if id(scope) not in envs:
                envs[id(scope)] = types[path].env(scope)
            return envs[id(scope)]
        return {}

    def governed_in(path):
        def governed(receiver, scope):
            kind = types[path].instance(receiver, env_of(path, scope))
            return kind is not None and (kind in governors or kind in decides_through)
        return governed

    def known_in(path):
        top = {name for name, _node, klass in scopes[path] if klass is None and name != "<module>"}

        def named(target, name):
            if target in governor_files:
                return "proposal" if name == PROPOSAL_CLASS else "governed"
            return summary.get((target, name))

        def known(call, klass):
            func = call.func
            if isinstance(func, ast.Name):
                if func.id in top:
                    return summary.get((path, func.id))
                if func.id in bindings[path]:
                    target, name = bindings[path][func.id]
                    return named(target, name) if name else None
                return None
            if isinstance(func, ast.Attribute):
                if isinstance(func.value, ast.Name) and func.value.id in ("self", "cls") and klass is not None:
                    return summary.get((path, f"{klass}.{func.attr}"))
                if isinstance(func.value, ast.Name) and func.value.id in bindings[path]:
                    target, name = bindings[path][func.value.id]
                    if name is None:
                        return named(target, func.attr)
            return None
        return known

    knowns = {path: known_in(path) for path in files}
    governeds = {path: governed_in(path) for path in files}
    decides_through = set()         # the package classes whose own decide hands its reading to the governor
    for _round in range(2):
        for path, tree in files.items():
            for klass in ast.walk(tree):
                if not isinstance(klass, ast.ClassDef):
                    continue
                for method in klass.body:
                    if isinstance(method, _FUNCTIONS) and method.name == "decide" and any(
                            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                            and node.func.attr in ("decide", "govern") and governeds[path](node.func.value, method)
                            for node in ast.walk(method)):
                        decides_through.add((path, klass.name))

    def flow_of(path, node, klass, **keywords):
        return _Flow(node, klass, knowns[path], governeds[path], **keywords)

    for _round in range(passes):
        for path in files:
            for name, node, klass in scopes[path]:
                if name == "<module>":
                    continue
                flow = flow_of(path, node, klass)
                returns = flow.decides and any(isinstance(n, (ast.Return, ast.Yield)) and n.value is not None
                                               and flow._holds(n.value, flow.decided) for n in _scope_nodes(node))
                if returns:
                    # a function that hands back a decision, and one that has written its receipt first
                    fresh = any(isinstance(n, (ast.Return, ast.Yield)) and n.value is not None
                                and flow._holds(n.value, flow.fresh) for n in _scope_nodes(node))
                    summary[(path, name)] = "receipted" if flow.appends or flow.writes or not fresh else "returns"
                    continue
                handed = flow_of(path, node, klass, params_hold=True)
                if handed.appends:
                    summary[(path, name)] = "appends"
                elif handed.writes:
                    summary[(path, name)] = "writes"
    found = []
    for path in sorted(files):
        if layers.get(path) in ("onion", "tooling"):
            continue
        for name, node, klass in scopes[path]:
            flow = flow_of(path, node, klass)
            if not flow.decides:
                continue
            acts = (flow.steers and not flow.leaves or flow.effects) and not flow.handed and not flow.appends
            if not (flow.appends or flow.writes or acts):
                continue
            found += [(path, name, "decides", line) for line in flow.sources]
            found += [(path, name, "appends a receipt", line) for line in flow.appends]
            found += [(path, name, "writes a file", line) for line in flow.writes]
            if acts:
                found.append((path, name, "acts with no receipt", min(flow.steers)))
    return found


def decision_flow_lines(found):
    """The baseline lines of `decision_flows`: one per site, numbered in line order within its scope and kind as
    `private_use` numbers its sites, with no line number so a moved line is the same line."""
    lines, counts = [], {}
    for path, name, what, _line in sorted(found, key=lambda one: (one[0], one[1], one[2], one[3])):
        key = f"{path} :: {name} :: {what}"
        counts[key] = counts.get(key, 0) + 1
        lines.append(f"{key} #{counts[key]}")
    return sorted(lines)


def layer_findings(root, config):
    """({section: sorted lines}, [layer problems]) for the tree. Each line is one offending pair or site."""
    if "layers" not in config:                       # a config with no layer table has no layer contract to hold
        return {section: [] for section in BASELINE_SECTIONS}, []
    package_directory = os.path.join(root, config["package_dir"])
    table, problems = layer_problems(package_directory, config)
    resolver = Resolver(package_directory, table)
    allowed_pairs = {tuple(pair) for pair in config.get("adapter_allowed_pairs", [])}
    imports, private, deciders, trees = set(), [], set(), {}
    for path in sorted(table):
        if resolver.is_alias(path):
            if LAYER_RANK.get(table[path]) is not None and table.get(resolver.follow(path)) != table[path]:
                problems.append(f"{path} is an alias of {resolver.follow(path)} and must sit in its layer")
            continue
        try:
            with open(os.path.join(package_directory, path), encoding="utf-8") as handle:
                tree = ast.parse(handle.read(), filename=path)
        except (OSError, SyntaxError) as error:
            problems.append(f"{path} cannot be parsed ({type(error).__name__})")
            continue
        layer = table[path]
        trees[path] = tree
        files, bound = file_imports(resolver, path, tree)
        for target in files:
            if target == path or target not in table:
                continue
            other = table[target]
            if other in ALLOWED[layer]:
                if layer == "adapter" and other == "adapter" and path.split("/")[0] != target.split("/")[0] \
                        and (path.split("/")[0], target.split("/")[0]) not in allowed_pairs:
                    imports.add(f"{path} -> {target} (adapter -> adapter, another package)")
                continue
            imports.add(f"{path} -> {target} ({layer} -> {other})")
        counts = {}
        for target, name in private_uses(resolver, path, tree, bound):
            key = f"{path} -> {target} :: {name}"
            counts[key] = counts.get(key, 0) + 1
            private.append(f"{key} #{counts[key]}")
        if layer not in ("onion", "tooling") and decides_outside_onion(tree):
            deciders.add(path)
    flows = decision_flow_lines(decision_flows(trees, resolver, table))
    kind_lines, kind_problems = arch_kind_names.kind_name_sites(package_directory, config)
    return {"import_direction": sorted(imports), "private_use": sorted(private),
            "decides_outside_onion": sorted(deciders), "decision_flow": flows,
            "kind_names": sorted(kind_lines)}, problems + kind_problems


FROZEN_BRANCH = re.compile(r"^refactor-")


def current_branch(root):
    for variable in ("GITHUB_HEAD_REF", "GITHUB_REF_NAME"):
        if os.environ.get(variable):
            return os.environ[variable]
    out = subprocess.run(["git", "-C", root, "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else ""


def frozen_findings(root, frozen_file, branch=None, base_ref=None):
    """([changed frozen paths as 'S path'], note). Only a branch named refactor-* is held to the list (G8).
    Added files are allowed; modified, deleted and renamed files fail against the merge base with origin/main."""
    branch = current_branch(root) if branch is None else branch
    if not FROZEN_BRANCH.match(branch):
        return [], f"branch {branch!r} is not a refactor branch, so the frozen paths are not held"
    try:
        with open(frozen_file, encoding="utf-8") as handle:
            specs = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
    except OSError:
        return [f"? {frozen_file} is missing"], "the frozen paths file is missing"
    refs = [base_ref] if base_ref else ["origin/main", "main"]
    for ref in refs:
        base = subprocess.run(["git", "-C", root, "merge-base", ref, "HEAD"], capture_output=True, text=True)
        if base.returncode == 0 and base.stdout.strip():
            break
    else:
        return [f"? no merge base with {' or '.join(refs)}, so the frozen paths cannot be checked"], "no merge base"
    diff = subprocess.run(["git", "-C", root, "diff", "--name-status", "-M", "--diff-filter=MDR", base.stdout.strip(), "HEAD", "--", *specs],
                          capture_output=True, text=True)
    if diff.returncode != 0:
        return [f"? git diff failed ({diff.stderr.strip()[:120]})"], "git diff failed"
    changed = [" ".join(line.split("\t")) for line in diff.stdout.splitlines() if line.strip()]
    return changed, f"merge base {base.stdout.strip()[:10]}"


def run(root, config_path, baseline=None, branch=None):
    """Every check over one tree. Returns (result, hard_failures); the caller decides about writing."""
    config = json.load(open(config_path, encoding="utf-8"))
    vocabulary = json.load(open(os.path.join(root, config["vocabulary"]), encoding="utf-8"))
    dictionary_path = os.path.join(root, config["dictionary"])
    package_directory = os.path.join(root, config["package_dir"])
    core = config["core_modules"]
    adapters = config["adapters"]
    all_adapter_code = [module for adapter in adapters.values() for module in adapter.get("code", [])]

    missing = missing_declared_paths(root, package_directory, config)
    violations = []
    for module in core:
        module_path = os.path.join(package_directory, module)
        if not os.path.exists(module_path):
            continue                                  # reported once, under missing declared paths
        for (line_number, domain, noun, text) in scan_domain_nouns(module_path, vocabulary["domains"]):
            violations.append({"file": module, "line": line_number, "kind": "domain-noun", "domain": domain, "noun": noun, "text": text,
                               "fix": f"the word belongs to the {domain} adapter; move the logic behind a port or rename the concept in core"})
        for (line_number, module_name) in scan_adapter_imports(module_path, all_adapter_code):
            violations.append({"file": module, "line": line_number, "kind": "adapter-import", "module": module_name,
                               "fix": "core must not import an adapter; invert the dependency through a port"})
    deprecated = [{"file": path, "line": line_number, "identifier": identifier, "canonical": canonical, "text": text,
                   "fix": f"use {canonical}; if this file must keep the old name alive, add it to allowed_paths in docs/vocabulary.json with the reason"}
                  for (path, line_number, identifier, canonical, text) in scan_deprecated(root, config.get("scan_roots", [config["package_dir"]]), vocabulary)]
    bare = [{"file": path, "line": line_number, "word": word, "identifier": identifier,
             "fix": f"qualify the word: {' or '.join(qualified_names(word, vocabulary))}; a file that uses the word in another field's sense is "
                    f"listed under allowed_paths of the word in docs/vocabulary.json with the reason"}
            for (path, line_number, word, identifier) in
            scan_bare_words(root, config.get("scan_roots", [config["package_dir"]]), vocabulary)
            + scan_bare_words_in_rust(root, config.get("rust_scan_roots", []), vocabulary)]
    drift = vocabulary_drift(vocabulary, dictionary_path)

    core_loc = sum(loc(os.path.join(package_directory, module)) for module in core if os.path.exists(os.path.join(package_directory, module)))
    churn = git_core_churn(root, package_directory, core, baseline)
    scores = []
    for name, adapter in adapters.items():
        code_loc = sum(loc(os.path.join(package_directory, module)) for module in adapter.get("code", []))
        markdown_loc = sum(loc(os.path.join(package_directory, module)) for module in adapter.get("flows", []))
        total = code_loc + markdown_loc
        scores.append({"adapter": name, "code_loc": code_loc, "flow_md_loc": markdown_loc,
                       "pct_logic_in_md": round(markdown_loc / total, 3) if total else None})

    found, layer_issues = layer_findings(root, config)
    baseline = read_baseline(os.path.join(root, config.get("baseline", "tools/arch_baseline.json")))
    new_lines, stale_lines = compare_baseline(found, baseline)
    if "frozen_paths" in config:
        frozen, frozen_note = frozen_findings(root, os.path.join(root, config["frozen_paths"]), branch=branch)
    else:                                            # a config that names no frozen list holds no frozen paths
        frozen, frozen_note = [], "the config names no frozen paths"
    ratchet_failures = sum(len(lines) for lines in new_lines.values()) + sum(len(lines) for lines in stale_lines.values())

    hard_failures = len(violations) + len(missing) + len(deprecated) + len(bare) + len(drift) + len(layer_issues) + ratchet_failures + len(frozen)
    result = {
        "signal_1_core_purity": {"PASS": not violations, "violations": violations},
        "declared_paths": {"PASS": not missing, "missing": missing,
                           "fix": "a declared module that no longer exists is removed from tools/arch_guard.config.json in the same change that removes the file"},
        "deprecated_identifiers": {"PASS": not deprecated, "findings": deprecated},
        "bare_words": {"PASS": not bare, "findings": bare},
        "vocabulary_drift": {"PASS": not drift, "problems": drift},
        "layers": {"PASS": not layer_issues, "problems": layer_issues,
                   "fix": "every production file is in exactly one layer of tools/arch_guard.config.json (refactor plan 1.3)"},
        "ratchet": {"PASS": ratchet_failures == 0, "counts": {section: len(found[section]) for section in BASELINE_SECTIONS},
                    "baseline_counts": {section: len(baseline[section]) for section in BASELINE_SECTIONS},
                    "new": new_lines, "stale": stale_lines,
                    "fix": "a new line is a wrong way import, a private use or a decision outside the onion that this change added, so remove it. "
                           "a stale line was fixed, so delete it with python tools/arch_guard.py --shrink-baseline. The baseline file only loses lines."},
        "frozen_paths": {"PASS": not frozen, "changed": frozen, "note": frozen_note,
                         "fix": "a refactor branch may add to a frozen path and may not modify, delete or rename one (G8, tools/frozen_paths.txt)"},
        "signal_3_core_churn": {"core_total_loc": core_loc, "churn_since_baseline": churn,
                                "note": "track per adapter; must decay. flat or rising means rebuilding, not generalizing."},
        "signal_7_marginal_cost": {"adapters": scores,
                                   "note": "adapter N should cost less than adapter 1; a higher share of logic in Markdown is the point."},
        "unclassified_needs_triage": config.get("unclassified_needs_triage", []),
    }
    return result, hard_failures


def render_scorecard(result, core_count):
    violations = result["signal_1_core_purity"]["violations"]
    lines = ["# PrismPath Architecture Scorecard", "",
          "_Generated by `tools/arch_guard.py`, do not hand edit. Signal 1, declared paths, deprecated identifiers, bare words and vocabulary drift are gated; 3 and 7 are trends._", "",
          f"## Signal 1: core purity: {'PASS' if not violations else 'FAIL (' + str(len(violations)) + ')'}"]
    if violations:
        lines += ["| file | line | kind | detail |", "|---|---|---|---|"]
        for violation in violations[:60]:
            detail = f"{violation.get('domain', '')}:{violation.get('noun', '')}" if violation["kind"] == "domain-noun" else f"imports {violation.get('module', '')}"
            lines.append(f"| `{violation['file']}` | {violation['line']} | {violation['kind']} | {detail} |")
    lines += ["", f"## Declared paths: {'PASS' if result['declared_paths']['PASS'] else 'FAIL'}"]
    lines += [f"- missing: `{path}`" for path in result["declared_paths"]["missing"]]
    lines += ["", f"## Deprecated identifiers: {'PASS' if result['deprecated_identifiers']['PASS'] else 'FAIL'}"]
    lines += [f"- `{finding['file']}:{finding['line']}` uses `{finding['identifier']}`; {finding['fix']}" for finding in result["deprecated_identifiers"]["findings"][:60]]
    lines += ["", f"## Bare words: {'PASS' if result['bare_words']['PASS'] else 'FAIL'}"]
    lines += [f"- `{finding['file']}:{finding['line']}` names `{finding['identifier']}`; {finding['fix']}" for finding in result["bare_words"]["findings"][:60]]
    lines += ["", f"## Vocabulary drift: {'PASS' if result['vocabulary_drift']['PASS'] else 'FAIL'}"]
    lines += [f"- {problem}" for problem in result["vocabulary_drift"]["problems"]]
    churn = result["signal_3_core_churn"]
    lines += ["", "## Signal 3: core churn (trend)", f"- core total LOC: **{churn['core_total_loc']}** across {core_count} declared core modules",
           f"- churn since baseline: `{json.dumps(churn['churn_since_baseline'])}`", "",
           "## Signal 7: marginal adapter cost and share of logic in Markdown (trend)",
           "| adapter | code LOC | flow .md LOC | share of logic in .md |", "|---|---|---|---|"]
    for score in result["signal_7_marginal_cost"]["adapters"]:
        lines.append(f"| {score['adapter']} | {score['code_loc']} | {score['flow_md_loc']} | {score['pct_logic_in_md']} |")
    lines += ["", "## Unclassified modules (triage core vs adapter during a refactor)",
           ", ".join(f"`{module}`" for module in result["unclassified_needs_triage"]) or "none"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default=os.path.join(HERE, "arch_guard.config.json"))
    parser.add_argument("--baseline", default=None, help="git ref to measure core churn since (Signal 3)")
    parser.add_argument("--root", default=ROOT, help="the repository root (default: this checkout)")
    parser.add_argument("--branch", default=None, help="the branch name the frozen paths check uses (default: the checked out branch)")
    parser.add_argument("--shrink-baseline", action="store_true",
                        help="delete the baseline lines that no longer exist. It never adds a line")
    parser.add_argument("--regenerate-baseline", action="store_true",
                        help="write the baseline whole from the tree. Only the contract package and a merge of main use this")
    args = parser.parse_args()
    config = json.load(open(args.config, encoding="utf-8"))
    if args.shrink_baseline or args.regenerate_baseline:
        baseline_path = os.path.join(args.root, config.get("baseline", "tools/arch_baseline.json"))
        found, _issues = layer_findings(args.root, config)
        if args.regenerate_baseline:
            write_baseline(baseline_path, found)
            print("baseline written: " + ", ".join(f"{section} {len(found[section])}" for section in BASELINE_SECTIONS))
        else:
            old = read_baseline(baseline_path)
            kept = {section: [line for line in old[section] if line in set(found[section])] for section in BASELINE_SECTIONS}
            write_baseline(baseline_path, kept)
            print("baseline shrunk: " + ", ".join(f"{section} {len(old[section])} to {len(kept[section])}" for section in BASELINE_SECTIONS))
    result, hard_failures = run(args.root, args.config, args.baseline, args.branch)
    scorecard_dir = os.path.join(args.root, "docs", "design")
    os.makedirs(scorecard_dir, exist_ok=True)
    with open(os.path.join(scorecard_dir, "arch-scorecard.md"), "w", encoding="utf-8") as scorecard_file:
        scorecard_file.write(render_scorecard(result, len(config["core_modules"])))
    with open(os.path.join(args.root, "tools", "arch_scorecard.json"), "w", encoding="utf-8") as json_file:
        json.dump(result, json_file, indent=2)
        json_file.write("\n")
    summary = {"PASS": hard_failures == 0, "hard_failures": hard_failures,
               "signal_1_violations": len(result["signal_1_core_purity"]["violations"]),
               "missing_declared_paths": result["declared_paths"]["missing"],
               "deprecated_identifier_findings": [f"{finding['file']}:{finding['line']} {finding['identifier']}" for finding in result["deprecated_identifiers"]["findings"][:12]],
               "bare_word_findings": [f"{finding['file']}:{finding['line']} {finding['identifier']}" for finding in result["bare_words"]["findings"][:12]],
               "vocabulary_drift": result["vocabulary_drift"]["problems"],
               "layer_problems": result["layers"]["problems"][:12],
               "baseline_new": result["ratchet"]["new"], "baseline_stale": result["ratchet"]["stale"],
               "frozen_paths_changed": result["frozen_paths"]["changed"],
               "core_total_loc": result["signal_3_core_churn"]["core_total_loc"],
               "signal_7": result["signal_7_marginal_cost"]["adapters"]}
    print(json.dumps(summary, indent=2))
    return 1 if hard_failures else 0


if __name__ == "__main__":
    sys.exit(main())
