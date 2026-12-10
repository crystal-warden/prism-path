#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The alias table of the architecture guard: which alias modules may exist, and the proof that each is needed.

An alias is a module that only re exports a moved module (`sys.modules[__name__] = _m`). Nobody outside the
repository uses PrismPath yet, so a move keeps no alias for compatibility. One reason survives, a certified file that
imports the old path and may not be edited. tools/alias_table.json lists those aliases, each with the certified file
that needs it, and this module checks the list against the tree. Dependency free apart from the guard itself."""
import importlib
import json
import os
import re
import warnings

try:                                              # run as a script (tools/ on the path) or imported as a package
    import arch_guard
except ImportError:
    from tools import arch_guard

TABLE_FILE = "tools/alias_table.json"


def load_table(root):
    with open(os.path.join(root, TABLE_FILE), encoding="utf-8") as handle:
        return json.load(handle)


def alias_files(root, config):
    """The alias modules of the package, relative to it, found by the guard's own detection at any depth."""
    package_directory = os.path.join(root, config["package_dir"])
    files = arch_guard.production_files(package_directory, set(config.get("layer_exempt_dirs", ["tests"])))
    resolver = arch_guard.Resolver(package_directory, files)
    return sorted(path for path in files if resolver.is_alias(path))


def module_file(dotted):
    """The package relative file of a dotted module name under prismpath, as it would sit in the tree."""
    return dotted[len("prismpath."):].replace(".", "/") + ".py"


def import_without_warning(dotted):
    """The module object of a dotted name. An alias warns when it loads, which is not what is being tested."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return importlib.import_module(dotted)


def imports_module(text, dotted):
    """Whether a file names a module by its dotted path or imports it by name from its package."""
    package, leaf = dotted.rsplit(".", 1)
    return dotted in text or re.search(rf"from {re.escape(package)} import[^\n]*\b{re.escape(leaf)}\b", text) is not None


def listed_alias_problems(root, config, vocabulary, table, importer=import_without_warning):
    """Problems of the listed aliases: one that is not an alias in the tree, one whose certified importer is not a
    certified file that names it, and one that is not the same object as its target."""
    problems = []
    present = set(alias_files(root, config))
    for entry in table["aliases"]:
        old, new, importer_file = entry.get("old", ""), entry.get("new", ""), entry.get("certified_importer", "")
        if not (old.startswith("prismpath.") and new.startswith("prismpath.") and importer_file):
            problems.append(f"{entry}: an alias row names old, new and certified_importer")
            continue
        if module_file(old) not in present:
            problems.append(f"{old} is listed and is not an alias module in the tree; remove the row in the change that removes the alias")
        if not arch_guard.path_is_under(importer_file, vocabulary["certified"]["paths"]):
            problems.append(f"{old}: {importer_file} is not under a certified path, so it is no reason to keep an alias")
        try:
            with open(os.path.join(root, importer_file), encoding="utf-8") as handle:
                names_it = imports_module(handle.read(), old)
        except OSError:
            names_it = False
        if not names_it:
            problems.append(f"{old}: the certified file {importer_file} is missing or does not name it, so the alias has no importer")
        try:
            if importer(old) is not importer(new):
                problems.append(f"{old} is not the same module object as {new}")
        except ImportError as error:
            problems.append(f"{old} or {new} cannot be imported ({error})")
    return problems


def unlisted_alias_problems(root, config, table):
    """An alias module in the tree that the table does not list."""
    listed = {module_file(entry["old"]) for entry in table["aliases"] if entry.get("old", "").startswith("prismpath.")}
    present = set(alias_files(root, config))
    problems = [f"{path} is an alias module that no certified file needs; update its importers and delete it, or list it with its "
                f"certified importer in {TABLE_FILE}" for path in sorted(present - listed)]
    return problems


def alias_problems(root, importer=import_without_warning):
    config = json.load(open(os.path.join(root, "tools", "arch_guard.config.json"), encoding="utf-8"))
    vocabulary = json.load(open(os.path.join(root, config["vocabulary"]), encoding="utf-8"))
    table = load_table(root)
    return listed_alias_problems(root, config, vocabulary, table, importer) + unlisted_alias_problems(root, config, table)
