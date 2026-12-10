# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The kind name rule of the architecture guard (tools/arch_guard.py): a target kind name written as a string literal
in the generic enforcement point machinery is knowledge of one kind that belongs in that kind's row of the kind table.
Dependency free (stdlib only)."""
import ast
import os


def target_kind_names(package_directory, table_file):
    """The target kind names of the closed list in `table_file`: the string members of its `TARGET_KINDS`. The guard
    reads them from the one place the list is written, so it holds no second copy. Empty when the file or the list is
    not there, which `kind_name_sites` reports as a problem."""
    try:
        with open(os.path.join(package_directory, table_file), encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename=table_file)
    except (OSError, SyntaxError):
        return set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(one, ast.Name) and one.id == "TARGET_KINDS" for one in node.targets):
            return {member.value for member in ast.walk(node.value)
                    if isinstance(member, ast.Constant) and isinstance(member.value, str)}
    return set()


def _kind_literals(tree, names):
    """(line, name) of each string literal in `tree` that is a kind name, in line order. A docstring is prose, and a
    module constant bound to the bare word (`REQUEST_HOST = "host"`) names a use of the word that is not a kind, once."""
    skipped = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body \
                and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
            skipped.add(id(node.body[0].value))
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            skipped.add(id(node.value))
    found = [(node.lineno, node.value) for node in ast.walk(tree)
             if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in names
             and id(node) not in skipped]
    return sorted(found)


def kind_name_sites(package_directory, config):
    """([baseline lines], [problems]) for the kind name rule. `kind_name_scope` lists the files of the generic
    enforcement point machinery (relative to the package), and a kind name written in one of them as a string literal
    is a line `file :: "name" #n`. The table module and the kinds' own modules are simply not in the scope."""
    scope = config.get("kind_name_scope", [])
    if not scope:
        return [], []
    names = target_kind_names(package_directory, config["kind_name_table"])
    if not names:
        return [], [f"{config['kind_name_table']} holds no TARGET_KINDS list, so the kind name rule has nothing to read"]
    lines, problems = [], []
    for path in sorted(scope):
        try:
            with open(os.path.join(package_directory, path), encoding="utf-8") as handle:
                tree = ast.parse(handle.read(), filename=path)
        except (OSError, SyntaxError) as error:
            problems.append(f"{path} is in kind_name_scope and cannot be read ({type(error).__name__})")
            continue
        counts = {}
        for _line, name in _kind_literals(tree, names):
            counts[name] = counts.get(name, 0) + 1
            lines.append(f'{path} :: "{name}" #{counts[name]}')
    return lines, problems
