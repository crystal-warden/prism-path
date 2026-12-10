# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Every data path production code builds from its own `__file__` still names something that exists.

A module that moves keeps its code, and a path written relative to the old place then points at nothing. The test
reads each production file, evaluates the path expressions it builds from `__file__` (a small fixed set of shapes, so
an unusual shape is skipped), and opens what each one names. The package data
directories the layout depends on are also named outright, so a directory that moved fails here even if no code
builds a path to it."""
import ast
import os
from pathlib import Path

import prismpath

PACKAGE = Path(prismpath.__file__).resolve().parent
# The research tooling packages ship their code in the wheel but not their corpora and results (pyproject package data).
WHEEL_LEAVES_OUT_DATA = frozenset({"benchmark", "comparisons"})
CHECKOUT = (PACKAGE.parent / "pyproject.toml").exists()

# The package data directories the layout relies on, relative to the package, with a file each must hold.
DATA_DIRECTORIES = {
    "agent/policy": "agent_default.core.json",
    "gateway/policy": None,
    "policies": "statutory_floor.md",
    "portable/conformance": None,
    "telemetry/conformance": None,
}


class Unsupported(Exception):
    """An expression shape this test does not evaluate."""


def evaluate(node, names, here):
    """The path an expression builds from `__file__`, or Unsupported. Only these shapes are read: Path(__file__),
    resolve(), parent, parents[n], the `/` operator with a string, os.path.dirname, os.path.abspath,
    os.path.join and a module level name bound to one of them."""
    if isinstance(node, ast.Name):
        if node.id == "__file__":
            return here
        if node.id in names:
            return names[node.id]
        raise Unsupported(node.id)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return Path(evaluate(node.left, names, here)) / evaluate(node.right, names, here)
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        return Path(evaluate(node.value, names, here)).parent
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "parents" \
            and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int):
        return Path(evaluate(node.value.value, names, here)).parents[node.slice.value]
    if isinstance(node, ast.Call):
        callee = ast.unparse(node.func)
        arguments = [evaluate(argument, names, here) for argument in node.args]
        if callee == "Path" and len(arguments) == 1:
            return Path(arguments[0])
        if callee in ("os.path.dirname",):
            return Path(arguments[0]).parent
        if callee in ("os.path.abspath",):
            return Path(arguments[0])
        if callee == "os.path.join":
            return Path(*[str(argument) for argument in arguments])
        if callee.endswith(".resolve") and not arguments:
            return Path(evaluate(node.func.value, names, here))
    raise Unsupported(ast.unparse(node))


def built_paths(source_file):
    """[(line, path)] for each module level path built from __file__ that names something below the file."""
    tree = ast.parse(source_file.read_text(encoding="utf-8"), filename=str(source_file))
    names, found = {}, []
    for statement in tree.body:
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1 or not isinstance(statement.targets[0], ast.Name):
            continue
        if "__file__" not in ast.unparse(statement.value) and not any(
                isinstance(part, ast.Name) and part.id in names for part in ast.walk(statement.value)):
            continue
        try:
            value = evaluate(statement.value, names, source_file)
        except (Unsupported, IndexError):
            continue
        names[statement.targets[0].id] = value
        is_built = isinstance(value, Path) and any(isinstance(part, ast.Constant) and isinstance(part.value, str) for part in ast.walk(statement.value))
        if is_built:
            found.append((statement.lineno, Path(value)))
    return found


def test_every_path_built_from_file_names_something_that_exists():
    missing, count = [], 0
    for source_file in sorted(PACKAGE.rglob("*.py")):
        relative = source_file.relative_to(PACKAGE)
        if "tests" in relative.parts or "__pycache__" in relative.parts:
            continue
        for line, path in built_paths(source_file):
            count += 1
            outside = PACKAGE not in path.resolve().parents and path.resolve() != PACKAGE
            if outside and not CHECKOUT:
                continue                      # a path to the repository, which an installed wheel does not carry
            if not CHECKOUT and relative.parts[0] in WHEEL_LEAVES_OUT_DATA:
                continue                      # research tooling whose corpora and results the wheel does not ship
            if any(part.startswith(".") for part in path.parts[len(PACKAGE.parts):]):
                continue                      # a hidden directory is a toolchain a script downloads when it first runs
            if not os.path.exists(path):
                missing.append(f"{relative}:{line} builds {path}, which does not exist")
    assert count > 20, "the evaluator found almost no paths, so it no longer reads the shapes the code uses"
    assert not missing, "\n".join(missing)


def test_the_package_data_directories_are_where_the_layout_expects_them():
    for directory, required_file in DATA_DIRECTORIES.items():
        path = PACKAGE / directory
        assert path.is_dir() and any(path.iterdir()), f"{directory} is not a package data directory holding files"
        if required_file:
            assert (path / required_file).is_file(), f"{directory} no longer holds {required_file}"


def test_the_standards_directory_holds_the_crosswalk_in_a_checkout():
    if not CHECKOUT:
        return
    assert (PACKAGE.parent / "docs" / "standards" / "cause-crosswalk.json").is_file()
