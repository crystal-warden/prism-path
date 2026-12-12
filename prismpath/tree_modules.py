# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Loads code that lives in a source tree beside the package, without putting the tree on `sys.path`.

Two parts of the repository are not in the installed package: the XDP edge in `prismpath-ebpf`, whose modules import one
another by flat names, and the `integrations` package. Editing `sys.path` to reach them changes what every later import
in the process resolves, and puts the tree first. This module reaches them another way.

`serve_flat_modules` appends one finder to `sys.meta_path`, after every other finder, that answers only for the
`.py` files of one directory by their file names. A name that anything else can import is never shadowed, because
the finder is asked last. `load_package` reads a package from its `__init__.py` by path and registers it under its
own name, and its submodules are then found through the package's own search path.
"""
from __future__ import annotations

import importlib.abc
import importlib.util
import sys
from pathlib import Path
from types import ModuleType


class _FlatModuleFinder(importlib.abc.MetaPathFinder):
    """Serves the modules of one directory by file name, for names no other finder knew."""

    def __init__(self, directory: Path):
        self.directory = directory

    def find_spec(self, fullname, path=None, target=None):
        if path is not None or "." in fullname:
            return None
        source = self.directory / f"{fullname}.py"
        if not source.is_file():
            return None
        return importlib.util.spec_from_file_location(fullname, source)


def serve_flat_modules(directory: Path) -> None:
    """Make the `.py` files of `directory` importable by file name, once, and only where nothing else has the name."""
    resolved = directory.resolve()
    for finder in sys.meta_path:
        if isinstance(finder, _FlatModuleFinder) and finder.directory == resolved:
            return
    sys.meta_path.append(_FlatModuleFinder(resolved))


def load_package(name: str, package_directory: Path) -> ModuleType:
    """The package `name` from `package_directory/__init__.py`. A package of that name already imported is returned
    as it is, so the caller checks where it came from."""
    if name in sys.modules:
        return sys.modules[name]
    init_file = package_directory / "__init__.py"
    spec = importlib.util.spec_from_file_location(name, init_file, submodule_search_locations=[str(package_directory)])
    if spec is None or spec.loader is None:
        raise ImportError(f"{init_file} is not a package")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    return module
