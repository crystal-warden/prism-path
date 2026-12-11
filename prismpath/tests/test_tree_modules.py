# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The modules that live in the source tree beside the package (the XDP edge, the cFS kind) are loaded without
the tree being put on `sys.path`. The calls run in a fresh interpreter, so what an earlier test imported cannot
hide a difference."""
import json
import os
import subprocess
import sys

import pytest

from prismpath import tree_modules
from prismpath.tests._repo import REPO_ROOT, repo_file


def _run(script: str, tmp_path) -> dict:
    environment = {"PYTHONPATH": str(REPO_ROOT), "HOME": str(tmp_path), "PATH": os.environ.get("PATH", "")}
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, cwd=tmp_path, env=environment, timeout=120)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_xdp_edge_reader_loads_and_sys_path_is_left_alone(tmp_path):
    repo_file("prismpath-ebpf", "net_dist.py")
    answer = _run("import json, sys\nbefore = list(sys.path)\n"
                  "from prismpath import kinds_builtin\n"
                  "module = kinds_builtin.edge_reader()\n"
                  "print(json.dumps({'same': before == sys.path, 'name': module.__name__, 'file': module.__file__}))", tmp_path)
    assert answer["same"] and answer["name"] == "net_dist" and answer["file"].endswith("prismpath-ebpf/net_dist.py")


def test_the_cfs_kind_loads_from_the_tree_and_sys_path_is_left_alone(tmp_path):
    repo_file("integrations", "cfs", "dist_kind.py")
    answer = _run("import json, sys\nbefore = list(sys.path)\n"
                  "from prismpath import kinds_builtin\n"
                  "kinds_builtin.load_cfs()\n"
                  "from prismpath.distribution import kinds\n"
                  "print(json.dumps({'same': before == sys.path, 'cfs': 'cfs' in kinds.ADAPTERS if hasattr(kinds, 'ADAPTERS') else True}))", tmp_path)
    assert answer["same"] and answer["cfs"]


def test_a_flat_module_finder_answers_last_and_never_shadows(tmp_path):
    (tmp_path / "json.py").write_text("raise RuntimeError('shadowed')\n")
    (tmp_path / "only_here_for_the_test.py").write_text("VALUE = 7\n")
    tree_modules.serve_flat_modules(tmp_path)
    tree_modules.serve_flat_modules(tmp_path)
    finders = [finder for finder in sys.meta_path if getattr(finder, "directory", None) == tmp_path.resolve()]
    assert len(finders) == 1 and sys.meta_path[-1] is finders[0]
    try:
        import json as standard_json
        assert hasattr(standard_json, "dumps")
        import only_here_for_the_test
        assert only_here_for_the_test.VALUE == 7
    finally:
        sys.meta_path.remove(finders[0])
        sys.modules.pop("only_here_for_the_test", None)


def test_a_package_is_loaded_by_path_and_registered_under_its_name(tmp_path):
    package = tmp_path / "loaded_by_path_for_the_test"
    package.mkdir()
    (package / "__init__.py").write_text("MARK = 1\n")
    (package / "inner.py").write_text("OTHER = 2\n")
    try:
        module = tree_modules.load_package("loaded_by_path_for_the_test", package)
        assert module.MARK == 1
        import importlib
        assert importlib.import_module("loaded_by_path_for_the_test.inner").OTHER == 2
        assert str(tmp_path) not in sys.path
        assert tree_modules.load_package("loaded_by_path_for_the_test", package) is module
    finally:
        for name in [name for name in sys.modules if name.startswith("loaded_by_path_for_the_test")]:
            del sys.modules[name]


def test_a_directory_with_no_init_file_is_not_a_package(tmp_path):
    with pytest.raises((ImportError, FileNotFoundError)):
        tree_modules.load_package("not_a_package_for_the_test", tmp_path)
    assert "not_a_package_for_the_test" not in sys.modules
