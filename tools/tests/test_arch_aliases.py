# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The alias table: every alias module is listed with the certified file that needs it and is the same object as its
target, and an alias nobody certified needs fails."""
from pathlib import Path

from tools import arch_aliases, arch_guard

ROOT = Path(arch_guard.ROOT)
ALIAS = "import sys as _sys\nfrom prismpath.kernel import core as _m\n_sys.modules[__name__] = _m\n"


def small_tree(tmp_path, alias_source=ALIAS, importer_text="import prismpath.old_core\n"):
    """A package with one real module, one alias of it, and a certified file that imports the alias."""
    package = tmp_path / "prismpath"
    (package / "kernel").mkdir(parents=True, exist_ok=True)
    (package / "kernel" / "__init__.py").write_text("")
    (package / "kernel" / "core.py").write_text("VALUE = 1\n")
    (package / "old_core.py").write_text(alias_source)
    (tmp_path / "prismpath-hw").mkdir(exist_ok=True)
    (tmp_path / "prismpath-hw" / "uses_it.py").write_text(importer_text)
    config = {"package_dir": "prismpath", "layer_exempt_dirs": ["tests"]}
    vocabulary = {"certified": {"paths": ["prismpath-hw/"]}}
    return config, vocabulary


def row(**changes):
    entry = {"old": "prismpath.old_core", "new": "prismpath.kernel.core", "certified_importer": "prismpath-hw/uses_it.py"}
    entry.update(changes)
    return {"aliases": [entry], "first_party_aliases_not_yet_removed": []}


def same_object(dotted):
    return "the one module"


def different_object(dotted):
    return dotted


def check(tmp_path, table, importer=same_object, **tree_changes):
    config, vocabulary = small_tree(tmp_path, **tree_changes)
    return (arch_aliases.listed_alias_problems(str(tmp_path), config, vocabulary, table, importer)
            + arch_aliases.unlisted_alias_problems(str(tmp_path), config, table))


def test_the_real_alias_table_holds():
    assert arch_aliases.alias_problems(str(ROOT)) == []


def test_a_listed_alias_with_a_certified_importer_passes(tmp_path):
    assert check(tmp_path, row()) == []


def test_an_alias_the_table_does_not_list_fails(tmp_path):
    problems = check(tmp_path, {"aliases": [], "first_party_aliases_not_yet_removed": []})
    assert problems == [f"old_core.py is an alias module that no certified file needs; update its importers and delete it, "
                        f"or list it with its certified importer in {arch_aliases.TABLE_FILE}"]


def test_an_alias_whose_importer_is_not_certified_or_does_not_name_it_fails(tmp_path):
    outside = check(tmp_path, row(certified_importer="prismpath/kernel/core.py"))
    assert any("is not under a certified path" in problem for problem in outside)
    unnamed = check(tmp_path, row(), importer_text="import something_else\n")
    assert any("does not name it" in problem for problem in unnamed)


def test_an_alias_that_is_not_the_same_object_as_its_target_fails(tmp_path):
    assert any("not the same module object" in problem for problem in check(tmp_path, row(), importer=different_object))


def test_a_listed_alias_that_is_gone_or_is_no_alias_fails(tmp_path):
    problems = check(tmp_path, row(), alias_source="VALUE = 2\n")
    assert any("is listed and is not an alias module" in problem for problem in problems)


def test_a_first_party_alias_entry_that_stopped_being_an_alias_fails(tmp_path):
    table = {"aliases": row()["aliases"], "first_party_aliases_not_yet_removed": ["kernel/core.py"]}
    assert any("is listed as a first party alias and is not one" in problem for problem in check(tmp_path, table))


def test_the_two_first_party_aliases_still_import_as_the_module_they_name():
    table = arch_aliases.load_table(str(ROOT))
    assert table["first_party_aliases_not_yet_removed"]
    for old_file in table["first_party_aliases_not_yet_removed"]:
        old = arch_aliases.import_without_warning("prismpath." + old_file[:-len(".py")].replace("/", "."))
        assert old.__name__ != "prismpath." + old_file[:-len(".py")].replace("/", ".")
