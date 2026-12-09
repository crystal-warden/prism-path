# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The size ratchet holds modules and functions that are already too long and stops any new one, tried on small trees."""
import json
from pathlib import Path

from tools import size_ratchet

REPO = Path(size_ratchet.ROOT)


def python_function(name, body_lines):
    """A function of exactly `body_lines` plus one lines."""
    return f"def {name}():\n" + "".join("    value = 1\n" for _ in range(body_lines))


def make_tree(root, files, baseline=None):
    for relative_path, text in files.items():
        path = root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (root / "tools").mkdir(exist_ok=True)
    size_ratchet.write_baseline(str(root / size_ratchet.DEFAULT_BASELINE), *(baseline or ({}, {})))
    return root


def run(root, *flags):
    return size_ratchet.main(["--root", str(root), *flags])


def baseline_of(root):
    return size_ratchet.read_baseline(str(root / size_ratchet.DEFAULT_BASELINE))


def test_the_committed_baseline_holds_the_tree_as_it_is_today():
    assert size_ratchet.main(["--root", str(REPO)]) == 0
    assert size_ratchet.measure(str(REPO))[2] == []


def test_a_tree_with_nothing_over_the_limits_passes_with_an_empty_baseline(tmp_path, capsys):
    root = make_tree(tmp_path, {"pkg/small.py": python_function("fine", 119)})
    assert run(root) == 0
    assert "PASS" in capsys.readouterr().out


def test_a_new_function_over_the_limit_fails_and_one_at_the_limit_does_not(tmp_path, capsys):
    root = make_tree(tmp_path, {"pkg/edge.py": python_function("at_the_limit", 119)})
    assert run(root) == 0
    (root / "pkg" / "edge.py").write_text(python_function("over_the_limit", 120), encoding="utf-8")
    assert run(root) == 1
    assert "pkg/edge.py::over_the_limit: 121 lines, a new function over 120" in capsys.readouterr().out


def test_a_function_already_over_the_limit_fails_when_it_grows_and_passes_when_it_does_not(tmp_path, capsys):
    root = make_tree(tmp_path, {"pkg/long.py": python_function("long_one", 150)}, ({}, {"pkg/long.py::long_one": 151}))
    assert run(root) == 0
    (root / "pkg" / "long.py").write_text(python_function("long_one", 151), encoding="utf-8")
    assert run(root) == 1
    assert "grew from 151 to 152 lines" in capsys.readouterr().out


def test_a_new_module_crossing_the_limit_fails_and_a_grown_one_fails(tmp_path, capsys):
    root = make_tree(tmp_path, {"pkg/big.py": "x = 1\n" * 1000})
    assert run(root) == 0
    (root / "pkg" / "big.py").write_text("x = 1\n" * 1001, encoding="utf-8")
    assert run(root) == 1
    assert "pkg/big.py: 1001 lines, a new module over 1000" in capsys.readouterr().out
    size_ratchet.write_baseline(str(root / size_ratchet.DEFAULT_BASELINE), {"pkg/big.py": 1001}, {})
    assert run(root) == 0
    (root / "pkg" / "big.py").write_text("x = 1\n" * 1002, encoding="utf-8")
    assert run(root) == 1
    assert "grew from 1001 to 1002 lines" in capsys.readouterr().out


def test_a_method_is_named_by_its_class_and_a_nested_function_by_its_function():
    source = "class Holder:\n    def method(self):\n        def inner():\n            return 1\n        return inner\n"
    assert [name for name, _length in size_ratchet.python_function_lengths(source)] == [
        "Holder.method", "Holder.method.inner"]


def test_a_shrunk_function_passes_and_is_reported_but_the_baseline_stays_until_asked(tmp_path, capsys):
    root = make_tree(tmp_path, {"pkg/long.py": python_function("long_one", 130)}, ({}, {"pkg/long.py::long_one": 200}))
    assert run(root) == 0
    assert "pkg/long.py::long_one: 200 to 131" in capsys.readouterr().out
    assert baseline_of(root)["functions"] == {"pkg/long.py::long_one": 200}


def test_shrink_baseline_lowers_sizes_and_deletes_entries_under_the_limit_and_never_adds_or_raises(tmp_path):
    root = make_tree(
        tmp_path,
        {"pkg/long.py": python_function("long_one", 130) + python_function("grown", 200) + python_function("new_one", 300),
         "pkg/fixed.py": python_function("now_fine", 10)},
        ({}, {"pkg/long.py::long_one": 200, "pkg/long.py::grown": 150, "pkg/fixed.py::now_fine": 140, "pkg/gone.py::deleted": 130}))
    assert run(root, "--shrink-baseline") == 1             # the grown function and the new one still fail
    assert baseline_of(root)["functions"] == {"pkg/long.py::long_one": 131, "pkg/long.py::grown": 150}


def test_regenerate_baseline_writes_every_entry_over_a_limit(tmp_path):
    root = make_tree(tmp_path, {"pkg/big.py": "x = 1\n" * 1005 + python_function("long_one", 130)})
    assert run(root, "--regenerate-baseline") == 0
    assert baseline_of(root) == {"modules": {"pkg/big.py": 1136}, "functions": {"pkg/big.py::long_one": 131}}
    assert run(root) == 0


def test_test_code_is_not_measured(tmp_path):
    root = make_tree(tmp_path, {"pkg/tests/helpers.py": python_function("long_helper", 300),
                                "pkg/test_long.py": python_function("test_long", 300),
                                "pkg/conftest.py": "x = 1\n" * 1100})
    assert run(root) == 0


def test_a_file_that_cannot_be_measured_fails_instead_of_being_skipped(tmp_path, capsys):
    root = make_tree(tmp_path, {"pkg/broken.py": "def broken(:\n", "pkg/open.rs": "fn open() {\n"})
    assert run(root) == 1
    output = capsys.readouterr().out
    assert "pkg/broken.py cannot be measured" in output and "pkg/open.rs cannot be measured" in output


def test_a_rust_function_is_measured_with_braces_in_strings_comments_and_literals_ignored():
    source = (
        "// fn commented_out() {\n"
        "fn first<'a>(text: &'a str) -> char {\n"
        "    let open = '{';\n"
        "    let quote = '\\'';\n"
        "    let words = \"} } }\";\n"
        "    let raw = r#\"{ \" }\"#;\n"
        "    /* { nested /* { */ } */\n"
        "    open\n"
        "}\n"
        "trait Shape {\n"
        "    fn area(&self) -> u32;\n"
        "}\n"
        "fn first() {}\n"
    )
    assert size_ratchet.rust_function_lengths(source) == [("first", 8), ("first #2", 1)]


def test_a_rust_function_named_in_two_impls_is_numbered_in_file_order():
    source = "impl A {\n    fn new() -> A {\n        A\n    }\n}\nimpl B {\n    fn new() -> B {\n        B\n    }\n}\n"
    assert size_ratchet.rust_function_lengths(source) == [("new", 3), ("new #2", 3)]


def test_a_long_rust_function_and_module_are_held_like_a_python_one(tmp_path, capsys):
    long_function = "fn long_one() {\n" + "    let value = 1;\n" * 130 + "}\n"
    root = make_tree(tmp_path, {"crate/src/lib.rs": long_function})
    assert run(root) == 1
    assert "crate/src/lib.rs::long_one: 132 lines, a new function over 120" in capsys.readouterr().out
    assert run(root, "--regenerate-baseline") == 0 and run(root) == 0


def test_the_written_baseline_is_sorted_json(tmp_path):
    root = make_tree(tmp_path, {}, ({"b.py": 1100, "a.py": 1200}, {"z.py::f": 130, "a.py::g": 140}))
    text = (root / size_ratchet.DEFAULT_BASELINE).read_text(encoding="utf-8")
    assert text.index('"a.py": 1200') < text.index('"b.py": 1100') and text.index('"a.py::g"') < text.index('"z.py::f"')
    assert json.loads(text)["modules"] == {"a.py": 1200, "b.py": 1100}
