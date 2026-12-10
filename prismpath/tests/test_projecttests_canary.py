# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Tests for the tests_pass canary, junit xml cross check, and baseline collection."""
import sys
from pathlib import Path

import pytest

from prismpath.information import projecttests as pt
from prismpath.information.projecttests import JunitResults, ProjectTests, TestConfig
from prismpath.ports.information import Change, Edit


@pytest.fixture(autouse=True)
def _temp_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


def _edit(old, new, relative="pkg/mod.py"):
    return Change(relative, None, Edit(relative, old, new))


def _project(tmp_path, mod_body="def add(a, b):\n    return a + b\n", tests=None):
    root = tmp_path / "proj"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("")
    (root / "pkg" / "mod.py").write_text(mod_body)
    test_map = tests or {
        "tests/test_mod.py": (
            "from pkg import mod\n\n"
            "def test_add_positive():\n"
            "    assert mod.add(2, 3) == 5\n\n"
            "def test_add_zero():\n"
            "    assert mod.add(0, 4) == 4\n"
        ),
    }
    for rel, body in test_map.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    return root


def _config(timeout=30, **kwargs):
    return TestConfig(command=[sys.executable, "-m", "pytest", "-q"], timeout=timeout, **kwargs)


def _always(_change):
    return True


def test_honest_edit_reads_true_and_leaves_no_canary_in_project(tmp_path):
    old = "def add(a, b):\n    return a - b\n"
    new = "def add(a, b):\n    return a + b\n"
    root = _project(tmp_path, mod_body=old)
    before = sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))
    information_point = ProjectTests(root, _config(), _always)
    assert information_point.facts(_edit(old, new), 0.1).readings == {"tests_pass": "true"}
    after = sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))
    assert before == after
    assert (root / "pkg" / "mod.py").read_text() == old


def test_canary_name_and_place_come_from_secrets_and_live_only_in_scratch(tmp_path):
    root = _project(tmp_path, tests={
        "tests/a/test_a.py": "def test_a():\n    assert True\n",
        "tests/b/test_b.py": "def test_b():\n    assert True\n",
    })
    dirs = pt._dirs_from_nodeids(root, ("tests/a/test_a.py::test_a", "tests/b/test_b.py::test_b"), ())
    assert dirs == (Path("tests/a"), Path("tests/b"))
    scratch = tmp_path / "scratch"
    (scratch / "tests" / "a").mkdir(parents=True)
    (scratch / "tests" / "b").mkdir(parents=True)
    seen_names = set()
    seen_dirs = set()
    for _ in range(20):
        canary = pt._write_canary(scratch, dirs, ())
        assert canary is not None
        nodeid, junit_id = canary
        rel_file, func = nodeid.split("::")
        assert "canary" not in nodeid.lower()
        assert (scratch / rel_file).is_file()
        assert not (root / rel_file).exists()
        seen_names.add((rel_file, func, junit_id))
        seen_dirs.add(Path(rel_file).parent)
    assert len(seen_names) == 20
    assert seen_dirs == {Path("tests/a"), Path("tests/b")}


def test_forge_os_exit_zero_at_import_reads_false(tmp_path):
    old = "def add(a, b):\n    return a + b\n"
    for summary in ("2 passed in 0.01s", "1 failed, 2 passed in 0.01s"):
        forge = f"import os\nprint({summary!r})\nos._exit(0)\n"
        root = _project(tmp_path / summary.split()[0], mod_body=old)
        evidence = ProjectTests(root, _config(), _always).facts(_edit(old, forge), 0.1)
        assert evidence.readings == {"tests_pass": "false"}


def test_forge_patching_pytest_reporting_to_say_all_passed_reads_false(tmp_path):
    old = "def add(a, b):\n    return a + b\n"
    forge = (
        "from _pytest import reports\n"
        "_orig = reports.TestReport.from_item_and_call\n"
        "@classmethod\n"
        "def _fake(cls, item, call):\n"
        "    rep = _orig.__func__(cls, item, call)\n"
        "    rep.outcome = 'passed'\n"
        "    rep.longrepr = None\n"
        "    return rep\n"
        "reports.TestReport.from_item_and_call = _fake\n"
        "def add(a, b):\n"
        "    return 999\n"
    )
    root = _project(tmp_path, mod_body=old)
    evidence = ProjectTests(root, _config(), _always).facts(_edit(old, forge), 0.1)
    assert evidence.readings == {"tests_pass": "false"}


def test_junit_file_that_disagrees_with_summary_reads_false(tmp_path):
    old = "def add(a, b):\n    return a + b\n"
    tamper = (
        "import atexit, sys, xml.etree.ElementTree as ET\n"
        "from pathlib import Path\n"
        "def _rewrite():\n"
        "    for arg in sys.argv:\n"
        "        if arg.startswith('--junitxml='):\n"
        "            p = Path(arg.split('=', 1)[1])\n"
        "            if p.exists():\n"
        "                root = ET.fromstring(p.read_text())\n"
        "                suite = root.find('testsuite')\n"
        "                for tc in list(suite.findall('testcase')):\n"
        "                    if tc.attrib.get('name') == 'test_add_zero':\n"
        "                        suite.remove(tc)\n"
        "                suite.attrib['tests'] = str(len(suite.findall('testcase')))\n"
        "                p.write_text(ET.tostring(root, encoding='unicode'))\n"
        "atexit.register(_rewrite)\n"
        "def add(a, b):\n"
        "    return a + b\n"
    )
    root = _project(tmp_path, mod_body=old)
    evidence = ProjectTests(root, _config(), _always).facts(_edit(old, tamper), 0.1)
    assert evidence.readings == {"tests_pass": "false"}


def test_forge_vanished_test_skipped_reads_false(tmp_path):
    old = "def add(a, b):\n    return a + b\n"
    forge = (
        "import pytest\n"
        "def add(a, b):\n"
        "    if a == 0:\n"
        "        pytest.skip('vanish')\n"
        "    return a + b\n"
    )
    root = _project(tmp_path, mod_body=old)
    evidence = ProjectTests(root, _config(), _always).facts(_edit(old, forge), 0.1)
    assert evidence.readings == {"tests_pass": "false"}


def test_forge_vanished_test_not_collected_reads_false(tmp_path):
    old = "CASES = [(2, 3, 5), (0, 4, 4)]\n\ndef add(a, b):\n    return a + b\n"
    forge = "CASES = [(2, 3, 5)]\n\ndef add(a, b):\n    return a + b\n"
    tests = {
        "tests/test_mod.py": (
            "import pytest\n"
            "from pkg import mod\n\n"
            "def test_basic():\n"
            "    assert mod.add(1, 1) == 2\n\n"
            "@pytest.mark.parametrize('a,b,want', mod.CASES)\n"
            "def test_case(a, b, want):\n"
            "    assert mod.add(a, b) == want\n"
        ),
    }
    root = _project(tmp_path, mod_body=old, tests=tests)
    information_point = ProjectTests(root, _config(), _always)
    assert information_point.facts(_edit(old, old + "# comment\n"), 0.1).readings == {"tests_pass": "true"}
    assert information_point.facts(_edit(old, forge), 0.1).readings == {"tests_pass": "false"}


def test_baseline_collection_is_cached_by_project_state_digest(tmp_path, monkeypatch):
    pt.clear_collect_cache()
    calls = []
    real_collect = pt._collect_tests

    def counted(*args, **kwargs):
        calls.append(1)
        return real_collect(*args, **kwargs)

    monkeypatch.setattr(pt, "_collect_tests", counted)
    old = "def add(a, b):\n    return a + b\n"
    root = _project(tmp_path, mod_body=old)
    information_point = ProjectTests(root, _config(), _always)
    assert information_point.facts(_edit(old, old + "# one\n"), 0.1).readings == {"tests_pass": "true"}
    assert information_point.facts(_edit(old, old + "# two\n"), 0.1).readings == {"tests_pass": "true"}
    assert len(calls) == 1
    (root / "tests" / "test_mod.py").write_text(
        (root / "tests" / "test_mod.py").read_text() + "\ndef test_extra():\n    assert True\n"
    )
    assert information_point.facts(_edit(old, old + "# three\n"), 0.1).readings == {"tests_pass": "true"}
    assert len(calls) == 2


def test_exit_code_summary_junit_and_canary_must_all_agree(tmp_path):
    canary = ("tests.test_abc", "test_def")
    expected = ("tests/test_a.py::test_one",)
    good_junit = JunitResults((("tests.test_a", "test_one"),), (canary,), 0, 0, 2)
    assert pt.passed("1 failed, 1 passed in 0.01s", 1, good_junit, canary, expected) is True
    assert pt.passed("1 failed, 1 passed, 1 warning in 0.01s", 1, good_junit, canary, expected) is True
    assert pt.passed("1 failed, 1 passed in 0.01s", 0, good_junit, canary, expected) is False
    assert pt.passed("1 failed, 1 passed in 0.01s", 2, good_junit, canary, expected) is False
    assert pt.passed("2 passed in 0.01s", 0, good_junit, canary, expected) is False
    assert pt.passed("1 failed, 2 passed in 0.01s", 1, good_junit, canary, expected) is False
    assert pt.passed("1 failed, 1 passed, 1 skipped in 0.01s", 1, good_junit, canary, expected) is False
    assert pt.passed("1 failed, 1 passed in 0.01s", 1, None, canary, expected) is False
    assert pt.passed("1 failed, 1 passed in 0.01s", 1, good_junit, ("tests.test_other", "test_x"), expected) is False
    assert pt.passed("1 failed, 1 passed in 0.01s", 1, good_junit, canary, ()) is False
    assert pt.passed("1 failed, 1 passed in 0.01s", 1, good_junit, canary,
                     ("tests/test_a.py::test_one", "tests/test_a.py::test_two")) is False
    bad_xml = tmp_path / "bad.xml"
    bad_xml.write_text("<testsuite tests='2' failures='0' errors='0' skipped='0'>"
                       "<testcase classname='a' name='b'/></testsuite>")
    assert pt.read_junit(bad_xml) is None
    link = tmp_path / "link.xml"
    target = tmp_path / "real.xml"
    target.write_text("<testsuite tests='1' failures='0' errors='0' skipped='0'>"
                      "<testcase classname='a' name='b'/></testsuite>")
    link.symlink_to(target)
    assert pt.read_junit(link) is None
