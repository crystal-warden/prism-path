# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Tests for the tests_pass junit xml cross check, canary, and baseline collection."""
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


def test_honest_edit_reads_true_and_agrees_across_junit_summary_and_exit(tmp_path):
    old = "def add(a, b):\n    return a - b\n"
    new = "def add(a, b):\n    return a + b\n"
    root = _project(tmp_path, mod_body=old)
    point = ProjectTests(root, _config(), _always)
    assert point.facts(_edit(old, new), 0.1).readings == {"tests_pass": "true"}


def test_junit_file_that_disagrees_with_summary_reads_false(tmp_path):
    root = _project(tmp_path)
    fake_runner = root / "fake.py"
    fake_runner.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "junit = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--junitxml='))\n"
        "Path(junit).write_text("
        "'<testsuites><testsuite tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"0\">"
        "<testcase classname=\"tests.test_mod\" name=\"test_add_positive\"/></testsuite></testsuites>')\n"
        "print('2 passed in 0.01s')\n"
    )
    cfg = TestConfig(command=[sys.executable, "fake.py"], timeout=30)
    evidence = ProjectTests(root, cfg, _always).facts(_edit("x\n", "y\n"), 0.1)
    assert evidence.readings == {"tests_pass": "false"}


def test_missing_or_malformed_junit_reads_false(tmp_path):
    good_junit = JunitResults((("tests.test_a", "test_one"),), (), 0, 0, 1)
    assert pt.passed("1 passed in 0.01s", 0, good_junit) is True
    assert pt.passed("2 passed in 0.01s", 0, good_junit) is False
    assert pt.passed("1 passed in 0.01s", 1, good_junit) is False
    assert pt.passed("1 passed in 0.01s", 0, None) is False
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
