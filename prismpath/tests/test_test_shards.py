# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The CI shard split keeps every test exactly once across the shards and refuses a malformed shard."""

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLE_FILES = ["test_flow_test.py", "test_test_shards.py", "test_router.py", "test_trail.py"]


def _collected(tmp_path: Path, shard: str) -> subprocess.CompletedProcess:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {**os.environ, "HOME": str(home), "PRISMPATH_TEST_SHARD": shard}
    files = [str(HERE / name) for name in SAMPLE_FILES if (HERE / name).exists()]
    return subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "-p", "no:xdist", *files],
        env=env, capture_output=True, text=True,
    )


def _test_ids(done: subprocess.CompletedProcess) -> set:
    return {line for line in done.stdout.splitlines() if "::" in line}


def test_the_shards_partition_the_tests(tmp_path):
    whole = _test_ids(_collected(tmp_path, ""))
    assert whole
    shards = [_test_ids(_collected(tmp_path, f"{index}/3")) for index in range(3)]
    assert set().union(*shards) == whole
    assert sum(len(shard) for shard in shards) == len(whole)


def test_a_malformed_shard_is_an_error_not_a_full_or_empty_run(tmp_path):
    for bad in ("3/3", "x/3", "1", "0/0", "-1/2"):
        done = _collected(tmp_path, bad)
        assert done.returncode != 0, bad
        assert "PRISMPATH_TEST_SHARD" in done.stdout + done.stderr, bad
