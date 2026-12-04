# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Anti-rollback and state integrity state-machine explorer tests (spec-policy-distribution.md section 21.8).

On every PR, runs a bounded random sample from a fresh `secrets` seed (printing `PRISMPATH_EXPLORE_SEED=<seed>` so
any failure replays deterministically when that environment variable is set). On the weekly checkpoint run
(`-m checkpoint`), explores sequences to length six."""
from __future__ import annotations

import pytest

pytest.importorskip("cryptography")

from prismpath.tests import _explore as E  # noqa: E402

KIND_SALT = {"host": 0, "mesh": 0x517CC1B727220A95}


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_state_machine_sample(tmp_path, kind):
    """PR sample: sequences of install, provision, ceiling, fallback, restart, lost-file, failed-write and
    power-cut events preserve every anti-rollback and state-integrity invariant in Python."""
    seed = E.resolve_seed()
    print(f"{E.SEED_ENV}={seed} kind={kind}", flush=True)
    docs, findings = E.sample_sequences(
        tmp_path / f"sample_{kind}",
        kind,
        seed=seed ^ KIND_SALT[kind],
        count=24,
        min_len=4,
        max_len=6,
        events=E.ALL_EVENTS,
        include_faults=True,
    )
    assert len(docs) == 24
    assert not findings, E.format_findings(seed, findings)


@pytest.mark.checkpoint
@pytest.mark.parametrize("kind", ["host", "mesh"])
def test_python_state_machine_checkpoint(tmp_path, kind):
    """Weekly checkpoint: BFS exploration to sequence length six in Python."""
    stats, findings, _leaves = E.explore_bfs(
        tmp_path / f"checkpoint_{kind}",
        kind,
        max_depth=6,
        events=E.ALL_EVENTS,
        max_per_level=24,
    )
    assert stats["states"] > 0 and stats["transitions"] > 0
    assert not findings, E.format_findings(None, findings)
