# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The commit with a delay (B8) in the `commits` section of the distribution corpus: the steps a replay runs with two
clocks to move, and the entries of case 370. `gen_distribution_corpus.py` builds the entries of C2 and E10 and hands
the delay ones to this module, which keeps that file under its size limit."""
from __future__ import annotations

from typing import Callable, List

STREAM = "host/demo"
DELAY_MS = 120
START = 100.0                                   # the PEP's monotonic clock at the start of every entry, in seconds


class Clocks:
    """The two clocks a replay moves: the PEP's wall time in seconds, and its monotonic time."""

    def __init__(self, now: int):
        self.now, self.monotonic = now, START


def play(pep, step: dict, clocks: Clocks, record):
    """Run one step of a `commits` entry on `pep` and answer the last state record. A step may move either clock
    first. A `tick` that changes nothing sends no record, so the record before it stays the last."""
    clocks.now = step.get("now", clocks.now)
    clocks.monotonic = step.get("mono", clocks.monotonic)
    if step["op"] == "stage":
        return pep.stage(bytes.fromhex(step["sealed"]), bytes.fromhex(step["body"]))
    if step["op"] == "tick":
        return pep.tick() or record
    return pep.commit(STREAM, step["seq"], step["policy_sha256"], delay_ms=step.get("delay_ms", 0))


def play_all(pep, steps: List[dict], clocks: Clocks):
    """Every step in order, and the last state record."""
    record = None
    for step in steps:
        record = play(pep, step, clocks, record)
    return record


def delay_entries(add: Callable, *, installed: List[dict], statement: Callable, tables: Callable, policy: str,
                  now: int) -> None:
    """Case 370 through `add(case, name, steps, cause, active_seq)`. `installed` holds the first release, `statement()`
    the change statement for the second, `tables()` its table staged and `tables(expires=...)` the same sealed to
    expire at the entry's time `now` plus ten seconds, and `policy` the second table's hash."""
    statement, staged, expiring = [statement()], tables(), tables(expires=now + 10)
    delayed = [{"op": "commit", "seq": 2, "policy_sha256": policy, "delay_ms": DELAY_MS, "mono": START}]
    base = installed + statement + staged + delayed
    add(370, "a_commit_with_a_delay_is_not_active_before_the_delay_ends",
        base + [{"op": "tick", "mono": START + 0.119}], None, 1)
    add(370, "a_commit_with_a_delay_is_active_when_the_delay_ends", base + [{"op": "tick", "mono": START + 0.12}], None, 2)
    again = {**installed[0], "mono": START + 1.0}                  # any entry point after the time makes the commit
    add(370, "a_delayed_commit_is_made_by_the_next_entry_point_after_its_time", base + [again], "dist:seq-replay", 2)
    long = [{**delayed[0], "delay_ms": 500}]
    add(370, "a_delayed_commit_that_expires_inside_its_delay_is_dropped_and_never_active",
        installed + statement + expiring + long
        + [{"op": "tick", "mono": START + 1.0, "now": now + 10}, {"op": "commit", "seq": 2, "policy_sha256": policy}],
        "dist:not-staged", 1)
    add(370, "a_delayed_commit_for_a_release_that_is_not_staged_is_refused_at_once",
        installed + [{"op": "commit", "seq": 9, "policy_sha256": policy, "delay_ms": 500, "mono": START}],
        "dist:not-staged", 1)
