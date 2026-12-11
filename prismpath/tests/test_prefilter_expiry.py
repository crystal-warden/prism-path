# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Prefilter expiry and size cap: an entry is reused only while it is young enough, decided under the
policy in force, and inside the cap. The clock is fixed by the test, so no check depends on real time."""
import json

import numpy as np
import pytest

from prismpath.routing.prefilter import DEFAULT_MAX_ENTRIES, DEFAULT_TTL_SECONDS, PrefilterCache

_DIRECTIONS = {
    "doc a": [1.0, 0.0, 0.0],
    "doc b": [0.0, 1.0, 0.0],
    "doc c": [0.0, 0.0, 1.0],
}


def stub_embed(texts):
    return np.asarray([_DIRECTIONS[text] for text in texts], dtype="float32")


class FixedClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now


def make_cache(tmp_path, clock, **settings):
    return PrefilterCache(tmp_path / "corpus", threshold=0.97, min_conf=0.8, embed_fn=stub_embed,
                          clock=clock, **settings)


def test_entry_older_than_the_time_to_live_is_decided_again_and_replaced(tmp_path):
    clock = FixedClock()
    cache = make_cache(tmp_path, clock, ttl_seconds=60)
    cache.learn("doc a", "contain", 0.95, key="first")
    clock.now += 60
    assert cache.lookup("doc a").hit is True                    # exactly the time to live is still young
    clock.now += 1
    assert cache.lookup("doc a").hit is False                   # a miss, so the caller decides again
    cache.learn("doc a", "ignore", 0.9, key="second")
    assert len(cache) == 1                                      # replaced, not stacked beside the old one
    reused = cache.lookup("doc a")
    assert reused.hit is True and reused.record["key"] == "second"


def test_expiry_is_off_only_when_the_time_to_live_is_set_to_zero(tmp_path):
    clock = FixedClock()
    assert make_cache(tmp_path, clock).ttl_seconds == DEFAULT_TTL_SECONDS > 0
    cache = make_cache(tmp_path, clock, ttl_seconds=0)
    cache.learn("doc a", "contain", 0.95)
    clock.now += 10 * 365 * 24 * 3600
    assert cache.lookup("doc a").hit is True


def test_default_time_to_live_expires_an_entry(tmp_path):
    clock = FixedClock()
    cache = make_cache(tmp_path, clock)
    cache.learn("doc a", "contain", 0.95)
    clock.now += DEFAULT_TTL_SECONDS + 1
    assert cache.lookup("doc a").hit is False


def test_a_policy_change_invalidates_even_with_expiry_off(tmp_path):
    clock = FixedClock()
    cache = make_cache(tmp_path, clock, ttl_seconds=0)
    cache.learn("doc a", "contain", 0.95, policy_hash="policy-one")
    assert cache.lookup("doc a", policy_hash="policy-one").hit is True
    assert cache.lookup("doc a", policy_hash="policy-two").hit is False
    cache.learn("doc a", "ignore", 0.95, policy_hash="policy-two")
    assert len(cache) == 1                                      # the verdict from the old policy is gone
    assert cache.lookup("doc a", policy_hash="policy-two").record["action"] == "ignore"


def test_the_cap_removes_the_least_recently_used_entry(tmp_path):
    clock = FixedClock()
    cache = make_cache(tmp_path, clock, ttl_seconds=0, max_entries=2)
    cache.learn("doc a", "contain", 0.95, key="a")
    clock.now += 1
    cache.learn("doc b", "contain", 0.95, key="b")
    clock.now += 1
    assert cache.lookup("doc a").hit is True                    # a is used, so b is now the oldest use
    clock.now += 1
    cache.learn("doc c", "contain", 0.95, key="c")
    assert len(cache) == 2
    assert cache.lookup("doc a").hit is True
    assert cache.lookup("doc c").hit is True
    assert cache.lookup("doc b").hit is False


def test_the_cap_does_not_change_the_similarity_rule(tmp_path):
    clock = FixedClock()
    cache = make_cache(tmp_path, clock, max_entries=5)
    cache.learn("doc a", "contain", 0.95)
    assert cache.lookup("doc b").hit is False                   # orthogonal, so below the bound


def test_a_corpus_written_before_entries_carried_a_time_reads_as_expired(tmp_path):
    clock = FixedClock()
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    np.save(corpus / "embeddings.npy", np.asarray([[1.0, 0.0, 0.0]], dtype="float32"))
    (corpus / "meta.json").write_text(json.dumps(
        [{"action": "contain", "confidence": 0.99, "key": "old", "description": "", "policy_hash": "p"}]))
    for ttl_seconds in (60, 0):                                 # even with expiry off, nothing says its age
        cache = make_cache(tmp_path, clock, ttl_seconds=ttl_seconds)
        assert cache.lookup("doc a", policy_hash="p").hit is False
    cache.learn("doc a", "ignore", 0.95, policy_hash="p")
    assert len(cache) == 1                                      # the old entry was replaced by the new decision


def test_the_new_fields_are_saved(tmp_path):
    clock = FixedClock(5000.0)
    cache = make_cache(tmp_path, clock)
    cache.learn("doc a", "contain", 0.95, policy_hash="p")
    clock.now = 5100.0
    cache.lookup("doc a", policy_hash="p")
    saved = json.loads((cache.dir / "meta.json").read_text())[0]
    assert saved["added_at"] == 5000.0 and saved["last_used"] == 5100.0 and saved["policy_hash"] == "p"
    reopened = make_cache(tmp_path, clock)
    assert reopened.lookup("doc a", policy_hash="p").hit is True


def test_an_entry_stamped_in_the_future_is_not_reused(tmp_path):
    clock = FixedClock(5000.0)
    cache = make_cache(tmp_path, clock)
    cache.learn("doc a", "contain", 0.95)
    clock.now = 4000.0
    assert cache.lookup("doc a").hit is False


def test_settings_have_defaults_and_refuse_nonsense(tmp_path, monkeypatch):
    clock = FixedClock()
    cache = make_cache(tmp_path, clock)
    assert cache.max_entries == DEFAULT_MAX_ENTRIES
    for bad in ({"ttl_seconds": -1}, {"max_entries": 0}, {"ttl_seconds": "soon"}, {"max_entries": float("nan")}):
        with pytest.raises(ValueError):
            make_cache(tmp_path, clock, **bad)
    monkeypatch.setenv("PREFILTER_TTL_SECONDS", "0")
    monkeypatch.setenv("PREFILTER_MAX_ENTRIES", "7")
    from_environment = make_cache(tmp_path, clock)
    assert from_environment.ttl_seconds == 0 and from_environment.max_entries == 7
    assert make_cache(tmp_path, clock, ttl_seconds=5).ttl_seconds == 5     # explicit beats environment
