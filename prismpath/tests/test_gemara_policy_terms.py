# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The signed terms of a release that the Gemara Policy carries beyond its rules (prismpath/exports/gemara_policy_terms.py).

Each term is signed in a manifest and read back from the Policy the export writes. The schema validation test runs
`cue vet` as test_distribution_gemara.py does, so the CI job that sets PRISMPATH_REQUIRE_GEMARA runs it too."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import pytest

from prismpath.exports import gemara
from prismpath.tests.test_distribution_gemara import (
    PEOPLE, _cue_vet, _gemara_tools, policy_of)
from prismpath.tests.test_manifest_seal import HOSTS, Owner, SHA, zones as zone_file


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    return home


REPLACED_IMAGE_HASH = SHA(b"the policy this release follows")
CONTEXT_CLOUD_INDEX = b'{"entries": []}'

# Every term the export adds, as the manifest writes it, and what the Policy must then say.
SIGNED_TERMS: Dict[str, Any] = {
    "points": "contextcloud|parse",
    "allowed_remotes": "origin|upstream",
    "max_processes": "64",
    "timeout_s": "30",
    "cc_freshness_s": "3600",
    "cc_required_certainty": "likely",
    "cc_engine_agreement": "2",
    "replaces": REPLACED_IMAGE_HASH,
}


def policy_with(tmp_path: Path, *, widens: str = "yes", **front: Any) -> Dict[str, Any]:
    """The Policy of a signed release that states the terms `front`, with the people file beside it."""
    owner = Owner(tmp_path / "owner")
    side = {"egress_hosts": HOSTS, "zones": zone_file("billing.charge", "auth.check")}
    if "cc_index" in front:
        side["cc_index"] = CONTEXT_CLOUD_INDEX
        del front["cc_index"]
    manifest = owner.write(1, side=side, not_before="2026-12-01T00:00:00Z", valid_days=None,
                           expires="2027-03-01T00:00:00Z", widens=widens, **front)
    gemara.people_path_for(manifest).write_text(json.dumps(PEOPLE), encoding="utf-8")
    return policy_of(manifest, owner.pub)


def technologies(policy: Dict[str, Any]) -> list:
    return policy["scope"]["in"]["technologies"]


def test_the_information_points_the_release_names_are_technologies(tmp_path: Path):
    policy = policy_with(tmp_path, **{"points": SIGNED_TERMS["points"]})
    assert "information point contextcloud" in technologies(policy)
    assert "information point parse" in technologies(policy)


def test_the_allowed_git_remotes_are_technologies(tmp_path: Path):
    policy = policy_with(tmp_path, allowed_remotes=SIGNED_TERMS["allowed_remotes"])
    assert "allowed git remote origin" in technologies(policy)
    assert "allowed git remote upstream" in technologies(policy)


def test_the_context_cloud_index_is_a_technology_named_by_its_hash(tmp_path: Path):
    policy = policy_with(tmp_path, cc_index="x")
    assert [item for item in technologies(policy) if item.startswith("Context Cloud index ")
            and SHA(CONTEXT_CLOUD_INDEX) in item]


@pytest.mark.parametrize("key,sentence", [
    ("max_processes", "max_processes 64"),
    ("timeout_s", "timeout_s 30"),
    ("cc_freshness_s", "cc_freshness_s 3600"),
    ("cc_required_certainty", "cc_required_certainty likely"),
    ("cc_engine_agreement", "cc_engine_agreement 2"),
])
def test_a_signed_number_or_word_is_stated_with_the_value_the_manifest_gives(tmp_path: Path, key: str, sentence: str):
    policy = policy_with(tmp_path, **{key: SIGNED_TERMS[key]})
    assert sentence in policy["metadata"]["description"]


@pytest.mark.parametrize("key,value,sentence", [
    ("grant_classes", "read|write", "grant_classes read and write"),
    ("toolchain_dirs", "/usr|~/.cargo", "toolchain_dirs /usr and ~/.cargo"),
    ("ro_mounts", "/opt", "ro_mounts /opt"),
])
def test_a_signed_list_is_stated_in_the_order_the_manifest_gives(tmp_path: Path, key: str, value: str, sentence: str):
    assert sentence in policy_with(tmp_path, **{key: value})["metadata"]["description"]


def test_a_signed_local_model_and_shell_limit_are_stated(tmp_path: Path):
    description = policy_with(tmp_path, local_model="gemma", shell_many="20")["metadata"]["description"]
    assert "local_model gemma" in description and "shell_many 20" in description


def test_a_release_that_replaces_a_policy_says_whether_it_widens_it(tmp_path: Path):
    widening = policy_with(tmp_path / "yes", widens="yes", replaces=REPLACED_IMAGE_HASH)
    assert "widens yes" in widening["metadata"]["description"]
    narrowing = policy_with(tmp_path / "no", widens="no", replaces=REPLACED_IMAGE_HASH)
    assert "widens no" in narrowing["metadata"]["description"]


def test_the_policy_a_release_replaces_is_a_mapping_reference_with_its_image_hash(tmp_path: Path):
    policy = policy_with(tmp_path, replaces=REPLACED_IMAGE_HASH)
    references = {ref["id"]: ref for ref in policy["metadata"]["mapping-references"]}
    assert references["prismpath-replaced-policy"]["version"] == REPLACED_IMAGE_HASH
    assert "prismpath-manifest" in references


def test_a_release_without_these_terms_exports_as_before(tmp_path: Path):
    policy = policy_with(tmp_path)
    assert technologies(policy) == ["PrismPath agent enforcement point", "egress host api.example.com"]
    assert "Signed terms" not in policy["metadata"]["description"]
    assert [ref["id"] for ref in policy["metadata"]["mapping-references"]] == ["prismpath-manifest"]


def test_a_policy_that_carries_every_term_validates_with_cue_vet(tmp_path: Path):
    cue_bin, schemas_dir = _gemara_tools()
    policy = policy_with(tmp_path, cc_index="x", **SIGNED_TERMS)
    assert "Signed terms" in policy["metadata"]["description"]
    target = tmp_path / "policy.json"
    target.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    proc = _cue_vet(cue_bin, schemas_dir, "#Policy", target)
    assert proc.returncode == 0, f"cue vet -d #Policy failed:\n{proc.stderr}\n{proc.stdout}"
