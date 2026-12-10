# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A cause's meaning moves on purpose, and the crosswalk follows it.

prismpath/kernel/causes.py holds the description of each cause, and `registry_sha256` leaves the descriptions out so a
reworded description does not move the registry. That leaves a gap. A description can change what a cause means, and
the crosswalk (docs/standards/cause-crosswalk.json) that maps the cause to OWASP ASI, MITRE ATLAS, CWE and NIST SP
800-53 stays as it was. `descriptions_sha256` is the second anchor. docs/standards/cause-description-pin.json pins it
and pins the hash of each description.

Rewording a description fails the pin tests until the pin is updated. The update records the date of the change in the
pin as `changed` for each code whose description moved. A code with a `changed` date then needs `reviewed` on its
crosswalk entry, a date not older than the change, and fails until its mappings have been read again and dated. A
description that moves with no `changed` date in the pin is a pin that was updated without saying so, and the
description test names those codes."""
import json
import re

from prismpath.kernel import causes
from prismpath.tests._repo import repo_file

STANDARDS = repo_file("docs", "standards")
PIN = json.loads((STANDARDS / "cause-description-pin.json").read_text(encoding="utf-8"))
CROSSWALK = json.loads((STANDARDS / "cause-crosswalk.json").read_text(encoding="utf-8"))
ENTRIES = CROSSWALK["entries"]
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def changed_codes(pinned_codes, current_hashes):
    """The codes whose current description hash is not the pinned one, or that the pin does not hold."""
    return sorted(code for code, current in current_hashes.items()
                  if pinned_codes.get(code, {}).get("sha256") != current)


def stale_reviews(pinned_codes, entries):
    """[(code, why)] for each code with a `changed` date whose crosswalk entry lacks a `reviewed` date at or after it.
    ISO dates order as text, so the comparison needs no date parsing once both are shaped as dates."""
    stale = []
    for code, pinned in sorted(pinned_codes.items()):
        changed = pinned.get("changed")
        if changed is None:
            continue
        if not ISO_DATE.match(changed):
            stale.append((code, f"changed {changed!r} is not a YYYY-MM-DD date"))
            continue
        reviewed = entries.get(code, {}).get("reviewed")
        if reviewed is None:
            stale.append((code, f"description changed {changed} and the crosswalk entry has no `reviewed` date"))
        elif not ISO_DATE.match(str(reviewed)):
            stale.append((code, f"reviewed {reviewed!r} is not a YYYY-MM-DD date"))
        elif reviewed < changed:
            stale.append((code, f"reviewed {reviewed} is older than the change on {changed}"))
    return stale


def _current_hashes():
    return {str(code): causes.description_sha256(code) for code in causes.CODES}


def test_the_description_hash_matches_the_pin():
    assert causes.descriptions_sha256() == PIN["descriptions_sha256"], (
        "a cause description in prismpath/kernel/causes.py changed. In docs/standards/cause-description-pin.json "
        f"update descriptions_sha256 and, for each code in {changed_codes(PIN['codes'], _current_hashes())}, its "
        "sha256 and a `changed` date, then review that code's entry in docs/standards/cause-crosswalk.json and set "
        "its `reviewed` date to the same day or later.")


def test_each_pinned_description_hash_matches_its_cause():
    current = _current_hashes()
    assert changed_codes(PIN["codes"], current) == [], "pin and registry disagree on these codes"
    assert set(PIN["codes"]) == set(current)


def test_a_changed_description_carries_a_review_not_older_than_the_change():
    stale = stale_reviews(PIN["codes"], ENTRIES)
    assert stale == [], f"the crosswalk has not followed a changed description: {stale}"


def test_a_review_older_than_the_change_or_missing_is_reported():
    pinned = {"7": {"sha256": "x", "changed": "2026-12-09"}, "8": {"sha256": "x", "changed": "2026-12-09"},
              "9": {"sha256": "x", "changed": "2026-12-09"}, "10": {"sha256": "x", "changed": "2026-12-09"},
              "11": {"sha256": "x"}}
    entries = {"7": {"reviewed": "2026-12-08"}, "8": {}, "9": {"reviewed": "2026-12-09"},
               "10": {"reviewed": "2027-01-02"}, "11": {}}
    assert [code for code, _why in stale_reviews(pinned, entries)] == ["7", "8"]


def test_a_malformed_date_is_reported_and_not_compared():
    pinned = {"7": {"sha256": "x", "changed": "yesterday"}, "8": {"sha256": "x", "changed": "2026-12-09"}}
    entries = {"7": {"reviewed": "2026-12-09"}, "8": {"reviewed": "Dec 10"}}
    assert [code for code, _why in stale_reviews(pinned, entries)] == ["7", "8"]


def test_a_reworded_description_moves_the_description_hash_and_not_the_registry_hash(monkeypatch):
    reworded = [row[:3] + (row[3] + " reworded",) if row[0] == 1 else row for row in causes.REGISTRY]
    registry_before, descriptions_before = causes.registry_sha256(), causes.descriptions_sha256()
    monkeypatch.setattr(causes, "REGISTRY", reworded)
    assert causes.registry_sha256() == registry_before
    assert causes.descriptions_sha256() != descriptions_before
