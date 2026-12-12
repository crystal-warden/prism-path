# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_people: the owner written people file a Gemara `#Policy` names its people from.

PrismPath does not hold who owns or answers for a policy, so the owner writes it beside the manifest, and nothing in it is
defaulted or guessed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple, Union

from prismpath.exports.gemara_errors import GemaraExportError


PEOPLE_SUFFIX = ".people.json"


PEOPLE_FORMAT = "prismpath.gemara-people/1"


ACTOR_TYPES = ("Human", "Group", "Software", "Software Assisted")


_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class PeopleFileError(GemaraExportError):
    """Raised when the owner written people file a Policy needs is absent or does not hold what Gemara requires."""


def people_path_for(manifest_path: Union[str, Path]) -> Path:
    """The people file of a manifest: `<name>.people.json` beside `<name>.policy.md`."""
    path = Path(manifest_path)
    name = path.name[: -len(".policy.md")] if path.name.endswith(".policy.md") else path.stem
    return path.with_name(name + PEOPLE_SUFFIX)


PEOPLE_NEEDS = (
    "a JSON object with format prismpath.gemara-people/1, an author (id, name and type), parties (each id, name and "
    "type, the type one of Human, Group, Software or Software Assisted), roles (each id and title), assignments "
    "(each role-id and party-ids), and contacts (responsible and accountable role ids, consulted and informed "
    "optional)"
)


def _actor(item: Any, where: str) -> Dict[str, Any]:
    if not isinstance(item, dict):
        raise PeopleFileError(f"{where} is not an object with id, name and type")
    for key in ("id", "name", "type"):
        if not isinstance(item.get(key), str) or not item[key].strip():
            raise PeopleFileError(f"{where} has no {key}")
    if item["type"] not in ACTOR_TYPES:
        raise PeopleFileError(f"{where} has type {item['type']!r}, which is not one of {', '.join(ACTOR_TYPES)}")
    allowed = {"id", "name", "type", "version", "description", "uri", "contact"}
    extra = set(item) - allowed
    if extra:
        raise PeopleFileError(f"{where} has {', '.join(sorted(extra))}, which an Actor does not hold")
    if "contact" in item:
        contact = item["contact"]
        if not isinstance(contact, dict) or not isinstance(contact.get("name"), str) or not contact["name"].strip():
            raise PeopleFileError(f"{where} has a contact with no name")
        if set(contact) - {"name", "affiliation", "email", "social"}:
            raise PeopleFileError(f"{where} has a contact with a field a Contact does not hold")
        if "email" in contact and not (isinstance(contact["email"], str) and _EMAIL.fullmatch(contact["email"])):
            raise PeopleFileError(f"{where} has a contact email that is not an address")
    return dict(item)


def _ids(items: Any, where: str, keys: Tuple[str, ...]) -> List[Dict[str, Any]]:
    if not isinstance(items, list) or not items:
        raise PeopleFileError(f"the people file has no {where}")
    seen = set()
    for n, item in enumerate(items):
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) and item[k].strip() for k in keys):
            raise PeopleFileError(f"{where} {n} needs {' and '.join(keys)}")
        if item["id"] in seen:
            raise PeopleFileError(f"{where} id {item['id']!r} is written twice")
        seen.add(item["id"])
    return items


def read_people(path: Union[str, Path]) -> Dict[str, Any]:
    """Read and check the owner written people file. Nothing is defaulted and nothing is guessed: a field Gemara needs
    and the file does not hold is a `PeopleFileError` naming the file and what it needs."""
    file_path = Path(path)
    if not file_path.is_file():
        raise PeopleFileError(f"no people file at {file_path}; a Policy names its people, which PrismPath does not hold, "
                              f"so the owner writes them there: {PEOPLE_NEEDS}")
    try:
        with open(file_path, "rb") as handle:
            doc = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise PeopleFileError(f"the people file {file_path} does not read as JSON ({exc})") from None
    try:
        if not isinstance(doc, dict) or doc.get("format") != PEOPLE_FORMAT:
            raise PeopleFileError(f"it is not {PEOPLE_FORMAT}")
        extra = set(doc) - {"format", "author", "parties", "roles", "assignments", "contacts"}
        if extra:
            raise PeopleFileError(f"it has {', '.join(sorted(extra))}, which the format does not hold")
        if "author" not in doc:
            raise PeopleFileError("it has no author")
        author = _actor(doc["author"], "the author")
        parties = [_actor(item, f"party {n}") for n, item in enumerate(_ids(doc.get("parties"), "parties", ("id",)))]
        roles = _ids(doc.get("roles"), "roles", ("id", "title"))
        for n, role in enumerate(roles):
            if set(role) - {"id", "title", "description"}:
                raise PeopleFileError(f"role {n} has a field a Role does not hold")
        party_ids = {party["id"] for party in parties}
        role_ids = {role["id"] for role in roles}
        assignments = doc.get("assignments")
        if not isinstance(assignments, list) or not assignments:
            raise PeopleFileError("it has no assignments")
        for n, item in enumerate(assignments):
            if (not isinstance(item, dict) or set(item) != {"role-id", "party-ids"}
                    or not isinstance(item["party-ids"], list) or not item["party-ids"]):
                raise PeopleFileError(f"assignment {n} needs a role-id and a list of party-ids")
            if item["role-id"] not in role_ids:
                raise PeopleFileError(f"assignment {n} names role {item['role-id']!r}, which no role declares")
            for party in item["party-ids"]:
                if party not in party_ids:
                    raise PeopleFileError(f"assignment {n} names party {party!r}, which no party declares")
        contacts = doc.get("contacts")
        if not isinstance(contacts, dict) or set(contacts) - {"responsible", "accountable", "consulted", "informed"}:
            raise PeopleFileError("it has no contacts of responsible, accountable, consulted and informed role ids")
        for key in ("responsible", "accountable"):
            if not isinstance(contacts.get(key), list) or not contacts[key]:
                raise PeopleFileError(f"its contacts name no {key} role")
        assigned = {item["role-id"] for item in assignments}
        for key, ids in contacts.items():
            if not isinstance(ids, list) or not ids or not all(isinstance(one, str) for one in ids):
                raise PeopleFileError(f"its contacts {key} is not a list of role ids")
            for one in ids:
                if one not in role_ids:
                    raise PeopleFileError(f"its contacts {key} names role {one!r}, which no role declares")
                if key == "accountable" and one not in assigned:
                    raise PeopleFileError(f"the accountable role {one!r} has no assignment")
    except PeopleFileError as error:
        raise PeopleFileError(f"the people file {file_path} does not hold what a Policy needs: {error}; it needs "
                              f"{PEOPLE_NEEDS}") from None
    return {"author": author, "parties": parties, "roles": [dict(r) for r in roles],
            "assignments": [dict(a) for a in assignments], "contacts": {k: list(v) for k, v in contacts.items()}}
