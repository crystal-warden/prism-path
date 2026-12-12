# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_policy: the Gemara `#Policy` of one signed release.

It is built from the release's verified manifest, its image and its side files, and from the people file beside the
manifest.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Union

from prismpath.kernel import canon2, causes
from prismpath.exports import gemara_policy_terms, gemara_statements
from prismpath.exports.gemara_errors import GemaraExportError
from prismpath.exports.gemara_document_basics import (
    GEMARA_VERSION, POLICY_TYPE, exporter_author, format_unix_seconds, sha256_hex)
from prismpath.exports.gemara_people import people_path_for, read_people
from prismpath.exports.gemara_policy_rules import format_when


# The refusals the reference kernel gives before any rule of the image (prismpath/kernel/core_reference.py): a
# reading that does not read, one that is not an object, one outside the fields' contract, and one no rule matches.
# A test holds this list to the kernel's source.
KERNEL_REFUSALS = tuple(causes.name(code) for code in (102, 99, 100, 37, 32))


def _policy_methods(policy_doc: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """One enforcement method per method id a log of a receipt decided under this image can name: each rule
    (`rule:N`), each refusal the kernel gives before any rule (`core-refusal:<cause>`), each target of a decision
    whose rule the export could not attribute (`target:<target>`), and `undetermined`."""
    methods: List[Dict[str, Any]] = []
    rules = policy_doc.get("rules") if isinstance(policy_doc.get("rules"), list) else []
    for idx, rule in enumerate(rules):
        methods.append({
            "id": f"rule:{idx}", "type": "Gate", "mode": "Automated", "required": True,
            "description": f"Rule {idx} of the policy image, first match wins: when {format_when(rule.get('when'))} "
                           f"-> {rule.get('target')}.",
        })
    for cause in KERNEL_REFUSALS:
        methods.append({
            "id": f"core-refusal:{cause}", "type": "Gate", "mode": "Automated", "required": True,
            "description": f"The reference kernel refuses the reading before any rule with cause {cause} "
                           f"(code {causes.code(cause)}).",
        })
    for target in sorted({rule.get("target") for rule in rules if isinstance(rule.get("target"), str)}):
        methods.append({
            "id": f"target:{target}", "type": "Gate", "mode": "Automated", "required": False,
            "description": f"A decision that took target {target} under this image, when the export could not "
                           "attribute it to a rule.",
        })
    methods.append({
        "id": "undetermined", "type": "Gate", "mode": "Automated", "required": False,
        "description": "A receipt under this image whose decision the export could not classify.",
    })
    return methods


def export_policy(
    release: Any,
    manifest_path: Union[str, Path],
    *,
    people_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """The Gemara `#Policy` of a signed release.

    `release` is the `policy_manifest.Release` the release check returned for the manifest at `manifest_path`
    (`manifest_cli.examine`, as `dist seal --manifest` checks it: the signature, the rules source compiling to the
    image byte for byte, every side file by its hash), and the Policy is built only from it and the people file beside
    the manifest (`people_path_for`, or `people_path`). The id is the policy reference id the logs cite, the version
    the image hash, the dates the release's `not_before` and `expires`. A people file that is absent or incomplete
    raises `PeopleFileError`."""
    from prismpath.distribution import kinds
    path = Path(manifest_path)
    people = read_people(people_path if people_path is not None else people_path_for(path))
    if release is None:
        raise GemaraExportError(f"{path} does not hold as a signed release, so no Policy is exported")
    manifest = release.manifest
    image_sha = sha256_hex(release.image)
    policy_doc = canon2.loads(release.image)
    policy_id = f"prismpath-policy-{image_sha[:16]}"
    terms = gemara_policy_terms.policy_terms(manifest)
    in_scope: Dict[str, List[str]] = {"technologies": [f"PrismPath {target} enforcement point"
                                                       for target in manifest.targets]}
    hosts: List[str] = []
    if "egress_hosts" in release.files:
        loaded = kinds.load_canonical(release.files["egress_hosts"], "egress.hosts")
        hosts = [str(host) for host in loaded] if isinstance(loaded, list) else []
    in_scope["technologies"] += [f"egress host {host}" for host in hosts] + terms.technologies
    protected: List[str] = []
    if "zones" in release.files:
        protected += list(kinds.read_zones(release.files["zones"]).get("protected", []))
    cc_protected = manifest.get("cc_protected")
    if isinstance(cc_protected, (list, tuple)):
        protected += [str(name) for name in cc_protected]
    if protected:
        in_scope["sensitivity"] = [f"protected code {name}" for name in sorted(set(protected))]
    not_before = format_unix_seconds(release.not_before)
    expires = format_unix_seconds(release.expires)
    description = manifest.description or f"Release {manifest.id} of stream {manifest.stream}, sequence {manifest.seq}."
    window_notes = (
        "PrismPath evaluates and enforces each request in one decision, so both timelines are the release's "
        "validity window, from not_before to expires as the signed manifest gives them."
    )
    return {
        "title": f"{manifest.id} ({manifest.stream}, sequence {manifest.seq})",
        "metadata": {
            "id": policy_id,
            "type": POLICY_TYPE,
            "gemara-version": GEMARA_VERSION,
            "version": image_sha,
            "date": not_before,
            "description": (
                f"{description} Policy image SHA-256 {image_sha}, from the manifest signed by authority key "
                f"{release.key_id}, checked by the export as dist seal checks it.{terms.description_sentence}"
            ),
            "author": people["author"],
            "mapping-references": [{
                "id": "prismpath-manifest",
                "title": f"PrismPath policy manifest {path.name}",
                "version": release.manifest_sha256,
                "description": f"The signed manifest of stream {manifest.stream} at sequence {manifest.seq}",
            }, *terms.mapping_references],
        },
        "contacts": people["contacts"],
        "stakeholders": {
            "parties": people["parties"],
            "roles": people["roles"],
            "assignments": people["assignments"],
        },
        "scope": {"in": in_scope},
        "imports": {},
        "implementation-plan": {
            "evaluation-timeline": {"start": not_before, "end": expires, "notes": window_notes},
            "enforcement-timeline": {"start": not_before, "end": expires, "notes": window_notes},
        },
        "adherence": gemara_statements.adherence(_policy_methods(policy_doc), exporter_author()),
    }
