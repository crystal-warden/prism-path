# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_audit: the Gemara `#AuditLog` of one run that verified.

An AuditLog here is a claim to supply evidence for an audit, not an audit. It lists, for each rule that decided in a
run, the entries of the two logs and the sealed files a reviewer would read, each cited by the digest of the whole
file. PrismPath does not perform the audit and does not say a call was right. The criterion is the signed policy
image, one result is made for each rule that decided, and the people are the people file's, with the party who runs
the export in the `auditor` role. The summary says that retention is not stated and what the record cannot show about
completeness.

A run that did not verify gets no AuditLog. It is its own module because `gemara.py` may not grow."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from prismpath.exports import gemara, gemara_ask_witness
from prismpath.exports.gemara import DecisionRecord
from prismpath.kernel import canon2
from prismpath.ledgers import core_evidence, journal_reader, root_statement, run_store, witness

AUDIT_LOG_TYPE = "AuditLog"
NO_UNVERIFIED_AUDIT = ("no AuditLog is made from evidence that was not verified; name the pinned keys with --keys and "
                       "leave out --unverified")
AUDITOR_ROLE = "auditor"
RECEIPTS_FILE = "receipts.jsonl"
ROOTS_FILE = "receipts.roots.jsonl"
WITNESS_FILE = Path(witness.witness_path_for(ROOTS_FILE)).name
WITNESS_PIN = "witness.pub"                         # witness_service.PIN, the reader's pinned witness key

# The run's own files every result cites, each by the digest of the whole file, as (key, evidence id, reference id
# prefix, evidence type, title, description). A file the run does not hold, such as an outcomes file or a witness
# file, is not cited. The receipts and the root statement are what the signature covers. The manifest binds the keys,
# the images and the journal's hash to it. The journal's marks decide Enforced against Undetermined and Clear against
# Tolerated, the outcome lines decide Tolerated against Undetermined, and the witness file is what the witnessed
# sentence rests on.
RUN_FILES = (
    ("receipts", "ev-receipts", "prismpath-run-receipts", core_evidence.RECEIPT_FORMAT, RECEIPTS_FILE,
     "PrismPath sealed receipts", "The whole receipts.jsonl of the verified run, one receipt per line"),
    ("roots", "ev-root-statement", "prismpath-run-root", core_evidence.ROOT_FORMAT, ROOTS_FILE,
     "PrismPath signed root statement",
     "The whole receipts.roots.jsonl, the signed root statement over the receipts' Merkle tree"),
    ("manifest", "ev-run-manifest", "prismpath-run-manifest", core_evidence.RUN_FORMAT, "run.json",
     "PrismPath run manifest",
     "The whole run.json, which binds the keys, the policy images and the journal's hash to the signed root"),
    ("journal", "ev-journal", "prismpath-run-journal", journal_reader.JOURNAL_LINE_FORMAT, run_store.JOURNAL,
     "PrismPath run journal",
     "The whole journal.jsonl, whose marks beside each receipt the dispositions read"),
    ("outcomes", "ev-outcomes", "prismpath-run-outcomes", run_store.OUTCOME_FORMAT, run_store.OUTCOMES,
     "PrismPath outcome lines",
     "The whole outcomes.jsonl, chained and bound to the journal and not under the signed root"),
    ("witness", "ev-witness", "prismpath-run-witness", witness.FORMAT, WITNESS_FILE,
     "PrismPath witness cosignatures",
     "The whole receipts.roots.witness.jsonl, the witness's cosignatures, which are not under the signed root"),
)

_DISPOSITION_PHRASES = {
    "Enforced": "answered with a refusal, or held, by the point that decided it",
    "Clear": "allowed, with every cited assessment passed",
    "Tolerated": "tolerated, which the EnforcementLog explains for each action, such as an escalation that ran with "
                 "an approval inferred from its outcome line",
    "Undetermined": "not settled, such as an escalation with no recorded outcome",
}
COMPLETENESS_WITNESSED = (
    "The record holds only what reached a receipt. A witness the reader pinned cosigned this run's root statement "
    "under the run's name, so a cut after the witness saw a root shows in this record, except a return of the whole "
    "run to an earlier seal the witness also cosigned, which shows only by asking the witness for the last root it "
    "cosigned (prismpath agent verify --ask-witness).")
COMPLETENESS_UNWITNESSED = (
    "The record holds only what reached a receipt. No witness the reader pinned cosigned this run's root statement, "
    "so a cut together with its seal files is not detectable from this record.")
HOOK_DENY_LIMIT = (
    "A refusal on a receipt of the agent's hook means the hook answered deny and Claude Code is trusted to obey that "
    "answer, a stated limit no test closes. Under prismpath agent run the sandbox also holds what it confines, and "
    "the EnforcementLog names the sandbox profile of each call whose journal line records one.")
RETENTION_NOT_STATED = ("Retention is not stated, because no Policy carries a retention obligation yet, so no "
                        "evidence item names one.")
CLAIM_NOT_AUDIT = ("This AuditLog supplies evidence for an audit and does not perform one: it says which entries and "
                   "sealed files to read, and nothing in it says a call was right.")


CITED_NOT_WRITTEN = (
    "the AuditLog cites the EnforcementLog and the EvaluationLog by the digest of the files --out writes, and no file "
    "was written, so name --out to get the files the digests cover")


def audit_files(bundle: Mapping[str, Any], audit: Mapping[str, Any], *, written: bool) -> List[Tuple[str, Any]]:
    """The files `dist export --kind audit` emits. Written with `--out` they are the AuditLog and the two logs it cites
    by digest, so every digest it names covers a file the same command wrote. To standard output it is the AuditLog
    alone, and the command says on standard error that the cited logs were not written (`CITED_NOT_WRITTEN`)."""
    if not written:
        return [("audit-log.json", audit)]
    return [("enforcement-log.json", bundle["enforcement_log"]), ("evaluation-log.json", bundle["evaluation_log"]),
            ("audit-log.json", audit)]


def document_bytes(doc: Mapping[str, Any]) -> bytes:
    """The bytes the export writes for one Gemara document: indented JSON with sorted keys and a closing newline. An
    AuditLog cites a log by the digest of these bytes."""
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _slug(raw: str) -> str:
    """A reference or result id fragment: the characters the schema's identifiers allow."""
    return "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in str(raw)).strip("-") or "unnamed"


def check_run(run_dir: Union[str, Path], keys: Union[str, Path]) -> Dict[str, Any]:
    """What `gemara.verify_run` returns for the run. Its `witness` is the run's standing as `agent verify` reads it
    (`witness_reader`), `witnessed` or `not pinned`, since a run the witness does not let verify raises. `key_ids` adds
    the ids of the keys the run verified under, which `run.json` names and the check held equal to the pinned keys,
    and of the pinned witness key when the run is witnessed."""
    checked = dict(gemara.verify_run(run_dir, keys))
    manifest = canon2.loads((Path(run_dir) / "run.json").read_bytes().rstrip(b"\n"))
    checked["key_ids"] = {"instance": manifest["instance_key_id"], "authority": manifest["authority_key_id"]}
    if checked.get("witness") == witness.WITNESSED:
        checked["key_ids"]["witness"] = root_statement.key_id_of((Path(keys) / WITNESS_PIN).read_bytes())
    return checked


def keys_sentence(key_ids: Mapping[str, str]) -> str:
    """The summary's sentence naming the keys, so an assessor compares them with keys held apart. A run directory
    carries its own public keys, so a check that pinned the copies inside the run proves nothing."""
    witness_part = f", and the witness key {key_ids['witness']}" if "witness" in key_ids else ""
    return (f"The run verified under the instance key {key_ids.get('instance')} and the authority key or trust anchor "
            f"{key_ids.get('authority')}{witness_part}, each named by the SHA-256 of its public bytes. A reader "
            "compares these with keys it holds apart, since a run carries its own public keys and a check that pinned "
            "those proves nothing.")


def _audit_people(people: Mapping[str, Any]) -> Dict[str, Any]:
    """The owner and stakeholders of an AuditLog from the people file: the party who runs the export is the one the
    file assigns the `auditor` role, and the RACI is the file's own."""
    assigned = [item for item in people["assignments"] if item["role-id"] == AUDITOR_ROLE]
    if not assigned:
        raise gemara.PeopleFileError(
            f"the people file names no {AUDITOR_ROLE!r} role assigned to a party; an AuditLog names who audited, which "
            f"PrismPath does not know, so the owner declares a role with id {AUDITOR_ROLE} and assigns it to the "
            "person who runs the export")
    auditors = {party for item in assigned for party in item["party-ids"]}
    if gemara.AUTHOR_ID in auditors or people["author"]["id"] == gemara.AUTHOR_ID:
        raise gemara.PeopleFileError(
            f"PrismPath is never its own auditor: the author and the {AUDITOR_ROLE} named in the people file are "
            "people the owner names, not PrismPath")
    contacts = people["contacts"]
    owner: Dict[str, Any] = {"responsible": [AUDITOR_ROLE], "accountable": list(contacts["accountable"])}
    for key in ("consulted", "informed"):
        if key in contacts:
            owner[key] = list(contacts[key])
    return {"owner": owner, "stakeholders": {"parties": people["parties"], "roles": people["roles"],
                                             "assignments": people["assignments"]}}


def further_actions_sentence(further: int) -> str:
    """What the summary says of the actions in the cited EnforcementLog that are not the run's: a floor log exported in
    the same command adds its floor decisions and operator answers, the acts of a person an audit most wants, and no
    result of this AuditLog covers them."""
    if further <= 0:
        return ""
    return (f" The cited EnforcementLog also holds {further} action(s) of the floor log exported in the same command, "
            "such as floor overrides and operator answers, and no result here covers them.")


def _summary(records: Sequence[DecisionRecord], groups: Mapping[str, List[int]], dispositions: Sequence[str],
             image_sha: str, checked: Mapping[str, Any], further: int) -> str:
    counts = {name: sum(1 for one in dispositions if one == name) for name in _DISPOSITION_PHRASES}
    witnessed = checked.get("witness") == witness.WITNESSED
    return (
        f"{len(records)} call(s) were decided under the signed policy image {image_sha} and recorded as receipts. The "
        f"run verified under the pinned keys: its root statement is signed, and {checked.get('replayed')} receipt(s) "
        f"were decided again through the reference kernel with {checked.get('disagree')} differing. {len(groups)} "
        f"rule(s) decided: {counts['Enforced']} call(s) were refused or held, {counts['Clear']} were allowed, "
        f"{counts['Tolerated']} were tolerated and {counts['Undetermined']} were not settled."
        + further_actions_sentence(further)
        + " A rule whose every call was answered with a refusal or held is a Strength, a tolerated call or an allowed "
        "one is an Observation, and a call with no recorded outcome is a Finding. "
        + " ".join(filter(None, (HOOK_DENY_LIMIT, keys_sentence(checked.get("key_ids", {})), CLAIM_NOT_AUDIT,
                                 RETENTION_NOT_STATED, COMPLETENESS_WITNESSED if witnessed else COMPLETENESS_UNWITNESSED,
                                 gemara_ask_witness.sentence(checked.get("asked")))))
    )


def generator_sentence(software: Mapping[str, Any]) -> str:
    """Which software made the AuditLog, read from the author the exported logs name, and that it typed each result by
    a fixed rule and not by anyone's judgement."""
    version = f" {software['version']}" if software.get("version") else ""
    return (f"{software.get('name')}{version} generated this document and typed each result by a fixed rule from the "
            "dispositions of the EnforcementLog, not by the author's judgement.")


def _result_type(dispositions_here: Sequence[str]) -> str:
    if "Undetermined" in dispositions_here:
        return "Finding"
    return "Observation" if set(dispositions_here) & {"Clear", "Tolerated"} else "Strength"


def _evidence_item(ident: str, kind: str, reference_id: str, description: str, coordinate: str, digest: str,
                   size: int, collected_at: str, entry: Optional[str] = None) -> Dict[str, Any]:
    source: Dict[str, Any] = {
        "reference-id": reference_id, "coordinate": coordinate, "digest": digest, "size": size,
        "media-type": "application/json" if coordinate.endswith(".json") else "application/x-ndjson"}
    if entry is not None:
        source["entry-id"] = entry
    return {"id": ident, "type": kind, "collected-at": collected_at, "description": description, "source": source}


def _result_for(entry: str, indexes: Sequence[int], dispositions: Sequence[str], policy_ref_id: str,
                items: Mapping[str, Mapping[str, Any]], collected_at: str) -> Dict[str, Any]:
    """One result for the rule `entry`: typed by its calls' dispositions and citing both logs' entries and the sealed
    files, each by the digest of the whole file."""
    said = []
    for name, phrase in _DISPOSITION_PHRASES.items():
        here = [index for index in indexes if dispositions[index] == name]
        if here:
            said.append(f"receipt {', '.join(str(index) for index in here)}: {phrase}")
    slug = _slug(entry)
    evaluation, enforcement = items["evaluation"], items["enforcement"]
    return {
        "id": f"result-{slug}",
        "title": f"{entry} decided {len(indexes)} call(s)",
        "type": _result_type([dispositions[index] for index in indexes]),
        "description": f"{entry} of the signed policy image decided {len(indexes)} call(s) in this run. "
                       + "; ".join(said) + ".",
        "criteria-reference": {
            "reference-id": policy_ref_id,
            "entries": [{"reference-id": entry, "remarks": f"Method {entry} of the signed policy image"}],
        },
        "evidence": [
            _evidence_item(
                f"ev-evaluation-log-{slug}", gemara.EVALUATION_LOG_TYPE, evaluation["reference"],
                f"The whole EvaluationLog; entry {entry} selects the control {entry} and its assessments",
                "evaluation-log.json", evaluation["digest"], evaluation["size"], collected_at, entry),
            _evidence_item(
                f"ev-enforcement-log-{slug}", gemara.ENFORCEMENT_LOG_TYPE, enforcement["reference"],
                f"The whole EnforcementLog; entry {entry} selects the actions whose method is {entry}",
                "enforcement-log.json", enforcement["digest"], enforcement["size"], collected_at, entry),
        ] + [_evidence_item(ident, kind, items[key]["reference"], description, filename, items[key]["digest"],
                            items[key]["size"], collected_at)
             for key, ident, _prefix, kind, filename, _title, description in RUN_FILES if key in items],
    }


def _cited_files(directory: Path, evaluation: Mapping[str, Any], enforcement: Mapping[str, Any],
                 target_id: str) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """(what each result cites by key, the mapping references that name the cited files). The two logs are cited by the
    digest of the bytes the export writes, and the run's own files (`RUN_FILES`) by the digest of the files on disk."""
    safe = _slug(target_id)
    evaluation_raw, enforcement_raw = document_bytes(evaluation), document_bytes(enforcement)
    items = {
        "evaluation": {"reference": evaluation["metadata"]["id"], "digest": _digest(evaluation_raw),
                       "size": len(evaluation_raw)},
        "enforcement": {"reference": enforcement["metadata"]["id"], "digest": _digest(enforcement_raw),
                        "size": len(enforcement_raw)},
    }
    run_references = {}
    for key, _ident, prefix, kind, filename, title, description in RUN_FILES:
        if not (directory / filename).is_file():
            continue
        raw = (directory / filename).read_bytes()
        items[key] = {"reference": f"{prefix}-{safe}", "digest": _digest(raw), "size": len(raw)}
        run_references[items[key]["reference"]] = {
            "id": items[key]["reference"], "title": f"{title} ({target_id})", "version": kind,
            "description": f"{description}, as the verified run holds it"}
    references = {
        evaluation["metadata"]["id"]: {
            "id": evaluation["metadata"]["id"], "title": f"PrismPath Gemara EvaluationLog ({target_id})",
            "version": evaluation["metadata"].get("date", gemara.GEMARA_VERSION)},
        enforcement["metadata"]["id"]: {
            "id": enforcement["metadata"]["id"], "title": f"PrismPath Gemara EnforcementLog ({target_id})",
            "version": enforcement["metadata"].get("date", gemara.GEMARA_VERSION)},
        **run_references,
    }
    return items, references


def _policy_reference(enforcement: Mapping[str, Any], reference_id: str) -> Dict[str, Any]:
    for reference in enforcement["metadata"]["mapping-references"]:
        if reference["id"] == reference_id:
            return dict(reference)
    raise gemara.GemaraExportError(f"the EnforcementLog declares no reference {reference_id}")


def export_audit(
    run_dir: Union[str, Path],
    records: Sequence[DecisionRecord],
    bundle: Mapping[str, Any],
    checked: Mapping[str, Any],
    people: Mapping[str, Any],
) -> Dict[str, Any]:
    """The Gemara `#AuditLog` of one run that verified.

    `records` are the run's own records (`gemara.load_run_records`), each verified; `bundle` is the export of those
    records (`gemara.export_records`, with a floor log's records after them when the export holds them); `checked` is
    what `check_run` returned; `people` is the checked people file (`gemara.read_people`). A record that was not
    verified, or a run whose root statement is not signed, raises `UnverifiedEvidenceError` and nothing is made."""
    directory = Path(run_dir)
    if not records or not all(rec.verified and rec.image_attested for rec in records) \
            or checked.get("root_statement") != "signed":
        raise gemara.UnverifiedEvidenceError(NO_UNVERIFIED_AUDIT)
    parties = _audit_people(people)
    evaluation, enforcement = bundle["evaluation_log"], bundle["enforcement_log"]
    actions = enforcement["actions"][:len(records)]
    images = {rec.image_sha256 for rec in records}
    if len(images) != 1 or None in images:
        raise gemara.GemaraExportError("a run is decided under one policy image, and this one names " +
                                       (f"{len(images)}" if None not in images else "none"))
    image_sha = next(iter(images))
    policy_ref_id = actions[0]["method"]["reference-id"]
    target = dict(evaluation["target"])
    when = records[0].timestamp
    if when is None:
        raise gemara.MissingTimestampError("a verified run is sealed, and this one carries no seal time")

    groups: Dict[str, List[int]] = {}
    for index, action in enumerate(actions):
        groups.setdefault(action["method"]["entry-id"], []).append(index)
    dispositions = [action["disposition"] for action in actions]
    items, cited = _cited_files(directory, evaluation, enforcement, target["id"])
    references = {policy_ref_id: _policy_reference(enforcement, policy_ref_id), **cited}
    results = [_result_for(entry, indexes, dispositions, policy_ref_id, items, when)
               for entry, indexes in groups.items()]

    witnessed = checked.get("witness") == witness.WITNESSED
    metadata: Dict[str, Any] = {
        "id": f"prismpath-audit-{_slug(target['id'])}",
        "type": AUDIT_LOG_TYPE,
        "gemara-version": gemara.GEMARA_VERSION,
        "date": when,
        "description": (
            f"Gemara AuditLog of the verified PrismPath run {target['id']} ({len(records)} receipt(s)), derived read "
            "only from the run and the logs exported from it. The author, owner and stakeholders are the people "
            "file's, which is not signed and was not checked against the release the run was decided under. "
            "The date is the run's seal time. "
            + generator_sentence(enforcement["metadata"]["author"]) + " "
            + ("A witness the reader pinned cosigned the run's root statement." if witnessed
               else "No witness the reader pinned cosigned the run's root statement.")),
        "author": dict(people["author"]),
        "mapping-references": [references[key] for key in sorted(references)],
    }
    return {
        "metadata": metadata,
        "target": target,
        "owner": parties["owner"],
        "stakeholders": parties["stakeholders"],
        "summary": _summary(records, groups, dispositions, image_sha, checked,
                            len(enforcement["actions"]) - len(records)),
        "criteria": [{"reference-id": policy_ref_id,
                      "remarks": f"The signed policy image {image_sha}, whose authority signature the export checked "
                                 "under the pinned key. A Policy document with this id exists only where a signed "
                                 "manifest of this image was exported with --kind policy"}],
        "results": results,
    }


def export_run(
    run_dir: Union[str, Path],
    *,
    keys: Union[str, Path],
    people_path: Union[str, Path],
    floor_log: Optional[Union[str, Path]] = None,
    crosswalk_path: Optional[Union[str, Path]] = None,
    fallback_timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """`gemara.export_run` of a run that verified, with the run's `audit_log` added. The people file is the release's.
    Evidence that does not verify exports nothing, and there is no unverified form of this export."""
    checked = check_run(run_dir, keys)
    _target, run_records = gemara.load_run_records(run_dir, keys=keys, fallback_timestamp=fallback_timestamp)
    records = list(run_records)
    if floor_log is not None:
        records.extend(gemara.load_floor_log(floor_log, keys=keys, fallback_timestamp=fallback_timestamp,
                                             start_index=len(records)))
    bundle = gemara.export_records(records, target_id=_target, crosswalk_path=crosswalk_path,
                                   fallback_timestamp=fallback_timestamp)
    bundle["audit_log"] = export_audit(run_dir, run_records, bundle, checked, gemara.read_people(people_path))
    return bundle


def audit_or_reason(
    run: Optional[str],
    manifest: Optional[str],
    keys: Optional[str],
    unverified: bool,
    run_records: Sequence[DecisionRecord],
    bundle: Optional[Mapping[str, Any]],
    asked: Optional[Mapping[str, Any]] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """(the AuditLog, None), or (None, why it was not made), for `dist export`. The people are read from the file
    beside the manifest, the same file the Policy reads. `asked` is the witness's answer when the export asked it
    (`gemara_ask_witness`), which the summary then says."""
    if unverified:
        return None, NO_UNVERIFIED_AUDIT
    if not run or bundle is None:
        return None, "an AuditLog is of one run, and no --run was named"
    if not manifest or keys is None:
        return None, ("no --manifest was named, so there is no people file to read" if not manifest
                      else "no --keys were named, so the run cannot be verified")
    try:
        people = gemara.read_people(gemara.people_path_for(manifest))
        return export_audit(run, run_records, bundle, {**check_run(run, keys), "asked": asked}, people), None
    except gemara.GemaraExportError as error:
        return None, str(error)
