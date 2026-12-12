# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_record_loading: reading the decision receipts of a run, a floor log or a loose file.

A run or a floor log is verified first (`gemara_verification`) unless an unverified export was asked for, and then every
record says it was not verified.
"""
from __future__ import annotations

from pathlib import Path
from dataclasses import dataclass, replace
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from prismpath.distribution import floor
from prismpath.kernel import canon2
from prismpath.ledgers import core_evidence, journal_reader
from prismpath.exports import gemara_refused_reported
from prismpath.exports.gemara_errors import GemaraExportError, UnverifiedEvidenceError
from prismpath.exports.gemara_decision_records import DecisionRecord, normalize_core_receipt, normalize_dist_receipt
from prismpath.exports.gemara_document_basics import (
    format_unix_microseconds, format_unix_seconds, validate_rfc3339)
from prismpath.exports.gemara_evidence_reading import (
    decode_policy_image, decode_reading_bytes, decode_reading_hex, note_unreadable, read_lines, read_outcomes,
    read_policy_image, read_root_time_us, reading_problem_of)
from prismpath.exports.gemara_verification import not_verified_hint, verify_floor_log, verify_run


@dataclass(frozen=True)
class _RunContext:
    """What every record of one run shares: whether the export verified it, the clock the run gives its records, and
    what the export could not read of the run's own files."""
    verified: bool
    journal_covered: Optional[bool]
    timestamp: Optional[str]
    timestamp_source: Optional[str]
    unreadable_evidence: Tuple[str, ...]


def _run_timestamp(directory: Path, fallback_timestamp: Optional[str], verified: bool,
                   problems: List[str]) -> Tuple[Optional[str], Optional[str]]:
    """The time the run's last root statement gives its records, else the caller's, else none."""
    root_time_us, problem = read_root_time_us(directory)
    note_unreadable(problem, verified=verified, problems=problems)
    if root_time_us is not None:
        return format_unix_microseconds(root_time_us), "run.root.time_us"
    if fallback_timestamp is not None:
        return validate_rfc3339(fallback_timestamp), "caller.timestamp"
    return None, None


def _records_from_journal(directory: Path, context: _RunContext) -> List[DecisionRecord]:
    problems: List[str] = list(context.unreadable_evidence)
    policy_doc, image_problem = read_policy_image(directory / "image.bin")
    note_unreadable(image_problem, verified=context.verified, problems=problems)
    outcomes, reported = read_outcomes(directory), gemara_refused_reported.by_tool_use_id(directory)
    try:
        parsed = journal_reader.parse_lines(read_lines(directory / "journal.jsonl"))
    except journal_reader.JournalLineUnreadable as exc:
        raise GemaraExportError(f"journal.jsonl {exc}") from None
    records: List[DecisionRecord] = []
    for idx, (entry, receipt, reading_raw) in enumerate(parsed):
        reading, reading_problem = decode_reading_bytes(reading_raw)
        own_problems = list(problems)
        note_unreadable(reading_problem_of(receipt, reading_problem), verified=context.verified, problems=own_problems)
        line_idx = entry.get("i", idx)
        records.append(normalize_core_receipt(
            len(records),
            receipt,
            reading=reading,
            policy_doc=policy_doc,
            source_coordinate=f"journal.jsonl#{line_idx}",
            owner_outcome=outcomes.get(line_idx) or gemara_refused_reported.for_entry(entry, receipt, reported),
            extras=entry,
            timestamp=context.timestamp,
            timestamp_source=context.timestamp_source,
            verified=context.verified,
            image_attested=context.verified,
            marks_covered=context.journal_covered,
            unreadable_evidence=own_problems,
        ))
    return records


def _read_cases(path: Path, context: _RunContext) -> Dict[str, Dict[str, Any]]:
    """The cases of a sealed run by id: each one's policy image, its readings and what could not be read of them."""
    cases_by_id: Dict[str, Dict[str, Any]] = {}
    for line in read_lines(path):
        row = canon2.loads(line)
        if not (isinstance(row, dict) and "case" in row):
            continue
        problems: List[str] = list(context.unreadable_evidence)
        policy_doc, image_problem = decode_policy_image(bytes.fromhex(row["image"]), f"the image of case {row['case']}")
        note_unreadable(image_problem, verified=context.verified, problems=problems)
        cases_by_id[row["case"]] = {
            "policy_doc": policy_doc,
            "readings": [decode_reading_hex(raw, f"case {row['case']}") for raw in row.get("readings", [])],
            "basis": row.get("basis", "release"),
            "answer": row.get("answer"),
            "problems": problems,
        }
    return cases_by_id


def _reading_of_receipt(
        case_info: Mapping[str, Any], receipt: Mapping[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
    """The reading the receipt names in its case, with why there is none when there is none."""
    if not case_info:
        return {}, f"the receipt names case {receipt.get('case')!r}, which cases.jsonl does not hold"
    index = receipt.get("reading", 0)
    readings = case_info["readings"]
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(readings):
        return readings[index]
    return {}, f"the receipt names reading {index!r}, which its case does not hold"


def _records_from_sealed_files(directory: Path, context: _RunContext) -> List[DecisionRecord]:
    cases_by_id = _read_cases(directory / "cases.jsonl", context)
    records: List[DecisionRecord] = []
    for idx, line in enumerate(read_lines(directory / "receipts.jsonl")):
        receipt = canon2.loads(line)
        if not isinstance(receipt, dict):
            raise GemaraExportError(f"receipts.jsonl line {idx} is not an object")
        case_info = cases_by_id.get(receipt.get("case", ""), {})
        reading, reading_problem = _reading_of_receipt(case_info, receipt)
        own_problems = list(case_info.get("problems", context.unreadable_evidence))
        note_unreadable(reading_problem_of(receipt, reading_problem), verified=context.verified, problems=own_problems)
        records.append(normalize_core_receipt(
            len(records),
            receipt,
            reading=reading,
            policy_doc=case_info.get("policy_doc"),
            source_coordinate=f"receipts.jsonl#{idx}",
            basis=str(case_info.get("basis", "release")),
            operator_answer_id=case_info.get("answer"),
            timestamp=context.timestamp,
            timestamp_source=context.timestamp_source,
            verified=context.verified,
            image_attested=context.verified,
            unreadable_evidence=own_problems,
        ))
    return records


def load_run_records(
    run_dir: Union[str, Path],
    *,
    keys: Optional[Union[str, Path]] = None,
    unverified: bool = False,
    fallback_timestamp: Optional[str] = None,
) -> Tuple[str, List[DecisionRecord]]:
    """Read every decision receipt from a PrismPath run directory without touching disk.

    The run is verified first (`verify_run`) under the keys pinned in `keys`, and a run that does not verify, or a
    call that names no keys, raises `UnverifiedEvidenceError` and exports nothing. Only `unverified=True` skips the
    check, and then every record is marked unverified. Evidence the run's files hold and the export cannot read
    refuses a verified export, and on an unverified one is kept on the records it touches
    (`gemara_evidence_reading`)."""
    directory = Path(run_dir)
    if not directory.is_dir():
        raise GemaraExportError(f"run directory does not exist: {directory}")
    verified, covered = False, None
    if not unverified:
        if keys is None:
            raise UnverifiedEvidenceError(not_verified_hint(f"{directory} cannot be verified without pinned keys"))
        try:
            covered = verify_run(directory, keys)["journal_covered"]
        except UnverifiedEvidenceError as error:
            raise UnverifiedEvidenceError(not_verified_hint(str(error))) from None
        verified = True
    problems: List[str] = []
    timestamp, timestamp_source = _run_timestamp(directory, fallback_timestamp, verified, problems)
    context = _RunContext(verified, covered, timestamp, timestamp_source, tuple(problems))
    if (directory / "journal.jsonl").is_file():
        records = _records_from_journal(directory, context)
    elif (directory / "receipts.jsonl").is_file() and (directory / "cases.jsonl").is_file():
        records = _records_from_sealed_files(directory, context)
    else:
        raise GemaraExportError(f"{directory} has neither journal.jsonl nor cases.jsonl with receipts.jsonl")
    return (records[0].case_id if records else directory.name), records


def _reading_of_document(document: Mapping[str, Any], where: str, verified: bool) -> Tuple[Dict[str, Any], List[str]]:
    """The reading a receipt document carries, as hex or as an object, and what could not be read of it."""
    reading_raw = document.get("reading")
    problems: List[str] = []
    if isinstance(reading_raw, str):
        reading, problem = decode_reading_hex(reading_raw, where)
        note_unreadable(reading_problem_of(document["receipt"], problem), verified=verified, problems=problems)
        return reading, problems
    return (dict(reading_raw) if isinstance(reading_raw, Mapping) else {}), problems


def load_receipt_jsonl(
    path: Union[str, Path],
    *,
    policy_doc: Optional[Mapping[str, Any]] = None,
    fallback_timestamp: Optional[str] = None,
    start_index: int = 0,
    verified: bool = False,
) -> List[DecisionRecord]:
    """Read `prismpath.dist-receipt/1`, `prismpath.core-receipt/1`, or journal lines from JSONL.

    This reads and checks nothing beyond the shape, so its records are unverified unless the caller verified the file
    and says so with `verified` (`load_floor_log` does)."""
    file_path = Path(path)
    if not file_path.is_file():
        raise GemaraExportError(f"receipt file does not exist: {file_path}")
    records: List[DecisionRecord] = []
    name = file_path.name
    for idx, line in enumerate(read_lines(file_path)):
        try:
            doc = journal_reader.parse_document(line)
        except journal_reader.JournalLineUnreadable as exc:
            raise GemaraExportError(f"{file_path} line {idx} {exc}") from None
        coord = f"{name}#{idx}"
        if "receipt" in doc and isinstance(doc["receipt"], dict):
            reading, problems = _reading_of_document(doc, f"{file_path} line {idx}", verified)
            ts = validate_rfc3339(fallback_timestamp) if fallback_timestamp else None
            ts_src = "caller.timestamp" if ts else None
            records.append(normalize_core_receipt(
                start_index + len(records),
                doc["receipt"],
                reading=reading,
                policy_doc=policy_doc,
                source_coordinate=coord,
                owner_outcome=doc.get("outcome") if isinstance(doc.get("outcome"), Mapping) else None,
                extras=doc,
                timestamp=ts,
                timestamp_source=ts_src,
                verified=verified,
                unreadable_evidence=problems,
            ))
        elif doc.get("format") == core_evidence.RECEIPT_FORMAT:
            ts = validate_rfc3339(fallback_timestamp) if fallback_timestamp else None
            ts_src = "caller.timestamp" if ts else None
            records.append(normalize_core_receipt(
                start_index + len(records),
                doc,
                reading={},
                policy_doc=policy_doc,
                source_coordinate=coord,
                timestamp=ts,
                timestamp_source=ts_src,
                verified=verified,
            ))
        elif doc.get("format") == floor.RECEIPT_FORMAT or "basis" in doc or "outcome" in doc:
            records.append(normalize_dist_receipt(
                start_index + len(records),
                doc,
                source_coordinate=coord,
                fallback_timestamp=fallback_timestamp,
                verified=verified,
            ))
        else:
            raise GemaraExportError(f"{file_path} line {idx} is not a recognized PrismPath receipt")
    return records


def load_floor_log(
    path: Union[str, Path],
    *,
    keys: Optional[Union[str, Path]] = None,
    unverified: bool = False,
    fallback_timestamp: Optional[str] = None,
    start_index: int = 0,
) -> List[DecisionRecord]:
    """Read a floor receipt log after verifying it (`verify_floor_log`) under the instance key pinned in `keys`. A log
    that does not verify, or a call with no keys, raises `UnverifiedEvidenceError` unless `unverified=True`, which
    marks every record unverified. An operator record says whether the export checked its kept answer again."""
    reverified: List[bool] = []
    if not unverified:
        if keys is None:
            raise UnverifiedEvidenceError(not_verified_hint(f"{path} cannot be verified without pinned keys"))
        try:
            reverified = verify_floor_log(path, keys)["reverified"]
        except UnverifiedEvidenceError as error:
            raise UnverifiedEvidenceError(not_verified_hint(str(error))) from None
    records = load_receipt_jsonl(path, fallback_timestamp=fallback_timestamp, start_index=start_index,
                                 verified=not unverified)
    if reverified:                                # one per line, as each line is one record
        records = [replace(rec, answer_reverified=checked) for rec, checked in zip(records, reverified)]
    return records


def record_from_dict(
    item: Mapping[str, Any],
    *,
    index: int = 0,
    policy_doc: Optional[Mapping[str, Any]] = None,
    fallback_timestamp: Optional[str] = None,
) -> DecisionRecord:
    """Normalize a single in-memory receipt or journal dict to a `DecisionRecord`."""
    if isinstance(item, DecisionRecord):
        return item
    if "receipt" in item and isinstance(item["receipt"], Mapping):
        try:
            journal_reader.check_family(item)
        except journal_reader.JournalLineUnreadable as exc:
            raise GemaraExportError(f"the receipt document {exc}") from None
        reading, problems = _reading_of_document(item, f"receipt {index}", False)
        ts: Optional[str] = None
        ts_src: Optional[str] = None
        if isinstance(item.get("time"), int) and not isinstance(item["time"], bool):
            ts, ts_src = format_unix_seconds(item["time"]), "receipt.time"
        elif isinstance(item.get("time_us"), int) and not isinstance(item["time_us"], bool):
            ts, ts_src = format_unix_microseconds(item["time_us"]), "receipt.time_us"
        elif fallback_timestamp is not None:
            ts, ts_src = validate_rfc3339(fallback_timestamp), "caller.timestamp"
        return normalize_core_receipt(
            index,
            item["receipt"],
            reading=reading,
            policy_doc=policy_doc,
            source_coordinate=f"receipt#{index}",
            basis=str(item.get("basis", "release")),
            operator_answer_id=item.get("answer") if isinstance(item.get("answer"), str) else None,
            owner_outcome=dict(item["owner_outcome"]) if isinstance(item.get("owner_outcome"), Mapping) else None,
            extras=item,
            timestamp=ts,
            timestamp_source=ts_src,
            unreadable_evidence=problems,
        )
    if item.get("format") == core_evidence.RECEIPT_FORMAT:
        ts = validate_rfc3339(fallback_timestamp) if fallback_timestamp else None
        ts_src = "caller.timestamp" if ts else None
        return normalize_core_receipt(
            index,
            item,
            reading=dict(item.get("reading_fields") or {}) if isinstance(item.get("reading_fields"), Mapping) else {},
            policy_doc=policy_doc,
            source_coordinate=f"receipt#{index}",
            timestamp=ts,
            timestamp_source=ts_src,
        )
    return normalize_dist_receipt(
        index,
        item,
        source_coordinate=f"receipt#{index}",
        reading=item.get("reading") if isinstance(item.get("reading"), Mapping) else None,
        fallback_timestamp=fallback_timestamp,
    )
