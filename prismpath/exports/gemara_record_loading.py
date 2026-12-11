# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_record_loading: reading the decision receipts of a run, a floor log or a loose file into records.

A run or a floor log is verified first (`gemara_verification`) unless an unverified export was asked for, and then every
record says it was not verified.
"""
from __future__ import annotations

from pathlib import Path
from dataclasses import replace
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
    decode_reading_bytes, read_lines, read_outcomes, read_root_time_us)
from prismpath.exports.gemara_verification import not_verified_hint, verify_floor_log, verify_run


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
    check, and then every record is marked unverified."""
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

    root_time_us = read_root_time_us(directory)
    if root_time_us is not None:
        run_ts: Optional[str] = format_unix_microseconds(root_time_us)
        run_ts_src: Optional[str] = "run.root.time_us"
    elif fallback_timestamp is not None:
        run_ts = validate_rfc3339(fallback_timestamp)
        run_ts_src = "caller.timestamp"
    else:
        run_ts, run_ts_src = None, None

    journal_path = directory / "journal.jsonl"
    if journal_path.is_file():
        policy_doc = None
        image_path = directory / "image.bin"
        if image_path.is_file():
            try:
                with open(image_path, "rb") as handle:
                    loaded = canon2.loads(handle.read().rstrip(b"\n"))
                if isinstance(loaded, dict):
                    policy_doc = loaded
            except Exception:
                policy_doc = None
        outcomes, reported = read_outcomes(directory), gemara_refused_reported.by_tool_use_id(directory)
        records: List[DecisionRecord] = []
        try:
            parsed = journal_reader.parse_lines(read_lines(journal_path))
        except journal_reader.JournalLineUnreadable as exc:
            raise GemaraExportError(f"journal.jsonl {exc}") from None
        for idx, (entry, receipt, reading_raw) in enumerate(parsed):
            reading = decode_reading_bytes(reading_raw) if reading_raw is not None else {}
            line_idx = entry.get("i", idx)
            records.append(normalize_core_receipt(
                len(records),
                receipt,
                reading=reading,
                policy_doc=policy_doc,
                source_coordinate=f"journal.jsonl#{line_idx}",
                owner_outcome=outcomes.get(line_idx) or gemara_refused_reported.for_entry(entry, receipt, reported),
                extras=entry,
                timestamp=run_ts,
                timestamp_source=run_ts_src,
                verified=verified,
                image_attested=verified,
                marks_covered=covered,
            ))
        target_id = records[0].case_id if records else directory.name
        return target_id, records

    receipts_path = directory / "receipts.jsonl"
    cases_path = directory / "cases.jsonl"
    if receipts_path.is_file() and cases_path.is_file():
        cases_by_id: Dict[str, Dict[str, Any]] = {}
        for line in read_lines(cases_path):
            row = canon2.loads(line)
            if isinstance(row, dict) and "case" in row:
                image_bytes = bytes.fromhex(row["image"])
                try:
                    pdoc = canon2.loads(image_bytes.rstrip(b"\n"))
                except Exception:
                    pdoc = None
                cases_by_id[row["case"]] = {
                    "policy_doc": pdoc if isinstance(pdoc, dict) else None,
                    "readings": [decode_reading_bytes(bytes.fromhex(raw)) for raw in row.get("readings", [])],
                    "basis": row.get("basis", "release"),
                    "answer": row.get("answer"),
                }
        records = []
        for idx, line in enumerate(read_lines(receipts_path)):
            receipt = canon2.loads(line)
            if not isinstance(receipt, dict):
                raise GemaraExportError(f"receipts.jsonl line {idx} is not an object")
            case_info = cases_by_id.get(receipt.get("case", ""), {})
            r_idx = receipt.get("reading", 0)
            readings_list = case_info.get("readings") or []
            reading = readings_list[r_idx] if isinstance(r_idx, int) and 0 <= r_idx < len(readings_list) else {}
            records.append(normalize_core_receipt(
                len(records),
                receipt,
                reading=reading,
                policy_doc=case_info.get("policy_doc"),
                source_coordinate=f"receipts.jsonl#{idx}",
                basis=str(case_info.get("basis", "release")),
                operator_answer_id=case_info.get("answer"),
                timestamp=run_ts,
                timestamp_source=run_ts_src,
                verified=verified,
                image_attested=verified,
            ))
        target_id = records[0].case_id if records else directory.name
        return target_id, records

    raise GemaraExportError(
        f"{directory} has neither journal.jsonl nor cases.jsonl with receipts.jsonl"
    )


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
            reading_raw = doc.get("reading")
            reading = (
                decode_reading_bytes(bytes.fromhex(reading_raw))
                if isinstance(reading_raw, str)
                else (dict(reading_raw) if isinstance(reading_raw, Mapping) else {})
            )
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
        reading_raw = item.get("reading")
        if isinstance(reading_raw, str):
            reading = decode_reading_bytes(bytes.fromhex(reading_raw))
        elif isinstance(reading_raw, Mapping):
            reading = dict(reading_raw)
        else:
            reading = {}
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
