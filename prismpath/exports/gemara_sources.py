# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_sources: read the sources `dist export` names and export them as one Gemara bundle.

A run, a floor log and a bare receipt file can be named together. The command asks for the run's own records apart from
the rest, because an AuditLog is of one run. It is its own module because the command file may not grow."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from prismpath.exports import gemara
from prismpath.exports.gemara import DecisionRecord


def export_sources(
    run: Optional[str],
    floor_log: Optional[str],
    receipts: Optional[str],
    *,
    keys: Optional[str],
    unverified: bool,
    timestamp: Optional[str],
    crosswalk: Optional[str],
) -> Tuple[Dict[str, Any], List[DecisionRecord]]:
    """(the Gemara bundle of the named sources, the run's own records). A bare receipt file is refused unless the export
    is unverified, since nothing can verify it."""
    records: List[DecisionRecord] = []
    run_records: List[DecisionRecord] = []
    target_id = None
    if receipts and not unverified:
        raise gemara.UnverifiedEvidenceError(
            f"{receipts} is a bare receipt file, which nothing can verify; nothing was exported. Export a "
            "sealed run or a floor log instead, or ask for an unverified export with --unverified")
    if run:
        target_id, run_records = gemara.load_run_records(
            run, keys=keys, unverified=unverified, fallback_timestamp=timestamp)
        records.extend(run_records)
    if floor_log:
        floor_records = gemara.load_floor_log(
            floor_log, keys=keys, unverified=unverified, fallback_timestamp=timestamp, start_index=len(records))
        records.extend(floor_records)
        if target_id is None and floor_records:
            target_id = floor_records[0].case_id
    if receipts:
        raw_records = gemara.load_receipt_jsonl(receipts, fallback_timestamp=timestamp, start_index=len(records))
        records.extend(raw_records)
        if target_id is None and raw_records:
            target_id = raw_records[0].case_id
    bundle = gemara.export_records(
        records, target_id=target_id or "prismpath", crosswalk_path=crosswalk, fallback_timestamp=timestamp)
    return bundle, run_records
