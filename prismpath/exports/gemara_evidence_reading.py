# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_evidence_reading: the read only readers of a run directory's files for the Gemara export.

Every file is opened for reading only, and nothing is locked, sealed or written.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from prismpath.kernel import canon2
from prismpath.ledgers import run_store


def read_lines(path: Path) -> List[bytes]:
    with open(path, "rb") as handle:
        raw = handle.read()
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def decode_reading_bytes(raw: bytes) -> Dict[str, Any]:
    try:
        loaded = canon2.loads(raw)
        return dict(loaded) if isinstance(loaded, dict) else {}
    except Exception:
        return {}


def read_root_time_us(run_dir: Path) -> Optional[int]:
    root_path = run_dir / "receipts.roots.jsonl"
    if not root_path.is_file():
        return None
    lines = read_lines(root_path)
    if not lines:
        return None
    try:
        statement = canon2.loads(lines[-1])
    except Exception:
        return None
    if isinstance(statement, dict) and isinstance(statement.get("time_us"), int) and not isinstance(statement["time_us"], bool):
        return int(statement["time_us"])
    return None


def _outcome_source_rank(source: Any) -> int:
    """How strongly an outcome line's source speaks for a receipt, from the order `run_store.OUTCOME_SOURCES` declares
    (strongest first). A source it does not name ranks below all of them."""
    sources = run_store.OUTCOME_SOURCES
    return len(sources) - 1 - sources.index(source) if source in sources else -1


def read_outcomes(run_dir: Path) -> Dict[int, Dict[str, Any]]:
    """Read bound outcome lines from `outcomes.jsonl` without acquiring any write lock."""
    path = run_dir / "outcomes.jsonl"
    if not path.is_file():
        return {}
    by_receipt: Dict[int, Dict[str, Any]] = {}
    for line in read_lines(path):
        try:
            doc = canon2.loads(line)
        except Exception:
            continue
        if not isinstance(doc, dict) or doc.get("format") != run_store.OUTCOME_FORMAT:
            continue
        if doc.get("outcome") == "unbound":
            continue
        receipt_idx = doc.get("receipt")
        if not isinstance(receipt_idx, int) or isinstance(receipt_idx, bool):
            continue
        # Hook outcomes win over runner outcomes, and both win over session-end no-outcome lines.
        prev = by_receipt.get(receipt_idx)
        if prev is None or _outcome_source_rank(doc.get("source")) >= _outcome_source_rank(prev.get("source")):
            by_receipt[receipt_idx] = doc
    return by_receipt
