# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_document_basics: what every Gemara document the exporter writes shares. The schema version and
the document types, the author the exports name, how a time and an id are spelled, and how results and dispositions
aggregate.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from typing import Any, Dict, Iterable, Optional, Sequence

from prismpath.exports.gemara_errors import GemaraExportError


GEMARA_VERSION = "1.1.0"
POLICY_TYPE = "Policy"
ENFORCEMENT_LOG_TYPE = "EnforcementLog"
EVALUATION_LOG_TYPE = "EvaluationLog"
MAPPING_DOCUMENT_TYPE = "MappingDocument"

AUTHOR_ID = "prismpath"
AUTHOR_NAME = "PrismPath"
AUTHOR_TYPE = "Software"


_RFC3339 = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


_RESULT_PRECEDENCE = ("Failed", "Needs Review", "Unknown", "Not Run", "Passed", "Not Applicable")


def _prismpath_version() -> Optional[str]:
    try:
        return importlib_metadata.version("prismpath")
    except importlib_metadata.PackageNotFoundError:
        return None


def exporter_author() -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "id": AUTHOR_ID,
        "name": AUTHOR_NAME,
        "type": AUTHOR_TYPE,
    }
    version = _prismpath_version()
    if version:
        out["version"] = version
    return out


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_unix_seconds(seconds: int) -> str:
    return datetime.fromtimestamp(int(seconds), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_unix_microseconds(microseconds: int) -> str:
    whole, frac = divmod(int(microseconds), 1_000_000)
    base = datetime.fromtimestamp(whole, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    if frac == 0:
        return base + "Z"
    return f"{base}.{frac:06d}Z"


def validate_rfc3339(text: str) -> str:
    if not isinstance(text, str) or not _RFC3339.fullmatch(text):
        raise GemaraExportError(f"timestamp is not RFC 3339: {text!r}")
    return text


def safe_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(raw)).strip("-")
    return cleaned or "unnamed"


def aggregate_result(results: Iterable[str]) -> str:
    seen = set(results)
    for candidate in _RESULT_PRECEDENCE:
        if candidate in seen:
            return candidate
    return "Not Applicable"


def aggregate_disposition(dispositions: Sequence[str]) -> str:
    seen = set(dispositions)
    if "Enforced" in seen:
        return "Enforced"
    if "Undetermined" in seen:
        return "Undetermined"
    if "Tolerated" in seen:
        return "Tolerated"
    return "Clear"
