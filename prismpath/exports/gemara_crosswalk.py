# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_crosswalk: the cause code crosswalk to NIST SP 800-53 Rev 5, exported as a Gemara `#MappingDocument`.

The crosswalk is `docs/standards/cause-crosswalk.json`. The mapping keeps `supports` apart from `no-match` and carries
the crosswalk's `does_not_satisfy` remarks.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from prismpath.kernel import causes
from prismpath.exports.gemara_errors import GemaraExportError
from prismpath.exports.gemara_document_basics import GEMARA_VERSION, MAPPING_DOCUMENT_TYPE, exporter_author


def default_crosswalk_path() -> Optional[Path]:
    """Locate `docs/standards/cause-crosswalk.json` in a source checkout or installed data dir."""
    candidates = [
        Path(__file__).resolve().parents[2] / "docs" / "standards" / "cause-crosswalk.json",
        Path(sys.prefix) / "share" / "doc" / "prismpath" / "docs" / "standards" / "cause-crosswalk.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def load_crosswalk(path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Read `cause-crosswalk.json` in read only mode. Returns `{}` if no default file exists."""
    target = Path(path) if path is not None else default_crosswalk_path()
    if target is None:
        return {}
    if not target.is_file():
        raise GemaraExportError(f"cause crosswalk file does not exist: {target}")
    try:
        with open(target, "rb") as handle:
            data = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise GemaraExportError(f"cause crosswalk does not read ({exc})") from None
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise GemaraExportError(f"cause crosswalk is malformed: {target}")
    return data


def _crosswalk_entry(
    cause_code: Optional[int],
    cause_name: Optional[str],
    crosswalk: Mapping[str, Any],
) -> Optional[Tuple[int, Dict[str, Any]]]:
    entries = crosswalk.get("entries")
    if not isinstance(entries, Mapping):
        return None
    if cause_code is not None:
        row = entries.get(str(cause_code))
        if isinstance(row, dict):
            return int(cause_code), row
    if cause_name is not None:
        looked = causes.code(cause_name)
        if looked is not None:
            row = entries.get(str(looked))
            if isinstance(row, dict):
                return int(looked), row
        for key, row in entries.items():
            if isinstance(row, dict) and row.get("name") == cause_name and str(key).isdigit():
                return int(key), row
    return None


def nist_mappings_for(
    cause_code: Optional[int],
    cause_name: Optional[str],
    crosswalk: Mapping[str, Any],
) -> Dict[str, Any]:
    """Return the NIST SP 800-53 Rev 5 crosswalk block for a cause code, or `{}`."""
    found = _crosswalk_entry(cause_code, cause_name, crosswalk)
    if found is None:
        return {}
    _code, row = found
    nist = row.get("nist_800_53_r5")
    return dict(nist) if isinstance(nist, dict) else {}


def _nist_version(crosswalk: Mapping[str, Any]) -> str:
    meta = crosswalk.get("_meta")
    if isinstance(meta, Mapping):
        taxonomies = meta.get("taxonomies")
        if isinstance(taxonomies, Mapping):
            nist = taxonomies.get("nist_800_53_r5")
            if isinstance(nist, Mapping) and isinstance(nist.get("version"), str) and nist["version"]:
                return nist["version"]
    return "Rev 5"


def export_cause_mapping(
    crosswalk: Optional[Mapping[str, Any]] = None,
    *,
    cause_codes: Optional[Sequence[int]] = None,
    crosswalk_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Export PrismPath cause codes to NIST SP 800-53 Rev 5 as a Gemara `#MappingDocument`."""
    cw = dict(crosswalk) if crosswalk is not None else load_crosswalk(crosswalk_path)
    entries = cw.get("entries")
    if not isinstance(entries, Mapping) or not entries:
        raise GemaraExportError("cause crosswalk has no entries to export")
    meta = cw.get("_meta") if isinstance(cw.get("_meta"), Mapping) else {}
    checked = meta.get("checked") if isinstance(meta.get("checked"), str) else ""
    reading = meta.get("reading") if isinstance(meta.get("reading"), str) else (
        "Maps PrismPath cause codes to NIST SP 800-53 Rev 5 controls."
    )
    selected: List[int]
    if cause_codes is not None:
        selected = sorted({int(code) for code in cause_codes if str(int(code)) in entries})
        if not selected:
            raise GemaraExportError("none of the requested cause codes exist in the crosswalk")
    else:
        selected = sorted(int(key) for key in entries if str(key).isdigit())

    mappings: List[Dict[str, Any]] = []
    for code_num in selected:
        row = entries[str(code_num)]
        cause_name = row["name"]
        nist = row.get("nist_800_53_r5") if isinstance(row.get("nist_800_53_r5"), Mapping) else {}
        ids = list(nist.get("ids") or [])
        if ids:
            rationale = nist.get("rationale") or ""
            does_not = nist.get("does_not_satisfy") or ""
            targets = []
            for control_id in ids:
                target_entry: Dict[str, Any] = {"entry-id": str(control_id)}
                if rationale:
                    target_entry["rationale"] = rationale
                if does_not:
                    target_entry["remarks"] = f"Does not satisfy: {does_not}"
                targets.append(target_entry)
            mappings.append({
                "id": f"cause-{code_num}",
                "source": cause_name,
                "relationship": "supports",
                "targets": targets,
                "remarks": f"PrismPath cause {code_num} ({cause_name}, class={row.get('class', '')}, kind={row.get('kind', '')})",
            })
        else:
            none_reason = nist.get("none") or "No NIST SP 800-53 Rev 5 control mapping."
            mappings.append({
                "id": f"cause-{code_num}",
                "source": cause_name,
                "relationship": "no-match",
                "remarks": f"PrismPath cause {code_num} ({cause_name}): {none_reason}",
            })

    metadata_obj: Dict[str, Any] = {
        "id": "prismpath-cause-nist-800-53-r5",
        "type": MAPPING_DOCUMENT_TYPE,
        "gemara-version": GEMARA_VERSION,
        "description": (
            "Maps PrismPath refusal and escalation cause codes (prismpath/kernel/causes.py) "
            "to NIST SP 800-53 Rev 5 controls using docs/standards/cause-crosswalk.json."
        ),
        "author": exporter_author(),
        "mapping-references": [
            {
                "id": "prismpath-causes",
                "title": "PrismPath Cause Code Registry",
                "version": causes.registry_sha256()[:16],
                "description": "Append only cause code registry in prismpath/kernel/causes.py",
            },
            {
                "id": "nist-800-53-r5",
                "title": "NIST SP 800-53",
                "version": _nist_version(cw),
                "description": "NIST SP 800-53 Revision 5 security and privacy controls",
            },
        ],
    }
    if checked:
        metadata_obj["version"] = checked

    return {
        "title": "PrismPath Cause Codes to NIST SP 800-53 Rev 5",
        "metadata": metadata_obj,
        "source-reference": {
            "reference-id": "prismpath-causes",
            "entry-type": "Control",
            "remarks": "PrismPath cause code names from prismpath/kernel/causes.py",
        },
        "target-reference": {
            "reference-id": "nist-800-53-r5",
            "entry-type": "Control",
            "remarks": "NIST SP 800-53 Rev 5 OSCAL control identifiers",
        },
        "remarks": reading,
        "mappings": mappings,
    }
