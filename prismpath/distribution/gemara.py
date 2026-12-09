# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Read only exporter from PrismPath evidence to OpenSSF Gemara documents.

Maps PrismPath decision receipts and zone or information point readings onto
OpenSSF Gemara artifact types (schema version 1.1.0):

  * `#EnforcementLog` (marked experimental upstream in Gemara): one action per
    decision receipt, carrying its disposition (`Enforced`, `Clear`, `Tolerated`,
    or `Undetermined`), policy rule or floor method, timestamp, code path steps,
    and justification pointing at the paired `#EvaluationLog` findings and any
    owner or operator exception.
  * `#EvaluationLog` (stable upstream): control and information point assessments
    for every zone or information point reading and policy evaluation carried in
    the receipts, with inline reading evidence and referenced canonical receipt
    digests.
  * `#Policy` (experimental upstream): one per signed release, built from the verified manifest, its image and its
    side files, with the people read from an owner written file beside the manifest. Its id is the policy
    reference id the logs cite, and it declares one enforcement method for every method id a log of a receipt
    decided under that image can name.
  * `#AuditLog` (experimental upstream): one per run that verified, never from an unverified export. The criterion is
    the signed policy image, one result is made for each rule that decided, and each cites the two logs' entries and
    the run's receipts and root statement by the digest of the whole file. Its people are the people file's, with the
    party who runs the export in the `auditor` role, and it states that retention is not stated and what the record
    cannot show about completeness.
  * `#MappingDocument` (experimental upstream): cause code to NIST SP 800-53 Rev 5
    control mappings from `docs/standards/cause-crosswalk.json`, preserving
    `supports` versus `no-match` and the crosswalk's `does_not_satisfy` remarks.

Read only contract. Every file read by this module is opened in read only mode.
It never acquires a write lock, never seals or truncates a journal, never writes
a prefix shortcut, and never modifies a run directory or floor log.

Verification contract. A run or a floor log is verified before anything is exported (`verify_run`,
`verify_floor_log`): the sealed run under pinned keys with every receipt replayed, the journal's receipts equal to
the sealed ones, the outcome chain bound to the journal, and a floor log's chain under a seal by the pinned
instance key. Evidence that fails exports nothing. Only an explicit unverified export skips the checks, and then
every entry opens with the word Unverified and no policy reference says signed.

What `Enforced` means. A receipt records the point's answer, not its effect. On a receipt of the agent's hook,
`Enforced` means the hook answered deny and Claude Code is trusted to obey it, a stated limit no test closes;
under `prismpath agent run` the sandbox also holds what it confines (SPEC.md, what a hook receipt shows).

Honesty contract. Values that PrismPath does not record (per decision end times,
deployment environment, owner contact, mapping strength scores, applicability
maturity levels, or unrecorded wall clocks on unsealed runs) are omitted when
optional or refused rather than fabricated when required by the schema.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from prismpath.kernel import canon2, causes, decision as kernel_decision

GEMARA_VERSION = "1.1.0"
POLICY_TYPE = "Policy"
ENFORCEMENT_LOG_TYPE = "EnforcementLog"
EVALUATION_LOG_TYPE = "EvaluationLog"
MAPPING_DOCUMENT_TYPE = "MappingDocument"
AUDIT_LOG_TYPE = "AuditLog"

AUTHOR_ID = "prismpath"
AUTHOR_NAME = "PrismPath"
AUTHOR_TYPE = "Software"

CORE_RECEIPT_FORMAT = "prismpath.core-receipt/1"
DIST_RECEIPT_FORMAT = "prismpath.dist-receipt/1"
OUTCOME_FORMAT = "prismpath.outcome/1"
ROOT_FORMAT = "prismpath.core-run-root/2"

CONTEXTCLOUD_FIELDS = ("zone_reach", "cc_certainty", "cc_engine_agreement", "cc_engine_disagreement")
PROTECTEDFACTS_FIELDS = ("touches_protected", "adds_protected_reference")
PARSEFACTS_FIELDS = ("edit_kind", "behaviour_preserving")
PROJECTTESTS_FIELDS = ("tests_pass",)

_RFC3339 = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_CC_CERTAINTY_TO_CONFIDENCE = {
    "certain": "High",
    "likely": "Medium",
    "unknown": "Undetermined",
}
_RESULT_PRECEDENCE = ("Failed", "Needs Review", "Unknown", "Not Run", "Passed", "Not Applicable")


class GemaraExportError(ValueError):
    """Raised when PrismPath evidence cannot be read or exported honestly."""


class MissingTimestampError(GemaraExportError):
    """Raised when a required Gemara datetime cannot be filled from PrismPath evidence."""


class UnverifiedEvidenceError(GemaraExportError):
    """Raised when the evidence to export does not verify, or cannot be verified, and no unverified export was asked."""


@dataclass(frozen=True)
class DecisionRecord:
    """Normalized read only view of one PrismPath decision receipt."""
    index: int
    receipt_format: str
    case_id: str
    decider: str
    basis: str
    decision_kind: str
    target: Optional[str]
    cause: Optional[str]
    cause_code: Optional[int]
    field: Optional[str]
    reason: Optional[str]
    image_sha256: Optional[str]
    reading_sha256: Optional[str]
    receipt_sha256: str
    receipt_size: int
    reading: Dict[str, Any]
    policy_rule_index: Optional[int]
    policy_rule: Optional[Dict[str, Any]]
    floor_rule: Optional[str]
    zone: Optional[str]
    would: Optional[Dict[str, Any]]
    operator_answer_id: Optional[str]
    answered_receipt_sha256: Optional[str]
    owner_outcome: Optional[Dict[str, Any]]
    mark: Optional[str]
    void: Optional[str]
    uncovered: Tuple[str, ...]
    engine_disagreements: Tuple[Dict[str, Any], ...]
    tool_use_id: Optional[str]
    sandbox: Optional[Dict[str, Any]]
    grant: Optional[Dict[str, str]]
    source_coordinate: str
    timestamp: Optional[str]
    timestamp_source: Optional[str]
    # whether the export checked the receipt before exporting it (`verify_run`, `verify_floor_log`), and whether that
    # check included the authority's signature over the policy image the receipt names
    verified: bool = False
    image_attested: bool = False
    # how many questions a zone point put to Context Cloud for the call, as the journal line records it; None when
    # no point that counts its questions was asked
    zone_questions: Optional[int] = None
    # the enforcement point that held the request when the journal line names one that never forwards an escalation:
    # `gateway` (the line carries the gateway's route table digest) or `mcp-proxy` (the line names the proxy)
    held_at: Optional[str] = None
    # the receipt itself, as it was read, which the EvaluationLog carries inline as evidence
    receipt_doc: Optional[Dict[str, Any]] = None


def _prismpath_version() -> Optional[str]:
    try:
        return importlib_metadata.version("prismpath")
    except importlib_metadata.PackageNotFoundError:
        return None


def _author() -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "id": AUTHOR_ID,
        "name": AUTHOR_NAME,
        "type": AUTHOR_TYPE,
    }
    version = _prismpath_version()
    if version:
        out["version"] = version
    return out


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _format_unix_seconds(seconds: int) -> str:
    return datetime.fromtimestamp(int(seconds), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_unix_us(microseconds: int) -> str:
    whole, frac = divmod(int(microseconds), 1_000_000)
    base = datetime.fromtimestamp(whole, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    if frac == 0:
        return base + "Z"
    return f"{base}.{frac:06d}Z"


def _validate_rfc3339(text: str) -> str:
    if not isinstance(text, str) or not _RFC3339.fullmatch(text):
        raise GemaraExportError(f"timestamp is not RFC 3339: {text!r}")
    return text


def _safe_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(raw)).strip("-")
    return cleaned or "unnamed"


def _aggregate_result(results: Iterable[str]) -> str:
    seen = set(results)
    for candidate in _RESULT_PRECEDENCE:
        if candidate in seen:
            return candidate
    return "Not Applicable"


def _aggregate_disposition(dispositions: Sequence[str]) -> str:
    seen = set(dispositions)
    if "Enforced" in seen:
        return "Enforced"
    if "Undetermined" in seen:
        return "Undetermined"
    if "Tolerated" in seen:
        return "Tolerated"
    return "Clear"


# ------------------------------------------------------------------ cause crosswalk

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
        "author": _author(),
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


# ------------------------------------------------------------------ pure policy rule matching

def _const_value(node: Any) -> Tuple[bool, Any]:
    if isinstance(node, list) and len(node) == 2 and node[0] in ("str", "bool"):
        return True, node[1]
    if (isinstance(node, list) and len(node) == 2 and node[0] == "num"
            and isinstance(node[1], int) and not isinstance(node[1], bool)):
        return True, node[1]
    return False, None


def _eval_when(condition: Any, reading: Mapping[str, Any]) -> Optional[bool]:
    """Pure evaluator of a `prismpath.core/1` rule `when` AST for rule attribution."""
    if not isinstance(condition, list) or not condition:
        return None
    tag = condition[0]
    if tag == "always":
        return True
    if tag == "never":
        return False
    if tag == "truthy" and len(condition) == 2:
        value = reading.get(condition[1])
        return None if value is None else bool(value)
    if tag == "cmp" and len(condition) == 4:
        known, value = _const_value(condition[3])
        if not known or condition[1] not in reading:
            return None
        have = reading[condition[1]]
        op = condition[2]
        if op in ("==", "!="):
            return (have == value and type(have) is type(value)) == (op == "==")
        if not all(isinstance(one, int) and not isinstance(one, bool) for one in (have, value)):
            return None
        return {"<": have < value, "<=": have <= value, ">": have > value, ">=": have >= value}.get(op)
    if tag in ("in", "not in") and len(condition) == 3 and isinstance(condition[2], list):
        if condition[1] not in reading:
            return None
        values = [_const_value(one) for one in condition[2]]
        if not all(known for known, _v in values):
            return None
        have = reading[condition[1]]
        inside = any(have == value and type(have) is type(value) for _k, value in values)
        return inside == (tag == "in")
    if tag == "not" and len(condition) == 2:
        inner = _eval_when(condition[1], reading)
        return None if inner is None else not inner
    if tag in ("and", "or"):
        parts = [_eval_when(operand, reading) for operand in condition[1:]]
        if tag == "and":
            return False if False in parts else (None if None in parts else True)
        return True if True in parts else (None if None in parts else False)
    return None


def _match_policy_rule(
    policy_doc: Optional[Mapping[str, Any]],
    reading: Mapping[str, Any],
    expected_target: Optional[str],
) -> Tuple[Optional[int], Optional[Dict[str, Any]]]:
    if not isinstance(policy_doc, Mapping) or expected_target is None or not reading:
        return None, None
    rules = policy_doc.get("rules")
    if not isinstance(rules, list):
        return None, None
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        held = _eval_when(rule.get("when"), reading)
        if held is None:
            return None, None
        if held:
            if rule.get("target") == expected_target:
                return idx, rule
            return None, None
    return None, None


def _format_when(condition: Any) -> str:
    """Compact human readable rendering of a `prismpath.core/1` `when` expression."""
    if not isinstance(condition, list) or not condition:
        return str(condition)
    tag = condition[0]
    if tag in ("always", "never"):
        return tag
    if tag == "truthy" and len(condition) == 2:
        return str(condition[1])
    if tag == "cmp" and len(condition) == 4:
        known, value = _const_value(condition[3])
        rhs = json.dumps(value) if known else str(condition[3])
        return f"{condition[1]} {condition[2]} {rhs}"
    if tag in ("in", "not in") and len(condition) == 3 and isinstance(condition[2], list):
        items = [json.dumps(v) if k else str(raw) for raw, (k, v) in ((r, _const_value(r)) for r in condition[2])]
        return f"{condition[1]} {tag} [{', '.join(items)}]"
    if tag == "not" and len(condition) == 2:
        return f"not ({_format_when(condition[1])})"
    if tag in ("and", "or"):
        return "(" + f" {tag} ".join(_format_when(part) for part in condition[1:]) + ")"
    return json.dumps(condition, sort_keys=True)


# ------------------------------------------------------------------ read only evidence loaders

def _read_lines_ro(path: Path) -> List[bytes]:
    with open(path, "rb") as handle:
        raw = handle.read()
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def _decode_reading_bytes(raw: bytes) -> Dict[str, Any]:
    try:
        loaded = canon2.loads(raw)
        return dict(loaded) if isinstance(loaded, dict) else {}
    except Exception:
        return {}


def _read_root_time_us(run_dir: Path) -> Optional[int]:
    root_path = run_dir / "receipts.roots.jsonl"
    if not root_path.is_file():
        return None
    lines = _read_lines_ro(root_path)
    if not lines:
        return None
    try:
        statement = canon2.loads(lines[-1])
    except Exception:
        return None
    if isinstance(statement, dict) and isinstance(statement.get("time_us"), int) and not isinstance(statement["time_us"], bool):
        return int(statement["time_us"])
    return None


def _read_outcomes_ro(run_dir: Path) -> Dict[int, Dict[str, Any]]:
    """Read bound outcome lines from `outcomes.jsonl` without acquiring any write lock."""
    path = run_dir / "outcomes.jsonl"
    if not path.is_file():
        return {}
    by_receipt: Dict[int, Dict[str, Any]] = {}
    for line in _read_lines_ro(path):
        try:
            doc = canon2.loads(line)
        except Exception:
            continue
        if not isinstance(doc, dict) or doc.get("format") != OUTCOME_FORMAT:
            continue
        if doc.get("outcome") == "unbound":
            continue
        receipt_idx = doc.get("receipt")
        if not isinstance(receipt_idx, int) or isinstance(receipt_idx, bool):
            continue
        # Hook outcomes win over runner outcomes, and both win over session-end no-outcome lines.
        prev = by_receipt.get(receipt_idx)
        rank = {"session-end": 0, "runner": 1, "hook": 2}
        if prev is None or rank.get(doc.get("source", ""), -1) >= rank.get(prev.get("source", ""), -1):
            by_receipt[receipt_idx] = doc
    return by_receipt


def _decision_from_core_receipt(receipt: Mapping[str, Any]) -> Tuple[str, Optional[str], Optional[str], Optional[int]]:
    dec = receipt.get("decision")
    if dec == "route":
        target = receipt.get("target")
        if isinstance(target, str):
            parsed = kernel_decision.target_decision(target)
            if parsed is not None:
                kind, cause_name, cause_code = parsed
                return kind, target, cause_name, cause_code
        return "unknown", target if isinstance(target, str) else None, None, None
    if dec == "refuse":
        cause_name = receipt.get("cause") if isinstance(receipt.get("cause"), str) else None
        cause_code = receipt.get("cause_code") if isinstance(receipt.get("cause_code"), int) and not isinstance(receipt.get("cause_code"), bool) else (
            causes.code(cause_name) if cause_name else None
        )
        return "refuse", None, cause_name, cause_code
    return "unknown", None, None, None


def _normalize_core_receipt(
    index: int,
    receipt: Mapping[str, Any],
    *,
    reading: Mapping[str, Any],
    policy_doc: Optional[Mapping[str, Any]],
    source_coordinate: str,
    basis: str = "release",
    operator_answer_id: Optional[str] = None,
    owner_outcome: Optional[Dict[str, Any]] = None,
    extras: Optional[Mapping[str, Any]] = None,
    timestamp: Optional[str] = None,
    timestamp_source: Optional[str] = None,
    verified: bool = False,
    image_attested: bool = False,
) -> DecisionRecord:
    canonical = canon2.dumps(dict(receipt))
    kind, target, cause_name, cause_code = _decision_from_core_receipt(receipt)
    rule_idx, rule_doc = _match_policy_rule(policy_doc, reading, target)
    ex = extras or {}
    disagreements_raw = ex.get("engine_disagreements")
    disagreements = tuple(disagreements_raw) if isinstance(disagreements_raw, list) else ()
    uncovered_raw = ex.get("uncovered")
    uncovered = tuple(str(x) for x in uncovered_raw) if isinstance(uncovered_raw, list) else ()
    return DecisionRecord(
        index=index,
        receipt_format=str(receipt.get("format", CORE_RECEIPT_FORMAT)),
        case_id=str(receipt.get("case", "run")),
        decider=str(receipt.get("decider", "python")),
        basis=basis,
        decision_kind=kind,
        target=target,
        cause=cause_name,
        cause_code=cause_code,
        field=receipt.get("field") if isinstance(receipt.get("field"), str) else None,
        reason=receipt.get("reason") if isinstance(receipt.get("reason"), str) else None,
        image_sha256=receipt.get("image_sha256") if isinstance(receipt.get("image_sha256"), str) else None,
        reading_sha256=receipt.get("reading_sha256") if isinstance(receipt.get("reading_sha256"), str) else None,
        receipt_sha256=_sha256_hex(canonical),
        receipt_size=len(canonical),
        reading=dict(reading),
        policy_rule_index=rule_idx,
        policy_rule=rule_doc,
        floor_rule=None,
        zone=None,
        would=None,
        operator_answer_id=operator_answer_id,
        answered_receipt_sha256=None,
        owner_outcome=dict(owner_outcome) if isinstance(owner_outcome, Mapping) else None,
        mark=None,
        void=None,
        uncovered=uncovered,
        engine_disagreements=disagreements,
        tool_use_id=ex.get("tool_use_id") if isinstance(ex.get("tool_use_id"), str) else None,
        sandbox=dict(ex["sandbox"]) if isinstance(ex.get("sandbox"), Mapping) else None,
        grant=dict(ex["grant"]) if isinstance(ex.get("grant"), Mapping) else None,
        source_coordinate=source_coordinate,
        timestamp=timestamp,
        timestamp_source=timestamp_source,
        verified=verified,
        image_attested=image_attested,
        zone_questions=(ex["zone_questions"] if isinstance(ex.get("zone_questions"), int)
                        and not isinstance(ex.get("zone_questions"), bool) else None),
        held_at=_holding_point(ex),
        receipt_doc=dict(receipt),
    )


HOLDING_POINT_NAMES = {"gateway": "the PrismPath gateway", "mcp-proxy": "the PrismPath MCP proxy"}


def _holding_point(extras: Mapping[str, Any]) -> Optional[str]:
    """The point that decided a journal line when it is one that holds an escalated request and never forwards it:
    the gateway, whose lines carry its route table digest, or a point that names itself on the line."""
    if isinstance(extras.get("routes_sha256"), str):
        return "gateway"
    point = extras.get("point")
    return point if point in HOLDING_POINT_NAMES and point != "gateway" else None


def _normalize_dist_receipt(
    index: int,
    receipt: Mapping[str, Any],
    *,
    source_coordinate: str,
    reading: Optional[Mapping[str, Any]] = None,
    fallback_timestamp: Optional[str] = None,
    verified: bool = False,
) -> DecisionRecord:
    canonical = canon2.dumps(dict(receipt))
    basis = str(receipt.get("basis") or "none")
    outcome = receipt.get("outcome")
    decided = receipt.get("decided") if isinstance(receipt.get("decided"), Mapping) else None
    if outcome is None and decided is not None:
        outcome = decided.get("outcome")
    cause_name = receipt.get("cause") if isinstance(receipt.get("cause"), str) else None
    if cause_name is None and decided is not None and isinstance(decided.get("cause"), str):
        cause_name = decided.get("cause")
    cause_code = causes.code(cause_name) if cause_name else None

    if outcome in ("allow", "refuse", "escalate"):
        decision_kind = outcome
    elif cause_name is not None and outcome is None:
        decision_kind = "refuse"
    else:
        decision_kind = "unknown"

    ts: Optional[str] = None
    ts_src: Optional[str] = None
    if isinstance(receipt.get("time"), int) and not isinstance(receipt["time"], bool):
        ts, ts_src = _format_unix_seconds(receipt["time"]), "receipt.time"
    elif isinstance(receipt.get("time_us"), int) and not isinstance(receipt["time_us"], bool):
        ts, ts_src = _format_unix_us(receipt["time_us"]), "receipt.time_us"
    elif fallback_timestamp is not None:
        ts, ts_src = _validate_rfc3339(fallback_timestamp), "caller.timestamp"

    rec_reading = dict(reading) if isinstance(reading, Mapping) else {}
    if isinstance(receipt.get("tool"), str) and "tool" not in rec_reading:
        rec_reading["tool"] = receipt["tool"]
    if isinstance(receipt.get("host"), str) and "host" not in rec_reading:
        rec_reading["host"] = receipt["host"]
    zone_val = receipt.get("zone") if isinstance(receipt.get("zone"), str) else None
    if zone_val:
        rec_reading["zone_name"] = zone_val       # the zone the floor rule named; the receipt carries no zone_reach

    return DecisionRecord(
        index=index,
        receipt_format=str(receipt.get("format", DIST_RECEIPT_FORMAT)),
        case_id=str(receipt.get("session") or receipt.get("case") or f"dist-{basis}"),
        decider=basis if basis != "none" else "pep",
        basis=basis,
        decision_kind=decision_kind,
        target=outcome if isinstance(outcome, str) else None,
        cause=cause_name,
        cause_code=cause_code,
        field=None,
        reason=None,
        image_sha256=receipt.get("policy_sha256") if isinstance(receipt.get("policy_sha256"), str) else None,
        reading_sha256=receipt.get("request") if isinstance(receipt.get("request"), str) else None,
        receipt_sha256=_sha256_hex(canonical),
        receipt_size=len(canonical),
        reading=rec_reading,
        policy_rule_index=None,
        policy_rule=None,
        floor_rule=receipt.get("rule") if isinstance(receipt.get("rule"), str) else None,
        zone=zone_val,
        would=dict(receipt["would"]) if isinstance(receipt.get("would"), Mapping) else None,
        operator_answer_id=receipt.get("answer") if isinstance(receipt.get("answer"), str) else None,
        answered_receipt_sha256=receipt.get("answers") if isinstance(receipt.get("answers"), str) else None,
        owner_outcome=None,
        mark=receipt.get("mark") if isinstance(receipt.get("mark"), str) else None,
        void=receipt.get("void") if isinstance(receipt.get("void"), str) else None,
        uncovered=(),
        engine_disagreements=(),
        tool_use_id=None,
        sandbox=None,
        grant=None,
        source_coordinate=source_coordinate,
        timestamp=ts,
        timestamp_source=ts_src,
        verified=verified,
        receipt_doc=dict(receipt),
    )


# ------------------------------------------------------------------ verification before export

def _pins(keys: Union[str, Path]) -> Dict[str, Path]:
    """The reader's own copies of the public keys under `keys`: `instance.pub`, and `authority.pub` or, for a home
    that follows a stream, `dist/anchor.json`."""
    directory = Path(keys)
    instance = directory / "instance.pub"
    if not instance.is_file():
        raise UnverifiedEvidenceError(f"no pinned instance key at {instance}")
    authority = directory / "authority.pub"
    if authority.is_file():
        return {"pin_instance": instance, "pin_authority": authority}
    anchor = directory / "dist" / "anchor.json"
    if anchor.is_file():
        return {"pin_instance": instance, "pin_anchor": anchor}
    raise UnverifiedEvidenceError(f"no pinned authority key at {authority} and no trust anchor at {anchor}")


WITNESS_PIN = "witness.pub"


def _witness_status(directory: Path, keys: Union[str, Path]) -> str:
    """`witnessed` when the reader pinned a witness key (`witness.pub` beside the other pinned keys) and a cosignature
    under it covers the last root statement of the run, and `unwitnessed` otherwise. A cosignature that is malformed,
    does not verify or names a statement the run does not hold means the run does not verify."""
    from prismpath.ledgers import witness
    pin = Path(keys) / WITNESS_PIN
    if not pin.is_file():
        return witness.UNWITNESSED
    roots = directory / "receipts.roots.jsonl"
    statements = [canon2.loads(line) for line in _read_lines_ro(roots)]
    cosignatures, findings = witness.read(witness.witness_path_for(str(roots)))
    report = witness.verify(statements, cosignatures, [pin.read_bytes()], findings)
    if report["status"] == witness.INVALID:
        raise UnverifiedEvidenceError(
            "the witness's cosignatures do not hold: " + "; ".join(str(f.get("finding")) for f in report["findings"]))
    return report["status"]


def verify_run(run_dir: Union[str, Path], keys: Union[str, Path]) -> Dict[str, Any]:
    """Check a run directory the way `prismpath agent verify` does, read only, and return what was checked.

    The sealed files are checked by `core_evidence.verify` under the keys pinned in `keys`, with every receipt replayed
    through the reference kernel. The journal, when the run has one, must check line by line and its receipts must be
    the sealed receipts byte for byte. The outcomes file, when there is one, must hold its hash chain and each bound
    line must name a journal receipt it fits (`run_store.check_outcomes`). The result says whether the run's root
    statement is `witnessed` under a witness key the reader pinned (`witness.pub`) or `unwitnessed`. Any failure raises
    `UnverifiedEvidenceError` naming it. Nothing is locked, sealed or written."""
    from prismpath.ledgers import core_evidence, run_store
    directory = Path(run_dir)
    if not directory.is_dir():
        raise GemaraExportError(f"run directory does not exist: {directory}")
    pins = _pins(keys)
    missing = [name for name in core_evidence.files_of(directory) if not (directory / name).exists()]
    if missing:
        raise UnverifiedEvidenceError(f"the run is not sealed (it has no {', '.join(missing)})")
    try:
        summary = core_evidence.verify(directory, sample=None, **pins)
        witness_status = _witness_status(directory, keys)
        cases = core_evidence.read_cases(directory / "cases.jsonl")
        sealed = (directory / "receipts.jsonl").read_bytes()
        entries: List[Dict[str, Any]] = []
        if (directory / run_store.JOURNAL).exists():
            if len(cases) != 1:
                raise UnverifiedEvidenceError("a run with a journal seals one case, and this one seals another count")
            session = cases[0]["id"]
            entries = run_store.read_journal(directory, session)
            if run_store.journal_receipt_bytes(entries) != sealed:
                raise UnverifiedEvidenceError("the journal's receipts are not the sealed receipts")
            outcomes_path = directory / run_store.OUTCOMES
            outcomes = 0
            if outcomes_path.exists():
                outcomes = run_store.check_outcomes(
                    run_store.outcome_lines(outcomes_path.read_bytes(), session), entries, session)
        elif (directory / run_store.OUTCOMES).exists():
            raise UnverifiedEvidenceError("the run has outcome lines and no journal to bind them to")
        else:
            outcomes = 0
    except UnverifiedEvidenceError as error:
        raise UnverifiedEvidenceError(f"{directory} does not verify: {error}") from None
    except core_evidence.Bad as error:
        raise UnverifiedEvidenceError(f"{directory} does not verify: {error}") from None
    except run_store.RunError as error:
        raise UnverifiedEvidenceError(f"{directory} does not verify: {error}") from None
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise UnverifiedEvidenceError(f"{directory} does not verify: {type(error).__name__}: {error}") from None
    return {"receipts": summary["receipts"], "replayed": summary.get("replayed"), "disagree": summary.get("disagree"),
            "root_statement": summary["root_statement"], "journal": len(entries), "outcomes": outcomes,
            "witness": witness_status}


def verify_floor_log(path: Union[str, Path], keys: Union[str, Path]) -> Dict[str, Any]:
    """Check a floor receipt log, read only: its hash chain, and a seal signed by the instance key pinned in `keys`
    whose count is every line of the file. Raises `UnverifiedEvidenceError` naming the first problem."""
    from prismpath.ledgers.floor_log import FloorLog
    file_path = Path(path)
    if not file_path.is_file():
        raise GemaraExportError(f"receipt file does not exist: {file_path}")
    instance = Path(keys) / "instance.pub"
    if not instance.is_file():
        raise UnverifiedEvidenceError(f"no pinned instance key at {instance}")
    result = FloorLog(str(file_path)).verify(instance.read_bytes())
    if result["problems"]:
        raise UnverifiedEvidenceError(f"{file_path} does not verify: {'; '.join(result['problems'])}")
    if result["sealed"] is None:
        raise UnverifiedEvidenceError(f"{file_path} does not verify: it has no seal")
    if result["sealed"] != result["receipts"]:
        raise UnverifiedEvidenceError(
            f"{file_path} does not verify: {result['receipts'] - result['sealed']} line(s) after the seal")
    return result


def _not_verified_hint(what: str) -> str:
    return (f"{what}; nothing was exported. Name the pinned keys with --keys, or ask for an unverified export with "
            "--unverified, where every entry says it was not verified")


def load_run_records(
    run_dir: Union[str, Path],
    *,
    keys: Optional[Union[str, Path]] = None,
    unverified: bool = False,
    fallback_timestamp: Optional[str] = None,
    report: Optional[Dict[str, Any]] = None,
) -> Tuple[str, List[DecisionRecord]]:
    """Read every decision receipt from a PrismPath run directory without touching disk.

    The run is verified first (`verify_run`) under the keys pinned in `keys`, and a run that does not verify, or a
    call that names no keys, raises `UnverifiedEvidenceError` and exports nothing. Only `unverified=True` skips the
    check, and then every record is marked unverified. `report`, when given, is filled with what the check returned."""
    directory = Path(run_dir)
    if not directory.is_dir():
        raise GemaraExportError(f"run directory does not exist: {directory}")
    verified = False
    if not unverified:
        if keys is None:
            raise UnverifiedEvidenceError(_not_verified_hint(f"{directory} cannot be verified without pinned keys"))
        try:
            checked = verify_run(directory, keys)
        except UnverifiedEvidenceError as error:
            raise UnverifiedEvidenceError(_not_verified_hint(str(error))) from None
        if report is not None:
            report.update(checked)
        verified = True

    root_time_us = _read_root_time_us(directory)
    if root_time_us is not None:
        run_ts: Optional[str] = _format_unix_us(root_time_us)
        run_ts_src: Optional[str] = "run.root.time_us"
    elif fallback_timestamp is not None:
        run_ts = _validate_rfc3339(fallback_timestamp)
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
        outcomes = _read_outcomes_ro(directory)
        records: List[DecisionRecord] = []
        for idx, line in enumerate(_read_lines_ro(journal_path)):
            try:
                entry = canon2.loads(line)
            except Exception as exc:
                raise GemaraExportError(f"journal.jsonl line {idx} does not read ({exc})") from None
            if not isinstance(entry, dict) or not isinstance(entry.get("receipt"), dict):
                raise GemaraExportError(f"journal.jsonl line {idx} has no receipt")
            reading_hex = entry.get("reading")
            reading = _decode_reading_bytes(bytes.fromhex(reading_hex)) if isinstance(reading_hex, str) else {}
            receipt = entry["receipt"]
            line_idx = entry.get("i", idx)
            records.append(_normalize_core_receipt(
                len(records),
                receipt,
                reading=reading,
                policy_doc=policy_doc,
                source_coordinate=f"journal.jsonl#{line_idx}",
                owner_outcome=outcomes.get(line_idx),
                extras=entry,
                timestamp=run_ts,
                timestamp_source=run_ts_src,
                verified=verified,
                image_attested=verified,
            ))
        target_id = records[0].case_id if records else directory.name
        return target_id, records

    receipts_path = directory / "receipts.jsonl"
    cases_path = directory / "cases.jsonl"
    if receipts_path.is_file() and cases_path.is_file():
        cases_by_id: Dict[str, Dict[str, Any]] = {}
        for line in _read_lines_ro(cases_path):
            row = canon2.loads(line)
            if isinstance(row, dict) and "case" in row:
                image_bytes = bytes.fromhex(row["image"])
                try:
                    pdoc = canon2.loads(image_bytes.rstrip(b"\n"))
                except Exception:
                    pdoc = None
                cases_by_id[row["case"]] = {
                    "policy_doc": pdoc if isinstance(pdoc, dict) else None,
                    "readings": [_decode_reading_bytes(bytes.fromhex(raw)) for raw in row.get("readings", [])],
                    "basis": row.get("basis", "release"),
                    "answer": row.get("answer"),
                }
        records = []
        for idx, line in enumerate(_read_lines_ro(receipts_path)):
            receipt = canon2.loads(line)
            if not isinstance(receipt, dict):
                raise GemaraExportError(f"receipts.jsonl line {idx} is not an object")
            case_info = cases_by_id.get(receipt.get("case", ""), {})
            r_idx = receipt.get("reading", 0)
            readings_list = case_info.get("readings") or []
            reading = readings_list[r_idx] if isinstance(r_idx, int) and 0 <= r_idx < len(readings_list) else {}
            records.append(_normalize_core_receipt(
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
    for idx, line in enumerate(_read_lines_ro(file_path)):
        try:
            doc = canon2.loads(line)
        except Exception as exc:
            raise GemaraExportError(f"{file_path} line {idx} does not read ({exc})") from None
        if not isinstance(doc, dict):
            raise GemaraExportError(f"{file_path} line {idx} is not an object")
        coord = f"{name}#{idx}"
        if "receipt" in doc and isinstance(doc["receipt"], dict):
            reading_raw = doc.get("reading")
            reading = (
                _decode_reading_bytes(bytes.fromhex(reading_raw))
                if isinstance(reading_raw, str)
                else (dict(reading_raw) if isinstance(reading_raw, Mapping) else {})
            )
            ts = _validate_rfc3339(fallback_timestamp) if fallback_timestamp else None
            ts_src = "caller.timestamp" if ts else None
            records.append(_normalize_core_receipt(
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
        elif doc.get("format") == CORE_RECEIPT_FORMAT:
            ts = _validate_rfc3339(fallback_timestamp) if fallback_timestamp else None
            ts_src = "caller.timestamp" if ts else None
            records.append(_normalize_core_receipt(
                start_index + len(records),
                doc,
                reading={},
                policy_doc=policy_doc,
                source_coordinate=coord,
                timestamp=ts,
                timestamp_source=ts_src,
                verified=verified,
            ))
        elif doc.get("format") == DIST_RECEIPT_FORMAT or "basis" in doc or "outcome" in doc:
            records.append(_normalize_dist_receipt(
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
    marks every record unverified."""
    verified = False
    if not unverified:
        if keys is None:
            raise UnverifiedEvidenceError(_not_verified_hint(f"{path} cannot be verified without pinned keys"))
        try:
            verify_floor_log(path, keys)
        except UnverifiedEvidenceError as error:
            raise UnverifiedEvidenceError(_not_verified_hint(str(error))) from None
        verified = True
    return load_receipt_jsonl(path, fallback_timestamp=fallback_timestamp, start_index=start_index, verified=verified)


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
        reading_raw = item.get("reading")
        if isinstance(reading_raw, str):
            reading = _decode_reading_bytes(bytes.fromhex(reading_raw))
        elif isinstance(reading_raw, Mapping):
            reading = dict(reading_raw)
        else:
            reading = {}
        ts: Optional[str] = None
        ts_src: Optional[str] = None
        if isinstance(item.get("time"), int) and not isinstance(item["time"], bool):
            ts, ts_src = _format_unix_seconds(item["time"]), "receipt.time"
        elif isinstance(item.get("time_us"), int) and not isinstance(item["time_us"], bool):
            ts, ts_src = _format_unix_us(item["time_us"]), "receipt.time_us"
        elif fallback_timestamp is not None:
            ts, ts_src = _validate_rfc3339(fallback_timestamp), "caller.timestamp"
        return _normalize_core_receipt(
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
    if item.get("format") == CORE_RECEIPT_FORMAT:
        ts = _validate_rfc3339(fallback_timestamp) if fallback_timestamp else None
        ts_src = "caller.timestamp" if ts else None
        return _normalize_core_receipt(
            index,
            item,
            reading=dict(item.get("reading_fields") or {}) if isinstance(item.get("reading_fields"), Mapping) else {},
            policy_doc=policy_doc,
            source_coordinate=f"receipt#{index}",
            timestamp=ts,
            timestamp_source=ts_src,
        )
    return _normalize_dist_receipt(
        index,
        item,
        source_coordinate=f"receipt#{index}",
        reading=item.get("reading") if isinstance(item.get("reading"), Mapping) else None,
        fallback_timestamp=fallback_timestamp,
    )


# ------------------------------------------------------------------ information point assessments

@dataclass(frozen=True)
class _PointAssessment:
    point_id: str
    point_title: str
    entry_id: str
    requirement_id: str
    description: str
    result: str
    message: str
    steps: Tuple[str, ...]
    confidence_level: Optional[str]
    payload: Dict[str, Any]


#: the reading of a call that changes files, as the agent's classifier asks its zone point about one
#: (prismpath/agent/classifier.py `zone_reach`); a test holds the two to the same answer
FILE_CHANGING_TOOLS = ("write_file", "delete_path")


def changes_files(reading: Mapping[str, Any]) -> bool:
    """Whether a reading is of a call that changes files: a write or a delete, or a mutating shell command."""
    tool = reading.get("tool")
    return tool in FILE_CHANGING_TOOLS or (tool == "run_command" and reading.get("command_class") == "mutating")


def _extract_point_assessments(rec: DecisionRecord) -> List[_PointAssessment]:
    """Build one assessment per zone or information point signal carried in `rec`."""
    out: List[_PointAssessment] = []
    reading = rec.reading

    # 1. The zone reading, for a call that changes files or a floor receipt that names a zone
    zone_fields = {k: reading[k] for k in CONTEXTCLOUD_FIELDS if k in reading}
    if rec.zone is not None:
        zone_fields["zone_name"] = rec.zone
    if rec.zone is not None or rec.engine_disagreements or (zone_fields and changes_files(reading)):
        reach = zone_fields.get("zone_reach")
        certainty = zone_fields.get("cc_certainty")
        disagreement_count = zone_fields.get("cc_engine_disagreement")
        # Context Cloud was asked when the line counts its questions, or the reading carries one of its answers
        asked = rec.zone_questions is not None or certainty in ("certain", "likely")
        has_disagreement = bool(rec.engine_disagreements) or (
            isinstance(disagreement_count, int) and not isinstance(disagreement_count, bool)
            and disagreement_count > 0 and reach != "none"
        )
        steps = []
        if reach is not None:
            steps.append("prismpath.agent.classifier:zone_reach")
        if rec.zone is not None:
            steps.append("prismpath.distribution.floor:ask")
        if asked:
            steps.append("prismpath.information.contextcloud:zone_reach")
        if reach == "unknown" or certainty == "unknown":
            res = "Unknown"
            msg = (
                f"Zone information point returned zone_reach={reach!r}"
                + (f", cc_certainty={certainty!r}" if certainty is not None else "")
                + "; reach into protected zones could not be determined."
            )
        elif reach == "protected" or has_disagreement:
            res = "Needs Review"
            parts = [f"zone_reach={reach!r}"]
            if certainty is not None:
                parts.append(f"cc_certainty={certainty!r}")
            if rec.engine_disagreements:
                parts.append(f"engine_disagreements={len(rec.engine_disagreements)}")
            msg = "Zone information point flagged protected reach or engine disagreement (" + ", ".join(parts) + ")."
        elif rec.zone is not None:
            res = "Needs Review"
            msg = (f"The action floor rule named the protected zone {rec.zone!r}; the receipt carries no zone_reach "
                   "of its own.")
        elif reach == "none" and rec.zone_questions is not None:
            res = "Passed"
            msg = (f"The zone point asked Context Cloud {rec.zone_questions} question(s) and reported "
                   "zone_reach='none' (no protected zone reached).")
        elif reach == "none":
            res = "Not Applicable"
            msg = ("No zone was declared, or no zone point that records its questions was asked, so zone_reach='none' "
                   "says only that nothing is protected; no zone was evaluated.")
        else:
            res = "Unknown"
            msg = f"Zone information point reported unrecognized zone_reach={reach!r}."
        if not steps:
            steps.append("prismpath.agent.classifier:zone_reach")
        confidence = _CC_CERTAINTY_TO_CONFIDENCE.get(certainty) if isinstance(certainty, str) else None
        payload: Dict[str, Any] = dict(zone_fields)
        if rec.zone_questions is not None:
            payload["zone_questions"] = rec.zone_questions
        if rec.engine_disagreements:
            payload["engine_disagreements"] = [dict(d) for d in rec.engine_disagreements]
        out.append(_PointAssessment(
            point_id="prismpath-ip-contextcloud",
            point_title="PrismPath Context Cloud Zone Information Point",
            entry_id="zone-reach",
            requirement_id=f"receipt-{rec.index}:zone-reach",
            description="Evaluate whether the proposed change reaches code in the owner's protected zones.",
            result=res,
            message=msg,
            steps=tuple(steps),
            confidence_level=confidence,
            payload=payload,
        ))

    # 2. ProtectedFacts
    pf_fields = {k: reading[k] for k in PROTECTEDFACTS_FIELDS if k in reading}
    if pf_fields:
        if any(v is True for v in pf_fields.values()):
            res = "Needs Review"
            msg = f"ProtectedFacts flagged protected symbol impact ({pf_fields})."
        elif all(v is False for v in pf_fields.values()):
            res = "Passed"
            msg = f"ProtectedFacts reported no protected symbol impact ({pf_fields})."
        else:
            res = "Unknown"
            msg = f"ProtectedFacts returned non-boolean value ({pf_fields})."
        out.append(_PointAssessment(
            point_id="prismpath-ip-protectedfacts",
            point_title="PrismPath ProtectedFacts Information Point",
            entry_id="protected-facts",
            requirement_id=f"receipt-{rec.index}:protected-facts",
            description="Evaluate whether the edit touches or adds references to protected symbols.",
            result=res,
            message=msg,
            steps=("prismpath.information.protectedfacts:facts",),
            confidence_level=None,
            payload=pf_fields,
        ))

    # 3. ParseFacts
    parse_fields = {k: reading[k] for k in PARSEFACTS_FIELDS if k in reading}
    if parse_fields:
        bp = parse_fields.get("behaviour_preserving")
        ek = parse_fields.get("edit_kind")
        if bp is True:
            res = "Passed"
            msg = f"ParseFacts classified the edit as behaviour preserving ({parse_fields})."
        elif bp is False:
            res = "Needs Review"
            msg = f"ParseFacts classified the edit as behaviour changing ({parse_fields})."
        elif ek in ("comment", "docstring", "type_annotation", "whitespace"):
            res = "Passed"
            msg = f"ParseFacts classified edit_kind={ek!r}."
        elif ek == "code":
            res = "Needs Review"
            msg = "ParseFacts classified edit_kind='code'."
        else:
            res = "Unknown"
            msg = f"ParseFacts returned unrecognized fields ({parse_fields})."
        out.append(_PointAssessment(
            point_id="prismpath-ip-parsefacts",
            point_title="PrismPath ParseFacts Information Point",
            entry_id="parse-facts",
            requirement_id=f"receipt-{rec.index}:parse-facts",
            description="Classify the syntactic edit kind and whether it is behaviour preserving.",
            result=res,
            message=msg,
            steps=("prismpath.information.parsefacts:facts",),
            confidence_level=None,
            payload=parse_fields,
        ))

    # 4. ProjectTests
    pt_fields = {k: reading[k] for k in PROJECTTESTS_FIELDS if k in reading}
    if pt_fields:
        tp = pt_fields.get("tests_pass")
        if tp == "true":
            res, msg = "Passed", "ProjectTests reported tests_pass='true'."
        elif tp == "false":
            res, msg = "Failed", "ProjectTests reported tests_pass='false'."
        elif tp == "not_run":
            res, msg = "Not Run", "ProjectTests reported tests_pass='not_run'."
        else:
            res, msg = "Unknown", f"ProjectTests reported unrecognized tests_pass={tp!r}."
        out.append(_PointAssessment(
            point_id="prismpath-ip-projecttests",
            point_title="PrismPath ProjectTests Information Point",
            entry_id="project-tests",
            requirement_id=f"receipt-{rec.index}:project-tests",
            description="Report whether the project's test suite passed on the proposed change.",
            result=res,
            message=msg,
            steps=("prismpath.information.projecttests:facts",),
            confidence_level=None,
            payload=pt_fields,
        ))

    return out


# ------------------------------------------------------------------ EnforcementLog + EvaluationLog export

def _require_timestamp(rec: DecisionRecord, *, what: str) -> str:
    if rec.timestamp is not None:
        return rec.timestamp
    raise MissingTimestampError(
        f"receipt {rec.index} ({rec.receipt_format}) has no timestamp for {what}; "
        "PrismPath core-receipt/1 carries no per-decision clock, so seal the run "
        "(receipts.roots.jsonl time_us) or pass an explicit timestamp"
    )


def _policy_ref_for(rec: DecisionRecord, attested: Iterable[str] = ()) -> Tuple[str, Dict[str, Any]]:
    """The mapping reference of the policy image a receipt names. It says signed only when the export checked the
    authority's signature over that image (`attested`, the image hashes of verified runs); a floor log's seal and
    an unverified export check no image signature."""
    if rec.image_sha256:
        ref_id = f"prismpath-policy-{rec.image_sha256[:16]}"
        if rec.image_sha256 in set(attested):
            return ref_id, {
                "id": ref_id,
                "title": "PrismPath Signed Policy Image",
                "version": rec.image_sha256,
                "description": (f"Policy image SHA-256 {rec.image_sha256}, whose authority signature the export "
                                "checked under the pinned key"),
            }
        return ref_id, {
            "id": ref_id,
            "title": "PrismPath Policy Image",
            "version": rec.image_sha256,
            "description": (f"Policy image SHA-256 {rec.image_sha256}, as the receipt names it; the export did not "
                            "check a signature over it"),
        }
    ref_id = "prismpath-policy-unidentified"
    return ref_id, {
        "id": ref_id,
        "title": "PrismPath Policy (no policy hash in receipt)",
        "version": "unknown",
    }


UNVERIFIED_MARK = "Unverified: the export did not verify this receipt. "


def _marked(rec: DecisionRecord, text: str) -> str:
    """`text`, opened with the unverified mark when the export did not verify `rec`."""
    return text if rec.verified else UNVERIFIED_MARK + text


def _action_steps_for(rec: DecisionRecord) -> List[str]:
    held = {"gateway": ["prismpath.gateway.proxy:Gateway.decide"],
            "mcp-proxy": ["prismpath.agent.mcp_proxy:Governor.decide"]}.get(rec.held_at or "", [])
    if rec.basis == "operator":
        return ["prismpath.distribution.pep:_apply_answer"]
    if rec.basis == "floor":
        return ["prismpath.distribution.floor:ask"]
    if rec.decider == "python":
        return held + ["prismpath.kernel.core_reference:python_reading"]
    return held + [f"prismpath.decider:{rec.decider}"]


def _method_for(rec: DecisionRecord, policy_ref_id: str) -> Dict[str, Any]:
    remarks_parts: List[str] = []
    if rec.basis == "operator":
        entry_id = "operator-answer"
        if rec.operator_answer_id:
            remarks_parts.append(f"answer={rec.operator_answer_id}")
        if rec.answered_receipt_sha256:
            remarks_parts.append(f"answers={rec.answered_receipt_sha256}")
    elif rec.basis == "floor":
        entry_id = f"floor:{rec.floor_rule}" if rec.floor_rule else "floor"
        if rec.cause:
            remarks_parts.append(f"cause={rec.cause}")
    elif rec.policy_rule_index is not None:
        entry_id = f"rule:{rec.policy_rule_index}"
        if rec.policy_rule is not None:
            remarks_parts.append(f"target={rec.policy_rule.get('target')}")
            remarks_parts.append(f"when={_format_when(rec.policy_rule.get('when'))}")
    elif rec.decision_kind == "refuse":
        entry_id = f"core-refusal:{rec.cause}" if rec.cause else "core-refusal"
    elif rec.target:
        entry_id = f"target:{rec.target}"
    else:
        entry_id = "undetermined"

    if rec.cause and f"cause={rec.cause}" not in remarks_parts:
        remarks_parts.append(
            f"cause={rec.cause}" + (f" (code {rec.cause_code})" if rec.cause_code is not None else "")
        )
    method: Dict[str, Any] = {"reference-id": policy_ref_id, "entry-id": entry_id}
    if remarks_parts:
        method["remarks"] = "; ".join(remarks_parts)
    return method


def _reading_summary(reading: Mapping[str, Any]) -> str:
    if not reading:
        return "no decoded reading fields"
    parts = [f"{k}={json.dumps(reading[k])}" for k in sorted(reading)]
    return ", ".join(parts)


def _policy_assessment_result(rec: DecisionRecord) -> Tuple[str, str]:
    """Return `(gemara_result, message)` for the policy decision itself.

    The assessment is of the call against the PrismPath policy rule that decided it, so a refusal is the rule
    holding and is Passed. Failed is never written for a refusal: the session that asked was governed correctly."""
    rule_desc = (
        f"rule {rec.policy_rule_index} (when {_format_when(rec.policy_rule.get('when'))} -> {rec.target})"
        if rec.policy_rule_index is not None and rec.policy_rule is not None
        else (f"floor rule {rec.floor_rule}" if rec.floor_rule else f"target={rec.target}")
    )
    cause_desc = (
        f"cause {rec.cause} (code {rec.cause_code})"
        if rec.cause is not None and rec.cause_code is not None
        else (f"cause {rec.cause}" if rec.cause is not None else "no refusal cause")
    )
    reading_desc = _reading_summary(rec.reading)

    if rec.basis == "operator":
        if rec.decision_kind == "allow":
            return (
                "Needs Review",
                f"Operator answer {rec.operator_answer_id or 'unnamed'} allowed escalated receipt "
                f"{rec.answered_receipt_sha256 or 'unnamed'} ({reading_desc}).",
            )
        if rec.decision_kind == "refuse":
            return (
                "Passed",
                f"Operator answer {rec.operator_answer_id or 'unnamed'} refused escalated receipt "
                f"{rec.answered_receipt_sha256 or 'unnamed'} ({reading_desc}).",
            )
        return ("Unknown", f"Operator answer outcome could not be determined ({reading_desc}).")

    if rec.basis == "floor":
        would_outcome = rec.would.get("outcome") if isinstance(rec.would, Mapping) else None
        if rec.decision_kind == "allow":
            if would_outcome is not None and would_outcome != "allow":
                return (
                    "Needs Review",
                    f"Release policy would have answered {would_outcome!r}, overridden by action floor "
                    f"{rule_desc} ({cause_desc}; {reading_desc}).",
                )
            return ("Passed", f"Action floor and release allowed via {rule_desc} ({reading_desc}).")
        if rec.decision_kind == "escalate":
            return ("Needs Review", f"Action floor escalated via {rule_desc} ({cause_desc}; {reading_desc}).")
        if rec.decision_kind == "refuse":
            return ("Passed", f"Action floor refused via {rule_desc} ({cause_desc}; {reading_desc}); the refusal is "
                              "the rule holding.")
        return ("Unknown", f"Action floor outcome could not be determined ({reading_desc}).")

    if rec.decision_kind == "refuse":
        extra = ""
        if rec.field:
            extra += f", field={rec.field}"
        if rec.reason:
            extra += f", reason={rec.reason}"
        return ("Passed", f"Policy refused via {rule_desc} with {cause_desc}{extra}; the refusal is the rule holding, "
                          f"and the EnforcementLog records it as Enforced; reading: {reading_desc}.")

    if rec.decision_kind == "escalate":
        return ("Needs Review", f"Policy escalated via {rule_desc} with {cause_desc}; reading: {reading_desc}.")

    if rec.decision_kind == "allow":
        if rec.mark == "held":
            return (
                "Needs Review",
                f"Policy allowed via {rule_desc} while holding an expired release (mark=held); reading: {reading_desc}.",
            )
        if rec.uncovered:
            return (
                "Needs Review",
                f"Policy allowed via {rule_desc} in a run with uncovered flags {', '.join(rec.uncovered)}; reading: {reading_desc}.",
            )
        return ("Passed", f"Policy allowed via {rule_desc}; reading: {reading_desc}.")

    return ("Unknown", f"Decision outcome could not be determined ({cause_desc}); reading: {reading_desc}.")


def _choose_disposition(
    rec: DecisionRecord,
    policy_result: str,
    point_assessments: Sequence[_PointAssessment],
) -> Tuple[str, List[Dict[str, Any]], str]:
    """Choose the honest Gemara `#Disposition`, any `#ArtifactMapping` exceptions, and rationale."""
    all_results = [policy_result] + [p.result for p in point_assessments]
    exceptions: List[Dict[str, Any]] = []

    if rec.basis == "operator":
        if rec.decision_kind == "allow":
            remarks = (
                f"operator.answer envelope {rec.operator_answer_id or 'unnamed'} "
                f"allowed escalated receipt {rec.answered_receipt_sha256 or 'unnamed'}, as the floor receipt names it"
            )
            exceptions.append({"reference-id": "prismpath-operator-answer", "remarks": remarks})
            return "Tolerated", exceptions, remarks
        if rec.decision_kind == "refuse":
            return "Enforced", [], f"Operator answer {rec.operator_answer_id or 'unnamed'} refused escalated request."
        return "Undetermined", [], "Operator answer outcome is neither allow nor refuse."

    if rec.decision_kind == "refuse":
        return (
            "Enforced",
            [],
            f"Refused by policy ({rec.cause or 'uncoded refusal'})"
            + (f", cause code {rec.cause_code}" if rec.cause_code is not None else ""),
        )

    if rec.basis == "floor" and rec.decision_kind == "allow":
        would_outcome = rec.would.get("outcome") if isinstance(rec.would, Mapping) else None
        if would_outcome is not None and would_outcome != "allow":
            remarks = (
                f"Action floor {rec.floor_rule or 'rule'} (policy {rec.image_sha256 or 'unknown'}) "
                f"overrode release outcome {would_outcome!r}"
                + (f" for zone {rec.zone}" if rec.zone else "")
            )
            exceptions.append({"reference-id": "prismpath-action-floor", "remarks": remarks})
            return "Tolerated", exceptions, remarks

    if rec.decision_kind == "escalate" and rec.held_at is not None:
        return (
            "Enforced",
            [],
            f"Escalation ({rec.cause}) was held at {HOLDING_POINT_NAMES[rec.held_at]}, which asks no person and answers "
            "an escalated request by refusing to forward it, so the request never reached the resource.",
        )

    if rec.decision_kind == "escalate":
        outcome = rec.owner_outcome
        if outcome is not None and outcome.get("outcome") in ("ran", "failed"):
            checked = (
                "the export checked the outcome line against its receipt and the outcome chain"
                if rec.verified else "the export did not verify the outcome line"
            )
            remarks = (
                f"Ran after an escalation, approval inferred from the outcome event and not recorded (receipt "
                f"{rec.index}, cause={rec.cause}, outcome={outcome['outcome']}, "
                f"source={outcome.get('source', 'unknown')}"
                + (f", tool_use_id={rec.tool_use_id}" if rec.tool_use_id else "")
                + (f", outcome_sha256={outcome['sha256']}" if outcome.get("sha256") else "")
                + f"); {checked}, and no record of a person's answer exists"
            )
            exceptions.append({"reference-id": "prismpath-outcome-record", "remarks": remarks})
            return "Tolerated", exceptions, remarks
        if outcome is not None:
            return (
                "Undetermined",
                [],
                f"Escalation ({rec.cause}) ended with {outcome.get('outcome')!r}; "
                "PrismPath cannot distinguish a declined prompt from an approved call that did not run.",
            )
        return (
            "Undetermined",
            [],
            f"Escalation ({rec.cause}) has no recorded owner approval or operator answer.",
        )

    if rec.decision_kind == "allow":
        if all(r in ("Passed", "Not Applicable") for r in all_results):
            return "Clear", [], "Policy allowed the call and every cited assessment passed."
        non_passed = [
            f"policy={policy_result}" if policy_result != "Passed" else None,
            *[f"{p.entry_id}={p.result}" for p in point_assessments if p.result not in ("Passed", "Not Applicable")],
        ]
        non_passed_str = ", ".join(x for x in non_passed if x)
        if any(r in ("Unknown", "Not Run") for r in all_results):
            return (
                "Undetermined",
                [],
                f"Policy allowed the call, but Gemara Clear requires every cited assessment to be Passed; "
                f"honest disposition is Undetermined because {non_passed_str}.",
            )
        if rec.mark == "held":
            remarks = "Allowed under an expired release held by deployment expiry setting (mark=held)"
            exceptions.append({"reference-id": "prismpath-expiry-hold", "remarks": remarks})
            return (
                "Tolerated",
                exceptions,
                f"Policy allowed the call, but Clear cannot be asserted because {non_passed_str}; {remarks}.",
            )
        if rec.uncovered:
            remarks = f"Allowed in a run with flags not covered by the signed policy: {', '.join(rec.uncovered)}"
            exceptions.append({"reference-id": "prismpath-uncovered-flags", "remarks": remarks})
            return (
                "Tolerated",
                exceptions,
                f"Policy allowed the call, but Clear cannot be asserted because {non_passed_str}; {remarks}.",
            )
        return (
            "Tolerated",
            [],
            f"Policy allowed the call despite non-passing findings ({non_passed_str}); "
            "Gemara Clear cannot be asserted because not all cited assessments passed.",
        )

    return "Undetermined", [], f"Decision outcome {rec.decision_kind!r} could not be classified."


def export_records(
    records: Sequence[Union[DecisionRecord, Mapping[str, Any]]],
    *,
    target_id: str,
    target_name: Optional[str] = None,
    crosswalk: Optional[Mapping[str, Any]] = None,
    crosswalk_path: Optional[Union[str, Path]] = None,
    policy_doc: Optional[Mapping[str, Any]] = None,
    fallback_timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Export normalized decision records as Gemara `#EnforcementLog`, `#EvaluationLog`, and `#MappingDocument`.

    Returns `{"enforcement_log": ..., "evaluation_log": ..., "mapping_document": ...}`.
    `mapping_document` is `None` if no crosswalk is loaded or no cause codes appear in the records.
    """
    normalized = [
        rec if isinstance(rec, DecisionRecord) else record_from_dict(
            rec, index=idx, policy_doc=policy_doc, fallback_timestamp=fallback_timestamp
        )
        for idx, rec in enumerate(records)
    ]
    if not normalized:
        raise GemaraExportError("cannot build a Gemara EnforcementLog or EvaluationLog from zero receipts")

    cw = dict(crosswalk) if crosswalk is not None else load_crosswalk(crosswalk_path)
    safe_target = _safe_id(target_id)
    eval_log_id = f"prismpath-evaluation-{safe_target}"
    enf_log_id = f"prismpath-enforcement-{safe_target}"

    # Track mapping references cleanly with unique IDs.
    eval_refs: Dict[str, Dict[str, Any]] = {}
    enf_refs: Dict[str, Dict[str, Any]] = {}
    source_ref_id = f"prismpath-source-{safe_target}"
    source_ref = {
        "id": source_ref_id,
        "title": f"PrismPath Evidence Source ({target_id})",
        "version": normalized[0].receipt_format,
        "description": "Read only PrismPath run journal, sealed receipts, or floor receipt log",
    }
    eval_refs[source_ref_id] = source_ref

    # Group ControlEvaluations by (control_ref_id, control_entry_id) in deterministic order.
    control_groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    # Deduplicated evidence items by id so reuse across assessments is guaranteed identical.
    evidence_registry: Dict[str, Dict[str, Any]] = {}

    def _register_evidence(item: Dict[str, Any]) -> Dict[str, Any]:
        ev_id = item["id"]
        if ev_id not in evidence_registry:
            evidence_registry[ev_id] = item
        return evidence_registry[ev_id]

    def _add_assessment(
        control_ref_id: str,
        control_entry_id: str,
        control_name: str,
        control_remarks: Optional[str],
        assessment_log: Dict[str, Any],
    ) -> None:
        key = (control_ref_id, control_entry_id)
        if key not in control_groups:
            ctrl: Dict[str, Any] = {"reference-id": control_ref_id, "entry-id": control_entry_id}
            if control_remarks:
                ctrl["remarks"] = control_remarks
            control_groups[key] = {
                "name": control_name,
                "control": ctrl,
                "assessment-logs": [],
            }
        control_groups[key]["assessment-logs"].append(assessment_log)

    actions: List[Dict[str, Any]] = []
    referenced_cause_codes: List[int] = []
    timestamps_seen: List[str] = []

    attested = {rec.image_sha256 for rec in normalized if rec.image_attested and rec.image_sha256}
    unverified_count = sum(1 for rec in normalized if not rec.verified)
    if unverified_count:
        verification_note = (
            f" Not verified: {unverified_count} of {len(normalized)} receipt(s) were exported without verification, "
            "and every entry from them opens with the word Unverified."
        )
    else:
        verification_note = " Every receipt was verified before export."

    for rec in normalized:
        policy_ref_id, policy_ref = _policy_ref_for(rec, attested)
        eval_refs[policy_ref_id] = policy_ref
        enf_refs[policy_ref_id] = policy_ref

        action_start = _require_timestamp(rec, what="ActionResult.start")
        timestamps_seen.append(action_start)

        # Build reusable receipt and reading evidence items for this receipt.
        # The receipt is carried inline, which Gemara trusts as far as the log around it. A digest would have to cover
        # the whole octet stream of a source file, so the receipt's own hash goes in the description instead.
        receipt_ev = _register_evidence({
            "id": f"ev-receipt-{rec.index}",
            "type": rec.receipt_format,
            "collected-at": action_start,
            "description": (
                f"PrismPath receipt {rec.index}, read from {rec.source_coordinate}; the SHA-256 of its canonical "
                f"canon/2 bytes is {rec.receipt_sha256}"
                + (f" (timestamp from {rec.timestamp_source})" if rec.timestamp_source else "")
            ),
            "payload": dict(rec.receipt_doc) if rec.receipt_doc is not None else {"sha256": rec.receipt_sha256},
            "source": {
                "reference-id": source_ref_id,
                "coordinate": rec.source_coordinate,
                "media-type": "application/json",
            },
        })
        reading_ev: Optional[Dict[str, Any]] = None
        if rec.reading:
            reading_ev = _register_evidence({
                "id": f"ev-reading-{rec.index}",
                "type": "prismpath.reading",
                "collected-at": action_start,
                "description": f"Decoded PrismPath reading fields for receipt {rec.index}",
                "payload": dict(rec.reading),
                "source": {
                    "reference-id": source_ref_id,
                    "coordinate": rec.source_coordinate,
                    "media-type": "application/json",
                },
            })

        point_assessments = _extract_point_assessments(rec)
        policy_result, policy_message = _policy_assessment_result(rec)
        policy_message = _marked(rec, policy_message)

        # The cause codes this log names, for the MappingDocument. The crosswalk to NIST SP 800-53 stays there and
        # out of the logs: a call is evaluated against its PrismPath policy rule only.
        if rec.cause_code is not None:
            referenced_cause_codes.append(rec.cause_code)
        elif rec.cause is not None:
            found_code = causes.code(rec.cause)
            if found_code is not None:
                referenced_cause_codes.append(found_code)

        method = _method_for(rec, policy_ref_id)
        # No `plan` is written. A Gemara assessment plan needs a layer 2 requirement, which PrismPath has none of, so the
        # rule that decided the call is cited once, as the action's enforcement method, and never as a plan.

        action_findings: List[Dict[str, Any]] = []
        base_evidence = [receipt_ev] + ([reading_ev] if reading_ev is not None else [])

        req_entry_id = f"receipt-{rec.index}:{method['entry-id']}"
        assess_log = {
            "requirement": {
                "reference-id": policy_ref_id,
                "entry-id": req_entry_id,
            },
            "description": f"PrismPath policy evaluation for receipt {rec.index}.",
            "result": policy_result,
            "message": policy_message,
            "applicability": [rec.receipt_format],
            "steps": _action_steps_for(rec),
            "evidence": list(base_evidence),
        }
        if policy_result not in ("Not Run", "Unknown", "Not Applicable") or rec.timestamp_source in ("receipt.time", "receipt.time_us"):
            assess_log["start"] = action_start
        _add_assessment(
            policy_ref_id,
            method["entry-id"],
            f"PrismPath policy {method['entry-id']}",
            None,
            assess_log,
        )
        action_findings.append({
            "result": policy_result,
            "requirement": {
                "reference-id": policy_ref_id,
                "entry-id": req_entry_id,
            },
            "log": {
                "reference-id": eval_log_id,
                "entry-id": req_entry_id,
            },
        })

        # Add every zone or information point reading assessment for this receipt.
        for pt in point_assessments:
            ip_ref = {
                "id": pt.point_id,
                "title": pt.point_title,
                "version": rec.receipt_format,
            }
            eval_refs[pt.point_id] = ip_ref
            enf_refs[pt.point_id] = ip_ref

            pt_ev = _register_evidence({
                "id": f"ev-{pt.entry_id}-{rec.index}",
                "type": f"prismpath.information.{pt.entry_id}",
                "collected-at": action_start,
                "description": f"{pt.point_title} reading carried in receipt {rec.index}",
                "payload": dict(pt.payload),
                "source": {
                    "reference-id": source_ref_id,
                    "coordinate": rec.source_coordinate,
                    "media-type": "application/json",
                },
            })
            pt_assess: Dict[str, Any] = {
                "requirement": {
                    "reference-id": pt.point_id,
                    "entry-id": pt.requirement_id,
                },
                    "description": pt.description,
                "result": pt.result,
                "message": _marked(rec, pt.message),
                "applicability": [rec.receipt_format],
                "steps": list(pt.steps),
                "evidence": [pt_ev, receipt_ev],
            }
            if pt.confidence_level is not None:
                pt_assess["confidence-level"] = pt.confidence_level
            if pt.result not in ("Not Run", "Unknown", "Not Applicable") or rec.timestamp_source in ("receipt.time", "receipt.time_us"):
                pt_assess["start"] = action_start

            _add_assessment(pt.point_id, pt.entry_id, pt.point_title, None, pt_assess)
            if pt.result == "Not Applicable":
                # an assessment that did not apply is in the EvaluationLog and does not justify the action
                continue
            action_findings.append({
                "result": pt.result,
                "requirement": {
                    "reference-id": pt.point_id,
                    "entry-id": pt.requirement_id,
                },
                    "log": {
                    "reference-id": eval_log_id,
                    "entry-id": pt.requirement_id,
                },
            })

        disposition, exceptions, disp_note = _choose_disposition(rec, policy_result, point_assessments)
        for exc in exceptions:
            ref_id = exc["reference-id"]
            if ref_id not in enf_refs:
                enf_refs[ref_id] = _exception_reference(ref_id)

        ts_note = ""
        if rec.timestamp_source == "run.root.time_us":
            ts_note = " [start is the signed run root time_us; core-receipt/1 carries no per-decision clock]"
        elif rec.timestamp_source == "caller.timestamp":
            ts_note = " [start is caller-supplied export timestamp; unsealed receipt carries no clock]"

        justification: Dict[str, Any] = {"assessments": action_findings}
        if exceptions:
            justification["exceptions"] = exceptions

        action_obj: Dict[str, Any] = {
            "disposition": disposition,
            "method": method,
            "message": _marked(rec, f"Receipt {rec.index}: {disp_note} ({_reading_summary(rec.reading)}){ts_note}"),
            "start": action_start,
            "steps": _action_steps_for(rec),
            "justification": justification,
        }
        actions.append(action_obj)

    # Finalize ControlEvaluation aggregate results and messages.
    evaluations: List[Dict[str, Any]] = []
    for group in control_groups.values():
        logs = group["assessment-logs"]
        agg = _aggregate_result(item["result"] for item in logs)
        evaluations.append({
            "name": group["name"],
            "control": group["control"],
            "result": agg,
            "message": f"{len(logs)} assessment(s) evaluated with aggregate result {agg}.",
            "assessment-logs": logs,
        })

    eval_agg = _aggregate_result(ev["result"] for ev in evaluations)
    enf_agg = _aggregate_disposition([act["disposition"] for act in actions])

    target_obj: Dict[str, Any] = {
        "id": safe_target,
        "name": target_name or f"PrismPath {target_id}",
        "type": "Software",
    }

    eval_meta: Dict[str, Any] = {
        "id": eval_log_id,
        "type": EVALUATION_LOG_TYPE,
        "gemara-version": GEMARA_VERSION,
        "description": (
            f"Gemara EvaluationLog exported read only from PrismPath evidence for {target_id} "
            f"({len(normalized)} receipt(s))." + verification_note
        ),
        "author": _author(),
        "mapping-references": [eval_refs[k] for k in sorted(eval_refs)],
    }
    if timestamps_seen:
        eval_meta["date"] = max(timestamps_seen)

    evaluation_log: Dict[str, Any] = {
        "metadata": eval_meta,
        "result": eval_agg,
        "target": dict(target_obj),
        "evaluations": evaluations,
    }

    enf_refs[eval_log_id] = {
        "id": eval_log_id,
        "title": f"PrismPath Gemara EvaluationLog ({target_id})",
        "version": eval_meta.get("date", GEMARA_VERSION),
    }

    enf_meta: Dict[str, Any] = {
        "id": enf_log_id,
        "type": ENFORCEMENT_LOG_TYPE,
        "gemara-version": GEMARA_VERSION,
        "description": (
            f"Gemara EnforcementLog (experimental upstream schema) exported read only from "
            f"PrismPath evidence for {target_id} ({len(actions)} action(s))." + verification_note
        ),
        "author": _author(),
        "mapping-references": [enf_refs[k] for k in sorted(enf_refs)],
    }
    if timestamps_seen:
        enf_meta["date"] = max(timestamps_seen)

    enforcement_log: Dict[str, Any] = {
        "metadata": enf_meta,
        "disposition": enf_agg,
        "target": dict(target_obj),
        "actions": actions,
    }

    mapping_document: Optional[Dict[str, Any]] = None
    if cw.get("entries") and referenced_cause_codes:
        valid_codes = [c for c in sorted(set(referenced_cause_codes)) if str(c) in cw["entries"]]
        if valid_codes:
            mapping_document = export_cause_mapping(cw, cause_codes=valid_codes)

    return {
        "enforcement_log": enforcement_log,
        "evaluation_log": evaluation_log,
        "mapping_document": mapping_document,
    }


def _exception_reference(ref_id: str) -> Dict[str, Any]:
    descriptions = {
        "prismpath-outcome-record": (
            "PrismPath Outcome Record",
            "Outcome line in outcomes.jsonl bound to an escalated receipt. It records that the call ran or failed. "
            "A person's approval is inferred from it and is not recorded anywhere",
        ),
        "prismpath-operator-answer": (
            "PrismPath Operator Answer",
            "operator.answer envelope named by a floor receipt, allowing a single escalated request. The export "
            "reads the receipt that names it and does not check the envelope's signature",
        ),
        "prismpath-action-floor": (
            "PrismPath Installed Action Floor",
            "Engineer signed action floor set overriding the release policy within its signed rate",
        ),
        "prismpath-expiry-hold": (
            "PrismPath Expiry Hold Setting",
            "PEP provisioned to hold an expired release rather than lapse",
        ),
        "prismpath-uncovered-flags": (
            "PrismPath Uncovered Run Flags",
            "Launcher flags not covered by the signed policy image",
        ),
    }
    title, desc = descriptions.get(ref_id, (ref_id, "PrismPath exception source"))
    return {"id": ref_id, "title": title, "version": "1", "description": desc}


def export_run(
    run_dir: Union[str, Path],
    *,
    keys: Optional[Union[str, Path]] = None,
    unverified: bool = False,
    floor_log: Optional[Union[str, Path]] = None,
    crosswalk_path: Optional[Union[str, Path]] = None,
    fallback_timestamp: Optional[str] = None,
    people_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Read only export of a PrismPath run directory (and optional floor log) to Gemara JSON documents.

    Both are verified first under the keys pinned in `keys`, and evidence that does not verify exports nothing
    (`UnverifiedEvidenceError`). `unverified=True` skips the checks and marks every entry unverified. With
    `people_path`, the people file of the release, the bundle also holds the run's `audit_log` (`export_audit`),
    which an unverified export never has."""
    if people_path is not None and unverified:
        raise UnverifiedEvidenceError(NO_UNVERIFIED_AUDIT)
    report: Dict[str, Any] = {}
    target_id, records = load_run_records(
        run_dir, keys=keys, unverified=unverified, fallback_timestamp=fallback_timestamp, report=report)
    run_records = list(records)
    if floor_log is not None:
        extra = load_floor_log(
            floor_log,
            keys=keys,
            unverified=unverified,
            fallback_timestamp=fallback_timestamp,
            start_index=len(records),
        )
        records.extend(extra)
    bundle = export_records(
        records,
        target_id=target_id,
        crosswalk_path=crosswalk_path,
        fallback_timestamp=fallback_timestamp,
    )
    if people_path is not None:
        bundle["audit_log"] = export_audit(run_dir, run_records, bundle, report, read_people(people_path))
    return bundle


def export_floor_log(
    floor_log: Union[str, Path],
    *,
    keys: Optional[Union[str, Path]] = None,
    unverified: bool = False,
    target_id: Optional[str] = None,
    crosswalk_path: Optional[Union[str, Path]] = None,
    fallback_timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Read only export of a `FloorLog` (`floor-receipts.jsonl`) to Gemara JSON documents, verified first like
    `export_run`."""
    path = Path(floor_log)
    records = load_floor_log(path, keys=keys, unverified=unverified, fallback_timestamp=fallback_timestamp)
    tid = target_id or (records[0].case_id if records else path.stem)
    return export_records(
        records,
        target_id=tid,
        crosswalk_path=crosswalk_path,
        fallback_timestamp=fallback_timestamp,
    )


# ------------------------------------------------------------------ Policy, one per signed release

PEOPLE_SUFFIX = ".people.json"
PEOPLE_FORMAT = "prismpath.gemara-people/1"
ACTOR_TYPES = ("Human", "Group", "Software", "Software Assisted")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
# The refusals the reference kernel gives before any rule of the image (prismpath/kernel/core_reference.py): a
# reading that does not read, one that is not an object, one outside the fields' contract, and one no rule matches.
# A test holds this list to the kernel's source.
KERNEL_REFUSALS = ("reading:not-canonical", "reading:unreadable", "reading:not-object", "route:contract-violation",
                   "route:no-matching-edge")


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


def _policy_methods(policy_doc: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """One enforcement method per method id a log of a receipt decided under this image can name: each rule
    (`rule:N`), each refusal the kernel gives before any rule (`core-refusal:<cause>`), each target of a decision
    whose rule the export could not attribute (`target:<target>`), and `undetermined`."""
    methods: List[Dict[str, Any]] = []
    rules = policy_doc.get("rules") if isinstance(policy_doc.get("rules"), list) else []
    for idx, rule in enumerate(rules):
        methods.append({
            "id": f"rule:{idx}", "type": "Gate", "mode": "Automated", "required": True,
            "description": f"Rule {idx} of the policy image, first match wins: when {_format_when(rule.get('when'))} "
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
    image_sha = _sha256_hex(release.image)
    policy_doc = canon2.loads(release.image)
    policy_id = f"prismpath-policy-{image_sha[:16]}"
    in_scope: Dict[str, List[str]] = {"technologies": [f"PrismPath {target} enforcement point"
                                                       for target in manifest.targets]}
    hosts: List[str] = []
    if "egress_hosts" in release.files:
        loaded = kinds.load_canonical(release.files["egress_hosts"], "egress.hosts")
        hosts = [str(host) for host in loaded] if isinstance(loaded, list) else []
    in_scope["technologies"] += [f"egress host {host}" for host in hosts]
    protected: List[str] = []
    if "zones" in release.files:
        protected += list(kinds.read_zones(release.files["zones"]).get("protected", []))
    cc_protected = manifest.get("cc_protected")
    if isinstance(cc_protected, (list, tuple)):
        protected += [str(name) for name in cc_protected]
    if protected:
        in_scope["sensitivity"] = [f"protected code {name}" for name in sorted(set(protected))]
    not_before = _format_unix_seconds(release.not_before)
    expires = _format_unix_seconds(release.expires)
    description = manifest.description or (
        f"Release {manifest.id} of stream {manifest.stream}, sequence {manifest.seq}."
    )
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
                f"{release.key_id}, checked by the export as dist seal checks it."
            ),
            "author": people["author"],
            "mapping-references": [{
                "id": "prismpath-manifest",
                "title": f"PrismPath policy manifest {path.name}",
                "version": release.manifest_sha256,
                "description": f"The signed manifest of stream {manifest.stream} at sequence {manifest.seq}",
            }],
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
        "adherence": {"enforcement-methods": _policy_methods(policy_doc)},
    }


# ------------------------------------------------------------------ AuditLog, one per verified run

NO_UNVERIFIED_AUDIT = ("no AuditLog is made from evidence that was not verified; name the pinned keys with --keys and "
                       "leave out --unverified")
AUDITOR_ROLE = "auditor"
_DISPOSITION_PHRASES = {
    "Enforced": "refused or held, so the rule held",
    "Clear": "allowed, with every cited assessment passed",
    "Tolerated": "tolerated, which the EnforcementLog explains for each action, such as an escalation that ran with "
                 "an approval inferred from its outcome line",
    "Undetermined": "not settled, such as an escalation with no recorded outcome",
}
COMPLETENESS_WITNESSED = (
    "The record holds only what reached a receipt. A witness the reader pinned cosigned this run's root statement, so "
    "a cut after the witness saw the root would show.")
COMPLETENESS_UNWITNESSED = (
    "The record holds only what reached a receipt. No witness the reader pinned cosigned this run's root statement, "
    "so a cut together with its seal files is not detectable from this record.")
RETENTION_NOT_STATED = ("Retention is not stated, because no Policy carries a retention obligation yet, so no "
                        "evidence item names one.")


def document_bytes(doc: Mapping[str, Any]) -> bytes:
    """The bytes the export writes for one Gemara document: indented JSON with sorted keys and a closing newline. An
    AuditLog cites a log by the digest of these bytes."""
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _audit_people(people: Mapping[str, Any]) -> Dict[str, Any]:
    """The owner and stakeholders of an AuditLog from the people file: the party who runs the export is the one the
    file assigns the `auditor` role, and the RACI is the file's own."""
    assigned = [item for item in people["assignments"] if item["role-id"] == AUDITOR_ROLE]
    if not assigned:
        raise PeopleFileError(
            f"the people file names no {AUDITOR_ROLE!r} role assigned to a party; an AuditLog names who audited, which "
            f"PrismPath does not know, so the owner declares a role with id {AUDITOR_ROLE} and assigns it to the "
            "person who runs the export")
    auditors = {party for item in assigned for party in item["party-ids"]}
    if AUTHOR_ID in auditors or people["author"]["id"] == AUTHOR_ID:
        raise PeopleFileError(f"PrismPath is never its own auditor: the author and the {AUDITOR_ROLE} named in the "
                              "people file are people the owner names, not PrismPath")
    contacts = people["contacts"]
    owner: Dict[str, Any] = {"responsible": [AUDITOR_ROLE], "accountable": list(contacts["accountable"])}
    for key in ("consulted", "informed"):
        if key in contacts:
            owner[key] = list(contacts[key])
    return {"owner": owner, "stakeholders": {"parties": people["parties"], "roles": people["roles"],
                                             "assignments": people["assignments"]}}


def _audit_summary(records: Sequence[DecisionRecord], groups: Mapping[str, List[int]], dispositions: Sequence[str],
                   image_sha: str, checked: Mapping[str, Any]) -> str:
    counts = {name: sum(1 for one in dispositions if one == name) for name in _DISPOSITION_PHRASES}
    witnessed = checked.get("witness") == "witnessed"
    return (
        f"{len(records)} call(s) were decided under the signed policy image {image_sha} and recorded as receipts. The "
        f"run verified under the pinned keys: its root statement is signed, and {checked.get('replayed')} receipt(s) "
        f"were decided again through the reference kernel with {checked.get('disagree')} differing. {len(groups)} "
        f"rule(s) decided: {counts['Enforced']} call(s) were refused or held, {counts['Clear']} were allowed, "
        f"{counts['Tolerated']} were tolerated and {counts['Undetermined']} were not settled. A refusal is a "
        "Strength, a tolerated call or an allowed one is an Observation, and a call with no recorded outcome is a "
        "Finding. " + RETENTION_NOT_STATED + " "
        + (COMPLETENESS_WITNESSED if witnessed else COMPLETENESS_UNWITNESSED)
    )


def export_audit(
    run_dir: Union[str, Path],
    records: Sequence[DecisionRecord],
    bundle: Mapping[str, Any],
    checked: Mapping[str, Any],
    people: Mapping[str, Any],
) -> Dict[str, Any]:
    """The Gemara `#AuditLog` of one run that verified.

    `records` are the run's own records (`load_run_records`), each verified; `bundle` is the export of those records
    (`export_records`, with a floor log's records after them when the export holds them); `checked` is what the
    verification returned (`verify_run`, through `load_run_records(report=...)`); `people` is the checked people file
    (`read_people`). A record that was not verified, or a run whose root statement is not signed, raises
    `UnverifiedEvidenceError` and nothing is made.

    The criterion is the signed policy image, by the reference id the Policy uses and with no url. One result is made
    for each rule that decided in the run, typed by its calls' dispositions (a refusal is a Strength, an allowed or
    tolerated call an Observation, a call not settled a Finding), and it cites the two logs' entries for the rule and
    the run's receipts and root statement, each by the digest of the whole file."""
    directory = Path(run_dir)
    if not records or not all(rec.verified and rec.image_attested for rec in records) \
            or checked.get("root_statement") != "signed":
        raise UnverifiedEvidenceError(NO_UNVERIFIED_AUDIT)
    parties = _audit_people(people)
    evaluation, enforcement = bundle["evaluation_log"], bundle["enforcement_log"]
    actions = enforcement["actions"][:len(records)]
    images = {rec.image_sha256 for rec in records}
    if len(images) != 1 or None in images:
        raise GemaraExportError("a run is decided under one policy image, and this one names " +
                                (f"{len(images)}" if None not in images else "none"))
    image_sha = next(iter(images))
    policy_ref_id, policy_ref = _policy_ref_for(records[0], {image_sha})
    target = dict(evaluation["target"])
    when = records[0].timestamp
    if when is None:
        raise MissingTimestampError("a verified run is sealed, and this one carries no seal time")

    groups: Dict[str, List[int]] = {}
    for index, action in enumerate(actions):
        groups.setdefault(action["method"]["entry-id"], []).append(index)
    dispositions = [action["disposition"] for action in actions]

    files = {}
    for key, name in (("receipts", "receipts.jsonl"), ("roots", "receipts.roots.jsonl")):
        raw = (directory / name).read_bytes()
        files[key] = (name, "sha256:" + _sha256_hex(raw), len(raw))
    logs = {}
    for key, doc in (("evaluation", evaluation), ("enforcement", enforcement)):
        raw = document_bytes(doc)
        logs[key] = ("sha256:" + _sha256_hex(raw), len(raw))
    safe = _safe_id(target["id"])
    receipts_ref_id, roots_ref_id = f"prismpath-run-receipts-{safe}", f"prismpath-run-root-{safe}"
    references = {
        policy_ref_id: policy_ref,
        evaluation["metadata"]["id"]: {
            "id": evaluation["metadata"]["id"], "title": f"PrismPath Gemara EvaluationLog ({target['id']})",
            "version": evaluation["metadata"].get("date", GEMARA_VERSION)},
        enforcement["metadata"]["id"]: {
            "id": enforcement["metadata"]["id"], "title": f"PrismPath Gemara EnforcementLog ({target['id']})",
            "version": enforcement["metadata"].get("date", GEMARA_VERSION)},
        receipts_ref_id: {
            "id": receipts_ref_id, "title": f"PrismPath sealed receipts ({target['id']})", "version": CORE_RECEIPT_FORMAT,
            "description": "The run's receipts.jsonl, as the verified run holds it"},
        roots_ref_id: {
            "id": roots_ref_id, "title": f"PrismPath signed root statement ({target['id']})", "version": ROOT_FORMAT,
            "description": "The run's receipts.roots.jsonl, the root statement the instance key signed"},
    }

    def item(ident: str, kind: str, ref_id: str, description: str, coordinate: str, digest: str, size: int,
             entry: Optional[str] = None) -> Dict[str, Any]:
        source: Dict[str, Any] = {"reference-id": ref_id, "coordinate": coordinate, "digest": digest, "size": size,
                                  "media-type": "application/json" if coordinate.endswith(".json")
                                  else "application/x-ndjson"}
        if entry is not None:
            source["entry-id"] = entry
        return {"id": ident, "type": kind, "collected-at": when, "description": description, "source": source}

    results: List[Dict[str, Any]] = []
    for entry, indexes in groups.items():
        kinds_here = [dispositions[i] for i in indexes]
        result_type = ("Finding" if "Undetermined" in kinds_here
                       else "Observation" if set(kinds_here) & {"Clear", "Tolerated"} else "Strength")
        said = []
        for name in _DISPOSITION_PHRASES:
            here = [i for i in indexes if dispositions[i] == name]
            if here:
                said.append(f"receipt {', '.join(str(i) for i in here)}: {_DISPOSITION_PHRASES[name]}")
        count = len(indexes)
        slug = _safe_id(entry)
        results.append({
            "id": f"result-{slug}",
            "title": f"{entry} decided {count} call(s)",
            "type": result_type,
            "description": f"{entry} of the signed policy image decided {count} call(s) in this run. " + "; ".join(said)
                           + ".",
            "criteria-reference": {
                "reference-id": policy_ref_id,
                "entries": [{"reference-id": entry, "remarks": f"Method {entry} of the signed policy image"}],
            },
            "evidence": [
                item(f"ev-evaluation-log-{slug}", EVALUATION_LOG_TYPE, evaluation["metadata"]["id"],
                     f"The whole EvaluationLog; entry {entry} selects the control {entry} and its assessments",
                     "evaluation-log.json", *logs["evaluation"], entry=entry),
                item(f"ev-enforcement-log-{slug}", ENFORCEMENT_LOG_TYPE, enforcement["metadata"]["id"],
                     f"The whole EnforcementLog; entry {entry} selects the actions whose method is {entry}",
                     "enforcement-log.json", *logs["enforcement"], entry=entry),
                item("ev-receipts", CORE_RECEIPT_FORMAT, receipts_ref_id,
                     "The whole receipts.jsonl of the verified run, one receipt per line", files["receipts"][0],
                     *files["receipts"][1:]),
                item("ev-root-statement", ROOT_FORMAT, roots_ref_id,
                     "The whole receipts.roots.jsonl, the signed root statement over the receipts' Merkle tree",
                     files["roots"][0], *files["roots"][1:]),
            ],
        })

    witnessed = checked.get("witness") == "witnessed"
    metadata: Dict[str, Any] = {
        "id": f"prismpath-audit-{safe}",
        "type": AUDIT_LOG_TYPE,
        "gemara-version": GEMARA_VERSION,
        "date": when,
        "description": (
            f"Gemara AuditLog of the verified PrismPath run {target['id']} ({len(records)} receipt(s)), derived read "
            "only from the run and the logs exported from it. The author, owner and stakeholders are the people file's. "
            "The date is the run's seal time. "
            + ("A witness the reader pinned cosigned the run's root statement." if witnessed
               else "No witness the reader pinned cosigned the run's root statement.")),
        "author": dict(people["author"]),
        "mapping-references": [references[k] for k in sorted(references)],
    }
    return {
        "metadata": metadata,
        "target": target,
        "owner": parties["owner"],
        "stakeholders": parties["stakeholders"],
        "summary": _audit_summary(records, groups, dispositions, image_sha, checked),
        "criteria": [{"reference-id": policy_ref_id,
                      "remarks": f"The signed policy image {image_sha}, whose authority signature the export checked "
                                 "under the pinned key"}],
        "results": results,
    }
