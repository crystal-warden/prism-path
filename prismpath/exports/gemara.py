# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Read only exporter from PrismPath evidence to OpenSSF Gemara documents.

Maps PrismPath decision receipts and zone or information point readings onto three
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
  * `#Policy` (experimental upstream): built from one signed release's verified manifest, its image and its side
    files, with the people read from an owner written file beside the manifest. Its id names the rules image and not
    the release, so releases that share an image share it, and the manifest hash is the release's identity. It
    declares one enforcement method for every method id a log of a receipt decided under that image can name.
  * `#MappingDocument` (experimental upstream): cause code to NIST SP 800-53 Rev 5
    control mappings from `docs/standards/cause-crosswalk.json`, preserving
    `supports` versus `no-match` and the crosswalk's `does_not_satisfy` remarks.

Read only contract. Every file read by this module is opened in read only mode. It never acquires a write lock,
never seals or truncates a journal, never writes a prefix shortcut, and never modifies a run directory or floor log.

Verification contract. A run or a floor log is verified before anything is exported (`verify_run`,
`verify_floor_log`): the sealed run under pinned keys with every receipt replayed, the journal's receipts equal to
the sealed ones, the outcome chain bound to the journal, and a floor log's chain under a seal by the pinned instance
key with each operator answer it keeps checked again. Evidence that fails exports nothing. Only an explicit unverified
export skips the checks, and then every entry opens with the word Unverified and no policy reference says signed.

What `Enforced` means. A receipt records the information point's answer, not its effect. On a receipt of the agent's hook,
`Enforced` means the hook answered deny and Claude Code is trusted to obey it, a stated limit no test closes;
under `prismpath agent run` the sandbox also holds what it confines (SPEC.md, what a hook receipt shows).

Honesty contract. Values that PrismPath does not record (per decision end times,
deployment environment, owner contact, mapping strength scores, applicability
maturity levels, or unrecorded wall clocks on unsealed runs) are omitted when
optional or refused rather than fabricated when required by the schema.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional, Union

# This module is the exporter's public face. The parts live in the `gemara_*` modules beside it, and the names a caller
# or a test reaches are re-exported here.
from prismpath.exports.gemara_action_parts import UNVERIFIED_MARK  # noqa: F401
from prismpath.exports.gemara_crosswalk import (  # noqa: F401
    default_crosswalk_path, export_cause_mapping, load_crosswalk, nist_mappings_for)
from prismpath.exports.gemara_decision_records import DecisionRecord  # noqa: F401
from prismpath.exports.gemara_document_basics import (  # noqa: F401
    AUTHOR_ID, AUTHOR_NAME, AUTHOR_TYPE, ENFORCEMENT_LOG_TYPE, EVALUATION_LOG_TYPE, GEMARA_VERSION,
    MAPPING_DOCUMENT_TYPE, POLICY_TYPE)
from prismpath.exports.gemara_errors import (  # noqa: F401
    GemaraExportError, MissingTimestampError, UnverifiedEvidenceError)
from prismpath.exports.gemara_information_points import (  # noqa: F401
    CONTEXTCLOUD_FIELDS, FILE_CHANGING_TOOLS, INFORMATION_POINT_FIELDS, PARSEFACTS_FIELDS, PROJECTTESTS_FIELDS,
    PROTECTEDFACTS_FIELDS, changes_files)
from prismpath.exports.gemara_logs import export_records
from prismpath.exports.gemara_people import (  # noqa: F401
    ACTOR_TYPES, PEOPLE_FORMAT, PEOPLE_SUFFIX, PeopleFileError, people_path_for, read_people)
from prismpath.exports.gemara_policy import KERNEL_REFUSALS, export_policy  # noqa: F401
from prismpath.exports.gemara_record_loading import (  # noqa: F401
    load_floor_log, load_receipt_jsonl, load_run_records, record_from_dict)
from prismpath.exports.gemara_verification import verify_floor_log, verify_run  # noqa: F401


def export_run(
    run_dir: Union[str, Path],
    *,
    keys: Optional[Union[str, Path]] = None,
    unverified: bool = False,
    floor_log: Optional[Union[str, Path]] = None,
    crosswalk_path: Optional[Union[str, Path]] = None,
    fallback_timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Read only export of a PrismPath run directory (and optional floor log) to Gemara JSON documents.

    Both are verified first under the keys pinned in `keys`, and evidence that does not verify exports nothing
    (`UnverifiedEvidenceError`). `unverified=True` skips the checks and marks every entry unverified."""
    target_id, records = load_run_records(
        run_dir, keys=keys, unverified=unverified, fallback_timestamp=fallback_timestamp)
    if floor_log is not None:
        extra = load_floor_log(
            floor_log,
            keys=keys,
            unverified=unverified,
            fallback_timestamp=fallback_timestamp,
            start_index=len(records),
        )
        records.extend(extra)
    return export_records(
        records,
        target_id=target_id,
        crosswalk_path=crosswalk_path,
        fallback_timestamp=fallback_timestamp,
    )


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
