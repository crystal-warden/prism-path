# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_ask_witness: `dist export --ask-witness` asks the witness what it last cosigned.

The record alone cannot show a run put back to an earlier seal the witness also cosigned, so the export can ask the
witness for the last root it cosigned for the run, as `prismpath agent verify --ask-witness` does. A run shorter than
that root, or whose first receipts do not have it, exports nothing. The question and its answer are
`witness_reader.require_witness`, so this module only turns a refusal into the export's own error and words the
answer for the AuditLog summary. It is its own module because `distribution/cli.py` and `gemara.py` may not grow."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple, Union

from prismpath.exports import gemara
from prismpath.ledgers import core_evidence, witness_reader

NEEDS_RUN_AND_KEYS = "--ask-witness needs --run and --keys, since the witness's answer is checked under the pinned key"


def ask(run: Optional[Union[str, Path]], keys: Optional[Union[str, Path]], url: str) -> Dict[str, Any]:
    """The witness's report for the run, with its `asked` answer, or `UnverifiedEvidenceError` naming why the run is not
    the run the witness last cosigned. A witness named with no key pinned in `keys` is a refusal too."""
    if not run or keys is None:
        raise gemara.GemaraExportError(NEEDS_RUN_AND_KEYS)
    directory = Path(run)
    try:
        return witness_reader.require_witness(directory, witness_reader.case_ids(directory), keys, None, url)
    except witness_reader.WitnessRefusal as error:
        raise gemara.UnverifiedEvidenceError(f"{directory} does not verify: {error}") from None
    except (core_evidence.Bad, OSError, KeyError, TypeError, ValueError) as error:
        raise gemara.UnverifiedEvidenceError(f"{directory} does not verify: {type(error).__name__}: {error}") from None


def ask_if_named(args: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """(the witness's answer, None) when `--ask-witness` was given and the run agrees, (None, None) when it was not
    given, and (None, why) when the export must stop."""
    url = getattr(args, "ask_witness", None)
    if not url:
        return None, None
    try:
        return ask(args.run, args.keys, url)["asked"], None
    except gemara.GemaraExportError as error:
        return None, str(error)


def sentence(asked: Optional[Mapping[str, Any]]) -> str:
    """The AuditLog summary's sentence about the witness's answer, or nothing when the reader did not ask."""
    if not asked:
        return ""
    return (f"The reader asked the witness at {asked['url']} for the last root it cosigned for this run, and the "
            "record holds that root and extends it, so a cut after that root and a return to an earlier seal are "
            "ruled out.")
