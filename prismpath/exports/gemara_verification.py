# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_verification: the checks a run or a floor log passes before anything is exported from it.

The checks are read only. Evidence that fails them exports nothing.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Union

from prismpath.ledgers import core_evidence, run_observer, run_store, witness_reader
from prismpath.exports import gemara_floor_answers, gemara_journal_binding
from prismpath.exports.gemara_errors import GemaraExportError, UnverifiedEvidenceError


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


def verify_run(run_dir: Union[str, Path], keys: Union[str, Path]) -> Dict[str, Any]:
    """Check a run directory the way `prismpath agent verify` does, read only, and return what was checked.

    The sealed files are checked by `core_evidence.verify` under the keys pinned in `keys`, with every receipt replayed
    through the reference kernel. The journal, when the run has one, must check line by line, its receipts must be the
    sealed receipts byte for byte, and its hash must be the one the signed manifest names, which binds every mark. The
    outcomes file, when there is one, must hold its hash chain and each bound line must name a journal receipt it fits
    (`run_store.check_outcomes`). A witness the keys pin or name must let the run verify (`witness_reader`). Any
    failure raises `UnverifiedEvidenceError` naming it. Nothing is locked, sealed or written."""
    directory = Path(run_dir)
    if not directory.is_dir():
        raise GemaraExportError(f"run directory does not exist: {directory}")
    pins = _pins(keys)
    missing = [name for name in core_evidence.files_of(directory) if not (directory / name).exists()]
    if missing:
        raise UnverifiedEvidenceError(f"the run is not sealed (it has no {', '.join(missing)})")
    try:
        summary = core_evidence.verify(directory, sample=None, **pins)
        cases = core_evidence.read_cases(directory / "cases.jsonl")
        sealed = (directory / "receipts.jsonl").read_bytes()
        entries: List[Dict[str, Any]] = []
        outcomes, covered = 0, None
        if (directory / run_store.JOURNAL).exists():
            if len(cases) != 1:
                raise UnverifiedEvidenceError("a run with a journal seals one case, and this one seals another count")
            session = cases[0]["id"]
            entries = run_store.read_journal(directory, session)
            if run_store.journal_receipt_bytes(entries) != sealed:
                raise UnverifiedEvidenceError("the journal's receipts are not the sealed receipts")
            covered = gemara_journal_binding.journal_is_covered(directory)
            outcomes_path = directory / run_store.OUTCOMES
            if outcomes_path.exists():
                outcomes = run_store.check_outcomes(run_observer.require_receipted(     # its cause comes first
                    run_store.outcome_lines(outcomes_path.read_bytes(), session), entries, session), entries, session)
        elif (directory / run_store.OUTCOMES).exists():
            raise UnverifiedEvidenceError("the run has outcome lines and no journal to bind them to")
        witnessed = witness_reader.require_witness(directory, cases, keys)["status"]
    except UnverifiedEvidenceError as error:
        raise UnverifiedEvidenceError(f"{directory} does not verify: {error}") from None
    except (core_evidence.Bad, witness_reader.WitnessRefusal) as error:
        raise UnverifiedEvidenceError(f"{directory} does not verify: {error}") from None
    except run_store.RunError as error:
        raise UnverifiedEvidenceError(f"{directory} does not verify: {error}") from None
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise UnverifiedEvidenceError(f"{directory} does not verify: {type(error).__name__}: {error}") from None
    return {"receipts": summary["receipts"], "replayed": summary.get("replayed"), "disagree": summary.get("disagree"),
            "root_statement": summary["root_statement"], "journal": len(entries), "outcomes": outcomes,
            "witness": witnessed, "journal_covered": covered}


def verify_floor_log(path: Union[str, Path], keys: Union[str, Path]) -> Dict[str, Any]:
    """Check a floor receipt log, read only (`gemara_floor_answers.check_floor_log`): its hash chain, a seal by the
    instance key pinned in `keys` that counts every line, and each operator answer the PEP kept beside it, signed by
    an operator key of the anchor pinned in `keys` and bound to the floor's policy, the receipt it answers and this
    PEP. Raises `UnverifiedEvidenceError` naming the first problem. An older operator receipt reads not re-verified."""
    file_path = Path(path)
    if not file_path.is_file():
        raise GemaraExportError(f"receipt file does not exist: {file_path}")
    try:
        return gemara_floor_answers.check_floor_log(file_path, Path(keys))
    except gemara_floor_answers.FloorLogRefusal as error:
        raise UnverifiedEvidenceError(f"{file_path} does not verify: {error}") from None


def not_verified_hint(what: str) -> str:
    return (f"{what}; nothing was exported. Name the pinned keys with --keys, or ask for an unverified export with "
            "--unverified, where every entry says it was not verified")
