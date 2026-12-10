# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_witness: the export reads a run's witness the way `prismpath agent verify` does.

A governed run has one root statement that each seal replaces, so its cosignatures are read by the run rules
(`witness_service.report_for_run`, the one authority for them): a cosignature must carry this run's name, a
cosignature of an earlier root counts only when that root is the Merkle root of the first that many receipts, and a
cosignature naming another run is a finding. Reading them as a chain of statements would refuse a run sealed twice
and call a run witnessed when the witness cosigned its cut root under no run name. Where `agent verify` refuses a run,
the export exports nothing. The code lives here because `gemara.py` may not grow."""
from pathlib import Path
from typing import Any, List, Mapping, Union

from prismpath.ledgers import run_store, witness_service


class WitnessRefusal(Exception):
    """The pinned witness, or a witness the keys directory names, does not let the run verify."""


def run_name(directory: Path, cases: List[Mapping[str, Any]]) -> str:
    """The name a witness cosigns a run under: the directory name of its one session (`run_store.run_dir_name`), as
    `Run.verify` uses it. A run that seals any other count of cases was not sealed by a `Run`, and its directory name
    is the only name it has."""
    if len(cases) == 1 and isinstance(cases[0].get("id"), str):
        return run_store.run_dir_name(cases[0]["id"])
    return directory.name


def witness_status(directory: Path, cases: List[Mapping[str, Any]], keys: Union[str, Path]) -> str:
    """The run's witness status under the reader's keys (`not pinned` or `witnessed`), or `WitnessRefusal` with the
    cause `agent verify` gives when it is not ok."""
    report = witness_service.report_for_run(directory, run_name(directory, cases), Path(keys))
    if not report["ok"]:
        raise WitnessRefusal(f"witness {report['status']}: {report.get('cause')}")
    return report["status"]
