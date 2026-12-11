# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.ledgers.witness_reader: the one place a reader of a run applies the witness it pinned.

A governed run has one root statement that each seal replaces, so its cosignatures are read by the run rules
(`witness_service.report_for_run`, the one authority for them): a cosignature must carry this run's name, a
cosignature of an earlier root counts only when that root is the Merkle root of the first that many receipts, and a
cosignature naming another run is a finding. Reading them as a chain of statements would refuse a run sealed twice
and call a run witnessed when the witness cosigned its cut root under no run name. Where `agent verify` refuses a run,
every reader that calls this module refuses it too, with the same words: `prismpath evidence verify`, the Mission
Control auditing view, the in-toto export and the Gemara export. With no witness pinned or named the run reads `not
pinned` and passes, so nothing changes for a reader that pins none. The pin is the reader's own, a key it holds apart
or the `witness.pub` of a keys directory it names, and never a file inside the run."""
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Union

from prismpath.kernel import canon2
from prismpath.ledgers import core_evidence, run_store, witness_service


class WitnessRefusal(Exception):
    """The pinned witness, or a witness the keys directory names, does not let the run verify."""


def run_name(directory: Path, cases: List[Mapping[str, Any]]) -> str:
    """The name a witness cosigns a run under: the directory name of its one session (`run_store.run_dir_name`), as
    `Run.verify` uses it. A run that seals any other count of cases was not sealed by a `Run`, and its directory name
    is the only name it has."""
    if len(cases) == 1 and isinstance(cases[0].get("id"), str):
        return run_store.run_dir_name(cases[0]["id"])
    return directory.name


def case_ids(directory: Path) -> List[Mapping[str, Any]]:
    """The case ids of a sealed core run, which is all `run_name` reads of the cases. A reader that has not read the
    cases yet takes them here and not through `core_evidence.read_cases`, which renders every flow."""
    return [{"id": canon2.loads(line)["case"]} for line in core_evidence.evidence_lines(directory / "cases.jsonl")]


def require_witness(directory: Path, cases: List[Mapping[str, Any]], keys: Optional[Union[str, Path]] = None,
                    witness_pin: Optional[bytes] = None, ask_witness: Optional[str] = None) -> Dict[str, Any]:
    """The witness's report on the run (`not pinned` or `witnessed` as the status), or `WitnessRefusal` with the cause
    `agent verify` gives when it is not ok. `keys` is a directory that may hold `witness.pub` and `witness.url`, and
    `witness_pin` is a reader's own key, which stands in place of the directory's. `ask_witness` also asks that
    witness for the last root it cosigned for the run, and a run shorter than it or not extending it is refused."""
    report = witness_service.report_for_run(
        directory, run_name(directory, cases), None if keys is None else Path(keys), witness_pin, ask_witness)
    if not report["ok"]:
        raise WitnessRefusal(f"witness {report['status']}: {report.get('cause')}")
    return report


def require_witness_of_core_run(directory: Path, keys: Optional[Union[str, Path]] = None,
                                witness_pin: Optional[bytes] = None) -> Dict[str, Any]:
    """`require_witness` for a reader that has the run's directory and nothing else yet."""
    return require_witness(directory, case_ids(directory), keys, witness_pin)
