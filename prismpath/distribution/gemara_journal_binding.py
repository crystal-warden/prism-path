"""prismpath.distribution.gemara_journal_binding: hold a run's journal to the hash the signed manifest names.

The marks a journal line keeps beside its receipt (the escalation's enforcement point, the uncovered flags, the zone
question count) are not receipts. A seal puts them under the signature only through the journal's hash in the signed
manifest, so the exporter that reads those marks must make the same comparison `Run.verify` makes. The comparison is
its own module because `gemara.py` may not grow."""
from pathlib import Path

from prismpath.kernel import canon2
from prismpath.ledgers import core_evidence, run_store


def journal_is_covered(directory: Path) -> bool:
    """Whether the manifest in `directory` names the journal's hash. Raises `run_store.RunCorrupt` when it names one and
    the journal on disk is not those bytes. A manifest sealed before the member existed binds no mark, and this
    returns False so the caller can say so."""
    manifest = canon2.loads((directory / "run.json").read_bytes().rstrip(b"\n"))
    if run_store.JOURNAL_MEMBER not in manifest:
        return False
    journal = directory / run_store.JOURNAL
    journal_bytes = journal.read_bytes() if journal.exists() else b""
    if core_evidence.sha256_hex(journal_bytes) != manifest[run_store.JOURNAL_MEMBER]:
        raise run_store.RunCorrupt(
            f"{directory}: the journal is not the one the seal covered, so a mark kept beside a receipt was changed")
    return True
