# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A durable journal around the epoch store, so retention and acknowledgment survive a restart.

The edge seals stream windows into chained epochs (`epochs.EpochStore`) and forgets their bytes when
the ground acknowledges them (`ackchannel.AckReceiver`). Both kept everything in memory, so a power
loss during an unreliable connection lost the retained readings and the acknowledgment state at once.
This journal keeps the same objects and writes each state change to a directory in a fixed order,
so what a restart finds is either complete or explicitly reported.

Files under the journal directory:
  chain.jsonl        one line per sealed epoch: id, Merkle root, chained root, sha256 and byte length
                     of the data file; appended and fsynced AFTER the data file is durable. The chain
                     is the authority of what was sealed.
  epochs/<id>.json   the epoch's blocks, written atomically (temp file, fsync, rename) BEFORE its chain
                     line. Deleted on acknowledgment or under pressure, never edited.
  acks.json          the acknowledgment state, `last_seq` and `acked_through`, written atomically
                     after the tag and the sequence verified and BEFORE any data file is deleted.
  gaps.jsonl         one line per epoch whose unacknowledged data was dropped under pressure,
                     appended and fsynced BEFORE the data file is deleted, so a loss is recorded
                     before it happens and never after the fact.
  roots.jsonl        with an instance key only: one signed root statement per seal, over the chained
                     root and the epoch count (prismpath.ledgers.root_statement), appended AFTER the
                     chain line. A crash between the two leaves the newest epoch unsigned, which
                     `verify_statements` reports as an unsigned tail, not as a failure.

Every line and file is canon/2. A chain line, a gap line and acks.json name `"encoding": "canon/2"`, and
a chain line that names it says its data file is the canon/2 bytes of the block list too. A journal
written before canon/2 (untagged lines, data files in Python's spaced JSON) does not open: canon/1 is
retired, and a complete line that is not canon/2 is `JournalCorrupt`, never read and never discarded as a
torn write.

Recovery order, at every start:
  1. chain.jsonl is read. A torn final line is discarded and reported as `interrupted_seal`; a torn
     line anywhere else is corruption and the journal refuses to open, because a chain with a hole
     proves nothing.
  2. Every data file named by the chain is loaded when present. A file whose sha256 or length does
     not match its chain line is reported as `corrupt_data` and treated as a pressure drop: the
     readings are lost, and the loss is a named gap. A data file the chain does not name is an
     orphan of an interrupted seal, reported and removed.
  3. acks.json is applied: every epoch up to `acked_through` is acknowledged and any data file it
     still has is deleted, reported as `completed_ack`, so an acknowledgment interrupted between the
     state write and the deletion finishes here and never repeats a deletion the state does not cover.
  4. gaps.jsonl marks the pressure drops, and any such data file still present is deleted.
  5. The retention caps are enforced as at any seal.
`recovery_report()` lists every finding; a caller that wants no surprises reads it.

Disk limits: `max_data_epochs` caps the epochs holding data, as in the memory store, and
`max_bytes` caps the bytes of data files on disk. When either forces an unacknowledged epoch out,
the gap is recorded before the file goes.

An acknowledgment deletes data only through `DurableAckReceiver`, which verifies the tag, checks
the sequence against the persisted one, persists the new sequence and the acknowledged root, and
only then deletes. A replayed acknowledgment, before or after a restart, has a stale sequence and
deletes nothing; a forged one fails its tag and deletes nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Dict, List, Optional

from prismpath import canon
from prismpath.ledgers import root_statement
from prismpath.telemetry import ackchannel
from prismpath.telemetry import epochs as epoch_module
from prismpath.telemetry import selfheal as sh

CHAIN_FILE = "chain.jsonl"
ROOTS_FILE = "roots.jsonl"
ACKS_FILE = "acks.json"
GAPS_FILE = "gaps.jsonl"
EPOCH_DIRECTORY = "epochs"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _append_line(path: str, record: dict) -> None:
    """Append one canon/2 line, tagged, and fsync it, so the line is on disk before the caller moves on.
    A crash mid write leaves a torn final line, which recovery discards and reports."""
    line = canon.canon2_bytes(canon.tagged(record)).decode("utf-8") + "\n"
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def _is_json(line: str) -> bool:
    """True when `line` is complete JSON of any kind: a line that is not is a torn write."""
    try:
        json.loads(line)
    except ValueError:
        return False
    return True


class JournalCorrupt(RuntimeError):
    """The chain has a hole that is not a torn final line, or a file holds something the writer never wrote; the
    journal refuses to open."""


def _corrupt(path: str, reason: str) -> JournalCorrupt:
    return JournalCorrupt(f"{path}: {reason}")


def _whole_number(value) -> bool:
    """True for a non-negative integer that is not a boolean, which is all an epoch id or a length can be."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1 << 64


def _member(record, name: str, path: str):
    """A member a chain or gap line must hold. A line that is canon/2 and is not an object, or lacks the member,
    is not what the writer wrote, and the chain line's hash cannot vouch for a shape."""
    if not isinstance(record, dict) or name not in record:
        raise _corrupt(path, f"a record has no `{name}`")
    return record[name]


def _text_member(record, name: str, path: str) -> str:
    value = _member(record, name, path)
    if not isinstance(value, str):
        raise _corrupt(path, f"`{name}` is not text")
    return value


def _epoch_id_of(record, path: str) -> int:
    value = _member(record, "epoch_id", path)
    if not _whole_number(value):
        raise _corrupt(path, "`epoch_id` is not a whole number")
    return value


def _epoch_number(stem: str) -> Optional[int]:
    """The epoch a data file's name stands for: ASCII digits, or None. Python's `int` also reads other scripts and
    spaces, which no epoch file is named with."""
    digits = stem[1:] if stem.startswith("+") else stem
    if not (digits.isascii() and digits.isdigit()):
        return None
    number = int(digits)
    return number if number < 1 << 64 else None


class EpochJournal:
    def __init__(self, directory: str, block_bits: int, max_data_epochs: int = 3, max_bytes: Optional[int] = None,
                 instance_key: Optional[root_statement.InstanceKey] = None):
        self.directory = directory
        self.instance_key = instance_key
        self._signer: Optional[root_statement.RootSigner] = None
        self.block_bits = block_bits
        self.max_data_epochs = max_data_epochs
        self.max_bytes = max_bytes
        self.store = epoch_module.EpochStore(block_bits, max_data_epochs)
        self.last_seq = -1
        self.acked_through: Optional[str] = None
        self._recovery: List[dict] = []
        os.makedirs(os.path.join(directory, EPOCH_DIRECTORY), exist_ok=True)
        self._recover()

    # ------------------------------------------------------------------ paths
    def _chain_path(self) -> str:
        return os.path.join(self.directory, CHAIN_FILE)

    def _acks_path(self) -> str:
        return os.path.join(self.directory, ACKS_FILE)

    def _gaps_path(self) -> str:
        return os.path.join(self.directory, GAPS_FILE)

    def _data_path(self, epoch_id: int) -> str:
        return os.path.join(self.directory, EPOCH_DIRECTORY, f"{epoch_id}.json")

    # ------------------------------------------------------------------ recovery
    def _read_jsonl(self, path: str, torn_finding: str) -> List[dict]:
        if not os.path.exists(path):
            return []
        try:
            with open(path, "r", encoding="utf-8", newline="") as handle:
                raw_lines = handle.read().split("\n")
        except UnicodeDecodeError as error:
            raise _corrupt(path, "is not UTF-8") from error
        if raw_lines and raw_lines[-1] == "":
            raw_lines.pop()
        records = []
        for index, line in enumerate(raw_lines):
            try:
                records.append(canon.loads_document(line))
            except ValueError as error:
                if _is_json(line):
                    raise _corrupt(path, f"line {index + 1} is not a canon/2 document: {error}") from error
                if index == len(raw_lines) - 1:
                    self._recovery.append({"finding": torn_finding, "file": os.path.basename(path), "line": index + 1})
                    self._truncate_to(path, raw_lines[:-1])
                    break
                raise _corrupt(path, f"line {index + 1} is not JSON and is not the last line")
        return records

    def _truncate_to(self, path: str, lines: List[str]) -> None:
        canon.atomic_write(path, "".join(line + "\n" for line in lines))

    def _recover(self) -> None:
        self._recovery = []
        chain = self._read_jsonl(self._chain_path(), "interrupted_seal")
        last_seq, acked_through = self._read_acks()
        gaps_path = self._gaps_path()
        gaps = {_epoch_id_of(record, gaps_path) for record in self._read_jsonl(gaps_path, "interrupted_gap_record")}

        expected_prev = ""
        chain_path = self._chain_path()
        named = set()
        for record in chain:
            epoch_id = _epoch_id_of(record, chain_path)
            merkle_root = _text_member(record, "merkle_root", chain_path)
            chained_root = _text_member(record, "chained_root", chain_path)
            if epoch_module.chain_root(expected_prev, merkle_root) != chained_root:
                raise _corrupt(chain_path, f"chain link broken at epoch {epoch_id}")
            expected_prev = chained_root
            named.add(epoch_id)
            blocks = None
            data_path = self._data_path(epoch_id)
            if os.path.exists(data_path):
                with open(data_path, "rb") as handle:
                    data = handle.read()
                if self._data_is_damaged(record, data, chain_path):
                    self._recovery.append({"finding": "corrupt_data", "epoch_id": epoch_id, "lost": True})
                    _append_line(self._gaps_path(), {"epoch_id": epoch_id, "reason": "corrupt_data"})
                    gaps.add(epoch_id)
                    os.remove(data_path)
                else:
                    blocks = self._read_blocks(data, data_path)
            self.store.epochs.append(epoch_module.Epoch(epoch_id, blocks, merkle_root, chained_root))
        directory = os.path.join(self.directory, EPOCH_DIRECTORY)
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".json"):
                continue
            epoch_id = _epoch_number(name[:-5])
            if epoch_id is None:
                raise _corrupt(os.path.join(directory, name), "is not named for an epoch")
            if epoch_id not in named:
                self._recovery.append({"finding": "orphan_data", "epoch_id": epoch_id, "lost": True})
                os.remove(os.path.join(directory, name))

        self.last_seq = last_seq
        self.acked_through = acked_through
        if self.acked_through is not None:
            completed = self._apply_ack_to_files(self.acked_through)
            if completed:
                self._recovery.append({"finding": "completed_ack", "epochs": completed})
        for epoch in self.store.epochs:
            if epoch.id in gaps and not epoch.acked:
                epoch.dropped_under_pressure = True
                if epoch.has_data():
                    self._recovery.append({"finding": "completed_gap", "epoch_id": epoch.id})
                    epoch.blocks = None
                    self._remove_data(epoch.id)
        self._enforce_caps()

    def _read_acks(self):
        """`last_seq` and `acked_through` of acks.json. The file is written atomically, so one that does not read
        or holds the wrong types is a real fault."""
        path = self._acks_path()
        if not os.path.exists(path):
            return -1, None
        try:
            with open(path, encoding="utf-8", newline="") as handle:
                text = handle.read()
        except UnicodeDecodeError as error:
            raise _corrupt(path, "is not UTF-8") from error
        try:
            acks = canon.loads_document(text)
        except ValueError as error:
            raise _corrupt(path, f"is not a canon/2 document: {error}") from error
        if not isinstance(acks, dict):
            raise _corrupt(path, "is not an object")
        last_seq = acks.get("last_seq", -1)
        if not isinstance(last_seq, int) or isinstance(last_seq, bool) or not -(1 << 63) <= last_seq < 1 << 63:
            raise _corrupt(path, "`last_seq` is not a whole number")
        acked_through = acks.get("acked_through")
        if acked_through is not None and not isinstance(acked_through, str):
            raise _corrupt(path, "`acked_through` is not text")
        return last_seq, acked_through

    @staticmethod
    def _data_is_damaged(record, data: bytes, chain_path: str) -> bool:
        """True when the data file's length or hash differs from its chain line. The hash member is read only when
        the length matches, as the length is the cheaper test."""
        if _member(record, "data_length", chain_path) != len(data) or isinstance(record["data_length"], bool):
            return True
        return _sha256(data) != _text_member(record, "data_sha256", chain_path)

    @staticmethod
    def _read_blocks(data: bytes, data_path: str) -> List[str]:
        """The blocks of a data file whose hash matched: a canon/2 list of strings, or corrupt."""
        from prismpath.kernel import canon2
        try:
            blocks = canon2.loads(data)
        except Exception as error:  # noqa: BLE001 - any failure to read means the file is not canon/2
            raise _corrupt(data_path, f"is not canon/2: {error}") from error
        if not isinstance(blocks, list):
            raise _corrupt(data_path, "is not a list of blocks")
        if not all(isinstance(block, str) for block in blocks):
            raise _corrupt(data_path, "a block is not text")
        return blocks

    def recovery_report(self) -> List[dict]:
        """Every finding of the last recovery; empty when the journal was found complete."""
        return list(self._recovery)

    # ------------------------------------------------------------------ sealing
    def seal(self, bits: str) -> epoch_module.Epoch:
        """Data file first, chain line second, caps third. A crash between the first two leaves an
        orphan that recovery reports and removes; the chain never names an epoch it lacks."""
        blocks = sh.chunk(bits, self.block_bits)
        merkle_root, _proofs = sh.commit(blocks)
        prev = self.store.epochs[-1].chained_root if self.store.epochs else ""
        epoch_id = len(self.store.epochs)
        data = canon.canon2_bytes(blocks)
        canon.atomic_write_bytes(self._data_path(epoch_id), data)
        chained = epoch_module.chain_root(prev, merkle_root)
        _append_line(self._chain_path(), {"epoch_id": epoch_id, "merkle_root": merkle_root, "chained_root": chained,
                                          "data_sha256": _sha256(data), "data_length": len(data)})
        epoch = epoch_module.Epoch(epoch_id, blocks, merkle_root, chained)
        self.store.epochs.append(epoch)
        if self.instance_key is not None:
            if self._signer is None:
                self._signer = root_statement.RootSigner(self.instance_key, self._roots_path(),
                                                         root_statement.LOG_EPOCH_CHAIN)
            self._signer.sign(chained, len(self.store.epochs), "seal")
        self._enforce_caps()
        return epoch

    def _roots_path(self) -> str:
        return os.path.join(self.directory, ROOTS_FILE)

    def verify_statements(self, pinned=None) -> dict:
        """The signed root statements against the chain: signed, signed-unpinned, unsigned or invalid,
        with every finding (a chain shorter than a signed count, a rewritten epoch, a wrong key)."""
        chain = self.store.chain()

        def root_at(count: int) -> str:
            return chain[count - 1] if 1 <= count <= len(chain) else ""

        statements, findings = root_statement.read_statements(self._roots_path())
        return root_statement.verify_chain(statements, findings, root_at, len(chain),
                                           log=root_statement.LOG_EPOCH_CHAIN, pinned=pinned)

    def _remove_data(self, epoch_id: int) -> None:
        try:
            os.remove(self._data_path(epoch_id))
        except FileNotFoundError:
            pass

    def _data_bytes_on_disk(self) -> int:
        total = 0
        for epoch in self.store.epochs:
            path = self._data_path(epoch.id)
            if os.path.exists(path):
                total += os.path.getsize(path)
        return total

    def _drop_under_pressure(self, epoch: epoch_module.Epoch) -> None:
        """Record the loss, then delete. An acknowledged epoch's bytes are gone; an
        unacknowledged one is a provable gap."""
        if not epoch.acked:
            _append_line(self._gaps_path(), {"epoch_id": epoch.id, "reason": "pressure"})
            epoch.dropped_under_pressure = True
        epoch.blocks = None
        self._remove_data(epoch.id)

    def _enforce_caps(self) -> None:
        with_data = [epoch for epoch in self.store.epochs if epoch.has_data()]
        while len(with_data) > self.max_data_epochs:
            self._drop_under_pressure(with_data.pop(0))
        if self.max_bytes is not None:
            while with_data and self._data_bytes_on_disk() > self.max_bytes:
                self._drop_under_pressure(with_data.pop(0))

    # ------------------------------------------------------------------ acknowledgment
    def _apply_ack_to_files(self, chained_root: str) -> List[int]:
        """Mark every epoch up to the root acknowledged and delete its data file. Idempotent, so
        recovery can finish an interrupted acknowledgment."""
        index = next((position for position, epoch in enumerate(self.store.epochs) if epoch.chained_root == chained_root), None)
        if index is None:
            return []
        completed = []
        for epoch in self.store.epochs[:index + 1]:
            epoch.acked = True
            if epoch.has_data() or os.path.exists(self._data_path(epoch.id)):
                epoch.blocks = None
                self._remove_data(epoch.id)
                completed.append(epoch.id)
        return completed

    def ack(self, chained_root: str, seq: int) -> int:
        """State first, deletion second. Only DurableAckReceiver should call this, after the tag
        and the sequence verified; the persisted sequence is what makes a replay stale after a
        restart. Returns the number of epochs whose data was dropped."""
        if not any(epoch.chained_root == chained_root for epoch in self.store.epochs):
            return 0
        canon.atomic_write_bytes(self._acks_path(), canon.canon2_bytes(
            canon.tagged({"last_seq": seq, "acked_through": chained_root})))
        self.last_seq = seq
        self.acked_through = chained_root
        return len(self._apply_ack_to_files(chained_root))

    # ------------------------------------------------------------------ queries, delegated
    def chain(self) -> List[str]:
        return self.store.chain()

    def verify_chain(self) -> bool:
        return self.store.verify_chain()

    def gaps(self) -> List[int]:
        return self.store.gaps()

    def retransmittable(self) -> List[int]:
        return self.store.retransmittable()

    def retained(self) -> Dict[int, List[str]]:
        """The readings still recoverable: epoch id to its blocks."""
        return {epoch.id: list(epoch.blocks) for epoch in self.store.epochs if epoch.has_data()}


class DurableAckReceiver:
    """The edge side of the acknowledgment channel over a journal: verify, persist, then delete."""

    def __init__(self, journal: EpochJournal, secret: bytes):
        self.journal = journal
        self.secret = secret

    def on_ack(self, root: str, seq: int, tag: str) -> dict:
        if not ackchannel.verify_ack(self.secret, root, seq, tag):
            return {"accepted": False, "reason": "bad-tag", "dropped": 0}
        if seq <= self.journal.last_seq:
            return {"accepted": False, "reason": "stale-seq", "dropped": 0}
        dropped = self.journal.ack(root, seq)
        return {"accepted": True, "reason": "ok", "dropped": dropped}
