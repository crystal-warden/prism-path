# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.ledgers.ots_proof: read an OpenTimestamps proof file in process and say what it holds.

`ledger_ots` stamps an anchored Merkle root with the `ots` program and asks the same program to verify it, so a
machine without that program, or without a network, cannot say anything about a proof it was handed. This module
reads the proof file itself. It checks the part that needs no network: the file is a well formed OpenTimestamps
detached proof, it is for the file it is said to be for, and every path from that file's digest reaches an
attestation by operations this reader knows. What it reports is what the proof claims.

    complete   at least one Bitcoin attestation: the proof claims a block height, and the commitment that block's
               merkle root must equal is given. Checking that root against a block header needs a node or an
               explorer, so a reader that wants more asks one with the height and the commitment.
    pending    only calendar attestations: a calendar server promised to commit the digest and `ots upgrade` has
               not yet fetched the Bitcoin proof.
    refused    the proof is damaged, is for another file, or uses an operation this reader does not take.

The reader takes the operations `ots stamp` writes: sha256, append, prepend and hexlify. Another operation (sha1,
ripemd160, keccak256, reverse) is refused by name and not skipped, because a path through it cannot be followed and
a proof read around it would claim more than was checked. The format is the one python-opentimestamps writes: the
magic, a version of 1, a file hash operation and its digest, then a tree of operations that ends in attestations.
The Rust port (`prismpath-hotswap-rs/src/ots_verify.rs`) is held to this module by the corpus
`portable/conformance/verify_proofs.json`.
"""
import hashlib
from typing import Any, Dict, List, Optional, Tuple

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
VERSION = 1
OP_SHA256, OP_APPEND, OP_PREPEND, OP_HEXLIFY = 0x08, 0xF0, 0xF1, 0xF3
TAG_ATTESTATION, TAG_MORE = 0x00, 0xFF
BITCOIN_TAG = bytes.fromhex("0588960d73d71901")
PENDING_TAG = bytes.fromhex("83dfe30d2ef90c8e")
MAX_MESSAGE = 4096          # the longest message an operation may produce, and the longest operand
MAX_PAYLOAD = 8192
MAX_URI = 1000
MAX_DEPTH = 256
URI_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_/:")

COMPLETE = "complete"
PENDING = "pending"
REFUSED = "refused"


class OtsRefusal(ValueError):
    """The proof cannot be read as an OpenTimestamps proof this reader takes."""


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.position = 0

    def take(self, count: int) -> bytes:
        if count < 0 or self.position + count > len(self.data):
            raise OtsRefusal("the proof ends before the structure it began is complete")
        chunk = self.data[self.position:self.position + count]
        self.position += count
        return chunk

    def byte(self) -> int:
        return self.take(1)[0]

    def varuint(self) -> int:
        value, shift = 0, 0
        for _ in range(9):
            current = self.byte()
            value |= (current & 0x7F) << shift
            if not current & 0x80:
                return value
            shift += 7
        raise OtsRefusal("a variable length integer in the proof is longer than 9 bytes")

    def varbytes(self, limit: int, what: str) -> bytes:
        length = self.varuint()
        if length > limit:
            raise OtsRefusal(f"{what} is {length} bytes, more than the {limit} allowed")
        return self.take(length)

    def at_end(self) -> bool:
        return self.position == len(self.data)


def _apply(operation: int, operand: Optional[bytes], message: bytes) -> bytes:
    if operation == OP_SHA256:
        result = hashlib.sha256(message).digest()
    elif operation == OP_APPEND:
        result = message + operand
    elif operation == OP_PREPEND:
        result = operand + message
    else:
        result = message.hex().encode("ascii")
    if len(result) > MAX_MESSAGE:
        raise OtsRefusal(f"an operation produces {len(result)} bytes, more than the {MAX_MESSAGE} allowed")
    return result


def _attestation(reader: _Reader, message: bytes) -> Dict[str, Any]:
    tag = reader.take(8)
    payload = _Reader(reader.varbytes(MAX_PAYLOAD, "an attestation payload"))
    commitment = message.hex()
    if tag == BITCOIN_TAG:
        height = payload.varuint()
        found = {"kind": "bitcoin", "height": height, "commitment": commitment}
    elif tag == PENDING_TAG:
        uri = payload.varbytes(MAX_URI, "a calendar address")
        if not uri or any(chr(code) not in URI_CHARACTERS for code in uri):
            raise OtsRefusal("a calendar address is empty or holds a character outside the allowed set")
        found = {"kind": "pending", "uri": uri.decode("ascii"), "commitment": commitment}
    else:
        return {"kind": "unknown", "tag": tag.hex(), "commitment": commitment}
    if not payload.at_end():
        raise OtsRefusal("an attestation payload holds bytes past what its kind defines")
    return found


def _timestamp(reader: _Reader, message: bytes, depth: int, found: List[Dict[str, Any]]) -> None:
    if depth > MAX_DEPTH:
        raise OtsRefusal(f"the proof's operations nest deeper than {MAX_DEPTH}")
    tag = reader.byte()
    while True:
        more = tag == TAG_MORE
        if more:
            tag = reader.byte()
        if tag == TAG_ATTESTATION:
            found.append(_attestation(reader, message))
        elif tag in (OP_SHA256, OP_HEXLIFY):
            _timestamp(reader, _apply(tag, None, message), depth + 1, found)
        elif tag in (OP_APPEND, OP_PREPEND):
            operand = reader.varbytes(MAX_MESSAGE, "an operand")
            if not operand:
                raise OtsRefusal("an append or prepend operand is empty")
            _timestamp(reader, _apply(tag, operand, message), depth + 1, found)
        else:
            raise OtsRefusal(f"the proof uses operation 0x{tag:02x}, which this reader does not take")
        if not more:
            return
        tag = reader.byte()


def read_proof(data: bytes) -> Tuple[str, List[Dict[str, Any]]]:
    """(the digest the proof starts from as hex, its attestations in file order), or `OtsRefusal`."""
    reader = _Reader(bytes(data))
    if reader.take(len(MAGIC)) != MAGIC:
        raise OtsRefusal("not an OpenTimestamps proof: the magic bytes are wrong")
    version = reader.varuint()
    if version != VERSION:
        raise OtsRefusal(f"the proof is version {version} and this reader takes version {VERSION}")
    hash_operation = reader.byte()
    if hash_operation != OP_SHA256:
        raise OtsRefusal(f"the proof's file hash operation 0x{hash_operation:02x} is not sha256")
    digest = reader.take(32)
    found: List[Dict[str, Any]] = []
    _timestamp(reader, digest, 0, found)
    if not reader.at_end():
        raise OtsRefusal("the proof has bytes after its last attestation")
    return digest.hex(), found


def verify_proof(data: bytes, file_bytes: bytes) -> Dict[str, Any]:
    """What the proof `data` says about `file_bytes`, the file `ots stamp` was given: its status and attestations, or
    `refused` with the reason."""
    try:
        digest, found = read_proof(data)
    except OtsRefusal as refusal:
        return {"status": REFUSED, "reason": str(refusal)}
    if digest != hashlib.sha256(file_bytes).hexdigest():
        return {"status": REFUSED, "reason": "the proof is for another file than the one given"}
    bitcoin = [item for item in found if item["kind"] == "bitcoin"]
    pending = [item for item in found if item["kind"] == "pending"]
    if not bitcoin and not pending:
        return {"status": REFUSED, "reason": "the proof carries no Bitcoin or calendar attestation"}
    return {"status": COMPLETE if bitcoin else PENDING, "reason": None, "attestations": found}
