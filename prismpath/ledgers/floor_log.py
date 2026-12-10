# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The action floor's own receipts, chained and sealed (spec-policy-distribution.md SI11). This is the Evidence
layer's log of the floor's receipts, so the floor writes them here and not beside the governor. It implements no
interface of `prismpath/ports/`.

Each line is the canon/2 receipt with `index`, its place in the file from 0, and `prev`, the SHA-256 of the line
before it or 64 zeros for the first. A line left half written by a cut is cut off before the next one is written, so
no receipt is ever joined to a fragment. `seal` signs the head, the count and the hash of the last line, with the
instance key into `<file>.seal`, and `verify` checks the chain and that the sealed head is still in it. The seal
also names the SHA-256 of the floor's policy the home held when it was signed, so a reader sees which floor the
receipts belong to. So an edited,
removed, reordered or cut line is found, and so is a file removed while its seal is there. A file and its seal both
removed is the limit SI1 names, which only a witness outside the home closes."""
from __future__ import annotations

import os
from typing import Any, Dict, List, Mapping, Optional, Tuple

from prismpath import canon

ZERO = "0" * 64
SEAL_FORMAT = "prismpath.floor-receipts-seal/1"
SEAL_PAYLOAD = "application/vnd.prismpath.floor-receipts"


class FloorLog:
    """The chained receipt file at `path`. The caller holds the floor's lock around `append`."""

    def __init__(self, path: str):
        self.path = path
        self.seal_path = path + ".seal"

    def _read(self) -> Tuple[List[bytes], bool]:
        """(the whole lines, whether a fragment with no line end follows them)."""
        try:
            with open(self.path, "rb") as handle:
                raw = handle.read()
        except FileNotFoundError:
            return [], False
        whole, _sep, fragment = raw.rpartition(b"\n")
        return (whole.split(b"\n") if whole or raw.startswith(b"\n") else []), bool(fragment)

    def head(self) -> Tuple[int, str]:
        """(how many whole lines, the SHA-256 of the last one or 64 zeros)."""
        lines, _torn = self._read()
        return len(lines), canon.sha256_hex(lines[-1]) if lines else ZERO

    def _cut_fragment(self) -> None:
        """SI11 item 3: a line a cut left half written is removed before the next line is written."""
        try:
            with open(self.path, "rb+") as handle:
                raw = handle.read()
                if not raw or raw.endswith(b"\n"):
                    return
                handle.truncate(raw.rfind(b"\n") + 1)
                handle.flush()
                os.fsync(handle.fileno())
        except FileNotFoundError:
            return

    def append(self, doc: Mapping[str, Any], make) -> Tuple[bytes, str]:
        """Write the receipt `make({**doc, index, prev})` gives, (bytes, SHA-256), as one whole line, durably. Raises
        when it is not durable, and the caller then acts on nothing (SI11 item 2)."""
        self._cut_fragment()
        count, prev = self.head()
        data, digest = make({**doc, "index": count, "prev": prev})
        directory = os.path.dirname(self.path)
        os.makedirs(directory, exist_ok=True)
        descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(descriptor, "ab") as handle:
            handle.write(data + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        return data, digest

    def seal(self, signer, policy_sha256: Optional[str] = None) -> Dict[str, Any]:
        """Sign the head with `signer` (the instance key) into the seal file, naming `policy_sha256`, the floor's
        policy, when the caller holds one. Nothing to seal leaves none."""
        from prismpath.ledgers.intoto import pae
        count, head = self.head()
        if count == 0:
            return {"count": 0}
        doc = {canon.ENCODING_KEY: canon.CANON2, "format": SEAL_FORMAT, "count": count, "head": head,
               "node": bytes(signer.public_raw).hex()}
        if policy_sha256 is not None:
            doc["policy_sha256"] = policy_sha256
        signature = signer.sign(pae(SEAL_PAYLOAD, canon.canon2_bytes(doc)))
        canon.atomic_write_bytes(self.seal_path, canon.canon2_bytes({**doc, "sig": signature.hex()}))
        if os.name != "nt":
            os.chmod(self.seal_path, 0o600)
        canon.fsync_dir(os.path.dirname(self.seal_path))
        return doc

    def verify(self, node: Optional[bytes] = None) -> Dict[str, Any]:
        """Check the chain and the seal. `node` is the instance public key the seal must be signed by (the one it names
        when None). Answers {receipts, sealed, policy_sha256, problems}, `problems` empty when every check holds.
        `policy_sha256` is the floor policy the seal names, None for a seal that names none."""
        from prismpath.ledgers.intoto import pae
        from prismpath.onion import keys
        problems: List[str] = []
        lines, torn = self._read()
        there = os.path.exists(self.path)
        prev = ZERO
        for index, line in enumerate(lines):
            try:
                doc = _loads(line)
            except Exception:  # noqa: BLE001 - a line that does not read breaks the chain
                problems.append(f"line {index} does not read")
                prev = canon.sha256_hex(line)
                continue
            if not isinstance(doc, dict) or doc.get("index") != index or doc.get("prev") != prev:
                problems.append(f"line {index} is not the one after line {index - 1}")
            prev = canon.sha256_hex(line)
        if torn:
            problems.append("the last line is cut")
        sealed, policy = None, None
        if os.path.exists(self.seal_path):
            try:
                with open(self.seal_path, "rb") as handle:
                    seal = _loads(handle.read())
                signature = bytes.fromhex(seal.pop("sig"))
                public = bytes.fromhex(seal["node"])
                if node is not None and public != bytes(node):
                    raise ValueError("another node's seal")
                if seal.get("format") != SEAL_FORMAT or not keys.verify(
                        public, signature, pae(SEAL_PAYLOAD, canon.canon2_bytes(seal))):
                    raise ValueError("a seal that does not verify")
                sealed, policy = seal["count"], seal.get("policy_sha256")
            except Exception as error:  # noqa: BLE001 - a seal that does not read is a finding
                problems.append(f"the seal does not hold: {error}")
            else:
                if not there:
                    problems.append("the receipt file is gone and its seal is there")
                elif len(lines) < sealed or canon.sha256_hex(lines[sealed - 1]) != seal["head"]:
                    problems.append("the sealed head is no longer in the file")
        return {"receipts": len(lines), "sealed": sealed, "policy_sha256": policy, "problems": problems}


def _loads(raw: bytes) -> Any:
    from prismpath.kernel import canon2
    return canon2.loads(raw)
