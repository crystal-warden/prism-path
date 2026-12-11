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
receipts belong to. An operator answer the PEP applied is kept whole in `<file>.answers`, its sealed envelope and its
body, before the receipt that names it is written, and the seal names each kept file with its SHA-256, so a reader can
check the answer's signature again and a kept file swapped later fails the seal. So an edited,
removed, reordered or cut line is found, and so is a file removed while its seal is there. A file and its seal both
removed is the limit SI1 names, which only a witness outside the home closes."""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from prismpath import canon

ZERO = "0" * 64
SEAL_FORMAT = "prismpath.floor-receipts-seal/1"
SEAL_PAYLOAD = "application/vnd.prismpath.floor-receipts"
ANSWERS_SUFFIX = ".answers"                       # the directory of kept operator answers, beside the log and its seal
KEPT_SEALED, KEPT_BODY = ".sealed", ".body"       # an answer's sealed envelope and its body, named by its envelope id
# only these names are kept answers, so a temporary file a cut left behind is never sealed or read
KEPT_NAME = re.compile(r"^[0-9a-f]{64}\.(sealed|body)$")


class FloorLog:
    """The chained receipt file at `path`. The caller holds the floor's lock around `append`."""

    def __init__(self, path: str):
        self.path = path
        self.seal_path = path + ".seal"
        self.answers_path = path + ANSWERS_SUFFIX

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

    def keep_answer(self, envelope_id: str, sealed: bytes, body: bytes) -> None:
        """OP3: keep the sealed operator answer the PEP verified and its body, each written whole and durably, before
        the receipt that names the answer is appended. A cut between the two leaves a kept answer no receipt names,
        never a receipt that names an answer that is not kept. Keeping the same answer again writes the same bytes."""
        if not isinstance(envelope_id, str) or not re.fullmatch(r"[0-9a-f]{64}", envelope_id):
            raise ValueError("an answer is kept under its envelope id, 64 lower case hex digits")
        os.makedirs(self.answers_path, mode=0o700, exist_ok=True)
        for suffix, data in ((KEPT_SEALED, sealed), (KEPT_BODY, body)):
            canon.atomic_write_bytes(os.path.join(self.answers_path, envelope_id + suffix), bytes(data), mode=0o600)
        canon.fsync_dir(self.answers_path)
        canon.fsync_dir(os.path.dirname(self.answers_path) or ".")

    def kept_answers(self) -> Dict[str, str]:
        """{file name: SHA-256} of every kept answer file, empty when none is kept."""
        try:
            names = sorted(name for name in os.listdir(self.answers_path) if KEPT_NAME.match(name))
        except FileNotFoundError:
            return {}
        kept = {}
        for name in names:
            with open(os.path.join(self.answers_path, name), "rb") as handle:
                kept[name] = canon.sha256_hex(handle.read())
        return kept

    def kept_answer(self, envelope_id: str) -> Optional[Tuple[bytes, bytes]]:
        """(sealed envelope, body) of the answer kept under `envelope_id`, None when either file is not there."""
        try:
            with open(os.path.join(self.answers_path, envelope_id + KEPT_SEALED), "rb") as handle:
                sealed = handle.read()
            with open(os.path.join(self.answers_path, envelope_id + KEPT_BODY), "rb") as handle:
                body = handle.read()
        except (FileNotFoundError, NotADirectoryError):
            return None
        return sealed, body

    def seal(self, signer, policy_sha256: Optional[str] = None) -> Dict[str, Any]:
        """Sign the head with `signer` (the instance key) into the seal file, naming `policy_sha256`, the floor's
        policy, when the caller holds one, and `answers`, each kept answer file with its SHA-256, when one is kept. A
        log with no kept answer gets the seal it had before answers were kept. Nothing to seal leaves none."""
        from prismpath.ledgers.intoto import pae
        count, head = self.head()
        if count == 0:
            return {"count": 0}
        doc = {canon.ENCODING_KEY: canon.CANON2, "format": SEAL_FORMAT, "count": count, "head": head,
               "node": bytes(signer.public_raw).hex()}
        if policy_sha256 is not None:
            doc["policy_sha256"] = policy_sha256
        kept = self.kept_answers()
        if kept:
            doc["answers"] = kept
        signature = signer.sign(pae(SEAL_PAYLOAD, canon.canon2_bytes(doc)))
        canon.atomic_write_bytes(self.seal_path, canon.canon2_bytes({**doc, "sig": signature.hex()}))
        if os.name != "nt":
            os.chmod(self.seal_path, 0o600)
        canon.fsync_dir(os.path.dirname(self.seal_path))
        return doc

    def verify(self, node: Optional[bytes] = None) -> Dict[str, Any]:
        """Check the chain and the seal. `node` is the instance public key the seal must be signed by (the one it names
        when None). Answers {receipts, sealed, policy_sha256, answers, problems}, `problems` empty when every check
        holds. `policy_sha256` is the floor policy the seal names, None for a seal that names none, and `answers` the
        kept answer files it names with their SHA-256, None for a seal that names none. A kept file the seal names
        that is gone or whose bytes changed is a problem."""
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
        sealed, policy, answers = None, None, None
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
                sealed, policy, answers = seal["count"], seal.get("policy_sha256"), seal.get("answers")
                # a signature vouches for who wrote the seal, never for what it holds, so what the check below takes
                # as a count and a head is read as one first
                if type(sealed) is not int or sealed < 1 or not isinstance(seal.get("head"), str):
                    raise ValueError("a seal whose count or head does not read")
                if answers is not None and not (isinstance(answers, dict) and all(
                        isinstance(name, str) and KEPT_NAME.match(name) for name in answers)):
                    raise ValueError("a seal whose kept answers do not read")
            except Exception as error:  # noqa: BLE001 - a seal that does not read is a finding
                problems.append(f"the seal does not hold: {error}")
            else:
                if not there:
                    problems.append("the receipt file is gone and its seal is there")
                elif len(lines) < sealed or canon.sha256_hex(lines[sealed - 1]) != seal["head"]:
                    problems.append("the sealed head is no longer in the file")
                kept = self.kept_answers()
                problems.extend(f"the kept answer {name} is not the one the seal names"
                                for name, digest in sorted((answers or {}).items()) if kept.get(name) != digest)
        return {"receipts": len(lines), "sealed": sealed, "policy_sha256": policy, "answers": answers,
                "problems": problems}


def _loads(raw: bytes) -> Any:
    from prismpath.kernel import canon2
    return canon2.loads(raw)
