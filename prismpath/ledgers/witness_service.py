# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The outside witness as its own party, and the deployment's side of asking it.

`witness.Witness` holds the rule: it cosigns a root only when it extends the last one it cosigned. This module runs
that rule as a separate party on a second machine, and has a deployment ask it at each seal.

The witness home, made by `prismpath witness init`:

    witness.key     the witness's own Ed25519 key, PKCS8 PEM, mode 0600. Never an instance or authority key: init
                    refuses a key that is one of the signer keys it is told to accept, or that sits beside an
                    instance or authority public key with the same bytes, and refuses a home that holds either key
    witness.pub     its raw 32 byte public key, which a deployment pins
    signers/        the raw public keys of the instance keys it accepts, one `<key id>.pub` each
    home-authorities/   the raw public keys of the agent homes' authority keys it accepts for a home's generation
                    (`home_generation`) and for nothing else, one `<key id>.pub` each. Pinning is the witness
                    operator's own act: no key reaches this folder because a home asked
    state.json      the last root it cosigned per signer, log and run (`prismpath-witness-state/1`)

The request, one JSON object, the same over HTTP and in a file:

    {"format": "prismpath-witness-request/1", "statement": {...}, "proof": ["<hex>", ...], "run": "<name>"}

`statement` is a root statement as it was signed, `proof` the RFC 6962 consistency proof from the last root the
witness cosigned for this signer, log and run to this one, and `run` (only with a core run root) the run's name.
A request whose `statement` is a `prismpath-home-generation/1` statement takes no `proof` and no `run`, and is answered
with a `prismpath-home-witness/1` cosignature (`home_generation`). The answer is `{"format": "prismpath-witness-answer/1", "cosignature": {...}}`, or
`{"format": "prismpath-witness-answer/1", "refused": "<reason>", "cause": "<words>"}`.

Over HTTP the witness answers `GET /witness/v1/head?signer=&format=&log=&run=` with the last cosignature it gave for
that head, or null, which `verify --ask-witness` checks against the record, and `POST /witness/v1/cosign`: 200 with a cosignature, 409 with a refusal, 400 for
a request that does not read, 413 for one over `MAX_REQUEST` bytes. It opens no connection itself. It writes its new
head to `state.json` before it answers, so a restart never forgets a root it cosigned and never cosigns a fork of
it. Requests are answered one at a time.

The deployment's side. A home that pins a witness (`witness.pub`, the raw public key) and names it (`witness.url`,
one line, `http://host:port`) asks it at every seal of a run (`ask_at_seal`). The cosignature it gets back is checked
under the pinned key and appended to the witness file beside the run's root statement. A witness that cannot be
reached, refuses, or answers with something that does not verify never stops the seal or the agent: the run is
sealed, and `witness.attempt.json` in the run says it is unwitnessed and why (verify, with the witness pinned,
refuses such a run and prints the cause), with the request that was sent in
`witness.request.json`, so an operator can carry it to a witness with no network (`prismpath witness cosign`) and
append the cosignature it writes to the witness file.

What a cosignature does not prove is in `witness`: a decision left out before the first seal the witness saw, and a
witness that colludes with the key holder. Its `time_us` is the witness's own clock until the cosigned statement's
hash is anchored (`prismpath ledger anchor --cosignatures`).
"""
from __future__ import annotations

import http.client
import json
import os
import stat
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from prismpath import canon
from prismpath.kernel import canon2
from prismpath.ledgers import core_evidence, home_generation
from prismpath.ledgers import root_statement as rs
from prismpath.ledgers import witness
from prismpath.onion import keys

KEY = "witness.key"
PUB = "witness.pub"
SIGNERS = "signers"
HOME_AUTHORITIES = "home-authorities"
STATE = "state.json"
REQUEST_FORMAT = "prismpath-witness-request/1"
ANSWER_FORMAT = "prismpath-witness-answer/1"
ATTEMPT_FORMAT = "prismpath-witness-attempt/1"
PATH = "/witness/v1/cosign"
HEAD_PATH = "/witness/v1/head"
HEAD_FORMAT = "prismpath-witness-head/1"
MAX_REQUEST = 256 * 1024             # a statement and a proof of at most 64 hashes fit many times over
MAX_ANSWER = 64 * 1024
TIMEOUT = 3.0                        # how long a seal waits for the witness before it seals unwitnessed

# the deployment's side, in a home and in a run directory
PIN = "witness.pub"                  # run_store.WITNESS_PIN
URL = "witness.url"
ATTEMPT = "witness.attempt.json"
REQUEST = "witness.request.json"
COSIGNED = "cosigned"


class WitnessError(Exception):
    """A witness home that cannot be made or loaded, or a request that does not read."""


class Unreachable(Exception):
    """The witness did not answer, or answered something that is not an answer."""


# ------------------------------------------------------------------ the witness home

def _refuse_party_key(public: bytes, signer_ids: Iterable[str], beside: Path) -> None:
    key_id = rs.key_id_of(public)
    if key_id in set(signer_ids):
        raise WitnessError("the witness key is one of the instance keys it would accept; a witness is a second "
                           "party with a key of its own")
    for name in ("instance.pub", "authority.pub"):
        other = beside / name
        if other.is_file() and other.read_bytes() == public:
            raise WitnessError(f"the witness key is the {name.split('.')[0]} key beside it ({other}); a witness "
                               f"never holds a deployment's key")


def init(home: Path, signers: List[bytes], key_path: Optional[Path] = None,
         home_authorities: Optional[List[bytes]] = None) -> Dict[str, Any]:
    """Make a witness home: a new Ed25519 key (or the key at `key_path`, checked to be no deployment key), the signer
    keys it accepts, the authority keys of the agent homes whose generation it keeps, and no state. Returns the key id
    and paths, never the private half."""
    home = Path(home)
    home_authorities = list(home_authorities or [])
    if not signers and not home_authorities:
        raise WitnessError("a witness accepts at least one key: pass an instance public key with --signer or a "
                           "home's authority public key with --home-authority")
    for raw in [*signers, *home_authorities]:
        if len(raw) != 32:
            raise WitnessError("a signer key is a raw 32 byte Ed25519 public key (instance.pub or authority.pub)")
    if {rs.key_id_of(raw) for raw in signers} & {rs.key_id_of(raw) for raw in home_authorities}:
        raise WitnessError("a key is named both as an instance key and as a home's authority key; the two never sign "
                           "alike")
    for name in ("instance.key", "authority.key"):
        if (home / name).exists():
            raise WitnessError(f"{home} holds {name}: a witness home is its own, never a deployment's home")
    if (home / KEY).exists() or (home / PUB).exists():
        raise WitnessError(f"{home} already holds a witness key; the cosignatures it made verify only under it")
    signer_ids = [rs.key_id_of(raw) for raw in [*signers, *home_authorities]]
    home.mkdir(parents=True, exist_ok=True)
    if key_path is None:
        info = keys.keygen(str(home), "witness", replace=False)
        public = Path(info["public"]).read_bytes()
        if rs.key_id_of(public) in signer_ids:          # never, but the rule is the rule
            raise WitnessError("the new witness key is a signer key")
    else:
        key_path = Path(key_path)
        signer = keys.load_signer(str(key_path))
        public = keys.public_raw_of(signer)
        _refuse_party_key(public, signer_ids, key_path.parent)
        fd = os.open(str(home / KEY), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(key_path.read_bytes())
        (home / PUB).write_bytes(public)
    os.chmod(home / KEY, 0o600)
    (home / SIGNERS).mkdir(exist_ok=True)
    for raw in signers:
        (home / SIGNERS / f"{rs.key_id_of(raw)}.pub").write_bytes(raw)
    if home_authorities:
        (home / HOME_AUTHORITIES).mkdir(exist_ok=True)
        for raw in home_authorities:
            (home / HOME_AUTHORITIES / f"{rs.key_id_of(raw)}.pub").write_bytes(raw)
    key_id = rs.key_id_of(public)
    return {"home": str(home), "key_id": key_id, "fingerprint": rs.fingerprint(key_id), "public": str(home / PUB),
            "signers": [rs.fingerprint(rs.key_id_of(raw)) for raw in signers],
            "home_authorities": [rs.fingerprint(rs.key_id_of(raw)) for raw in home_authorities]}


def load(home: Path) -> witness.Witness:
    """The witness a home holds, with its state. Refuses a key file others can read and a key that is a signer's."""
    home = Path(home)
    path = home / KEY
    if not path.is_file():
        raise WitnessError(f"{home} is not a witness home (no {KEY}); make one with `prismpath witness init`")
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise WitnessError(f"{path} can be read by others; it must be mode 0600")
    signers = [p.read_bytes() for p in sorted((home / SIGNERS).glob("*.pub"))] if (home / SIGNERS).is_dir() else []
    authorities = [p.read_bytes() for p in sorted((home / HOME_AUTHORITIES).glob("*.pub"))] \
        if (home / HOME_AUTHORITIES).is_dir() else []
    try:
        return witness.Witness(keys.load_signer(str(path)), signers, str(home / STATE), authorities)
    except ValueError as error:
        raise WitnessError(str(error)) from None


# ------------------------------------------------------------------ requests and answers

def request(statement: dict, proof: Optional[List[str]] = None, run: Optional[str] = None) -> Dict[str, Any]:
    doc: Dict[str, Any] = {"format": REQUEST_FORMAT, "statement": statement, "proof": list(proof or [])}
    if run is not None:
        doc["run"] = run
    return doc


def answer(w: witness.Witness, doc: Any, time_us: Optional[int] = None) -> Tuple[int, Dict[str, Any]]:
    """(HTTP status, answer) for one request: 200 and the cosignature, 409 and the refusal, 400 for a request that
    does not read. The witness's state is on disk before a 200 is returned."""
    if not isinstance(doc, dict) or doc.get("format") != REQUEST_FORMAT or not isinstance(doc.get("statement"), dict) \
            or set(doc) - {"format", "statement", "proof", "run"}:
        return 400, {"format": ANSWER_FORMAT, "refused": "bad_request", "cause": f"not a {REQUEST_FORMAT} request"}
    proof = doc.get("proof", [])
    if not isinstance(proof, list) or len(proof) > 64 or not all(_hex32(item) for item in proof):
        return 400, {"format": ANSWER_FORMAT, "refused": "bad_request", "cause": "the proof is not a list of hashes"}
    try:
        if doc["statement"].get("format") == home_generation.FORMAT:
            if proof or "run" in doc:
                return 400, {"format": ANSWER_FORMAT, "refused": "bad_request",
                             "cause": "a home statement takes no proof and no run"}
            cosignature = w.cosign_home(doc["statement"], time_us=time_us)
        else:
            cosignature = w.cosign(doc["statement"], proof, time_us=time_us, run=doc.get("run"))
    except witness.Refused as refused:
        return 409, {"format": ANSWER_FORMAT, "refused": refused.reason, "cause": str(refused)}
    except (KeyError, TypeError, ValueError, canon.CanonicalError) as error:
        return 400, {"format": ANSWER_FORMAT, "refused": "bad_request", "cause": f"the statement does not read: {error}"}
    return 200, {"format": ANSWER_FORMAT, "cosignature": cosignature}


def _hex32(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and not value.strip("0123456789abcdef")


def cosign_file(home: Path, request_path: Path, out_path: Path) -> Dict[str, Any]:
    """`prismpath witness cosign`: answer a request read from a file, for a witness with no network. The cosignature
    is written to `out_path` as one canon/2 line, ready to append to the run's witness file."""
    w = load(home)
    try:
        doc = json.loads(Path(request_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise WitnessError(f"{request_path} does not read as a request: {error}") from None
    status, out = answer(w, doc)
    if status == 200:
        canon.atomic_write(str(out_path), canon.canon2_bytes(out["cosignature"]).decode("utf-8") + "\n")
    return out


# ------------------------------------------------------------------ the listener

class WitnessServer(ThreadingHTTPServer):
    """The witness's listener. It never opens a connection. One request is answered at a time, under `lock`."""

    daemon_threads = True

    def __init__(self, address, w: witness.Witness):
        super().__init__(address, _Handler)
        self.witness = w
        self.lock = threading.Lock()


class _Handler(BaseHTTPRequestHandler):
    server: WitnessServer
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args) -> None:
        return

    def _send(self, status: int, doc: Optional[dict] = None) -> None:
        data = json.dumps(doc, sort_keys=True).encode("utf-8") if doc is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if data:
            self.wfile.write(data)

    def do_GET(self) -> None:
        """`GET /witness/v1/head?signer=&format=&log=&run=`: the last cosignature for that head, or null. The answer is
        the witness's own signed cosignature, so a reader checks it under the pinned key and needs nothing else."""
        parts = urllib.parse.urlsplit(self.path)
        if parts.path != HEAD_PATH:
            return self._send(404)
        query = {name: values[0] for name, values in urllib.parse.parse_qs(parts.query).items()}
        if not {"signer", "format", "log"} <= set(query) or set(query) - {"signer", "format", "log", "run"}:
            return self._send(400, {"format": HEAD_FORMAT, "refused": "bad_request", "cause": "signer, format and log"})
        with self.server.lock:
            cosignature = self.server.witness.head(query["signer"], query["format"], query["log"], query.get("run"))
        return self._send(200, {"format": HEAD_FORMAT, "cosignature": cosignature})

    def do_POST(self) -> None:
        if urllib.parse.urlsplit(self.path).path != PATH:
            return self._send(404)
        length = self.headers.get("Content-Length")
        if length is None or not length.isdigit() or int(length) > MAX_REQUEST:
            return self._send(413)
        data = self.rfile.read(int(length))
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self._send(400, {"format": ANSWER_FORMAT, "refused": "bad_request", "cause": "not JSON"})
        with self.server.lock:
            try:
                status, out = answer(self.server.witness, doc)
            except OSError as error:        # the state could not be written: no cosignature leaves the witness
                status, out = 503, {"format": ANSWER_FORMAT, "refused": "state_not_written", "cause": str(error)}
        return self._send(status, out)


def serve(home: Path, address: Tuple[str, int]) -> WitnessServer:
    """A listener for the witness home on `address`, not yet serving. Call `serve_forever`, or run it on a thread."""
    return WitnessServer(address, load(home))


# ------------------------------------------------------------------ the deployment's side

def ask(url: str, doc: Dict[str, Any], timeout: float = TIMEOUT) -> Dict[str, Any]:
    """POST one request to the witness at `url` (http://host:port) and return its answer, a cosignature or a refusal.
    Raises Unreachable when it does not answer in `timeout` or answers something that is not an answer."""
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme != "http" or not parts.hostname:
        raise Unreachable(f"{url!r} is not an http://host:port address")
    connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        body = json.dumps(doc, sort_keys=True).encode("utf-8")
        connection.request("POST", PATH, body=body, headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        length = response.getheader("Content-Length")
        if length is None or not length.isdigit() or int(length) > MAX_ANSWER:
            raise Unreachable(f"the witness answered {response.status} with no answer of a bounded length")
        out = json.loads(response.read(int(length)).decode("utf-8"))
    except (OSError, http.client.HTTPException, UnicodeDecodeError, ValueError) as error:
        raise Unreachable(f"the witness at {url.strip()} did not answer: {error}") from None
    finally:
        connection.close()
    if not isinstance(out, dict) or out.get("format") != ANSWER_FORMAT:
        raise Unreachable(f"the witness answered {response.status} with something that is not an answer")
    return out


def ask_head(url: str, signer_key_id: str, fmt: str, log: str, run: Optional[str],
             timeout: float = TIMEOUT) -> Optional[Dict[str, Any]]:
    """The last cosignature the witness at `url` gave for this signer, format, log and run, or None when it gave
    none. Raises Unreachable when it does not answer. The caller checks the cosignature under its pinned key."""
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme != "http" or not parts.hostname:
        raise Unreachable(f"{url!r} is not an http://host:port address")
    query = {"signer": signer_key_id, "format": fmt, "log": log, **({"run": run} if run is not None else {})}
    connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        connection.request("GET", HEAD_PATH + "?" + urllib.parse.urlencode(query))
        response = connection.getresponse()
        length = response.getheader("Content-Length")
        if response.status != 200 or length is None or not length.isdigit() or int(length) > MAX_ANSWER:
            raise Unreachable(f"the witness at {url.strip()} answered {response.status} to the head request")
        out = json.loads(response.read(int(length)).decode("utf-8"))
    except (OSError, http.client.HTTPException, UnicodeDecodeError, ValueError) as error:
        raise Unreachable(f"the witness at {url.strip()} did not answer: {error}") from None
    finally:
        connection.close()
    if not isinstance(out, dict) or out.get("format") != HEAD_FORMAT or "cosignature" not in out \
            or not (out["cosignature"] is None or isinstance(out["cosignature"], dict)):
        raise Unreachable(f"the witness at {url.strip()} answered something that is not a head")
    return out["cosignature"]


def read_pin_file(path: Optional[str], error=WitnessError) -> Optional[bytes]:
    """The reader's own copy of the witness key, raw 32 bytes, or None when no path was given. Raises `error`."""
    if path is None:
        return None
    raw = Path(path).read_bytes()
    if len(raw) != 32:
        raise error(f"{path} is not a raw 32 byte witness public key (the witness home's witness.pub)")
    return raw


def verify_suffix(report: Optional[Dict[str, Any]]) -> str:
    """The witness's part of a verify line: its status, how many findings and the cause, or nothing when none is pinned."""
    if not report or report.get("status") == "not pinned":
        return ""
    count = f" ({len(report['findings'])} findings)" if report.get("findings") else ""
    return f"; witness {report['status']}{count}" + (f" ({report['cause']})" if report.get("cause") else "")


def _pinned(home: Path) -> Optional[bytes]:
    pin = Path(home) / PIN
    return pin.read_bytes() if pin.is_file() else None


def report_for_run(run_dir: Path, name: str, keys: Optional[Path], witness_pin: Optional[bytes] = None,
                   ask_witness: Optional[str] = None) -> Dict[str, Any]:
    """The outside witness's standing for this run, and `ok`, whether it lets the run verify.

    The pin is the reader's own witness key when one is given, else the home's (`witness.pub`, the raw public key).
    A reader with no keys directory passes None and holds only the pin it was given.
    With none, and no witness named (`witness.url`), the result says not pinned and is ok. A witness named with no
    key pinned is not ok. With a pin, `witness.verify_run` reads the cosigned roots file beside the roots: a
    cosignature of an earlier root of this run counts only when that root is the Merkle root of the first that
    many receipts here. Only `witnessed` is ok. A run with no cosigned roots file, or with no cosignature of its
    root, is unwitnessed and not ok, with the cause its last seal recorded when there is one, because a writer who
    cuts receipts can delete that file too. `ask_witness` also asks the witness for the last root it cosigned for
    this run, and a record shorter than that root or not extending it is not ok and says which."""
    public = witness_pin
    if public is None and keys is not None and (keys / PIN).is_file():
        public = (keys / PIN).read_bytes()
    if public is None:
        if (keys is not None and (keys / URL).is_file()) or ask_witness:
            return {"status": witness.INVALID, "ok": False, "findings": [],
                    "cause": "a witness is named but no witness key is pinned (witness.pub), so nothing it "
                             "cosigned can be checked"}
        return {"status": "not pinned", "ok": True}
    if len(public) != 32:
        return {"status": witness.INVALID, "ok": False, "findings": [{"finding": "witness_key_not_32_bytes"}],
                "cause": "the pinned witness key is not a raw 32 byte public key"}
    roots = run_dir / "receipts.roots.jsonl"
    statement = canon2.loads(roots.read_bytes().rstrip(b"\n"))
    leaves = [core_evidence.sha256_hex(line) for line in (run_dir / "receipts.jsonl").read_bytes().split(b"\n")[:-1]]
    path = Path(witness.witness_path_for(str(roots)))
    cosignatures, findings = witness.read(str(path))
    report = witness.verify_run(statement, leaves, name, cosignatures, [public], findings)
    if report["status"] == witness.UNWITNESSED:
        attempt = read_attempt(run_dir, witness.subject_of(statement)[1])
        recorded = (attempt or {}).get("cause")
        if recorded:
            report["cause"] = recorded + (" (and the run has no cosigned roots file)" if not path.exists() else "")
        elif not path.exists():
            report["cause"] = ("the run has no cosigned roots file though a witness is pinned, so a cut and a "
                               "new seal cannot be ruled out")
        else:
            report["cause"] = "no cosignature of this root though a witness is pinned, and no seal recorded why"
    elif report["status"] == witness.INVALID:
        report["cause"] = "a cosignature contradicts the record: " + ", ".join(
            sorted({finding["finding"] for finding in report["findings"]}))
    report["ok"] = report["status"] == witness.WITNESSED
    if ask_witness:
        try:
            held = ask_head(ask_witness, statement["key_id"], statement["format"], statement["log"],
                             name)
            problem = witness.check_against_head(held, statement, leaves, name, public)
        except Unreachable as error:
            problem = f"asked the witness and got no answer: {error}"
        report["asked"] = {"url": ask_witness, "agrees": problem is None, "cause": problem}
        if problem:
            report["ok"] = False
            report["cause"] = problem
    return report


def last_cosigned_leaves(cosignatures: List[dict], public: bytes, run: str, statement_key_id: str) -> int:
    """How many leaves the last root the pinned witness cosigned for this run held, 0 when it cosigned none."""
    key_id = rs.key_id_of(public)
    best = 0
    for cosignature in cosignatures:
        if witness.cosignature_problem(cosignature) is None and cosignature["witness_key_id"] == key_id \
                and cosignature.get(witness.RUN) == run and cosignature["signer_key_id"] == statement_key_id:
            best = max(best, cosignature["leaves"])
    return best


def ask_at_seal(run_dir: Path, home: Path, statement: dict, leaves: List[str], run: str,
                timeout: Optional[float] = None, asks: bool = True) -> Optional[Dict[str, Any]]:
    """At a seal: ask the home's witness to cosign the run's new root statement, with the consistency proof from the
    last root it cosigned for this run. Returns the attempt record (also written to `witness.attempt.json`), or None
    when the home pins no witness or `asks` is false. Never raises: a witness that is not there leaves the run sealed
    and unwitnessed, with the cause. `asks` is false for a reader that seals a throwaway copy of a run (the agent
    doctor), since a cosignature of the copy's root would move the witness's last root for a run never sealed there."""
    try:
        public = _pinned(home)
    except OSError:
        public = None
    if public is None or not asks:
        return None
    run_dir = Path(run_dir)
    roots = run_dir / "receipts.roots.jsonl"
    path = witness.witness_path_for(str(roots))
    digest = witness.subject_of(statement)[1]
    attempt: Dict[str, Any] = {"format": ATTEMPT_FORMAT, "run": run, "statement_sha256": digest}
    doc = None
    try:
        if len(public) != 32:
            raise Unreachable("the pinned witness key is not a raw 32 byte public key")
        cosignatures, _findings = witness.read(path)
        old = last_cosigned_leaves(cosignatures, public, run, statement["key_id"])
        proof = rs.consistency_proof(leaves, old) if 0 < old < len(leaves) else []
        doc = request(statement, proof, run)
        url_path = Path(home) / URL
        if not url_path.is_file():
            raise Unreachable(f"no witness is named ({URL} is missing beside {PIN})")
        out = ask(url_path.read_text(encoding="utf-8").strip(), doc,
                  timeout=TIMEOUT if timeout is None else timeout)
        if "cosignature" not in out:
            raise Unreachable(f"the witness refused ({out.get('refused')}): {out.get('cause')}")
        cosignature = out["cosignature"]
        problem = witness.cosignature_problem(cosignature)
        if problem or cosignature["witness_key_id"] != rs.key_id_of(public) \
                or cosignature["statement_sha256"] != digest or cosignature.get(witness.RUN) != run:
            raise Unreachable(f"the witness answered a cosignature that is not of this statement under the pinned "
                              f"key ({problem or 'another key or statement'})")
        witness.append(path, cosignature)
        attempt.update(status=COSIGNED, cause=None)
        _remove(run_dir / REQUEST)
    except Exception as error:  # noqa: BLE001 - a witness never stops the seal
        attempt.update(status=witness.UNWITNESSED, cause=str(error) or type(error).__name__)
        if doc is not None:
            try:
                canon.atomic_write(str(run_dir / REQUEST), json.dumps(doc, sort_keys=True) + "\n")
            except OSError:
                pass
    try:
        canon.atomic_write(str(run_dir / ATTEMPT), json.dumps(attempt, sort_keys=True) + "\n")
    except OSError:
        pass
    return attempt


def _remove(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def read_attempt(run_dir: Path, digest: str) -> Optional[Dict[str, Any]]:
    """The seal's last witness attempt for the statement with this hash, or None when there is none for it."""
    try:
        doc = json.loads((Path(run_dir) / ATTEMPT).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("format") != ATTEMPT_FORMAT or doc.get("statement_sha256") != digest:
        return None
    return doc
