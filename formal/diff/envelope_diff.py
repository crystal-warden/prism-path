# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Differential harness for the envelope rule of policy distribution (docs/design/spec-policy-distribution.md section 21).

The Lean model of a PEP's bounds (formal/Envelope/) is compiled to an oracle (`formal/.lake/build/bin/envelope-oracle`)
that answers an abstract state and a step with the model's outcome and next state. This module runs the state machine
explorer's sequences (`prismpath/tests/_explore.py`) on the Python PEP, reads the PEP's install state before and after
every call into the model's abstract state, and holds each call to the oracle:

  * a call the PEP answers with an outcome the model names (applied, staged, committed, rolled back, or refused with
    `dist:install-lost`, `dist:bounds-missing`, `dist:seq-replay`, `dist:above-ceiling`, `dist:bad-format`,
    `dist:not-staged`, `dist:incomplete`, or a rollback with no release kept) must get the same outcome from the
    oracle, and the PEP's state after it must be the oracle's;
  * a call the PEP refuses for a check the model leaves out (a signature, the widening rule, a resend that changes
    nothing) must leave the PEP's state as the model's entry step `ground` leaves it, and the oracle must not answer
    `dist:install-lost`, which the PEP checks before anything else;
  * a restart, a loss of files and a provisioning are steps of the environment. The harness reads what the store lost
    from the PEP after the restart (which held sets are gone, whether the record no longer reads or is of another
    domain), runs the model's steps for those losses or for the provisioning, and the PEP's state must be the oracle's.

The explorer runs on `host` and `mesh` PEPs, whose ceiling is a policy list (CL1), with the events every port supports
(`CROSS_EVENTS`) and no injected faults. Neither kind is built with a layout that labels a command field, so no action
floor and no bound pair is sent; those parts of the model are proved and checked at build by `#guard`, not here.

    python formal/diff/envelope_diff.py --sequences 300 --seed 1

Exit status 0 when every call agrees.
"""
from __future__ import annotations

import argparse
import collections
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from prismpath import canon  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import install, kinds  # noqa: E402
from prismpath.tests import _explore as X  # noqa: E402

ORACLE = Path(os.environ.get("PRISMPATH_ENVELOPE_ORACLE")
              or ROOT / "formal" / ".lake" / "build" / "bin" / "envelope-oracle")

FLOOR, FALLBACK, CEILING = install.FLOOR, install.FALLBACK, install.CEILING
KIND_NAME = {FLOOR: "floor", FALLBACK: "fallback", CEILING: "ceiling"}
# The causes the model names, by step: every step's four, and the one or two its own rule adds. A cause the model names
# for another step (`dist:incomplete` of a set whose statements disagree, V10) is a check it leaves out there.
MODEL_CAUSES = {"install-lost", "bounds-missing", "seq-replay", "above-ceiling"}
STEP_CAUSES = {"empty": {"bad-format"}, "floor": {"bad-format"}, "pfloor": {"bad-format"},
               "commit": {"not-staged", "incomplete"}, "rollback": {"no-kept"}}
FIELDS = ("nf", "floor", "fallback", "ceiling", "seq_floor", "seq_fallback", "seq_ceiling", "floor_floor", "floor_fallback",
          "floor_ceiling", "epoch", "ceiling_lost", "record_lost", "record_gone", "ceiling_mark", "pair_floor",
          "pair_ceiling", "active", "previous", "staged")
COMPARED = tuple(name for name in FIELDS if name != "epoch")       # the key epoch is the model's own count


# ----------------------------------------------------------------- the abstract state of a Python PEP
class Names:
    """A number for every table body the PEP holds, the explorer's images by their own number."""

    def __init__(self) -> None:
        self.by_hash: Dict[str, int] = {canon.sha256_hex(X.cached_image(n)): n for n in (5, 6, 7, 9, 10)}

    def of_hash(self, digest: str) -> int:
        return self.by_hash.setdefault(digest, 1000 + len(self.by_hash))

    def of_body(self, body: Optional[bytes]) -> Optional[int]:
        return None if body is None else self.of_hash(canon.sha256_hex(body))

    def of_list(self, body: bytes) -> List[int]:
        return sorted(self.of_hash(one) for one in kinds.read_ceiling_list(body)["bodies"])


def table(bodies, artifact: str) -> Optional[bytes]:
    return bodies.get(artifact) if bodies is not None else None


def abstract(ctx: "Recorder") -> dict:
    """The model's state of the live PEP of `ctx`, with what the model does not hold (`meta`) beside it."""
    pep, names, artifact = ctx.pep, ctx.names, ctx.enforcement_point.artifact
    inst = pep.installed
    rec = inst.record
    floors = inst.floors()
    seqs = dict(rec.seqs) if rec is not None else {kind: floors.get(kind, 0) for kind in KIND_NAME}
    held_floor, held_fallback, held_ceiling = inst.held(FLOOR), inst.held(FALLBACK), inst.held(CEILING)
    staged = None
    if pep.staged is not None:
        staged = (pep.staged.seq, names.of_body(table(pep.staged.bodies, artifact)))
    state = {
        "nf": install.takes_floor(ctx.kind, getattr(pep.adapter, "floor_layout", None)),
        "floor": names.of_body(table(held_floor.bodies, artifact)) if held_floor is not None else None,
        "fallback": names.of_body(table(held_fallback.bodies, artifact)) if held_fallback is not None else None,
        "ceiling": names.of_list(held_ceiling.bodies[kinds.POLICY_LIST]) if held_ceiling is not None else None,
        "seq_floor": seqs[FLOOR], "seq_fallback": seqs[FALLBACK], "seq_ceiling": seqs[CEILING],
        "floor_floor": floors.get(FLOOR, 0), "floor_fallback": floors.get(FALLBACK, 0),
        "floor_ceiling": floors.get(CEILING, 0), "epoch": 0,
        "ceiling_lost": bool(inst.ceiling_lost), "record_lost": bool(inst.record_lost),
        "record_gone": bool(inst.record_lost) and rec is None,
        "ceiling_mark": bool(inst.marks.get("ceiling")),
        "pair_floor": None, "pair_ceiling": None,
        "active": names.of_body(table(pep.active.bodies, artifact)) if pep.active is not None else None,
        "previous": names.of_body(table(pep.previous.bodies, artifact)) if pep.previous is not None else None,
        "staged": staged,
    }
    for kind in (FLOOR, CEILING):
        one = inst.staged.get(kind)
        if one is not None and one.pair() is not None:
            state["pair_" + KIND_NAME[kind]] = one.seq      # never met here: the explorer sends no pair
    meta = {"record_none": rec is None, "witness_lost": bool(inst.witness_lost), "locked": bool(pep.locked),
            "outside": bool(pep.locked or inst.witness_lost or pep.reconciling is not None or pep.held)}
    return {"state": state, "meta": meta}


# ----------------------------------------------------------------- the text form of formal/Envelope/Codec.lean
def _opt(value, write=str) -> str:
    return "-" if value is None else write(value)


def _ceil(ids) -> str:
    return "L" + ",".join(str(one) for one in ids)


def write_state(s: dict) -> str:
    def flag(v):
        return "1" if v else "0"
    if s["pair_floor"] is not None or s["pair_ceiling"] is not None:
        raise ValueError("a staged pair member is outside what the explorer sends")
    return " ".join([
        flag(s["nf"]), _opt(s["floor"]), _opt(s["fallback"]), _opt(s["ceiling"], _ceil),
        str(s["seq_floor"]), str(s["seq_fallback"]), str(s["seq_ceiling"]),
        str(s["floor_floor"]), str(s["floor_fallback"]), str(s["floor_ceiling"]), str(s["epoch"]),
        flag(s["ceiling_lost"]), flag(s["record_lost"]), flag(s["record_gone"]), flag(s["ceiling_mark"]), "-", "-",
        _opt(s["active"]), _opt(s["previous"]),
        _opt(s["staged"], lambda st: f"{st[0]}/{_opt(st[1])}"),
    ])


def read_state(text: str) -> dict:
    words = text.split()
    if len(words) != len(FIELDS):
        raise ValueError(f"the oracle wrote a state of {len(words)} fields: {text!r}")

    def num(t):
        return None if t == "-" else int(t)

    def ceil(t):
        if t == "-":
            return None
        rest = t[1:]
        return [int(one) for one in rest.split(",")] if rest else []

    def staged(t):
        if t == "-":
            return None
        q, b = t.split("/")
        return (int(q), num(b))
    nf, fl, fb, c, qf, qb, qc, wf, wb, wc, ep, cl, rl, rg, cm, pf, pc, a, p, sg = words
    return {"nf": nf == "1", "floor": num(fl), "fallback": num(fb), "ceiling": ceil(c), "seq_floor": int(qf),
            "seq_fallback": int(qb), "seq_ceiling": int(qc), "floor_floor": int(wf), "floor_fallback": int(wb),
            "floor_ceiling": int(wc), "epoch": int(ep), "ceiling_lost": cl == "1", "record_lost": rl == "1",
            "record_gone": rg == "1", "ceiling_mark": cm == "1", "pair_floor": None if pf == "-" else pf,
            "pair_ceiling": None if pc == "-" else pc, "active": num(a), "previous": num(p), "staged": staged(sg)}


class Oracle:
    """The oracle as a long running process answering one line at a time."""

    def __init__(self, path: Path = ORACLE) -> None:
        self.proc = subprocess.Popen([str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.calls = 0

    def step(self, state: dict, step: str) -> Tuple[str, dict]:
        self.proc.stdin.write(write_state(state) + " | " + step + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline().strip()
        self.calls += 1
        if line.startswith("error") or " | " not in line:
            raise RuntimeError(f"the oracle refused the line ({line!r}) for {write_state(state)} | {step}")
        out, after = line.split(" | ", 1)
        return out, read_state(after)

    def close(self) -> None:
        self.proc.stdin.close()
        self.proc.wait(timeout=30)


# ----------------------------------------------------------------- the explorer, recording every call
def py_outcome(answer: str, step: str) -> str:
    """The PEP's answer to `step` in the model's words, `other:...` for one the model does not name there."""
    named = MODEL_CAUSES | STEP_CAUSES.get(step.split()[0], set())
    if answer.startswith("install-"):
        return "applied"
    if answer in ("staged", "committed", "rolled-back"):
        return {"rolled-back": "rolledback"}.get(answer, answer)
    if answer.startswith("refused:dist:"):
        cause = answer[len("refused:dist:"):]
        return "refused:" + cause if cause in named else "other:" + cause
    if answer.startswith("raised:no release is kept"):
        return "refused:no-kept"
    return "other:" + answer


class Recorder(X.Explorer):
    """An explorer that records each call it makes on the PEP, with the abstract state before and after."""

    def __init__(self, root: Path, kind: str) -> None:
        self.names = Names()
        self.records: List[dict] = []
        self._event = "seed"
        super().__init__(root, kind)

    def _model_step(self, sealed: bytes, body: bytes) -> Optional[str]:
        if self._event in ("ceil_empty", "ceil_empty_nw"):
            return f"empty ceiling {self._next_set_seq(CEILING)}"
        envelope = env.read(env.unseal(bytes(sealed))[0])
        artifact, seq, meta = envelope.artifact, envelope.seq, envelope.meta or {}
        if artifact in KIND_NAME:
            if kinds.pair_of(artifact, meta) is not None:
                return None
            if meta.get("as") == kinds.NONE:
                return f"withdraw {seq}" if artifact == FALLBACK else f"empty {KIND_NAME[artifact]} {seq}"
            if artifact == CEILING:
                return f"ceiling {seq} {_ceil(self.names.of_list(bytes(body)))}"
            return f"{KIND_NAME[artifact]} {seq} {self.names.of_body(bytes(body))}"
        if artifact == install.CHANGE:
            return f"change {KIND_NAME[kinds.read_install_change(bytes(body))['set']]} {seq}"
        if artifact == "trust.widening":
            return f"release {seq} -"
        if artifact == self.enforcement_point.artifact:
            return f"release {seq} {self.names.of_body(bytes(body))}"
        return None

    def _call(self, kind: str, step: Optional[str], run):
        before = abstract(self)
        answer = run()
        self.records.append({"kind": kind, "event": self._event, "step": step, "before": before,
                             "after": abstract(self), "answer": answer})
        return answer

    def _pep_stage(self, sealed: bytes, body: bytes) -> str:
        step = self._model_step(sealed, body)
        return self._call("message", step, lambda: super(Recorder, self)._pep_stage(sealed, body))

    def _pep_commit(self, seq: int, policy: str) -> str:
        return self._call("message", f"commit {seq}", lambda: super(Recorder, self)._pep_commit(seq, policy))

    def _pep_rollback(self) -> str:
        return self._call("message", "rollback", lambda: super(Recorder, self)._pep_rollback())

    def step(self, name: str):
        base = name.partition("!")[0]
        self._event = base
        start = len(self.records)
        environment = base.startswith(("start", "lose_", "prov_")) or base == "restore_older_install"
        before = abstract(self) if self.live and environment else None
        keys_before, dom_before = self.ghost.keys, self.dom
        brought = self._next_set_seq(CEILING) if self.live and base == "prov_bring_ceil" else None
        out, count = super().step(name)
        if out is None:
            del self.records[start:]
            return out, count
        if environment and before is not None and self.live:
            self.records.append({"kind": "environment", "event": base, "before": before, "after": abstract(self),
                                 "answer": out, "rekey": self.ghost.keys != keys_before, "brought": brought,
                                 "dom_before": dom_before})
        return out, count


# ----------------------------------------------------------------- comparing
def _ground(state: dict) -> dict:
    """CL3, the model's `ground`: an active release off the held ceiling lapses at every entry point."""
    out = dict(state)
    if out["active"] is not None and out["ceiling"] is not None and out["active"] not in out["ceiling"]:
        out["active"] = None
    return out


def _diff(want: dict, got: dict) -> Dict[str, tuple]:
    return {name: (want[name], got[name]) for name in COMPARED if want[name] != got[name]}


# CL4 says a set dropped at a start in another domain "comes back only at a new `seq`", and a ceiling held then "stays
# lost through any number of later domain changes and starts". The Python PEP keeps the record on disk unchanged, so a
# later start back in the record's own domain with no write between reads the dropped sets again at their old
# sequences. The model follows the spec and has no step for it; the harness counts each such start as a finding and does
# not hold it to the model.
DOMAIN_RETURN = "a start back in the record's domain reads the sets a domain change dropped (CL4)"
# A record whose copies did not read and came back unchanged on disk (`restore_older_install` of the record the witness
# names) is read again at the next start (SI3). That repair is of section 21.8, which the model leaves out; such a start
# is counted and not held to the model.
RECORD_BACK = "a start reads again a record whose copies came back on disk (SI3, outside the model)"


def environment_steps(record: dict) -> Optional[List[str]]:
    """The model's steps for what an environment event did, read from the PEP after it, or None for DOMAIN_RETURN."""
    before, after = record["before"]["state"], record["after"]["state"]
    event = record["event"]
    if event.startswith("prov_"):
        if not str(record["answer"]).startswith("provisioned"):
            return []
        steps = ["provision 1" if record["rekey"] else "provision 0"]
        if event == "prov_bring_ceil":
            steps.append(f"ceiling {record['brought']} {_ceil(after['ceiling'] or [])}")
        return steps
    if event.startswith("start"):
        if after["record_gone"] and not before["record_gone"]:
            return ["loserecord"]                             # no copy of the record reads now (IS10, SI3)
        if after["record_lost"] and not before["record_lost"]:
            return ["domain"]                                 # the record is of another domain (CL4)
        if before["record_gone"] and not after["record_lost"]:
            return []                                         # see RECORD_BACK
        if before["record_lost"] and not after["record_lost"]:
            return None                                       # a finding: see DOMAIN_RETURN
        return [f"lose {KIND_NAME[kind]}" for kind in (FLOOR, FALLBACK, CEILING)
                if before[KIND_NAME[kind]] is not None and after[KIND_NAME[kind]] is None]
    return []                                                  # a loss on disk shows at the next start


def check(records: List[dict], oracle: Oracle, tally: collections.Counter, findings: List[str]) -> List[str]:
    """Hold every record of one sequence to the oracle. Returns the disagreements, and adds to `findings` each start
    that is DOMAIN_RETURN."""
    bad: List[str] = []
    for index, record in enumerate(records):
        before, after = record["before"], record["after"]
        if before["meta"]["outside"] or after["meta"]["outside"]:
            tally["outside the model (locked, witness lost, held or reconciling)"] += 1
            return bad                                          # the rest of the sequence is outside it too
        where = f"#{index} {record['event']}"
        if record["kind"] == "environment":
            state = before["state"]
            steps = environment_steps(record)
            if steps is None:
                tally["finding: " + DOMAIN_RETURN] += 1
                findings.append(f"{where}: {DOMAIN_RETURN}")
                continue
            if not steps and before["state"]["record_gone"] and not after["state"]["record_lost"]:
                tally[RECORD_BACK] += 1
                continue
            for one in steps:
                _out, state = oracle.step(state, one)
            diff = _diff(state, after["state"])
            tally["environment " + (",".join(s.split()[0] for s in steps) or "none")] += 1
            if diff:
                bad.append(f"{where} {steps}: the PEP's state is not the model's {diff}")
            continue
        if record["step"] is None:
            tally["message the model does not name"] += 1
            continue
        model_out, model_after = oracle.step(before["state"], record["step"])
        py = py_outcome(record["answer"], record["step"])
        tally[f"{record['step'].split()[0]} {py}"] += 1
        if py.startswith("other:"):
            diff = _diff(_ground(before["state"]), after["state"])
            if diff:
                bad.append(f"{where} {record['step']}: the PEP refused ({record['answer']}) but changed {diff}")
            if model_out == "refused:install-lost":
                bad.append(f"{where} {record['step']}: the model refuses with install-lost, the PEP {record['answer']}")
            continue
        if model_out != py:
            bad.append(f"{where} {record['step']}: the model answers {model_out}, the PEP {record['answer']}")
            continue
        diff = _diff(model_after, after["state"])
        if diff:
            bad.append(f"{where} {record['step']}: after {py} the PEP's state is not the model's {diff}")
    return bad


# ----------------------------------------------------------------- sequences
def sample(root: Path, kind: str, rng: random.Random, index: int, *, min_len: int = 4, max_len: int = 8) -> Recorder:
    """One explorer sequence as `_explore.sample_sequences` draws it, with no injected faults and the events every port
    supports, then the explorer's closing probes."""
    seed_names = list(X.SEEDS)
    seed_name = seed_names[index % len(seed_names)]
    ctx = Recorder(root, kind)
    for step in X.SEEDS[seed_name]:
        ctx.step(step)
    length = rng.randint(min_len, max_len)
    chosen, attempts = 0, 0
    while chosen < length and attempts < length * 8:
        attempts += 1
        if not ctx.live or (ctx.ghost.corrupted is not None and rng.random() < 0.7):
            event = rng.choice(("startA", "startB", "startC"))
        else:
            event = rng.choice(X.CROSS_EVENTS)
        out, _count = ctx.step(event)
        if out is not None:
            chosen += 1
    if not ctx.live:
        ctx.step(f"start{ctx.dom}")
    for probe in ("rel_over", "ceil_old", "fb_old", "rollback"):
        if ctx.live:
            ctx.step(probe)
    return ctx


def run(sequences: int, seed: int, kinds_run=("mesh", "host")) -> dict:
    rng = random.Random(seed)
    tally: collections.Counter = collections.Counter()
    disagreements: Dict[str, List[str]] = {}
    findings: Dict[str, List[str]] = {}
    oracle = Oracle()
    calls = 0
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for index in range(sequences):
                kind = kinds_run[index % len(kinds_run)]
                work = Path(tmp) / f"seq_{index}"
                ctx = sample(work, kind, rng, index)
                calls += len(ctx.records)
                found: List[str] = []
                bad = check(ctx.records, oracle, tally, found)
                if bad:
                    disagreements[f"{kind} {index} {ctx.path}"] = bad
                if found:
                    findings[f"{kind} {index} {ctx.path}"] = found
                shutil.rmtree(work, ignore_errors=True)
    finally:
        oracle.close()
    return {"sequences": sequences, "calls": calls, "oracle_calls": oracle.calls, "tally": tally,
            "disagreements": disagreements, "findings": findings}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--sequences", type=int, default=300)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    if not ORACLE.exists():
        print(f"the envelope oracle is not built ({ORACLE}); cd formal && lake build", file=sys.stderr)
        return 2
    result = run(args.sequences, args.seed)
    print(f"{result['sequences']} sequences, {result['calls']} recorded calls, {result['oracle_calls']} oracle steps, "
          f"{len(result['disagreements'])} sequences that disagree, {len(result['findings'])} with the finding")
    for name, count in sorted(result["tally"].items()):
        print(f"  {count:6d} {name}")
    for name, bad in list(result["disagreements"].items())[:20]:
        print(f"  {name}")
        for line in bad[:5]:
            print(f"    {line}")
    return 0 if not result["disagreements"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
