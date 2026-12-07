-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Crystal Warden Supply Chain Labs LLC
import Envelope.Model
/-!
# The envelope oracle's instance and its text form

The oracle runs `Envelope.step` at one instance of the model, the one a `host` or a `mesh` PEP has (CL1): a body is a
number naming a table, a ceiling is the list of the tables it holds, and a table is inside a ceiling when it is on the
list. The differential harness (formal/diff/envelope_diff.py) names each table the Python PEP sees by a number.

One line in is a state and a step, `STATE | STEP`, and one line out is the step's answer and the state after it,
`OUT | STATE`.

A state is twenty fields separated by spaces: `needsFloor floor fallback ceiling seqFloor seqFallback seqCeiling
floorFloor floorFallback floorCeiling epoch ceilingLost recordLost recordGone ceilingMark pairFloor pairCeiling active
previous staged`, the three `floor..` fields the witness's sequence floors. A flag is `0` or `1`, an absent value
`-`, a body a number, a ceiling `L` and its tables separated by commas (`L5,7`, and `L` for the empty list), a pair
member `seq/body/partner` (`3/L5,7/2` for a ceiling), and a staged release `seq/body` with `-` for a body not yet
staged.

A step is one of `floor Q B`, `fallback Q B`, `withdraw Q`, `ceiling Q L..`, `empty K Q`, `pfloor Q B P`,
`pceiling Q L.. P`, `change K Q`, `release Q B|-`, `commit Q`, `rollback`, `provision 0|1`, `lose K`, `loserecord` and
`domain`, where `K` is `floor`, `fallback` or `ceiling`.
-/

namespace Envelope.Codec

open Envelope

abbrev Body := Nat
abbrev Ceil := List Nat
abbrev St := State Body Ceil

/-- CL1 for a kind that cannot decide: a table is inside a ceiling when its body hash is on the list. -/
def onList (b : Body) (c : Ceil) : Bool := c.contains b

def run (s : St) (e : Step Body Ceil) : St × Out := step onList s e

/-! ## Writing -/

def wBool (b : Bool) : String := if b then "1" else "0"
def wOpt {α} (f : α → String) : Option α → String
  | none => "-"
  | some a => f a
def wCeil (c : Ceil) : String := "L" ++ ",".intercalate (c.map toString)

def wCause : Cause → String
  | .installLost => "install-lost"
  | .boundsMissing => "bounds-missing"
  | .seqReplay => "seq-replay"
  | .aboveCeiling => "above-ceiling"
  | .badFormat => "bad-format"
  | .notStaged => "not-staged"
  | .incomplete => "incomplete"
  | .noKept => "no-kept"

def wOut : Out → String
  | .applied => "applied"
  | .staged => "staged"
  | .committed => "committed"
  | .rolledBack => "rolledback"
  | .done => "done"
  | .refused c => "refused:" ++ wCause c

def wState (s : St) : String :=
  " ".intercalate
    [wBool s.needsFloor, wOpt toString s.floor, wOpt toString s.fallback, wOpt wCeil s.ceiling,
     toString s.seqs.floor, toString s.seqs.fallback, toString s.seqs.ceiling,
     toString s.floors.floor, toString s.floors.fallback, toString s.floors.ceiling, toString s.epoch,
     wBool s.ceilingLost, wBool s.recordLost, wBool s.recordGone, wBool s.ceilingMark,
     wOpt (fun (q, b, p) => s!"{q}/{b}/{p}") s.pairFloor,
     wOpt (fun (q, c, p) => s!"{q}/{wCeil c}/{p}") s.pairCeiling,
     wOpt toString s.active, wOpt toString s.previous,
     wOpt (fun (q, b) => s!"{q}/{wOpt toString b}") s.staged]

/-! ## Reading -/

def rNat (t : String) : Option Nat := t.toNat?
def rBool (t : String) : Option Bool :=
  if t == "0" then some false else if t == "1" then some true else none
def rOpt {α} (f : String → Option α) (t : String) : Option (Option α) :=
  if t == "-" then some none else (f t).map some
def rCeil (t : String) : Option Ceil :=
  if t.startsWith "L" then
    let rest := (t.drop 1).toString
    if rest.isEmpty then some [] else (rest.splitOn ",").mapM rNat
  else none
def rKind : String → Option Kind
  | "floor" => some .floor
  | "fallback" => some .fallback
  | "ceiling" => some .ceiling
  | _ => none

def rPairF (t : String) : Option (Nat × Body × Nat) :=
  match t.splitOn "/" with
  | [q, b, p] => do pure (← rNat q, ← rNat b, ← rNat p)
  | _ => none
def rPairC (t : String) : Option (Nat × Ceil × Nat) :=
  match t.splitOn "/" with
  | [q, c, p] => do pure (← rNat q, ← rCeil c, ← rNat p)
  | _ => none
def rStaged (t : String) : Option (Nat × Option Body) :=
  match t.splitOn "/" with
  | [q, b] => do pure (← rNat q, ← rOpt rNat b)
  | _ => none

def words (s : String) : List String := (s.splitOn " ").filter (· ≠ "")

def rState (line : String) : Option St :=
  match words line with
  | [nf, f, fb, c, qf, qb, qc, wf, wb, wc, ep, cl, rl, rg, cm, pf, pc, a, p, sg] => do
    pure { needsFloor := ← rBool nf, floor := ← rOpt rNat f, fallback := ← rOpt rNat fb, ceiling := ← rOpt rCeil c,
           seqs := ⟨← rNat qf, ← rNat qb, ← rNat qc⟩, floors := ⟨← rNat wf, ← rNat wb, ← rNat wc⟩,
           epoch := ← rNat ep, ceilingLost := ← rBool cl, recordLost := ← rBool rl, recordGone := ← rBool rg,
           ceilingMark := ← rBool cm, pairFloor := ← rOpt rPairF pf,
           pairCeiling := ← rOpt rPairC pc, active := ← rOpt rNat a, previous := ← rOpt rNat p,
           staged := ← rOpt rStaged sg }
  | _ => none

def rStep (line : String) : Option (Step Body Ceil) :=
  match words line with
  | ["floor", q, b] => do pure (.floorSet (← rNat q) (← rNat b))
  | ["fallback", q, b] => do pure (.fallbackSet (← rNat q) (← rNat b))
  | ["withdraw", q] => do pure (.fallbackWithdraw (← rNat q))
  | ["ceiling", q, c] => do pure (.ceilingSet (← rNat q) (← rCeil c))
  | ["empty", k, q] => do pure (.emptySet (← rKind k) (← rNat q))
  | ["pfloor", q, b, p] => do pure (.pairFloor (← rNat q) (← rNat b) (← rNat p))
  | ["pceiling", q, c, p] => do pure (.pairCeiling (← rNat q) (← rCeil c) (← rNat p))
  | ["change", k, q] => do pure (.change (← rKind k) (← rNat q))
  | ["release", q, b] => do pure (.release (← rNat q) (← rOpt rNat b))
  | ["commit", q] => do pure (.commit (← rNat q))
  | ["rollback"] => some .rollback
  | ["provision", r] => do pure (.provision (← rBool r))
  | ["lose", k] => do pure (.lose (← rKind k))
  | ["loserecord"] => some .loseRecord
  | ["domain"] => some .domainChange
  | _ => none

/-- One line of the protocol: `STATE | STEP` to `OUT | STATE`, or `error ...` for a line that does not read. -/
def answer (line : String) : String :=
  match line.splitOn "|" with
  | [st, se] =>
    match rState st, rStep se with
    | some s, some e => let (t, o) := run s e; wOut o ++ " | " ++ wState t
    | none, _ => "error state"
    | _, none => "error step"
  | _ => "error line"

/-! ## The text form reads back, and the oracle answers as the model on a few sequences -/

def fresh : String := "0 - - - 0 0 0 0 0 0 0 0 0 0 0 - - - - -"

#guard (rState fresh).map wState == some fresh
#guard (rState "1 3 9 L5,7,9 2 1 4 3 1 4 0 1 0 1 1 5/3/6 6/L/5 5 7 8/-").map wState ==
  some "1 3 9 L5,7,9 2 1 4 3 1 4 0 1 0 1 1 5/3/6 6/L/5 5 7 8/-"
-- IS3: a PEP holding no ceiling refuses a release and a fallback set
#guard answer (fresh ++ " | release 1 5") == "refused:bounds-missing | " ++ fresh
#guard answer (fresh ++ " | fallback 1 9") == "refused:bounds-missing | " ++ fresh
-- a first ceiling, then a release on it commits, and one off it does not
#guard answer (fresh ++ " | ceiling 1 L5,7,9") == "applied | 0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - - - -"
#guard answer ("0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - - - 1/5 | commit 1") == "committed | 0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - 5 - -"
#guard answer ("0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - - - 1/6 | commit 1") == "refused:above-ceiling | 0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - - - -"
-- IS6: a ceiling at or below the held sequence is replayed, and the empty ceiling is refused
#guard answer ("0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - - - - | ceiling 1 L5") == "refused:seq-replay | 0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - - - -"
#guard answer ("0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - - - - | empty ceiling 2") == "refused:bad-format | 0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - - - -"
-- CL3: a narrower ceiling lapses the release above it
#guard answer ("0 - - L5,7,9 0 0 1 0 0 1 0 0 0 0 1 - - 9 - - | ceiling 2 L5,7") ==
  "applied | 0 - - L5,7 0 0 2 0 0 2 0 0 0 0 1 - - - - -"
-- IS10: a lost ceiling freezes the PEP, which takes nothing but a ceiling
#guard answer ("0 - 9 - 0 1 1 0 1 1 0 1 0 0 1 - - 5 - - | release 2 7") == "refused:install-lost | 0 - 9 - 0 1 1 0 1 1 0 1 0 0 1 - - 5 - -"
#guard answer ("0 - 9 - 0 1 1 0 1 1 0 1 0 0 1 - - 5 - - | fallback 2 10") == "refused:install-lost | 0 - 9 - 0 1 1 0 1 1 0 1 0 0 1 - - 5 - -"
#guard answer ("0 - 9 - 0 1 1 0 1 1 0 1 0 0 1 - - 5 - - | ceiling 2 L5,9") ==
  "applied | 0 - 9 L5,9 0 1 2 0 1 2 0 0 0 0 1 - - 5 - -"
-- IS6, SI5: a provisioning under new keys starts the sequences again over a record that reads, and over one that does
-- not it starts them at the witness's floors and the ceiling stays lost
#guard answer ("0 - - L5 0 0 3 0 0 3 0 0 0 0 1 - - 5 - - | provision 1") ==
  "done | 0 - - - 0 0 0 0 0 3 1 0 0 0 1 - - - - -"
#guard answer ("0 - - - 0 0 0 0 0 3 0 1 1 1 1 - - 5 - - | provision 1") ==
  "done | 0 - - - 0 0 3 0 0 3 0 1 0 0 1 - - - - -"
-- IS16: a bound pair applies when both members name each other, the floor inside the pair's ceiling
#guard answer ("1 3 - L3 1 0 1 1 0 1 0 0 0 0 1 - 2/L4/2 - - - | pfloor 2 4 2") ==
  "applied | 1 4 - L4 2 0 2 2 0 2 0 0 0 0 1 - - - - -"
#guard answer ("1 3 - L3 1 0 1 1 0 1 0 0 0 0 1 - 2/L5/2 - - - | pfloor 2 4 2") ==
  "refused:above-ceiling | 1 3 - L3 1 0 1 1 0 1 0 0 0 0 1 - - - - -"

end Envelope.Codec
