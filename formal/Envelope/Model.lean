-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Crystal Warden Supply Chain Labs LLC
/-!
# The envelope rule, an abstract model of a PEP's install state

A small model of the bounds of docs/design/spec-policy-distribution.md section 21: the action floor, the fallback
policy and the ceiling a PEP holds (IS3), their install sequences (IS6), the marks of a lost part (IS10), the staged
members of a bound pair (IS16), and the release the PEP runs, stages and keeps. The steps are the arrival of an install
set, of a member of a bound pair, of an install change statement and of a release, a commit, a rollback, a provisioning,
and the loss of a part, of the record or of the domain (IS10, CL4).

`B` is the type of a set's body (an action floor, a fallback policy or a release) and `C` the type of a ceiling's.
`inside b c` is the relation "the body `b` is inside the ceiling `c`" of CL1 to CL4 (section 9.4 for a kind that can
decide, a body hash on the list for one that cannot). The model takes it as a parameter, so every theorem in
`Envelope.Theorems` holds for every such relation. `allows b r` says the body `b` allows the request `r`.

What the model leaves out is listed in formal/README.md: signatures and the verifier (V1 to V13), the widening rule
(IS12, IS15), events and receipts, the release floor of section 6, trust statements and install trust, the witness
(section 21.8), the hold of X9 and reconciling (C8). A refusal for one of those is a refusal the model does not name.
-/

namespace Envelope

/-- The three install kinds that are bounds (IS1). `install.trust` and `install.change` are not sets. -/
inductive Kind
  | floor
  | fallback
  | ceiling
  deriving DecidableEq, Repr

/-- The causes the model names (section 21 and the commit and rollback rules it meets). -/
inductive Cause
  | installLost      -- dist:install-lost (IS10)
  | boundsMissing    -- dist:bounds-missing (IS3)
  | seqReplay        -- dist:seq-replay (IS6, G2)
  | aboveCeiling     -- dist:above-ceiling (CL2, CL3)
  | badFormat        -- dist:bad-format (IS1: an empty action floor or ceiling; AF9: a floor on a PEP with no command field)
  | notStaged        -- dist:not-staged (C1)
  | incomplete       -- dist:incomplete (C2)
  | noKept           -- RB1: no release is kept to roll back to
  deriving DecidableEq, Repr

/-- The install sequence of each bound (IS6). -/
structure Seqs where
  floor : Nat
  fallback : Nat
  ceiling : Nat
  deriving DecidableEq, Repr

def Seqs.get (q : Seqs) : Kind → Nat
  | .floor => q.floor
  | .fallback => q.fallback
  | .ceiling => q.ceiling

def Seqs.zero : Seqs := ⟨0, 0, 0⟩

/-- Each sequence the larger of the two. -/
def Seqs.max (a b : Seqs) : Seqs := ⟨Nat.max a.floor b.floor, Nat.max a.fallback b.fallback, Nat.max a.ceiling b.ceiling⟩

/-- No sequence of `a` is above the one of `b`. -/
def Seqs.le (a b : Seqs) : Prop := a.floor ≤ b.floor ∧ a.fallback ≤ b.fallback ∧ a.ceiling ≤ b.ceiling

/-- A PEP's install state and its releases. -/
structure State (B C : Type) where
  /-- The layout labels a command field (AF9). Fixed when the PEP is built; without it no action floor is held. -/
  needsFloor : Bool
  floor : Option B
  fallback : Option B
  ceiling : Option C
  seqs : Seqs
  /-- The witness's sequence floors (SI2): raised with every sequence the record takes and never lowered, a provisioning
  under a disjoint key set included. A record no copy of which reads starts again from them (SI5). -/
  floors : Seqs
  /-- How many provisionings have started the install sequences again under a disjoint key set (IS6). -/
  epoch : Nat
  /-- The ceiling the PEP held is lost and it knows it (IS10). -/
  ceilingLost : Bool
  /-- No copy of the install record reads, or it is of another domain (IS10, CL4). -/
  recordLost : Bool
  /-- No copy of the install record reads (IS10, SI3), as against a record of another domain the PEP still holds
  (CL4). A provisioning over it starts each sequence at the witness's floor whatever key set it brings (SI5). -/
  recordGone : Bool
  /-- The mark in the anchor part that a ceiling was ever held (IS10). No step clears it. -/
  ceilingMark : Bool
  /-- A staged action floor of a bound pair: its `seq`, its body and the `seq` of the ceiling it names (IS16). -/
  pairFloor : Option (Nat × B × Nat)
  /-- A staged ceiling of a bound pair: its `seq`, its body and the `seq` of the floor it names (IS16). -/
  pairCeiling : Option (Nat × C × Nat)
  active : Option B
  previous : Option B
  /-- The staged release: its `seq` and its body once that artifact is staged. -/
  staged : Option (Nat × Option B)
  deriving Repr

/-- The steps. A set arrives whole, as the last statement of it is staged (IS4). -/
inductive Step (B C : Type)
  | floorSet (seq : Nat) (body : B)
  | fallbackSet (seq : Nat) (body : B)
  | fallbackWithdraw (seq : Nat)                  -- the empty set of the fallback policy (IS1, IS6)
  | ceilingSet (seq : Nat) (body : C)
  | emptySet (k : Kind) (seq : Nat)               -- an empty floor or ceiling, which no PEP takes (IS1)
  | pairFloor (seq : Nat) (body : B) (partner : Nat)
  | pairCeiling (seq : Nat) (body : C) (partner : Nat)
  | change (k : Kind) (seq : Nat)                 -- an install change statement for a set of kind `k` (IS14)
  | release (seq : Nat) (body : Option B)         -- one artifact of a release; `none` a statement such as a widening
  | commit (seq : Nat)
  | rollback
  | provision (rekey : Bool)                      -- `rekey`: the key set shares no key with the held one (IS6)
  | lose (k : Kind)                               -- no copy of the held set of kind `k` passes (IS10)
  | loseRecord                                    -- no copy of the install record reads (IS10)
  | domainChange                                  -- the record is of another domain than the PEP's (CL4)
  deriving Repr

/-- What a step answers. -/
inductive Out
  | applied
  | staged
  | committed
  | rolledBack
  | done                                          -- a provisioning or a loss, which answers nothing
  | refused (c : Cause)
  deriving DecidableEq, Repr

variable {B C Req : Type}

section
variable (s : State B C)

/-- IS10: an action floor the PEP held and no longer holds. Nothing withdraws one, so a floor sequence above 0 with no
floor held is a lost floor. A lost record is `recordLost` instead. -/
def floorLost : Bool := !s.recordLost && decide (s.seqs.floor > 0) && s.floor.isNone

/-- IS10: the PEP has lost a part it needs, its record, its ceiling or its action floor. -/
def lost : Bool := s.recordLost || s.ceilingLost || floorLost s

/-- IS3: the PEP holds a ceiling or knows the one it held is lost. Until then no fallback policy decides and no action
floor allows. -/
def ceilingBound : Bool := s.ceiling.isSome || s.ceilingLost || s.recordLost

/-- IS3, IS10: the refusal of every release, at staging, at commit and at a rollback, or `none` when the PEP holds what it
needs: a ceiling, and an action floor where its layout labels a command field. -/
def boundsRefusal : Option Cause :=
  if lost s then some .installLost
  else if s.ceiling.isNone || (s.needsFloor && s.floor.isNone) then some .boundsMissing
  else none

/-- IS10: the refusal of an install statement of kind `k` while a part is lost. While the record is lost nothing is taken,
while the ceiling is lost only a ceiling, and while only the action floor is lost an action floor or a ceiling. -/
def installFrozen (k : Kind) : Option Cause :=
  if s.recordLost then some .installLost
  else if s.ceilingLost && k != .ceiling then some .installLost
  else if floorLost s && k == .fallback then some .installLost
  else none
end

variable (inside : B → C → Bool)

/-- CL1, CL3: `b` is inside the held ceiling. With no ceiling held nothing bounds it here; the bounds refusal and
`ceilingBound` say what a PEP with no ceiling does. -/
def insideHeld (s : State B C) (b : B) : Bool :=
  match s.ceiling with
  | none => true
  | some c => inside b c

/-- CL3, run first at every entry point: an active release above the held ceiling lapses. -/
def ground (s : State B C) : State B C :=
  match s.active with
  | none => s
  | some a => if insideHeld inside s a then s else { s with active := none }

/-- CL3: a ceiling the held floor and fallback policy are inside. -/
def holdsHeld (s : State B C) (c : C) (withFloor : Bool) : Bool :=
  (!withFloor || s.floor.all (inside · c)) && s.fallback.all (inside · c)

/-- The bound pair is applied when both members are staged and name each other (IS16 step 1). Each is held to its
own sequence and the ceiling to the held fallback policy, the floor to the pair's ceiling (step 2). Either refused drops
both. Applied, one write names both (step 3) and a release above the new ceiling lapses (step 4). -/
def tryPair (s : State B C) : State B C × Out :=
  match s.pairFloor, s.pairCeiling with
  | some (fq, fb, fp), some (cq, cc, cp) =>
    if fp = cq ∧ cp = fq then
      let dropped := { s with pairFloor := none, pairCeiling := none }
      if fq ≤ s.seqs.floor ∨ cq ≤ s.seqs.ceiling then (dropped, .refused .seqReplay)
      else if !(holdsHeld inside s cc false && inside fb cc) then (dropped, .refused .aboveCeiling)
      else
        (ground inside { dropped with floor := some fb, ceiling := some cc,
                                      seqs := { s.seqs with floor := fq, ceiling := cq },
                                      floors := { s.floors with floor := Nat.max s.floors.floor fq,
                                                                ceiling := Nat.max s.floors.ceiling cq },
                                      ceilingLost := false, ceilingMark := true }, .applied)
    else (s, .staged)
  | _, _ => (s, .staged)

/-- One step. A message step runs `ground` first, as every entry point of the PEP does. -/
def step (s0 : State B C) : Step B C → State B C × Out
  | .floorSet q b =>
    let s := ground inside s0
    match installFrozen s .floor with
    | some c => (s, .refused c)
    | none =>
      if !s.needsFloor then (s, .refused .badFormat)
      else if q ≤ s.seqs.floor then (s, .refused .seqReplay)
      else if !insideHeld inside s b then (s, .refused .aboveCeiling)
      else ({ s with floor := some b, seqs := { s.seqs with floor := q },
                     floors := { s.floors with floor := Nat.max s.floors.floor q } }, .applied)
  | .fallbackSet q b =>
    let s := ground inside s0
    match installFrozen s .fallback with
    | some c => (s, .refused c)
    | none =>
      if q ≤ s.seqs.fallback then (s, .refused .seqReplay)
      else if !ceilingBound s then (s, .refused .boundsMissing)
      else if !insideHeld inside s b then (s, .refused .aboveCeiling)
      else ({ s with fallback := some b, seqs := { s.seqs with fallback := q },
                     floors := { s.floors with fallback := Nat.max s.floors.fallback q } }, .applied)
  | .fallbackWithdraw q =>
    let s := ground inside s0
    match installFrozen s .fallback with
    | some c => (s, .refused c)
    | none =>
      if q ≤ s.seqs.fallback then (s, .refused .seqReplay)
      else if !ceilingBound s then (s, .refused .boundsMissing)
      else ({ s with fallback := none, seqs := { s.seqs with fallback := q },
                     floors := { s.floors with fallback := Nat.max s.floors.fallback q } }, .applied)
  | .ceilingSet q c =>
    let s := ground inside s0
    match installFrozen s .ceiling with
    | some e => (s, .refused e)
    | none =>
      if q ≤ s.seqs.ceiling then (s, .refused .seqReplay)
      else if !holdsHeld inside s c true then (s, .refused .aboveCeiling)
      else
        (ground inside { s with ceiling := some c, seqs := { s.seqs with ceiling := q },
                                floors := { s.floors with ceiling := Nat.max s.floors.ceiling q },
                                ceilingLost := false, ceilingMark := true }, .applied)
  | .emptySet k _ =>
    let s := ground inside s0
    match installFrozen s k with
    | some c => (s, .refused c)
    | none => (s, .refused .badFormat)
  | .pairFloor q b p =>
    let s := ground inside s0
    match installFrozen s .floor with
    | some c => (s, .refused c)
    | none =>
      if !s.needsFloor then (s, .refused .badFormat)
      else if q ≤ s.seqs.floor then (s, .refused .seqReplay)
      else if (s.pairFloor.map (·.1)).any (q < ·) then (s, .refused .seqReplay)
      else tryPair inside { s with pairFloor := some (q, b, p) }
  | .pairCeiling q c p =>
    let s := ground inside s0
    match installFrozen s .ceiling with
    | some e => (s, .refused e)
    | none =>
      if q ≤ s.seqs.ceiling then (s, .refused .seqReplay)
      else if (s.pairCeiling.map (·.1)).any (q < ·) then (s, .refused .seqReplay)
      else tryPair inside { s with pairCeiling := some (q, c, p) }
  | .change k q =>
    let s := ground inside s0
    if lost s then (s, .refused .installLost)
    else if q ≤ s.seqs.get k then (s, .refused .seqReplay)
    else if k == .fallback && !ceilingBound s then (s, .refused .boundsMissing)
    else (s, .staged)
  | .release q b =>
    let s := ground inside s0
    match boundsRefusal s with
    | some c => (s, .refused c)
    | none =>
      if !b.all (insideHeld inside s) then (s, .refused .aboveCeiling)   -- CL2: part of V11 at staging
      else
      match s.staged with
      | some (sq, sb) =>
        if q < sq then (s, .refused .seqReplay)
        else if q = sq then ({ s with staged := some (q, b.or sb) }, .staged)
        else ({ s with staged := some (q, b) }, .staged)
      | none => ({ s with staged := some (q, b) }, .staged)
  | .commit q =>
    let s := ground inside s0
    match boundsRefusal s with
    | some c => (s, .refused c)
    | none =>
      match s.staged with
      | none => (s, .refused .notStaged)
      | some (sq, sb) =>
        if sq ≠ q then (s, .refused .notStaged)
        else match sb with
          | none => (s, .refused .incomplete)
          | some b =>
            if !insideHeld inside s b then ({ s with staged := none }, .refused .aboveCeiling)
            else ({ s with active := some b, previous := s.active, staged := none }, .committed)
  | .rollback =>
    let s := ground inside s0
    match boundsRefusal s with
    | some c => (s, .refused c)
    | none =>
      match s.previous with
      | none => (s, .refused .noKept)
      | some p =>
        if !insideHeld inside s p then ({ s with previous := none }, .refused .aboveCeiling)
        else ({ s with active := some p, previous := none }, .rolledBack)
  -- P2, P3: a provisioning starts the PEP's release state over, as the Python PEP does, so it runs, keeps and stages
  -- no release after it
  -- A key set that shares no key with the held record's starts the install sequences again and drops every held set
  -- (IS6). Over a record no copy of which reads there is no held key set, so the provisioning starts each sequence at
  -- the witness's floor whatever keys it brings, and a lost ceiling stays lost (SI5).
  | .provision true =>
    if s0.recordGone then
      ({ s0 with recordLost := false, recordGone := false, seqs := s0.seqs.max s0.floors,
                 active := none, previous := none, staged := none }, .done)
    else
      ({ s0 with floor := none, fallback := none, ceiling := none, seqs := Seqs.zero, epoch := s0.epoch + 1,
                 ceilingLost := false, recordLost := false, pairFloor := none, pairCeiling := none,
                 active := none, previous := none, staged := none }, .done)
  | .provision false =>
    ({ s0 with recordLost := false, recordGone := false,
               seqs := if s0.recordGone then s0.seqs.max s0.floors else s0.seqs,
               active := none, previous := none, staged := none }, .done)
  | .lose .floor => ({ s0 with floor := none }, .done)
  | .lose .fallback => ({ s0 with fallback := none }, .done)
  | .lose .ceiling =>
    ({ s0 with ceiling := none, ceilingLost := s0.ceilingLost || s0.ceiling.isSome }, .done)
  | .loseRecord =>
    ({ s0 with floor := none, fallback := none, ceiling := none, recordLost := true, recordGone := true,
               seqs := s0.seqs.max s0.floors,
               ceilingLost := s0.ceilingMark, pairFloor := none, pairCeiling := none }, .done)
  | .domainChange =>
    ({ s0 with floor := none, fallback := none, ceiling := none, recordLost := true,
               ceilingLost := s0.ceilingLost || s0.ceiling.isSome, pairFloor := none, pairCeiling := none }, .done)

/-- A fresh PEP: provisioned, holding nothing. -/
def init (needsFloor : Bool) : State B C :=
  { needsFloor, floor := none, fallback := none, ceiling := none, seqs := Seqs.zero, floors := Seqs.zero, epoch := 0,
    ceilingLost := false, recordLost := false, recordGone := false, ceilingMark := false, pairFloor := none, pairCeiling := none,
    active := none, previous := none, staged := none }

/-- The states a fresh PEP reaches by any sequence of steps. -/
inductive Reachable : State B C → Prop
  | init (nf : Bool) : Reachable (init nf)
  | step {s : State B C} (e : Step B C) : Reachable s → Reachable (step inside s e).1

/-! ## Deciding a request -/

variable (allows : B → Req → Bool)

/-- AF1, IS3: what the action floor allows. It allows nothing until the PEP holds its ceiling or knows it lost it. -/
def floorAllows (s : State B C) (r : Req) : Bool := ceilingBound s && s.floor.any (allows · r)

/-- FB1, FB6, IS3: the fallback policy decides when no release does, its record reads and the PEP's ceiling is bound. -/
def fallbackDecides (s : State B C) : Bool :=
  s.fallback.isSome && !s.recordLost && ceilingBound s && s.active.isNone

/-- What the release the PEP runs allows. With none, plain refusal (X3). -/
def releaseAllows (s : State B C) (r : Req) : Bool := s.active.any (allows · r)

/-- The PEP's answer: the action floor first (AF1), then the release, then the fallback policy when it decides. -/
def allowed (s : State B C) (r : Req) : Bool :=
  floorAllows allows s r || releaseAllows allows s r || (fallbackDecides s && s.fallback.any (allows · r))

end Envelope
