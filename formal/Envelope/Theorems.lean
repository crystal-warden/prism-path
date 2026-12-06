-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Crystal Warden Supply Chain Labs LLC
import Envelope.Model
set_option linter.unusedSimpArgs false
/-!
# The envelope rule's theorems

Over the model of `Envelope.Model`, for every relation `inside` and every `allows`:

1. `commit_needs_bounds`, `rollback_needs_bounds`, `release_needs_bounds`: a commit or a rollback succeeds only on a PEP
   that has lost nothing, holds a ceiling and, where its layout labels a command field, an action floor, and the release
   it then runs is inside that ceiling (IS3, CL2). A release is staged only on such a PEP.
2. `unbound_floor_allows_nothing`, `unbound_fallback_never_decides`, `unbound_only_release`, `unbound_plain_refusal`,
   `unbound_fallback_refused`, `unbound_withdraw_refused`: until a ceiling is bound, the action floor allows nothing, no fallback policy decides, a
   fallback set is not taken, and the PEP answers as its release alone, or with plain refusal when it runs none (IS3).
3. `step_seqs_mono`, `step_floors_mono`, `step_epoch_seqs_mono`, `floor_applied_above`, `fallback_applied_above`,
   `withdraw_applied_above`, `ceiling_applied_above`: no step but a provisioning whose key set shares no key with a record
   that reads (`Rekeys`) lowers an install sequence, and that one starts a new key epoch, so the pair (epoch, sequence)
   never lowers. The witness's floors never lower (SI2, SI5). A set is applied only at a sequence above the one held for
   its kind (IS6).
4. `pair_whole_or_nothing`, `reachable_inv`: a member of a bound pair leaves the held floor and ceiling and their
   sequences as they were, or replaces both with the pair, whose floor is inside its ceiling. In every reachable state
   the held action floor, the held fallback policy and the active release are inside the held ceiling (IS16, CL3).
5. `ceiling_lost_frozen`, `floor_lost_frozen`, `lost_refuses_release`, `ceiling_lost_takes_only_ceiling`,
   `floor_lost_takes_no_fallback`: once a ceiling or an action floor is lost, every
   step leaves the PEP refusing every release until a set of that kind is applied at a higher sequence (IS10).
-/

namespace Envelope

variable {B C Req : Type} (inside : B → C → Bool) (allows : B → Req → Bool)

/-! ## `ground` touches nothing but the active release -/

section ground
variable (s : State B C)

@[simp] theorem ground_needsFloor : (ground inside s).needsFloor = s.needsFloor := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_floor : (ground inside s).floor = s.floor := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_fallback : (ground inside s).fallback = s.fallback := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_ceiling : (ground inside s).ceiling = s.ceiling := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_seqs : (ground inside s).seqs = s.seqs := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_floors : (ground inside s).floors = s.floors := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_recordGone : (ground inside s).recordGone = s.recordGone := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_epoch : (ground inside s).epoch = s.epoch := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_ceilingLost : (ground inside s).ceilingLost = s.ceilingLost := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_recordLost : (ground inside s).recordLost = s.recordLost := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_ceilingMark : (ground inside s).ceilingMark = s.ceilingMark := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_pairFloor : (ground inside s).pairFloor = s.pairFloor := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_pairCeiling : (ground inside s).pairCeiling = s.pairCeiling := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_previous : (ground inside s).previous = s.previous := by
  unfold ground; split <;> (try split) <;> rfl
@[simp] theorem ground_staged : (ground inside s).staged = s.staged := by
  unfold ground; split <;> (try split) <;> rfl

/-- After `ground` the active release is inside the held ceiling. -/
theorem ground_active_inside : ∀ a, (ground inside s).active = some a → insideHeld inside s a = true := by
  intro a h
  unfold ground at h
  split at h
  · simp_all
  · split at h
    · simp_all
    · simp at h

theorem ground_active (a : B) (h : (ground inside s).active = some a) : s.active = some a := by
  unfold ground at h
  split at h
  · simp_all
  · split at h <;> simp_all

@[simp] theorem lost_ground : lost (ground inside s) = lost s := by simp [lost, floorLost]
@[simp] theorem ceilingBound_ground : ceilingBound (ground inside s) = ceilingBound s := by simp [ceilingBound]
@[simp] theorem boundsRefusal_ground : boundsRefusal (ground inside s) = boundsRefusal s := by
  simp [boundsRefusal, lost, floorLost]
@[simp] theorem installFrozen_ground (k : Kind) : installFrozen (ground inside s) k = installFrozen s k := by
  simp [installFrozen, floorLost]
@[simp] theorem insideHeld_ground (b : B) : insideHeld inside (ground inside s) b = insideHeld inside s b := by
  simp [insideHeld]
@[simp] theorem holdsHeld_ground (c : C) (w : Bool) : holdsHeld inside (ground inside s) c w = holdsHeld inside s c w := by
  simp [holdsHeld]

end ground

/-- `boundsRefusal` is `none` exactly on a PEP that has lost nothing, holds a ceiling and, where it needs one, an action
floor. -/
theorem boundsRefusal_none (s : State B C) :
    boundsRefusal s = none ↔
      (lost s = false ∧ s.ceiling.isSome = true ∧ (s.needsFloor = true → s.floor.isSome = true)) := by
  unfold boundsRefusal
  cases hl : lost s <;> cases hc : s.ceiling <;> cases hn : s.needsFloor <;> cases hf : s.floor <;> simp


/-! ## 1. A commit or a rollback needs both bounds and a release inside the ceiling (IS3, CL2) -/

theorem commit_needs_bounds (s : State B C) (q : Nat)
    (h : (step inside s (.commit q)).2 = .committed) :
    lost s = false ∧ (s.needsFloor = true → s.floor.isSome = true) ∧
      ∃ c b, s.ceiling = some c ∧ (step inside s (.commit q)).1.active = some b ∧ inside b c = true := by
  simp only [step, ground_staged, insideHeld_ground, boundsRefusal_ground] at h ⊢
  cases hb : boundsRefusal s with
  | some e => simp [hb] at h
  | none =>
    obtain ⟨hl, hc, hf⟩ := (boundsRefusal_none s).1 hb
    refine ⟨hl, hf, ?_⟩
    obtain ⟨c, hc'⟩ := Option.isSome_iff_exists.1 hc
    cases hs : s.staged with
    | none => simp [hb, hs] at h
    | some p =>
      obtain ⟨sq, sb⟩ := p
      by_cases hq : sq = q
      · cases sb with
        | none => simp [hb, hs, hq] at h
        | some b =>
          cases hin : insideHeld inside s b
          · simp [hb, hs, hq, hin] at h
          · refine ⟨c, b, hc', by simp [hb, hs, hq, hin], ?_⟩
            simpa [insideHeld, hc'] using hin
      · simp [hb, hs, hq] at h

theorem rollback_needs_bounds (s : State B C)
    (h : (step inside s .rollback).2 = .rolledBack) :
    lost s = false ∧ (s.needsFloor = true → s.floor.isSome = true) ∧
      ∃ c b, s.ceiling = some c ∧ (step inside s .rollback).1.active = some b ∧ inside b c = true := by
  simp only [step, ground_previous, insideHeld_ground, boundsRefusal_ground] at h ⊢
  cases hb : boundsRefusal s with
  | some e => simp [hb] at h
  | none =>
    obtain ⟨hl, hc, hf⟩ := (boundsRefusal_none s).1 hb
    refine ⟨hl, hf, ?_⟩
    obtain ⟨c, hc'⟩ := Option.isSome_iff_exists.1 hc
    cases hp : s.previous with
    | none => simp [hb, hp] at h
    | some b =>
      cases hin : insideHeld inside s b
      · simp [hb, hp, hin] at h
      · refine ⟨c, b, hc', by simp [hb, hp, hin], ?_⟩
        simpa [insideHeld, hc'] using hin

theorem release_needs_bounds (s : State B C) (q : Nat) (b : Option B)
    (h : (step inside s (.release q b)).2 = .staged) : boundsRefusal s = none := by
  simp only [step, boundsRefusal_ground] at h
  cases hb : boundsRefusal s with
  | some e => simp [hb] at h
  | none => rfl

/-! ## 2. Until a ceiling is bound, the fallback policy never decides and the action floor allows nothing (IS3) -/

theorem unbound_floor_allows_nothing (s : State B C) (r : Req) (h : ceilingBound s = false) :
    floorAllows allows s r = false := by simp [floorAllows, h]

theorem unbound_fallback_never_decides (s : State B C) (h : ceilingBound s = false) :
    fallbackDecides s = false := by simp [fallbackDecides, h]

theorem unbound_only_release (s : State B C) (r : Req) (h : ceilingBound s = false) :
    allowed allows s r = releaseAllows allows s r := by
  simp [allowed, floorAllows, fallbackDecides, h]

theorem unbound_plain_refusal (s : State B C) (r : Req) (h : ceilingBound s = false) (ha : s.active = none) :
    allowed allows s r = false := by
  simp [allowed, floorAllows, fallbackDecides, releaseAllows, h, ha]

theorem unbound_fallback_refused (s : State B C) (q : Nat) (b : B) (h : ceilingBound s = false) :
    (step inside s (.fallbackSet q b)).1.fallback = s.fallback ∧
      (step inside s (.fallbackSet q b)).2 ≠ .applied := by
  simp only [step]
  cases hf : installFrozen (ground inside s) .fallback with
  | some c => simp
  | none =>
    simp only
    by_cases hq : q ≤ s.seqs.fallback
    · simp [hq]
    · simp [hq, h]

theorem unbound_withdraw_refused (s : State B C) (q : Nat) (h : ceilingBound s = false) :
    (step inside s (.fallbackWithdraw q)).1.fallback = s.fallback ∧
      (step inside s (.fallbackWithdraw q)).2 ≠ .applied := by
  simp only [step]
  cases hf : installFrozen (ground inside s) .fallback with
  | some c => simp
  | none =>
    simp only
    by_cases hq : q ≤ s.seqs.fallback
    · simp [hq]
    · simp [hq, h]

/-! ## 3. No step lowers an install sequence, and a set is applied only above the held one (IS6) -/

theorem Seqs.le_refl (a : Seqs) : Seqs.le a a := by simp [Seqs.le]

theorem tryPair_seqs (s : State B C) : Seqs.le s.seqs (tryPair inside s).1.seqs := by
  unfold tryPair
  split
  · split
    · split
      · simp [Seqs.le]
      · split
        · simp [Seqs.le]
        · simp [Seqs.le]; omega
    · simp [Seqs.le]
  · simp [Seqs.le]

theorem tryPair_epoch (s : State B C) : (tryPair inside s).1.epoch = s.epoch := by
  unfold tryPair
  split
  · split
    · split
      · rfl
      · split <;> simp
    · rfl
  · rfl

/-- The only step that lowers an install sequence is a provisioning whose key set shares no key with the held record's
(IS6). Over a record no copy of which reads, none does (SI5). -/
def Rekeys (s : State B C) (e : Step B C) : Prop := e = .provision true ∧ s.recordGone = false

theorem step_seqs_mono (s : State B C) (e : Step B C) (he : ¬ Rekeys s e) :
    Seqs.le s.seqs (step inside s e).1.seqs := by
  cases e with
  | provision r =>
    cases r
    · simp only [step]; split <;> simp [Seqs.le, Seqs.max, Nat.le_max_left]
    · simp only [step]
      split
      · simp [Seqs.le, Seqs.max, Nat.le_max_left]
      · exact absurd ⟨rfl, by simpa using ‹¬s.recordGone = true›⟩ he
  | lose k => cases k <;> simp [step, Seqs.le]
  | pairFloor q b p =>
    simp only [step]
    split
    · simp [Seqs.le]
    · split
      · simp [Seqs.le]
      · split
        · simp [Seqs.le]
        · split
          · simp [Seqs.le]
          · have := tryPair_seqs inside { ground inside s with pairFloor := some (q, b, p) }
            simpa using this
  | pairCeiling q c p =>
    simp only [step]
    split
    · simp [Seqs.le]
    · split
      · simp [Seqs.le]
      · split
        · simp [Seqs.le]
        · have := tryPair_seqs inside { ground inside s with pairCeiling := some (q, c, p) }
          simpa using this
  | _ =>
    simp only [step, ground_seqs, ground_needsFloor, ground_floor, ground_fallback, ground_ceiling, ground_pairFloor, ground_pairCeiling, ground_staged, ground_previous, installFrozen_ground, insideHeld_ground, ceilingBound_ground, holdsHeld_ground, boundsRefusal_ground, lost_ground]
    repeat' split
    all_goals first
      | (simp_all [Seqs.le, Seqs.max, Nat.le_max_left]; done)
      | (simp_all [Seqs.le]; omega)

/-- The witness's floors never lower, at any step (SI2). -/
theorem step_floors_mono (s : State B C) (e : Step B C) : Seqs.le s.floors (step inside s e).1.floors := by
  have tp : ∀ t : State B C, Seqs.le t.floors (tryPair inside t).1.floors := by
    intro t
    unfold tryPair
    repeat' split
    all_goals simp [Seqs.le, Nat.le_max_left]
  cases e with
  | provision r => cases r <;> simp only [step] <;> (try split) <;> simp [Seqs.le]
  | lose k => cases k <;> simp [step, Seqs.le]
  | pairFloor q b p =>
    simp only [step]
    repeat' split
    all_goals (try (simp [Seqs.le]; done))
    all_goals (have := tp { ground inside s with pairFloor := some (q, b, p) }; simpa using this)
  | pairCeiling q c p =>
    simp only [step]
    repeat' split
    all_goals (try (simp [Seqs.le]; done))
    all_goals (have := tp { ground inside s with pairCeiling := some (q, c, p) }; simpa using this)
  | _ =>
    simp only [step]
    repeat' split
    all_goals simp [Seqs.le, Nat.le_max_left]

/-- The install sequences ordered with the key epoch first: a provisioning under a disjoint key set starts a new epoch. -/
def epochLe (s t : State B C) : Prop := s.epoch < t.epoch ∨ (s.epoch = t.epoch ∧ Seqs.le s.seqs t.seqs)

theorem step_epoch_seqs_mono (s : State B C) (e : Step B C) : epochLe s (step inside s e).1 := by
  by_cases he : Rekeys s e
  · obtain ⟨rfl, hg⟩ := he
    left; simp [step, hg]
  · right
    refine ⟨?_, step_seqs_mono inside s e he⟩
    cases e with
    | provision r => cases r <;> simp only [step] <;> (try split) <;> simp_all [Rekeys]
    | lose k => cases k <;> simp [step]
    | pairFloor q b p =>
      simp only [step]
      repeat' split
      all_goals (try simp)
      all_goals (have := tryPair_epoch inside { ground inside s with pairFloor := some (q, b, p) }; simp_all)
    | pairCeiling q c p =>
      simp only [step]
      repeat' split
      all_goals (try simp)
      all_goals (have := tryPair_epoch inside { ground inside s with pairCeiling := some (q, c, p) }; simp_all)
    | _ =>
      simp only [step]
      repeat' split
      all_goals simp

theorem floor_applied_above (s : State B C) (q : Nat) (b : B)
    (h : (step inside s (.floorSet q b)).2 = .applied) :
    s.seqs.floor < q ∧ (step inside s (.floorSet q b)).1.seqs.floor = q := by
  simp only [step, ground_seqs, ground_needsFloor, ground_floor, ground_fallback, ground_ceiling, ground_pairFloor, ground_pairCeiling, ground_staged, ground_previous, installFrozen_ground, insideHeld_ground, ceilingBound_ground, holdsHeld_ground, boundsRefusal_ground, lost_ground] at h ⊢
  repeat' split at h
  all_goals simp_all
  all_goals (try split at *)
  all_goals simp_all
  all_goals omega

theorem fallback_applied_above (s : State B C) (q : Nat) (b : B)
    (h : (step inside s (.fallbackSet q b)).2 = .applied) :
    s.seqs.fallback < q ∧ (step inside s (.fallbackSet q b)).1.seqs.fallback = q := by
  simp only [step, ground_seqs, ground_needsFloor, ground_floor, ground_fallback, ground_ceiling, ground_pairFloor, ground_pairCeiling, ground_staged, ground_previous, installFrozen_ground, insideHeld_ground, ceilingBound_ground, holdsHeld_ground, boundsRefusal_ground, lost_ground] at h ⊢
  repeat' split at h
  all_goals simp_all
  all_goals (try split at *)
  all_goals simp_all
  all_goals omega

theorem withdraw_applied_above (s : State B C) (q : Nat)
    (h : (step inside s (.fallbackWithdraw q)).2 = .applied) :
    s.seqs.fallback < q ∧ (step inside s (.fallbackWithdraw q)).1.seqs.fallback = q := by
  simp only [step, ground_seqs, ground_needsFloor, ground_floor, ground_fallback, ground_ceiling, ground_pairFloor, ground_pairCeiling, ground_staged, ground_previous, installFrozen_ground, insideHeld_ground, ceilingBound_ground, holdsHeld_ground, boundsRefusal_ground, lost_ground] at h ⊢
  repeat' split at h
  all_goals simp_all
  all_goals (try split at *)
  all_goals simp_all
  all_goals omega

theorem ceiling_applied_above (s : State B C) (q : Nat) (c : C)
    (h : (step inside s (.ceilingSet q c)).2 = .applied) :
    s.seqs.ceiling < q ∧ (step inside s (.ceilingSet q c)).1.seqs.ceiling = q := by
  simp only [step, ground_seqs, ground_needsFloor, ground_floor, ground_fallback, ground_ceiling, ground_pairFloor, ground_pairCeiling, ground_staged, ground_previous, installFrozen_ground, insideHeld_ground, ceilingBound_ground, holdsHeld_ground, boundsRefusal_ground, lost_ground] at h ⊢
  repeat' split at h
  all_goals simp_all
  all_goals (try split at *)
  all_goals simp_all
  all_goals omega

/-! ## 4. A bound pair is applied whole or not at all, and the floor is always inside the ceiling (IS16, CL3) -/

/-- `b` is inside `c` when both are held, and nothing is claimed otherwise. -/
def insideOpt (b : Option B) (c : Option C) : Bool :=
  match b, c with
  | some b, some c => inside b c
  | _, _ => true

/-- CL3, IS16: everything the PEP holds or runs is inside its held ceiling. -/
def Inv (s : State B C) : Prop :=
  insideOpt inside s.floor s.ceiling = true ∧ insideOpt inside s.fallback s.ceiling = true ∧
    insideOpt inside s.active s.ceiling = true

theorem insideOpt_none_right (b : Option B) : insideOpt inside b (none : Option C) = true := by
  cases b <;> rfl
theorem insideOpt_none_left (c : Option C) : insideOpt inside (none : Option B) c = true := by
  cases c <;> rfl

theorem ground_inv_active (s : State B C) : insideOpt inside (ground inside s).active s.ceiling = true := by
  cases ha : (ground inside s).active with
  | none => exact insideOpt_none_left inside _
  | some a =>
    have := ground_active_inside inside s a ha
    cases hc : s.ceiling with
    | none => rfl
    | some c => simpa [insideHeld, hc, insideOpt] using this

theorem ground_inv_active' (s : State B C) :
    insideOpt inside (ground inside s).active (ground inside s).ceiling = true := by
  simpa using ground_inv_active inside s

theorem ground_inv (s : State B C) (h : Inv inside s) : Inv inside (ground inside s) := by
  obtain ⟨h1, h2, _⟩ := h
  refine ⟨by simpa using h1, by simpa using h2, by simpa using ground_inv_active inside s⟩

theorem holdsHeld_spec (s : State B C) (c : C) (w : Bool) (h : holdsHeld inside s c w = true) :
    (w = true → insideOpt inside s.floor (some c) = true) ∧ insideOpt inside s.fallback (some c) = true := by
  simp [holdsHeld] at h
  obtain ⟨h1, h2⟩ := h
  refine ⟨fun hw => ?_, ?_⟩
  · cases hf : s.floor with
    | none => rfl
    | some f => simp_all [insideOpt]
  · cases hf : s.fallback with
    | none => rfl
    | some f => simp_all [insideOpt]

theorem tryPair_inv (s : State B C) (h : Inv inside s) : Inv inside (tryPair inside s).1 := by
  unfold tryPair
  split
  · rename_i fq fb fp cq cc cp _ _
    split
    · split
      · exact h
      · split
        · exact h
        · rename_i hok
          simp only [Bool.not_eq_true', Bool.and_eq_false_iff, not_or, Bool.not_eq_false] at hok
          obtain ⟨hh, hin⟩ := hok
          have := holdsHeld_spec inside s cc false hh
          refine ⟨?_, ?_, ?_⟩
          · simp [insideOpt, hin]
          · simpa using this.2
          · dsimp only; exact ground_inv_active' inside _
    · exact h
  · exact h

theorem insideHeld_opt (s : State B C) (b : B) (h : insideHeld inside s b = true) :
    insideOpt inside (some b) s.ceiling = true := by
  cases hc : s.ceiling with
  | none => rfl
  | some c => simpa [insideHeld, hc, insideOpt] using h

theorem step_inv (s : State B C) (e : Step B C) (h : Inv inside s) : Inv inside (step inside s e).1 := by
  have hg := ground_inv inside s h
  obtain ⟨g1, g2, g3⟩ := hg
  obtain ⟨h1, h2, h3⟩ := h
  cases e with
  | floorSet q b =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | (rename_i hin
         simp only [Bool.not_eq_true', Bool.not_eq_false] at hin
         refine ⟨?_, ?_, ?_⟩
         · simpa using insideHeld_opt inside _ b (by simpa using hin)
         · simpa using g2
         · simpa using g3)
  | fallbackSet q b =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | (rename_i hin
         simp only [Bool.not_eq_true', Bool.not_eq_false] at hin
         refine ⟨?_, ?_, ?_⟩
         · simpa using g1
         · simpa using insideHeld_opt inside _ b (by simpa using hin)
         · simpa using g3)
  | fallbackWithdraw q =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | exact ⟨by simpa using g1, insideOpt_none_left inside _, by simpa using g3⟩
  | ceilingSet q c =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | (rename_i hh
         simp only [Bool.not_eq_true', Bool.not_eq_false] at hh
         have := holdsHeld_spec inside _ c true hh
         refine ⟨?_, ?_, ?_⟩
         · simpa using this.1 rfl
         · simpa using this.2
         · exact ground_inv_active' inside _)
  | emptySet k q =>
    simp only [step]
    split <;> exact ⟨g1, g2, g3⟩
  | pairFloor q b p =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | exact tryPair_inv inside _ ⟨by simpa using g1, by simpa using g2, by simpa using g3⟩
  | pairCeiling q c p =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | exact tryPair_inv inside _ ⟨by simpa using g1, by simpa using g2, by simpa using g3⟩
  | change k q =>
    simp only [step]
    repeat' split
    all_goals exact ⟨g1, g2, g3⟩
  | release q b =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | exact ⟨by simpa using g1, by simpa using g2, by simpa using g3⟩
  | commit q =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | exact ⟨by simpa using g1, by simpa using g2, by simpa using g3⟩
      | (rename_i hin
         simp only [Bool.not_eq_true', Bool.not_eq_false] at hin
         exact ⟨by simpa using g1, by simpa using g2, by simpa using insideHeld_opt inside _ _ hin⟩)
  | rollback =>
    simp only [step]
    repeat' split
    all_goals first
      | exact ⟨g1, g2, g3⟩
      | exact ⟨by simpa using g1, by simpa using g2, by simpa using g3⟩
      | (rename_i hin
         simp only [Bool.not_eq_true', Bool.not_eq_false] at hin
         exact ⟨by simpa using g1, by simpa using g2, by simpa using insideHeld_opt inside _ _ hin⟩)
  | provision r =>
    cases r
    · exact ⟨h1, h2, insideOpt_none_left inside _⟩
    · simp only [step]
      split
      · exact ⟨h1, h2, insideOpt_none_left inside _⟩
      · exact ⟨insideOpt_none_left inside _, insideOpt_none_left inside _, insideOpt_none_right inside _⟩
  | lose k =>
    cases k
    · exact ⟨insideOpt_none_left inside _, h2, h3⟩
    · exact ⟨h1, insideOpt_none_left inside _, h3⟩
    · exact ⟨insideOpt_none_right inside _, insideOpt_none_right inside _, insideOpt_none_right inside _⟩
  | loseRecord =>
    exact ⟨insideOpt_none_left inside _, insideOpt_none_left inside _, insideOpt_none_right inside _⟩
  | domainChange =>
    exact ⟨insideOpt_none_left inside _, insideOpt_none_left inside _, insideOpt_none_right inside _⟩

theorem init_inv (nf : Bool) : Inv inside (init nf : State B C) :=
  ⟨rfl, rfl, rfl⟩

theorem reachable_inv {s : State B C} (h : Reachable inside s) : Inv inside s := by
  induction h with
  | init nf => exact init_inv inside nf
  | step e _ ih => exact step_inv inside _ e ih

/-- What a step left of the two bounds a pair moves: the held action floor, the held ceiling and their sequences. -/
def Unmoved (s t : State B C) : Prop :=
  t.floor = s.floor ∧ t.ceiling = s.ceiling ∧ t.seqs.floor = s.seqs.floor ∧ t.seqs.ceiling = s.seqs.ceiling

/-- Both bounds replaced by the pair's: a floor at `fq` inside a ceiling at `cq`, each above the one held, with the
fallback sequence untouched. -/
def MovedTogether (s t : State B C) : Prop :=
  ∃ fq fb cq cc, t.floor = some fb ∧ t.ceiling = some cc ∧ t.seqs.floor = fq ∧ t.seqs.ceiling = cq ∧
    s.seqs.floor < fq ∧ s.seqs.ceiling < cq ∧ inside fb cc = true ∧ t.seqs.fallback = s.seqs.fallback ∧
    t.ceilingLost = false

theorem tryPair_whole (s : State B C) :
    (Unmoved s (tryPair inside s).1 ∧ (tryPair inside s).2 ≠ .applied) ∨
      (MovedTogether inside s (tryPair inside s).1 ∧ (tryPair inside s).2 = .applied) := by
  unfold tryPair
  split
  · rename_i fq fb fp cq cc cp _ _
    split
    · split
      · left; simp [Unmoved]
      · split
        · left; simp [Unmoved]
        · rename_i hq hok
          simp only [Bool.not_eq_true', Bool.and_eq_false_iff, not_or, Bool.not_eq_false] at hok
          right
          refine ⟨⟨fq, fb, cq, cc, by simp, by simp, by simp, by simp, by omega, by omega, hok.2, by simp, by simp⟩,
            rfl⟩
    · left; simp [Unmoved]
  · left; simp [Unmoved]

theorem pair_whole_or_nothing (s : State B C) (e : Step B C)
    (he : (∃ q b p, e = .pairFloor q b p) ∨ (∃ q c p, e = .pairCeiling q c p)) :
    (Unmoved s (step inside s e).1 ∧ (step inside s e).2 ≠ .applied) ∨
      (MovedTogether inside s (step inside s e).1 ∧ (step inside s e).2 = .applied) := by
  rcases he with ⟨q, b, p, rfl⟩ | ⟨q, c, p, rfl⟩
  · simp only [step]
    repeat' split
    all_goals first
      | (left; simp [Unmoved]; done)
      | (rcases tryPair_whole inside { ground inside s with pairFloor := some (q, b, p) } with ⟨h1, h2⟩ | ⟨h1, h2⟩
         · left; simp [Unmoved] at h1 h2 ⊢; exact ⟨h1, h2⟩
         · right
           obtain ⟨fq, fb, cq, cc, h⟩ := h1
           exact ⟨⟨fq, fb, cq, cc, by simpa using h⟩, h2⟩)
  · simp only [step]
    repeat' split
    all_goals first
      | (left; simp [Unmoved]; done)
      | (rcases tryPair_whole inside { ground inside s with pairCeiling := some (q, c, p) } with ⟨h1, h2⟩ | ⟨h1, h2⟩
         · left; simp [Unmoved] at h1 h2 ⊢; exact ⟨h1, h2⟩
         · right
           obtain ⟨fq, fb, cq, cc, h⟩ := h1
           exact ⟨⟨fq, fb, cq, cc, by simpa using h⟩, h2⟩)

/-! ## 5. A lost floor or ceiling freezes the PEP until a set of that kind arrives at a higher sequence (IS10) -/

/-- A pair that is not applied changes nothing but the staged members. -/
theorem tryPair_not_applied (s : State B C) (h : (tryPair inside s).2 ≠ .applied) :
    (tryPair inside s).1.floor = s.floor ∧ (tryPair inside s).1.ceiling = s.ceiling ∧
      (tryPair inside s).1.seqs = s.seqs ∧ (tryPair inside s).1.ceilingLost = s.ceilingLost ∧
      (tryPair inside s).1.recordLost = s.recordLost := by
  unfold tryPair at h ⊢
  repeat' split <;> simp_all

theorem tryPair_applied (s : State B C) (h : (tryPair inside s).2 = .applied) :
    (tryPair inside s).1.ceiling.isSome = true ∧ s.seqs.ceiling < (tryPair inside s).1.seqs.ceiling ∧
      (tryPair inside s).1.floor.isSome = true ∧ s.seqs.floor < (tryPair inside s).1.seqs.floor := by
  unfold tryPair at h ⊢
  repeat' split
  all_goals (try simp_all)
  all_goals omega

theorem lost_iff (s : State B C) : lost s = true ↔ boundsRefusal s = some .installLost := by
  unfold boundsRefusal
  cases hl : lost s <;> simp

/-- IS10: once the ceiling is lost, every step leaves the PEP refusing every release, unless it applied a ceiling at a
sequence above the one held. -/
theorem ceiling_lost_frozen (s : State B C) (e : Step B C) (h : s.ceilingLost = true) :
    boundsRefusal (step inside s e).1 ≠ none ∨
      ((step inside s e).1.ceiling.isSome = true ∧ s.seqs.ceiling < (step inside s e).1.seqs.ceiling ∧
        (step inside s e).2 = .applied) := by
  have hl : ∀ t : State B C, t.ceilingLost = true → boundsRefusal t ≠ none := by
    intro t ht; simp [boundsRefusal, lost, ht]
  have hr : ∀ t : State B C, t.recordLost = true → boundsRefusal t ≠ none := by
    intro t ht; simp [boundsRefusal, lost, ht]
  cases e with
  | ceilingSet q c =>
    simp only [step]
    repeat' split
    all_goals first
      | (left; apply hl; simpa using h)
      | (right; simp_all; done)
      | (right; simp_all; omega)
  | pairFloor q b p =>
    simp only [step]
    repeat' split
    all_goals first
      | (left; apply hl; simpa using h)
      | skip
    all_goals
      rename_i t
      by_cases ha : (tryPair inside { ground inside s with pairFloor := some (q, b, p) }).2 = .applied
      · right
        have := tryPair_applied inside _ ha
        exact ⟨this.1, by simpa using this.2.1, ha⟩
      · left; apply hl
        rw [(tryPair_not_applied inside _ ha).2.2.2.1]; simpa using h
  | pairCeiling q c p =>
    simp only [step]
    repeat' split
    all_goals first
      | (left; apply hl; simpa using h)
      | skip
    all_goals
      by_cases ha : (tryPair inside { ground inside s with pairCeiling := some (q, c, p) }).2 = .applied
      · right
        have := tryPair_applied inside _ ha
        exact ⟨this.1, by simpa using this.2.1, ha⟩
      · left; apply hl
        rw [(tryPair_not_applied inside _ ha).2.2.2.1]; simpa using h
  | provision r =>
    cases r
    · left; apply hl; simpa [step] using h
    · simp only [step]
      split
      · left; apply hl; simpa using h
      · left; simp [boundsRefusal, lost, floorLost, Seqs.zero]
  | lose k => left; apply hl; cases k <;> simp [step, h]
  | loseRecord => left; apply hr; simp [step]
  | domainChange => left; apply hr; simp [step]
  | _ =>
    left; apply hl
    simp only [step]
    repeat' split
    all_goals simp_all

/-- IS10: once the action floor is lost, every step leaves the PEP refusing every release, unless it applied an action
floor at a sequence above the one held. -/
theorem floor_lost_frozen (s : State B C) (e : Step B C) (h : floorLost s = true) :
    boundsRefusal (step inside s e).1 ≠ none ∨
      ((step inside s e).1.floor.isSome = true ∧ s.seqs.floor < (step inside s e).1.seqs.floor ∧
        (step inside s e).2 = .applied) := by
  have hl : ∀ t : State B C, floorLost t = true → boundsRefusal t ≠ none := by
    intro t ht; simp [boundsRefusal, lost, ht]
  have hr : ∀ t : State B C, t.recordLost = true → boundsRefusal t ≠ none := by
    intro t ht; simp [boundsRefusal, lost, ht]
  have hf : s.recordLost = false ∧ 0 < s.seqs.floor ∧ s.floor = none := by
    simp [floorLost] at h; exact ⟨h.1.1, h.1.2, h.2⟩
  obtain ⟨hf1, hf2, hf3⟩ := hf
  cases e with
  | floorSet q b =>
    simp only [step]
    repeat' split
    all_goals first
      | (left; apply hl; simp_all [floorLost]; done)
      | (right; simp_all; done)
      | (right; simp_all; omega)
  | pairFloor q b p =>
    simp only [step]
    repeat' split
    all_goals first
      | (left; apply hl; simp_all [floorLost]; done)
      | skip
    all_goals
      by_cases ha : (tryPair inside { ground inside s with pairFloor := some (q, b, p) }).2 = .applied
      · right
        have := tryPair_applied inside _ ha
        exact ⟨this.2.2.1, by simpa using this.2.2.2, ha⟩
      · left; apply hl
        have := tryPair_not_applied inside _ ha
        rw [floorLost, this.1, this.2.2.1, this.2.2.2.2]
        simp [hf1, hf2, hf3]
  | pairCeiling q c p =>
    simp only [step]
    repeat' split
    all_goals first
      | (left; apply hl; simp_all [floorLost]; done)
      | skip
    all_goals
      by_cases ha : (tryPair inside { ground inside s with pairCeiling := some (q, c, p) }).2 = .applied
      · right
        have := tryPair_applied inside _ ha
        exact ⟨this.2.2.1, by simpa using this.2.2.2, ha⟩
      · left; apply hl
        have := tryPair_not_applied inside _ ha
        rw [floorLost, this.1, this.2.2.1, this.2.2.2.2]
        simp [hf1, hf2, hf3]
  | provision r =>
    cases r
    · left; apply hl; simp only [step]
      split <;> simp [floorLost, Seqs.max, hf3] <;>
        first | exact hf2 | exact Nat.lt_of_lt_of_le hf2 (Nat.le_max_left _ _)
    · simp only [step]
      split
      · left; apply hl; simp [floorLost, Seqs.max, hf3]
        exact Nat.lt_of_lt_of_le hf2 (Nat.le_max_left _ _)
      · left; simp [boundsRefusal, lost, floorLost, Seqs.zero]
  | lose k => left; apply hl; cases k <;> simp [step, floorLost, hf1, hf2, hf3]
  | loseRecord => left; apply hr; simp [step]
  | domainChange => left; apply hr; simp [step]
  | _ =>
    left; apply hl
    simp only [step]
    repeat' split
    all_goals simp_all [floorLost]

/-- IS10: a PEP that has lost a part refuses every release with `dist:install-lost`, at staging, commit and rollback. -/
theorem lost_refuses_release (s : State B C) (h : lost s = true) (q : Nat) (b : Option B) :
    (step inside s (.release q b)).2 = .refused .installLost ∧
      (step inside s (.commit q)).2 = .refused .installLost ∧
      (step inside s .rollback).2 = .refused .installLost := by
  have := (lost_iff s).1 h
  simp [step, this]

/-- IS10: while the ceiling is lost the PEP takes no install set but a ceiling. -/
theorem ceiling_lost_takes_only_ceiling (s : State B C) (h : s.ceilingLost = true) (q p : Nat) (b : B) :
    (step inside s (.floorSet q b)).2 = .refused .installLost ∧
      (step inside s (.fallbackSet q b)).2 = .refused .installLost ∧
      (step inside s (.fallbackWithdraw q)).2 = .refused .installLost ∧
      (step inside s (.pairFloor q b p)).2 = .refused .installLost := by
  cases hr : s.recordLost <;> simp [step, installFrozen, h, hr]

/-- IS10: while only the action floor is lost the PEP takes no fallback set. -/
theorem floor_lost_takes_no_fallback (s : State B C) (h : floorLost s = true) (q : Nat) (b : B) :
    (step inside s (.fallbackSet q b)).2 = .refused .installLost ∧
      (step inside s (.fallbackWithdraw q)).2 = .refused .installLost := by
  have hg : floorLost (ground inside s) = true := by simpa [floorLost] using h
  cases hr : s.recordLost <;> cases hc : s.ceilingLost <;> simp [step, installFrozen, hg, hr, hc]

end Envelope
