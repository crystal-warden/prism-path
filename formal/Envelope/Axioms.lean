-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Crystal Warden Supply Chain Labs LLC
import Lean
import Envelope.Theorems
/-!
# The envelope rule's axiom audit

Every theorem of `Envelope.Theorems` must depend on Lean's three standard axioms at most (`propext`,
`Classical.choice`, `Quot.sound`): `#assert_standard_axioms` prints each theorem's axioms and fails the build when one
depends on anything else (`sorryAx` included, so an unfinished proof cannot build).
-/

open Lean Elab Command in
elab "#assert_standard_axioms " id:ident : command => do
  let n ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let axs ← liftCoreM <| Lean.collectAxioms n
  unless axs.all (fun a => a == ``propext || a == ``Classical.choice || a == ``Quot.sound) do
    throwError "{n} depends on axioms beyond the standard three: {axs}"
  logInfo m!"{n}: {axs}"

#assert_standard_axioms Envelope.ground_needsFloor
#assert_standard_axioms Envelope.ground_floor
#assert_standard_axioms Envelope.ground_fallback
#assert_standard_axioms Envelope.ground_ceiling
#assert_standard_axioms Envelope.ground_seqs
#assert_standard_axioms Envelope.ground_floors
#assert_standard_axioms Envelope.ground_recordGone
#assert_standard_axioms Envelope.ground_epoch
#assert_standard_axioms Envelope.ground_ceilingLost
#assert_standard_axioms Envelope.ground_recordLost
#assert_standard_axioms Envelope.ground_ceilingMark
#assert_standard_axioms Envelope.ground_pairFloor
#assert_standard_axioms Envelope.ground_pairCeiling
#assert_standard_axioms Envelope.ground_previous
#assert_standard_axioms Envelope.ground_staged
#assert_standard_axioms Envelope.ground_active_inside
#assert_standard_axioms Envelope.ground_active
#assert_standard_axioms Envelope.lost_ground
#assert_standard_axioms Envelope.ceilingBound_ground
#assert_standard_axioms Envelope.boundsRefusal_ground
#assert_standard_axioms Envelope.installFrozen_ground
#assert_standard_axioms Envelope.insideHeld_ground
#assert_standard_axioms Envelope.holdsHeld_ground
#assert_standard_axioms Envelope.boundsRefusal_none
#assert_standard_axioms Envelope.commit_needs_bounds
#assert_standard_axioms Envelope.rollback_needs_bounds
#assert_standard_axioms Envelope.release_needs_bounds
#assert_standard_axioms Envelope.unbound_floor_allows_nothing
#assert_standard_axioms Envelope.unbound_fallback_never_decides
#assert_standard_axioms Envelope.unbound_only_release
#assert_standard_axioms Envelope.unbound_plain_refusal
#assert_standard_axioms Envelope.unbound_fallback_refused
#assert_standard_axioms Envelope.unbound_withdraw_refused
#assert_standard_axioms Envelope.Seqs.le_refl
#assert_standard_axioms Envelope.tryPair_seqs
#assert_standard_axioms Envelope.tryPair_epoch
#assert_standard_axioms Envelope.step_seqs_mono
#assert_standard_axioms Envelope.step_floors_mono
#assert_standard_axioms Envelope.step_epoch_seqs_mono
#assert_standard_axioms Envelope.floor_applied_above
#assert_standard_axioms Envelope.fallback_applied_above
#assert_standard_axioms Envelope.withdraw_applied_above
#assert_standard_axioms Envelope.ceiling_applied_above
#assert_standard_axioms Envelope.insideOpt_none_right
#assert_standard_axioms Envelope.insideOpt_none_left
#assert_standard_axioms Envelope.ground_inv_active
#assert_standard_axioms Envelope.ground_inv_active'
#assert_standard_axioms Envelope.ground_inv
#assert_standard_axioms Envelope.holdsHeld_spec
#assert_standard_axioms Envelope.tryPair_inv
#assert_standard_axioms Envelope.insideHeld_opt
#assert_standard_axioms Envelope.step_inv
#assert_standard_axioms Envelope.init_inv
#assert_standard_axioms Envelope.reachable_inv
#assert_standard_axioms Envelope.tryPair_whole
#assert_standard_axioms Envelope.pair_whole_or_nothing
#assert_standard_axioms Envelope.tryPair_not_applied
#assert_standard_axioms Envelope.tryPair_applied
#assert_standard_axioms Envelope.lost_iff
#assert_standard_axioms Envelope.ceiling_lost_frozen
#assert_standard_axioms Envelope.floor_lost_frozen
#assert_standard_axioms Envelope.lost_refuses_release
#assert_standard_axioms Envelope.ceiling_lost_takes_only_ceiling
#assert_standard_axioms Envelope.floor_lost_takes_no_fallback
