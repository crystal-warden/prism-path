# Figueroa quantization, formalized

*A Lean 4 development proving that Figueroa quantization (FQ) preserves decisions, that the shipped
construction computes the proven partition, that the spiral index is a bijection over the cell
space, and that the Fibonacci wire round trips and frames itself (September 2026); and that the
acceptance boundary, absence and fixed point conversion preserve decisions too (October 2026). Companion to
`docs/research/paper-facet-figueroa-quantization.md` and `PROTOCOL.md`.*

## What is proven

Every theorem below is in `formal/FQ/`, compiles with zero `sorry`, and depends only on Lean's three
standard axioms `propext`, `Classical.choice`, `Quot.sound` (`FQ/Axioms.lean` prints the audit at
every build; `gray_perm_product` needs only `propext` and `Quot.sound`).

| theorem | file | statement in words |
|---|---|---|
| `decision_preservation` | I1.lean | **I1.** Two well typed readings with the same quantization route identically under the policy the partitions were derived from |
| `symbolCount_eq_truthVec` | I1.lean | the numeric core: equal canonical symbol implies equal atom truth vector |
| `coarsest_interval` | I1.lean | **I1b.** Every retained boundary separates adjacent cells with different symbols and different truth vectors: the partition is the coarsest interval partition refining atom truth |
| `reconstruct_route` | Reconstruct.lean | **I1 in words.** Routing the reconstructed representative reproduces the decision |
| `symbolAlg_eq_symbolCount` | AlgEq.lean | the reference algorithm (fine grid, adjacent merge, first containing cell) equals the canonical form on every integer |
| `symbolAlg_eq_truthVec` | AlgEq.lean | I1's numeric core stated directly over the reference algorithm |
| `Spiral.gray_perm_product` | Spiral.lean | the reflected Gray enumeration is a permutation of the mixed radix product |
| `Spiral.spiral_bijection` | Spiral.lean | the route bucketed Gray layout is duplicate free, contains exactly the cells of the space, and index of cell and cell of index invert |
| `Spiral.band_route`, `Spiral.band_eq_route_eq` | Spiral.lean | the band an index falls in determines the route of its cell |
| `Signature.route_eq_of_signatures`, `Signature.decision_from_signatures` | Signature.lean | the grouped signature tier is exact: readings whose disjoint, covering field groups have equal signatures (each rule's truth function over the other fields, cut after the first rule that always holds) route alike, so the decision is a function of the signatures |
| `Zeck.decode_encode` | Zeckendorf.lean | the Fibonacci code round trips for every positive integer |
| `Zeck.takeCode_encode` | Zeckendorf.lean | **I2.** The first `11` after a code closes exactly that code: the wire frames itself |
| `Zeck.decodeStream_flatMap` | Zeckendorf.lean | a concatenation of codes decodes to exactly the values encoded, with no length header |
| `Conversion.convert_preserves` | Conversion.lean | **The conversion lemma** (SPEC 4.5). Floor carries `>=` and `<`, ceiling carries `>` and `<=`, and an exact conversion carries every comparison: on a rational source value, the canonical integer compares with `k` exactly as the source compares with `k / scale` |
| `Conversion.fixed_policy_preserved` | Conversion.lean | a policy of fixed field conditions, each carried by its rounding mode, routes the canonical reading as it routes the source values against the authored thresholds |
| `accept_faithful` | Contract.lean | on an atom that fits its field's kind, every value acceptance accepts decides exactly as the raw JSON value under the engine's own semantics (booleans numeric, `3.0` equal to `3`) |
| `contract_a` | Contract.lean | **Contract (a), strict.** For a well kinded policy, a raw reading acceptance accepts on every field is routed by the engine exactly as its decoded reading; every other reading is refused by construction, with lemmas naming the refused coercions |
| `atomAbsent_is_engine_null` | Absence.lean | the absent cell's semantics are the engine's null: on a raw null every atom decides as the model says |
| `absence_preservation` | Absence.lean | **Contract (b).** For a flow that defines its fields, two canonical readings with the same quantization route identically, each field present or absent |
| `reconstructX_route` | Absence.lean | the decoded reading of a canonical reading routes as the original, absence included |

Plainly:

- FQ is defined over well typed integer readings: numeric fields carry integers, boolean fields
  booleans, string fields strings, and every field the policy tests is present.
- The supported Level M predicates (`field OP const` with integer, boolean, or string constants;
  `in` and `not in` over scalar lists; bare truthiness; `and`, `or`, `not`) induce, per field, an
  interval partition of the integers, a two cell boolean partition, or a named constants plus
  `other` categorical partition.
- The partition is decision preserving (I1).
- Reconstruction from symbols preserves routing.
- The numeric partition is coarsest within the class of interval partitions (I1b).
- The corrected reference algorithm computes that canonical partition.
- Spiral indexing is a bijection over the resulting cell product, and a band determines a route.
- For a policy too large to list, the decision is a function of its field groups' signatures.
- Fibonacci coding round trips and a stream of codes frames itself (I2).
- A rational source value converted under a fixed field's rounding mode decides exactly as it would
  against the authored decimal thresholds, for the comparisons that mode carries (the conversion
  lemma), and a whole policy of such conditions routes the same.
- The engine's semantics on raw JSON values are modeled, and every value the acceptance function
  accepts decides as the raw value did, so a raw reading acceptance accepts is routed by the engine
  exactly as its decoded reading (contract (a), strict).
- Absence is modeled as an explicit cell after every present cell, with the engine's null semantics,
  and decision preservation holds over canonical readings with absence (contract (b)).
- The development contains no `sorry`; the dependency audit shows only the standard axioms.
- The formal construction is bridged to the Python and Rust implementations through generated
  conformance checks (`FQ/Vectors.lean`, `#guard`, evaluated at every build): 39 Level M predicate
  cases against the frozen corpus, 90 frozen routes and 164 canonical symbols equal to the corrected
  reference quantizer on every decisions corpus reading, 34 spiral probes, all 108 frozen spiral cells
  at the frozen index, band, and route with the layout derived inside Lean from the policy, the Lean
  Gray order equal to the reference's iterative one, 300 Fibonacci codes byte identical to the
  reference's strings, all 52 cases of the frozen acceptance corpus against the model's `accept` (the
  21 accepted ones also against their frozen cell), and the 54 fixed field cases of the frozen
  conversion vectors the model covers against the model's `convert`.

## What is not proven, stated as plainly

- **This is not a verified translation of the Python or Rust source.** The Lean algorithm is a port
  read against `prismpath/telemetry/quantizer.py`; its agreement with the code rests on the generated
  checks above and on review, not on a proof about the source text.
- I1 itself still assumes total, well typed readings. Absence is covered by contract (b), which is
  stated for flows that define their fields; an inferred flow refuses an absent field instead.
- Contract (a) assumes a well kinded policy: each field compared only with constants of its kind and
  ordered only when numeric. A boolean constant on a numeric field, which the implementations accept
  and cut at 0 or 1, and string ordering, which Level M excludes, are outside it. Raw numbers are
  rationals; NaN and the infinities have no JSON spelling and are refused by the implementations,
  which the model does not restate.
- The conversion lemma is proven over the exact rational source value. Reading that value from
  decimal text, the bounds on that text, and the refusal of a binary double with a fraction are the
  implementation's, held to the frozen conversion vectors rather than proven; so is the range check,
  which the bridge checks but the lemma does not need.
- The integration of contracts (a) and (b) with lowering is by composition, not one theorem: the parser
  lowers thresholds (checked against the frozen lowering vectors), the conversion lemma covers the
  conversion, and contract (b) covers the codec on the canonical reading.
- The Gray adjacency property (consecutive cells differ in one digit) is a locality optimization and
  is not proven; the bijection does not need it.
- The categorical `other` sentinel is assumed not to be a named constant (`NoSentinel`) for the
  reconstruct corollary.
- Timing, the wire's Merkle layer, hot swap, and everything outside FQ and the Fibonacci code are out
  of scope here by design.

## What the formalization found

Stating the partition against the reference exposed that `quantizer.py` and its Rust mirror used
only ordering and equality constants as cut points. Numeric `in` and `not in` lists, the truthiness
cut at zero alongside other constants, and truthiness on a string field each violated I1 on a one
line policy, in atom forms the frozen corpus never exercised. No shipped flow used them. Fixed on
branch `fix/quantizer-cut-points` (merged here) with the decisions corpus at version 2; ledger rows
#140 to #143.

## The verified policy core (formal/Core)

Beside FQ, `formal/Core` is the executable semantics of the narrow core PrismPath proves once: one
decision of a Level M policy with field definitions, read from canon/2 documents
(docs/design/spec-verified-core.md). Unlike FQ, which proves properties of a model, these theorems are
about the very function the oracle runs (`Core.verdict`), and the oracle is the reference the other
implementations are differentially tested against. The evaluator depends only on `propext`; the
theorems on the standard three.

| theorem | file | statement in words |
|---|---|---|
| `verdict_total`, `matchSteps_le` | Theorems.lean | **Termination.** Every image and reading has a verdict (structural recursion only); routing evaluates at most the policy's atoms |
| `policy_refusal_refuses_all`, `unreadable_image_refused` | Theorems.lean | **No fail open, policy.** An image that does not read, decode or check refuses every reading with its refusal |
| `unreadable_reading_refused`, `boundary_refusal` | Theorems.lean | **No fail open, reading.** An unreadable reading, or one the boundary refuses, is refused |
| `route_sound`, `route_is_a_target` | Theorems.lean | **No fail open, the allow.** A route exists only for a checked policy and a reading every definition accepts, and names the first rule whose condition holds |
| `verdict_cases`, `policy_refusal_iff`, `verdict_route_or_refuse` | Theorems.lean | **Refusal completeness.** Every input lands in exactly one of six stages, each a route or one refusal of the closed `Refusal` type |
| `verdict_perm`, `verdict_text_perm`, `readChars_wf`, `evalC_congr` | Theorems.lean | **Determinism.** The verdict depends on a reading's members, not their order or spelling |
| `evalC_toX`, `firstMatch_eq_routeX` | Bridge.lean | the core evaluates and routes as FQ's `evalX` and `routeX` |
| `boundary_canonical`, `accepted_quantization_preserves`, `core_reconstruct_route` | Bridge.lean | readings the core accepts are FQ canonical, so equal quantization gives equal verdicts and the decoded reading routes as the reading |
| `scaled_correct`, `lowered_threshold_preserves` | Bridge.lean | a decimal threshold the core lowers decides on the canonical integer as the authored decimal on the source value |
| `refusal_registered`, `refusal_code_ne_zero`, `refusal_name_of_code`, `verdict_refusal_registered` | Codes.lean | **Every refusal carries a registered code.** Each refusal's (code, name) is a row of the cause registry generated from `prismpath/kernel/causes.py`, nonzero, and the code alone names it |
| `loadPolicy_first_problem`, `policy_cause_is_first`, `policy_accepted_iff_no_problem`, `verdict_policy_cause`, `lowerCond_first_atom` | Order.lean | **One cause per refused policy (D7).** The refusal the core computes is the head of `policyProblems`, the problems in the order of spec section 4 (decoding rule by rule, the definitions in code point order, lowering rule by rule and atom by atom, rule 6), and a policy is accepted exactly when that list is empty |
| `counterRefusal_iff`, `counter_excluded_refused` | Scope.lean | **The engine counter exclusion hides nothing.** `counterRefusal`, the check a differential run uses to exclude a case as reading an engine counter, holds exactly when the oracle refuses the image with `policy:engine-counter`, and then every reading is refused with it |
| `verified_receipt_is_verdict`, `receipt_is_verdict_of_hashes`, `verified_run_complete`, `verified_refusal_registered`, `verified_excluded_counter`, `evidence_sound` | Evidence.lean | **Evidence and the semantics.** Over a model of a differential run and its verifier (`verifyRun`, every receipt replayed, both keys pinned), every receipt the verifier accepts records `Core.verdict` on the image and reading whose hashes it carries, every reading of every case not excluded has one, and a recorded refusal is the verdict's registered code; the cryptography is a parameter and its security is stated per object as explicit hypotheses (`Unforgeable`, `NoTreeCollision`, `NoCollision`), never as `sorry` |
| `policyCheck_of_systemBoundary`, `systemBoundary_of_policyCheck`, `policyCheck_refuses_routed`, `policyCheck_eq_systemBoundary`, `route_depends_on_routed` | Boundary.lean | **The two checks of a reading.** The system boundary (every defined field) is at least as strict as the policy check (the routed fields), the two agree when every defined field is routed, and only routed fields can change a route |
| `readBytes_doc`, `read_write`, `readChars_wr`, `canonical_form`, `same_value_same_spelling`, `write_injective`, `readCanonical_iff`, `write_readCanonical`, `readCanonical_unique`, `readCanonical_refuses`, `readCanonical_cause`, `reader_not_canonical` | Canon2Proofs.lean | **The canon/2 encoding layer.** The reader returns only documents; the writer (`writeBytes`, Canon2.lean) and the reader are inverse on canonical values; every accepted document's canonical bytes are a fixed point; the strict reader (`readCanonical`) accepts exactly the canonical spellings, one per value, and refuses everything else with the reader's cause or `notCanonical`; the reader alone accepts non canonical spellings (spec section 3.2) |
| `noncanonical_image_refused`, `noncanonical_reading_refused`, `unreadable_bytes_refused`, `verdictBytes_canonical`, `route_canonical`, `decided_reading_unique` | Canon2Proofs.lean | **The core reads strictly.** `Core.verdictBytes` reads with `readCanonical`: a respelled image refuses every reading with `policy:not-canonical`, a respelled reading is refused with `reading:not-canonical`, a route is given only on canonical bytes, and on canonical bytes the decision is `Core.verdict` on the values (spec section 3.2) |
| `canonicalize_readCanonical`, `canonicalize_canonical`, `canonicalize_error_iff`, `canonicalize_idem` | Canon2Proofs.lean | **The canonicalize path.** `Core.canonicalize`, the writer's step for text a person wrote, gives bytes the strict reader accepts, is the identity on canonical bytes, refuses exactly what the reader refuses, and is idempotent |
| `mth_injective`, `mth_repeated_last`, `retired_collides`, `split_pow`, `mth_append`, `acc_root_eq_mth`, `acc_root_nil`, `accPeaks_length_le` | Merkle.lean | **The evidence tree and its streaming form.** Over the hash as a parameter, two nonempty lists of leaves with one RFC 6962 root are one list unless the hashes exhibit a collision, and the retired tree gives [a, b, c] and [a, b, c, c] one root for every hash. The streaming form the verifiers keep as leaves arrive (`root_statement.MerkleAccumulator`, `prismpath_rs::merkle::Accumulator`, `ppt_merkle_acc` in `prismpath-ebpf/merkle.h`), peaks added by binary counter carry and folded from the shortest up, is the same root: `acc_root_eq_mth` states `∀ leaves ≠ [], accRoot leafHash nodeHash leaves = some (mth leafHash nodeHash empty leaves)`, and `none` for no leaves. `accPeaks_length_le` bounds the state: fewer than `2 ^ 64` leaves leave at most 64 peaks, so 64 peaks of 32 bytes (2 KiB) and a 64-bit count suffice |
| `admission_loads`, `stop_always_allowed`, `stop_never_refused`, `replicate_allowed_only_within`, `evolve_allowed_only_with_canary`, `protect_never_allowed`, `restart_of_stopped_never_allowed`, `allow_fails_closed`, `unknown_request_never_allowed`, `unknown_issuer_never_allowed`, `agent_never_restarts_or_reviews`, `unverified_only_stops`, `admission_targets_registered`, `evaluation_loads`, `canary_passed_iff` | Population.lean | **The governed population's invariants, about the image that ships.** The kernel reads the admission and evaluation images' generated bytes (`PopulationImage.lean`) with `readCanonical` and `loadPolicy`; over every reading, `verdictBytes` on those bytes allows every stop by the operator or the controller that passes the boundary, allows a replication only within every cap, right, key, policy and lineage condition, an evolution only with a passed canary, never a protection or the restart of a stopped member, nothing outside the image's allows (never fail open), routes only to registered population causes, and passes a canary exactly on a clean run of every case; the controller that forms the reading is outside the theorem |

The oracle is that evaluator compiled: `lake build` also builds `core-oracle`, and
`.lake/build/bin/core-oracle POLICY.json READING.json ...` prints one JSON line for the policy and one
per reading (spec section 8); `--batch` serves the differential harness.
`canon2-oracle` is the canon/2 writer and readers compiled: `.lake/build/bin/canon2-oracle DOC ...` prints
`ok <c> <hex>` (the canonical bytes, and 1 when the input already is them) or `refuse <rule>` per document;
`--batch` serves `diff/canon2_diff.py`.

## The governed agent's classifier (formal/Classifier)

`formal/Classifier` is the syntactic half of the governed agent's classifier (`prismpath/reading/classifier.py`)
and of its Claude Code and MCP mappings, defined over the call as the Python sees it, with the disk's
observations of each named path given as inputs (docs/design/spec-verified-classifier.md). It imports the core's
evaluator, not Mathlib. The theorems (`Theorems.lean`) say that a reading depends on the disk only at the paths
the call names, that a Bash command with a shell operator or a character outside the plain word grammar reads
unknown, that nothing outside the read only set is read only, that a `..` component gives `path_traversal` and a
glob character `path_glob`, that every listed form of a kill by pattern is detected, and that the core's boundary
accepts every reading for every policy whose definitions fit (the three agent policies do). `Axioms.lean` fails
the build if any of them depends on more than the standard three axioms. `classifier-oracle` is the model
compiled: `--batch` serves `diff/classifier_diff.py`, which holds the Python to it, and `--policy IMAGE` says
whether a policy's definitions fit every reading.

## The envelope rule of policy distribution (formal/Envelope)

`formal/Envelope` is an abstract model of the bounds a PEP holds under docs/design/spec-policy-distribution.md section 21:
its action floor, fallback policy and ceiling, their install sequences and the witness's floors, the marks of a lost
part, the staged members of a bound pair, and the release it runs, keeps and stages. The steps are the arrival of an
install set, of the empty set, of a member of a bound pair, of an install change statement and of a release, a commit,
a rollback, a provisioning, and the loss of a set, of the record or of the domain. `inside` (CL1 to CL4) and `allows`
are parameters, so every theorem holds for every such relation. It imports nothing but Lean.

| theorem | statement in words |
|---|---|
| `commit_needs_bounds`, `rollback_needs_bounds`, `release_needs_bounds` | **IS3, CL2.** A commit or a rollback succeeds only on a PEP that has lost nothing, holds a ceiling and, where its layout labels a command field, an action floor, and the release it then runs is inside that ceiling. A release is staged only on such a PEP |
| `unbound_floor_allows_nothing`, `unbound_fallback_never_decides`, `unbound_only_release`, `unbound_plain_refusal`, `unbound_fallback_refused`, `unbound_withdraw_refused` | **IS3.** Until a ceiling is held or known lost, the action floor allows nothing, no fallback policy decides, no fallback set or withdrawal is taken, and the PEP answers as its release alone, with plain refusal when it runs none |
| `step_seqs_mono`, `step_floors_mono`, `step_epoch_seqs_mono`, `floor_applied_above`, `fallback_applied_above`, `withdraw_applied_above`, `ceiling_applied_above` | **IS6, SI5.** No step lowers an install sequence but a provisioning whose key set shares no key with a record that reads (`Rekeys`), which starts a new key epoch. The witness's floors never lower, and a set is applied only above the sequence held for its kind |
| `pair_whole_or_nothing`, `reachable_inv` | **IS16, CL3.** A member of a bound pair leaves the held floor and ceiling and their sequences as they were, or replaces both with the pair, each above its held sequence and the floor inside the ceiling. In every reachable state the held floor, fallback policy and active release are inside the held ceiling |
| `ceiling_lost_frozen`, `floor_lost_frozen`, `lost_refuses_release`, `ceiling_lost_takes_only_ceiling`, `floor_lost_takes_no_fallback` | **IS10.** Once a ceiling or an action floor is lost, every step leaves the PEP refusing every release until a set of that kind is applied above the held sequence. Meanwhile a lost ceiling takes no set but a ceiling, and a lost floor no fallback set |

`Axioms.lean` fails the build if any theorem depends on more than the standard three axioms. `envelope-oracle` is the
step function compiled at the instance of a `host` or `mesh` PEP (a ceiling is a list of tables, CL1), and
`Codec.lean` holds its text form with `#guard` checks evaluated at every build. `diff/envelope_diff.py` runs the state
machine explorer's sequences (`prismpath/tests/_explore.py`) on the Python PEP and holds every call to the oracle, its
outcome and the abstract state after it.

The model leaves out signatures and the verifier (V1 to V13) beyond the sequence check, the widening rule (IS12,
IS15), events, receipts and acknowledgements, install trust statements and operator keys, the release floor of section
6 and the commit's other checks (C1 to C5 beyond the staged release), the hold (X9), reconciling (C8), expiry, and the
witness's own loss and repair (section 21.8). A set arrives whole, as its last statement is staged, and the staging of
its statements before that is not modelled. A provisioning is a step whose only input is whether its key set is
disjoint; what it brings is a later step, and it clears the release state as the Python PEP does. The harness meets only
the parts the explorer sends: no action floor and no bound pair, since neither kind is built with a command field.

## Validation, and how to reproduce it

```bash
# toolchain (user local), pinned in lean-toolchain and lake-manifest.json (Lean 4.33.1, Mathlib v4.33.1)
curl -sSf https://elan.lean-lang.org/elan-init.sh | sh -s -- -y --default-toolchain leanprover/lean4:v4.33.1
cd formal && lake exe cache get
lake build                         # compiles every module, evaluates every #guard, prints the axiom audit
grep -rn sorry FQ/ FQ.lean Core/ Core.lean Classifier/ Classifier.lean Envelope/ Envelope.lean   # expect no output
for m in FQ.Syntax FQ.Partition FQ.I1 FQ.Reconstruct FQ.AlgEq FQ.Zeckendorf FQ.Spiral FQ.Signature FQ.Bridge FQ.Vectors; do
  lake env leanchecker $m          # independent kernel re-check of the stored proofs
done
cd .. && ./.venv/bin/python formal/gen_vectors.py   # regenerate FQ/Vectors.lean from the frozen corpora
```

The reference suites the bridge depends on: `pytest prismpath/tests`, `pytest prismpath/telemetry/tests`,
`pytest adapters/fusion/tests`, `cargo test --workspace`.

## Layout

| file | role |
|---|---|
| `FQ/Syntax.lean` | values, conditions, first match policies, `route` |
| `FQ/Partition.lean` | partitions derived from a policy; reference algorithm and canonical form |
| `FQ/I1.lean` | decision preservation, the numeric core, I1b |
| `FQ/Reconstruct.lean` | the reconstruct corollary |
| `FQ/AlgEq.lean` | reference algorithm equals canonical form |
| `FQ/Spiral.lean` | Gray enumeration, layout, bijection, bands |
| `FQ/Signature.lean` | the decision from the field groups' signatures |
| `FQ/Zeckendorf.lean` | the Fibonacci wire on Mathlib's Zeckendorf theorem |
| `FQ/Conversion.lean` | the conversion lemma and its lift to policies |
| `FQ/Contract.lean` | raw values, the engine's semantics on them, acceptance, contract (a) |
| `FQ/Absence.lean` | absence as an explicit cell, contract (b) |
| `FQ/Bridge.lean` | hand written evaluated checks, including the witnessed reference defect |
| `FQ/Vectors.lean` | generated evaluated checks against the frozen corpora and the reference |
| `FQ/Axioms.lean` | the axiom audit |
| `gen_vectors.py` | generator for `FQ/Vectors.lean` |
| `Envelope/Model.lean` | the envelope rule's state, steps and decision |
| `Envelope/Theorems.lean` | its theorems |
| `Envelope/Axioms.lean` | their axiom audit |
| `Envelope/Codec.lean`, `Envelope/Main.lean` | the oracle and its text form |
| `diff/envelope_diff.py` | the harness that holds the Python PEP to the oracle |
