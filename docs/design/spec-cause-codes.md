# Cause codes: the refusal/deviation registry

*Design spec, v1. Reference: `prismpath/kernel/causes.py`; referee: `prismpath/tests/test_causes.py`.*

## 1. Why this layer exists

Three independent 2026 actors converged on the same observation from three directions: identical
surface refusals with different structural causes are different situations, and a governed system
should say which one occurred (the convergence review's failure signatures and reason codes; our
own channels, scattered). The wire work added four more named causes in one day. This spec
unifies them: **one byte on the receipt answers "why did the system refuse, park, or escalate,"**
with a stable registry mapping every runtime refusal site in the stack to a numeric code.

The second consumer is the attentional-depth collaboration. In that architecture, the NATURE of a
discrepancy routes a query upstream through the provenance chain (which branch, which support
dimension) while its magnitude sets how far the query travels. The cause code **is** the nature
signal, machine readable: a query policy — itself a signed Level M document — routes on it like
any other field. Building the registry first means every receipt in the stack is already speaking
the vocabulary the query layer will consume.

## 2. The field

- **One byte.** `0` is reserved: a clean decision carries no cause. All codes fit `u8`, so the
  field costs one byte in a packed receipt struct and, when carried on the Facet wire, rides as an
  ordinary symbol (`code + 1` under Zeckendorf, densest on the smallest and most common codes).
- **Placement per materialization:** a `cause` field on the receipt record (kernel struct, fabric
  render, Python audit events, wire receipts). This spec defines the registry; each substrate
  adopts the field under its own re-certification discipline (§6).

## 3. The registry

Canonical names are the strings the code **already emits**, verbatim — the registry describes
reality, it renames nothing. That is why two naming styles coexist (the verifier's `sig:missing`
colon style and the wire layer's `replay-duplicate` hyphen style); unifying the styles would break
the emitted-string contract for zero semantic gain. New names introduced by this registry (the
routing and state bands) use the colon style.

Bands group codes by class for legibility; the **class** column is the semantic axis, the band
arithmetic is not. See `prismpath/kernel/causes.py` for the full table: `authority` (the signature
chain and the signed manifest, of a pack or of a flow), `envelope` (admission caps, profile artifacts, and the pack verifier's
structural refusals), `routing` (the decision itself: no matching edge, below the calibrated floor,
needs-human, max steps, stuck, contract violation), `wire` (strict decode, codebook binding, replay,
concentrator), and `state` (resident-state transitions that are not ordinary matches: stale park,
recovery, migration reset, swap-in-flight park).

**A band is a starting point, not a capacity.** The bands were allocated sixteen codes apart, and
`envelope` has since outgrown its first sixteen: the pack verifier's structural refusals were
appended at 69 to 86, after the highest code then in use, because §4 forbids renumbering and reuse
and an append must never displace a shipped code. The flow manifest's own two refusals,
`flow:sha256-mismatch` and `flow:version-replay`, were appended at 87 and 88 in the `authority` class
for the same reason, and the verified policy core's refusals (docs/design/spec-verified-core.md, section
5) at 89 to 100: its ten policy refusals in `envelope`, its two reading refusals in `routing`. The strict
readers' three `not-canonical` causes followed at 101 to 103, and the governed agent harness's ten causes
(`integrations/governed_harness`, the refusals and the one escalation of an agent's proposed tool call) at
104 to 113 in `routing`, since they are the decision's own. The governed intent layer's two causes
(`integrations/governed_intent`, the refusal and the escalation a semantic reading may add above that
harness's floor, never remove) followed at 114 and 115, in `routing` for the same reason, and its episode
escalation after repeated boundary probing at 116. The governed agent population's six causes
(`integrations/governed_population`, the refusals and the one escalation of its admission policy on
replication, evolution, restart, protection and review requests) followed at 117 to 122, in `routing` for
the same reason, and its refusal of a member's replication or evolution whose target is not its own at
123. The Claude Code adapter's default policy (`prismpath/agent/policy/agent_default`), which asks the person
about a call it cannot read where the owner's rules refuse it, added the escalation at 124, and its question about a file-changing shell command inside the project (rm, mv, mkdir, cp) the escalation at 125. The governed agent hook (`prismpath agent hook`), which fails closed, added its refusal of a call it could not decide at 126, and the review starter policy (`prismpath/agent/policy/agent_review`), which asks the person about every change inside the project, its escalation at 127. Every starter policy's refusal of a change to the governed agent's own control files (its settings, its hook scripts, its MCP configuration) took 128, and the refusal of an allowed shell command that cannot be run inside its sandbox, which is never run without one, took 129, and every starter policy's refusal of a connection the sandboxed agent asks its proxy to open to anything but the model's own API took 130, and the refusal of an HTTP request by the gateway in front of a resource (`prismpath gateway`) took 131, and every starter policy's question about a change to a file that reaches the owner's protected zones, or whose reach is not known, took 132, and the session starter policy's two questions that depend on what the session already did (a later change after a protected one, a shell command past the session's budget) took 133 and 134. So the occupied ranges before policy distribution were `authority` 1 to 10 and 87 to 88, `envelope` 16 to 19, 69 to 86, 89
to 98, 101 and 103, `routing` 32 to 37, 99 to 100, 102 and 104 to 134, `wire` 48 to 56, and `state` 64 to
68.

Policy distribution (`docs/design/spec-policy-distribution.md`, section 18) appended its 25 causes at 135 to 159 in
the order of that spec's table, each in the class of what it refuses. The refusals of the distribution envelope's
signature, target, body, sequence, time, revocation, widening, rotation, older forms and escape hatches are `authority`
at 135 to 147. The envelope, body and list bound and the derived artifact that is not what the enforcement point
compiles are `envelope` at 148 and 149. The frame binding's refusal is `wire` at 150. The enforcement point's commit
that names nothing, its incomplete release, its lapsed policy and its lost floor are `state` at 151 to 154. The four
findings the controller files from state records are `wire` at 155 to 158, under the `fleet:` prefix because the
controller files them and no enforcement point emits them. The hold at expiry that a `mesh` or `cfs` deployment may
choose is `state` at 159. The refusal of a policy whose rule names a value outside its field's reading domain,
which the engineer who installs PrismPath defines (`spec-policy-distribution.md`, section 9.4), took 160 in
`envelope` beside the other policy refusals. Section 21 of that spec, the action floor, the fallback
policy and the ceiling an install engineer signs for a target of any kind, appended eight more at 161 to 168. The
fallback policy deciding, an allow by the action floor, a lost install set and a widened install set are `state` at
161 to 164. A release or a set above the ceiling is `envelope` at 165, a floor action escalated past its signed rate
is `routing` at 166, an action floor that is too broad is `envelope` at 167, and an operator's answer bound to no
open escalation is `authority` at 168. The reconciling rule of that spec (section 9.5) appended one more in `state`
at 169, for an enforcement point whose runtime did not take a switch of policy. So the occupied ranges today are `authority` 1 to 10, 87 to 88, 135 to 147
and 168, `envelope` 16 to 19, 69 to 86, 89 to 98, 101, 103, 148 to 149, 160, 165 and 167, `routing` 32 to 37, 99
to 100, 102, 104 to 134 and 166, `wire` 48 to 56, 150 and 155 to 158, and `state` 64 to 68, 151 to 154, 159,
161 to 164 and 169.
The first `state` band stops at 68. It never reached 79, and 69 to 86 is envelope, not state. Read a code's class
off the `class` column in `prismpath/kernel/causes.py` and never infer it from the number: the next
append lands after the highest code present, in whatever band that falls, and nothing already
shipped moves to make room for it.

## 4. Stability rules

Append only, exactly like the evidence ledger: codes are never renumbered or reused, names and
classes never change once shipped. The referee pins a hash over every `(code, name, class)`
triple; descriptions may be edited for clarity, nothing else may move without the hash changing in
the same commit that appends rows. A future registry that must break these rules is a new
registry, versioned as such.

## 4.1 Registration

The rule the registry already follows, written down. A cause has a stable number. Numbers are only ever
appended, after the highest number present, in whatever band that falls, and a number is never renumbered
or reused, including when its cause is retired. A cause's canonical name and its class are fixed once it is
registered. Its description may be edited for clarity and nothing else may move without the pinned
hash changing in the commit that appends the row. A registry that must break these rules is a new registry.

A new cause is proposed with a change that does all of the following in one commit.

1. Name the refusal site. The cause comes from a refusal, park or escalation the code actually emits, and its
   canonical name is the string the code emits, or a new colon style name for a decision that had none.
2. Append the row to `prismpath/kernel/causes.py` with the next number, its class and a one line description.
3. Update the frozen hash and the occupied ranges in the referee, `prismpath/tests/test_causes.py`, and the
   ranges in section 3 above.
4. Add the cause to `docs/standards/cause-crosswalk.json`, mapped to OWASP Top 10 for Agentic Applications,
   MITRE ATLAS, CWE and NIST SP 800-53 Rev 5 ids with a rationale (and a `does_not_satisfy` for SP 800-53
   control mappings), or marked none with the reason. A cause that is an internal, routing or state condition
   says so and is not forced onto a taxonomy. The referee `prismpath/tests/test_cause_crosswalk.py` fails until
   this is done.
5. Name the emitter's own refusal string beside the cause where the site keeps one, as section 6.1 does.

## 5. Mapping to the attentional-depth trigger classes

The collaboration's trigger taxonomy distinguishes support-conditioned reopening (the evidence
structure is suspect), content-conditioned reopening (the content class merits a closer look), and
their interaction. The registry classes project onto it cleanly, and the projection is itself the
kind of decidable mapping a signed query policy can carry:

- **Support-conditioned:** `authority`, `envelope`, and `wire` causes. Nothing about the content
  was weighed; the pipe, the provenance, or the signature chain degraded. A query routed on these
  goes to the support dimension: fetch the fuller predicate profile, the retained window, the
  provenance trace.
- **Content-conditioned:** `routing` causes. The content reached the decision layer and the layer
  abstained, escalated, or found no edge. A query routed on these goes to the content dimension:
  what did the reading look like, which cells did it land in, what would the next tier have said.
- **Interaction:** `state` causes. A stale park or a migration reset says something about BOTH the
  link and the decision context; these are the cases where the joint trigger policy earns its
  keep.

Magnitude is deliberately NOT in this registry. The registry answers *which kind*; how far a query
travels is a separate, per-cause quantity (staleness duration, confidence distance from the floor,
replay depth) that belongs beside the cause on the receipt, not inside the code space.

## 6. Rollout, gated

1. **Now (this change):** the registry, the reference module, and the referee. Pure data; no
   behavior anywhere changes.
2. **Python receipts:** `audit_log` events and engine stop records adopt the `cause` field
   (`ENGINE_STOP_TO_CAUSE` is the mapping); additive, next Python-focused session.
3. **Kernel: DONE (August 2026).** The selector receipt carries the `cause` byte in the former
   pad slot (size, layout, and historical receipt bytes unchanged), stamped `PPT_CAUSE_NONE` on
   clean commits and CHECKED by the receipts harness; re-certified 624/624 in-kernel in the same
   session that anchored the #119 receipt root (staging row #128). Nonzero kernel causes arrive
   with the paths that produce them (loader migration receipts, refusal emissions), named
   follow-on.
4. **Fabric:** the receipt render gains the byte; held for a hardware re-cert session per the
   standing rule.
5. **Wire carriage:** a receipt-bearing Facet stream carries the code as a symbol; enters as an
   optional declared profile like every wire addition.

### 6.1 The strict decode causes beside a decoder's own refusal (2026-11-10)

Causes 48 to 51 name what a strict decoder finds wrong with a frame. A decoder here keeps the refusal
string it has always returned (`receipt-truncated`, `concentrator-truncated`, the `symbol count` message)
and reports the registry code beside it as `cause`, only where the refusal is exactly what the registry
says. The strict decode contract is the one the kernel decode plane and the dissector enforce: a non
empty frame with no complete codeword is `wire:no-terminator`, a partial codeword with data bits after a
complete one is `wire:dangling-codeword`, and a frame cut where only zero bits remain is padding.

| Decoder refusal | Local string | `cause` |
|---|---|---|
| receipt, non empty bits with no complete codeword | `receipt-truncated` | 48 |
| receipt, fewer than five codewords and a partial codeword with data bits after them | `receipt-truncated` | 49 |
| receipt, fewer than five codewords and only zero bits after them | `receipt-truncated` | none |
| receipt, empty frame; more than five codewords; a cause beyond the byte | `receipt-truncated`, `receipt-field-mismatch`, `receipt-invalid-cause` | none |
| concentrator, a datagram whose first stream id has no complete codeword | `concentrator-truncated` | 48 |
| concentrator, a stream id after a whole record with no complete codeword | `concentrator-truncated` | 49 |
| concentrator, a reading cut with a partial codeword with data bits left | `concentrator-truncated` | 49 |
| concentrator, a reading cut with only zero bits left | `concentrator-truncated` | none |
| concentrator, an unregistered stream id | `concentrator-unknown-stream` | none (its own registered cause is 54) |
| reading decode, a symbol count that is not the policy's field count | `symbol count N != decision fields M` | 51 |
| Rust strict stream decode, no complete codeword and a `1` | `truncated Fibonacci stream` | 48 |
| Rust strict stream decode, a trailing `1` after a complete codeword | `truncated Fibonacci stream` | 49 |

Cause 50 (`wire:symbol-overflow`, a wire integer beyond the cell range) has no emitter: no decoder here is
handed a cell range, and the 64 bit width the Rust crate refuses is not it.

## 7. Non-goals

Authoring-time lint findings stay out (they refuse documents, not decisions; `validate` already
names them). Success states stay out (`terminal`, `waiting`; `0` means clean). No renaming of any
emitted string, no substrate changes in this change, no claim that the registry is complete — it
is complete with respect to the refusal sites inventoried in the referee, and append-only for
everything the stack grows next.
