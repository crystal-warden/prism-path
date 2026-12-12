# The PrismPath format · specification

**Spec version 1 (draft).** This document is the normative definition of the PrismPath flow format:
the document grammar, the four edge tiers, the predicate language, the engine contract, and the
portability levels. The **conformance vectors** (`prismpath/portable/conformance/`) are part of this spec:
an implementation conforms to spec version 1 iff it passes every committed vector bit-for-bit.
The Python flow interpreter in this repository is the **reference implementation**; the vectors are
generated from it deterministically (`prismpath/portable/gen_conformance.py`), so the `git diff` of the
vector files is the authoritative record of any semantic change.

The design principle behind every rule here: **the flow is data, not code.** A flow is an inert,
inspectable Markdown document. Everything the ecosystem does; lint, test, lock, calibrate,
prove, port, compile; is possible because the control flow lives in the document, not in a
routing callback.

---

## 1. Document grammar

A flow is one UTF-8 Markdown file.

```markdown
---
name: bugfix
start: triage
---

## triage
Read the bug report and decide what to do.
@emits(action)
-> implement: when action == "fix"
-> close: it is a duplicate or invalid

## implement
Fix the bug.
-> done: always

## close
Close the report.

## done
Summarize and finish.
```

Here `## triage` is a node, the prose under it is its instruction, `@emits(action)` is an annotation and each
`->` line is an edge. `name` and `start` are both optional (`name` defaults to `"flow"`, `start` to the first
node defined). A node with no edges, like `done`, is terminal. The front matter has no comment syntax: text
after a `#` is part of the value.

Normatively:

- **Front matter**: an optional leading `---\n … \n---\n` block of `key: value` lines. `name`
  defaults to `"flow"` **only when absent** (an empty value stays empty); `start` falls back to
  the first node when absent *or empty*.
  Keys of the form `field.<name>` define the flow's fields (§4.5).
- **Node**: a line matching `^\s*##\s+(.+?)\s*$`. The node name is the heading, trimmed,
  lowercased, with spaces replaced by underscores (`Write Code` → `write_code`). A later heading
  with the same normalized name replaces the earlier node.
- **Edge**: a line matching `^\s*-?\s*->\s*([A-Za-z0-9_\-]+)\s*:\s*(.+?)\s*$` inside a node:
  `(node, condition)`, the node the edge leads to and its condition. Edge order is significant (see §3).
- **Annotation**: a line matching `^\s*@(\w+)\s*\((.*)\)\s*$` inside a node (`\w` is Unicode).
  Arguments are comma-separated `key=value` pairs and/or bare tokens (mapped to null). Repeated
  annotations of the same name merge (later keys win); they never overwrite wholesale.
- **Instruction**: every other line inside a node, joined and trimmed. It is the prose handed to
  the worker; the engine never interprets it.
- **Terminal node**: a node with zero edges. Reaching one ends the run.
- **Line boundaries** are Python `str.splitlines()` boundaries (`\r\n`, `\r`, `\n`, `\v`, `\f`,
  U+001C to U+001E, U+0085, U+2028, U+2029); implementations must not split on `\n` alone.
- **Whitespace trimming** throughout uses the Python `str.strip()` character class (wider than
  JavaScript `trim()`: it includes U+0085 et al.). Condition-tier classification depends on this.

## 2. The four edge tiers

The condition string's **syntactic form** selects its tier. The partition is total and
non-overlapping; classification uses the trimmed, lowercased condition:

| tier | form | routes when |
|---|---|---|
| **deterministic** | starts with `when `: or is exactly one of `always`, `true`, `else`, `otherwise`, `default`, `_` (always-true) / `false`, `never` (never-true) | the predicate evaluates truthy against the outcome fields (§4) |
| **error** | starts with `on error`, optionally `on error when <expr>` | the worker **raised**; `<expr>` (if any) evaluates truthy against the error context (§5.3) |
| **event** | starts with `on event <name>` or `on timeout` | the suspended run is **resumed** with that event; `on timeout` awaits the reserved event `__timeout__` |
| **semantic** | anything else (natural language) | an embedding/LLM router selects it (§5.2) |

The event *name* preserves the original case of the condition text after `on event`, trimmed.

## 3. Routing semantics

At a non-terminal node, after the worker returns an outcome (§5.1):

1. **Deterministic edges first, in document order; first true wins.** An unsafe or unparseable
   predicate is *non-matching* (never a crash; see §4.4).
2. If none matched and the node has **semantic edges**, a router chooses among them using the
   outcome *text*. Router behavior (embedding similarity, hybrid escalation, thresholds) is
   implementation-defined and out of scope for conformance, **except** in the portable subset
   (§7), where semantic edges are absent or must be refused.
3. If none matched and there are no semantic edges → the run stops as `stuck`.
4. **Error and event edges are inert during normal routing.** They fire only on a raise (§5.3)
   or a resume delivery (§5.4) respectively.

Loop control: the engine maintains `visits[node]` (incremented when a node's worker is about to
run) and exposes `visits` to that node's predicates. A global `max_steps` (default 25) bounds
every run; exhausting it stops the run as `max_steps`.

## 4. The predicate language

The expression after `when ` (and after `on error when `) is a restricted, side-effect-free
language. It is exactly the subset of Python expression syntax listed here; nothing else.

### 4.1 Grammar

- **Names**: `[A-Za-z_][A-Za-z0-9_]*`, resolving to outcome fields plus `visits` (and, in error
  context, the fields of §5.3). An unknown name resolves to null. **Python hard keywords are
  rejected as names** (`class`, `import`, `is`, `lambda`, …); a predicate using one is invalid.
  Soft keywords (`match`, `case`, `type`) are ordinary names. `True`, `False`, `None` are
  constants; lowercase `true`/`false`/`none` are **names** (fields), not constants.
- **Literals**: integers and floats including `0x`/`0o`/`0b` radixes, `_` separators, and
  exponents (complex literals are invalid); strings in single or double quotes with Python's
  escape table (`\n \t \r \0 \a \b \f \v \\ \' \" \xNN \uNNNN`; an unknown escape keeps the
  backslash) and raw-string prefixes `r'…'`/`R"…"` (bytes literals are invalid); list literals
  `[a, b]`; tuple literals `(a, b)` including the empty tuple `()`; `...` (Ellipsis, a truthy
  constant equal to nothing representable in JSON).
- **Operators**: `and`, `or`, `not`; comparisons `== != < <= > >= in not in`, **chained**
  (`1 < x < 5` ≡ `1 < x and x < 5`, evaluated pairwise left-to-right). Parentheses group.
  A **top-level comma** creates a bare tuple (non-empty ⇒ always truthy; legal but a known
  authoring trap; linters should warn).
- **Nothing else.** Calls, attributes, subscripts, arithmetic (including unary minus),
  comprehensions, lambdas, walrus, f-strings, and `is` are invalid. Validity is enforced
  **statically before evaluation**: a predicate containing a disallowed construct is invalid
  even if evaluation could short-circuit around it.
- **Depth**: expressions nested beyond 50 structural levels are invalid. Grouping parentheses
  and precedence do not add depth; each boolean/comparison/`not`/collection nesting level does.

### 4.2 Evaluation semantics

Over JSON-representable values (null, bool, number, string, array, object):

- **Truthiness** (used by bare names, `and`/`or`/`not`, and the final result): null, `false`,
  `0`, `-0.0`, `""`, `[]`, `{}` are falsy; everything else (including NaN) is truthy.
- **Equality (`==`/`!=`)**: booleans compare **numerically** with numbers (`true == 1`,
  `false == 0`); numbers compare by value (`1 == 1.0`); strings exactly; arrays and objects
  structurally; null equals only null; cross-type otherwise is unequal (never an error).
- **Ordering (`< <= > >=`)**: numbers/booleans numerically (NaN comparisons are all
  unsatisfied); strings by **Unicode code point** (not UTF-16 code units); arrays
  lexicographically, stepping past `==`-equal elements even when those elements are themselves
  unorderable (`[null, 1] > [null]` is true by length); any other pairing is **unsatisfied**.
- **Membership (`in`/`not in`)**: string RHS: substring test (LHS must be a string, else
  unsatisfied); array RHS: membership under `==` above; object RHS: key test (LHS must be a
  string); any other RHS is unsatisfied.
- **The totality rule**: a comparison that cannot be performed (missing field, type mismatch,
  incomparable pair) is **unsatisfied**, never an error; *except `not in`*, whose failed test
  is **satisfied** ("unknown → falsy", consistently).
- `and`/`or` evaluate **all** operands (no observable short-circuit; evaluation is pure) and
  return a boolean.
- **The portable numeric domain.** The reference compares integers exactly at any size; flow interpreters that
  hold numbers as IEEE doubles (the JavaScript, Rust and Go flow interpreters) compare them exactly only within
  plus or minus 2^53 minus 1, and a JSON reader may round a larger integer before any comparison
  happens. The conformance vectors therefore stop at that edge, and the decision boundary refuses an
  integer beyond it (the Facet acceptance rules, §4.5). NaN and the infinities have no JSON spelling,
  so their semantics above are pinned by each implementation's own tests rather than by the
  language neutral vectors.

### 4.3 The match-action fragment (Level M) · the synthesizable core

A predicate is in the **match action fragment** iff it is a boolean combination (`and`/`or`/
`not`) of atoms, where every atom is one of:

- `field OP constant` with `OP ∈ {==, !=, <, <=, >, >=}`, `field` a name, and `constant` an
  **integer** (positive or negative; a leading `-`/`+` on an integer literal folds to a signed
  constant), boolean, or string literal (string constants with `==`/`!=` only). **Float literals are
  excluded**: a `field OP <float>` condition is outside the fragment, and a sign on anything other
  than an integer literal (a float, or a field name as in `-x`) does **not** fold and stays outside
  the language. A decimal literal compared with a `fixed` field is not a float; the parser lowers it
  to an integer before classification (§4.5);
- `field in <list of scalar literals>` or its `not in` form;
- a bare `field` (truthiness of a scalar).

**Integer range.** The fragment's integers are those every flow interpreter compares exactly, plus or minus
2^53 minus 1, the range field definitions default to (§4.5). A table target stores each constant
and register as a signed 32 bit integer, so its compiler refuses a constant outside that range
(`int-out-of-i32`) as a target limit, as the eBPF evaluator refuses a program deeper than its stack.
That is the one place the classifier and a table compiler may disagree, and the conformance drift
guard pins that it is the only one.

Fields are worker-emitted scalars plus the engine counters `visits` and `error_count`.
**Excluded** from the fragment: substring `in`, string *ordering*, field-vs-field comparisons,
membership in non-literal (runtime) collections, nested containers.

**Chained comparisons** (`a < b < c`) are **normalized** into the fragment, not excluded: tooling
desugars them to `a < b and b < c` before classifying or compiling, and MUST do so consistently
(the classifier `verify --level-m` and any table compiler share one desugaring, so they cannot
disagree). The desugaring is exact under §4.1 to §4.2; operands are pure and every pairwise
comparison is total, so `and` over the conjuncts evaluates identically to the chain. A chained
comparison is therefore in the fragment iff each desugared conjunct is: `1 < x < 5` is in fragment
(both conjuncts are `field OP integer`); `1 < a < b` is not (the `a < b` conjunct is field-vs-field).

The fragment exists because it is exactly a **match action table**: each atom is a
`(field-selector, operator, constant)` row; a node's ordered deterministic edges are a priority
encoder; `visits`/`error_count` are registers. A flow whose reachable deterministic edges are
all Level M compiles to table-driven targets; XDP/eBPF programs, P4 pipelines, FPGA
block-RAM images interpreted by a fixed circuit; without reinterpreting prose. Implementations
and linters SHOULD be able to report fragment membership per edge.

### 4.4 Failure containment

Predicate evaluation must never raise an arbitrary error out of the engine: an invalid predicate
is a defined rejection (and a non-matching edge at run time); an impossible comparison follows
the totality rule. Static validation (`check`) and evaluation accept **the same language**.

### 4.5 Field definitions and the canonical reading

A flow MAY define the fields it routes on in its front matter, one `field.<name>: <definition>` line
per field. A definition gives the field's kind and, for numbers, what the integer the policy compares
means. Because definitions are part of the policy text, they are bound into whatever hash or
signature covers it, so two endpoints holding the same signed policy cannot disagree about scale, unit,
rounding, range or absence.

```markdown
---
name: triage
field.error_rate: fixed scale=10000 unit=ratio rounding=floor min=0 max=10000
field.rule_level: int min=0 max=15
field.armed: bool
field.label: category absent=allowed
---

## triage
-> contain: when error_rate >= 0.85 and rule_level >= 12
-> unlabeled: when label == None
-> ignore: when not armed
-> watch: else
```

**Binding.** A signed pack built from a defined flow carries the definitions, in one canonical
spelling, as its manifest's field dictionary, together with the hash of the authored flow text, so the
signature covers both the interpretation and the image's canonical integers. An envelope compares the
dictionary entry for entry, so a receiver that declares another scale, unit, rounding, range or absence
rule refuses the pack. A flow that is not compiled to an image is authorized by a flow manifest instead
(`prismpath authorize sign`, `prismpath/hotswap/flow_authority.py`), which carries the same dictionary in
the same spelling beside the sha256 of the flow text, a monotonic version and the authority key's
identity, under the same Ed25519 key a pack is signed with.

A pack, a table or a flow also travels to the machines that enforce it in a distribution envelope. What is built in each implementation is in the status table of [`docs/design/spec-policy-distribution.md`](docs/design/spec-policy-distribution.md) section 19.1.

An enforcement point keeps its state where a writer could change it, so its state carries its own integrity
(section 21.8 of the distribution spec). A witness signed by the node's instance key names the node, the install
record it holds, the marks and a sequence floor per install kind that nothing lowers, so a removed, older, damaged or
other node's part is reported as `dist:install-lost` and freezes the node, never reopening what it bound. A
provisioning over a lost record starts each install sequence at that floor. The state directory is owner only and a
start over one that others can write locks. Every frozen, locked or held state shows in status and in the cause and
subject bytes of every beat. A home that follows a stream seals its runs with its instance key, with the committed
release's signature block as the image attestation, and the action floor's receipts are chained and sealed through
the Evidence layer. An operator answer the PEP applies is kept beside those receipts under the same seal, so the Gemara
export checks its signature and binding again instead of trusting the PEP. A whole older copy of every part on every medium is the one change the node cannot see itself,
and the controller's counter check catches it.

**Grammar.** A definition is a kind word followed by `option=value` pairs separated by spaces, in any
order. Each option may appear once. An unknown kind, an unknown option, an option the kind does not
take, a repeated option, or a value that does not parse makes the whole flow invalid.

| Kind | Canonical value | Options |
|---|---|---|
| `int` | an integer | `min`, `max`, `absent` |
| `fixed` | an integer counting units of `1/scale` | `scale` and `rounding` (both required), `unit`, `min`, `max`, `absent` |
| `bool` | `true` or `false` | `absent` |
| `category` | a string | `absent` |

- `scale` is an integer from 1 to 10^9. A `fixed` field with `scale=10000` carries 0.892 as 8920.
- `rounding` is `floor`, `ceiling` or `exact`. It says how a source value between two grid points
  becomes canonical, and `exact` refuses such a value instead.
- `unit` is a free token naming what the value measures. It changes no rule, and it is bound with the
  rest of the definition.
- `min` and `max` are integers in canonical units with `min <= max`. They default to the exactly
  representable range, plus or minus 2^53 minus 1, and may not exceed it.
- `absent` is `refused` (the default) or `allowed`.
- `visits` and `error_count` are supplied by the engine and are never defined.

**Decimal thresholds and lowering.** On a `fixed` field every numeric literal the flow compares with
it is an exact decimal in the field's unit: `error_rate >= 0.85` means 0.85, and `error_rate >= 1`
means 1.0, not one unit of `1/scale`. Every flow interpreter lowers such literals when it parses the flow,
replacing each with its canonical integer (`error_rate >= 8500`), so evaluation only ever compares
integers. A literal that is not a whole number of units of `1/scale`, or that lowers outside
`[min, max]`, makes the flow invalid. The literal is read from its source text as an exact decimal,
never through a binary double. Float literals stay outside Level M on every other field, so this adds
no floating point semantics to the fragment. A flow interpreter that does not implement this section MUST refuse
any flow that defines its fields, since running one unlowered could compare 8500 with 0.85 and would
skip the rules below. The Python reference and the Rust, JavaScript and Go flow interpreters implement it, and
table targets receive only lowered integers from the compiler.

**Policy rules.** A flow that defines any field is invalid, and no run, codebook, table or pack is
built from it, unless all of the following hold after lowering.

1. Every deterministic condition is in Level M (§4.3).
2. Every field a deterministic condition reads is defined, except `visits` and `error_count`. A flow is
   either fully defined or defines nothing; there is no partly defined policy.
3. Every atom on a defined field agrees with its kind. An `int` or `fixed` field is compared only with
   integer constants inside its range, a `bool` field only by truthiness or `==` and `!=` with `True`
   or `False`, and a `category` field only by truthiness or with string constants through `==`, `!=`,
   `in` and `not in`.
4. On a `fixed` field the rounding mode decides which atoms are allowed, because only those survive the
   conversion from the source value (the lemma below). With `floor`, only `>=` and `<`. With `ceiling`,
   only `>` and `<=`. With `exact`, every integer atom, including `==`, `!=`, membership and
   truthiness. Orientation does not matter, since `0.5 <= error_rate` is `error_rate >= 0.5`, and
   negation needs no rule of its own because each pair is closed under `not`.
5. `None` appears only as the constant of `==` or `!=`, never in a list, and only on a field whose
   definition allows absence.
6. A field whose definition allows absence is tested with `== None` or `!= None` by at least one edge,
   so the flow states what absence means instead of observing it by accident.

A flow that defines no fields keeps the behavior of the earlier spec: kinds are inferred from the
constants and readings are accepted by the codec's acceptance rules. That path does not carry the
canonical guarantee.

**The canonical reading.** A reading of a defined flow is canonical when every defined field the flow
routes on holds a canonical value of its kind within its range, or is absent and allows absence.
Missing and `None` are one value, **absent**, because the engine reads both as null (§4.2). Absent is
never zero, false, the empty string or any other value. Integers compare by value, so an integral
number written `3.0` is the canonical value 3. A boolean is never a canonical integer, a number is
never a canonical boolean, and a string that spells a number is never a canonical number. The decision
boundary refuses a value that is not canonical, naming the field and the reason, and converts nothing.

**The shared conversion.** Turning a source value into a canonical value is done once, by
`prismpath.kernel.field_definitions.canonical_value`, driven by the signed definition, so no adapter
carries numeric semantics of its own. A source value may be an integer, an exact decimal, or decimal
text such as the original token of a JSON number. For a `fixed` field, with `v = x * scale` in exact
arithmetic, `floor` gives the greatest integer at most `v`, `ceiling` the least integer at least `v`,
and `exact` gives `v` when it is an integer and refuses it as off the grid otherwise. An integral
binary double is the integer it holds and is accepted. A double with a fractional part is refused on a
`fixed` field, because the decimal it was printed from is lost (`0.29 * 100` is 28.999999999999996 in
IEEE double), so a source that publishes doubles must name its serialized decimal text as the
authoritative value. A result outside `[min, max]` is refused. Decimal text has at most 28
significant digits and an exponent of at most 30 in magnitude, so every implementation can compute
exactly with 128 bit integers. The frozen vectors in `prismpath/portable/conformance/field_definitions.json`
pin the conversion, the lowering, the policy rules and the canonical boundary for every implementation.

**The conversion lemma (statement).** For an integer `scale > 0`, an integer threshold `k`, and any
rational `x`:

- `floor(scale * x) >= k` if and only if `x >= k / scale`, and `floor(scale * x) < k` if and only if
  `x < k / scale`;
- `ceiling(scale * x) > k` if and only if `x > k / scale`, and `ceiling(scale * x) <= k` if and only if
  `x <= k / scale`;
- when `scale * x` is an integer, every comparison of it with `k` agrees with the same comparison of
  `x` with `k / scale`.

So a policy that obeys rule 4 decides on the canonical value exactly as it would decide on the source
value against its authored thresholds, and a boolean combination of such atoms does too. The lemma is
proven in Lean (`formal/FQ/Conversion.lean`, `convert_preserves` and `fixed_policy_preserved`), and
the decoded reading of a canonical reading, absence included, routing as the original is proven there
too (`formal/FQ/Absence.lean`).

## 5. The engine contract

### 5.1 Workers and outcomes

A worker is `agent(node_name, instruction, state) → outcome`, where `outcome` is a string or an
object. An object's `text` property (stringified with Python `str()` conventions: `True`,
`None`, `[1, 2]`) is the semantic-routing text; its other properties are the fields predicates
read. A bare string (or non-object) becomes both, via the same stringification. `state` is a
mutable dict owned by the run: the engine seeds `transcript` (list of `{node, outcome}`),
`visits`, `_outcomes` (latest fields per node), and `_errors`; workers may keep private keys.

**Reserved outcome fields:** `text`, `needs_human`, `reason` (§5.5), `wait`, `timeout_s`,
`spawn` (§5.4).

### 5.2 Run results and stop reasons

A run returns `{path, steps, stopped, state, pending}`. `stopped` is one of:

`terminal` · `stuck` · `max_steps` · `needs_human` · `waiting` · `contract_violation`
(the last only when the optional type-gate is enabled). `pending` carries the evidence packet
for suspended runs (node, reason/awaiting, candidate edges, scores where applicable).

### 5.3 The error tier

If the worker raises, the engine builds the error context `{error: true, error_type,
error_message, error_count, visits}`; `error_count` counts raises of *this node* in *this run*
;  and takes the **first** error edge (document order) whose optional `when` clause is satisfied.
A guard whose expression cannot be evaluated (a `PredicateError`) does not match, as in the deterministic tier, and the engine records it in the run state under `_guard_errors`. No matching error edge ⇒ the exception propagates. `error_type` is the implementation-language
exception name and is therefore **not portable**; portable flows route on `error_count` or
`error_message` content.

### 5.4 Suspension: events, timers, fan-out

A worker returning truthy `wait`; or any non-null `spawn` (spawn **implies** wait); suspends
the run as `waiting`; `pending` records the node's awaited event names, `timeout_s`, and the
spawn spec verbatim. Resume delivers a named event and re-enters at the node the matching `on event`
edge leads to (`__timeout__` for `on timeout`). Fan-out/composition semantics (the `@spawn`
annotation, join policies, deterministic child identity) are defined by the reference
implementation's `composer` contract; the engine's normative duty is only the pure passthrough
described here.

### 5.5 Human handoff

A worker returning truthy `needs_human` suspends the run as `needs_human` before routing, with
`reason` (or the outcome text) and the node's candidate edges in `pending`. Resume moves to the
node of a human-chosen edge directly, bypassing routing.

## 6. Annotations (extension slots)

The flow interpreter parses annotations; specific names are contracts of the toolchain: `@checkpoint(unit=…,
proof=…, gate=…)` (per-unit ledger proofs), `@emits(field[, field=type…])` (declared outputs;
provenance and type cross checks), `@field_only()` (routing may consume only declared structured
fields; the security boundary), `@spawn(child=…, over=…, item_id=…, join=…, gate=…)` +
`@expect(fields)` (fan-out/composition structure; the annotation is authoritative over any
runtime spec), `@state_bound(transcript=N)` (flow-scoped sliding-window bound on persisted run
state (transcript and re-seeded history) with deterministic drop accounting; routing state, the
per node counters, is never windowed), `@worker(plugin.name)` (binds the node to a named plugin
worker; the tool binding lives in the document, tooling verifies it resolves against the installed
registry, and dispatched outcomes carry `_worker` provenance; plugins extend the HARNESS only;
routing, predicates, and engine purity are not extensible). Unknown annotations are inert data.

## 7. Portability levels

Computed over **reachable** edges, recursively through `@spawn` children (a tree's level is its
worst member's):

- **P0**: every reachable edge is deterministic/error/event. No ML runtime: the flow runs on
  any conforming flow interpreter; three independent portable flow interpreters (JavaScript, Rust, Go) pass the
  vectors today. A P0 engine must **refuse** flows outside P0 rather than guess.
- **P1**: reachable semantic edges exist and are all pinned in the flow's routing lockfile
  (committed condition vectors + embedder identity `(model, provider, precision)` + fingerprint).
  Runtime needs only an outcome-side embedder.
- **P2**: semantic edges not fully pinned. Full engine required.

Within P0, **Level M** (§4.3) marks the flows whose deterministic edges are entirely in the
match action fragment; the compile-to-hardware subset.

## 8. Conformance

An implementation of spec version 1:

1. MUST pass `prismpath/portable/conformance/predicates.json`; every `(cond, ctx)` case evaluating to the
   recorded `true`/`false`, or rejecting as invalid where the record says `"ERROR"`;
2. MUST pass `prismpath/portable/conformance/flows.json`; every scripted run reproducing the recorded
   `path`, `stopped`, `pending_node`, and `spawn`;
3. MUST implement §1 to §5 as written; MAY omit semantic routing entirely iff it refuses non-P0
   flows (a *P0 flow interpreter*).

The vectors are regenerated only from the reference implementation, deterministically; a spec
version bump accompanies any regeneration that changes an existing case. New cases may be added
within a version.

**Signed and hashed documents.** Every document an implementation writes that is hashed or signed (an
audit event and its Merkle leaf, a root statement, a pack or flow manifest, an envelope, a crypto
registry, an attestation or OpenTimestamps manifest, a lock, the policy host's intent and active records,
the epoch journal's records) is canon/2 (docs/DICTIONARY.md "canon/2") and names it with
`"encoding": "canon/2"`; its hash is sha256 over its canon/2 bytes and a signature over it covers the
domain `prismpath.canon/2` followed by a zero byte and those bytes, unless its format names a domain of
its own (`prismpath-root-statement/3`). A reader decides by the document's own tag: canon/2 is read by the
strict canon/2 reader, and a document without the member, or with any other tag, is refused: it is never
read, hashed or verified under another encoding. The strict reader accepts a document only as its exact
canonical canon/2 bytes: a file or a JSON Lines line holds those bytes followed by at most one line feed,
the record terminator, and any other spelling (whitespace, members out of key order, a needless escape, a
carriage return) is refused, never respelled, with the registered cause `document:not-canonical` (code
103) where the reader names causes (a pack or flow manifest, an envelope) and as an unreadable line or a
`bad_format` statement where it reports findings. The core's policy image and reading are held to the same
rule with causes of their own, `policy:not-canonical` (101) and `reading:not-canonical` (102). A document a
person wrote is written through the canonicalize path first (`prismpath canonicalize`, which keeps every
other canon/2 rule); no reader calls it. A lock (version 2) holds its margin and its centroid prior
weight as integers of millionths, `delta_micro` and `centroid_prior_weight_micro`. canon/1, the earlier encoding (Python's `json` with sorted keys,
floats as `repr` writes them), is retired: an implementation MUST NOT write it and MUST NOT read, hash or
verify a document under it, and a reader that meets an untagged document refuses it with a named cause (a
log line is skipped and the log does not verify, a statement is `bad_format`, a pack, manifest or registry
is `manifest:bad-format`, a registry `registry:bad-json`, an envelope `envelope:sig-invalid`). A time in a document is an integer count of
microseconds since the Unix epoch.

**Merkle trees.** Every Merkle root an implementation writes or checks (an audit log's root and its
inclusion paths, a root statement, a core run's receipts, an OpenTimestamps anchor batch, the context
ledger, an epoch's blocks) is RFC 6962's (section 2.1), scheme `rfc6962-sha256`: a leaf, a 32 byte hash of
the receipt, event or block, enters the tree as SHA-256(0x00 || leaf); an inner node is
SHA-256(0x01 || left || right); a tree over n ≥ 2 leaves splits at k, the largest power of two below n, the
tree of the first k leaves on the left and of the rest on the right; the root of one leaf is its leaf hash,
and no leaf or node is ever duplicated. An inclusion path is the siblings from the leaf up, each with the
side it sits on, and a leaf in the shorter right part of an unbalanced tree has a shorter path. The tree
before it (no prefixes, the last node of an odd layer paired with itself), under which [a, b, c] and
[a, b, c, c] had one root, is retired, and the formats that carry roots were bumped with it:
`prismpath-root-statement/3`, `prismpath.core-run-root/2`, `prismpath.intent-observation-root/2`, and an
anchor manifest naming `"merkle": "rfc6962-sha256"`. An implementation MUST refuse a statement in a
retired format (`prismpath-root-statement/2` is the finding `old_merkle_scheme`, `prismpath.core-run-root/1`
is refused by name) and MUST NOT check a retired root under the new tree or mix the two. The vectors are
RFC 6962's own known answers and `prismpath/portable/conformance/receipts.json`.

An implementation that keeps a root as leaves arrive MAY hold, instead of the leaves, the peaks: the roots
of the perfect subtrees the leaves so far fall into, one per set bit of the leaf count, the peak for bit h
over 2^h leaves. A leaf's hash is added as a subtree of height 0 and merged with the peak of each set low
bit in turn, the peak as the left child, until it lands at the first clear bit (binary counter carry); the
root is the shortest peak, folded upward with each taller peak hashed as the left child of what is folded
so far. That is the same root as the tree above for every nonempty list of leaves and every hash
(`formal/Core/Merkle.lean`, `acc_root_eq_mth`), and no root for no leaves. Its state is fixed: fewer than
2^64 leaves leave at most 64 peaks (`accPeaks_length_le`), so 64 peaks of 32 bytes (2 KiB) and a 64-bit
count, with no heap and no recursion. The streaming forms are `root_statement.MerkleAccumulator`,
`prismpath_rs::merkle::Accumulator` and `ppt_merkle_acc` in `prismpath-ebpf/merkle.h`; each gives, after
every leaf, the root over every prefix in `prismpath/portable/conformance/merkle_stream.json`, which the
Python batch tree wrote.

**Outside witness.** A witness is a party with its own Ed25519 key, never an instance or authority key, that
cosigns a root statement (`prismpath-root-witness/1`, one canon/2 line per cosignature in
`<statements>.witness.jsonl` beside the statements file). It keeps the last root it cosigned per signer key, log and,
for a governed run, run name, and writes it to its state before it answers. It cosigns a new root only when the new
one has no fewer leaves than that root and an RFC 6962 consistency proof shows the old tree is a prefix of the new
one. The same number of leaves under another root or another statement is a fork and is refused. A governed run has
one `prismpath.core-run-root/2` statement that each seal replaces, so its cosignature carries the member `run`, the
run's directory name, which the signature covers and which a reader holds equal to the run it reads. A reader that
pins the witness key counts a cosignature of the run's statement as witnessed, and a cosignature of an earlier root
as consistent only when that root is the Merkle root of the first that many receipts of the run. Any other, and any
cosignature naming another run, is a finding, and a finding is `invalid`. With no counted cosignature of the
current statement the run is `unwitnessed`, and a reader that pins a witness, or a home that names one, refuses an
unwitnessed run, including one whose cosignature file is missing, with the cause the seal recorded when there is one.
`unwitnessed` passes only where no witness is pinned. The readers that apply these rules are `prismpath agent verify`,
`prismpath gateway verify`, `prismpath agent doctor`, the Gemara export (`dist export --format gemara`), `prismpath
evidence verify` with `--pin-witness`, the Mission Control auditing view with a pinned witness key file, and the
in-toto export given a `witness_pin`. All of them read the run through `witness_reader`, so a run the pinned witness
rejects is refused with the same cause in each, and a reader that pins no witness is not asked anything. The doctor
judges a sealed run as `agent verify` does with the witness the home pins and reports how many runs it counted as
witnessed. It seals an open run only on a throwaway copy and never asks the witness about that copy, so an open run's
witness is read at its next real seal. A witness also answers `GET /witness/v1/head?signer=&format=&log=&run=`
with `{"format": "prismpath-witness-head/1", "cosignature"}`, the last cosignature it gave for that head or null, and a
reader that asks (`verify --ask-witness`) checks it under the pinned key and refuses a record shorter than its root or
whose first that many receipts do not have its root. Over HTTP a witness answers `POST /witness/v1/cosign` with a JSON request
`{"format": "prismpath-witness-request/1", "statement", "proof", "run"}` and a JSON answer
`{"format": "prismpath-witness-answer/1"}` holding `cosignature`, or `refused` and `cause`. A seal that cannot get a
cosignature is still a seal, and the run carries the cause. The record alone shows a cut or a fork
made after the witness saw a root, except a return of the whole run directory to an earlier seal the witness also
cosigned, which is a complete witnessed record of its own and needs no key. Asking the witness (`verify
--ask-witness`) shows that too. It does not show a decision left out before the first root it saw, or anything a witness that
colludes with the key holder signs. A request it refuses leaves no record at the witness, which saves only what it
cosigned, and the one trace is the unsigned `witness.attempt.json` in the asking run, which the next seal overwrites.
A whole run that is deleted is not shown, since the witness answers for one run name at a time and lists none. A
witness key is the reader's own copy, held apart from the run, and a key taken from the run's home or directory proves
nothing. A cosignature's `time_us` is the witness's own claim until the statement hash it
names is anchored (`prismpath ledger anchor --cosignatures`, or an RFC 3161 request with `prismpath ledger rfc3161
--cosignatures`).

A float is refused in content an implementation hashes but did not write (a connector's data, a decision
outcome, a composer item, a proof, an operator's control data): the caller supplies an integer of a stated
unit or a decimal string, and the implementation writes no spelling of a float of its own. JSON that is not
hashed and not signed (a durable run checkpoint, the connector's JSONL sink lines, the flow authority's
version floor file) stays plain JSON and is never an input to a hash or a signature.


## 9. Rules sources

A rules source is the readable form of a `prismpath.core/1` policy image (docs/design/spec-verified-core.md
section 2). It is a dialect of the flow format of §1 with one decision node, and only
`prismpath/kernel/policy_source.py` (`prismpath policy compile`) reads it. A rules source file is named
`<name>.rules.md`, and its image `<name>.core.json`.

```markdown
---
name: my_rules
field.tool: category
field.path_scope: category
field.kill_by_pattern: bool
---
## core_decision
Rules are read from the top. The first one that holds decides.
-> refuse agent:kill-by-pattern: when kill_by_pattern
-> allow: when tool == "read_file" and path_scope == "workspace"
```

Normatively, as follows.

- **Front matter** is required. The file starts with a line `---` and the block ends at the next line
  `---`. Each non blank line is `key: value`. The keys are `name`, `start`, `description` and
  `field.<name>`, and no other key is accepted. A key written twice is an error. `field.<name>` is a field
  definition as §4.5 writes it. A `category` definition may also list its values as one word after the kind,
  joined by `|` (`category none|protected|unknown`, each value of `[A-Za-z0-9_.:-]`, none twice). A rule that
  compares the field with a string the list does not hold is an error. The list is a check of the compiler
  only. The image carries the definition without it, so a source with a list and the same source without
  it compile to the same bytes. `name`, `description` and `start` are for the reader and are not part of
  the image.
- **Sections** are lines matching `^\s*##\s+(.+?)\s*$`, normalized as §1 normalizes a node name. The start
  section is `start` when given, else the first section. It is `core_decision` in every shipped source. A
  section name may appear once.
- **A rule** is a line matching `^\s*-?\s*->(.*)$` under the start section. A rule anywhere else is an
  error. The text after the arrow takes one of two forms.
  - `refuse <cause>: <condition>` or `escalate <cause>: <condition>`, matching
    `^\s*(refuse|escalate)\s+(\S+?):(?:\s+(.*?))?\s*$`. The cause is a registered name of
    `prismpath/kernel/causes.py`, and the image's target is `refuse_<code>` or `escalate_<code>`. A name
    that is not registered is an error. A cause outside the routing class compiles with a warning, since a
    policy decides calls and the other classes are the refusals of checks outside it.
    `prismpath policy causes` lists the routing causes.
  - `<target>: <condition>`, matching `^\s*([A-Za-z0-9_\-]+)\s*:\s*(.*?)\s*$`. The target `allow` allows.
    A target written as a code (`refuse_105`) or a bare `refuse` or `escalate` is an error. Any other
    target is a route, which compiles with a warning because the agent and the gateway refuse an image that
    names one.
- **A condition** is `always`, `never`, or `when` followed by one expression of the Level M fragment (§4.3)
  over the declared fields. That is a field alone, a comparison of a field with a constant, `in` or `not in` a list
  of constants, joined by `and`, `or`, `not` and parentheses. Constants are numbers, strings, `True`,
  `False` and `None`. A chained comparison is the conjunction of its pairs.
- **Order** is significant. The image's rules are the source's rules in order, and the first rule whose
  condition holds decides. A reading no rule holds for is refused (`route:no-matching-edge`).
- **Notes.** Every other line is a note for the reader and is not part of the image. A note that looks
  like a rule (an arrow spelled `>`, `=>`, `- >` or `→` before allow, refuse or escalate, or a target and
  condition with no arrow) compiles with a warning. An annotation (`@name(...)`) is an error.
- **Line ends.** A file with `\r\n` line ends reads as one with `\n`.

**The image.** Compiling writes the canonical canon/2 bytes of
`{"format": "prismpath.core/1", "fields": {...}, "rules": [{"target": ..., "when": ...}, ...]}` and
checks them with the port of the Lean oracle's `loadPolicy` (`core_policy`). A source the oracle refuses
does not compile, and the error names the line of the rule or the field definition it is about. Two
compiles of one source give the same bytes. Whitespace, notes and the order of the field definitions do
not change the image. The order of the rules and of the constants in a list do. `prismpath policy render`
writes the source of an image, and compiling it gives the same bytes again. Rendering keeps no name,
description or note, so the `.rules.md` file is the source of record and `prismpath policy check SOURCE
IMAGE` checks that an image is still what its source compiles to.

**The flow tools.** A rules source is not a flow. Its rule targets have a space the edge grammar of §1
does not allow, so a flow parser would read every refusal as prose. The reference parser refuses a file
named `*.rules.md` and any document with a line matching `^\s*-?\s*->\s*(refuse|escalate)\s+\S+?:(\s|$)`,
naming `prismpath policy compile`. The canonical rendering of an image (`core_render.render`, targets
written `refuse_<code>`) is a flow and parses as one.

**Targets.** `prismpath policy compile --target agent` also runs the governed agent's checks on the image
(`prismpath/agent/target.py`): every value a rule names is inside its field's reading domain, every
declared field is one the agent's classifier reads with the kind it gives it, the required fields are
declared, every change to a control file and every connection but the model's API is refused, and a
sandbox profile can be built. The control files are `.claude/`, `.mcp.json`, `CLAUDE.md`, `CLAUDE.local.md` and
`AGENTS.md` at any depth, the installed hook program, the directories and interpreter file the hook's own code loads
from (the `prismpath` package directory it imports from, `sys.prefix`, every site-packages directory of the interpreter
running the hook, and the interpreter file, wherever they live), the zone index paths, every path inside the PrismPath
home the hook runs from (wherever that home lies), the git control paths that change
which repository, common directory, configuration, object store, hooks, remotes or ancestry git uses (`.git` as a
file, `.gitmodules`, and <!-- control-git-paths:begin (generated by tools/gen_control_lists.py; do not edit by hand) -->`config`, `config.worktree`, `commondir`, `gitdir`, `objects/info/alternates`, `objects/info/http-alternates`, `shallow`, `hooks/`, `info/`, `branches/`, `remotes/` and `refs/replace/`<!-- control-git-paths:end --> under `.git/`,
`.git/worktrees/*/` and `.git/modules/*/`), and workspace tool configuration files at any depth that make local tools
run a program or change where they fetch code from (<!-- control-tool-files:begin (generated by tools/gen_control_lists.py; do not edit by hand) -->`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.pnpmfile.cjs`, `.envrc`, `.pre-commit-config.yaml`, `pip.conf`, `pip.ini`, `.pypirc`, `pyvenv.cfg`, `uv.toml`, `rust-toolchain`, `rust-toolchain.toml`, `.gdbinit`, `.gdbearlyinit`, `.vimrc`, `.exrc`, `.gvimrc`, `sitecustomize.py`, `usercustomize.py`, `.cargo/config`, `.cargo/config.toml`, `.vscode/settings.json`, `.vscode/tasks.json`, `.vscode/launch.json`, `.vscode/extensions.json` and `.idea/workspace.xml`<!-- control-tool-files:end -->), while ordinary git data (`objects/`, `refs/`, `index`,
`HEAD`, `logs/`) and project source and build files (`Makefile`, `package.json`, `pyproject.toml`, `setup.py`), pipeline definition
files (a CI workflow such as `.github/workflows/ci.yml`) and test configuration that runs code (`conftest.py`) stay
ordinary writable workspace files. Project code, build files and pipeline definitions are the work the agent is there
to do. They take effect when the owner runs or pushes them, and the push is governed. A pipeline definition runs with
the repository's secrets once it is pushed. The per call sandbox holds the tool configuration files that already exist read
only alongside the other control files, and creates no placeholder for one that does not exist, since dozens of
empty files in the owner's tree would change what the owner's tools do. The classifier reads a `mv`, `cp`, `ln` or `git
mv` that names a directory holding a listed control file (`.git`, `.cargo`, `.vscode`, `.idea` or `.claude`, derived from
the lists above) as a change to a control path, so every starter refuses a move of a prepared directory onto one of
those names. A shell command the hook allowed can still create a new tool configuration file inside the sandbox by
another route, such as a build script or an interpreter, which is a stated limit, and the call's observation records
that it appeared. Dependency trees under the workspace (<!-- control-dependency-trees:begin (generated by tools/gen_control_lists.py; do not edit by hand) -->`node_modules/`, `.venv/`, `venv/`, `site-packages/` and `target/`<!-- control-dependency-trees:end -->) are control files for a direct Write or Edit of a file inside them so an agent cannot hand edit an
installed package or a script in `node_modules/.bin`, while a shell command such as a package manager installing into
them through the per call sandbox stays allowed. Installing packages is shell work the policy decides. Editing an installed package by hand is refused. Every path inside a git directory (`.git/`, including
linked worktree and submodule git directories under `.git/worktrees/*/` and `.git/modules/*/`) is a control path for
direct file tool writes and edits, so file tools cannot write inside a git directory. A shell command the hook allowed
can still write ordinary refs through git inside the per call sandbox, so the owner's next push carries what such a
command committed. Commits are local work. A push is the boundary, and every starter asks or refuses there. A read only bind holds a file's content but not its name, so control directories are held as mount points, which
cannot be renamed. Bubblewrap binds every directory between the workspace root and a control path, and every git
directory, onto itself before the read only binds, in the per call sandbox and in the launcher's outer sandbox, so a
command cannot rename, move or remove `.git`, `.claude`, a directory that holds a CLAUDE.md, the directory of hook code,
the zone index or a dependency tree root that holds a control file and plant a new one in its place, while what is
inside them stays as writable as before. Landlock refuses the same rename because a directory with a control path
below it takes no new entries and loses none. A directory that does not exist yet is not held, and the sandbox never
creates a missing `.git`. The classifier reads `git init` as a change to a control path wherever it points, and its
`--template` and `--separate-git-dir` options as unsafe, so every starter refuses it. A program other than git, such as a
build tool or an interpreter, can still make a git directory with its own configuration under bubblewrap, at the root of
a workspace with no `.git` or in any subdirectory, and under Landlock in an existing subdirectory, and the owner's next
git command there reads it. That is a stated limit (Landlock refuses one at the root because the workspace root takes
no new entries). A control path that is a symbolic link is held at its target when the
target lies below the workspace, under both backends, and one whose target lies outside is left to the sandbox's own
view of that place, as an outside zone index is. The link itself is not held, so a command can replace it with a real
directory. A `.git`, `.venv` or `venv` that is a link is not followed. A hard link to a control file is found by walking the control trees, which examines at most 20,000 entries over all of them and never enters a control name that is a link out of the workspace, and a walk that passes the limit reads every hard linked file as a control file. The per call runner lists the control names
(those `walk_names` finds in its first 20,000 entries, and `.git` at the root) before and after each command, and when
one appeared or changed kind, a link replaced by a directory among them, it writes a line on standard error that the
observation bound to the receipt records as `appeared`. Under bubblewrap that is detection and not prevention. The new
path stays, and the next shell command holds it.
Every path inside the PrismPath home (including `authority.key`, `instance.key` and any private key
file the home holds, and hard links to them) is also treated as outside the workspace, so reads of key material and
writes into the home are refused even if the home lies inside the workspace. The PrismPath home and the hook's own
code must stay outside the workspace: `prismpath agent init` refuses to create a home or install a hook pointing at
code inside a workspace, `prismpath agent run` refuses to launch before looking for its tools when the home or any
hook code path lies inside the workspace or the workspace lies inside one of them and never binds the home read write,
and `prismpath agent doctor` reports an overlap as a failure naming both paths. docs/guides/writing-agent-rules.md lists
the fields and their values.
`--target gateway` runs the gateway's checks (`prismpath/gateway/target.py`): the declared fields are the seven fields
of the HTTP reading, with `workload` and `agent` when the policy reads them, each of the kind the reading gives it, every value a rule
names is one of the reading's classes, and a category that lists values lists the reading's own. `--target cfs` runs the
cFS app's checks (`integrations/cfs/target.py`): every declared field is a field of the app's reading layout with its
kind and bounds, every layout field is declared, no rule acts as a route, and a table can be built within its bounds.
Each kind registers its checks with the target registry, and the kernel imports none of them. The cFS kind is loaded
from a source tree only when `--target cfs` is asked for.

<!-- reading-fields:begin (generated by tools/gen_reading_fields.py; do not edit by hand) -->
The fields of the governed agent's reading, each as its producer declares it (prismpath/reading/fields.py and the information points through prismpath/information/catalog.py).

| field | kind | values | producer | restrictive value | when absent | since classifier version | meaning |
|---|---|---|---|---|---|---|---|
| `classifier_version` | int | `3` | the classifier, from the call's text | none, every reading holds it | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | the classifier's version, which a starter bounds with min and max to the version it was made for |
| `tool` | category | `list_dir`, `read_file`, `write_file`, `delete_path`, `run_command`, `git`, `connect`, `unknown` | the classifier, from the call's text | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | the tool the call uses |
| `path_scope` | category | `none`, `workspace`, `outside`, `unknown` | the classifier, from the workspace on the disk | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | the worst path the call names, which is none, inside the workspace, outside it, or not read |
| `path_in_toolchain` | bool | `false`, `true` | the classifier, from the workspace on the disk | `true` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | a named path resolves into a toolchain directory (/usr, /opt, /etc and the language toolchains under the home directory) |
| `path_control` | bool | `false`, `true` | the classifier, from the workspace on the disk | `true` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | a named path is one of the agent's own controls (.claude/, .mcp.json, .git as a file, .gitmodules, git control paths under .git/, .git/worktrees/*/ and .git/modules/*/ such as config, config.worktree, commondir, gitdir, objects/info/alternates, objects/info/http-alternates, shallow, hooks/, info/, branches/, remotes/ and refs/replace/, workspace tool configuration files at any depth such as .npmrc, .yarnrc, .yarnrc.yml, .pnpmfile.cjs, .envrc, .pre-commit-config.yaml, pip.conf, pip.ini, .pypirc, pyvenv.cfg, uv.toml, rust-toolchain, rust-toolchain.toml, .gdbinit, .gdbearlyinit, .vimrc, .exrc, .gvimrc, sitecustomize.py, usercustomize.py, .cargo/config, .cargo/config.toml, .vscode/settings.json, .vscode/tasks.json, .vscode/launch.json, .vscode/extensions.json and .idea/workspace.xml, direct Write or Edit targets inside workspace dependency trees node_modules/, .venv/, venv/, site-packages/ and target/, CLAUDE.md, CLAUDE.local.md, AGENTS.md, the program its hook runs, or a directory that holds one), or the call is a git init, or a move, copy or link onto a directory name that holds one |
| `path_glob` | bool | `false`, `true` | the classifier, from the call's text | `true` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | a named path is a pattern (* ? [ ] { }), not one exact path |
| `path_traversal` | bool | `false`, `true` | the classifier, from the call's text | `true` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | a named path has a .. component |
| `path_symlink` | bool | `false`, `true` | the classifier, from the workspace on the disk | `true` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | a named path passes through, or ends at, a symbolic link |
| `command_class` | category | `none`, `read_only`, `mutating`, `network`, `git`, `unknown` | the classifier, from the call's text | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | what a run_command does, which is read only, change files, reach the network, run git, or not read |
| `kill_by_pattern` | bool | `false`, `true` | the classifier, from the call's text | `true` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | the call signals processes chosen by a name or pattern, not by one process id |
| `git_op` | category | `none`, `local_read`, `local_write`, `mutating`, `push`, `network`, `unknown` | the classifier, from the call's text | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | the git operation, which is a local read, a local write, a change that cannot be undone, a push, a network operation, or not read |
| `remote_class` | category | `none`, `allowed`, `other` | the classifier, from the call's text | `other` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | a push's remote, allowed when it is in the classifier's `Config.allowed_remotes`. No command sets that list today, so every push reads other |
| `net_dest` | category | `none`, `model_api`, `allowed_host`, `other`, `unknown` | the classifier, from the call's text | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 2 | where a connect goes, which is the model's own API, a host the owner listed with `agent run --allow-host` (not part of the signed policy), another host, or one that is not read |
| `proc_class` | category | `none`, `single`, `tree`, `unknown` | the classifier, from the call's text | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 2 | what a run_command needs of the process table, one process or a tree. The limit is `agent run --max-processes` |
| `zone_reach` | category | `none`, `protected`, `unknown` | the zone information point, asked by the classifier | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 2 | a change that can alter through calls what code in one of the owner's zones does (`agent zones set`), or whose reach is not known |
| `zone_contract` | category | `none`, `breaks`, `unknown` | the zone information point, asked by the classifier | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 3 | a change that would break a contract statement the owner signed in the zone file and Context Cloud found to hold (`agent zones set --contract`), or whose effect on one is not known |
| `zone_hold` | category | `none`, `linked` | the hook, from the protected files the zone information point names (prismpath/agent/zone_hold.py) | `linked` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 3 | a shell command run while a file the owner's zone protects is a link the sandbox cannot hold read only by its path (`linked`) |
| `session_protected_changes` | category | `none`, `some` | the session's own receipts (prismpath/reading/session_state.py) | `some` | read as its restrictive value | 2 | this session already made a change whose zone_reach was not none |
| `session_shell_runs` | category | `none`, `few`, `many` | the session's own receipts (prismpath/reading/session_state.py) | `many` | read as its restrictive value | 2 | the shell commands this session already ran, none, few (below 20) or many |
| `edit_kind` | category | `comment`, `docstring`, `annotation`, `code` | the `parse` information point | `code` | read as its restrictive value | 3 | what an edit to a Python file is, a comment, a docstring, an annotation or code, read from the file's text before and after it |
| `behaviour_preserving` | bool | `false`, `true` | the `parse` information point | `false` | read as its restrictive value | 3 | the edit changes no behaviour of the file it edits, decided from the file's text alone |
| `tests_pass` | category | `true`, `false`, `not_run` | the `tests` information point | `false` | read as its restrictive value | 3 | whether the project's own test command passes on a scratch copy of the project with the edit applied, or not_run when the information point was not asked to run it |
| `touches_protected` | bool | `false`, `true` | the `cc_graph` information point | `true` | read as its restrictive value | 3 | a changed line of the edit lies inside a protected function, in the old file or the new |
| `adds_protected_reference` | bool | `false`, `true` | the `cc_graph` information point | `true` | read as its restrictive value | 3 | the edit adds a reference that resolves to a protected function, or to one on a call path with the protected set in either direction |
| `cc_certainty` | category | `none`, `likely`, `certain`, `unknown` | the `contextcloud` information point | `unknown` | read as its restrictive value | 3 | Context Cloud's own answer about the change before the policy's requirements are applied |
| `cc_engine_agreement` | int | `0` to `63` | the `contextcloud` information point | `0` | read as its restrictive value | 3 | how many engines other than Context Cloud agree with its answer |
| `cc_engine_disagreement` | int | `0` to `63` | the `contextcloud` information point | `63` | read as its restrictive value | 3 | how many engines disagree with Context Cloud's answer |
<!-- reading-fields:end -->

## 10. Policy manifests

A policy manifest is the one signed file that says what a release of a policy is. It is named
`<name>.policy.md`, there is one per stream, and `prismpath/kernel/policy_manifest.py` reads it. The rules
reach no image unless the manifest is signed. It is a flow of §1 that `prismpath authorize sign` signs like any
other, so the signature is a `prismpath-flow-manifest/1` beside it (`<name>.policy.md.manifest.json`).

```markdown
---
name: agent-default
policy.id: agent-default-1
policy.stream: agent-default
policy.seq: 1
policy.targets: agent
policy.rules: agent_default.rules.md
policy.rules_sha256: <sha256 of the rules source file>
policy.image: agent_default.core.json
policy.image_sha256: <sha256 of the image's canonical bytes>
policy.widens: yes
policy.valid_days: 90
---
## manifest
Notes for the reader.
-> refuse_135: always
```

Normatively, as follows.

- **Text.** The file is read as the flow authority hashes it: `\r\n` is a line end, and every other control
  character, a carriage return alone, a line or paragraph separator and a byte order mark included, is an error. So
  the text parsed is the text signed. `prismpath policy manifest check` also requires the sha256 of the text
  it parsed to be the `flow_sha256` of the verified signature.
- **Front matter** is required, between two lines that are exactly `---` (nothing before or after), one
  `key: value` per line, each starting in the first column. Every key starts with `policy.`. The keys `name`,
  `description` (printable text up to 200 characters) and `start` (a name) are also accepted, since they belong to the
  flow. `name` is required and is `policy.stream`: the signed flow takes its name from it, and the flow authority
  keeps its version floor per flow name, so the floor is one per stream. Tying it to `policy.id`, which names one
  release, would give every release a floor of its own, so an older signed manifest of the stream would never be
  refused. Any other key is an error that names its line.
  A `policy.` key or a `---` line below the closing fence is an error, since it would read as a note. A key written twice is an
  error. A refusal names the line of the key, and the whole file when a required key is missing. Every problem is
  reported, not only the first.
- **Values.** A word is `[A-Za-z0-9_.:@/-]`, a name `[A-Za-z0-9_.-]`, a stream `[a-z0-9._/-]{1,64}` and a target
  `[a-z][a-z0-9_-]*`. A sha256 is 64 lowercase hex digits. A number is a whole decimal number with no sign, no
  leading zero and the bounds below. A time is Unix seconds or `YYYY-MM-DDTHH:MM:SSZ`, read as Unix seconds. A path
  is relative to the manifest's directory, with no `..`, `.` or empty part, no drive and no backslash. A list is its
  items joined by `|`, with no item twice, and an empty value is an empty list. `yes` and `no` are booleans.
- **Keys.** Required: `policy.id` (name), `policy.stream` (stream), `policy.seq` (1 to 2^53-1), `policy.targets`
  (list of target, at least one, kept sorted), `policy.rules` and `policy.image` (paths), `policy.rules_sha256` and
  `policy.image_sha256` (sha256), `policy.widens` (yes or no), and exactly one of `policy.expires` (time) and
  `policy.valid_days` (1 to 3650, counted from `policy.not_before` when it is written, else from the `created` time of
  the manifest's signature, as the delegate envelope counts its grant, and never from the time of sealing). Optional:
  `policy.not_before` (time), `policy.replaces` (sha256 of the policy it replaces; `policy.widens: no` needs it, since
  a release that replaces nothing widens), and every other key of the next three items.
- **Side inputs.** A file is a path and its hash, written together or not at all: `policy.egress_hosts`,
  `policy.zones`, `policy.routes`, `policy.identity_bundle`, `policy.identity_map`, `policy.net_dests` and
  `policy.cc_index`, each with `<key>_sha256`. The values are `policy.allowed_remotes` (list of word),
  `policy.max_processes`, `policy.timeout_s`, `policy.shell_many` (each 1 and up), `policy.toolchain_dirs` and
  `policy.ro_mounts` (lists of host path: absolute, `~/` under the home, or `workspace:` under the workspace, no `..`),
  `policy.grant_classes` (list of `[a-z][a-z0-9_]{0,31}`) and `policy.local_model` (word). A key
  that is absent has no value here. The grammar applies no default, a default belongs to the target that reads the
  key. The grammar reads every value key, and the sealing tool refuses each one no target carries yet (below). An agent
  home that records a manifest (below) holds `policy.max_processes` and `policy.local_model` as the process limit and
  the local model route of `prismpath agent run`, and refuses the other values. The per call sandbox holds the
  process limit as the most tasks the command may have at once, its own first process included, in the first of three
  ways that works. Where the user owns a cgroup v2 subtree (under systemd, below `user@UID.service`, which the user's
  manager delegates to the user) with the pids controller, the command runs in a new cgroup there with `pids.max` set to
  the limit, and the cap is exact whatever else the user starts or ends. Where that subtree cannot be written but the
  user's systemd manager can be reached, the command is started by `systemd-run --user --scope -p TasksMax=N`, which is
  the same cap through the manager. Where neither is there, the limit is the kernel's per user `RLIMIT_NPROC`, set to
  the user's process count at the start of the command plus `policy.max_processes`, a soft cap, since when other
  processes of the same user end during the command it can start that many more. Bubblewrap's own two tasks are not
  counted against the limit. The sandbox never writes a cgroup the user does not own, never turns a controller on in
  another cgroup and never changes a unit. The observation of a command names the method that held the limit
  (`limit_method`, one of `cgroup`, `systemd-scope` or `rlimit`), and the Python and Rust runners choose and name it the
  same way.
- **Context Cloud.** `policy.cc_protected` (list of names as `agent.zones` holds them: 1 to 512 characters of `[A-Za-z0-9_.:@-]`, no `/`, at most 10,000), `policy.cc_index` with `policy.cc_index_sha256`,
  `policy.cc_freshness_s` (1 and up, the oldest index a reading may use), `policy.cc_required_certainty` (`certain`
  or `likely`) and `policy.cc_engine_agreement` (1 to 64, the engines that must agree, Context Cloud's own answer counting as one). The grammar reads them. What
  a target does with them is its own. The protected set in force is the union of `policy.cc_protected` and the
  `protected` list of the `policy.zones` file: neither wins and neither removes a name from the other. `policy.cc_index`
  pins the sha256 of an index statement (the index's path under the project, the program and package that read it, and
  the schema), not of the SQLite file, which is rebuilt as the code changes and is checked by the per file hashes it
  holds and by `policy.cc_freshness_s`.
- **Information points.** `policy.points` (list of word) names the information points the rules are built with. A rules
  source that declares a field only an information point supplies (`tests_pass`, `edit_kind`, `behaviour_preserving`,
  `touches_protected`, `adds_protected_reference`, `cc_certainty`, `cc_engine_agreement`, `cc_engine_disagreement`) is a `points` finding unless the information point that supplies it is named,
  and `prismpath policy compile --target agent` refuses it on the line of the field, since a manifest is the one place an
  information point is named. A policy
  that allows a reading with `tests_pass` at `not_run` that it refuses at `false` is refused too. `tests_pass` true is never enough
  alone, and the five facts were proven together with `reaches_protected` and `unknown_reason`, so a policy that reads them should also
  require `zone_reach == "none"`. For `tests_pass` to read `true`, the edit may not touch a test file or test configuration, and the
  runner puts a secret failing canary test in the scratch copy. The run must exit 1 with only the canary failed, pass the exact test
  ids collected on the unedited copy, and match a junit xml file in the scratch directory against the summary line and exit code. The
  code under test runs in the same process, so these checks raise the cost of a forgery and do not remove it. An edit that special
  cases a test's exact inputs is not caught either. `policy.points` names exactly the information points whose fields the rules declare: the agent
  kind builds every policy with the information points its image's evidence fields name, so the `policy.core` itself carries them,
  and the sealing tool and an agent home refuse a manifest whose `policy.points` names more or fewer. A policy built so
  from its image alone is held to the same check of its rules over evidence fields (below) as the compile holds it.
- **Context Cloud certainty.** The `contextcloud` information point supplies three fields besides `zone_reach`. `cc_certainty` is
  `none`, `likely`, `certain` or `unknown`: Context Cloud's strongest answer over what the edit changes, in both
  directions (`certain` for a file that defines protected code). That is read from the edit itself and is about calls.
  A value protected code is handed or reads is data flow, outside the reading.

  - The functions the changed lines fall in are asked whether they reach the protected set and whether the protected
    set reaches them.
  - The edit reader is an allowlist (`RULES` in prismpath/information/editreach.py). Every node and name of the code
    it reads must be of a kind it has a stated rule for, and any other kind reads `unknown` (`unsupported_construct`).
  - Every function a name, attribute or call in the code read may name, and every function of the last name of an
    attribute it stores, is asked both ways. A function the edit adds is asked whether the protected reach could run a
    function of its name (`reaches --reverse --added`).
  - Nothing added is discounted because the old text held its like. Lines are counted as the parser counts them, and
    each added line is read with the whole statement around it (a def's or class's header from its first decorator).
    A binding the edit adds or removes inside a function, or a changed header, makes the whole function count. A def
    or class at module or class level removed, renamed, or added under a name bound another way counts as a change
    outside every function, as does a changed decorator, default or annotation of one.
  - Names are resolved through the scopes as Python resolves them. A name an import or def binds stands for one
    function only when its module binds it once by a def or class and nothing may rebind it. Otherwise it is a value.
  - Code may run some functions without naming them (`IMPLICIT_RUN` in editreach.py). These are every special method,
    every method named `keys`, `items`, `get`, `mro`, `send`, `throw`, `close`, `write` or `flush`, every generator and
    coroutine, every function a class binds under a special name, every decorated function and its decorator, and
    every method of a class with a base outside the project that is not a builtin type. Context Cloud also holds every
    function read as a value anywhere in the project, every one a lambda names, every one imported in a class body
    or under another name, and every def, class or module whose own code holds a lambda or a generator expression,
    since Python can bind a value to a special name the index never sees, and it reads
    reflection or code run from a string anywhere in the project as `unknown` (`dynamic_code`) by an allowlist: a
    file is free of it only when every builtin, special, frame and outside name it reads, every name an import of
    any module spells, every `match` keyword and every text it holds is on a closed list, every outside chain names
    only what the listed module itself gives (never a module it imports or a mutable value it holds), and it stores
    into no outside state. A startup file (`.pth`, `sitecustomize.py`, `usercustomize.py`) anywhere in the project, or
    a project module that shadows a standard library module, reads `unknown` (`unsupported_construct`). It reads a name a text spells, a `match` class pattern's keyword
    and a private method's mangled name as values. Every node kind of the running Python has a stated rule of the walk,
    and a file that holds one with none reads `unknown` (`unsupported_construct`). It walks the top level code an
    import of project code runs, anywhere in a reach, and the body a class statement runs, and a call that looks its
    function up by name on an object or a module (an attribute, or a name another module binds) may run every function of
    that last name, since the object may be of another class than the code names or the module replaced. A construct, a call of outside
    or project code, a call of an attribute and a store ask them all forward. Context Cloud holds them all in both
    directions, so a forward `no` also means none of them reaches the protected set. Every unresolved call of the protected
    reach that Context Cloud cannot tie to outside code makes the reverse answer `unknown` (`unnamed_call`), whatever
    its name, since Python can bind any name to a function in ways the index cannot see (a computed `setattr`, an
    import or an assignment expression in a class body, `locals()`, `globals()`, `exec`).
  - Outside code may run any method of a value it is handed or that global state holds, or look a function up by a
    name in a text. A call of outside code, given an argument or not, reads `unknown` (`outside_call`) unless the code is
    a listed builtin, a method of a builtin type other than one that looks an attribute up by a name, or of a listed
    module (`editreach.pure`). The list is held by probes that run every name of it on the running Python against
    objects whose plain methods record a call, in every position and as the standard streams (state other outside
    code holds is closed by the reflection rule, which allows no chain to a mutable value of an outside module), so `input`, `json.load`, `pathlib`, `collections.ChainMap` and the like
    are not on it, and `json` given `cls` is not pure.
  - These read `unknown`. A forward `no` with an unresolved call in its reach (`unknown_calls_in_reach`). A change
    outside every function. A changed function code runs without naming it. An added reference to a decorated
    function. A call through a value, by a computed name, or of an attribute no function names or a value may be held
    under. A store into a module's or class's attribute or into the program's own tables. A construct or call when an
    implicitly run function reaches the protected set. A class variable that may hold a descriptor. A function handed
    on when the protected reach calls through values, and a module or held value handed on. An import in a function
    of project code. A name of a project module the index does not hold. A text that spells a dotted name of the index.
    A `no` whose digest of every indexed file (`index_digest`) is not the index's own, or while any indexed file
    changed on the disk, or beside a Python file of the project's packages the index does not hold. A write whose text the point is not handed, a write that names no path, and a local git write or mutation (`git_op` `local_write` or `mutating`) when a zone information point is set, which reads `zone_reach` `unknown` with reason `git_writes_unnamed_paths` without computing changed paths so the starters ask (leaving behaviour unchanged with no zone declared and for read-only git, `local_read`).
  - The index carries a schema version that Context Cloud stamps with SQLite's `PRAGMA user_version`, and the zone
    information point reads it before it reads anything else from the index. A version this PrismPath does not know
    (`KNOWN_SCHEMA_VERSIONS` in `prismpath/information/indexstatement.py`, one place) reads `unknown` for every field
    the point reports, never `none`, with reason `unknown_index_schema`. An index with no stamp reads as the current
    known version only when every table the point reads is declared in that module and present with the columns read,
    and otherwise reads `unknown` the same way. A test fails when the point reads a table the declaration does not
    list. The version is read again for each path, since Context Cloud rebuilds its index.
  - When every question those rules put is answered `no` while every file the answers rest on is the version the index
    holds, that is Context Cloud's general reading of `no`. Data flow, outside code that keeps a value and calls it
    later, outside code that imports project code on its own, a function held under a field named like a method of a
    builtin type, a pure listed module the project patches, and git and the other writers that do not hand the information point
    the new text are outside it.
  - PrismPath does not allow an edit on Context Cloud's general reading. Each round of review found edits that it
    answers `no` and that do reach protected code, so its `no` is kept as evidence (`cc_certainty` reads `none`, and
    the information point's stats say `context_cloud_said`) and `zone_reach` reads `unknown` with the reason
    `general_none_not_trusted`. `zone_reach` reads `none` in one way, named in one place (`_file` in
    prismpath/information/contextcloud.py). The edit leaves the source text identical: the old and new bytes, decoded
    as Python decodes source (`tokenize.detect_encoding`, the coding cookie and the BOM), are the same text character
    for character (`identical_source`). Any other difference, a blank line, spacing or a comment included, goes to the
    general reading, since a program can read its own line numbers (a frame, a traceback, `co_firstlineno`) and its
    own text (`open(__file__)`, `inspect`, a parse with type comments). A text whose cookie names any codec but UTF-8,
    that does not decode, or whose encoding line the edit changes reads `unknown` (`source_identity_unreadable`). It
    asks Context Cloud nothing. A second way, an edit confined to the test roots of a held test_roots statement
    (`_held_test_roots`), is parked and gives nothing. The journal line of a `none` records how many questions were asked (`zone_questions`).
  - Each `unknown` carries its reasons from a closed list (`UNKNOWN_REASONS`), with the function and direction asked,
    in the information point's stats and on the receipt's journal line (`zone_unknown`).
  - The zone file may hold a contract beside the protected names, signed with them (`agent zones set --contract`,
    information/contracts.py). Context Cloud checks each statement on the index (`contextcloud contracts --json`), and
    the information point hands a question only a statement that holds, is bound (the digest of every indexed file's path and
    sha256 on the disk equals the one Context Cloud checked) and that the change does not break. A broken, unchecked
    or unbound statement is not used, so the question is the one without it, and no statement's failure makes the
    reading `none`. test_roots holds only when no production file can read a file under the roots as data (the
    reflection allowlist holds and no production file names an outside name that reaches the file system by a path),
    else it is unchecked. Under a held `test_roots`, Context Cloud's walks drop every test file, which changes only the
    evidence. An edit is allowed only on a reading that names what it reaches, so no contract statement allows one (the design decision of 2026-12-06): a review of the held
    test roots allow found 34 edits under held test roots that changed what protected code returns, because the check
    rests on what it cannot show (that the index is the program, that a module has one name, that its allowlist reads
    no file, and how the program is started), so an edit confined to the test roots reads as any other edit does.
    `no_rebinding` is checked and kept and narrows nothing at widening rules version 8.
  - `zone_contract` reads `breaks` for a change that would break a held statement (an import of a test module or a
    test runner, a text that names one, or a name by which the file may read a file, for `test_roots`; reflection, `setattr`, a `global` statement, a second
    binding of a def, class or import, an import in a class body, an assignment expression, or a store into a module
    or class, for `no_rebinding`), `unknown` for one the information point cannot read for it or when the statements' state cannot
    be had, else `none`, and `none` whenever the zone file holds no contract. The starters ask about `breaks` and
    `unknown` with cause 174 (`agent:zone-contract-asked`), and the journal line names each statement's state, use and
    witness (`zone_contracts`).
  - The files that define protected code are held read only for every shell command the hook rewrites
    (prismpath/agent/zone_hold.py). What is held is two sets. The first is the files the index says define protected
    code, by the test `_file` makes before any lookup: a file whose module, or a function or method it defines, is
    covered by a protected name (`protected_files`, read once per version of the index and zone file). The second covers
    the lag between a change and the next `contextcloud index`: every Python file of the project that the index does not
    hold, or whose status changed (its ctime, which a program cannot set back) at or after the index was last written,
    and that could define a protected name, which is when a part of its path is a part of a protected name or its text
    holds the last part of one as a word (`lagging_files`, `could_define`, read on every call; a file over 4 MiB or one
    that cannot be read counts as defining). So a file that comes to define a protected name is held from the first
    shell command after the change, before any rebuild. The lag test holds too much rather than too little: until the
    index is built again, every changed or new Python file in a protected package, or one that names the last part of a
    protected name, is held for shell commands too, and a shell command that writes such a file fails until then.
    Directories whose names begin with a dot and the dependency trees (`__pycache__`, `node_modules`, `venv`,
    `site-packages`, `target`) are not walked, and each call walks the project once. The hook hands both sets to the per
    call runner (`--zone-hold`), which holds each file as it holds a control path. Under bubblewrap the file is bound
    read only and every directory between the workspace and it is bound onto itself, so a program started through the
    shell tool (a build script, a test runner, git, sed, a package manager) cannot write, rename, remove or replace it,
    nor rename a directory above it aside to put a new file in its place, whatever the command is and however the hook
    read it. A directory whose every entry is a held file is held as one directory. Under Landlock the file is left out
    of the write rules, and the directory that holds it takes no new entries, so a build cannot write `__pycache__` or a
    new file beside a protected module. A held file that is a symbolic link, goes through a linked directory or has
    another hard link cannot be held by its path. The hook then gives the reading's `zone_hold` the value `linked` (else
    `none`) before the policy decides, every starter asks about it with cause 175 (`agent:zone-link-asked`), and the
    hook's question names the file. The receipt records that question with that cause, and a replay decides it again
    from the same reading. Approved, the command runs with the other files held. A policy that does not read `zone_hold`
    cannot ask about it, so the hook refuses such a command with cause 129 before any receipt. A command that fails
    because a hold refused a write gets a line on standard error naming the held file, which the observation bound to
    its receipt records (`zone-held`). The journal line records the hold (`zone_hold`): how many files the index says
    define protected code, how many more were held for the lag, how many paths were held and which held files are links,
    or that the set was not known and why. When the point cannot name the set (a zone file that cannot be used, an index
    that cannot be trusted or read) nothing new is held, `zone_reach` reads `unknown` as before and the journal line
    says why. A set too large to name on the command line (64 KiB of paths) is refused with cause 129 and not run. A
    home that follows a stream holds the same files for a shell command its action floor answers, and records the hold
    on the floor run's journal line; the floor reads no `zone_hold`, so a shell command run while a held file is a link
    is not put to the floor and the release decides it as above. Claude Code's Write and Edit tools write from outside
    the per call sandbox, so an edit the person approves still lands. The hold covers programs started through the shell
    tool and nothing else, and these stay open. A process started without a tool call (an MCP server, a hook child, a
    language server, any child of a launched program that is not Claude Code) writes the file freely. The hold covers
    the files that define protected code. A change to anything that code calls or reads (a helper, a configuration, a
    dependency) is decided by the policy through `zone_reach`. A new
    module or package directory that shadows a protected module can be made beside it under bubblewrap. The runner
    looks before and after each command for the package directory and the compiled extension modules that would shadow
    a held module, and writes a line that the observation records as `appeared` when one is made, so the change is
    seen though it is not stopped. A shell command
    the person approves that names a held file now fails, so such an edit goes through Write or Edit. A `git checkout`,
    `git stash pop` or `git rebase` that touches a held file stops partway and can leave the working tree mixed.

  It reads `unknown` on every error, a missing or stale index, an untrusted program
  or index, a bad requirement, and when the answer is incomplete, as when a function timed out or errored and no function was
  `certain`, which includes a `likely` beside a function that did not answer (that function could have been `certain`).
  `zone_reach` still reads such a `likely` as `likely` does, so the default is unchanged, and only a complete answer is
  cached. `cc_engine_agreement` is `int min=0 max=63`, the number of engines other than Context Cloud that agree with
  the answer (`engines_agree` from `contextcloud reaches --json`), taking the minimum over the answers the change asks for and
  reading 0 when an older Context Cloud omits the keys or on any error. `cc_engine_disagreement` is `int min=0 max=63`,
  the number of engines other than Context Cloud that disagree with the answer (`engines_disagree`), taking the maximum
  over the answers the change asks for, reading 0 when omitted and 63 as its restrictive value on any error so a failed information point never
  reads as fewer disagreements than it might have. A disagreement at a call site in the reach of a `no` is one more
  possible edge. Context Cloud adds the other engine's target there at `unknown` (each target inside the project
  that Context Cloud does not name, when the engine names several), walks on from
  it with every rule of the walk, and checks the call sites of the new reach in turn until nothing is added. A `no` that still holds on that
  widened graph is reported with its disagreements absorbed (`disagreements_absorbed`), and its disagreement no longer
  makes the answer `unknown` on its own. A target that is a method makes the answer `unknown`, since what runs may be an
  override below the class the engine names, or a function of any name bound to the method's name in a way that
  leaves no trace in the index (a computed `setattr`, an import or an assignment expression in a class body, a store
  through `locals()`, a call of `type` with a dict). The information point takes a `no` as Context Cloud's answer at all, absorbed
  or not, only with `widening_rules` of at least 8, the version of Context Cloud's rules that walks every target of an engine that names
  several, reads a method target `unknown`, reads every unresolved call of the protected reach as one that may run
  any function, holds every function read as a value anywhere as implicitly run, reads reflection or code run
  from a string anywhere in the project as `unknown` (`dynamic_code`), walks the top level code an import runs and
  every function of the last name a call looks up, counts every call of outside code that is not pure, reads node
  kinds, reflection and the pure list by allowlists, rests every `no` on every indexed file, and closes the cases of
  the review of version 7. A `no` below it reads `unknown`, and
  one cached from older rules is asked again. When the widened reach meets protected code Context Cloud answers `unknown`.
  An engine that names several targets of which some inside the project are not Context Cloud's disagrees in the
  same way on a found path, so a `certain` or `likely` answer with such a call on its path counts it.
  When `cc_engine_disagreement` is above 0 for a change with any other answer, a `likely` or `certain` one beside an
  absorbed `no` included, `cc_certainty` reads `unknown` for the decision and so does `zone_reach`. `cc_engine_disagreement` counts an absorbed disagreement too, so a rule that asks for 0 still
  asks for no disagreement at all.
  Neither side is erased: `cc_engine_agreement` and `cc_engine_disagreement` keep their counts, and the information point carries
  each disagreeing engine and the edges it disagrees on in its evidence stats so the receipt's journal line records
  them. A requirement of N
  engines (`policy.cc_engine_agreement`, 1 to 64) is met by Context Cloud and N - 1 others, so 1 means Context Cloud
  alone and 64 needs the field's top value of 63. Rules over these three fields, and over every evidence field, must be
  written as allows (`allow when cc_certainty == "none"`): the compile refuses a policy that decides a field's
  restrictive value, the value it reads when its information point cannot answer, more permissively than another value of it
  (refuse < escalate < allow), as `refuse when cc_certainty == "certain"` does, with a finding on the field's line.
  The two requirements can only move a reading of `zone_reach` to `unknown`, never to `none`, and they bind a `no`
  that is kept as evidence just as they would bind one that allowed
  (`policy.cc_required_certainty` `certain`: a `likely` answer reads `unknown`; `policy.cc_engine_agreement` above 1:
  any answer, `no` included, reads `unknown` unless Context Cloud reports at least N - 1 agreeing engines, for a `no`
  across its whole widened reach, where an engine agrees only when it answers every call site of that reach with a
  target Context Cloud names there, so an engine whose disagreement was absorbed never counts as agreeing). That narrows
  the decision only for a policy that treats `zone_reach` `unknown` at least as strictly as `protected`; a policy that
  refuses `protected` and escalates `unknown` is loosened by a stricter requirement, so a release that carries a
  requirement must hold that condition (the dominance check applied to `zone_reach`), and an agent home refuses a
  manifest with a stricter requirement whose policy does not. The defaults, `likely` and 1, are what the information point always
  read. The information point reads the requirements as constructor arguments, read only afterwards, and every caller builds it
  from the terms of the policy in force, the action floor's information point included. The classifier reads `cc_certainty`,
  `cc_engine_agreement` and `cc_engine_disagreement` off the information point for a policy that declares them, with `zone_reach`
  from the same answer for each path: over several paths each of the three is the paths' common answer, and its
  restrictive value (`unknown`, 0, 63) when the paths disagree, since the dominance check orders only the restrictive
  value below the others. No artifact of a release carries a requirement, so the sealing tool carries them only at the
  defaults every agent PEP runs, and a release can never loosen one.

  The dominance check at compile and seal enforces a declared weaker than order over every bound evidence field in
  every context, where a value that leaves more worlds open is weaker and must never be decided more permissively than
  a stronger value in the order refuse below escalate below allow. For `cc_certainty`, `unknown` sits below every
  other value and `likely` sits below both `none` and `certain`, while `none` and `certain` are not ordered with each
  other. For `cc_engine_agreement`, every count sits below the next higher count because fewer agreeing engines are
  weaker, and for `cc_engine_disagreement`, every higher count sits below the next lower count because more disagreeing
  engines are weaker. For `tests_pass`, `not_run` sits below both `true` and `false` because an unrun suite rules
  nothing out, while `false` keeps its restrictive position below every other value. Every other evidence field keeps
  its restrictive value below every other value of its domain.
- **Parse edit kind.** The `parse` information point supplies `edit_kind` and `behaviour_preserving`. The hook asks it once
  for each call that gives it text, which is a Write, Edit or MultiEdit read into `write_file` whose file is on the disk and
  ends in `.py`. The point reads the file's text before and after the edit and says whether the edit changes only a
  comment, a docstring or an annotation and leaves behaviour as it was, or is code. Every other call, a file that is not
  Python, a text that does not parse, a text over the size the point reads, an edit that cannot be applied to the
  file and any failure read both fields at their restrictive values, `code` and `false`, which is also what a field reads
  when nothing supplied it. A policy that declares either field is given both. The Python and Rust hooks ask the
  point the same way and the hook corpus holds them equal. A text CPython refuses reads the restrictive values in both hooks. A few texts CPython reads and the Rust parser cannot read the
  same way, so Rust reads the restrictive values where Python may read more (DIVERGENCES.md).
- **Domain.** `policy.domain` is reserved, and written it is an error. The domain of a release is the rules
  source's own typed `field.<name>:` lines, which `policy.rules_sha256` already signs, so a second statement of it
  could only repeat them or contradict them. The floor and ceiling per field it was meant to carry bound what a later
  release may widen to, and nothing reads such a bound yet. A signed file carries no syntax whose meaning is not fixed,
  so the key stays reserved until that reader is specified.
- **Body.** The body holds notes and one rule, `-> refuse_135: always` (`dist:bad-format`), under a `##`
  heading. It is written as the canonical rendering writes a target, so the file parses as a flow and the flow parser
  does not refuse it as a rules source. Any other rule line is an error.

**The release check.** `prismpath policy manifest check FILE --pub KEY...` (`policy_manifest.check`) holds when,
in this order, the signature verifies with a trusted authority key (the flow authority, `prismpath authorize
verify`) at a version that is `policy.seq`; `policy.rules` compiles with `prismpath policy compile` to the image byte
for byte, with its final line feed or without; `policy.rules_sha256` is the sha256 of the rules file and
`policy.image_sha256` of the compiled image's bytes without the line feed; every target is one a manifest can be sealed
for and the checks of `prismpath policy compile --target` that its kind registered hold (`target-check`); and every
side input named has the sha256 it says. The signed version and `policy.seq` are one counter, so the version floor's
rule (a version below the one accepted is refused, the same version only with the same text) is the stream's seq rule
as the sealing tool sees it. A signature that does not
hold is the only finding, since nothing the manifest says counts without it. Every file is read from the manifest's
directory, and one that resolves outside it, a link for one, reads as absent. A file is opened without following a
link at its last part, and one over 16 MiB is a finding. With the clock the check also finds a manifest before
`policy.not_before` or past its end (`expired`, `not-yet-valid`). Exit 0 holds, 1 for a finding and 2
for a manifest that does not read. The command seals nothing, and with `--state-dir` it reads the version floor and
never raises it.

**Sealing from a manifest.** `prismpath dist seal --manifest FILE --pub KEY... --key PEM... --out DIR [--held DIR]
--state-dir DIR` runs the release check and seals what it verified (`policy_manifest.verify`, then
`distribution/seal.py`, `seal_manifest`). Nothing is read twice: the check hands on the compiled image, the rules
bytes, each side file's bytes and the signed `created`, `version` and `key_id`, and the tool seals from those. The
image sealed is the compiled image, never the image file's bytes.

- **Targets.** A manifest can be sealed for a target whose kind registered a `derive` (`agent` and `gateway` in this
  version). `host` and `mesh` need a `policy.ppt` and `xdp` a `net.edge`, and the grammar names none of them, so
  `check` finds such a target (`target`). Each target gets its own release: one envelope per artifact its `derive`
  makes, the release id over those artifacts and `targets` that one kind, because a PEP computes the release id over
  the artifacts staged for it (E10, C2). Every release of one manifest carries the same stream, seq, policy hash
  (`policy.image_sha256`), `replaces` and `widens`. `agent` is its `policy.core` and its `egress.hosts`, and
  `agent.zones` when the manifest names zones. `gateway` is its `policy.core` and its `gateway.routes`, and
  `identity.bundle` and `identity.map` when the policy reads `workload` (ID3). A side file is its artifact's body byte
  for byte and is read as that artifact reads it. The targets of one manifest share one rules source, and the source
  must pass the checks of each target's kind (`prismpath policy compile --target`). The agent reads its classifier's
  fields and the gateway the HTTP reading's, which no one source declares both of, so a manifest that names `agent` and
  `gateway` is refused at `check` and at `seal` with `target-check` findings.
- **An absent key.** No `policy.egress_hosts` seals the empty host list, the least a release can reach. No
  `policy.zones` seals no `agent.zones`: the release declares no zone and its release id signs that absence (section 3
  of the distribution spec). That protects nothing, so it is larger than any release that had zones, and the tool
  finds it so (W7) and prints it. A gateway with no `policy.routes` is refused, since it has no route table to fall back
  on. A side file no target reads is refused, and so is every value key no target carries: a signed key no PEP holds
  would read as enforced. The agent carries `policy.points` in its `policy.core` (exactly the information points the image reads),
  `policy.cc_protected` in its `agent.zones` (every name must be in the `policy.zones` file, since the release holds
  the union only there), and `policy.cc_required_certainty` and `policy.cc_engine_agreement` only at `likely` and 1.
  `policy.max_processes`, `policy.timeout_s`, `policy.shell_many`, `policy.toolchain_dirs`, `policy.ro_mounts`,
  `policy.allowed_remotes`, `policy.local_model`, `policy.grant_classes`, `policy.cc_index` and
  `policy.cc_freshness_s` are refused with "no PEP holds this yet", because no artifact of a release holds them and the
  launcher of a home that follows a stream runs values of its own.
- **Times.** `not_before` is `policy.not_before`, else the signing time, and `expires` is the end `policy.expires`
  or `policy.valid_days` gives. So the same manifest and the same held state seal to the same envelopes. (With
  `widens: yes` and no `policy.replaces`, `replaces` comes from the held state, so another held state gives another
  `replaces`.)
- **Widening (W7).** The tool decides `widens` itself. It compares each target's release, whole, with the one it
  replaces in the controller state `--held`, as a PEP that decides compares it (W1). The held release counts only when
  it is whole: every body of it is stored and the release id computed over them is its signed `release`, else the tool
  holds no release to compare with. Only a target kind that decides (W1) is sealed from a manifest, so the tool's
  comparison is never the only one. `widens: no` is refused with
  `dist:widening-unsigned` when the tool finds the release larger or holds no release to compare it with, and is
  sealed with `widens` false only when it finds it not larger. `widens: yes` seals a widening, and the tool never
  signs its widening statement: the owner signs that with `dist widen`, as a separate act (W4, W5). `replaces` is
  `policy.replaces`, else the policy hash of the latest release `--held` holds below this seq for the target, else
  none. A manifest whose targets would replace different policies is refused, since it states one `replaces`. The tool
  prints, per target, the artifacts it found larger than the held release and the optional artifacts the release does
  not carry (`agent.zones` absent, say), so the owner sees them before signing a widening statement.
- **Meta.** Each envelope's `meta` names the manifest and the rules: `manifest_sha256`, the `flow_sha256` the
  manifest's signature covers, on every artifact; `source_sha256`, the sha256 of the rules source, on the
  `policy.core`; and `rules_sha256`, the same hash, on each side artifact, the rules of the release it is sealed with.
  An auditor goes from a receipt's policy hash to the `policy.core` envelope, to the manifest by its hash and to the
  rules source by its hash. No PEP check reads them.
- **The check before signing.** Each artifact is held to its own check (V11) for its target before anything is
  written, and nothing is written unless every envelope is sealed. The envelopes go to `--out` as
  `<target>.<artifact>.sealed` with `<target>.<artifact>.body` beside each, the names a controller's inbox takes.
  `--out` is a new directory or an empty one: one that already holds a `.sealed` or a `.body` file is refused, so the
  envelopes of two releases never sit together, and an `--out` that is a file is refused (exit 2).
- **The floor.** `--state-dir` is required with `--manifest`. A manifest signed at a version below the one sealed
  before, or at the same version with another text, is refused (`flow:version-replay`), and the floor is raised to the
  manifest's version once the envelopes are written. So an older signed manifest of the stream is never sealed again.
  The sealing tool raises it, and the release check only reads it.
- **The flag form.** `dist seal --artifact A --body FILE --stream S --seq N --target T ...` still seals one envelope,
  and prints a note that it is deprecated in favour of `--manifest`. With `--manifest` no release flag is given:
  `--artifact`, `--body`, `--stream`, `--seq`, `--target`, `--not-before`, `--expires`, `--release`, `--policy`,
  `--replaces`, `--widens`, `--yes`, `--meta`, `--qualification` and `--ceiling` each exit 2.

**An agent home recorded from a manifest.** An agent home (the directory holding `authority.key`, `instance.key`, the
recorded policy, the zone file and `runs/`) must live outside any agent workspace: `prismpath agent init` refuses to
create a home inside a workspace, `prismpath agent run` refuses to launch when the home and workspace overlap and never
binds the home read write, `prismpath agent doctor` reports an overlap as a failure with the same message, and the hook
treats every path inside the home it runs from as a control path and outside the workspace. `prismpath agent init --policy NAME.policy.md` records a manifest in a home
that holds its own authority key. The manifest and every file it names are copied into the home's `manifest/`
directory, the copy is signed there with the home's authority key at the version `policy.seq` (the owner of such a home
is its authority, as `init` already attests the image it records), and the copy is held to the release check with the
agent as its only target before the image it names is recorded. Every load of the home (the hook, `agent run`, the
action floor, `agent zones`) verifies the copy again: its signature under the home's authority key, the image it names
is the one recorded, every side file is the one its hash says, and the release is in force. A copy that does not hold
refuses every call. The home runs under the manifest's terms: `policy.points` (exactly the information points the image reads), the
Context Cloud requirements, the union of `policy.cc_protected`, the `policy.zones` file and the zone file `agent zones
set` signs, `policy.egress_hosts` as the hosts `agent run` allows, and `policy.max_processes` and `policy.local_model`
for `agent run`. Every other value key, `policy.cc_index` and `policy.cc_freshness_s` are refused, since nothing in
the home holds them. A policy that declares an evidence field is recorded only from a manifest. `agent zones set` in
such a home also writes the protected names as the manifest's zone file and signs the copy again. Recording a starter or
a rules file afterwards removes the manifest. `init` refuses a policy that loosens the recorded terms (a manifest's, or
the defaults a starter or rules file runs under) unless the owner names every loosened key with repeatable
`--accept-loosening KEY`. A refusal names the missing keys and the flags to pass, and changes nothing. The copy is bound
to the home: the attestation of
the image names the copy's sha256 (`meta.manifest_sha256` of its `policy.core` envelope), so a copy that is missing,
put back from before or half written, and a copy no attestation names, each refuse every call and never read as the
default terms. The home also keeps a floor, `manifest.floor.json`, signed with its authority key: the highest seq it
recorded for each stream, a generation, the manifest in force ("" once the home records a starter or rules file
over its manifest), and `accepted_loosening` when the owner accepted a loosening for that write. `agent status` shows
an accepted loosening read from the verified floor. Every write of the floor is a new generation, and the attestation written with it carries the same
generation (its envelope's `seq`; 1 for a home that never held a manifest). Once the floor exists the home has held a
manifest, and an attestation that is missing, does not verify, is of another generation or names another manifest
than the floor's, a copy that is missing or whose seq is not the floor's, and a changed policy file each refuse every
call; an attestation of a generation above 1 with no signed floor refuses too, whether it names a manifest or the home
left its manifest on purpose. `init` refuses a manifest whose seq is below the floor's for its stream and takes one at
the same seq (as the sealing tool's floor does), and `agent zones set` writes a new generation, so the copy from before
it is refused at the same seq. `init` checks all of this before it writes anything, so a refused `init` changes
nothing. A floor that does not verify (damaged, or signed by an authority key that is gone) refuses every command but
one: `prismpath agent init --policy FILE --reset-floor`, which refuses unless the floor fails to verify, keeps the
discarded floor beside a notice `agent status` shows until it is removed, and records the policy with a new floor.
What the home cannot tell from inside: a whole set of files it signed earlier (floor, attestation, copy and policy file
of one earlier time) put back together, and a home emptied of its floor, attestation and copy and initialised again.
Neither needs the authority key, only write access to the home and its own older files. A home that names a witness
closes both within the limits below. It names the witness it already names for its runs (`witness.pub`, the raw key it
pins, and `witness.url`), and the witness pins the home's authority public key on its own side
(`prismpath witness init --home-authority`), for this statement kind and no other, so an authority key never signs a
root and an instance key never signs a home. A home reports each generation it writes as a `prismpath-home-generation/1`
statement signed by its authority key. It carries the home id (the authority key's id), the generation, the SHA-256 of
the signed floor file (of nothing for a home with no floor), the signer's `time_us`, and for a reset a `reset_from`
generation with a reason. The witness keeps one head per home and applies one rule. A generation never goes down, and
the same generation always means the same floor. A request that breaks the rule is refused and leaves the head as it
was. The witness answers with its own `prismpath-home-witness/1` cosignature, which the home checks under the witness
key it pins and keeps in `witness.home.json`. `agent init` and `agent zones set` in a home that recorded a manifest
report the generation and floor they are about to write before they write anything, and they hold the home as it
stands against the witness's head first. They fail closed and change nothing when the witness does not answer, answers
under another key, or finds the home older than its generation (cause 176 `agent:home-generation-older`) or emptied,
which is a home with no floor under a witness that holds a later generation (cause 177 `agent:home-emptied`). `agent
doctor` and `agent verify` ask the witness live and refuse the same two. The hook asks no one. It compares the home's
generation and floor with the last answer the home kept, from init, zones set, doctor or verify, and refuses every
call with the same cause when the home is behind it, so the hook has no network dependency and an unreachable witness
never stops an agent. That is the limit. A home put back to an older generation is found at the next init, zones set,
doctor or verify, and by the hook only while the answer the home kept is newer than the files put back. A set put back
together with the kept answer passes the hook until one of those four runs. The files that name the witness are files
of the home, so write access to the home can also remove the check, and only a witness url and key the owner keeps
outside the home (`agent verify --witness-pub KEY --ask-witness URL`) stands then. A home that names no witness behaves
as it did. A legitimate move backward is a reset, the owner's statement signed by the authority key with an explicit
`reset_from` generation and a reason. `agent init --reset-floor` signs one for the floor it discards, and `agent
witness-reset --reason TEXT` signs one for a restored backup or a home moved to another place. The witness accepts a
reset only from the generation it holds now, so an old reset cannot be played again, and keeps each with its reason. A
plain lower generation with no reset is refused. Whoever holds the authority key can sign a reset, so the witness shows
a rollback by someone who only writes the home's files and shows the key holder's own reset as a reset, with its
reason, never as nothing. A plain `agent init` in a
home that holds or has held a manifest whose terms no longer verify (its release ended, a file changed, a file is
missing) changes nothing and says to run `agent init --policy` again; recording a policy over such a manifest puts
`unverified` at the head of its loosened list alongside what it loosens against the copy's terms as they read, so it
requires `--accept-loosening unverified` and each loosened key. The MCP proxy and the egress gate of `agent
run` run the hook's check for every call (the keys, the attestation, the recorded policy is still the one the run
decides with, and the manifest's terms), and the MCP proxy reads the same zone information point. What `agent run` fixes at launch
is not read again, so a run keeps the terms it was launched under and a change to hosts, limits or the profile takes
effect at the next launch. That covers the agent sandbox's process limit, the hosts the egress gate allows, the local model route, the
sandbox profile and the zone control paths the launcher binds. The four
starters ship a manifest each (`agent_default.policy.md`, `agent_rules.policy.md`, `agent_review.policy.md`,
`agent_session.policy.md`) with today's defaults. `prismpath agent run --allow-host`, `--local-model`,
`--max-processes` and `--ro` change what a run allows by a value no signature names. A launch flag the signed policy
does not name is said aloud and marks every receipt of the run, so no unsigned widening is silent. Each one given is
said on stderr and marks every receipt the run's hook writes (`uncovered`, the sorted flags, beside the reading on the journal line
and under the signed root through the journal hash in `run.json`). `agent verify` and `agent status` report the marked receipts of each run. A line without
the mark is byte for byte what it was before the mark existed.

**Who decided a run's receipts.** Each receipt names its own `decider`, `python` for the Python hook and `rust` for the Rust
hook, so a session that both hooks wrote to holds receipts of both. The seal records the deciders it saw in `run.json`: `decider`
(one name) when one decider wrote every receipt, which is the member every earlier seal carries and still verifies as before, or
`deciders` (a sorted list of two or more known names) when both did, never both members. Verify holds each receipt to the name
or names `run.json` records and refuses a run whose list names a decider no receipt names. A run of several deciders is
sealed only when each is a known one.

**The journal line.** Each line of a run's `journal.jsonl` carries `"format": "prismpath.journal-line/1"` beside its
index, its reading and its receipt, and the extras it may hold. A line with no format member was written before journal
lines were versioned and reads exactly as it always did, so an earlier run verifies, seals and exports unchanged and its
journal hash is the hash it was sealed with. A line that names any other format is unverifiable and is refused, never
read as the nearest layout. One reader, `prismpath/ledgers/journal_reader.py`, parses every journal line for the run
store, the Gemara exporter and the agent's rule counts, and a test holds the rest of the code to it. A run may hold both
kinds of line, since a receipt appended to an earlier run is written in the current format.

**What a hook receipt shows.** A hook receipt records the hook's answer, not its effect. A refusal the hook writes,
exported as a Gemara `Enforced` action (`prismpath/exports/gemara.py`), means the hook answered deny and Claude
Code is trusted to obey that answer. No test runs Claude Code to show that a denied call never ran. The live test
replays inputs recorded from Claude Code and checks the hook's answer only. That is a stated limit. Under `prismpath
agent run` the sandbox also holds, so what it confines stays confined whatever Claude Code does with the answer. Before
a `Grep` or `Glob` is decided, the hook walks the searched directory for a symbolic link whose target lies outside the
workspace (`prismpath/agent/search_links.py`), through links that stay inside it, and decides the search as a listing of
the first such link, which every starter refuses as outside the workspace. The walk examines at most a million entries
or two seconds, whichever comes first, and skips the directories the control file walk skips (`.git`,
`node_modules`, `target`, `.venv`, `venv` and `__pycache__`). A search the walk cannot finish inside that bound reads
`unknown` and is never allowed, and a link out inside a skipped directory is not seen. The walk reads the disk at the moment of the call, so a link made after it is
not seen either (under `prismpath agent run`, host paths outside the workspace are not mounted in the sandbox). A
recorded Claude Code run whose transcript shows that a denied call never ran is future work.

**The hook's time bound.** The hook keeps its own deadline of 30 seconds in every mode. A decision that is not made by
then is answered with a deny and the registered cause 126 `agent:hook-error`, and no receipt is written for it. The hook fails closed inside 30 seconds whatever Claude Code's own timeout is, and
each such answer leaves one unsigned line in the home's hook error file, which `agent status` and `agent doctor`
count. Under `prismpath agent run` the hook client also times out after 30 seconds and denies, and the direct hook entry
`prismpath agent init` installs does the same inside the hook process. The entry for the event that decides a call
also carries `timeout` set to 35 seconds, a little above that deadline, and `onFailure` set to `"block"`, so that in
Claude Code 2.1.295 and later a hook that crashes or is cancelled at its timeout stops the tool call as well. Without
those fields Claude Code applies its default command hook timeout of 600 seconds and lets a call whose hook timed out
go on, so the deadline inside the hook is what holds on a Claude Code that ignores them. A decision still running at
the deadline keeps going until the hook process leaves, and if it finishes in that moment its journal line can record
an answer Claude Code never received. Claude Code was told deny, so such a line can only show less protection than
happened, never more. A hook's first call for a policy it has not seen compiles the sandbox profile, which takes well under a second. The zone point's budget of 0.1 second per path is separate.

**Secrets inside the workspace.** A secret stored inside the workspace (such as a `.env` file or a token in a remote URL
in `.git/config`) is readable by the hook's allowed read tools, the per call sandbox and the launched agent, and the
launched agent can send what it reads to the allowed model host while the egress proxy and outer sandbox block unallowed
hosts. The workspace is what the agent is granted to read, and the model host receives what the agent reads. A secret
belongs outside the workspace, in the gateway's secret broker
(`prismpath/gateway`), which attaches it to allowed requests so the agent never sees its value.

**The gateway's route.** The gateway decides every request that reaches it. That it is the only route to its service
is a deployment assumption for an `http://` or `https://` upstream, which the operator arranges and nothing in PrismPath
checks. A client that can reach the service directly meets no gateway. A service bound to loopback is not enough on its
own, since a worker on the same host reaches loopback too. A `unix:/path` upstream lets PrismPath check part of it. At
startup and before every request it forwards, the gateway checks that the socket is a socket and not a link, that its
own user owns it, that neither it nor any directory above it can be written by a group or others, and that the socket
gives no group or other access or its directory gives no group or other search. A request that fails a check is refused
with the gateway's refusal cause and a gateway that fails at startup does not start. The check does not see a service
that also listens somewhere else, a process that runs as the gateway's own user, or a swap between the check and the
connection. A TCP upstream stays the operator's assumption.

**The gateway's agent field and attached secrets.** A gateway policy may read `agent`, the name of the enrolled agent
whose own ECDSA P-256 key signed the request in `X-PrismPath-Agent-Signature` over its method, target, body digest, a
time and a nonce (spec-policy-distribution.md, section 13.3). It is `none` with no signature and `invalid` for a key
that is not enrolled, revoked or expired, a time outside 30 seconds, a nonce seen inside that window, or a signature
that does not verify. The owner signs the enrollment of agents' keys (`identity.enrollment`) and the binding of agents
to roles and of roles to named secrets per route class (`identity.binding`). A release carries both exactly when its
policy reads `agent`, and only a home that follows a stream decides such a policy. When the policy allows a request
the binding gives the agent a secret for, the gateway attaches it from its own store (`secrets.json` in the gateway's
home, mode 0600) in the header the binding names, after dropping any copy of that header the client sent, allowed or
refused. A request on a route class that needs a secret the agent is not given or the store cannot give is refused
after its receipt (131). Each receipt keeps a broker record of the agent, the role, the route class and the secret by
name, never its value, and the Gemara export shows it. The stated limits are these. A software key is not hardware
held, and a key held in the Secure Enclave with an attestation is the next step. A secret attached at the gateway
protects only the services reached through the gateway, which rests on the deployment assumption of the gateway's
route above. Sealed delivery of a secret to an agent that must hold it is not built.

---

*This spec follows the reference implementation in this repository. Where prose and vectors
disagree, the vectors govern and the prose has a bug; file it.*
