# The Decision Dictionary

One thing, one name, at one layer. This is the vocabulary of PrismPath and of Crystal Warden Labs: the
words the code, the documents, the receipts, the proposals and the website use, each defined from the
point of view of a single decision as it moves through the system. It was drafted from a review of the
whole repository on 2026-09-12 (the code review folder in the strategy repository (`code-review-2026-09-12/reports/vocabulary.md`) holds the evidence: every
collision and every synonym with file and line). Entries are a draft until the owner has read them; the
rules at the end are the part to apply first.

## Why this dictionary exists, and how it settles a naming argument

**This dictionary exists so that one thing has one name, and so that the name a person reads on a receipt is
the name a person reads in the source.** Every term in it is defined from the point of view of a single
decision, followed through its whole life: a person authors it, a tool proves it, a compiler turns it into an
image, a wire carries what it needs, a substrate evaluates it, a receipt records it, an auditor reads it. A
word earns a place in this dictionary only if it names something that happens to a decision or something a
decision is made out of. If you cannot say which moment in that life a word belongs to, the word is not a
term, it is a habit, and it goes.

That point of view gives four rules that settle naming conflicts without argument. **First, one term names
one thing at one layer.** The nine layers are flow authoring, kernel evaluation, wire and transport,
substrate execution, governance, evidence and receipts, surface, tooling, and GRC. A word may be reused across layers only
when it is the *same* thing seen from a different side, never when it is a different thing that happens to
rhyme. `image` is the same signed bytes in the compiler, on the wire and in the fabric, so it travels; `frame`
is a picture to the camera, a radio packet to the relay and a codeword boundary to the codec, so it does not
travel and two of those three must be renamed. **Second, when two domains offer a word, the word a reader of
the receipt would understand wins.** The receipt is the narrowest and most public artifact the system
produces, and it is read by people who know neither our compiler nor our radios: an auditor, an assessor, an
operator at three in the morning. If the choice is between a word a networking engineer would use and a word
that would make sense on a receipt, the receipt wins, because the receipt is the only place where all nine
layers have to speak at once. That is exactly why the cause registry is the model this dictionary should
follow: `prismpath/kernel/causes.py` already forces one byte, one name, for every refusal in the stack, and
it is the only vocabulary in the repository that is append only, hashed, and frozen by test.

**Third, a borrowed word keeps its borrowed meaning or is not borrowed.** We borrow heavily and on purpose:
match action from networking, image from compilers and firmware, normal from anomaly detection, control from
compliance, kernel from operating systems, port from hexagonal architecture, verdict from law. Borrowing buys
instant recognition from a specialist, and it buys it only if the specialist's meaning survives. A networking
person who reads "match action table" and finds a match action table is served; a compliance person who reads
"control" and finds a requirement with assessment objectives is served; a lawyer, an assessor or a juror who
reads "verdict" and finds a `uint16` node index is not, and neither is anyone else. Where the borrowed
meaning cannot be honoured, we do not borrow a different word from the same field, we use a plain English
word from the decision's point of view. **Fourth, a word with two meanings is never resolved by context; one
of the two is renamed.** Context resolution works for the author and fails for everyone else, and it fails
worst in exactly the situation the system is built for, which is a person reading an unfamiliar layer under
time pressure. The corollary is that the dictionary must say what happens to the loser: deprecated outright,
kept as a layer specific alias with a stated layer, or kept as the domain's own word inside that domain only
and banned in core. That third disposition has enforcement machinery, `tools/arch_guard.py`, which fails
the build when a domain noun appears in core (`docs/decoder-ring.md:254`,
`adapters/compliance/ADAPTER_CONTRACT.md:11`). The guard reads its word list from this dictionary's
enforceable half, `docs/vocabulary.json`: the domain nouns per domain, the deprecated identifiers with the
paths allowed to keep them alive, and the certified paths and identifiers that never move. The guard also
checks that every term named there has an entry here, so the two files cannot drift apart silently.

One more thing the purpose statement should say out loud, because the repository's own history shows it is
needed. **This dictionary governs the company as well as the codebase, and it governs documents before it
governs identifiers.** Terms are fixed in prose first, in `docs/POSITION.md` and here; identifiers are then
brought into line at a pace the certification gates allow. Some identifiers cannot move: the C evaluator core,
the RTL and the eBPF programs are certified byte for byte, and renaming a field in `prismpath-hw/interp.c`
means a silicon re-certification (`make cert` in `prismpath-hw/README.md`). For those, the dictionary entry
records the frozen name as a deprecated alias and points at the walkthrough document, instead of pretending
the rename happened.

## The domains the guard keeps out of core

Three domains own vocabulary that must never appear in a core module: **tutor** (the learning
environment: learner, pedagogy, curriculum), **sensor** (physical transducers and substrates: the BNO086,
a quaternion, the MCP2221 bridge, the FPGA, the IMU) and **fusion** (the decision fusion adapter's field
names). The word lists are in `docs/vocabulary.json`; a new domain noun is added there in the same
commit that introduces it (rule 13).

## The layers

Every entry names one of nine layers, the moments in the life of a decision: **flow authoring** (a
person writes the flow), **kernel evaluation** (the engine or a compiled table decides), **wire and
transport** (a reading crosses a link), **substrate execution** (a port, a fabric, a kernel program or a
microcontroller runs the same table), **governance** (the governor decides under the signed policy, active authority), **evidence and receipts** (the decision is recorded, sealed and
anchored, passive accountability), **surface** (what a person starts: operators, orchestration, the console), **tooling** (build, promotion and CI), **GRC** (controls, adjudication,
assessment).

## Entries

180 entries, alphabetical. Each is written from the decision's point of view. `Layer` is one of
flow authoring, kernel evaluation, wire and transport, substrate execution, governance, evidence and receipts,
surface, tooling, GRC. A term with no `Also called (deprecated)` line has no losing synonym today.

**absent**: the value of a field that is missing from a reading or null in it, which the engine reads as one value. In a flow that defines its fields it is a value of its own, never zero, false or the empty string, allowed only where the field's definition allows it, tested only by `== None` or `!= None`, and carried by the codec in a cell of its own. Layer: kernel evaluation. Not to be confused with: abstain (a decision not to decide), park, a refused value.

**abstain**: the decision to make no decision because the information required is absent. Distinct from a denial, which is a decision. Layer: kernel evaluation. Not to be confused with: deny, refusal with cause, escalate. Also called (deprecated): defer (in the kernel sense only; `defer` keeps its GRC and port meaning).

**acceptance**: the rules deciding which values a field kind accepts at the codec boundary and how each converts, frozen as a corpus that both implementations read. A value acceptance refuses never reaches the codec; it is reported with the field and the reason, and preflight reports the same refusals, so a preflight that passes predicts the boundary. Layer: wire and transport. Not to be confused with: contract (the worker interface a flow derives). Since October 2026 every encoder applies it, so there is no permissive path left that converts more.

**action**: a concrete operation proposed or authorized for execution against a consequence producing boundary. An action is not a decision; a decision may authorize, deny, abstain from, or refuse an action. Layer: governance. Not to be confused with: decision (the act that rules on an action), match action fragment (the kernel fragment that selects an edge, unrelated to this sense), outcome (the worker's return that a decision reads).

**action floor form**: what one target kind registers about its action floor on its `TargetKind` (`prismpath.ports.target.ActionFloorForm`): whether its policy form escalates, the field of the reading each deciding rule tests for equality, the check of a rule beyond that equality, whether its request is register bytes read with a layout document, the artifact that classifies a request's path, the artifact of hosts a request is answered from, and whether its floor guards protected zones. The floor machine (`prismpath/distribution/floor.py`) reads these and holds no branch on a kind's name, which `tools/arch_guard.py` checks (the kind names rule, `kind_names` in the baseline). A new kind sets the attributes it needs and changes no generic module. Layer: governance. Not to be confused with: the action floor itself (the install set whose allows hold in every state), the row of the kind table (`kinds.Target`, which says what artifacts the kind needs), an adapter (the runtime a kind protects).

**actuator**: the component that causes a physical or external effect once a decision has authorized an action against its execution boundary. Layer: substrate execution. Not to be confused with: the execution boundary (the general locus of effect, of which an actuator is the physical subtype), worker (which proposes an outcome and does not itself effect anything).

**adapter**: an implementation of one or more ports that carries all of one domain's knowledge, so the core carries none. Layer: kernel evaluation. Not to be confused with: connector (the SDK base class an adapter subclasses), port (the interface the adapter implements).

**adjudicate**: to turn one unit of work into one structured result through the Adjudicator port, by a model, a comparator, or a circuit. Layer: kernel evaluation. Not to be confused with: route (choosing an edge), decide (the whole act). Also called (deprecated): `adjudicate` in `prismpath/evals/kappa.py:100`, which reconciles two human label sets and should be `reconcile`.

**adopted revision**: the research commit a product path was last taken from, recorded per path in the product inventory's lock. A promotion advances it for the paths it promotes and no others, so no single revision describes a product tree. Layer: tooling. Not to be confused with: the seed revision (the first adoption of the whole tree), a product's own commits.

**air gap**: a deliberate absence of network connectivity, and the ledger tier built for it. Layer: evidence and receipts. Not to be confused with: over the air, which means the opposite and is spelled out in full, never abbreviated to `air`.

**anchor**: to bind a Merkle root to a timestamp a third party can verify without trusting the emitter, by OpenTimestamps into Bitcoin or by an RFC 3161 authority. Anchoring a root statement's hash, which covers its signature, timestamps the signed root rather than the bare one; `ledger anchor --log` stamps an audit log's latest statement, or its Merkle root when it has none, and says which. Layer: evidence and receipts. Not to be confused with: seal (closing an epoch, which happens first), attest (binding a claim to a key), the LSP sense of attaching a diagnostic to a line (`prismpath/tests/test_lsp.py:101`), and the identity sense at `prismpath/ledgers/ledger.py:21`.

**annotation**: a line inside a node of the form `@name(args)` that declares something the toolchain acts on, such as `@emits`, `@field_only`, `@spawn`, `@state_bound`, `@checkpoint`, `@worker`. The engine parses annotations and never interprets the instruction prose. Layer: flow authoring. Not to be confused with: `prismpath annotate`, the blind relabelling command for agreement measurement.

**assessor**: the person who anchors, verifies and audits receipts; the fourth persona. Layer: evidence and receipts. Not to be confused with: evaluator (the certified routine). Also called (deprecated): evaluator (the persona sense, until September 2026).

**atom**: the irreducible unit of a predicate, a `(field, operator, constant)` triple or a bare field truthiness test. Every atom is total: it is satisfied or unsatisfied, never an error. Layer: kernel evaluation. Not to be confused with: atomic, which means indivisible in time (a pointer flip, a file write) and shares no root sense. Also called (deprecated): row (`ROADMAP.md:89`), comparator (keep only as the fabric materialization).

**attest**: to bind a claim to a key and a content address, so a later reader can check the claim without trusting whoever made it. Layer: evidence and receipts. Not to be confused with: anchor (adding a timestamp), certify (running a corpus), verify (checking someone else's attestation).

**audit event**: a durable record of an administrative action, principally a policy swap, written whether the action succeeded or was refused. Layer: evidence and receipts. Not to be confused with: receipt, which records a *decision* rather than an administrative action.

**authority**: what a system is permitted to do, as authored by a person and held in the flow document. One of the three concerns POSITION keeps separate, the other two being computation and evidence. Layer: flow authoring.

**authority key**: the Ed25519 key that says which policy may run. It signs packs, envelopes and flow manifests, `swap keygen` writes it, and its key id is the sha256 of its raw public key. Layer: governance. Not to be confused with: the instance key, which attests what a deployment recorded and is never the same key, because whoever held one key for both could write the policy and the evidence that it held; authority, what a system is permitted to do.

**band**: a contiguous range of the joint spiral index whose members all route the same way, so one band identifier is a decision sufficient wire symbol. Layer: wire and transport. Not to be confused with: a cause code numeric range (`prismpath/kernel/causes.py:12`), a gray level in the vision encoder, a cell (one field's bucket rather than a joint range). Also called (deprecated): level, quartile, `q0` to `q3`.

**bound**: see WCET bound. Used bare, `bound` in this project means a worst case execution bound unless qualified; every other kind of bound is named (version floor, replay window, staleness bound, step bound).

**broker**: the part of the gateway that gives an allowed request the secrets its route class may carry (`prismpath.gateway.proxy.Broker`, spec-policy-distribution.md section 13.3). It reads the secret store only when the action decision is allow, so a refused request never touches a secret, and the receipt keeps its broker record of the agent, the role, the route class and the secret by name, never by value. Layer: governance. Not to be confused with: a message broker; the governor, which writes the receipt; side input, which is what the binding of agents to secrets is to the policy.

**candidate**: a built artifact under acceptance and before any publication decision: a wheel, a source distribution, a packaged crate. Candidates that depend on one another are tested together, patched to one another, never one alone against a registry whose published version may lag. Layer: tooling. Not to be confused with: a release, which is the owner's decision after acceptance.

**canon/1**: retired. The encoding PrismPath hashed and signed with before canon/2: Python's `json.dumps` with sorted keys, compact for signatures and Merkle leaves and spaced for attestation manifests, lock hashes and content hashes, with floats spelled as `repr` writes them. No encoder, no reader and no corpus of it remains in Python, Rust, JavaScript, Go or the eBPF and hardware code, and a document that does not name `"encoding": "canon/2"` is refused with a named cause, never read under another encoding (`prismpath/tests/test_canon2_migration.py`). Layer: evidence and receipts. Not to be confused with: canon/2; a document's format version (`prismpath-root-statement/1` was a format whose bytes were canon/1 and is no longer read).

**canon/2**: the integer only profile of RFC 8785 (JCS) in which every document PrismPath hashes or signs is written: no whitespace, members in UTF-16 code unit order, strings raw UTF-8, integers within plus or minus 2^53 minus 1, no float (`prismpath.kernel.canon2`, `prismpath_rs::canon2`, vectors `prismpath/portable/conformance/canon2.json`). A document written in it says so with `"encoding": "canon/2"` (or with a format whose definition includes it, as `prismpath.core/1` and `prismpath.core-run-root/2` do), its hash is sha256 over its canon/2 bytes, and a signature over it covers the domain `prismpath.canon/2` and a zero byte before those bytes unless its format has a domain of its own. A time is an integer of microseconds (`ts_us`, `time_us`), and a float in content PrismPath hashes but did not write is refused, never converted: the caller supplies an integer of a stated unit or a decimal string (`canon.content_bytes`, `canon.FloatRefused`). JSON that is not hashed or signed (a durable run checkpoint, a sink line, the version floor file) is plain JSON (`canon.plain_loads`), and a document read that way is refused by every hashing helper. Every reader is strict: a hashed or signed document and a reading are accepted only as their exact canonical bytes (a file or a line may end with one line feed), and any other spelling is refused as not canonical (see not canonical). Layer: evidence and receipts. Not to be confused with: canon/1; the canonical reading, which is about the values a decision reads.

**enforcement point**: any place that decides under a signed policy, written PEP for policy enforcement point and never shortened to point. A governed agent's home, a gateway home, a host, a mesh node and a cFS app are each one, each of a target kind named in docs/design/spec-policy-distribution.md section 3. It verifies, stages and commits releases and reports its state. Layer: governance. Not to be confused with: the controller, which offers releases and files state records and decides nothing; the substrate, which executes what a PEP allowed.

**grant**: a sealed envelope a client carries to a gateway, naming the method and path classes it covers, under one policy hash, for at most 30 days (spec-policy-distribution.md section 13). A reading holds `grant` valid only when it verifies. Layer: governance. Not to be confused with: an attestation, which records a policy and grants nothing.

**not canonical**: the refusal of a document that reads as canon/2 but is not its exact canonical bytes: whitespace, members out of key order, a needless escape, a carriage return. It is never re-canonicalized on the way in. Registered causes: `policy:not-canonical` (101) for the core's policy image, `reading:not-canonical` (102) for a reading, `document:not-canonical` (103) for every other hashed or signed document (`canon.NotCanonical`, `durable::NOT_CANONICAL_CAUSE`); the canon/2 rule name is `not-canonical`, and the Lean cause is `Core.DocErr.notCanonical`, returned only by the strict reader `Core.readCanonical`. Layer: evidence and receipts. Not to be confused with: unreadable (a text that breaks one of the eight canon/2 rules, which is refused for that rule first).

**canonicalize**: the writer's step that turns a document a person wrote, in any legal spelling, into its canonical canon/2 bytes, keeping every other canon/2 rule (a float, a duplicate key, an integer out of range, a lone surrogate, nesting past 128 are still refused): `prismpath canonicalize FILE` (`--out`, `--in-place`, `--check`), `canon.canonicalize_document`, `canon2.canonicalize`, and their Rust, JavaScript, Go and Lean twins (`Core.canonicalize`). No reader calls it. Layer: evidence and receipts. Not to be confused with: the strict reader, which only accepts canonical bytes.

**canonical conversion**: the one function that turns a source value into a canonical value under its field's signed definition, in exact arithmetic, `field_definitions.canonical_value`. Adapters call it instead of carrying numeric semantics of their own, and frozen vectors hold every implementation to it. Layer: wire and transport. Not to be confused with: acceptance, which checks that a value is already canonical and converts nothing.

**canonical reading**: a reading in which every defined field the flow routes on holds a canonical value of its kind within its range, or is absent where its definition allows absence. The only reading the decision boundary accepts for a flow that defines its fields. Layer: wire and transport. Not to be confused with: the representative reading a decode produces, a raw source value before canonical conversion.

**catalog**: an ordered set of controls with their assessment objectives, content addressed and bound into every attestation made against it. Layer: GRC. Not to be confused with: an OSCAL catalog (an external document format this repository imports and exports), the SDK's generic "catalog criteria" (any retrievable knowledge base).

**cause**: the registered reason a decision refused, parked or escalated, carried as one byte with a frozen canonical name and a class, identical in the engine, the pack verifier, the fabric register, the kernel loader and on the wire. Layer: evidence and receipts (defined in kernel evaluation). Not to be confused with: reason (human prose), diagnostic code (authoring time static analysis), error code (an implementation return value), stop state. Also called (deprecated): the unregistered `class:detail` strings in `prismpath/hotswap/policy_pack.py`, which are registry rows now. The identifier is `cause_code` wherever a registry byte and a decoder status string are both in scope; the canonical wire field stays `cause` and carries the byte.

**cell**: a maximal set of values of one field on which every atom of the policy has constant truth, so any two values in the same cell route identically. The unit Figueroa quantization derives and the wire transmits. Layer: wire and transport. Not to be confused with: a vision grid cell (a region of a picture), a register cell (one field's typed slot in the register file), a band.

**certify**: to run a frozen corpus on one substrate and record the score against a declared subset, byte for byte. Layer: substrate execution. Not to be confused with: verify (checking a signature or a proof), validate (static analysis before anything runs), the statistical certificate that risk controlled calibration produces, an X.509 certificate.

**codebook**: the whole set of cells a policy induces, every field with its cut points and the symbol each range maps to, derived from the policy text and printed by the adoption gate before anything encodes. The quantizer's output considered as a table rather than as an act. Layer: wire and transport. Not to be confused with: the image (the decision table, not the partition), a compression dictionary, the field dictionary in a pack manifest (which names and orders fields and holds no cut points).

**codeword**: one self delimiting Zeckendorf code on the wire, ending in the unique `11` that closes it. Layer: wire and transport. Not to be confused with: symbol (the integer the codeword encodes), packet, record. Also called (deprecated): frame, in `prismpath/telemetry/zeckendorf.py` and `packed.py`.

**concentrator**: a bridge that concatenates records from many streams into one datagram so a fleet amortises the transport envelope. Layer: wire and transport. Not to be confused with: relay (which forwards without aggregating).

**condition**: the raw text after the colon on an edge, before any tier classification. Broader than a predicate: a condition may be deterministic, an error condition, an event condition, or natural language. Layer: flow authoring. Not to be confused with: predicate (only the deterministic subset of conditions).

**conformance**: the property an implementation has when it reproduces every committed vector of the frozen corpus exactly. Layer: kernel evaluation. Not to be confused with: certification (one run of a corpus on one substrate), a CycloneDX conformance score (a graded GRC field about an organization).

**connector**: the SDK base class an adapter subclasses, carrying the six ports. Layer: kernel evaluation. Not to be confused with: adapter, port.

**contract**: the interface between a flow and its workers, the fields each node must emit and their types, derived by `prismpath contract` and enforceable by the type gate. Layer: flow authoring. Not to be confused with: the adapter contract document, the cadence contract of the refresh profile, the normative spec.

**control**: a requirement from a governing framework, with assessment objectives beneath it and evidence attached to each. Layer: GRC, and nowhere else. Not to be confused with: control plane, control flow, a user interface control, a statistical control, an experimental control. This word is never used bare outside the GRC layer.

**control file**: a file or directory that governs the agent, changes what git executes or which repository, common directory, configuration, object store, remotes or ancestry git uses, or configures a local workspace tool to run a program or change where it fetches code from. The agent's hook refuses changes to control files (cause 128) and the sandbox holds them read only. The set covers `.claude/`, `.mcp.json`, `CLAUDE.md`, `CLAUDE.local.md` and `AGENTS.md` at any depth, the installed hook program, the directories and interpreter file the hook's own code loads from (the `prismpath` package directory, `sys.prefix`, every site-packages directory of the running interpreter, and the interpreter file, wherever they live), the zone index paths, every path inside the PrismPath home wherever that home lives, `.git` as a root gitdir pointer file, `.gitmodules`, under `.git/`, `.git/worktrees/*/` and `.git/modules/*/` the paths <!-- control-git-paths:begin (generated by tools/gen_control_lists.py; do not edit by hand) -->`config`, `config.worktree`, `commondir`, `gitdir`, `objects/info/alternates`, `objects/info/http-alternates`, `shallow`, `hooks/`, `info/`, `branches/`, `remotes/` and `refs/replace/`<!-- control-git-paths:end -->, and workspace tool configuration files at any depth (<!-- control-tool-files:begin (generated by tools/gen_control_lists.py; do not edit by hand) -->`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.pnpmfile.cjs`, `.envrc`, `.pre-commit-config.yaml`, `pip.conf`, `pip.ini`, `.pypirc`, `pyvenv.cfg`, `uv.toml`, `rust-toolchain`, `rust-toolchain.toml`, `.gdbinit`, `.gdbearlyinit`, `.vimrc`, `.exrc`, `.gvimrc`, `sitecustomize.py`, `usercustomize.py`, `.cargo/config`, `.cargo/config.toml`, `.vscode/settings.json`, `.vscode/tasks.json`, `.vscode/launch.json`, `.vscode/extensions.json` and `.idea/workspace.xml`<!-- control-tool-files:end -->), along with hard links to any of them and directories holding them when removed or moved. Direct Write or Edit calls targeting a file inside a workspace dependency tree (<!-- control-dependency-trees:begin (generated by tools/gen_control_lists.py; do not edit by hand) -->`node_modules/`, `.venv/`, `venv/`, `site-packages/` and `target/`<!-- control-dependency-trees:end -->) are also treated as control file writes while shell package manager installs into those trees through the per call sandbox stay allowed. Paths inside the PrismPath home are also treated as outside the workspace so reads of `authority.key` and any private key file the home holds are refused. The hook's own code must also stay outside every agent workspace, and `prismpath agent init`, `prismpath agent run` and `prismpath agent doctor` refuse or report a failure when any of those paths overlaps the workspace. Ordinary git data (`objects/`, `refs/`, `index`, `HEAD`, `logs/`) and project source and build files (`Makefile`, `package.json`, `pyproject.toml`, `setup.py`) are not control files so commits and normal project edits still work. Layer: governance. Not to be confused with: a GRC control, a protected zone of application code.

**control plane**: the category of system that decides what an autonomous system is permitted to do, as against the components that produce candidate actions. PrismPath is one of many; it is never "the" control plane and never a distinct layer. Layer: all. Not to be confused with: the build orchestration layer (the sprint and swarm machinery, which is `orchestration`, never "the control plane"), the FPGA's AXI control path, the data plane.

**corpus**: the frozen set of vectors an implementation is judged by. Always qualified when more than one is in scope: the conformance corpus, the decisions corpus, the safety corpus, the comparison corpus, the pcap corpus. Layer: kernel evaluation. Not to be confused with: a single vector, a fixture table.

**cosignature**: one root witness's signature over a root statement it checked, one canon/2 line of format `prismpath-root-witness/1` in a file of its own beside the statements file (`prismpath/ledgers/witness.py`). It proves that the holder of the witness key saw a statement with that hash, signed by that instance key, and that the statement extended every earlier one it cosigned for that signer and log. It does not prove the receipts are complete. Layer: evidence and receipts. Not to be confused with: the instance key's own signature on the root statement, a threshold of authority signatures on an envelope.

**crosswalk**: a table mapping the controls of one framework onto another so one assessment reaches several frameworks. Layer: GRC.

**ctx**: the evaluation environment a predicate sees: the outcome's fields plus the engine owned counters `visits` and `error_count`. Layer: kernel evaluation. Not to be confused with: the register file (the substrate's materialization of the same thing), the reading (the map of fields a decision is made over, which the ctx of a route decision holds).

**datagram**: the delivery unit of the transport a Facet stream is bound to, and the boundary at which a concentrated stream fails closed. Layer: wire and transport. Not to be confused with: codeword, record, reading. Also called (deprecated): packet, when the Facet sense is meant.

**decider**: the process that makes the action decision on each hook call of a sandboxed agent under `prismpath agent run`, outside the sandbox, over a unix socket the launcher binds into it (`prismpath.agent.decider`). The thin hook client inside sends one hook input per connection and reads one answer, and the decision is the same code the stdin hook runs. Layer: governance. Not to be confused with: the governor (the class the decider's receipt is written through), PEP (which says which policy is in force), the hook client (which decides nothing).

**decision**: the act of ruling on what happens next, one word for two kinds. A **route decision** picks which edge a run takes next, inside the space the action decision allows. An **action decision** allows, refuses or escalates a proposed action under the signed policy, over a reading, with a cause when it does not allow. Always say which kind when it matters, and name the kind wherever both are in scope. The centre of this dictionary: every other term is defined by its position relative to one of these. The durable record of a decision is the receipt, not the decision itself, so the act and its record are two terms, never one. Layer: all. Not to be confused with: outcome (the worker's return, which is an *input* to a route decision), receipt (the record of the decision, not the act itself), action (what an action decision rules on), reading (what a decision is made over). Also called (deprecated): verdict, in all its senses.

**deny**: the decision that an action is not authorized. A decision, not an absence of one. Layer: kernel evaluation. Not to be confused with: abstain (information absent), refusal with cause (nothing matched), park (holding on the fail safe).

**determination**: the GRC layer's word for a decision about one control, met, partially met, or not met. Kept because assessors use it and it survives into OSCAL. Layer: GRC, and nowhere else. Not to be confused with: decision (the kernel's act), finding, an SSP implementation status. Also called (deprecated): verdict; status as the headline noun, which survives only as a JSON key that assessors, fixtures and OSCAL read; "the determination doc", an off repository design document referenced at `prismpath/telemetry/README.md:8`.

**deterministic edge**: an edge whose condition begins with `when` or is one of the keyword catch alls, resolved by evaluating a predicate against the outcome fields, free and exact. Layer: flow authoring. Not to be confused with: semantic, error and event edges, which are the other three tiers.

**device_id**: the identifier of one physical board or host on a link, carried in a record so a receiver can say which device a reading came from. Layer: wire and transport. Not to be confused with: node (a step of a flow, never a device), a node index inside an image, a MAC address (which is one way to derive a `device_id`, not the term for it). Also called (deprecated): `nid`, and `node_id` where a device rather than a flow node was meant; rule 14 allows an abbreviation only for a term whose full form is in this dictionary, and `node` is not that term.

**divergence**: an intentional difference between a product file and the research file it was adopted from, recorded with its reason. A promotion must preserve every recorded divergence. Layer: tooling. Not to be confused with: drift, a difference nobody intended, which is a defect.

**edge**: a line of the form `-> <node>: condition` inside a node, the authored transition, which leads to the node it names. Document order is significant: the first true deterministic edge wins. Layer: flow authoring. Not to be confused with: a clock edge in RTL (`posedge`, `negedge`), an edge device, a graph edge in a rendering library.

**engine**: the full run loop: parse, dispatch to a worker, route, count visits, suspend, checkpoint, receipt. The Python engine is the reference for the flow language. Layer: kernel evaluation. Not to be confused with: interpreter (a table image executor with no run loop), evaluator (one evaluate call), flow interpreter (any conformant implementation of the language), kernel (the decision core), core.

**envelope**: the declared bounds a signed artifact must fit inside, checked at admission and refused rather than clamped. Layer: governance. Not to be confused with: the camera's capture envelope, the transport envelope the concentrator amortises, the pack (which the envelope constrains).

**epoch**: a sealed window of the Facet stream whose Merkle root chains to the previous one, giving total ordering and tamper evidence across time. Layer: wire and transport. Not to be confused with: a boot nonce (`prismpath-hw/esp-vision-node/WIRE.md:9`), a swap generation counter (`prismpath-hw/mesh/main/ppt_mesh.c:189`), Unix epoch seconds. Those three should be named `boot_nonce`, `swap_generation` and `unix_time`.

**escalate**: to hand a decision to something more expensive because confidence is insufficient: to a model from the embedding router, or to a person from either. Not a refusal. Layer: kernel evaluation. Not to be confused with: abstain (the act of declining, which escalation is one response to), the firmware's `escalates(node)` bitmask, which marks the nodes that trigger evidence capture and should be renamed `captures_evidence`.

**evaluator**: one call that takes a node index and a register file and returns the index of the first matching edge. The smallest unit of decision in the system. Layer: substrate execution. Not to be confused with: **assessor**, the person who anchors and verifies receipts (the persona was called the evaluator until September 2026 and was renamed because this routine is certified and cannot move).

**evidence**: in this project's own operations, the committed artifact that backs a claim (hashes, stamps, reproduction scripts). In GRC, the material that supports a determination about a control. Always qualified. Layer: evidence and receipts, and GRC. Not to be confused with: the evidence ledger (a document), an `EVD1` record (a picture behind an escalating decision, which should be named `capture`), the payload in `pending` on a suspended run (which should be named `handoff`).

**evidence ledger**: the Markdown document in which every public claim is a numbered row with its method, result, honest scope and provenance, linted by `tools/ledger_lint.py` and anchored. Layer: evidence and receipts. Not to be confused with: the Flow Ledger, the context ledger, the guard ledger, which are cryptographic structures and not documents. Never called just "the ledger".

**execution boundary** (effect boundary): where a permitted decision becomes consequential effect. Governance is consequence agnostic, meaning one authorized decision can terminate at different execution boundaries, a tool call, an in kernel XDP gate, a physical actuator, without the authority relation changing. Layer: substrate execution. Not to be confused with: actuator (the physical subtype of an execution boundary), port (the interface a component implements, not the point of effect), action (the operation that crosses the boundary).

**Facet**: the decision sufficient telemetry wire: self framing Fibonacci codes carrying quantized symbols, with per packet Merkle roots, a staleness bound, replay refusal with a named cause, and a concentrator for fleets. Layer: wire and transport. Not to be confused with: the unrelated Rust `facet` reflection crate, which is why the crates are named `prismpath-*`.

**fail safe**: the signed, most restrictive node a substrate parks on when it cannot decide: state gone stale, a swap in flight, a normal it does not hold. Layer: substrate execution. Not to be confused with: a default edge (an authored catch all), an abstention.

**field**: a named value a predicate can test. The one term that survives every layer unchanged: authored, evaluated, partitioned, compiled to a register, ordered on the wire. Layer: all. Not to be confused with: a C struct field, "in the field" meaning a deployment.

**field definition**: a `field.<name>` front matter line giving a field's kind (`int`, `fixed`, `bool`, `category`) and, as the kind takes them, its range, scale, unit, rounding and whether it may be absent. Part of the policy text, so it is bound by whatever hash or signature covers the policy. Layer: flow authoring. Not to be confused with: an `@emits` type token, which the analyzer cross checks and which binds nothing; the field dictionary of a pack manifest; the `field_declaration` lint.

**Figueroa quantization**: the map from a policy's text to the cells of each field that can change a decision, so a reading can be sent as one symbol per cell and still route identically. Proven decision preserving in Lean 4 within a declared domain. Layer: wire and transport. Not to be confused with: Facet, which is the wire that carries the result.

**finding**: a diagnostic PrismPath emits about an authored flow, with a stable code and a severity. Layer: flow authoring. Not to be confused with: a scanner finding, which is an *input fact* PrismPath ingests in the GRC layer and must be called a scan result.

**fixed field**: a field defined with kind `fixed`, whose canonical value is an integer counting units of one over its scale, and whose rounding mode decides which comparisons a policy may make on it. Layer: flow authoring. Not to be confused with: a float, which Level M does not have; fixed point arithmetic inside firmware.

**floor**: a bound below which a decision is refused rather than degraded. Always qualified: version floor, confidence floor, suite class floor, statutory floor, power floor. Layer: varies with the qualifier. Not to be confused with: any use of bare "floor", which is banned. Several floors of the governance layer share the word and are kept apart by their qualifier, never renamed into one another: the **action floor**, the install set whose allows hold in every state of a PEP (spec-policy-distribution.md section 21), which is never called the floor; the **manifest floor**, the signed record of the policy manifest an agent home last recorded and its generation, so that a home cannot lose a manifest or have an older one put back (`prismpath agent init --reset-floor` is the one way out of one that does not verify); the **version floor**, the persisted highest policy version a policy host accepted, so a hot swap cannot roll back (`prismpath/hotswap/policy_host.py`); and the **time floor**, the highest `not_before` of any envelope a PEP verified, below which its own time never falls (T1). Each is a lower bound kept durably so a later state cannot go back past it, and none of them is a confidence floor.

**flow**: the authored Markdown document that holds a decision structure. The source artifact of everything else. Layer: flow authoring. Not to be confused with: graph, image, pack, policy, which are the same artifact at later stages; control flow.

**flow manifest**: the signed metadata of an authored flow document, the sha256 of its text with line endings read as LF, its name, a monotonic version, its field dictionary when it defines one, the authority key's identity and the time, kept as `<flow>.manifest.json` with its signature in `<flow>.manifest.sig`. It is how the authority authorizes a flow that has no table image, and `run --require-authorization` refuses a flow without a valid one, with a registered cause. Layer: governance. Not to be confused with: manifest, which is a pack's and covers a compiled image; a provenance manifest.

**flow interpreter**: a conformant implementation of the flow language, judged by the frozen corpus. Four exist: Python, JavaScript, Rust, Go. Layer: kernel evaluation. Not to be confused with: kernel (the decision core every enforcement point runs), interpreter (a table image executor, which is always qualified as such where a flow interpreter is also in scope), engine (the Python run loop around the reference flow interpreter). Also called (deprecated): kernel, in this sense.

**fragment**: see match action fragment for the language sense. As a wire term, a fragment is a piece of an oversized payload on the first hop, reassembled by the receiver. Layer: wire and transport. Not to be confused with: the match action fragment, sub frame (the same operation on the second hop). One of these two senses must go; see section 6.

**gate**: a machine check that decides whether work may proceed, in CI or at admission. Layer: tooling. Not to be confused with: `gate_id`, which names a *governed decision point* in an attestation and should be renamed; the type gate; a logic gate; the `gate=` annotation argument.

**governor**: the one class, `prismpath.onion.governor.Governor`, through which the agent's hook, its MCP proxy, its egress proxy and the gateway write the receipt of a decision before they act on it. Given a reading, it makes the reading's canonical bytes, asks the policy and appends the receipt to the session's receipt journal. Given a decision its caller made, as the hook gives it, it appends the receipt. Either way it answers only once the receipt is durable. When the receipt cannot be written the answer is a refusal and nothing is forwarded. The egress proxy on an action floor allow, the hook and the MCP proxy on a floor escalation past its signed rate, the per call sandbox, the launcher, the kernel network edge and the cFS app do not call it. Layer: governance. Not to be confused with: guard, the safety floor over text; PEP, which says which policy is in force; the controller, which offers releases.

**graph**: the parsed, in memory form of a flow: nodes, edges, annotations, start. Layer: kernel evaluation. Not to be confused with: flow (the source text), the rendered Mermaid picture, a rendering library's graph model.

**guard**: the deterministic safety floor whose policy grammar has no verb for permitting, so layering can only ever restrict. Layer: governance. Not to be confused with: `arch_guard` (a CI architecture check), "guard rails" used loosely for deterministic edges, a runtime bound check.

**heartbeat**: the signed state record a PEP sends at least every 30 seconds, and after every transition, so the controller can tell which release each PEP holds and file a finding when it is the wrong one (spec-policy-distribution.md section 15). Its event is `beat` when nothing changed. It reports and decides nothing. Layer: governance. Not to be confused with: the orchestration's heartbeat, the age of a sprint run that Mission Control shows, which is unrelated; a receipt.

**holder**: a directory that holds a control file: the workspace root, `.git`, the directory of a hook program, a directory with a `CLAUDE.md` below it (`DiskFacts.holder` in `prismpath/agent/classifier.py`). A change that removes or moves a holder is a control change and is refused like one, while writing into a holder is decided by the file written. Layer: governance. Not to be confused with: control file (what the holder holds), the holder of a key (whoever has its private half), a zone.

**hop**: one link in the bench topology, named for the specific segment it is. Always qualified when more than one exists. Layer: wire and transport. Not to be confused with: a routing hop count, a Wi-Fi SSID that happens to be called `prismpath-hop`, a relay device.

**host**: the application or daemon that owns a governed decision boundary, principally the PolicyHost that verifies and admits a pack. Layer: governance. Not to be confused with: the development workstation, a network address, the host relay. Those three are spelled workstation, address and host relay.

**hot swap**: replacing the live policy without rebuilding the system, after its signature, envelope and version floor are checked, flipping atomically and writing one audit event either way. Layer: governance. Not to be confused with: compare and swap, a pointer swap (the mechanism), a button driven table selection in a demo.

**image**: the compiled Level M table: header, atoms, nodes, edges, programs, optional colors. A few hundred bytes, identical on every substrate. Layer: substrate execution. Not to be confused with: a camera image, a register file, an FPGA bitstream, a container image. Also called (deprecated): table, used alone.

**information point**: a source of evidence about a change that the policy does not trust to decide, supplying reading fields and never a verdict, a cause or a rule, and never shortened to point. An information point that cannot answer reads each of its fields at its restrictive value. The Engine Interface is `prismpath.ports.information.InformationPoint`, and Context Cloud is the information point that supplies `zone_reach`, from the edit itself in both directions. It does not allow an edit on Context Cloud's general reading: when every question its rules put about the edit is answered `no`, that answer is kept as evidence and `zone_reach` reads `unknown` (`general_none_not_trusted`), because each round of review found edits that reading answers `no` and that do reach protected code. It reads `none` in exactly two ways, an edit that leaves the source text identical (the old and new texts, decoded as Python decodes source, are the same text character for character, since a program can read its own line numbers and text, so a blank line or a comment is a difference) and an edit confined to the test roots of a held test_roots statement. The general reading answers `no` when no call the edit adds or changes and no function it changes reaches the protected code along a call Context Cloud follows, through a function code runs without naming it (a function read as a value anywhere or named by a text, a scope that holds a lambda or a generator expression, a special method, a protocol method, a generator, a decorated function, an override an outside base may call), through the top level code an import runs, through any function of the name a call looks up on an object or module that may be of another class or replaced, or through a name it cannot resolve. Data flow, outside code that keeps a value and calls it later, outside code that imports project code on its own, and writers that do not hand it the new text are outside that. Whenever a question cannot be put or answered it reads `unknown`, with a reason from a closed list on the journal line, as for a local git write or mutation when a zone information point is set (`git_writes_unnamed_paths`, leaving no declared zone and read-only git unchanged), a node or name of the edit its reader has no rule for, an unresolved call in a forward `no` answer's reach or one not tied to outside code in the protected code's reach, a construct or call that may run an implicitly run function that reaches the protected code, a call of outside code that is not known pure, whatever it is handed, an engine that disagrees about a call whose other target leads the widened reach to the protected code, or any indexed file that changed on the disk (a `none` rests on every one, named by one digest) or a new one the index does not hold. Another engine's different target at a call in a `no` answer's reach is walked as one more possible edge until nothing is added, and when the protected code stays out of that widened reach the disagreement is kept on the journal line and Context Cloud's answer stays `no`. The journal line of a `none` records how many questions it asked. Layer: governance. Not to be confused with: policy enforcement point, which decides, and is also written PEP; connector, the SDK base class of an adapter.

**install ceiling**: the ceiling, the install set signed by install keys that says what no release may allow and carries the reading domain, installed with `--install ceiling` (spec-policy-distribution.md section 21, CL1 to CL8). A PEP that holds one refuses a release that is not inside it (`dist:above-ceiling`) and lapses an active release a new ceiling is below. Layer: governance. Not to be confused with: the action floor (what is always allowed), the fallback policy (what decides when no release is active), the envelope (the declared bounds an artifact must fit).

**instance key**: the Ed25519 key a deployment signs its root statements with, generated by `prismpath ledger keygen` and kept on the deployment, private half mode 0600. It attests what the deployment recorded and never authorizes policy. Its key id is the sha256 of its raw public key and the first 16 hex characters of that id are its fingerprint. Layer: evidence and receipts. Not to be confused with: the authority key, which a host and `run` refuse to accept as an instance key.

**instruction**: the prose inside a node, handed to the worker verbatim. The engine never interprets it. Layer: flow authoring.

**interpreter**: a table image executor: given a node and a register file, walk the edges and return the node the first matching edge leads to. Layer: substrate execution. Not to be confused with: engine, evaluator, flow interpreter (a conformant implementation of the flow language, which runs a flow rather than a table image), kernel, a third party WebAssembly interpreter used as a comparator.

**inventory**: the product inventory: the rules that say what may be in the product and what never enters, and the lock that enumerates every classified path with its research source and adopted revision. A path the rules match but the lock lacks is unclassified until a reviewed lock update names it. Layer: tooling. Not to be confused with: manifest, which is the signed pack's manifest and nothing else.

**journal**: the durable form of the epoch store: every state change written to disk in a fixed order, replayed in a fixed order at every start, and every interruption reported by name rather than repaired silently. Layer: wire and transport. Not to be confused with: the evidence ledger, the audit log, the chain of roots the journal persists.

**journal line**: one line of a run's `journal.jsonl`, the record of one decided reading with its receipt and the extras the run store allows. It carries its format, `prismpath.journal-line/1`, beside its index, reading and receipt. A line with no format member was written before journal lines were versioned and reads as it always did, so an earlier run verifies, seals and exports unchanged. A line that names any other format is unverifiable and is refused. One reader, `prismpath.ledgers.journal_reader`, parses every journal line. Layer: evidence and receipts. Not to be confused with: journal, the durable form of the epoch store; the receipt, which is the core receipt a line holds; an outcome line, which has its own format and its own file.

**kernel**: the decision core every enforcement point runs the same way: the cause registry, canon/2, the core decision of one reading under a signed `prismpath.core/1` image, and the policy manifest, which `prismpath/kernel/` holds and the Rust, Go, JavaScript, C, eBPF and Lean implementations are held to by the conformance corpora and the differential harnesses. Layer: kernel evaluation. Not to be confused with: flow interpreter (a conformant implementation of the flow language, which this word named until the owner's decision of 2026-12-09; the reference one still lives in the same package), the Linux kernel (always spelled in full), the Lean proof kernel, the decision kernel's C interpreter.

**keyframe**: under the refresh profile, an ordinary Facet frame sent on a cadence so staleness is bounded; byte identical to any other frame. Layer: wire and transport. Not to be confused with: the vision bench's `KEY3` record, which carries a full JPEG and is the most expensive object on the link. One of these two must be renamed; see section 6.

**lapse**: a PEP's move off its active release when that release no longer stands, at its expiry, when its freshness runs out, by a revocation or by a ceiling it is above (spec-policy-distribution.md sections 9, 12 and 21). After a lapse the fallback policy decides when there is one, and otherwise every request is refused with `dist:policy-lapsed` but for one the action floor allows. The lapse is written in the PEP's record and reported as the `lapsed` event. Layer: governance. Not to be confused with: a rollback (a signed return to an earlier release), an abort (dropping a staged release), expiry of a grant.

**Level M**: the match action fragment, the decidable subset of the predicate language that every substrate can execute. Layer: kernel evaluation. Not to be confused with: P0, P1 and P2, which describe how much of a flow runs without a model. The two are different axes and POSITION section 6 insists on keeping them apart.

**lockfile**: the committed embeddings and embedder identity for every semantic condition of a flow, making semantic routing reproducible bit for bit and promoting P2 to P1. Layer: flow authoring. Not to be confused with: a dependency lockfile, a mutex, a corpus freeze hash. Never called just "the lock".

**lowering**: the parse time rewrite of every decimal literal compared with a fixed field into its canonical integer, exact, and refused when the literal is off the field's grid or outside its range. Every flow interpreter lowers, or refuses a flow with a fixed field. Layer: flow authoring. Not to be confused with: compiling a flow to an image; desugaring a chained comparison.

**manifest**: the signed metadata of a pack: image hash, field dictionary, version, envelope identity, WCET bound, key identity. Layer: governance. Not to be confused with: a flow manifest, which authorizes a flow document that has no image; a provenance manifest (evidence and receipts), a packaging manifest. All three are always qualified.

**margin**: the gap between the best and second best similarity score from the embedding router. The confidence signal escalation is keyed to, not the raw score. Layer: kernel evaluation.

**match action fragment**: the decidable subset of the predicate language, boolean combinations of field against constant comparisons, membership in literal lists, and bare truthiness. Compiles exactly to a match action table. Layer: kernel evaluation. Not to be confused with: a link layer fragment. Also called: Level M. Never called just "the fragment" in a document that also discusses the wire.

**Mission Control**: the one local console of PrismPath, a loopback server and page with three interfaces, one for each person it serves: authoring for the process owner, operating for the operator and auditing for the assessor. It runs in one of two postures, full, and read only, which mounts no route that changes anything and leaves the auditing interface complete. Every request carries the launch's session, and every action it takes is an event in its own audit log. Layer: surface. Not to be confused with: the orchestration layer it can drive, the collector it reads a feed from.

**nested sandbox**: a per call sandbox run inside the agent's own sandbox under `prismpath agent run`, through `prismpath.agent.sandbox_hook.Nested`. The launcher measures once at start whether nesting works on the host, and where it does not, every shell command is refused with cause 129 rather than run unconfined. Layer: substrate execution. Not to be confused with: the agent sandbox (the outer one the whole agent runs in), the per call sandbox run directly by the stdin hook.

**node**: one step of a flow: a heading, its instruction, and its ordered edges. An edge leads to a node. Layer: flow authoring. Not to be confused with: a hardware node (always "device" or "board"), a predicate AST node, a code node (which is a flow node with a code worker), a log host field, target (the kind of enforcement point). Also called (deprecated): target, for the node an edge leads to. The flow grammar's edge line, the `.ppt` image layout and its walkthroughs, the eBPF and C structs, the conformance corpora and the receipt keys keep the word `target` for that node, because they are certified or compared byte for byte and do not move for a rename.

**normal**: the anchored baseline a camera's readings are measured against, identified on the wire by a sixteen bit identifier and replaceable only under its own policy. Layer: substrate execution. Not to be confused with: the adjective "ordinary", which must be spelled differently in any document that uses this noun. Also called (deprecated): background, reference, baseline.

**obligation**: a contractual or regulatory duty that resolves to a set of controls. The "why you must" above the "what you do". Layer: GRC. Not to be confused with: control, requirement.

**onion**: the layer of `prismpath/` that holds the security and observability code the Python enforcement points depend on, namely keys, the envelope, trust, verification, the PEP machine, the receipt journal, roots, the governor and the guard. It is the third of six layers named in `tools/arch_guard.config.json`, which assigns each file to one. It imports the kernel and the ports and nothing from the adapters or surfaces. Layer: governance and evidence and receipts. Not to be confused with: the guard onion, the layered design of the safety floor in docs/design/spec-guard-onion.md.

**operator**: the person who runs a deployment day to day: monitors, swaps and attests policy, authors short lived changes, reads the trail. One of the four personas. Layer: surface.

**orchestration**: the build loop that decides which unit of work runs next and collects what came back: the sprint and swarm machinery in `prismpath/orchestration/`. A fallback for an organisation with no orchestrator of its own, never required by the format. Layer: surface. Not to be confused with: the control plane (the category PrismPath belongs to, which is about what a system is permitted to do rather than what runs next), Mission Control (the console that can drive orchestration), the engine's run loop over one flow. Also called (deprecated): "the control plane", for this machinery.

**outcome**: what a worker returns for one node: a text and a set of fields. The *input* to a routing decision, never its result. Layer: kernel evaluation. Not to be confused with: decision, stop state, the actuator's answer on the wire (which is an action result).

**overlay**: a short lived policy pack that names the policy of record it temporarily overrides, so `attest` can show both. Layer: governance. Not to be confused with: an FPGA overlay (a bitstream), which is always spelled bitstream.

**P0, P1, P2**: portability levels describing how much of a flow the general engine runs without a model. P0 needs none; P1 has semantic edges all pinned in a lockfile; P2 needs the full engine. Layer: flow authoring. Not to be confused with: Level M, which is a fragment inside P0 and a different axis.

**pack**: the signed distribution unit: the byte identical image, a detached signed manifest, and the signature. Layer: governance. Not to be confused with: bit packing into words, the `packing` profile, a C struct packing attribute, a content pack. The bit packing verb must be renamed; see section 6.

**pack SBOM**: a CycloneDX software bill of materials for a signed pack, stated from its verified manifest: the image as a data component with its SHA-256, the version, the signing key, the envelope, the WCET bound and the field dictionary, and the authored flow's hash when the pack recorded one. Written only for a pack that verifies and only when the CycloneDX schema accepts it, and the same document for the same pack (`python -m adapters.compliance.emit --pack-sbom`, run from a clone of the repository: the compliance adapter is not in the pip package, beside the compliance adapter's OSCAL and CycloneDX attestation output). Layer: evidence and receipts. Not to be confused with: the SBOM a delivery tool generates for the software it packages, which does not describe a policy, or the manifest itself, which is the signed source of truth the SBOM restates.

**packet**: the transport unit a Facet stream is carried in, over which a Merkle root commits. Layer: wire and transport. Not to be confused with: a network packet that is itself the subject of a decision, as in the eBPF classifier. That one is "the classified packet", spelled in full.

**park**: to hold on the signed fail safe rather than decide, because the state the policy needs is stale, absent or in flight. Always leaves a cause in the `state` class. Layer: substrate execution. Not to be confused with: abstain, refuse, deny. Also called (deprecated): hold.

**PEP**: see enforcement point.

**per call sandbox**: the sandbox one allowed shell command runs in, built from the bash role sandbox profile of the policy in force, with bubblewrap or Landlock on Linux (`integrations/governed_harness/sandbox.py`, `prismpath.agent.sandbox_hook`). It confines a call and decides nothing, and the hook's receipt names the profile it ran under. Layer: substrate execution. Not to be confused with: the agent sandbox, which confines the whole agent process tree under `prismpath agent run`; nested sandbox, a per call sandbox inside the agent sandbox; the governor.

**persona**: one of the four people a deployment is organised around: process owner, engineer, operator, assessor. The CLI groups its commands by them and the docs are indexed by them. Layer: surface.

**policy delivery assessment**: the compliance adapter's assessment of a signed pack as a host received it (`python -m adapters.compliance.assess_policy_delivery`, run from a clone of the repository: the compliance adapter is not in the pip package), against NIST SSDF and the Cyber Resilience Act's Annex I. It runs every check itself on the deployed directory, never writes to it, and maps the checks to a short curated list of requirements with the boundary set to the policy artifact. A requirement the checks reach in part is partially met with the unreached part written out, one they do not reach is not assessed, and a failed check makes every requirement resting on it not met. Layer: GRC. Not to be confused with: a conformity assessment under the Regulation, or an attestation of the organization's SSDF conformance, neither of which it is.

**policy manifest**: the one signed file, `<name>.policy.md`, that says what a release of a policy is: the rules source and the image it compiles to by path and sha256, the side files the image is read with (egress hosts, zones, routes and so on) each by path and sha256, the limits, and the terms of the release (stream, seq, targets, validity, widens, replaces). Its body is prose and the one rule `-> refuse_135: always`, so it parses as a flow and `prismpath authorize sign` signs it (SPEC.md section 10). `prismpath policy manifest check` verifies it, and `prismpath dist seal --manifest` seals one release per target from what that check verified, each envelope naming the manifest by `manifest_sha256`. Layer: governance. Not to be confused with: a flow manifest (`<flow>.manifest.json`, the signature beside any signed flow, which signs this file too), a pack manifest (`ppt-pack/1`), a manifest of exported files.

**policy of record**: the authored decision structure a deployment is actually governed by, as against an overlay or a test pack. Layer: flow authoring. Not to be confused with: "policy" used loosely for the compiled image, for a competitor's rule file, or for a severity setting.

**port**: an interface the core owns and the outside world implements, written in the core's own vocabulary. Six exist: Ingestion, Retrieval, Adjudicator, Action/Sink, Attestation, Deferral. The engine's own interfaces in `prismpath/ports/` are called Engine Interfaces, a second set listed in docs/design/architecture.md section 5. Layer: kernel evaluation. Not to be confused with: a network or serial port, an RTL port, or "port" as a verb meaning reimplement. The verb is fine; the noun is reserved.

**posture**: the assessed state of a boundary: a set of facts with their provenance. Layer: GRC. Mission Control also says posture for its own two modes, which its entry defines. Not to be confused with: the resident node of a stateful selector, which has its own entry; the eBPF selector says `resident_node` now, and the RTL and the frozen selector corpus keep the old spelling because they are certified and do not move for a rename.

**predicate**: the restricted, side effect free expression after `when`, evaluated against the ctx. Total by construction: an impossible comparison is unsatisfied, never an error. Layer: kernel evaluation. Not to be confused with: condition (the broader raw string), guard.

**PrismPath home**: the directory (`<config>/prismpath/agent`, mode 0700) that holds the authority and instance keys, the recorded policy and its attestation, the signed zone file, the PEP store for a stream home and the session runs. It must stay outside every agent workspace: `prismpath agent init` refuses to create it inside a workspace, `prismpath agent run` refuses to launch when the home and workspace overlap and never binds the home read write, `prismpath agent doctor` reports an overlap as a failure with the same message, and the hook treats every path inside the home it runs from as a control path and outside the workspace so writes into it and reads of key material are refused wherever the home lies. Layer: governance. Not to be confused with: the operating system user home directory (`$HOME`), the agent workspace, the sandboxed private tmpfs home (`/home/agent`).

**process owner**: the person who authors and tests the policy of record. One of the four personas. Layer: flow authoring.

**profile**: an optional Facet capability that becomes normative when declared: spiral packing, refresh, concentrator, receipt streams. Layer: wire and transport. Not to be confused with: a sandbox profile, an organization profile, the predicate profile returned on escalation (which should be named `atom_truth`).

**program**: the per edge sequence of stack machine words that folds atom results into a boolean. A part of an image, never the whole. Layer: substrate execution. Not to be confused with: the flow, the image, a running process.

**promotion**: the reviewed integration of one research revision into the product, decided path by path against the adopted version, the proposed version and the current product version. It happens only on request or within an approved product release, stages a branch for review, and stops with nothing written when any path conflicts. Layer: tooling. Not to be confused with: synchronization, which the product never does automatically in either direction.

**provenance**: the cryptographic binding of an artifact to what produced it. Layer: evidence and receipts. Not to be confused with: the static dataflow check that a `when` edge reads a field some node declares emitting, which is a lint and should be named `field_declaration`.

**quantizer**: the component that derives each field's cells from the policy text and maps a reading to its symbols. Layer: wire and transport. Not to be confused with: the codec, which turns symbols into codewords.

**reading**: the map of field names to values a decision is made over. It is produced either by a measurement of the world (a sensor, a packet, a telemetry stream) or by the classifier and the information points describing a proposed action. Each field has a domain, the values it may take, and a restrictive value, the one it reads when its producer cannot answer and the one that makes a rule that allows on it least likely to hold. A reading of the governed agent carries every field its policy defines; a reading on the wire is the unit Figueroa quantization consumes. Layer: kernel evaluation. Not to be confused with: record (the framed bytes that carry a reading on a link), event, sample, frame, side input (a file the policy is read with, not a field of a reading).

<!-- reading-fields:begin (generated by tools/gen_reading_fields.py; do not edit by hand) -->
The fields of the governed agent's reading, each as its producer declares it (prismpath/agent/fields.py and the information points through prismpath/information/catalog.py).

| field | kind | values | producer | restrictive value | when absent | since classifier version | meaning |
|---|---|---|---|---|---|---|---|
| `classifier_version` | int | `3` | the classifier, from the call's text | none, every reading holds it | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | the classifier's version, which a starter bounds with min and max to the version it was made for |
| `tool` | category | `list_dir`, `read_file`, `write_file`, `delete_path`, `run_command`, `git`, `connect`, `unknown` | the classifier, from the call's text | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | the tool the call uses |
| `path_scope` | category | `none`, `workspace`, `outside`, `unknown` | the classifier, from the workspace on the disk | `unknown` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | the worst path the call names, which is none, inside the workspace, outside it, or not read |
| `path_in_toolchain` | bool | `false`, `true` | the classifier, from the workspace on the disk | `true` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | a named path resolves into a toolchain directory (/usr, /opt, /etc and the language toolchains under the home directory) |
| `path_control` | bool | `false`, `true` | the classifier, from the workspace on the disk | `true` | refused at the system boundary as route:contract-violation, since the classifier gives it on every reading | 1 | a named path is one of the agent's own controls (.claude/, .mcp.json, .git as a file, .gitmodules, git control paths under .git/, .git/worktrees/*/ and .git/modules/*/ such as config, config.worktree, commondir, gitdir, objects/info/alternates, objects/info/http-alternates, shallow, hooks/, info/, branches/, remotes/ and refs/replace/, workspace tool configuration files at any depth such as .npmrc, .yarnrc, .yarnrc.yml, .pnpmfile.cjs, .envrc, .pre-commit-config.yaml, pip.conf, pip.ini, .pypirc, pyvenv.cfg, uv.toml, rust-toolchain, rust-toolchain.toml, .gdbinit, .gdbearlyinit, .vimrc, .exrc, .gvimrc, sitecustomize.py, usercustomize.py, .cargo/config, .cargo/config.toml, .vscode/settings.json, .vscode/tasks.json, .vscode/launch.json, .vscode/extensions.json and .idea/workspace.xml, direct Write or Edit targets inside workspace dependency trees node_modules/, .venv/, venv/, site-packages/ and target/, CLAUDE.md, CLAUDE.local.md, AGENTS.md, the program its hook runs, or a directory that holds one) |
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
| `session_protected_changes` | category | `none`, `some` | the session's own receipts (prismpath/agent/session_state.py) | `some` | read as its restrictive value | 2 | this session already made a change whose zone_reach was not none |
| `session_shell_runs` | category | `none`, `few`, `many` | the session's own receipts (prismpath/agent/session_state.py) | `many` | read as its restrictive value | 2 | the shell commands this session already ran, none, few (below 20) or many |
| `edit_kind` | category | `comment`, `docstring`, `annotation`, `code` | the `parse` information point | `code` | read as its restrictive value | 3 | what an edit to a Python file is, a comment, a docstring, an annotation or code, read from the file's text before and after it |
| `behaviour_preserving` | bool | `false`, `true` | the `parse` information point | `false` | read as its restrictive value | 3 | the edit changes no behaviour of the file it edits, decided from the file's text alone |
| `tests_pass` | category | `true`, `false`, `not_run` | the `tests` information point | `false` | read as its restrictive value | 3 | whether the project's own test command passes on a scratch copy of the project with the edit applied, or not_run when the information point was not asked to run it |
| `touches_protected` | bool | `false`, `true` | the `cc_graph` information point | `true` | read as its restrictive value | 3 | a changed line of the edit lies inside a protected function, in the old file or the new |
| `adds_protected_reference` | bool | `false`, `true` | the `cc_graph` information point | `true` | read as its restrictive value | 3 | the edit adds a reference that resolves to a protected function, or to one on a call path with the protected set in either direction |
| `cc_certainty` | category | `none`, `likely`, `certain`, `unknown` | the `contextcloud` information point | `unknown` | read as its restrictive value | 3 | Context Cloud's own answer about the change before the policy's requirements are applied |
| `cc_engine_agreement` | int | `0` to `63` | the `contextcloud` information point | `0` | read as its restrictive value | 3 | how many engines other than Context Cloud agree with its answer |
| `cc_engine_disagreement` | int | `0` to `63` | the `contextcloud` information point | `63` | read as its restrictive value | 3 | how many engines disagree with Context Cloud's answer |
<!-- reading-fields:end -->

**receipt**: the durable per decision record: what decided, what it decided, under which policy version, at what time, with the cause byte if it refused, parked or escalated. The artifact the whole dictionary is written to serve. Each receipt is a leaf of its audit log's Merkle tree, and a root statement signed with the deployment's instance key binds it to the deployment that wrote it; a receipt `run` writes names the flow's hash and the flow manifest in force, or says the flow ran unauthorized. Layer: evidence and receipts. Not to be confused with: audit event (an administrative action), row (an evidence ledger entry), record.

**reconciling**: the state of a PEP whose own record is durable while its runtime may still run another release, because the last runtime step of a commit, a rollback, a lapse or an install failed (spec-policy-distribution.md section 9.5, C6 to C14). The action floor still answers, the fallback policy decides once the runtime is withdrawn, and the state lasts until a try succeeds or the PEP is provisioned. The release the record names is the held release and the one the runtime may run is the running release. Layer: governance. Not to be confused with: reconcile, the verb the adjudicate entry asks for where two human label sets are compared.

**record**: a magic tagged, fixed layout struct on a link. Layer: wire and transport. Not to be confused with: reading (its payload), receipt, a compliance record, a route log entry.

**refusal cause**: why a decoder rejected a frame outright, as a status string of its own: `receipt-truncated`, `receipt-field-mismatch`, `receipt-invalid-cause`, and `ok` when it did not. Never one of the registry's names: a registered cause explains a decision, a refusal cause explains why there was no decision to read. The identifier is `refusal_cause`, and a decode returns it as the named half of its result beside the receipt. Where a refusal is exactly one of the strict decode causes (`wire:no-terminator`, `wire:dangling-codeword`, `wire:codebook-mismatch`) the result also carries that registry code under `cause`, beside the status string and not in place of it; a refusal that matches none carries no `cause`. Layer: wire and transport. Not to be confused with: cause (the registered byte, which the same decode returns under `cause_code`), reason (prose for a person), the `wire:` class of the registry, whose codes are decisions a receiving substrate made and did receipt.

**refuse**: to decline to act and say why with a registered cause. In this system a refusal is a decision and carries a receipt; it is never silence. Layer: kernel evaluation. Not to be confused with: abstain, deny, park. Also called (deprecated): reject.

**register**: one field's typed slot in the substrate's register file, `(type, i32)`. The compiled materialization of a field. Layer: substrate execution. Not to be confused with: the cause registry, a plugin registry, a pre registered study, an FPGA shift register. Also called (deprecated): "register image" (`prismpath-hw/TABLE_FORMAT.md:103`), which should be "register file".

**relay**: a device that forwards records between links without aggregating them. Always qualified when more than one exists: the air relay, the host relay. Layer: wire and transport. Not to be confused with: the concentrator (which aggregates), the air gap courier (which should be named courier).

**release**: every sealed envelope that shares one stream, one `seq` and one policy hash. A PEP commits a release whole or not at all. Layer: governance. Not to be confused with: a product release (a published version of PrismPath, the owner's decision after acceptance), a candidate.

**resident node**: the node a selector is currently sitting on, persisted across evaluations so the next decision starts from where the system already is. The identifier is `resident_node`, and the state that holds it is the resident state. Layer: substrate execution. Not to be confused with: posture (the GRC term, which is an assessed state of a boundary and never this), a start node (what an image declares), the fail safe (where a selector parks when it cannot decide). Also called (deprecated): posture, which the eBPF selector no longer says; the RTL and the certified corpora still carry it and do not move for a rename.

**root statement**: a deployment's signed statement of a log's Merkle root (the RFC 6962 tree, `prismpath-root-statement/3`; a `/2` statement, over the retired tree, is refused as `old_merkle_scheme`), giving the root, how many leaves it covers, the hash of the statement before it, the time, the instance key's identity and the policy in force, signed with the instance key and kept one per line beside the log (`run.audit.jsonl` beside `run.audit.roots.jsonl`). A receipt verifies offline through its inclusion path to the root a statement signed (alone, from a bundle the reader was handed, by `trail --verify-bundle`), and a chain of statements shows a shortened log, a rewritten receipt, a removed statement or a foreign key. It attests and does not timestamp; anchoring the statement's hash adds the time a third party saw it. Layer: evidence and receipts. Not to be confused with: seal, closing an epoch, which a journal with an instance key follows with a root statement; anchor; a checkpoint, the saved state of a resumable run; the bare Merkle root, which says nothing about who computed it.

**root witness**: an outside party with its own Ed25519 key that cosigns a deployment's root statements, each only when it extends the last one it cosigned for that signer and log, by a higher `seq`, no fewer leaves and an RFC 6962 consistency proof (`prismpath/ledgers/witness.py`, format `prismpath-root-witness/1`). A deployment that later shortens or forks its log cannot get the root witness to cosign the new story. It is optional and additive and writes nothing into the statements. Layer: evidence and receipts. Not to be confused with: witness (anything that makes a claim checkable by observation, always qualified), anchor (a timestamp from a third party), the instance key.

**route**: the outcome of routing, the one node a route decision picked for one reading. Layer: kernel evaluation. Not to be confused with: the node an edge leads to (the same node named as a part of the flow rather than as the result of deciding), band (the spiral range whose members all take one route), path (the sequence of routes a run walks). A field that stores the node an edge leads to is named for the node; a value that holds what routing produced is `route`. Also called (deprecated): band verdict, next_node, verdict, chosen.

**route table**: the gateway owner's ordered list of path patterns and the class each names (`gateway.routes`, prismpath/gateway/reading.py). The gateway's classifier reads a request's `path_class` through it, and a path no entry matches reads `other`. Any change to it is a widening. Layer: governance. Not to be confused with: a route (an edge a decision takes), the routing class of causes.

**row**: one numbered claim in the evidence ledger, with its method, result, scope and provenance. Layer: evidence and receipts. Not to be confused with: a conformance case (a vector), a sensor line (a reading), a ledger entry, an atom.

**rule**: one line `-> <outcome>: <condition>` of a rules source, compiled to one `{target, when}` entry of a `prismpath.core/1` image, where the image format keeps the frozen key `target` for the outcome. The outcome is allow, refuse with a registered cause, or escalate with one, and the first rule whose condition holds makes the action decision. Layer: flow authoring. Not to be confused with: an edge of a flow (the same line shape, but it leads to a node), target (the kind of enforcement point), a naming rule of this dictionary, the widening rule.

**rules source**: the readable Markdown form of a core policy image, a `.rules.md` file (SPEC.md section 9). `prismpath policy compile` turns it into the image's canonical bytes and `prismpath policy render` writes it back. The flow parser refuses one. Layer: flow authoring. Not to be confused with: a flow, whose nodes and edges the engine walks; the image, which is what is signed and decided.

**run**: one traversal of a flow from its start node to a terminal, a refusal, a suspension or the step bound. Layer: kernel evaluation.

**seal**: to close an epoch and commit its blocks to a Merkle root. Layer: wire and transport. Not to be confused with: anchor (which timestamps a root), receipt sealing in kernel (which should be named `emit_receipt`).

**selector**: a policy whose resident state persists across evaluations, so the decision depends on where the system already is. Layer: substrate execution. Not to be confused with: a CSS or DOM selector. Also called: resident FSM, stateful policy; pick one.

**sensor**: a physical transducer producing field values. Layer: substrate execution. Not to be confused with: a policy named `sensor_interlock` in the comparison corpus.

**session**: the random token one launch of Mission Control mints, written owner only to the state directory and into the page it serves, and carried by every request to its API. The audit log names it by its fingerprint, the first sixteen hex digits of the token's sha256, never by the token. Layer: surface. Not to be confused with: a kept feed session (a collector connection's run of seals, which has its own id), the planner's chat session.

**side input**: a file or a value that a policy image is read or enforced with and that is not in the image: the egress hosts, the zones, the gateway routes, the identity files, the net destinations, the process limits, the toolchain directories. A policy manifest names each file by path and sha256, so a release that changes one is a signed change. Layer: governance. Not to be confused with: a reading field (what the classifier reads from a call), an input of an engine run.

**spawn**: fan out from one node to child runs, with a declared join policy and deterministic child identity. Layer: flow authoring. Not to be confused with: `spawn` the process primitive.

**spiral**: the layout that packs a multi field reading onto one index whose contiguous ranges are the routes, so the wire carries one band identifier. Proven a bijection over the cell space in Lean. Layer: wire and transport.

**starter**: one of the four agent policies PrismPath ships, `strict`, `default`, `review` and `session`, each a rules source beside the image it compiles to (prismpath/agent/policy). `prismpath agent init --policy` records one and attests it with the owner's authority key. A recorded policy that is none of them is custom. Layer: governance. Not to be confused with: a template (`prismpath init --template`), which starts a flow.

**stop state**: what ended a run: `terminal`, `stuck`, `max_steps`, `needs_human`, `waiting`, `contract_violation`. The `stopped` field. Layer: kernel evaluation. Not to be confused with: cause (finer, and registered), outcome. Also called (deprecated): stop reason, outcome (in `prismpath-hw/TABLE_FORMAT.md:23`).

**substrate**: an independent execution environment that must produce byte identical decisions from the same image: Python, JavaScript, Rust, Go, the C target, eBPF, four MCU instruction sets, the fabric. Layer: substrate execution. Not to be confused with: target, kernel, twin, port, engine, runtime, leg, all of which have been used for this and should not be.

**symbol**: the index of the cell a field's value falls into, the atomic unit of the Facet wire, transmitted as `symbol + 1` under Zeckendorf coding. Layer: wire and transport. Not to be confused with: codeword (the bits), a document symbol in the language server, a cause byte (which rides the same slot under the receipt profile).

**table image**: see image. Use the full phrase on first mention in any document; `image` thereafter.

**target**: the kind of enforcement point a policy is compiled for and a release is sealed to, one of `agent`, `gateway`, `host`, `xdp`, `mesh` and `cfs` as docs/design/spec-policy-distribution.md section 3 names them. Each kind registers itself as a `prismpath.ports.target.TargetKind`, `prismpath policy compile --target` runs that kind's own checks, and `policy.targets` of a policy manifest lists the kinds a release is sealed for. Always the kind, never one deployed enforcement point. Layer: governance. Not to be confused with: node (what an edge leads to, which this word named until the owner's decision of 2026-12-09), a substrate (the C target and the eBPF target in older documents are substrates), a build target, a risk target, the Rust build directory, the outcome of a rule, which a `prismpath.core/1` image keeps under the frozen key `target`.

**terminal node**: a node with no edges. Reaching one ends the run cleanly, with no cause code. Layer: flow authoring.

**test roots**: the files a held `test_roots` statement of a zone contract names as tests, which no other file of the program reaches. Under it Context Cloud's walks leave the test files out, which changes evidence only: no contract statement allows an edit today (the owner's decision of 2026-12-06), since a review found edits under held test roots that changed what protected code returns, through code the index does not hold, a second name of a test module, a file read the allowlist let through, or how the program is started. Layer: governance. Not to be confused with: a test of PrismPath itself.

**tier**: which mechanism resolves an edge: deterministic, semantic, error, or event. Selected by the syntactic shape of the condition, never chosen by the author. Layer: flow authoring. Not to be confused with: ledger anchoring tiers, portability levels.

**trail**: the Merkle rooted sequence of receipts over a window, and the operator's read side of it. Layer: evidence and receipts. Not to be confused with: a git commit trailer, the audit log.

**tree digest**: a sha256 over one line per tracked file, the git mode, the sha256 of the bytes and the path, sorted by path, with the provenance and checksum files excluded so it never refers to itself. A way to tell two trees apart and to notice a hand edit; not a signature, and no proof of who produced the tree. Layer: evidence and receipts. Not to be confused with: a Merkle root, an anchor.

**trust store**: what a PEP holds about authority keys: the trusted keys, the retired keys, the revocation list, the trust sequence and the threshold (spec-policy-distribution.md sections 2 and 5, `prismpath/distribution/trust.py`). Install and operator keys are never in it. A PEP whose trust store cannot be read refuses every envelope and decides nothing. Layer: governance. Not to be confused with: an operating system's certificate store, the gateway's trust bundle of X.509 CA certificates (`identity.bundle`), the anchor a PEP is provisioned with.

**vector**: one case in a frozen corpus: a condition and a ctx with a recorded result, or a scripted run with a recorded path. Layer: kernel evaluation. Not to be confused with: an embedding vector, which is always "embedding".

**VEX**: a vulnerability exploitability statement about one product and one advisory: affected, not affected with a justification, under investigation, or fixed (`adapters.compliance.emit.emit_vex`, written as CycloneDX 1.6; in the repository, not the pip package). A not affected statement always carries its justification, and the emitter refuses one without. Layer: evidence and receipts. Not to be confused with: a vulnerability scan result, which says a component version is listed in an advisory and nothing about whether the product runs the vulnerable code.

**visits**: the per node counter the engine increments before a worker runs and exposes to that node's predicates. An engine owned register, not a worker emitted field. Layer: kernel evaluation.

**WCET bound**: the signed worst case execution bound that travels with an image, derived from the table counts alone and recomputed at verify. Layer: substrate execution. Not to be confused with: a timeout, a step bound, a staleness bound.

**widening**: a release that treats some request more permissively than the one it replaces, by the order refuse, escalate, allow over the whole reading domain (spec-policy-distribution.md section 9.4). A PEP commits one only with a covering signed widening statement. Layer: governance. Not to be confused with: an install widening of an action floor or fallback policy, which is filed rather than refused.

**wire**: the Facet encoding, a transport agnostic bitstream format. Layer: wire and transport. Not to be confused with: a link or a transport (Facet is explicitly not one), the vision bench's whole record catalogue (which is "the bench links"), the `wire[]` byte array inside a record.

**witness**: something that makes a claim checkable by observation: a concrete path for reachability, a pin measurement for a timing bound, a second sensor for a fused reading. Always qualified. Layer: varies.

**worker**: whatever produces a candidate outcome for a node: a hosted model, a local model, a shell process, a function, another orchestration system, or a deterministic program. PrismPath does not own it. Layer: kernel evaluation. Not to be confused with: an LLM agent (one kind of worker), a server process. `WorkerFn` is the type. Also called (deprecated): agent, in every surface that still answers to it and warns or hides it, `run(agent=)`, `cli_agent`, `worker_agent` and `prismpath run --agent`; executor.

**Zeckendorf coding**: the self delimiting Fibonacci integer code the wire uses, where every code ends in a unique `11` so a stream needs no header and no length field. Prior art, used here and not claimed. Layer: wire and transport.

---
**zone**: a function, class or module of the owner's code that the owner names as protected (`prismpath agent zones set`). A change reaches one when it can alter what that code does through calls, because it calls into the code or the code calls what it changes, read from the edit itself by a rule for every kind of node and name it holds, so a kind with no rule reads `unknown`. A value the code is handed or reads is data flow, which the reading does not cover. Such a change, read through Context Cloud, makes the reading's `zone_reach` `protected`, and the starters ask about it. Layer: governance. Not to be confused with: a firewall zone of addresses, which the name borrows the idea from; a control file, which the agent may never change.

**zone contract**: the statements about the program the owner signs in the zone file beside the protected names (`prismpath agent zones set --contract`), each from a closed set (`test_roots`, `no_rebinding` today). Context Cloud checks each on the index and says it holds, is broken with a witness, or is unchecked with a reason. A statement that holds and is bound to the files on the disk narrows Context Cloud's walk by exactly the part it makes unnecessary, which is evidence only, and one that does not is not used. No contract statement allows an edit today (the owner's decision of 2026-12-06, after a review found the test roots allow unsound). The reading field `zone_contract` says whether a change would break a statement that holds (`breaks`), cannot be read for one (`unknown`), or neither (`none`). Layer: governance. Not to be confused with: contract, the interface between a flow and its workers; a contract test, which checks code against a specification.


## Naming rules

Fifteen rules a contributor can apply without consulting anyone.

1. **One thing, one word, at one layer.** If a word already names something else in the dictionary, do not reuse it, even in a different directory and even when your field's usage is the standard one. Context resolution works for the author and fails for the reader.

2. **Name from the decision's point of view.** Before you name anything, answer: which moment in the life of a decision is this, authoring, proving, compiling, carrying, evaluating, receipting, or auditing? If you cannot answer, the name is wrong, not the question.

3. **A borrowed word keeps its borrowed meaning or is not borrowed.** If a networking engineer, an auditor or a video engineer would be misled by your use of their word, use a plain English word instead. Do not borrow a *different* word from the same field to escape the problem.

4. **When two domains offer a word, the receipt reader wins.** The receipt is the one artifact where all nine layers speak at once, to a person who knows none of them.

5. **No bare word that has two senses in this repository.** Banned unqualified, in prose and in identifiers: `core`, `floor`, `host`, `lock`, `gate`, `spec`, `air`, `reference`, `band`, `frame`, `image` (outside the substrate layer), `the ledger`, `the evaluator`, `the target`, `the control plane`, `the relay`, `the fragment`. Qualify or rename.

6. **Wire record fields carry the dictionary's term, not the layer's habit.** A field that holds the index of the node an edge leads to keeps the certified name `target` in the struct, in `WIRE.md`, and in the receiver that mirrors it by hand, and is never named `route`. A record's identity is its whole four byte magic; never compare the version digit alone (`prismpath-hw/esp-vision-node/WIRE.md:12` already warns about this and it is still worth a rule).

7. **Every machine readable refusal is a registered cause.** Named `class:detail`, lowercase, hyphenated after the colon, appended to `prismpath/kernel/causes.py` and never renumbered or renamed. A string that *looks* like a cause name and is not in the registry is a bug, not a convenience.

8. **`cause` is the machine value, `reason` is prose for a human.** Never both for one thing, never one in place of the other. A function that returns refusal codes returns causes; a field that holds a sentence is named `explanation` or `note`, not `reason`.

9. **Return codes that are not causes get their own named enum and a distinct numeric base**, and the call site that maps them into causes states the mapping in a comment. Two small integer namespaces sharing a range on one board is how a wrong cause reaches a receipt.

10. **The checking verbs are pinned and not interchangeable.** `validate` is static analysis of an authored artifact before anything runs. `verify` checks a signature or a proof someone else produced. `certify` runs a frozen corpus on one substrate and records the score. `check` is an internal predicate. `gate` blocks a merge. `guard` restricts at runtime. Pick the verb that matches the job, never the one that sounds strongest.

11. **The proof words are earned.** `proven` means a machine checked proof or an exhaustive model check, and nothing else. A green gate is "gate green"; a unit with a ledger commit is "attested"; neither is "proven". `machine checked` means a proof assistant or exhaustive search, never coverage.

12. **Documents change first, identifiers follow, certified bytes do not move.** Fix the term in `docs/POSITION.md` and the dictionary, then in prose, then in code. Where a rename would touch bytes that are certified (`prismpath-hw/interp.c`, the RTL, the eBPF programs, the frozen corpora, the append only cause registry), do not rename: record the frozen name in the dictionary as a deprecated alias and write the companion walkthrough instead.

13. **A new domain word enters the dictionary in the same commit that introduces it**, and is added to `docs/vocabulary.json`'s word list if it is a domain noun, so the hexagonal boundary is enforced rather than intended. A pull request that introduces a domain noun with no dictionary entry is incomplete.

14. **Abbreviations inherit their term's rules.** `nid` is legal only where `node` means a device, which it no longer does; a device identifier is `device_id`. Abbreviate only terms whose full form is in the dictionary, and abbreviate the same way everywhere (`pver` for policy version, `ctx` for the evaluation environment, `seq` for the sequence counter).

15. **Never write `point` bare.** The two points are opposites in trust: an **enforcement point** (PEP) decides under a signed policy, an **information point** supplies evidence the policy does not trust to decide. Say which one, in full, in prose and in identifiers (`information_point`, `information_points`, `enforcement_point`), and in a command line flag. A point in another field's sense keeps its own qualifier (an entry point, a fixed point number, a code point, a P-256 point). `tools/arch_guard.py` fails an identifier with a bare `point` word outside the paths `docs/vocabulary.json` names for those other senses.

---

## Keeping it current

A term enters here in the same commit that introduces it. A term leaves only by being marked deprecated
with its replacement; entries are never silently deleted, so an old receipt or an old paper can still be
read against this document. Certified bytes do not move for a rename: where a frozen identifier disagrees
with this dictionary, the entry records the frozen name as a deprecated alias and points at the
walkthrough document that explains it.
