# Architecture

PrismPath is layered so the **engine stays platform agnostic** and each target kind plugs in through a port.
Sections 1 to 3 describe the flow kernel, the orchestration fallback and the gate plugin seam. Sections 4 to 6
describe the seven layers the Python code is checked against, the ports between them, and the governor that the
Python decision points decide through.

## 1. The flow kernel

A pure, dependency light core that turns a markdown file into a routed agent run.

```
parser.py ──▶ Graph ──▶ engine.run(graph, agent, router) ──▶ RunResult
                              │
                              ├─ predicates.py   safe `when` evaluator (deterministic edges)
                              └─ router.py       Embedding / LLM / Hybrid (semantic edges)
                                     └─ embedder.py (bge), llm_local.py (LLM fallback)
```

- **`parser.py`**: `## heading` → node; `-> node: condition` → edge; YAML front matter (`name`,
  `start`); terminal detection (a node with no outgoing edges).
- **`predicates.py`**: evaluates `when <expr>` over the agent's structured outcome. **No calls,
  attribute access, or subscripts** are permitted in an expression, so a `when` clause can never
  execute arbitrary code.
- **`router.py`**: resolves semantic edges. `HybridRouter` embeds the outcome against each edge
  condition and only escalates to a 1 shot LLM when the top 1↔top 2 margin is below `margin`.
- **`engine.py`**: at each node: evaluate deterministic edges in document order (first true wins);
  if none match, hand the semantic edges to the router. Records a `StepLog` per transition
  (`info["used"]` ∈ `{deterministic, embed, llm, single, semantic}`).

The kernel knows nothing about sprints, gates, or build targets.

### The portable kernels: one spec, four implementations

The decidable subset of the kernel is reimplemented, dependency free, in three more languages:
JavaScript ([`portable/prismpath.mjs`](../../prismpath/portable/prismpath.mjs), browser/edge/Node), Rust
(`prismpath-rs/`, native + WASM), and Go (`prismpath-go/`), each certified against the frozen
conformance vectors ([`portable/conformance/`](../../prismpath/portable/conformance/README.md): 1,112 predicate
cases + 107 engine fixtures, bit for bit). The Python kernel stays the reference (vectors are
generated from it); the ports are runtime surfaces, and the tooling (validate/verify/test/lock/
ci-report/lsp) deliberately lives only on the reference side: an asymmetry, not a gap.

## 2. The orchestration layer

`run_sprint.py` is the loop that drives a real agent swarm to build a real tree against a gate.

```
              SPRINT_NUDGE / spec                 (human intent)
                      │
        ┌─────────────▼──────────────┐
        │  critic                     │  reviews the build, picks the next unit of work or says DONE
        └─────────────┬──────────────┘
                      │  + RAG grounding (retriever.py, index from the active plugin)
        ┌─────────────▼──────────────┐
        │  executor                   │  edit the REAL tree: cecli diff-edit / swarm_runner / served model
        └─────────────┬──────────────┘
                      │
        ┌─────────────▼──────────────┐
        │  GATE  (the seam)           │  validate(proj) -> {valid, errs, oversized, ...}
        │  browser: gates.py          │  compiles? types? builds? tests? wired? reachable?
        │  other:   plugin.validate   │
        └─────────────┬──────────────┘
            green → commit unit, advance        red ×3 same error → escalate:
                                                  frontier auto-unblock (SPRINT_AGY) → human HELP.md
```

Supporting services:

- **`orchestrator.py`**: a FastAPI front for a chat UI: `planning → awaiting_approval → executing →
  done`, streaming build status over SSE; on approval it launches `run_sprint.py` as a subprocess.
- **`mission_control/`**: the one console, a loopback server (`127.0.0.1`) and a page of plain ES modules
  with three interfaces. Authoring edits and proves a flow, operating follows and controls sprints, answers
  the human queue and reads a collector's live feed, and auditing verifies trails, receipts, anchors and
  evidence runs under named roots. Every request carries the launch's session token and a loopback `Host`.
  `--read-only` mounts no route that changes anything. Each action is an event in its own Merkle committed
  audit log (`mission_control/audit.py`), written before the action runs. See
  [`mission-control-api.md`](../guides/mission-control-api.md).
- **`swarm_runner.py`**: `make_swarm_agent(spec, backend="auto")` returns a PrismPath agent backed by
  the real swarm, falling back to `llm_local` when no backend is up.
- **`retriever.py`**: dense retrieval over a turbovec docs index to ground the coder in real APIs.
  The engine is index agnostic; the path comes from the active gate plugin's `RAG_INDEX`.

### The roles and build modes

The loop is a **5 role pipeline** with hard boundaries: an **architect** designs a `BLUEPRINT.md` (file
manifest + port contracts, no code), a **coder** implements one critic chosen feature per turn, a
**test author** owns the headless specs, the **gate** validates deterministically, a **fixer** makes the
smallest change to pass it, and a **critic** reviews quality and blueprint adherence, then picks the next
step or says DONE. Two build modes:

- **`spec`** (`SPRINT_SPEC_ORDER`): build a flat list of module files, each from its embedded spec.
- **`kg`** (`SPRINT_KG`): the most deterministic. One structured spec becomes an authored knowledge graph;
  build exactly one node per pass (the first `pending` whose `depends_on` are all `done`), embedding only
  that requirement plus the glossary, named specs, and what's already built.

## 3. The seam: the gate plugin interface

`SPRINT_GATE` (and `ORCH_TARGET`) selects the target. `"browser"` is built in (`gates.py`); any other
value resolves via `plugins/load_gate(name)` to an optional plugin. **This is the only place a target's
specifics live**, extractable to a standalone package/image. A plugin module exposes:

| attribute | purpose |
|---|---|
| `validate(proj) -> dict` | the gate: `{valid, errs, oversized, biggest_file, ...}` |
| `HAS_SPEC_LAYER` | whether the gate runs unit specs the test author owns |
| `ARCH_PATH` | the architecture contract file injected into builder prompts |
| `LESSONS_PATH` | hard won target lessons injected into the coder |
| `RAG_INDEX` | the docs vector index for grounding (or unset) |
| `FILE_EXTS` | source extensions the engine collects |
| `SOURCE_DIRS` / `KG_SOURCE_DIRS` / `CORE_DIR` / `ENTRY_FILES` | project **layout** the coder edits ("focus") |
| `SPEC_SUFFIXES` / `TESTABLE_DIRS` | how the test author detects specs and headlessly exercisable modules |
| `PLANNER_NOTE` | appended to the planner's system prompt (orchestrator) |
| `BUILD_RULES` / `BUILD_RULES_SPEC` | target build discipline injected into the coder |

The engine reads these through `getattr` with safe defaults, so with **no plugin** (the browser path)
it degrades to an empty, layout agnostic configuration and runs entirely on the built in gate. A
gate plugin is any module exposing this table's attributes (discovered via `plugins/registry.py`).

> Design property: because the seam is a narrow ports/adapters boundary, adding a build target is a
> new plugin module, not a change to the engine.

## 4. The layers

Every production file under `prismpath/` is in exactly one of seven layers. The layer comes from
`tools/arch_guard.config.json`, not from the directory, so a package can hold files of more than one layer.
`python tools/arch_guard.py` fails a file that is in no layer or in two.

| rank | layer | what it holds |
|---|---|---|
| 0 | `kernel` | The engine core. The parser, predicates, engine, static analysis, Level M, the cause registry, canonical bytes (`canon.py`, `kernel/canon2.py`), the decision core (`kernel/decision.py`), the reading domain (`kernel/domain.py`) and the policy manifest grammar (`kernel/policy_manifest.py`). It imports no other layer, apart from the import of the router that the baseline lists. Its cause registry and manifest grammar name the agent and gateway kinds and Context Cloud |
| 1 | `ports` | Engine Interfaces. `typing.Protocol` classes, plain dataclasses, the `Adapter` base class and one exception class. `ports/` and `distribution/adapters/__init__.py` |
| 2 | `onion` | Keys, the envelope, trust, verify, the enforcement point machine, the receipt journal, roots, the governor and the guard. `onion/`, `hotswap/`, `ledgers/`, the trust path and `pep.py` of `distribution/`, `safety/guard*.py`, the Facet codec in `telemetry/` |
| 3 | `reading` | What produces a reading. The classifier and what it reads from (`reading/classifier.py`, `reading/fields.py`, `reading/control_list.py`, `reading/controls.py`, `reading/mcp_map.py`, `reading/session_state.py`), the gateway's reading (`reading/http_request.py`) and the information points in `information/`, which supply evidence and decide nothing. It imports the kernel, the ports, the onion and other reading files, so a producer cannot reach a sandbox backend, the launcher, a hook or a proxy |
| 4 | `adapter` | What plugs in behind the target and sandbox ports, with the routers and workers. The target kinds `agent/` and `gateway/`, the read only exporters in `exports/` (the Gemara documents and the controller's state records), the sandbox backends in `agent/`, the routers in `routing/`, `workers/`, and from `distribution/` the transport `http.py` and the runtime adapters `distribution/adapters/host.py` and `distribution/adapters/mesh.py`. The adapters of the key, store and journal ports are onion files (section 5) |
| 5 | `surface` | What a person or a process starts. The CLI (`cli/`), the agent's hook and commands (`agent/commands.py`), the console (`mission_control/`), `lsp.py`, the controller (`distribution/controller.py`), the gateway CLI, `orchestration/` and `plugins/` |
| 6 | `tooling` | Generators, evals, comparisons, benchmarks, examples and the safety fuzzers. May import anything. Nothing imports it |

A layer imports its own rank and the ranks below it, and nothing above. An import under `TYPE_CHECKING` or inside
`if __name__ == "__main__":` is not counted. An adapter imports its own package and no other adapter package, except
the pairs in `adapter_allowed_pairs`. They are `distribution` importing `agent`, `information` and `exports`, and `exports` importing `agent`, `distribution` and `information`. A reading file imports other reading files in any
package, since the information points and the classifier are one kind of producer. A file of any layer but the onion
and tooling may not both call `decide` and call `append` with two or more arguments, which is the governor's sequence
(section 6). `tools/arch_baseline.json` holds the wrong way imports and private name uses that are left, one line
each. The wrong way imports left are four files of `agent/` that import `agent/commands.py` and the kernel's import
of the router. The guard fails a finding that has no line and a line that has no finding, and `--shrink-baseline` only
deletes lines.

The distribution package is split across the layers on purpose. The trust path and the one enforcement point
machine are onion, the target kind port is a port, the transports are adapters, and the controller and its CLI are
surfaces. The `agent` package is a target kind and so an adapter. Its home and key helpers are in `onion/home.py`,
its journal is in `ledgers/run_store.py` (`prismpath.ledgers.run_store` still imports), and its decision core is the
kernel's, with `agent.policy.Policy` bound to the agent's reading domain.

The onion holds two jobs. The Governance layer is active authority, the governor's decision (`onion/governor.py`). The
Evidence layer is passive accountability, the receipt journal, the ledgers and the floor's receipt log (`ledgers/`).
The governor writes its receipts through the Evidence layer.

### Concepts

A layer says who may import whom. A concept says what a reader is looking at, and one package can hold files of
several. Every production file is in exactly one concept, from the `concepts` table of `tools/arch_guard.config.json`,
where an entry is a file or a directory and the longest entry that matches wins. The guard fails a file that no entry
covers and an entry that names no file. An alias module takes the concept of the module it names.

| concept | what a reader finds | where it lives |
|---|---|---|
| `flow language` | The language the decision runs on and the products around it | `kernel/` apart from the decision core and the policy files, `routing/`, `workers/`, `evals/`, `flow_files.py`, `bundle_compile.py` |
| `decision core` | The cause registry, canonical bytes, the decision of one reading, the interfaces and the receipt before the act | `kernel/causes.py`, `kernel/canon2.py`, `kernel/decision.py`, `kernel/domain.py`, `kernel/core_*.py`, `canon.py`, `ports/`, `onion/governor.py`, `safety/guard*.py` |
| `policy` | Authoring, signing and the lifecycle of a policy | `kernel/policy_manifest.py`, `kernel/policy_source.py`, `kernel/ppt_compile.py`, `hotswap/`, `agent/policy.py` |
| `reading` | What produces a reading apart from the information points | `reading/classifier.py`, `reading/fields.py`, `reading/session_state.py`, `reading/mcp_map.py`, `reading/controls.py`, `reading/http_request.py` |
| `information point` | What supplies evidence and decides nothing | `information/` |
| `evidence` | Receipts, journals, roots, witnesses, the wire codec and the exporters | `ledgers/`, `telemetry/`, `trail.py`, `exports/` |
| `distribution` | The enforcement point machine, the floor, trust, the envelope, the controller and the transports | `distribution/` |
| `enforcement point kind` | One kind of enforcement point and the parts every kind shares | `agent/`, `gateway/`, `onion/`, `distribution/adapters/`, `kinds_builtin.py` |
| `surface` | What a person or a process starts | `cli/`, `mission_control/`, `orchestration/`, `plugins/`, `lsp.py`, the command files of the kinds and of `telemetry/` and `distribution/` |
| `tooling` | Generators, corpora, comparisons, benchmarks and examples | `comparisons/`, `benchmark/`, `examples/`, `portable/`, `safety/` apart from the guard, the generators of `telemetry/` |

## 5. The Engine Interfaces

Each file of `prismpath/ports/` names one Engine Interface. A port file imports kernel types and nothing else from the package
at run time. `ports/receipts.py` also names the journal's `Extras` type under `TYPE_CHECKING`. The onion and the
surfaces depend on these names. (These are not the six ports a domain adapter implements, which are in
[`adapters/ADAPTER_GUIDE.md`](../../adapters/ADAPTER_GUIDE.md).)

| interface | file | what it is | adapters |
|---|---|---|---|
| `Signer`, `ChainSigner` | `ports/keys.py` | What holds a private Ed25519 key and signs with it, named by its public half | `onion/keys.py` (a key file, a key from a seed) and the signer daemon in `ledgers/signer_daemon.py` |
| `StateStore` | `ports/store.py` | Where an enforcement point keeps whole documents and blobs so they survive a restart. A write is atomic and synced | `onion/dir_store.py`, `onion/memory_store.py` |
| `ReceiptJournal`, `ReceiptStore`, `SessionFold` | `ports/receipts.py` | Where a decision's receipt is written before the enforcement point acts, and the counts a kind keeps over its own journal lines | `Run` and `RunStore` in `ledgers/run_store.py`. The agent's fold is `reading/session_state.py` |
| `TargetKind`, `Adapter` | `ports/target.py` | The row a kind registers with the kind registry, and the runtime interface the one PEP machine drives | `agent/dist_kind.py` and `gateway/dist_kind.py` each register a `TargetKind` and hold the kind's `Adapter`. `distribution/adapters/host.py` and `mesh.py` are `Adapter` classes, and their rows and the `xdp` row are fixed in `distribution/kinds.py`. `kinds_builtin.py` imports the agent and gateway kinds. Outside the package, the cFS kind registers from `integrations/cfs/dist_kind.py` and the XDP edge's adapter is in `prismpath-ebpf/net_dist.py`. A kind with no row cannot be built, so the registry fails closed |
| `Sandbox` | `ports/sandbox.py` | Runs one shell command so that a profile and not the command sets what it can reach. A backend confines it or raises `SandboxUnavailable` | `BwrapSandbox` in `agent/sandbox_exec.py` and `LandlockSandbox` in `agent/landlock.py`. Both are Linux backends. On macOS and Windows the hook decides a shell command and nothing confines it. The code node sandbox in `workers/sandbox.py` is not on this port |
| `InformationPoint` | `ports/information.py` | Evidence about a change from a source the policy does not trust to decide. It supplies reading fields, never a verdict, and reads each field at its restrictive value when it cannot answer | `ContextCloudZones` in `information/contextcloud.py`, and `ParseFacts`, `ProjectTests` and `ProtectedFacts` beside it. `information/catalog.py` lists the four. The fixed points `NO_ZONES` and `UNKNOWN_ZONES` are in `agent/zones.py` |

## 6. The governor

`onion/governor.py` is the front door of the Python decision points. The reading becomes its canonical bytes, the
policy decides them, and the receipt of that decision is appended to the session's journal. The outcome is
returned only after the receipt is durable. The agent's hook and floor (`agent/commands.py`), the MCP proxy
(`agent/mcp_proxy.py`), the egress proxy (`agent/egress_policy.py`), the gateway (`gateway/proxy.py`) and the
Mission Control console's actions that change something (`mission_control/governance.py`) each build a `Governor` and
call it. `prismpath/tests/test_governor.py` holds a test for each of the first four that nothing is forwarded when
the receipt cannot be written, and `test_a_console_action_whose_receipt_cannot_be_written_is_refused` in
`prismpath/tests/test_mission_control_governance.py` holds the console to the same.

Not every enforcement point goes through it.

- The action floor of a home that follows a stream is asked first (`agent/dist_kind.ask_floor`). It decides in
  `distribution/floor.py` and appends its receipt to `floor-receipts.jsonl` through `ledgers/floor_log.py`, which
  chains the lines and seals them with the instance key at the session end (`agent/commands._seal_floor_receipts`,
  `test_case_337_the_floor_receipts_are_chained_and_sealed`). When it allows a host, the egress proxy opens the tunnel
  on that receipt and does not call the governor. When it escalates past its signed rate (`dist:floor-rate`), the hook
  and the MCP proxy answer on that receipt and do not call the governor. Any other floor answer at the hook or the MCP
  proxy is also a line of the floor's own run, and the governor writes that line.
- The per call sandbox and the launcher confine and do not decide a call. The hook's receipt names the sandbox
  profile.
- The kernel network edge (`prismpath-ebpf/`) and the cFS application (`integrations/cfs/`) are C and do not call
  it.
- The harnesses under `integrations/` (`governed_harness`, `governed_net`, `governed_population`,
  `governed_intent`) decide and write receipts in their own code.

How it is called.

- `Governor(policy, journal)` takes a policy and a `ReceiptJournal`, or a function that opens one when the first
  receipt is written, so a session that decides nothing leaves no run behind.
- `decide(reading)` is the whole sequence for a reading. In `govern(propose, state=...)` the caller makes the
  decision, which may be more than one policy call, and returns a `Proposal` of the reading bytes, the decision and
  the extras the journal line keeps. The governor appends the receipt and retries. When the caller
  reads no session history the decision is one policy call, so the governor makes that call again on the
  proposed bytes and refuses a proposal whose decision differs. A decision that read the history is more than one
  call and rests on the caller.
- The answer is an `Outcome` of `allow`, `refuse` or `escalate`, with the cause and the receipt's index. When the
  receipt cannot be written the outcome is a refusal with `failure` set and no receipt. `decide` answers the same
  way when the reading cannot be decided. In `govern` an exception from the caller's own `propose` or `state`
  passes through, and the hook answers it with a deny.
- A decision that reads the session's history is made against the number of receipts the journal held when the
  history was read, and the append names that number. When a parallel call appended first, the journal raises
  `RunStale`, nothing is written, and the decision is made again from a fresh read, at most `STATE_ATTEMPTS` (8)
  times. After that the outcome is a refusal.

The guard keeps the old sequence from being written out again in the package. `tools/arch_guard.py` fails a file of
the kernel, ports, reading, adapter or surface layer that both calls `decide` and calls `append` with two or more arguments,
and the baseline has no line for it. It also follows a decision through the package's names and functions
(`decision_flows`) and fails a site outside the onion and tooling that appends or writes after it or acts with no
receipt. The baseline keeps twelve such sites, five of them in `ask_floor`
(`test_the_real_tree_has_the_decision_flows_its_baseline_names`). The rules miss the shapes named in `KNOWN_GAPS` in
`tools/tests/test_arch_guard.py`, such as a `match`, an alias of `decide` or a socket send, and they do not see code
outside `prismpath/`.
