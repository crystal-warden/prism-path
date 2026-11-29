# Architecture

PrismPath is layered so the **engine stays platform agnostic** and everything target specific lives behind a port.
Sections 1 to 3 describe the flow kernel, the orchestration fallback and the gate plugin seam. Sections 4 to 6
describe the six layers the code is checked against, the ports between them, and the governor that every
enforcement point decides through.

## 1. The flow kernel

A pure, dependency light core that turns a markdown file into a routed agent run.

```
parser.py ──▶ Graph ──▶ engine.run(graph, agent, router) ──▶ RunResult
                              │
                              ├─ predicates.py   safe `when` evaluator (deterministic edges)
                              └─ router.py       Embedding / LLM / Hybrid (semantic edges)
                                     └─ embedder.py (bge), llm_local.py (LLM fallback)
```

- **`parser.py`**: `## heading` → node; `-> target: condition` → edge; YAML front matter (`name`,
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

Every production file under `prismpath/` is in exactly one of six layers. The layer comes from
`tools/arch_guard.config.json`, not from the directory, so a package can hold files of more than one layer.
`python tools/arch_guard.py` fails a file that is in no layer or in two.

| rank | layer | what it holds |
|---|---|---|
| 0 | `kernel` | The engine core. The parser, predicates, engine, static analysis, Level M, the cause registry, canonical bytes (`canon.py`, `kernel/canon2.py`), the decision core (`kernel/decision.py`), the reading domain (`kernel/domain.py`) and the policy manifest grammar (`kernel/policy_manifest.py`). It knows no target and no product |
| 1 | `ports` | Interfaces only, `typing.Protocol` classes and plain dataclasses. `ports/` and `distribution/adapters/__init__.py` |
| 2 | `onion` | Keys, the envelope, trust, verify, the enforcement point machine, the receipt journal, roots, the governor and the guard. `onion/`, `hotswap/`, `ledgers/`, the trust path and `pep.py` of `distribution/`, `safety/guard*.py`, the Facet codec in `telemetry/`, and `agent/run.py` and `agent/evidence.py` |
| 3 | `adapter` | Everything behind a port. The target kinds `agent/` and `gateway/`, the information points in `information/`, the sandboxes, the routers in `routing/`, `workers/`, and the transports of `distribution/` (`http.py`, `export.py`, `adapters/host.py`, `adapters/mesh.py`) |
| 4 | `surface` | What a person or a process starts. The CLI (`cli/`), the agent's hook and commands (`agent/commands.py`), the console (`mission_control/`), `lsp.py`, the controller (`distribution/controller.py`), the gateway CLI, `orchestration/` and `plugins/` |
| 5 | `tooling` | Generators, evals, comparisons, benchmarks, examples and the safety fuzzers. May import anything. Nothing imports it |

A layer imports its own rank and the ranks below it, and nothing above. An adapter imports its own package and no
other adapter package. The one pair allowed is `agent` importing `information`, listed in `adapter_allowed_pairs`.
A file outside the onion may not both call a policy's `decide` and append to a run, which is the governor's
sequence (section 6). `tools/arch_baseline.json` holds the wrong way imports and private name uses that are left,
one line each. The guard fails a line that is missing and a line that is gone, so the file only shrinks.

The distribution package is split across the layers on purpose. The trust path and the one enforcement point
machine are onion, the target kind port is a port, the transports are adapters, and the controller and its CLI are
surfaces. The `agent` package is a target kind and so an adapter. Its home and key helpers are in `onion/home.py`,
its journal is in `ledgers/run_store.py` (`prismpath.agent.run` still imports), and its decision core is the
kernel's, with `agent.policy.Policy` bound to the agent's reading domain.

## 5. The ports

Each file of `prismpath/ports/` names one port. A port imports kernel types and nothing else, so the onion and the
surfaces depend on the names and the adapters are chosen where a process starts. (These are the engine's ports.
The six ports a domain adapter implements are in [`adapters/ADAPTER_GUIDE.md`](../../adapters/ADAPTER_GUIDE.md).)

| port | file | what it is | adapters |
|---|---|---|---|
| `Signer`, `ChainSigner` | `ports/keys.py` | What holds a private Ed25519 key and signs with it, named by its public half | `onion/keys.py` (a key file, a key from a seed) and the signer daemon in `ledgers/signer_daemon.py` |
| `StateStore` | `ports/store.py` | Where an enforcement point keeps whole documents and blobs so they survive a restart. A write is atomic and synced | `onion/dir_store.py`, `onion/memory_store.py` |
| `ReceiptJournal`, `ReceiptStore`, `SessionFold` | `ports/receipts.py` | Where a decision's receipt is written before the point acts, and the counts a kind keeps over its own journal lines | `Run` and `RunStore` in `ledgers/run_store.py`. The agent's fold is `agent/session_state.py` |
| `TargetKind`, `Adapter` | `ports/target.py` | The row a kind registers with the kind registry, and the runtime interface the one PEP machine drives | `agent/dist_kind.py`, `gateway/dist_kind.py`, `distribution/adapters/host.py` and `mesh.py`. `kinds_builtin.py` imports the built in kinds, and a kind that never registered has no row, so the registry fails closed |
| `Sandbox` | `ports/sandbox.py` | Runs one shell command so that a profile and not the command sets what it can reach. A backend confines it or raises `SandboxUnavailable` | `BwrapSandbox` in `agent/sandbox_exec.py` and `LandlockSandbox` in `agent/landlock.py` |
| `InformationPoint` | `ports/information.py` | Evidence about a change from a source the policy does not trust to decide. It supplies reading fields, never a verdict, and reads each field at its restrictive value when it cannot answer | `information/contextcloud.py` |

## 6. The governor

`onion/governor.py` is the one front door. Every enforcement point runs the same sequence. The reading becomes
its canonical bytes, the policy decides them, and the receipt of that decision is appended to the session's journal.
Only then does the caller learn the outcome. The agent's hook and floor (`agent/commands.py`), the MCP proxy
(`agent/mcp_proxy.py`), the egress proxy (`agent/egress_policy.py`) and the gateway (`gateway/proxy.py`) each build a
`Governor` and call it.

- `Governor(policy, journal)` takes a policy and a `ReceiptJournal`, or a function that opens one when the first
  receipt is written, so a session that decides nothing leaves no run behind.
- `decide(reading)` is the whole sequence for a reading. `govern(propose, state=...)` is the same sequence for a
  caller whose decision is more than one policy call, and the caller returns a `Proposal` of the reading bytes, the
  decision and the extras the journal line keeps.
- The answer is an `Outcome` of `allow`, `refuse` or `escalate`, with the cause and the receipt's index. When the
  receipt cannot be written, or the reading cannot be decided, the outcome is a refusal with `failure` set and no
  receipt, so a caller never forwards what it has no receipt for.
- A decision that reads the session's history is made against the number of receipts the journal held when the
  history was read, and the append names that number. When a parallel call appended first, the journal raises
  `RunStale`, nothing is written, and the decision is made again from a fresh read, at most `STATE_ATTEMPTS` (8)
  times. After that the outcome is a refusal.

The guard holds the door shut from outside. `tools/arch_guard.py` fails any file outside the onion that both calls
`decide` and calls `append` with two or more arguments, and the baseline has no line for it.
