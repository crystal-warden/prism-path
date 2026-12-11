# System map: one signed rulebook, read two ways

PrismPath is a control plane with receipts, one of many control planes. What is unusual is the
approach: the decision structure a human authors from governing policy is restricted to a decidable,
tabular fragment (Level M), so one compiled image decides identically from a Python process down to a
1.7 KB interpreter on a microcontroller or a fabric, carries a signed worst case bound, and admits a
decision sufficient telemetry wire, Facet, on top. This page is the map a newcomer needs to see that
the parts are one system: who touches what, where each part lives, and what keeps the many
implementations of the same idea in agreement.

## 1. The two readings of the rulebook

```
policy of record (a Markdown flow)
        |
        | prismpath validate / test / verify        (the owner's side)
        v
compiled table image (.ppt) + signed pack + envelope + wcet bound
        |                                            (the engineer's side: contract, capability, compile, swap keygen/envelope/pack)
        +---- decides ----> Python engine, JS, Rust, Go kernels                 (host)
        +---- decides ----> C target, eBPF/XDP in the Linux kernel              (kernel, appliance)
        +---- decides ----> RP2350, AVR, ESP32 firmware, Zynq fabric RTL        (device, silicon)
        |
        | every decision leaves a receipt with a cause code, Merkle rooted, anchored
        v
receipts, audit trail, ledger anchors                (the assessor's side: ledger, swap verify, facet decode)

readings ---- Facet: quantize to decision cells, Zeckendorf code, self framing ----> the same decision, on the wire
                                                     (the same policy induces the partition; the wire ships the decision, not the data)
```

The control plane and the protocol are not two systems: the partition Facet quantizes with is derived
from the same policy text the interpreters decide with, and the receipt that leaves the interpreter
is the same struct on the wire, in the kernel, and on the fabric.

## 2. Who touches what

| persona | horizon | primary surface | commands |
|---|---|---|---|
| process owner | the policy of record, long term change management | the flow document, `prismpath/examples/`, `docs/guides/process-owner.md` | `init`, `validate`, `test`, `graph`, `lint`, `context` |
| engineer | establish the interface once, calibrate for deployment, deliver | `contract` output, the kernels, CI, the pack and envelope, `docs/guides/engineer.md` | `contract`, `capability`, `compile`, `portable`, `lock`, `verify`, `plugins`, `ci-report`, `lsp`, `import`, `calibrate`, `label`, `annotate`, `kappa`, `centroids`, `swap keygen`, `swap envelope`, `swap pack`, `authorize sign`, `ledger keygen` |
| operator | day to day: monitor, assess for policy mutation, author short lived changes | Mission Control (`prismpath/mission_control/`, `docs/guides/mission-control-api.md`), the PolicyHost | `run`, `resume`, `compose`, `swap swap`, `swap attest`, `trail`; see `docs/guides/operator.md` |
| assessor | after the fact: was the decision right, and can it be proven | receipts, the audit trail, ledger anchors, `docs/guides/assessor.md` | `ledger` (anchor, upgrade, verify, export-request, relay-stamp, import-proofs, rfc3161), `trail --pub` (and `trail --verify-bundle` for a receipt handed over as a file), `authorize verify`, `swap verify`, `facet decode` |

`prismpath --help` prints the commands in these groups.

## 3. Where each part lives

| directory | what it is | persona |
|---|---|---|
| `prismpath/` | the Python reference, in six layers that `tools/arch_guard.config.json` assigns file by file. `kernel` is most of `kernel/`, with `canon.py` and `extras.py` (parser, predicates, engine, cause registry, contract, static analysis, Level M, model checking, the decision core and the reading domain). `ports` is `ports/`, the Engine Interfaces, one file per interface (`Signer`, `StateStore`, `ReceiptJournal`, the target kind and `Adapter`, `Sandbox`, `InformationPoint`). `onion` is `onion/`, `hotswap/` (signed packs and the PolicyHost), `ledgers/` (audit log, ledgers, checkpoints, the run journal), the trust path and PEP of `distribution/`, the guard in `safety/` and the Facet codec in `telemetry/`, and `onion/governor.py` is where the agent's hook, MCP proxy and egress proxy, the gateway and the console's actions that change something decide and write the receipt (section 6 of the architecture document lists what does not go through it). `adapter` is `agent/` and `gateway/` (the agent and gateway target kinds), `information/`, `routing/`, `workers/` (connector SDK, code nodes, composition) and the transports of `distribution/`. `surface` is `cli/`, `mission_control/`, `lsp.py`, `distribution/controller.py`, the agent's hook and `orchestration/`. `tooling` is most of `evals/`, `comparisons/`, `benchmark/`, `portable/` and the generators. A layer imports its own rank and below, and `python tools/arch_guard.py` fails the build on any other import that is not a line of `tools/arch_baseline.json` (see [`docs/design/architecture.md`](design/architecture.md)). `mission_control/` is one module per job behind `core.py`, which stays the facade the console imports: `config.py` holds every path, port and cap on one `Settings` object, `state.py` the process registry, and `discovery.py`, `launch.py`, `control.py`, `status.py`, `observe.py`, `prove.py`, `audit.py`, `graph.py`, `edit.py`, `stage.py`, `balance.py`, `lens.py` and `files.py` each own one job. The old flat names remain as aliases. Also `orchestration/`, the sprint and swarm machinery (`run_sprint.py`, `swarm_*.py`, `orchestrator.py`, `gates.py`): the fallback orchestration layer for an organisation without one of its own, not required by the format | all |
| `prismpath/portable/` | the JS kernel `prismpath.mjs`, `bundle_engine.mjs` (the run loop a compiled bundle carries, one copy, reusing the kernel's tiers), the `gen_*.py` generators and the `run_*.mjs` runners, and the frozen conformance corpus every kernel is judged by | engineer |
| `prismpath-rs/`, `prismpath-go/` | the P0 kernel in Rust and Go. The Rust crate is one module per concern, `parser`, `engine`, `condition`, `level_m`, `reach`, `value`, plus the optional `durable`, `connector`, `compose` and `crypto_agility`, all re exported from the crate root so a caller's paths do not change | engineer |
| `prismpath-hw/` | the C target `interp.c`, the embedded evaluator `ppt_eval.h` every firmware includes, `TABLE_FORMAT.md` (the `.ppt` compiler is `prismpath/kernel/ppt_compile.py`), the fabric RTL, the MCU firmware for four ISAs, the mesh demos. `rtl-tb/` holds the eight datapath testbenches and `rtl-tb/gate.mk`, the shared rule that makes every cocotb Makefile judge its own run rather than exit 0 on a failure | engineer, operator |
| `prismpath-ebpf/` | the interpreter as XDP and TC programs in the Linux kernel, sharing one evaluator `ppt_eval_bpf.h`; the loader as three files (`ppt_image.c` reads, validates and evaluates an image on the host with no libbpf, `ppt_maps.c` fills the maps and carries the selector's resident state across a swap, `loader.c` is the command table over both); receipt sealing; the decision delta demo | engineer, assessor |
| `prismpath/telemetry/` | Facet, the reference: Figueroa quantization, Zeckendorf wire, self heal, epochs, concentrator, receipts, spiral | engineer |
| `prismpath-telemetry-rs/`, `prismpath-preflight/`, `prismpath-reflect-bindings/`, `integrations/vector/`, `integrations/wireshark/` | Facet in Rust, the adoption gate, type bindings, the Vector codec, the dissector | engineer, operator |
| `prismpath-hotswap-rs/` | the signed pack and PolicyHost natively | operator |
| `adapters/fusion/` | one Level M flow joining N decision sources | process owner |
| `adapters/compliance/` | the GRC adjudication adapter: machine checkable controls, evidence typed determinations, OSCAL | process owner, assessor |
| `integrations/zarf/`, `integrations/uds/`, `integrations/cpp/` | signed policy delivery, and embedding the C target | engineer |
| `formal/` | the Lean 4 development proving Figueroa quantization within its declared domain | assessor |
| `prismpath/comparisons/` | the pre registered comparison against OPA, Cedar, Cerbos, OpenFGA, Openlane, and the routing head to head | assessor |
| `docs/research/` | the papers and the evidence ledger, `supporting-evidence.md`, every claim with its row | assessor |
| `tools/` | the gates: `arch_guard.py` (boundary), `ledger_lint.py`, `arith_lint.py`, `docs_health.py`, `export_clean.py` (the public mirror) | engineer |

## 4. Conformance topology: the same idea, implemented many times, kept in agreement

Every row below is one concept with more than one implementation. The reference is the one the
corpus is generated from; the rest earn their place by passing that corpus. The last column says what
runs on every push.

### The Level M table interpreter

| implementation | where | judged by | in CI |
|---|---|---|---|
| Python engine (reference of record, `SPEC.md`) | `prismpath/kernel/engine.py`, `predicates.py` | generates `prismpath/portable/conformance/` | yes |
| JS kernel | `prismpath/portable/prismpath.mjs` | `run_vectors.mjs` | yes |
| Rust kernel | `prismpath-rs/` | `src/bin/conformance.rs`, 1112/1112 predicates, 107/107 flows | yes |
| Go kernel | `prismpath-go/` | `conformance_test.go` | no |
| C target (the reference for the `.ppt` execution semantics the substrates follow) | `prismpath-hw/interp.c` | `prismpath-hw/run_vectors.py`, `make cert` | yes |
| fabric RTL | `prismpath-hw/rtl/ppt_interp.sv` | cocotb gate `prismpath-hw/tb/`, then silicon certification, ledger rows #73 onward | yes (simulation) |
| eBPF/XDP | `prismpath-ebpf/*.bpf.c` | `cert_corpus.py` and the loader's certify, 124/124 in kernel | yes |
| MCU firmware, four ISAs | `prismpath-hw/avr/`, `rp2350/`, `esp/` | `certify_uno.py`, `certify_rp2350.py`, `certify_esp32.py`, board attached | no (hardware) |

Two references, deliberately: the Python engine is the reference for the flow language, and the C
target is the reference for the compiled image's execution, because the substrates are ports of
`interp.c` against `TABLE_FORMAT.md`. The frozen corpus is what both are judged by.

### Facet: quantizer, wire, spiral

| implementation | where | judged by | in CI |
|---|---|---|---|
| Python (reference of record, `PROTOCOL.md`) | `prismpath/telemetry/` | generates `prismpath/telemetry/conformance/` | yes |
| Rust | `prismpath-telemetry-rs/` | parity tests against the same corpora, bit for bit wire | yes |
| Lean model | `formal/FQ/` | proofs plus 623 evaluated bridge checks against the corpora | no (local gate) |
| C and RTL Zeckendorf codec | `prismpath-hw/codec-bench/`, `rtl/zeck_*.sv` | codec bench testbenches, silicon round trips, ledger row #118 | yes (simulation) |
| the Rust value model difference | `prismpath-preflight/` | documented: a non numeric string on a numeric field is 0 in Rust and an error in Python, surfaced as a finding | yes |

### Signed packs and the PolicyHost

| implementation | where | judged by | in CI |
|---|---|---|---|
| Python (reference) | `prismpath/hotswap/policy_pack.py`, `policy_host.py` | `prismpath/portable/conformance/hotswap.json`, `crypto_agility.json`, `crypto_migration.json` | yes |
| Rust | `prismpath-hotswap-rs/` | a pack signed on either runtime verifies on the other; and it verifies root statements, receipt bundles and flow manifests the Python engine writes (`prismpath/portable/conformance/receipts.json`, 245 canon/2 cases, among them the refusals of what canon/1 wrote) | yes |
| MCU | `prismpath-hw/mesh/` (monocypher) | the mesh recertification and the field walk, rows #136 | no (hardware) |
| kernel receipt sealing | `prismpath-ebpf/seal_receipts.c` | the unified trail rows #132 to #135 | yes |

### The cause code registry

One registry, `prismpath/kernel/causes.py`, spec `docs/design/spec-cause-codes.md`. The byte is emitted by
the Python engine (routing band), the pack verifier (authority and envelope bands), the fabric's
CAUSE register (row #129), the receipt stream on the wire (row #130), and the kernel loader on a hot
swap migration (row #131). The registry is append only and its hash rides the receipts.

## 5. How a change moves through the four people

1. The process owner edits the flow and runs `validate` and `test`; the change is a diff in a
   Markdown file with fixtures beside it.
2. The engineer's interface does not change unless a field did: `contract` says so, `capability` says
   which targets the flow still reaches, `compile` and the pack and envelope carry the signed image.
3. The operator swaps the pack in; the PolicyHost verifies the signature, the envelope, and the
   version floor, flips atomically, and writes one audit event either way. A short lived change is
   written as policy semantics with an `on timeout` edge back to the baseline rather than as pack
   expiry; the pack names the policy of record it overrides (`--overlay-of`) and `attest` shows it.
   `trail` is the operator's read side of the receipts. See `docs/guides/operator.md`.
4. The assessor reads the receipts: every decision with its cause, Merkle rooted, under a root
   statement the deployment signed with its instance key, naming the flow manifest the authority key
   signed, and anchored to a timestamp a third party can verify without trusting the emitter.

## 6. Where to read next

`docs/DICTIONARY.md` for the word this page uses for each thing, and why the losing synonym lost.
`docs/decoder-ring.md` for every term and an index of every document, module, kernel, and command.
`PROTOCOL.md` for Facet. `SPEC.md` for the flow format and Level M. `prismpath-hw/TABLE_FORMAT.md`
for the image. `docs/design/spec-secure-hotswap.md` for the swap. `docs/research/supporting-evidence.md`
for the row behind any number on this page.

Where a source file is certified and so cannot be renamed into the dictionary's words, a walkthrough
document sits beside it and reads it in plain language instead, one paragraph per function:
`prismpath-hw/EVALUATOR_WALKTHROUGH.md` for `interp.c` and `ppt_eval.h`,
`prismpath-ebpf/EVALUATOR_WALKTHROUGH.md` for the shared eBPF evaluator and the four programs' front
ends, `prismpath-hw/PPT_FORMAT_WALKTHROUGH.md` for one signed policy followed from the compiler to the
fabric, `prismpath-hw/esp-vision-node/FRONT_END.md` for the camera front end,
`prismpath-hw/esp-vision-c6/RELAY_WALKTHROUGH.md` for the two relays as one story, and
`prismpath-hw/rtl-tb/README.md` for the testbench index, a row per testbench with the command that
gates it.
