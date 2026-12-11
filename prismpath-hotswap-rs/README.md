# prismpath-hotswap-rs

The secure policy hot swap, natively: Ed25519 signed policy packs, envelope bounded image
validation, and the atomic, audited PolicyHost. `DIVERGENCES.md` at the repository root lists the places
where it answers differently from the Python host on purpose.

**What it mirrors.** `prismpath/hotswap/policy_pack.py` (the Authorized and Envelope bounded gates) and
`prismpath/hotswap/policy_host.py` (the Attested and Audited and atomic host), per
`docs/design/spec-secure-hotswap.md`. The `.ppt` image is a read only input here as in Python;
nothing in this crate touches the compiler or the image bytes, so the certified hashes stay exactly
what the FPGA and eBPF evidence rows cite.

**What enforces agreement.** A cross language contract gated by `tests/test_hotswap_conformance.rs`
against `tests/fixtures/hotswap.json`, a byte identical copy of `prismpath/portable/conformance/hotswap.json`: signatures are Ed25519 over Python's exact
canonical JSON bytes, so a pack signed by either runtime verifies on the other, and every refusal
uses the same stable reason strings the Python tests pin (`sig:missing`, `image:sha256-mismatch`,
`version:not-monotonic`, and the rest). Run `cargo test` in this directory; CI runs the tests and
clippy for this crate.

**What is here.** `src/lib.rs` (pack build and verify), `src/host.rs` (the PolicyHost and the audit
log: verify, envelope, version floor, stage, then the commit in the reference's order, intent record,
floor, audit event, the new image `active-<sha256>.ppt`, the record naming it, clean up; a rollback commits the same way;
a fresh host restores the active policy and records an interrupted commit; every audit event is fsynced before it has a leaf and a
write that fails is an `AuditWriteError`). The host trace corpus `tests/fixtures/host_trace.json`
is generated from the Python host, `tests/test_host_trace.rs` replays it byte for byte,
`tests/test_host_crash.rs` stops a swap and a rollback before each step, and `tests/test_host_cross_language.rs`
has each runtime open the other's state directory.
The receipt verifiers described next sit beside the host.

## The OS sandbox bindings (Linux only)

`src/sandbox` ports the per call sandbox: the Landlock backend with its seccomp filter (`landlock.rs`, `landlock_run.rs`,
`seccomp.rs`), the bubblewrap line builder and runner (`bwrap.rs`), the sandbox runner program (`exec.rs`), the profile
(`profile.rs`) and the rewrite the Claude Code hook makes of an allowed Bash call (`hook.rs`). It uses `libc` and no
other new dependency. `tests/fixtures/sandbox.json` freezes the pure data (the seccomp program, the Landlock rules for a
tree, every bubblewrap line, the rewritten commands), and `tests/test_sandbox_cross_language.rs` runs the same commands
over the same trees under the Python runner and the Rust one and compares the disk, the output and the exit status. It
needs Landlock for its Landlock legs (`PRISMPATH_REQUIRE_LANDLOCK=1` makes a missing one a failure) and skips the
bubblewrap legs where the host forbids user namespaces. The runner is also the program `prismpath-sandbox-run`
(`src/bin`), which needs no interpreter. It finds the workspace's control paths itself (`prismpath_rs::reading::controls`),
reads `--zone-hold`, lists the names that appeared while the command ran (`appeared.rs`) and records the observation the
receipt binds (`observe.rs`, to the run directory, or over the decider's socket when nested). Install it beside
`prismpath-agent-hook`, which names it by default; the two variables `PRISMPATH_SANDBOX_PYTHON` and
`PRISMPATH_SANDBOX_RUNNER` still name Python's runner instead. `tests/test_sandbox_runner_cross_language.rs` has the Rust
hook rewrite one command and runs it under each runner over the same tree, comparing the disk, the output, the exit
status and the observation, and has Python seal and verify what the Rust runner recorded. The profile compiler and the zone hold plan are in `agent::profile` and `agent::zone_hold`.

## The proxies of `agent run` (Linux only)

`src/agent_mcp` is the stdio MCP proxy (`prismpath/agent/mcp_proxy.py`): it decides each client request through the
readings of `prismpath-rs`, the core image `Policy` and the governor, and writes the receipt before it forwards.
`src/agent_egress` is the HTTP CONNECT proxy on a unix socket (`prismpath/agent/egress.py`) with the policy gate
(`egress_policy.py`). Both use threads, blocking IO and `libc::poll`, with no async runtime and no HTTP crate, and
neither reaches past loopback and unix sockets in its tests. `tests/fixtures/agent_proxies.json` freezes what Python's
proxies answer, and `tests/test_agent_proxies_cross_language.rs` runs the same scripted server and client through the
Python proxy and `examples/agent_proxies.rs`. Both decide under a policy image and a runs directory, with no agent home
(see DIVERGENCES.md).
## The agent hook
`prismpath_hotswap_rs::agent` is the Claude Code hook in Rust, and `prismpath-agent-hook` (`src/bin`) is the program Claude Code runs. It
reads one hook input from standard input and answers with one JSON line, as `prismpath agent hook` does. Given the same
input, workspace and agent home it gives the same standard output, exit code, journal lines and outcome lines, which
`tests/test_hook_io.rs` holds to `hook_io.json` under all four starter policies. A run it writes verifies in Python
(`tests/test_hook_io_cross_language.rs`). It reads the home's keys, recorded policy and sealed attestation itself and
also verifies a home's recorded policy manifest and its signed floor, and the older attestation form (`tests/test_hook_homes.rs`) and the home of a stream follower with its action floor (`tests/test_hook_followers.rs`), and denies anything it does not read. It reads the home's signed zone file (`agent::zones`) and holds the protected files and the index directory it names, and, on Linux, runs the Context Cloud adapter (`agent::contextcloud`) as Python does, as a subprocess of the `contextcloud` program over an index it reads itself. It reads an edit that changes the source of a file that defines no protected code as Python does, from the syntax trees of the old and the new text (`agent::contextcloud::editreach`, over `pyast`, which builds Python 3.12 trees with `rustpython-parser`), and checks a contract in the zone document the same way. `tests/test_edit_reader.rs` replays a frozen corpus of edits with what Python reads of each, and `tests/test_contextcloud_adapter_cross_language.rs` holds the adapter to Python's over the same worlds. On Linux an allowed shell
command, or one the person approves, is rewritten to run in the per call sandbox the policy compiles to (`agent::profile`
walks the policy's reading domain to the profile, `agent::zone_hold` plans the protected files the runner holds read
only, `agent::rewrite` makes `updatedInput`), under `prismpath-sandbox-run` found beside the hook, or under the interpreter and
runner named in `PRISMPATH_SANDBOX_PYTHON` and `PRISMPATH_SANDBOX_RUNNER`. Whoever sets the hook's environment would choose the
program that confines the command, so each of those two must be an absolute path to a regular file that neither the group nor
others can write. Any other value, or only one of the two, refuses a shell command that would run, with cause 129 and the reason
(`Runner::from_environment`, `tests/test_hook_io_binary.rs`). `tests/fixtures/profile.json` and `tests/fixtures/zone_hold.json` freeze the compile and the
hold, `tests/fixtures/zones.json` freezes the zone file reader, and `tests/test_hook_sandbox_cross_language.rs` and
`tests/test_hook_zones_cross_language.rs` have the Python hook and this one decide the same calls and compare
the answers whole. Each thing it does not read is a row of the root `DIVERGENCES.md`.

## Verifying receipts the Python engine produced

Release 0.1.2 signs: a deployment's instance key signs a chained root statement over each audit log,
and the policy authority signs a flow manifest that authorizes a Markdown flow. This crate is the
verify side of both, in Rust, for a consumer that has no Python: it checks what the Python engine
wrote and reports what Python would report, finding for finding. It has no signing path for either
(no key generation, no private key loading for statements or manifests), by design.

| module | mirrors | checks |
|---|---|---|
| `root_statement` | `prismpath/ledgers/root_statement.py` | a statement's form, key id and Ed25519 signature over the domain prefixed canonical bytes; the `prev` chain; leaf counts; the root against the log's leaves; truncation; pinned keys; policy authority keys in the log; one receipt bundle offline |
| `merkle` | `prismpath/ledgers/ledger_ots.py` | the RFC 6962 tree under the log (`prismpath_rs::merkle`): root, and leaf to root inclusion paths |
| `flow_authority` | `prismpath/hotswap/flow_authority.py` | a flow manifest against the flow (LF normalised hash), the trusted and revoked authority keys, and the version floor |

```rust
use prismpath_hotswap_rs::root_statement::{verify_trail, verify_receipt_bundle};
use prismpath_hotswap_rs::flow_authority::{verify_flow, VersionFloor};

// A log and the statements file beside it (run.audit.jsonl, run.audit.roots.jsonl), pinned to the
// deployment's instance public key (the 32 raw bytes of instance.pub).
let report = verify_trail(&log_text, Some(&statements_text), &[instance_pub.to_vec()]);
assert_eq!(report.status, "signed");          // or "signed-unpinned", "unsigned", "invalid"
println!("{:?}", report.finding_names());     // "root_mismatch", "log_truncated", "chain_broken", ...

// One receipt, self contained (the JSON `prismpath trail LOG --receipt IDX --json` prints).
let verdict = verify_receipt_bundle(&bundle, &[instance_pub.to_vec()])?;
assert!(verdict.ok);

// A flow, its manifest and signature beside it, the authority's public key, the revoked key ids
// and the versions already accepted.
let mut floor = VersionFloor::from_json_str(&floor_text)?;
let verdict = verify_flow(&flow_bytes, Some(&manifest_text), Some(&signature), &[authority_pub.to_vec()], &revoked, Some(&floor))?;
if verdict.ok { floor.accept(verdict.manifest.as_ref().unwrap())?; }   // then write floor.to_json_string() durably
else { println!("{:?}", verdict.causes); }  // "sig:invalid", "flow:sha256-mismatch", "flow:version-replay", ...
```

`verify_chain` takes the log's root function, so a different log can be checked the same way (the
epoch chain's roots are chained, not a plain Merkle root; pass `ChainOptions { log: "epoch-chain", .. }`
and your own `root_at`). The instance key and the authority key must stay apart: a host calls
`root_statement::check_separation` with its instance key id and the authority key ids before it
signs or runs anything, as Python's `run` does.

**What enforces agreement.** `prismpath/portable/conformance/receipts.json` is a frozen vector set
written by `prismpath/portable/gen_receipt_fixtures.py` from the Python reference (245 canon/2 cases, among them
the refusals of what canon/1 wrote, which is retired and has no twin: the
tree, valid and tampered audit trails, receipt bundles with 0.1.3's checks (`status`, `index`, `covered`, and the `problem` for a malformed bundle), flow manifests, the
version floor, the key separation). It is reproducible byte for byte, `prismpath/tests/test_receipt_vectors.py`
refuses drift and replays it through Python, and `tests/test_receipt_verify.rs` replays it through
this crate and requires every verdict to match. `tests/test_receipt_edges.rs` pins the places this
crate is stricter.

**Where Rust is stricter than Python.** Every difference listed here fails closed.

- Signatures are checked with `verify_strict`, so a small order public key is refused. Python
  accepts a signature under one; only a statement carrying such a key in an unpinned check could
  tell the two apart, and a pinned key is never small order.
- A JSON boolean is not an integer (`"seq": true` is `bad_format` here; Python's `isinstance(True,
  int)` lets it through).
- A pinned public key of the wrong length makes `verify_flow` return `Err`, as Python raises, even when
  another pinned key verifies the flow (Python stops at the key that verifies, so a bad pin listed after
  it is never read there); a signature of the wrong length is `sig:invalid` on both.
- A flow that is not UTF-8 is `flow:sha256-mismatch` (Python raises when it reads it).

A receipt bundle that is not shaped like one is no longer a difference: as 0.1.3's Python does, the
Rust function returns an `invalid` result with the same `problem` text (`bundle_problem`) and no
`Err`. `Err` is left for the cases where the reference still raises, a statement whose `key_id` is not
text, or is a list or object while a key is pinned.

**The number reading.** Documents are read as `prismpath.canon.loads_document` reads them: the literals
`NaN` and `Infinity` and a number beyond the double range are refused (an event holding one is a skipped log
line, a statement holding one is unreadable, and a manifest holding one is `manifest:bad-format`, all
reported), and a document that names canon/2 is read by the strict canon/2 reader as well, which refuses any
float, a duplicate key and an integer beyond plus or minus 2^53 minus 1. A canon/2 document is hashed over
its canon/2 bytes (`prismpath_rs::durable::document_bytes`). A document without the tag is canon/1, which is
retired: it is not read, hashed or verified (an untagged log line is skipped and the log no longer verifies,
an untagged statement is `bad_format`, an untagged manifest is `manifest:bad-format`).

**What it does not do.** It does not sign, create or load private keys for statements or manifests,
write an audit log or a statements file, check an OpenTimestamps or RFC 3161 anchor, or decide when
a root was signed (the statement's `time_us` is the signer's clock). The writers in other ports
(telemetry epochs, eBPF receipt sealing, the mesh firmware, the Rust, Go and JavaScript kernels) do
not yet produce root statements; see the changelog.

## Core images

`src/core_image/` is the Rust side of `prismpath.kernel` for a signed `prismpath.core/1` policy image and of
`prismpath.ledgers.core_evidence`. `core_image::Policy::new(image, domain)` loads an image under the reading domain of
a target kind (`core_image::ReadingDomain`, the kind supplies its own) and `decide` gives each reading's decision, as
`prismpath.kernel.decision.Policy` does. `core_image::domain` is the walk over a policy's reading domain by classes of
values, and `core_evidence` produces and verifies a run of decisions as signed evidence. `tests/test_core_image.rs`
holds the library to the Python reference by `core_image.json`.

## Policy distribution

`src/dist/` is the Rust side of `docs/design/spec-policy-distribution.md`, mirroring
`prismpath/distribution/`. `dist::envelope` reads and writes the distribution envelope and the sealed
container (signatures first, each an Ed25519 signature over the DSSE encoding of the envelope bytes),
and computes the envelope and release ids. `dist::trust` is the trust store and its durable file, and
`dist::verify::verify` is the one verifier, rules V2 to V11 in order, the first failure the only cause.
The kind table and each artifact's own check are in `dist`. Every document derives the one canon/2 serde
reader and writer of `prismpath_rs::canon2::codec`, so its field list is its member list.

```rust
use prismpath_hotswap_rs::dist::{trust::TrustStore, verify::{verify, PepView}, TargetKind};

let trust = TrustStore::load("state/trust.store");          // unreadable counts nothing (K1)
let mut pep = PepView::new(TargetKind::Host, "host/demo")?;
pep.qualification = Some(qualification_envelope);           // the envelope images are admitted under
let verdict = verify(&sealed, &body, &trust, &pep, now_unix_seconds);
match verdict.cause { None => { /* stage it, and keep verdict.time_floor durable */ }
                      Some(cause) => println!("{cause}") }  // "dist:seq-replay", "sig:invalid", ...
```

`tests/test_distribution_conformance.rs` replays `tests/fixtures/distribution.json`, a byte identical
copy of the corpus the Python verifier wrote, and gives every case that runs on Rust its own test. Each
must report the cause, the unchanged flag, the time floor and the envelope id Python recorded, and the
Rust writers must give back the corpus's bytes, the containers the Python writer sealed with the fixed
test keys included.

`dist::pep::Pep` is the enforcement point machine, `prismpath/distribution/pep.py` in Rust, and
`dist::pep::HostAdapter` puts the release it commits into a `PolicyHost` with `install_verified`. It
stages, commits, aborts, rolls back, applies revocations and rotations at once, lapses at expiry, keeps its
state in `<state_dir>/dist/` under the file names the Python machine uses, and signs a state record
(`dist::state_record`) with its instance key after every transition. A host whose enforcement point has
committed an envelope refuses `swap` and `rollback` with `dist:legacy-refused`.

```rust
use prismpath_hotswap_rs::dist::pep::{HostAdapter, Pep, REFUSE};

let mut pep = Pep::new("state", HostAdapter::new(host), instance_key, Box::new(now), REFUSE, true)?;
let fingerprint = pep.provision(&anchor)?;    // the operator compares it, then
pep.confirm(&fingerprint)?;
let ack = pep.stage(&sealed, &body)?;         // a signed state record, event staged or refused
let done = pep.commit("host/demo", 1, &policy_sha256, 0)?;
```

A runtime step that fails after its record is durable leaves the machine `reconciling` (section 9.5 of the
spec): it withdraws the runtime, refuses every decision, commit and rollback with `dist:reconciling`, and
tries again only at a tick or a start. `tests/test_distribution_reconciling.rs` runs that state case by case.

The bounds an engineer installs (section 21 of the spec) are `dist::install` and `dist::floor`. Install
statements signed by install keys, held in an install record apart from the trust store, give the host an
action floor it asks first on every request (`Pep::decide_request`), a fallback policy the host runs whenever
no release decides, and a ceiling list every release and install set must be inside. A `/2` anchor brings the
install keys and the first statements. `HostAdapter::with_layout` names the layout document an action floor is
held narrow to. `tests/test_distribution_install.rs` runs section 21 case by case.

`tests/test_distribution_pep.rs` runs the machine case by case, a commit killed at each of its steps and
at each step of the host's install among them, and `tests/test_distribution_cross_language.rs` has a
release Python sealed committed by the Rust host and accepted by the Python controller, and the reverse.

**Related.** The `prismpath swap` command drives the Python side of the same contract;
`prismpath-hw/` and `prismpath-ebpf/` consume the images this host activates.
