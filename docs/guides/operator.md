# The operator's day

The operator runs a governed system day to day: watches what it decides, judges whether the policy
needs to change, makes short lived changes when it does, and feeds what they learn back to the
process owner who maintains the policy of record. This guide is the operator's map. The other three
people are described in [`SYSTEM_MAP.md`](../SYSTEM_MAP.md) section 2.

## 1. Your console is Mission Control

**In the console.** The operating interface of Mission Control ([`mission-control-api.md`](mission-control-api.md))
is yours. It follows a sprint and lets you start, stop, pause and resume it, and answer the human queue by
picking an edge for a suspended run or recording the event a waiting run is to receive. It reads the policy
a deployment runs with its swap history, the live feed of a collector with a cause monitor over it, who
said what to which worker, fan outs, and routing quality (the lockfile, calibration, centroids and kappa).
Every action is an event in the console's own audit log before it runs, under `console/operating/` and the
session's fingerprint. `--read-only` mounts none of the controls. The CLI is the scripted path to the same
operations; `prismpath --help` lists your commands under "Operator".

## 2. Swap and attest

A policy reaches an enforcement point as a signed pack. Two of the `swap` actions are yours, and like the rest
of `swap` they need the `signing` extra (`pip install 'prismpath[signing]'`):

```bash
prismpath swap swap   --out <state dir> --pub <authority.pub> --envelope <env dir>/<envelope id>.envelope --ppt <new.ppt>
prismpath swap attest --out <state dir> --pub <authority.pub> --envelope <env dir>/<envelope id>.envelope
```

`--envelope` names the envelope by its base path, the one `swap envelope` wrote beside its signature
(`env/env1.envelope.json` and `env/env1.envelope.sig` are given as `env/env1.envelope`; naming the `.json`
file works too). Every swap, refusal and attestation is appended to `swaps.log` in the state directory, which
is the file `prismpath trail` reads.

When `PRISMPATH_INSTANCE_KEY` names the deployment's instance key, the host signs a root statement
after every one of those events, in `swaps.log.roots.jsonl` beside the log, and `swap` says on stderr
whether it is signing. The instance key is the deployment's own, made once with `prismpath ledger
keygen --out <dir>`, and it is never one of the authority keys: a host handed an authority key as its
instance key refuses to start. Mission Control signs its own audit log the same way when the variable is
set, and says so when it starts.

`swap` verifies the signature against the authority keys and the revocation list, checks the image
fits the envelope the engineer declared (fields, capabilities, size caps), refuses a version below the
persisted floor, stages the image, and flips atomically. Every attempt, accepted or refused, is one
audit event with a named reason (`sig:missing`, `image:sha256-mismatch`, `version:not-monotonic`, and
the rest of the cause registry). `attest` prints what the host is running, signed, so a reader can
check that the policy in force is the one they think it is. The engineer's three actions, `keygen`,
`envelope`, and `pack`, set up the structure you swap within; you do not need them day to day.

On stateful substrates a swap also carries a migration: the pack declares `by-name` (keep the
resident posture if the node still exists) or `reset-to` (park on the fail safe), and the loader
writes a migration receipt with cause 0 or 66 into the same signed trail as every decision receipt
(ledger rows #131 to #135).

## 3. A short lived change that expires by construction

You will want changes that hold for an incident and then go away. Do not model that as pack metadata.
Write it as policy semantics in the flow, so the same signed, decidable, receipted machinery carries
it and nothing on any substrate has to learn a new field:

```markdown
## heightened
-> gate: on event stand_down
-> gate: on timeout
```

The worked example is [`examples/operator_overlay/overlay.md`](../../prismpath/examples/operator_overlay/overlay.md):
a baseline posture (`gate`) that holds requests at `heightened` while `incident_active` is set and
severity is at or above two; the hold ends on your `stand_down` event or when the worker's
`timeout_s` elapses, and either way the run returns to the baseline node. The fixtures beside it
assert the deterministic routing, and `prismpath/tests/test_operator_overlay.py` exercises the real
suspension and both resumes. A `visits` cap on the baseline node keeps the hold and release loop
bounded, which the validator would otherwise flag.

How the timer fires: the engine is pure and never fires timers itself. A run holding at `heightened`
is checkpointed as `waiting` with its `timeout_s`; the reference scanner in `prismpath/workers/scheduler.py`
(`fire_due_timeouts`) runs on a tick, a cron entry or a systemd timer, and delivers `__timeout__` to
every due checkpoint, taking the `on timeout` edge. Your stand down is
`checkpoint.resume(ckpt, agent, event="stand_down")`, or the same through Mission Control.

Where this pattern does and does not reach:

- It holds wherever the engine runs, the Python, JS, Rust, and Go kernels, because event edges and
  the timer are engine features.
- Compiled table images skip event edges by design (`prismpath-hw/TABLE_FORMAT.md`, the declared
  subset), so a kernel, MCU, or fabric target does not see `on timeout`. `prismpath capability`
  reports the overlay flow as Level M for exactly that reason. On those substrates the short lived
  change is a swap in and a swap out, both attested in the trail, and the time bound that protects
  resident state is the refresh profile's staleness bound (row #125): a consumer past it parks on the
  fail safe with cause 64. If you need a timed reversion on a device, the host performs the second
  swap when the timer fires; the scheduler can drive it.

Marking the overlay so the owner can see it: pack it with `--overlay-of <policy of record>`. The name
rides the signed manifest, the host carries it into its active record, and `attest` prints it as
`overlay_of`, so anyone reading the attestation or the trail sees that a short lived change is in
force and which baseline it overrides. It changes nothing about verification or the version floor;
the owner's next version still wins when it lands.

```bash
prismpath swap pack --ppt overlay.ppt --fields ... --version 2 --overlay-of network_admission --priv authority.key --pub authority.pub
```

## 4. Running a flow, and the receipts it leaves

`prismpath run` writes receipts when you give it a log, one per decision and one more when the run
refuses, parks or escalates, with its cause, and signs a root statement over the log at the end of the
run when it has the instance key:

```bash
prismpath run flow.md --audit-log run.audit.jsonl --instance-key keys/instance.key
prismpath run flow.md --audit-log run.audit.jsonl          # PRISMPATH_INSTANCE_KEY instead of the flag
prismpath ledger keygen --out .prismpath                   # once: then every run here signs by default
```

With neither the flag nor the variable, `run` signs with the deployment's own key in its state directory,
`.prismpath/instance.key` (or `--state-dir` / `PRISMPATH_STATE_DIR`), and names that key when it does, so signing
by default is never silent. It does not look anywhere else. Without a key it writes the receipts and says, in a line of its own, that they are not signed. Every unsigned or unpinned result says so in its own line. A
deployment that should run only flows the authority approved adds the requirement:

```bash
prismpath run flow.md --require-authorization --authority-pub keys/authority.pub \
    --audit-log run.audit.jsonl --instance-key keys/instance.key
```

The flow then needs a valid flow manifest beside it (`flow.md.manifest.json` and `.sig`, which the
engineer writes with `prismpath authorize sign`). A flow that has none, was edited after signing, was
signed by a key you do not trust or one on the revocation list (`--revoked`), or carries a version below
the one this deployment already accepted is refused before it runs, exit 2, with its registry cause, and
the refusal is written to the log as a receipt. The accepted versions are kept in the state directory
(`--state-dir`, `PRISMPATH_STATE_DIR`, or `./.prismpath`). `PRISMPATH_REQUIRE_AUTHORIZATION=1` and
`PRISMPATH_AUTHORITY_PUB` set the same requirement for every run on the machine. Without the
requirement a flow manifest that is present is still checked when you pass `--authority-pub`, and the
result is printed, so a stale signature is never silently ignored.

`resume` takes the same flags and does the same things: it checks the flow's authorization, writes a
receipt for each decision it takes after the suspension (the human's choice is one, with `how` set to
`human`) and signs the root at the end, with the same default key lookup. Each receipt carries
`resumed` and `prior_steps`, and `seq` continues from the steps taken before the suspension, so a
reader can tell where the earlier run's receipts end; the root statement's trigger is `resume-end`.
A resume that refuses leaves a refusal receipt, as `run` does, and one that cannot resume (a choice
that is not an edge, a run that already finished) writes nothing, because nothing ran.

Authorization is checked wherever a flow is loaded to make decisions, not only by `run` and `resume`.
`compose` takes the same flags and checks the parent flow and the child flow of each fan-out before it
spawns or resumes anything; a fan-out whose flow is refused is left as it was, named in the output, and
the command exits 2. The timeout scheduler skips a refused flow and carries on with the rest. The
library does the same: `checkpoint.run_durable`, `checkpoint.resume` and `ledger_runner.run_ledgered_loop`
raise `FlowNotAuthorized` (with the registry causes) when `PRISMPATH_REQUIRE_AUTHORIZATION` is set and
the flow is not authorized, and a program that calls `engine.run` itself asks first with
`flow_authority.authorize_flow(path)` or loads the flow with `flow_authority.load_authorized(path)`.
Mission Control refuses to start a sprint that runs the sprint flow (`SPRINT_FLOW=1`) when the flow is
not authorized, and records the refusal; `flows/sprint_loop.md` ships in the package, so a deployment
that requires authorization signs its copy with its own authority key first.

## 5. Reading the trail

Every decision leaves a receipt with its cause code, Merkle rooted per session and anchored. The
operator's read side is `trail`:

```bash
prismpath trail run.audit.jsonl                  # everything: decisions by outcome, rule, cause; swaps; attestations
prismpath trail run.audit.jsonl --last 200       # the most recent 200 events
prismpath trail run.audit.jsonl --since 2026-09-09T00:00:00Z --json
```

It reads the append only log `prismpath.ledgers.audit_log` writes, checks that the Merkle root still verifies,
and summarises the window in cause code terms: how many decisions, which outcomes and rules, which
causes (0 clean, 34 the worker asked for a human, 36 nothing matched, 64 state went stale, 66 a swap
reset the resident state, and the rest of the registry), and every swap, refusal, rollback, and
attestation with its overlay line. A cause that starts climbing is the signal to look at the policy;
a root that no longer matches an anchored one is the signal that the log was edited. `trail` also
reads the root statements beside the log and says whether it is signed, unsigned (written without an
instance key) or invalid, and what it found; `--pub keys/instance.pub` pins the deployment's key and
`--receipt IDX` checks one receipt from its leaf to the signature, and `--receipt IDX --bundle-out
bundle.json` writes that receipt as a bundle you can hand to the assessor, who needs no log to check
it (`prismpath trail --verify-bundle bundle.json --pub instance.pub`). The console's
`/interactions` and `/prove/audit` (which now reports the log's signing status), the kernel and fabric receipt journals sealed by
`prismpath-ebpf/seal_receipts.c`, and the assessor's `ledger verify` sit beside it.

## 6. Feeding back to the owner

An overlay that keeps coming back is a policy change waiting to be made. Hand the owner the fixture
rows that would have caught it (`prismpath test` reads the same table you would write) and the
receipts that show the pattern. The owner's change then goes through `validate` and `test`, the
engineer's `contract` says whether the interface moved, and your next swap carries it.

## 7. Fleets of enforcement points

When a controller sends the policy to many machines, `swap` is not the path. The signed release arrives in a
distribution envelope, each machine verifies it itself, and you read the result in the fleet view. The owner's
side is in [`policy-distribution.md`](policy-distribution.md). Yours is these.

```bash
prismpath dist fleet --dir ctl --key controller/instance.key                  # who runs which policy, and what is open
prismpath dist fleet --dir ctl --key controller/instance.key --export otel    # or ocsf, or intoto
prismpath dist pep status --state pep-state --key pep/instance.key            # one machine's own view
```

The fleet view shows the policy each machine runs against the one the controller expects, and each finding
with its cause. `--export` writes the same records as OpenTelemetry events, OCSF 1.10.0 or in-toto statements,
one JSON document per line, each carrying the signed record it came from, so a log pipeline or an assessor
can check it. Only the controller exports.

A machine with no release does not stop deciding if the engineer installed a fallback policy and an action floor.
It decides by the fallback policy, and the floor still comes first. A ceiling the engineer signed lapses a
release that allows more than it, and the machine falls back the same way. The lapse is in the machine's record
as `dist:above-ceiling`.

An escalation the action floor makes is put to you. If the engineer enrolled you as an operator, you sign
an answer, `allow` or `refuse`, for that one request and that one machine. It lives at most 600 seconds and is
used once, and the engineer's floor limits how many `allow` answers a machine takes in a window. On the cFS
app the ground tool seals it:

```bash
python -m integrations.cfs.ground.answer seal --key operator1.key --pep <pep id> --receipt <receipt hash> \
    --policy <floor policy hash> -o answer.stmt
```

Add `--refuse` to refuse. Every answer a machine applies shows in the fleet view beside it. A `host`, a `mesh`
node and an `xdp` edge take no answer, since their floors never escalate.
