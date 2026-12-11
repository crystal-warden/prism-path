# Policy distribution

This guide is for the person who sends a signed policy to the machines that enforce it and has to know,
afterwards, which machine runs which policy. It covers the reference controller, the pull binding a host
uses, the engineer's install sets, the controller key, operator answers and the `prismpath dist` commands. The rules themselves are in `docs/design/spec-policy-distribution.md`,
and each rule named here by its letter and number is defined there.

## 1. The parts

There are three roles and they never share a key.

The owner holds the authority key. Only the owner signs, and the owner signs on the machine where the key
is. A signed release is a sealed envelope and its body.

The controller holds no authority key (F1). It stores what the owner sealed, checks it with the same
verifier an enforcement point runs before it offers anything, tells each enforcement point what it is
offered, and keeps the fleet view. Its own instance key signs its audit log and nothing else.

An enforcement point, the PEP, holds a trust anchor and its own instance key. It verifies every envelope
itself, keeps a floor so that nothing older comes back, and signs a state record after every change. A
host PEP pulls from the controller every 30 seconds. The controller never connects to it (B3).

Nothing on the wire is trusted for who sent it (B1). A forged commit can only make active a release the
owner signed for that PEP, so staging a release is consent to run it. A release the owner no longer wants is
revoked, not aborted.

## 2. Keys

```bash
prismpath swap keygen --out owner/        # the authority key, which stays with the owner
prismpath ledger keygen --out controller/ # the controller's instance key
prismpath ledger keygen --out pep/        # one instance key per PEP
prismpath swap keygen --out install1/ --name install1   # an install key, which signs the bounds (section 9)
```

The trust anchor names the authority public keys, the controller key, the install keys, the target kind and the
stream. The owner writes it once
and gives the same file to the controller and to each PEP of that stream. It prints the fingerprint the
operator of each PEP confirms.

```bash
prismpath dist anchor --pub owner/authority.pub --controller controller/instance.pub \
    --install-pub install1/install1.pub --target host --stream web/prod --out anchor.json
```

With one install key the install threshold is 1, and a PEP at threshold 1 takes its bounds only with a provisioning,
so a new ceiling or floor means provisioning it again. Section 9 uses two keys at threshold 2, which send sets by
message.

## 3. A first release

On the controller, enrol each PEP by its instance public key. Enrolling also serves the anchor's stream, and
a host stream needs the qualification envelope its PEPs hold.

```bash
prismpath dist enroll --dir ctl --key controller/instance.key --pub pep/instance.pub \
    --anchor anchor.json --qualification qualification.json --group web
prismpath dist serve --dir ctl --key controller/instance.key --listen 127.0.0.1:8471
```

On each PEP, provision the anchor and confirm its fingerprint with the owner by a channel the network does
not control (P2). The PEP follows no stream until the fingerprint is confirmed. It takes no release until it
holds a ceiling, and an action floor where its layout labels a command field, so the engineer seals them first
(section 9) and the PEP takes them with the anchor.

```bash
prismpath dist install --kind ceiling --list policy.ppt --stream web/prod --seq 1 --target host \
    --key install1/install1.key --yes --out ceiling
prismpath dist pep provision --state pep-state --key pep/instance.key --anchor anchor.json \
    --qualification qualification.json --install ceiling
prismpath dist pep provision --state pep-state --key pep/instance.key --confirm <fingerprint>
prismpath dist pep poll --state pep-state --key pep/instance.key --url http://127.0.0.1:8471
```

The owner seals the release and drops it with its body in the controller's inbox. The controller checks it
there and refuses to store what does not verify (F1).

```bash
prismpath dist seal --artifact policy.ppt --body policy.ppt --stream web/prod --seq 1 --target host \
    --key owner/authority.key --expires 1893456000 --qualification qualification.json \
    --out ctl/inbox/r1.sealed
cp policy.ppt ctl/inbox/r1.body
prismpath dist offer --dir ctl --key controller/instance.key --group web --stream web/prod --seq 1
```

A first release allows more than no policy at all, so it goes with the owner's widening statement (W3). `widen`
signs one for a sealed release. With no `--from` it covers any PEP, and with `--from` only a PEP whose active
policy is one of those hashes (W4).

```bash
prismpath dist widen --sealed ctl/inbox/r1.sealed --key owner/authority.key --out ctl/inbox/w1.sealed
```

Each PEP fetches the sealed envelope by its envelope id, checks it through V8, and only then fetches the
body, at most the signed `body_size` (B9). It stages the release, and the controller sends commit. The
controller offers a release's widening statement before the release itself.

## 4. Releases that allow more

`seal --held ctl` fills in `replaces`, the policy hash of the release stored on the stream just below the new
`seq`, and sets `widens` unless it holds that release and finds the new body allows no more. A `policy.ppt`
image has no order for a PEP, so for a host or a mesh table `widens` is false only on a renewal of the same
table or with a change statement (below). The
controller holds a release to the same test before it offers it to a target that cannot decide (W7). A PEP that can decide whether a policy allows more walks every reading of
the policy's finite domain and compares the verdicts, so it does not trust `widens` (W1), and it refuses a
release it finds larger whose `widens` is false even with a statement (W6). A host, a mesh node and the cFS app
cannot decide. They take a release on its signature alone only when `widens` is false and `replaces` is the
policy they have active (W2). A host and a mesh node also take a changed table on a change statement (W11).
Every other release needs a widening statement that covers them. A first install
goes from no policy to one, so every PEP counts it as larger and refuses one whose `widens` is false, even with
a statement (W6).

For a host or a mesh table the sealing tool and the controller also run the table comparator (W8). It walks
every node of the two tables over one register value of each class the atoms cut a register into, and says
whether the new table steps anywhere the old one does not. `seal --held` shows its answer as `comparison`, with
a witness register file when the table is larger, and its `scope`, `widening` or `change, not larger`.

A widening means the table allows more. For one that does not, `seal` asks you to confirm what the comparator
found, or takes `--yes` in a script, then seals the release with `widens` false and writes a change statement
beside it as `<out>.change.sealed` and `.body` (W10). A host or a mesh node takes the table on that statement
(W11). Without a yes it writes nothing. A table that allows more gets no statement from `seal`, and you sign its
widening statement with `widen` when you mean it. `rekey` refuses such a table unless you pass `--widens`, and
takes `--yes` for a change statement. The fleet view shows each rollout as a widening or a change, not larger,
and only a widening waits for an acknowledgement. No PEP runs the comparator, so each still checks bytes and
the statement it is given (W2).

The engineer's install sets work the same way on a host or a mesh node. `dist install --kind floor` or
`--kind fallback` with `--follows` compares the new table with the one it follows and shows the answer. For a
table that allows nothing more it asks you to confirm, or takes `--yes`, then seals the set with `widens` false
and writes an install change statement signed by the install keys beside it, as `install.change.sealed` and
`.body` (IS14). Hand it to the controller before the set. The node then applies the set as `install-applied`, and
nothing waits for an acknowledgement (IS15). A ceiling that only narrows needs no statement, since the node compares
two lists itself. Only a set that extends or enlarges what a node allows is a widening.

A ceiling is the engineer's emergency brake, so the controller offers one that narrows at once. The check against a
wrong ceiling is made before you sign it. `dist install --kind ceiling --held ctl` reads the controller's directory
and shows a lapse preview, which names each release the new ceiling is above and how many machines run it. Without `--held`, or
when the directory does not serve the stream, the preview says the fleet is unknown, which is not the same as
nothing lapsing. A ceiling that lapses nothing shows zero. The tool signs only when you say yes at the terminal, or
with `--yes` in a script, and without a yes it writes nothing (CL5).

```bash
prismpath dist install --kind ceiling --list table9.ppt --seq 2 --follows ceiling1 \
    --held ctl --stream site/mesh --target mesh --key install1.key --key install2.key --out ceiling2
```

For each machine it lapses, the preview looks for a release inside the new ceiling that is offered to it or
stored at the controller above the one it runs. When there is none it warns you that those machines run on their
fallback policy, named by its install `seq` and set id, or refuse everything but what their action floor allows,
until a release that fits ships (CL6). The warning does not stop the yes.

For a planned change add `--staged`, and `--canary GROUP` when the group is not named `canary`. The tool writes
`install.ceiling.rollout.json` beside the set. Copy it into the controller's `inbox/` with the set. The
controller offers the ceiling to the canary group first, and to everyone else once each canary machine reports it
applied and a later record with no lapse the preview did not name. A canary machine that refuses it, or lapses
where none was expected, stops the rollout, and you seal the next ceiling. The rollout option is not signed. It
only paces the controller, which may always hold a set back, and no PEP reads it. Leave it out, or seal without
`--staged`, and the ceiling goes to every machine at once (CL7).

The reading domain an agent policy is compared over is the one the engineer who installs PrismPath defines: the
values the classifier produces for each category, true and false, and each int's min to max. A policy whose
rule names a value outside it, such as a tool the classifier does not produce, is refused when it is loaded and
when a PEP checks it, with `policy:out-of-domain`, and a reading whose category value is outside it is refused with
the same cause before the policy decides it. The comparison walks the combinations the classifier never gives as well, so
a release that allows more on one of them is larger, and one that refuses more there is a tightening.

A commit holds the release to the widening rule again against what is active then (C3). A renewal staged against
a release that lapses before the commit goes from no policy to one, so it needs a statement that covers that.

A PEP commits a release only whole. It computes the release id again over the artifacts it staged, and when
that is not the signed `release`, because a transport left out an `agent.zones`, a `sandbox.profile` or a
`policy.spiral`, the commit is refused with `dist:incomplete` (C2).

A rollback is held to the same rule (RB3). A rollback to a release identical to the active one is never a
widening. On a host or a mesh node a local rollback to an older table works only when the kept release says it
widens and holds a widening statement that covers the newer policy, or holds a change statement from it. When the owner signed the older release,
the newer policy's hash was not known, so in practice that is a statement with an empty `from`. A kept renewal
says it does not widen, so it is never a rollback target from another table. Without one the owner releases
the older policy again at a higher `seq`.

## 5. Groups and the two rules

A group runs under one of two rules (F3). Under `each` a member is sent commit as soon as it staged, so one
refusal stops only that member. Under `all` nobody commits until every member staged, and a refusal or the
end of the stage window aborts the whole group. The stage window is 120 seconds, and 500 milliseconds on
the mesh. The commit window is 120 seconds, and on the mesh the commit's delay plus 2 seconds. A rollout
whose commit window ends with a member still not committed is `partial` and stays open until that member
reports.

`offer --delay` gives the commit a delay in milliseconds. Each PEP makes the release active at its own
monotonic time plus the delay (B8), which is how a mesh flips together without a shared clock. A PEP holds
a delayed commit in memory only, so a restart before it falls due loses it. The controller keeps sending
commit to every member that has not reported `committed`, after the commit window as well, so the PEP takes
it again on its next poll or the next send.

A PEP that is behind on the trust chain is offered the trust statements it lacks, in order, and nothing else
until it holds them all (F6). A refusal in that time is filed against the statement, never against a
rollout. A revocation or a rotation reaches every PEP whatever its `targets` says, since one trust sequence
counts the same for all of them.

## 6. The fleet view

```bash
prismpath dist fleet --dir ctl --key controller/instance.key
```

For each PEP it shows the policy and `seq` the controller expects, the ones the PEP last reported, and the
open findings. The controller checks every state record in the order of H6. A record that does not verify
under the enrolled key is `fleet:state-invalid`. A counter that did not rise, or an epoch older than the one
before the current, is `fleet:state-replay`. A policy other than the expected one is
`fleet:policy-mismatch`, found from the hashes the record's header carries. A PEP whose active release has a
`policy.core` also sends the decisions it made since its last record, at most 64, as a Facet stream of that
policy (H5). The stream's preamble names the policy and its layout, so a body built from another policy is
`fleet:policy-mismatch` too, and a body that does not decode under the policy it names is
`wire:codebook-mismatch`. Three intervals with no record is `fleet:silent`. A refusal is filed under the
cause the PEP gave. Each finding stays open until a later record clears it (F4). The same view is served at
`GET /dist/v1/fleet`, and its field names follow the OPA status API where they fit.

The controller writes every offer, ack, commit, abort, finding and trust statement to its own audit log,
signed with its instance key (F5).

### Exports

The controller exports what the fleet view holds, and only the controller does. No PEP exports anything.

```bash
prismpath dist fleet --dir ctl --key controller/instance.key --export otel     # OpenTelemetry events
prismpath dist fleet --dir ctl --key controller/instance.key --export ocsf     # OCSF 1.10.0
prismpath dist fleet --dir ctl --key controller/instance.key --export intoto   # in-toto statements in DSSE
```

Each writes one JSON document per line. For each PEP that is the last accepted record of each event and
each open finding. The signed record stays the evidence. Every export carries the record's signed bytes in
base64, and `prismpath.exports.records` has `check_otel`, `check_ocsf` and `check_intoto`, which read
those bytes again under the PEP's enrolled key and refuse an export whose fields are not the record's. A
finding carries the record it was filed on. One filed with no record, such as `fleet:silent`, carries the
PEP's last accepted record and says so. A record from a sender that is not enrolled carries its bytes and
has no key to check them by. A held install statement (H13) carries its sealed envelope.

The OpenTelemetry events are named `prismpath.dist.state` and `prismpath.dist.finding`. Their attributes
are every field of the record under `prismpath.dist.record.`, with the cause code, the hashes, `seq`, the
reconciling entry and the install entry, and the controller's own reading under
`prismpath.dist.controller.`, which is the group, the stream, the controller statement's epoch id, the full policy
hash and the scope of the rollout a commit ends. `export.to_otel_sink` hands them to an OpenTelemetry
logger.

In OCSF a commit or a lapse is Device Config State Change (5019) with activity 99, named `Commit` or
`Lapse`, and a finding is Detection Finding (2004). The record is in `raw_data` and its SHA-256 in
`raw_data_hash`. Every PrismPath field is under `unmapped`. Other events go to the OpenTelemetry export
only. A test checks every exported commit, lapse and finding against a compiled subset of the OCSF 1.10.0
schema for these two classes and the objects they reach, so each has its required attributes, no unknown one and
values in their type and enum. The rest of the OCSF schema is not checked.

The in-toto export is one Statement v1 per commit, in a DSSE envelope signed by the controller's instance
key. Its subject is the record by its SHA-256 and the committed policy and release by theirs. Its predicate
holds the record and its fields.

A rollout's scope is exported as the controller marks it. `prismpath.dist.controller.widening` is true only
for `widening`, a release that allows more than the one it replaces. A change that is not larger is never
exported as a widening, and neither is the older mark `larger by rule`, which says only that a table
changed. A 64 bit field above 2^53 - 1 is written as a decimal string.

### OpenSSF Gemara exports

Decision receipts, zone readings, and cause mappings can also be exported as OpenSSF Gemara JSON documents.
The exporter is read only and never locks, seals, or modifies the run directory or floor log it reads.

```bash
prismpath dist export --format gemara --run runs/session1 --keys ~/.config/prismpath --out gemara/
prismpath dist export --format gemara --floor-log floor-receipts.jsonl --keys ~/.config/prismpath --kind enforcement
prismpath dist export --format gemara --kind mapping
```

The exporter verifies what it exports before it writes anything. `--keys` names the directory that holds the
reader's own copies of the public keys, `instance.pub` and `authority.pub`, or `instance.pub` and
`dist/anchor.json` for a home that follows a stream. A run must be sealed, and its sealed files must pass the same
check `prismpath agent verify` makes, with the root statement signed by the pinned instance key, the policy image
signed by the pinned authority key, and every receipt replayed through the reference kernel. The journal's receipts
must be the sealed receipts byte for byte, and every line of the outcomes file must hold its hash chain and fit the
receipt it names. When the keys directory pins a witness as `witness.pub` or names one in `witness.url`, the run must
also be witnessed as `agent verify` reads it, with a cosignature under the run's own name, so a run `agent verify`
refuses exports nothing. With `--ask-witness URL` and `--run`, the export also asks that witness for the last root it
cosigned for the run, and a run shorter than that root, or whose first receipts do not have it, exports nothing. The
AuditLog summary then says what the witness answered. A floor log must hold its hash chain and carry a seal by the pinned instance key over every line.
Evidence that fails any check exports nothing, and the command exits 1 and names the check. A rewritten journal is
never exported as Clear, and a forged outcome line is never exported as an approval.

`--unverified` exports evidence that does not verify or cannot be verified, such as an unsealed run or a bare file
of receipts given with `--receipts`, which always needs it. Every action and assessment from such evidence then
opens with the word Unverified, each log's description says how many receipts were not verified, and no policy
reference says signed.

The verification has limits. It covers what the run's signature covers. Receipts cut from a journal together with
its seal files leave a run that reads as never sealed, which exports only as unverified. The marks a journal line
carries beside its receipt, such as the uncovered flags, the grant and the route table digest, are covered through the
journal's hash in the signed manifest, so a run whose journal changed after the seal exports nothing. A run sealed before
the manifest named that hash binds no mark, and each log's description says so. The outcomes file is chained and bound to the journal but is not under the
signed root, so a cut tail of it cannot be told from a file that never had more lines. Verification covers the
receipts present and claims no completeness, since an older complete sealed set verifies and a receipt never written
leaves no trace, and each log's description says so. The agent's hook answers a decision not made within its 30
second deadline with a deny and the cause `agent:hook-error` and writes no receipt, so no action shows that refusal,
and a run of such denies is invisible to the logs. A decision still running at that deadline can leave a journal line
for an answer Claude Code never received, which exports as the decision the line records. Claude Code was told deny,
so such a line can only show less protection than happened (SPEC.md, the hook's time bound). An allowed call whose
outcome line is bound to it names that outcome and its source in the action's message, so a call that ran, one that
failed and one with no outcome are told apart. The Gemara logs cover decisions on requests. A change of the policy itself, such as a release accepted or refused
at a point, a widening, a rollback, a lapse or a revocation, is exported in the OpenTelemetry, OCSF and in-toto forms
only, and no Gemara document records it. The audited target is the session and not a resource, so the
logs name the session id as their target and no workspace or route.

Each decision receipt becomes an action in a Gemara EnforcementLog. Refusals map to Enforced, calls that ran after
an escalation and operator answers map to Tolerated with the exception named, undecidable or unanswered
escalations map to Undetermined, and allows map to Clear only when every cited assessment passed. Zone and
information point readings become assessments with evidence in a paired Gemara EvaluationLog, and cause
codes map to NIST control identifiers from the cause crosswalk in a Gemara MappingDocument.

The EvaluationLog evaluates each call against the PrismPath policy rule that decided it and nothing else. Its
requirement is that rule of the policy image. A requirement id is a per receipt name, `receipt-N:` followed by the
method id, and is not an entry of any control catalog. Each assessment's required `applicability` holds the receipt
format, because PrismPath keeps no applicability group. A refused call reads Failed, and the Enforced action in the EnforcementLog cites that finding, as the
EnforcementLog schema words it. The refusal is the rule holding, and the message of the finding says so.
No NIST control appears in either log. How a cause relates to NIST SP 800-53 is stated once, in the MappingDocument,
with the crosswalk's note of what each cause does not satisfy. Every pointer from an EnforcementLog action into the
EvaluationLog names an assessment the EvaluationLog holds, and a test holds that.

The zone assessment says only what a zone information point said. A call that changes no file, such as a read or a listing, has
no zone assessment, since the zone information point is asked only about writes, deletes and mutating shell commands. A change
made when no zone was declared reads `zone_reach` `none` without any zone information point having looked, so its assessment is
Not Applicable and names no Context Cloud step. It stays in the EvaluationLog and is not cited by the action, so it
does not keep an allowed call from Clear, since Gemara holds a Clear action to cite only Passed assessments. A `none` is
Passed only when the journal line records how many questions the zone information point put to Context Cloud. A floor receipt
names the zone its rule matched and carries no `zone_reach`, so the export carries the zone's name and never adds a
`zone_reach` value. The limit the zone information point has stays in the export too. A local git command that rewrites files,
such as `git stash pop`, counts as a call that changes files, so when its reading carries zone fields it gets a zone
assessment the way a write does.

An escalation is Undetermined when a person may still answer it and no answer is recorded, which is the case at the
agent's hook. The gateway, the MCP proxy and the egress gate ask no person. Each answers an escalated request by
refusing to forward it, so an escalation decided there is exported as a refusal, a Failed assessment with an Enforced
action that cites it and a message that says where it was held. The export knows the point from the journal line, where
a gateway line carries the digest of its route table, an egress gate line carries the digest of its allowed host list
and an MCP proxy line names the proxy. Those marks sit beside the receipt and are covered by the journal's hash in the
signed manifest.

Every evidence item is carried inline. A receipt's evidence is the receipt itself, and its description gives the
SHA-256 of the receipt's canonical bytes, which is the leaf the run's signed Merkle root covers. Gemara reads a
digest as covering the whole file a source names, so the export writes no digest and makes no integrity claim the
reader could not check against that file.

No record of a person's answer to an escalation exists. What exists is an outcome line saying the call ran, which
under the launcher is a claim of the agent's own process. So a call that ran after an escalation is exported as
ran after an escalation, with the approval inferred from the outcome event and not recorded, and its exception
names the PrismPath Outcome Record. The message says whether the export checked the outcome line against its receipt
and the chain. A policy reference is titled signed only when the export checked the authority's signature over that
image, which it does for a verified run. A floor log's seal covers its receipts and names the SHA-256 of the floor's
policy the home held when it sealed. A PEP that applies an operator answer keeps the sealed answer it verified and its
body beside the floor log, in `floor-receipts.jsonl.answers`, before it writes the receipt that names it, and the seal
names each kept file with its SHA-256. The export checks each kept answer again. Its envelope id must be the one the
sealed receipt names, an operator key of the anchor pinned in `--keys` (`dist/anchor.json`) must sign it, and it must
be bound to the floor's policy, to the receipt it answers and to this PEP. A log that fails any of these exports
nothing. An operator key enrolled later by an `install.trust` is not in that anchor, so the reader pins an anchor that
holds it. A floor log written before the PEP kept answers still exports, and each of its operator answers says the
export did not re-verify it. The export does not call the floor's policy or an operator answer signed.

A core receipt records the target a decision took and not the rule that matched, so the export works out the rule
again from the reading and the image. A test holds that to the reference kernel. For each shipped starter and a seeded
sample of the agent's reading domain, the rule the export names is the first rule the kernel's own evaluator takes.
A reading the export cannot attribute gets no rule index and is named by its target instead.

An `Enforced` action on a receipt of the agent's hook means the hook answered deny and Claude Code is trusted to obey
that answer. No test runs Claude Code to show that a denied call never ran, which is a stated limit. Under
`prismpath agent run` the sandbox also holds what it confines. A recorded Claude Code run that shows a denied call
never ran is future work (SPEC.md, what a hook receipt shows). When Claude Code sends a PostToolUse or
PostToolUseFailure event for a call the hook refused, the run keeps it as an unbound outcome line with the reason
`receipt-was-a-refusal`. The export puts that line to the refusal with the same tool use id and exports the refusal as
Undetermined with a message naming the event, so its rule is a Finding in the AuditLog and never a Strength.

#### The Policy of a signed release

`--kind policy` emits a Gemara Policy for the release a signed manifest describes, and `all` emits it beside the logs
when `--manifest` is named.

```bash
prismpath dist export --format gemara --kind policy --manifest agent-default.policy.md --pub owner/authority.pub
```

The manifest is checked as `dist seal --manifest` checks it, with its signature under `--pub`, the rules source
compiling to the image byte for byte and every side file by its hash. The Policy is built only from what that check
returns. Its id is `prismpath-policy-` and the first 16 hex digits of the image hash, which is the id the logs already
cite, and its version is the full image hash. The id names the rules image and not the release, so releases that share an
image share it, and the manifest hash in the Policy's mapping reference is the release's identity. Its date and both of its timelines are the release's `not_before` and
`expires`, since PrismPath evaluates and enforces in one decision. Its title is the manifest's id, stream and sequence,
and its description is the manifest's `description` line when there is one. Its scope names the targets, the egress
hosts and the protected names of the zone file and of `policy.cc_protected`. It also names the information points
of `policy.points`, the git remotes of `policy.allowed_remotes` and the Context Cloud index file with its hash as
technologies, and it lists the policy a release replaces as a mapping reference with its image hash. The terms that
are a number, a word or a yes (`policy.max_processes`, `timeout_s`, `shell_many`, `local_model`, the Context Cloud
freshness, certainty and engine agreement, `grant_classes`, `toolchain_dirs`, `ro_mounts`, and whether a release
that replaces another widens it) have no typed field in a Gemara Policy, so one sentence of the description states
each in the manifest's own key names. A term the manifest does not state is not written. It imports nothing. It declares one Gate
method for each rule of the image (`rule:N`), for each refusal the kernel gives before any rule (`core-refusal:<cause>`),
for each rule target (`target:<target>`, what the logs name when a decision cannot be put to a rule) and for
`undetermined`, so every method a log of a run under that image names resolves to it. It also declares the kernel's
decision as its one evaluation method, `kernel-decision`. Each method names the PrismPath software and its version as
its executor, the same actor the logs name as their author, and the Policy's `non-compliance` says what follows a
request that does not comply.

A Policy needs people, and PrismPath holds keys and not people. The owner writes them in a file beside the manifest
named `<name>.people.json` for the manifest `<name>.policy.md`. It is JSON with these members, and every one is
required except where it says optional.

| Member | What it holds |
|---|---|
| `format` | `prismpath.gemara-people/1` |
| `author` | The Actor the Policy names as its author, with `id`, `name` and `type`, the type one of `Human`, `Group`, `Software` or `Software Assisted`. `version`, `description`, `uri` and `contact` are optional |
| `parties` | A list of Actors in the same shape. A `contact` holds a `name` and optionally `affiliation`, `email` and `social` |
| `roles` | A list of roles, each an `id` and a `title`, with an optional `description` |
| `assignments` | A list binding each role to parties, each a `role-id` and a list of `party-ids` |
| `contacts` | The RACI, lists of role ids under `responsible` and `accountable`, and optionally `consulted` and `informed` |

Every role a contact names must be declared, every accountable role must have an assignment, and every assignment
must name declared roles and parties. The export copies the file as written and never guesses or fills in a person.
When the file is absent or lacks a member, `--kind policy` exits 1 and names the file and what it needs, and `all`
writes the logs and says the Policy was skipped and why. The people file is not signed. It says what the owner wrote
and nothing checks it against the keys that sign the release.

Neither log names an assessment plan. A Gemara assessment plan needs a layer 2 requirement, and PrismPath has no
control catalog to take one from, so the rule that decided a call is cited once, as the action's enforcement method,
which the Policy declares. The logs validate without the plan, which the schema makes optional.

The CI Gemara job runs `cue vet -c -d '#Policy'` on a Policy emitted from a test release and a test people file,
beside the checks of the logs, and the local test does the same when `GEMARA_CUE` and `GEMARA_SCHEMAS` are set. A test
holds that every method the logs of a run name under a release's image resolves to an enforcement method of that
release's Policy.

The Policy has limits of its own. A floor receipt and an operator answer cite the floor's policy, which is an install
set and not a release, so no Policy is emitted for it and those methods resolve to no Policy document. No control
catalog or guidance catalog exists, so the Policy imports none and names no risks and no retention.

The Policy states the signed terms and does not make them hold. The sealing tool refuses a value key that no
enforcement point holds yet, so a term the description states that no point holds is the signer's word and not a limit a
point enforces.

#### The AuditLog of a verified run

`--kind audit` emits one Gemara AuditLog for the run named with `--run`, and `all` emits it beside the logs. With
`--out`, `--kind audit` also writes the EnforcementLog and the EvaluationLog the AuditLog cites. Printed to standard
output the AuditLog comes alone, and standard error says the cited logs were not written.

```bash
prismpath dist export --format gemara --run runs/session1 --keys ~/.config/prismpath --manifest agent-default.policy.md --out gemara/
prismpath dist export --format gemara --run runs/session1 --keys ~/.config/prismpath --manifest agent-default.policy.md --kind audit
```

An AuditLog is made only from a run that verified under the reader's pinned keys. With `--unverified` there is none:
`--kind audit` exits 1 and says so, and `all` writes the logs and says the AuditLog was skipped. `--manifest` names the
people file only, `<name>.people.json` beside the manifest, which is the file the Policy reads. It is not checked as a
release here, so `--pub` is not needed, and the run's own policy image is the criterion. The owner's defaults are these.

- The author, the owner and the stakeholders come from the people file. The person who runs the export is the party
  the file assigns a role with the id `auditor`, and the file must declare that role and assign it, or the AuditLog is
  skipped and the message names what is missing. The owner's RACI makes `auditor` the responsible role and takes the
  accountable, consulted and informed roles from the file's `contacts`. PrismPath is never named as an auditor, author
  or party. A file that makes it one is refused. When the people file is absent the AuditLog is skipped with the same
  plain message the Policy gives.
- The criterion is the signed policy image, by the mapping reference id the Policy uses (`prismpath-policy-` and the
  first 16 hex digits of the image hash). The reference has a url only if the Policy has one, and the Policy has none,
  so the AuditLog has none either, and a reader finds the image by its hash. A Policy document with that id exists only
  where a signed manifest of the image was exported, and a home made from a starter with no manifest has none, which
  the criterion's remarks say.
- One result is made for each rule that decided in the run (`rule:N`, or the kernel refusal or target a decision
  could not be put to a rule under). A rule whose calls were all answered with a refusal or held is a Strength. On a
  receipt of the agent's hook that refusal is the hook's deny, which Claude Code is trusted to obey, and the summary
  repeats that limit.
  A rule that decided any allowed or tolerated call, which includes an escalation that ran after an approval inferred
  from its outcome line, is an Observation. A rule with any call that was not settled, such as an escalation with no
  recorded outcome, is a Finding, and a Finding outranks an Observation. Allowed calls are Observations by the
  exporter's own reading, since the owner's defaults name only the other three. No result is a Gap, by design. The
  AuditLog states no retention period and does not say the audit was independent, since neither is in the run.
- Each result cites the files its statements rest on, each as evidence by the digest of the whole file and its size.
  It cites the EvaluationLog and the EnforcementLog with the entry id of the rule, which selects the control or the
  actions of that rule. It cites the run's `receipts.jsonl` and `receipts.roots.jsonl`, which the signature covers,
  `run.json`, which binds the keys and the journal's hash to it, `journal.jsonl`, whose marks the dispositions read,
  and, when the run holds them, `outcomes.jsonl` and `receipts.roots.witness.jsonl`. The log digests are over the bytes
  the export writes for each log (indented JSON, sorted keys, a closing newline), so an AuditLog cites the files `--out`
  writes in the same command and no other copy. A log exported later, under another PrismPath version or without the
  same floor log, has other bytes and does not match. When a floor log is exported in the same command, the logs hold its
  actions too, and the digests cover them. No result covers those floor decisions and operator answers, and the
  summary says how many there are.
- The summary names the keys the run verified under, the instance key, the authority key or trust anchor and, for a
  witnessed run, the witness key, each by the SHA-256 of its public bytes. A run directory carries its own public
  keys, so `--keys` naming the run directory itself, or any copy taken from it, proves nothing. The reader's own
  copies, held apart from the run, are the ones that count, and the reader compares the ids in the summary with them.
- Retention is not stated. No Policy carries a retention obligation yet, so no evidence item names one, and the summary
  says so.
- The summary states what the record cannot show. A run is witnessed when the reader pins a witness key as
  `witness.pub` beside the other keys and the run verifies under it as `agent verify` reads it, with a cosignature in
  `receipts.roots.witness.jsonl` under the run's own name. Then the summary says a cut after the witness saw a root
  shows in this record, except a return of the whole run to an earlier seal the witness also cosigned, which shows only
  by asking the witness with `prismpath agent verify --ask-witness` or `prismpath dist export --ask-witness URL`. A run
  the witness does not let verify exports nothing. With no witness pinned the summary says a cut together with its seal files is not detectable from this
  record. In both cases the record holds only what reached a receipt. Every seal asks the witness a home names in
  `witness.url` (`prismpath witness serve`), so a run is witnessed when its home names a witness that answered.

The AuditLog's date and every evidence time are the run's seal time, since a receipt carries no clock of its own, and
the author is whoever the owner wrote. Its description names PrismPath and its version as the software that generated
it and says each result was typed by a fixed rule from the dispositions. An owner who wants the author to say so too
can give the author the type `Software Assisted`. It does not say the audit was independent, because the schema has no field for
independence. The CI Gemara job runs `cue vet -c -d '#AuditLog'` on an AuditLog emitted from a test run and a test
people file, beside the Policy check, and the local test does the same when `GEMARA_CUE` and `GEMARA_SCHEMAS` are set.
The people file still needs the same members as for a Policy, and an `auditor` role besides.

Every document states `gemara-version` 1.1.0, the specification version the pinned Gemara schema commit's own examples
declare. The repository's VERSION file is its build version and not that. A test reads the examples of the pinned
schemas and fails when they declare another version, so the two cannot drift apart unseen.

Gemara marks its EnforcementLog schema as experimental upstream, so its field layout may change in future
Gemara releases. Because core decision receipts do not carry a per decision clock, the exporter uses the
signed root statement timestamp on a sealed run or an explicit timestamp flag rather than inventing a time.

## 7. Revoking and rotating keys

A revocation list replaces the one before it and is applied as soon as a PEP verifies it. `revoke` starts
from the latest list the controller holds, adds and drops what it is told, and refuses a list that drops a
key, or an envelope or a policy that no floor has passed (R8). Raise a floor past an old entry first, and
drop it in the next list.

```bash
prismpath dist revoke --held ctl --key owner/authority.key --entry envelope=<id> --out ctl/inbox/t1.sealed
prismpath dist rotate --held ctl --key owner/authority.key --new owner/next.key --out ctl/inbox/t2.sealed
```

A revocation that removes the key under the active release makes every PEP lapse at once (R5). `rekey`
avoids that by doing the work in order. It rotates to the new key, releases under it, waits for the group
to commit, and only then revokes the old key. The new key comes from `prismpath swap keygen --out owner/
--name next`.

```bash
prismpath dist rekey --dir ctl --key controller/instance.key --old owner/authority.key --new owner/next.key \
    --body policy.ppt --qualification qualification.json --group web --stream web/prod --seq 2 \
    --target host --expires 1893456000
```

The controller offers the trust statements a PEP lacks before any release, and in order (R1).

## 8. An agent home

An agent home follows a stream the same way. The home holds its instance key and no authority key.

```bash
prismpath agent init --follow web/agents --anchor anchor.json --install ceiling --install floor
prismpath agent init --follow web/agents --confirm <fingerprint> --yes
prismpath dist pep poll --kind agent --state ~/.config/prismpath/agent --key ~/.config/prismpath/agent/instance.key \
    --url http://127.0.0.1:8471
```

A release for it holds `policy.core` and `egress.hosts`, and may hold `agent.zones` and `sandbox.profile`. The
hook, the egress proxy and the MCP proxy read the committed release on every load and check it again. The
egress proxy reaches the committed hosts and no others, so `--allow-host` is refused. The project and the index
of the zones are the home's own setting in `zones.local.json`.

## 9. The engineer's install sets

The engineer who installs PrismPath signs three things beside the owner's releases, on any kind (spec section 21).
They are sets, and each is signed by the install keys, which are a role of their own with a threshold of their
own. The owner's authority key never signs one.

| Set | What it says | When it decides |
|---|---|---|
| Action floor | What this kind always allows, or always puts to a person | First, on every request, in every state |
| Fallback policy | What the machine decides by when no release is active | After a lapse, a revocation or a ceiling that removes the release, and while locked |
| Ceiling | What no release, floor or fallback policy may allow | Checked when a release, floor or fallback policy is staged, and again at every start and tick |

A machine takes no release until it holds a ceiling, and an action floor where its layout labels a command
field. Until it holds a ceiling it also takes no fallback policy and its action floor allows nothing. So send or
bring the ceiling first, since a fallback policy that comes before it is refused, in a provisioning too. An existing
machine upgraded to this version takes no new release until it is provisioned with its bounds. One with no fallback
policy refuses when it has no release, as before. Each set has its own `seq`, and
a lower or equal one is refused as a release is (IS6).

Name the install keys, and the operator keys of section 11, in the anchor when you write it. The PEP prints the
envelope ids of the install statements it came with beside the anchor's fingerprint, and `enroll --install`
tells the controller them.

```bash
prismpath dist anchor --pub owner/authority.pub --controller controller/instance.pub --target mesh \
    --stream site/mesh --install-pub install1/install1.pub --install-pub install2/install2.pub \
    --install-threshold 2 --out anchor.json
prismpath dist enroll --dir ctl --key controller/instance.key --pub pep/instance.pub --anchor anchor.json \
    --install <envelope id> --group mesh
```

`dist install --kind floor`, `--kind fallback` and `--kind ceiling` seal a set. A floor or fallback policy for a
table kind takes `--set policy.ppt=table.ppt` and `--qualification`, a ceiling takes `--list table.ppt` for each
table it holds, and `--empty` withdraws the held fallback policy. A floor and a ceiling sent as a bound pair,
each naming the other with `--pair-seq` and `--pair-set`, are applied together, which is how a field set changes.
A floor may carry `--rate ALLOWS/WINDOW`, the most
overrides it may make in a window, and `--answer-rate` for the operator's answers. `--follows DIR` names the set
this one replaces and `--widens` says it allows more. A set that allows more is held by the controller with
`dist:install-widened` until someone acknowledges it by the envelope ids of its statements.

```bash
prismpath dist acknowledge --dir ctl --key controller/instance.key --envelope <envelope id>
```

The install keys change through `prismpath dist install-trust`, which a threshold of the current keys and every
key it adds must sign. A key once retired is never added again, so the tool keeps the list of retired key ids in
a file you name with `--retired`. Adding a key of either role, or lowering the threshold, is a widening and
waits for an acknowledgement like any other.

Each PEP reports in its state record which install sets it holds, how many answers its floor gave and how many
overrides it made. The fleet view compares them with what the controller expects.

## 10. The controller key and freshness

The controller key is the controller's instance key, named in the anchor. It signs one thing, a statement that
gives each stream an epoch id, which rises at least once per heartbeat interval and lets the controller see that a
record was made after that epoch began. It never signs an envelope, so a stolen controller key admits, commits
and revokes nothing. Its worst use is to raise the epoch of a stream so that records read as replays until a PEP
restarts or the authority names a new key with a `trust.controller` statement (K6, K7).

```bash
prismpath dist anchor --pub owner/authority.pub --target host --stream web/prod \
    --controller controller/instance.pub --install-pub install1/install1.pub --fresh 3600 --out anchor.json
```

`--fresh` turns freshness on. A PEP with it lapses with `dist:expired` when it has seen no fresh controller
statement for longer than the lifetime you set, so the transport cannot keep a PEP from its controller without
anyone noticing. Leave it at 0, or leave it out, and a PEP never lapses for that reason. Python, Rust and the C
core read the statement and its freshness.

## 11. Operator answers

Where an action floor escalates a request to a person, an operator signs the answer, `allow` or `refuse`. The
operator keys are a third role in the install record, set by `--operator-pub` on the anchor or in an
`install-trust` statement. An answer is a sealed envelope that names one PEP and one escalation, lives at most 600
seconds and is used once. It is taken only by a kind that can escalate, which is `agent`, `gateway` and `cfs`, and
only where the install threshold is 2 or more. A `host`, a `mesh` node and an `xdp` edge refuse one with
`dist:target-mismatch`.

For the cFS app, the ground tool seals the answer from the escalation the app downlinked.

```bash
python -m integrations.cfs.ground.answer seal --key operator1.key --pep <pep id> --receipt <receipt hash> \
    --policy <floor policy hash> -o answer.stmt
```

Add `--refuse` to answer refuse. The `agent` and `gateway` take the same envelope over the pull binding, and no
command writes one yet. Each answer a PEP applies is an `answered` record and shows beside the PEP in the fleet
view, and the floor's `answer_rate` limits how many `allow` answers it takes in a window.

## 12. What this version does not do

A host, a mesh node and the cFS app send a state record with no Facet body, since their releases carry no
flow text to build one from (H5). A rollback with `prismpath dist pep rollback` follows RB1 to RB3, so on a
host, which cannot decide whether a policy allows more, it needs a widening statement that covers it or a
change statement from the active policy. The
mesh and the cFS app use the frame binding of section 8.3, which the controller drives as a broadcast to
the whole group.

Section 21 is built on Python, on the Rust host, on the C core and the cFS app, and on the `xdp` edge (#154). Every
case of the spec has its tests. Case 206 is the ceiling's grammar (CL4) and case 272 runs on `xdp`, as the owner
ruled. The status table in section 19.1 of the spec has the detail.
