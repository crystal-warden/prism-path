# SPEC: OpenTimestamps Anchoring for the Flow Ledger

*Formal design spec. Upgrades the commit as state Flow Ledger (`ledger.py`, research paper §3.4)
from **accident evident** to a record whose anchored entries cannot be backdated and cannot be
rewritten without the check failing. An adversary who holds the instance key can still cut the tail
and reseal it unless a pinned outside witness cosigned the cut part (section 9). Companion to
`ledger.py` / `ledger_runner.py`. Crystal Warden Labs, 2026-07-19.*

---

## 1. Goal & current gap
The ledger already makes each gate green unit a content addressed git proof commit with an
order independent `PrismPath-Output-Hash` trailer. Per §3.4 this is scoped to **accident**: "an adversary with
filesystem access can rewrite the whole chain, so we do not claim adversarial integrity; anchoring the
ref heads with OpenTimestamps is the honest adversarial upgrade (future work)." This spec is that
upgrade.

## 2. What OpenTimestamps (OTS) provides
OTS commits a hash into the Bitcoin blockchain via free, redundant aggregation **calendar servers**
(no node, no account, no fee). A proof attests *"this exact hash existed at or before block time T,"*
verifiable by anyone against Bitcoin. It is **integrity of record + trustless time**, nothing more
(see §6). Stamping is two phase: a **pending** calendar attestation returns immediately; an
**upgrade** promotes it to a full Bitcoin proof after the aggregating tx confirms (~1 to 6 h).

## 3. Design
### 3.1 Batched Merkle anchoring (not per proof)
On an **anchor tick**, build a Merkle tree over every new `PrismPath-Output-Hash` since the last anchor;
stamp the single **root**. Each unit stores its Merkle **inclusion path** to that root. One OTS call
covers thousands of proofs. Roots are the only value that leaves the enclave (high entropy; see §6).
### 3.2 Engine stays pure: anchoring is out of band
OTS is network I/O, so it lives in the **harness**, never the pure engine (same discipline as the
event tier `scheduler.py`). Two timers:
- `cw-ledger-anchor`: build root → `ots stamp` → store `<root>.ots` (pending) + per unit Merkle paths.
- `cw-ledger-upgrade`: periodically `ots upgrade` pending proofs to confirmed Bitcoin proofs.

Both ship as staged user units in `prismpath/deploy/systemd/` (see its README).
Both are strictly off the critical path: any failure degrades to the existing accident evident ledger.
### 3.3 Verification
`prismpath ledger verify --ots <unit>`: recompute the Output-Hash from stored content → verify the Merkle
path to the anchored root → `ots verify` the root against Bitcoin → report *"existed unaltered at/before
block T."* A tamper test (mutate any proof → verification MUST fail) is a release gate.
### 3.4 Storage
`.ots` proofs + Merkle paths are small and git tracked inside the bare ledger repo
(`$XDG_STATE_HOME/prismpath/<flow>.git`), so `SPRINT_FRESH` cannot delete them (they live outside the
project tree, per §3.4).

## 4. Air gapped deployments (DIB / OT / healthcare: the core vertical)
OTS needs internet; our buyers are air gapped. Ship a **tiered attestation**, strongest available:
1. **Anchor at the egress boundary**: the one way telemetry export point the out of band design
   already has. Only a *hash* crosses (non sensitive), which a one way review process can pass.
2. **Batch and forward**: accumulate roots in enclave; carry hashes out through the diode or maintenance
   window; stamp from a connected relay; carry `.ots` proofs back.
3. **Internal RFC-3161 TSA** for fully disconnected sites: a standard trusted timestamp appliance:
   trusts a party (weaker than Bitcoin) but compliance recognized and works offline.
Offer **OTS when connected + RFC-3161 when air gapped** as one policy. The tiering is a sellable design
(and likely the patent defensible core), not a compromise.

## 5. Claim upgrade gate
Only after stamp to upgrade to verify round trips AND the air gap tier ships may the pitch say
"cryptographically provable, non backdateable, third party verifiable evidence timeline." Until then:
**"attested, content addressed audit chain."** Never skip this gate: it is the exact overclaim a
regulator/insurer dismantles.

## 6. HONEST CAVEATS & how we compensate  *(read this section twice)*

### C1: It proves integrity of RECORD, not integrity of SOURCE.
OTS proves *when* a hash existed and *that it hasn't changed since**, **not that the recorded content is
true.** An attacker who compromises the pipeline *before* a proof is written gets a valid timestamp on
bad data. Timestamping is not a truth oracle.
**Compensate:**
- **Anchor at ingestion, not just at verdict.** Hash raw evidence at the sensor/export boundary and
  anchor it too, so the provable chain of custody starts at *ingestion*; the only unprovable window is
  sensor to first anchor latency, which §3.1's fast tick minimizes.
- **Bind the logic, not just the output.** Anchor the flow definition hash (`POLICY_HASH`) + gate
  identity, so *what code/logic produced the verdict* is provable: you can't later claim a different
  policy ran.
- **Multi sensor corroboration.** Independent sensors (Wazuh, Zeek, ET-BERT) each anchor; a single
  compromised source cannot rewrite the cross sensor record without detectable divergence.
- **Harden the ingestion boundary** (FIM on the flow dir, signed agents, append only/WORM staging). OTS
  *composes with* source security; it never replaces it.
- **Frame it honestly:** sell "tamper evident chain of custody of what the system recorded and when,"
  NOT "proof the verdict was correct." That framing is both true and sufficient for audit/forensics.

### C2: Strong (Bitcoin) proof lags the event by hours.
Between stamp and Bitcoin confirmation (~1 to 6 h) you hold only the pending calendar attestation.
**Compensate:**
- **The pending proof is not "unprotected"**: it is immediately, cryptographically binding on the
  **multiple independent calendar operators** (federation strength). It's "trusted federation until
  Bitcoin," not "nothing."
- **Dual anchor for instant strength:** an RFC-3161 TSA gives an *immediate* trusted timestamp
  alongside the *eventual* trustless OTS proof; no window lacks at least a strong trusted anchor.
- **The lag rarely matters:** audit, forensics, insurance, and compliance operate on hours to days old
  records; a few hours of anchoring latency is irrelevant to those use cases.

### C3: Verification needs the original data (not just the proof).
A proof over a hash is useless without the content to rehash.
**Compensate:** the ledger is already content addressed and retains the content trees; store `.ots` +
Merkle paths beside them. Verification is self contained from the ledger repo.

### C4: Hash leak privacy (a subtle one).
Only hashes leave the enclave (good), but a hash of *low entropy, guessable* content can be confirmed
by brute force by whoever sees the hash.
**Compensate:** anchor only the **high entropy Merkle roots** (already random looking), and/or
**HMAC/salt** unit hashes with a secret retained in enclave. Never anchor a bare hash of a short,
guessable record.

### C5: Long term durability assumes Bitcoin persists; calendars can be transiently down.
**Compensate:** use OTS's multiple default calendars (redundancy) + a stamp retry queue (stamps are
idempotent/replayable); keep the RFC-3161 anchor as an independent second root of trust; optionally
**restamp** long lived proofs periodically so trust doesn't rest on a single chain of custody.

## 7. Steps & effort
1. Merkle root builder over new `Output-Hash` set + per unit inclusion paths.  *(~1 day)*
2. OTS stamp/upgrade integration (`opentimestamps-client`) + the two out of band timers.  *(~2 days)*
3. `prismpath ledger verify --ots` + tamper test release gate.  *(~1 to 2 days)*
4. **Air gap tier** (egress stamp / batch forward / RFC-3161 fallback): the hard, high value piece.  *(~1 to 2 wk)*
5. Ingestion boundary anchoring + `POLICY_HASH` binding (the C1 compensations).  *(~2 to 3 days)*
Connected v1 (1 to 3) is ~a week; the defensible IP is item 4.

## 8. What NOT to claim (ever)
- Not "proof the AI's verdict was correct" (C1).
- Not "instant tamper proof" before the confirmation window closes (C2): say pending vs confirmed.
- Not "cryptographically provable" until §5's gate passes.
- Not "the receipts are complete". A signed root, an anchor and a witness each show that nothing under the root
  was altered after it was stated. None of them shows that nothing was left out before it was stated. For shell
  commands a second observer closes part of the gap. The per call sandbox's runner reports each command it ran from a
  process apart from the hook, and `prismpath agent verify` fails a run in which the runner reported a command that
  no receipt allowed (cause 179 `agent:unreceipted-run`). It shows only commands the runner ran without a receipt. It
  cannot show a command that ran outside the runner, which is the sandbox's job, and it says nothing about tools
  other than the shell.

## 9. Outside witness (optional)

An anchor shows a hash existed by a time. It does not stop the holder of the instance key from cutting the tail
of a log and its statements, or from signing a second chain. A witness closes part of that gap. It is a second
party with its own Ed25519 key, implemented in `prismpath/ledgers/witness.py`.

### 9.1 What the witness checks

The witness pins the signer keys it accepts. For each signer and log it keeps the last statement it cosigned in a
canon/2 state file (`prismpath-witness-state/1`), written atomically, so it resumes after a restart. It cosigns a
`prismpath-root-statement/3` statement only when all of these hold.

1. The statement is well formed and its signature verifies under a pinned signer key.
2. Its `seq` is after the last cosigned one. A different statement at the same `seq` is refused as `fork`.
3. When `seq` is the next one, `prev` names the last cosigned statement.
4. It covers no fewer leaves (`truncated` otherwise), and the same count of leaves only under the same root.
5. When it covers more leaves, an RFC 6962 consistency proof from the last cosigned root to the new one verifies
   (`root_statement.verify_consistency`).

A core run root (`prismpath.core-run-root/2`) has no chain. The witness checks its signature and cosigns it once
per hash. The witness key must not be a signer key.

### 9.2 The cosignature

One canon/2 line per cosignature in `<statements>.witness.jsonl`, beside the statements file
(`witness_path_for`). Format `prismpath-root-witness/1`. The members are `format`, `encoding`, `statement_format`,
`statement_sha256`, `log`, `seq` (null for a core run), `leaves`, `root`, `signer_key_id`, `witness_key_id`,
`witness_public_key`, `time_us` and `sig`. The signature is Ed25519 over `prismpath-root-witness/1\0` followed by
the canon/2 bytes of every member but `sig`. `statement_sha256` is `root_statement.statement_hash` for a chained
statement and the SHA-256 of the canon/2 line for a core run root. The domain prefix keeps a cosignature from
being read as any other signed document.

### 9.3 Reading cosignatures

`witness.verify(statements, cosignatures, pinned_witnesses)` counts a cosignature only under a pinned witness key
and only when it names a statement in the chain by hash, with the same log, seq, leaves, root and signer. A
cosignature whose statement is not in the chain is the finding `statement_missing`. That is the case a witness
exists for. The chain was cut or replaced after the witness saw it, even when the chain alone still verifies. The
status is `witnessed` when the last statement is cosigned, `unwitnessed` when it is not, and `invalid` on any
finding. A cosignature under a key the reader did not pin is ignored. No witness file means `unwitnessed`, never a
failure, unless the reader requires a witness.

### 9.4 What does not change

Receipts, root statements, core run roots and every frozen corpus keep their bytes. The witness reads them and
writes only its own file. A reader that ignores the witness file reads the log exactly as before.

### 9.5 What a witness does not prove

A cosignature proves the witness saw a statement with that hash, signed by that key, extending what it saw before.
It does not prove the receipts are complete. A deployment can leave a decision out before it signs a root.
For the shell commands the per call sandbox ran, the runner's own reports are held against the receipts at verify (the
second observer, `prismpath/ledgers/run_observer.py`), and that check shows a command the runner ran without a receipt
and nothing run outside the runner.

---
## CONNECTED V1: DELIVERED + VALIDATED (2026-07-21, #36)
`ledger_ots.py` implements the connected anchoring engine, validated end to end (`ots` CLI v0.7.2 + opentimestamps 0.4.5):
- **`from_ledger()`** enumerates `PrismPath-Output-Hash` trailers from a live Flow Ledger via git-log; tested: read 3 hashes from a real bare repo mini ledger.
- **Merkle batching**: every leaf reconstructs the root (verified); one `ots stamp` covers the whole batch.
- **OTS stamp**: real submission to 4 Bitcoin calendar servers (opentimestamps / eternitywall / catallaxy), `stamped=true`; `upgrade()` promotes pending→confirmed (async ~1 to 6h).
- **Verify**: output hash → Merkle path → root → `ots verify` (honest "Pending confirmation in Bitcoin blockchain" in session, upgrades later).
- **Tamper evident**: corrupted Merkle sibling → False; absent hash → rejected.

Nothing in this section remains open. The out of band timers, the verify command, the air gap tier and the compensations were delivered later, and the next section describes each. The timer units are staged and not enabled until a ledger produces data. The connected v1 upgrades the ledger's attestation from *accident*-tamper evident to *adversarial* temporal integrity for internet connected deployments. The air gap tier extends it to DIB, OT and healthcare.


## AIR GAP TIER: DELIVERED + VALIDATED (2026-07-21, #53)
`ledger_airgap.py` implements the disconnected deployment tiers from §4 and the §6 compensations;
validated end to end with **zero internet** (the exact air gapped condition):
- **T1 batch and forward** (§4.2): `export_stamp_request` packages ONLY high entropy roots + a
  provenance manifest into a tiny tar the one way boundary can pass; `relay_stamp` `ots stamp`s on a
  connected relay; `import_proofs` places `.ots` beside the roots. Full round trip proven for real
  (export → real calendar stamp → import; proof file lands).
- **T2 RFC-3161 offline TSA** (§4.3): `rfc3161_query`/`rfc3161_verify` + a throwaway local test TSA
  (`make_test_tsa`) prove query → sign → **`Verification: OK`** → tampered root **rejected**, entirely
  offline. This is the fully disconnected fallback (internal appliance) and the patent defensible core.
- **C1 compensations** (§6): `provenance_manifest` binds `POLICY_HASH` + gate identity + ingestion
  hashes to the anchored root, so chain of custody starts at ingestion and *what logic ran* is provable.
- **C4**: `salt_leaf` HMACs low entropy unit hashes with an in enclave secret before anchoring.
- **CLI**: `prismpath ledger {anchor,upgrade,verify --ots,export-request,relay-stamp,import-proofs,rfc3161}`.
- **Timers**: `deploy/systemd/cw-ledger-{anchor,upgrade}.{service,timer}` + `cw-ledger-run.sh` wrapper,
  STAGED (not enabled; no live ledger yet; deploy when a ledger produces data).

**Claim gate status (§5):** the air gap tier has now shipped AND connected v1 round trips, so the
stronger claim language is unlocked for connected deployments; air gapped sites use "RFC-3161
trusted timestamp (immediate) + OTS when a window opens (trustless)"; state the tier actually in use,
never imply Bitcoin strength on a site that only has the internal TSA.

## 10. The instance key in a signer daemon (optional)

A root statement is only as good as its instance key, and a key file the deployment reads is a key every process of
that deployment can read. `prismpath/ledgers/signer_daemon.py` holds the key in a process of its own and answers on
a Unix socket created mode 0600. A deployment points at it with `PRISMPATH_INSTANCE_KEY=unix:<socket>`, and
`root_statement.key_from_env` then returns a `DaemonKey`, which has the face of an `InstanceKey` and holds no key.

**Who may ask.** The daemon reads the caller's pid and user from the kernel with `SO_PEERCRED`, recorded when the
caller connected. A caller must run as an allowed user, the daemon's own by default. A caller with `NoNewPrivs` set
or a seccomp filter in `/proc/<pid>/status` is refused as `confined_caller`. Every worker PrismPath confines with
the Landlock backend has both, and it cannot open a socket at all. A status that cannot be read counts as confined.

**What it signs.** Only bytes that begin with `prismpath-root-statement/3\0` or `prismpath.core-run-root/2\0` and
then read as that format's canon/2 body under the daemon's own key. Nothing else, so the daemon cannot be used to
sign a manifest, an envelope or an image. For a chained statement the daemon keeps the head of each log (seq,
leaves, root, statement hash and the statement) in a canon/2 state file, written atomically before it answers.
It refuses a statement that is not the next seq or does not name the last one as `prev` (`chain_broken`), that
covers fewer leaves (`truncated`), or that covers the same leaves under another root (`fork`).

**Resuming.** A restarted daemon continues from its state file. A daemon with no state file refuses to start
unless it is told this is a new deployment, since one that forgot its heads would sign a second chain from seq 0.
When a caller stopped after the daemon signed and before the line reached the file, `RootSigner` asks the daemon
for its head when it opens the file and appends that statement, so the chain resumes without a gap.

**Bytes.** A statement signed through the daemon is byte for byte the statement the key file signs, because
Ed25519 is deterministic and the daemon signs exactly `root_statement.signed_bytes`. No format changes.

**Limits.** The daemon never sees the log, so an allowed caller can still sign a root over leaves it invented.
The witness's consistency proofs, or an anchor held elsewhere, cover that. The peer check trusts the pid the
kernel reported at connect time. The daemon runs on Linux only.
