# SPEC: Policy distribution

*Design spec, work package D1 of D1 to D10. It defines how one signed policy reaches every enforcement
point and stays true there. Companion to `spec-secure-hotswap.md` (the swap on one host),
`spec-cause-codes.md` (the refusal registry) and `PROTOCOL.md` section 2.6 (Facet). Python is the
reference implementation and Linux the reference platform. Crystal Warden Labs, 2026-11-22.*

Every rule below has an identifier. Section 20 lists the conformance cases, and each case names the rules
it tests. A rule with no case, or a case with no rule, is a defect in this document.

## 1. Scope and decisions taken as given

A policy enforcement point (PEP) is any place that decides under a signed policy. The kinds are in
section 3. A controller is the service that stores signed artifacts and hands them out. This spec defines
the signed envelope every distributed artifact travels in, the messages, the state machine of a PEP and of
a controller, revocation, rotation, the widening rule, clocks, first key provisioning, the heartbeat and
the refusal causes.

The owner decided these, and the rules below carry them out.

| Decision | Where it is enforced |
|---|---|
| The transport is untrusted and the signature carries trust | S1 to S7, B1, B9, B10, F1 |
| Never downgrade. The floor only rises and a rollback never lowers it | Q1 to Q5, RB1 to RB3, L2 |
| Fail closed everywhere | V1, X1 to X3, R5, Q5, D1 |
| At expiry a `mesh` or `cfs` deployment may choose HOLD. REFUSE is the default and hosts always refuse | X6 to X10, H8 |
| Authority keys and instance keys stay separate | K2, H2, O4 |
| The controller key signs only controller statements and never an envelope | K4, K6, K7, H9, H16 |
| Never widen silently | W1 to W11, IS12, H13 |
| Hosts pull over HTTP. Push only where the medium is a broadcast | B1 to B8 |
| One signed envelope for every distributed artifact | E1 to E9, L1 to L4 |
| Escape hatches only in dev builds | D1 to D4 |
| The cFS lost floor response is a mission choice and LOCK is the default | Q5 |
| Where refusing is not the safe answer, the engineer who installs PrismPath signs what a target always allows, what it falls back to and what no release may allow, on any kind. Refusal stays the default | IS1 to IS12, AF1 to AF10, FB1 to FB9, CL1 to CL7, OP1 to OP3, RC1 to RC4, H11 to H13, P4 |

Out of scope. A PEP that has been compromised can lie in its state record, because the record says what
the PEP claims. Hardware attestation would say more and is not designed here. An authority
threshold above one is in this version (S4, O5) and needs no new format, since the container already carries up
to four signatures (S2). The install role has a threshold of its own (IS2).

Stated limits. An authority key in the wrong hands can sign a `seq` so high that the stream cannot
advance. TUF calls this a fast forward attack (TUF section 1.5.2) and recovers by having root rotate the
key and the client forget the versions. This spec keeps the rule that no message lowers a floor, so the
recovery is the provisioning step (P3) after the key is rotated and revoked. No message lowers a floor, and recovery
from a stolen key is a new provisioning by the engineer, by design. A controller in the wrong
hands can withhold releases and revocations and can choose among unrevoked releases at or above a PEP's
floor. With no key it can do nothing else, and the longest it can freeze a PEP is the time left on that
PEP's envelope (X2). Where freshness is on (H16) it can also lapse a PEP by withholding its controller
statements, and section 21.7 says what the controller key adds. An install statement (section 21) never expires and no authority key can take it back. So nothing
bounds how long a controller can withhold one, where X2 bounds a withheld release. A controller can keep
a PEP on a wide action floor by never passing the narrower one, and can offer a superseded install set
the engineer signed, as long as its `seq` is above the PEP's own. It cannot make one, cannot offer one
at or below the `seq` the PEP holds (IS6), and cannot hide which sets a PEP holds from anyone who reads
its state records (H10). Install keys in the wrong hands are a live authority where the install
threshold is 2 or more, and section 21.7 states what they can and cannot do.

A note on the word envelope. The repository already uses it twice. `spec-secure-hotswap.md` section 3.2
has the qualification envelope, the caps and fields a pack must stay inside, named by `envelope_id`.
`spec-intoto-receipts.md` has the DSSE envelope. The object defined here is always written **distribution
envelope**, and its format tag is `prismpath.dist/1`.

## 2. Terms

| Term | Meaning |
|---|---|
| Authority key | An Ed25519 key that says which policy may run. Its key id is the SHA-256 of its 32 raw public bytes, in lower case hex. |
| Instance key | An Ed25519 key one PEP makes for itself. It signs what that PEP reports and never authorizes anything. |
| Trust store | What a PEP holds about authority keys. The trusted keys, the retired keys, the revocation list, the trust sequence and the threshold. Install and operator keys are never in it (K3). |
| Stream | A named line of policy that one group of PEPs follows, for example `agent/default` or `mesh/demo`. A name is 1 to 64 characters of `a-z 0-9 . _ / -`. The reserved stream `@trust` carries revocations, rotations and controller key statements. |
| Policy hash | The SHA-256 of the policy document every artifact of a release derives from. It is the `prismpath.core/1` image bytes when the policy has one, and the `.ppt` image bytes otherwise. |
| Distribution envelope | The canon/2 document of section 4 that names one artifact body by hash. |
| Envelope id | The SHA-256 of the envelope's canon/2 bytes, in lower case hex. Signatures are not part of it. |
| Sealed envelope | The envelope bytes with their signature block (section 4.3). |
| Release | Every sealed envelope that shares one stream, one `seq` and one policy hash. A PEP commits a release whole. |
| Floor | The highest `seq` a PEP has committed on a stream, with the envelope ids committed at it. |
| Install key | An Ed25519 key of the engineer who installs PrismPath on a resource. It signs the bounds the resource runs within and nothing else. |
| Operator key | An Ed25519 key the engineer enrolls to answer the action floor's escalations, one at a time (OP1). It signs nothing else. |
| Controller key | The controller's instance key, named in the trust store. It signs controller statements and nothing else (K6). |
| Install statement | A sealed envelope, signed by install keys, that carries one artifact of an action floor, of a fallback policy or of a ceiling, or an install trust statement (section 21). |
| Install set | Every install statement that shares one install kind, one stream, one `seq` and one release id. A PEP applies it whole. |
| Action floor | The install set whose allows hold in every state of a PEP. It is never called the floor. |
| Fallback policy | The install set a PEP decides under when no release is active. It is not the physical safe state of a machine, which may hold with a release active. |
| Ceiling | The install set that says what no release may allow. It carries the reading domain. |

### 2.1 The roles in standard terms

| Here | NIST SP 800-207 section 3.1 | RFC 9334 section 4.1 | TUF and Uptane |
|---|---|---|---|
| The authority, who signs what may run | The source of the data access policies. It is not the policy engine | Reference value provider | The root and targets roles (TUF 2.1.1, 2.1.2), the Image repository (Uptane 5.3.1) |
| The decision under the signed policy, made inside each PEP | Policy engine | | |
| The controller | Policy administrator, the part that reaches PEPs over the control plane. It makes no decision and holds no authority key | Verifier and relying party for state records | A mirror (TUF 2.1.5) that signs only a statement of the present, as TUF's timestamp role does (2.1.4). It is weaker than the Uptane Director (5.3.2), which signs what runs |
| The PEP | Policy enforcement point | Attester | A client, an ECU (Uptane 5.4) |
| A relay (B10) | Part of the control plane | | A Primary that only forwards (Uptane 5.4.2.6) |
| State records and receipts | Network and system activity logs, and the asset state a CDM system gathers | Evidence | The ECU version report (Uptane 5.4.2.1.2) |

800-207 assumes a protected control plane. This spec does not, because every control message that
matters is signed.

## 3. Target kinds and artifact kinds

A target kind names a kind of PEP. An artifact kind names a kind of body. Both are closed lists in this
version. An implementation holds them in one table so that a new kind is one row.

| Target | The PEP | Artifacts it needs before it commits | Can it decide "larger" itself |
|---|---|---|---|
| `host` | The software tier of `prismpath/hotswap/policy_host.py` | `policy.ppt`, and `policy.spiral` when the `policy.ppt` envelope's `meta` has `packing` | No |
| `agent` | One agent home. The hook, the decider, the sandbox profile, the egress proxy and the MCP proxy all read it (`prismpath/agent/commands.py`, `load_checked`) | `policy.core`, `egress.hosts`, and `agent.zones` when the owner declares zones | Yes |
| `gateway` | One gateway home (`prismpath/gateway/proxy.py`) | `policy.core`, `gateway.routes`, `identity.bundle` and `identity.map` when the policy reads `workload` (ID3), and `identity.enrollment` and `identity.binding` when it reads `agent` (section 13.3) | Yes for the policy. A changed route table is always a widening, the workload kinds compare by ID7 and the agent kinds by section 13.3 |
| `xdp` | The host preloader in front of the XDP loader (`prismpath-ebpf/net_swap.py`) | `policy.core`, `net.dests`, `net.edge` | Yes |
| `mesh` | One ESP32 node (`prismpath-hw/mesh/main/ppt_mesh.c`) | `policy.ppt` | No |
| `cfs` | The cFS app (`integrations/cfs/prismpath_app`) | `cfs.table` | No |

The hook, the sandbox, the egress proxy and the MCP proxy are one target because they read one home. One
home holds one release, so they cannot hold different versions of one policy.

| Artifact | Body | `meta` members | Check beyond the hash (V11) |
|---|---|---|---|
| `policy.core` | A `prismpath.core/1` image in canon/2 bytes with no trailing line feed | when present `manifest_sha256` and `source_sha256` (E11) | The image loads as the policy the PEP's own kind builds from it (`prismpath.agent.policy.Policy` on `agent`), every value a rule names is inside its field's reading domain, the one that kind decides in (9.4, `policy:out-of-domain`), and its SHA-256 is `policy_sha256` |
| `policy.ppt` | A `.ppt` image | `fields`, `counts`, `wcet_cycles`, `qualification`, and when present `packing`, `flow_sha256`, `overlay_of`. They mean what the same members of a `ppt-pack/1` manifest mean, and `qualification` is its `envelope_id` | `validate_image`, the counts, the recomputed WCET and the qualification envelope gate, with their existing causes. A `mesh` target runs its own table parser and ignores `meta` |
| `policy.spiral` | The spiral sidecar bytes (`<name>.ppt.spiral`) | none | Its SHA-256 is the `sidecar_sha256` in the staged `policy.ppt` envelope's `meta.packing`. A missing one is `spiral:sidecar-missing` at commit and a wrong one `spiral:sidecar-hash-mismatch` |
| `sandbox.profile` | A sandbox profile in canon/2 bytes (`Profile.canonical`) | `compiler` | The PEP compiles the profile from the staged `policy.core` and the bytes must be equal. Optional for `agent`, and checked when present |
| `egress.hosts` | A canon/2 array of lower case host names, sorted, without repeats. It may be empty | when present `manifest_sha256` and `rules_sha256` (E11) | Each name is one the egress proxy can read |
| `agent.zones` | A canon/2 object with `encoding`, `format` `prismpath.dist-zones/1` and `protected`, the owner's protected names, sorted, without repeats, at most 10,000 names of at most 512 characters | when present `manifest_sha256` and `rules_sha256` (E11) | Each name is one the zone information point can read. The body names no path. Where the project and its index are is the home's own setting, and the index is one of the home's control paths. A release with no `agent.zones` declares no zone, and the release id (E10) signs that absence |
| `gateway.routes` | A route table document in canon/2 bytes | when present `manifest_sha256` and `rules_sha256` (E11) | `Routes.from_doc` accepts it |
| `identity.bundle` | A trust bundle, each trust domain's X.509 CA certificates (section 13.1) | when present `manifest_sha256` and `rules_sha256` (E11) | ID1 |
| `identity.map` | An identity map, SPIFFE ID patterns to classes (section 13.1) | when present `manifest_sha256` and `rules_sha256` (E11) | ID2 |
| `identity.enrollment` | An agent enrollment, agents' public keys and the revoked key ids (section 13.3) | none | Section 13.3, the enrollment |
| `identity.binding` | An agent binding, agents to roles and roles to secrets per route class (section 13.3) | none | Section 13.3, the binding |
| `net.dests` | A `prismpath.net_dests/1` destination table in canonical form | none | The table is one the edge can use |
| `net.edge` | The edge `.ppt` image | `flow_sha256`, `names_sha256`, `qualification` | The table recompiled from the staged `policy.core` and `net.dests` is byte for byte the body |
| `cfs.table` | The `PP_PolicyTable_t` bytes before `ImageSig` | none | The kernel check, and the SHA-256 of the core image inside the table is `policy_sha256` |
| `grant` | A grant document (section 13) | none | Section 13 |
| `trust.widening` | A widening statement (section 9.4) | none | Section 9.4 |
| `trust.change` | A change statement (W10), taken by `host` and `mesh` alone | none | W10 and W11 |
| `trust.revocation` | A revocation list (section 10) | none | Section 10 |
| `trust.rotation` | A rotation statement (section 11) | none | Section 11 |
| `install.floor` | One artifact of an action floor (section 21), in the form this table gives the artifact that `as` names | `as`, the members this table gives the artifact that `as` names, `layout` and `command` on a table (AF9, AF10), and `rate` when the engineer sets one (AF8) | The check this table gives the artifact that `as` names, and section 21 |
| `install.fallback` | One artifact of a fallback policy (section 21), in the same form | `as`, and the members this table gives the artifact that `as` names | The same |
| `install.ceiling` | One artifact of a ceiling, or a policy list (CL1) | `as`, and the members this table gives the artifact that `as` names | CL1 |
| `install.trust` | An install trust statement (IS11) | none | IS11 |
| `install.change` | An install change statement (IS14), taken by `host` and `mesh` alone | none | IS14 and IS15 |
| `operator.answer` | An operator's answer to one escalation (OP2) | none | OP2 |
| `trust.controller` | A controller key statement (K7) | none | K7 |

## 4. The distribution envelope

### 4.1 The document

**E1.** A distribution envelope is a canon/2 object with exactly these fifteen members. A missing member,
an extra member or a value outside the stated form is refused with `dist:bad-format`.

| Member | Form | Meaning |
|---|---|---|
| `artifact` | one artifact kind of section 3 | What the body is |
| `body_sha256` | 64 lower case hex digits | SHA-256 of the body bytes |
| `body_size` | integer, 0 to 16777215 | Length of the body in bytes |
| `encoding` | `canon/2` | As every signed document names it |
| `expires` | integer, Unix seconds | The envelope stops counting at this second. 0 only on a trust kind or an install kind (X4) |
| `format` | `prismpath.dist/1` | |
| `meta` | object of the members section 3 lists for the artifact, strings and integers and one level of object | Facts about the body that are signed with it |
| `not_before` | integer, Unix seconds | The envelope does not count before this second |
| `policy_sha256` | 64 lower case hex digits | The policy hash. On a `@trust` envelope it is 64 zeros |
| `release` | 64 lower case hex digits | The release id (E10). On a `@trust` envelope it is 64 zeros |
| `replaces` | 64 lower case hex digits, or the empty string | The policy hash the signer compared against when setting `widens` |
| `seq` | integer, 1 to 2^53 - 1 | The sequence number on the stream |
| `stream` | a stream name | |
| `targets` | array of target kinds, sorted, at least one, no repeats | The PEP kinds this envelope is valid for. On a `@trust` envelope the writer names every kind and a reader does not check it (V5) |
| `widens` | `true` or `false` | The signer's statement that the release allows something `replaces` did not |

**E2.** The envelope bytes are the canon/2 bytes of that object (`prismpath.kernel.canon2.dumps`). A reader
that parses bytes which are canon/2 but not canonical refuses with `document:not-canonical` and never
writes them again in another spelling.

**E3.** The envelope id is the SHA-256 of the envelope bytes.

**E4.** An envelope names exactly one body. The body travels beside the envelope and is never changed to
carry it, so every certified image hash stays what it was.

**E5.** `expires` is greater than `not_before`, except on a trust kind or an install kind, where it is 0.

**E6.** An envelope is at most 2,048 bytes. A target kind has two bounds for a body, one for the body of an
artifact it uses and one for the body of a trust kind, and a PEP refuses a larger body with
`dist:too-large`. For `mesh` the artifact bound is 640 bytes (`TBL_MAX`), and for `cfs` it is the table
size. The trust bound of every kind is 16,384 bytes, which holds a revocation list of the full size R7
allows, so the smallest PEP of this version can take any list the authority may write. A PEP may set a
lower artifact bound of its own and never a lower trust bound. An `install.trust` and the list of a
ceiling (CL1) are held to the trust bound as well.

**E7.** Every envelope of one release carries the same `stream`, `seq`, `policy_sha256`, `release`,
`replaces` and `widens`.

**E8.** A reader ignores nothing. An unknown artifact kind or target kind is `dist:bad-format`.

**E9.** A target kind whose own check does not read `meta`, which is `mesh` and `cfs`, reads the envelope
with a strict scanner. The scanner accepts the members in canonical order and skips the value of `meta`
after checking three things only. It is an object, it nests at most three levels, and it ends inside the
envelope. The `meta` object counts as level one, and each object or array inside it one level more. Anything else is `dist:bad-format`. The member list of `meta` (E1) and the forms of E11 are not
checked on those kinds, because nothing there uses the members. Every other reader checks them, and so
does the controller for every envelope it stores, whatever its targets (F1). The reference
implementation reads an envelope for a `mesh` or `cfs` PEP the same way the scanner does, so the corpus
gives one answer per kind. The scanner runs only on bytes whose signature has already been checked (V3
comes before V4).

**E10.** The release id is the SHA-256 of the canon/2 bytes of the array of `[artifact, body_sha256]`
pairs of every artifact in the release other than a trust kind, sorted. A `trust.widening` envelope is
bound to its release by carrying the same `release` (E7) and is not part of the id, so the owner can sign
a widening statement for a release that is already sealed without signing the release again. The signer computes it over the whole release, so two
envelopes belong to one release only when the authority signed them as one set. A PEP verifies each envelope without the
other bodies. It requires the same `release` on every envelope it stages together (E7) and reports it
(H1), and that is what stops a mix of artifacts that were never released together (TUF's mix and match,
section 1.5.2). At commit it computes the id again over the artifacts it staged, so a release commits
whole or not at all (C2).

**E11.** Each `meta` member has a fixed form, and a reader that uses `meta` (every kind but those of E9)
checks the form when it reads the envelope (V4), before any check uses the member. Another form is `dist:bad-format`.

| Artifact | Member | Form |
|---|---|---|
| `policy.ppt` | `fields` | an object whose values are strings |
| `policy.ppt` | `counts` | an object with exactly `atoms`, `nodes`, `edges`, `prog_words`, `max_steps`, `max_stack`, each an integer from 0 to 65535 |
| `policy.ppt` | `wcet_cycles` | an integer, 0 or more |
| `policy.ppt`, `net.edge` | `qualification` | a string of 1 to 128 characters |
| `policy.ppt` | `packing` | an object with exactly `profile`, a string of 1 to 32 characters, and `sidecar_sha256`, 64 lower case hex digits. A profile other than `spiral` is then `packing:unknown-profile` at V11 |
| `policy.ppt`, `net.edge` | `flow_sha256` | 64 lower case hex digits |
| `policy.ppt` | `overlay_of` | a string of 1 to 128 characters |
| `net.edge` | `names_sha256` | 64 lower case hex digits |
| `sandbox.profile` | `compiler` | an integer, 1 or more |
| `policy.core`, `egress.hosts`, `agent.zones`, `gateway.routes`, `identity.bundle`, `identity.map` | `manifest_sha256` | 64 lower case hex digits, the `flow_sha256` the signature of the policy manifest the release was sealed from covers (SPEC.md section 10) |
| `policy.core` | `source_sha256` | 64 lower case hex digits, the SHA-256 of the rules source the image compiles from |
| `egress.hosts`, `agent.zones`, `gateway.routes`, `identity.bundle`, `identity.map` | `rules_sha256` | 64 lower case hex digits, the SHA-256 of the rules source of the release the artifact is sealed with |
| `install.floor`, `install.fallback`, `install.ceiling` | `as` | an artifact kind of section 3 other than a trust kind, a grant or an install kind, or `policy.list` on a ceiling (CL1) |
| `install.floor` | `rate` | an object with exactly `allows`, an integer from 1 to 65535, and `window`, an integer from 1 to 86400 |
| `install.floor` | `command` | an integer from 0 to 255, the register of the command field |
| `install.floor` | `layout` | 64 lower case hex digits, the SHA-256 of the layout document (AF10) |
| `install.floor` | `purpose` | an object mapping each floor rule to `safe` or `recover` (AF11) |
| `install.floor` | `reconcile` | an integer, seconds of the PEP's own time before C14 lapses a held release and resets the runtime, default 300 (C14) |
| `install.floor`, `install.fallback`, `install.ceiling` | the members of the artifact that `as` names | the forms this table gives them for that artifact |

The members `manifest_sha256`, `source_sha256` and `rules_sha256` are written by `dist seal --manifest` only, and each
is optional, so an envelope sealed from flags reads as before. One envelope never names one hash twice: a
`policy.core` names its rules source as `source_sha256`, and a side artifact names the rules of its release as
`rules_sha256`. No check reads them. They take an auditor from an envelope to the manifest and the rules line.

A check that reads a signed member never has to guess its type. The same holds for the older pack gate,
which refuses a manifest whose `fields` or `counts` is not an object with `manifest:bad-format`.

### 4.2 What is signed

**S1.** A signature is Ed25519 over the DSSE pre-authentication encoding of the envelope bytes with the
payload type `application/vnd.prismpath.dist+json`. The signed bytes are the 46 bytes
`DSSEv1 35 application/vnd.prismpath.dist+json ` (ending in a space), the envelope length in ASCII
decimal, one space, and the envelope bytes. `prismpath/ledgers/intoto.py` already has this encoding
(`pae`). No canonical form is needed to check a signature, since the bytes that were signed are the
bytes that travel.

**S7.** A sealed envelope maps to a DSSE JSON envelope and back with no loss. `payload` is the envelope
bytes in base64, `payloadType` is the one above, and each entry is a `signatures` member whose `keyid` is
the key id in hex and whose `sig` is the signature in base64. Any DSSE verifier that holds the authority
public key can check it.

### 4.3 The sealed envelope

**S2.** A sealed envelope is one byte string, the same on every transport. The signatures come first, so
a small PEP can check one signature in a single pass over the envelope without holding it in memory.

```
offset     size  field
0          4     magic "PPDE"
4          1     container version, 1
5          1     k, the number of signatures, 1 to 4
6          96*k  k entries, each a 32 byte key id followed by a 64 byte signature
6+96k      2     n, the envelope length, little endian, 1 to 2048
8+96k      n     the envelope bytes
```

Any other length, magic or version is `dist:bad-format`. Entries are sorted by key id and no key id
repeats.

**S3.** An entry counts when its key id names a key the PEP holds in the role the artifact needs (K4),
in the trust store or in the install record, that key is neither revoked nor retired, and the signature
verifies. A key id is a hint for finding
the key and decides nothing by itself. An entry that does not count is skipped, as DSSE skips it.

**S4.** An envelope is signed when the number of distinct keys with a counting entry is at least the trust
store's threshold. For the role `authority` the threshold is 1, or 2 up to the number of authority keys the store
holds that are neither retired nor revoked, and never above 4, the most signatures one envelope carries (S2). The
anchor sets it when the PEP is provisioned (P2) and a rotation may change it (O5). A threshold of 1 is what every
store held before, and it decides every envelope as it did. An entry by a key the store does not hold, by a
retired or revoked key, or whose signature does not verify does not count, and it does not refuse an envelope
that still reaches the threshold without it. A key id never repeats in a sealed envelope (S2), so no key counts
twice, and an envelope that repeats one is `dist:bad-format` before any signature is read. The role `install` has
its own threshold (IS2), and one operator signature is enough for an answer (OP1).

**S5.** An envelope that is not signed is refused with one cause, the first of these that applies.
`dist:below-threshold` when the threshold is 2 or more and at least one entry counts, but fewer than the
threshold. `sig:revoked-key` when an entry verifies under a revoked or retired key. `sig:invalid` when an entry
names a key the store holds and does not verify. `dist:unknown-key` otherwise. A threshold of 1 never gives the
first, since one counting entry signs the envelope.

**S6.** The signature block is not signed. Adding, removing or reordering entries never changes the
envelope id and never makes an unsigned envelope signed.

## 5. Keys and the trust store

**K1.** A PEP holds a trust store with the trusted authority keys, the retired key ids, the current
revocation list, the trust sequence and the threshold. It is durable, and a PEP that cannot read it
refuses every envelope with `dist:unknown-key` and decides nothing beyond what section 21 installs (X3,
AF1, FB1). Its durable form is a canon/2
document with format `prismpath.dist-trust-store/1`.

**K2.** A PEP holds its own instance key. An instance key that is also a trusted authority key is refused
at start, as `root_statement.check_separation` refuses it today. A PEP under distribution holds no
authority private key.

**K3.** The trust store changes only by first key provisioning (section 14), by a `trust.rotation`, by a
`trust.revocation` and by a `trust.controller`. No other message changes it. The install keys and the
operator keys are never in it. They are held in the install record (IS10) and change only by
provisioning and by an `install.trust` (IS11, IS13).

**K4.** Every key a PEP holds has a role. This version has four roles. The install kinds need `install`
(IS2), `operator.answer` needs `operator` (OP1), and every other artifact kind needs `authority`. The
role `controller` signs controller statements and no envelope (K6). The trust store holds the authority
keys and the controller key. The install keys and the operator keys are held apart from it in the
install record, with their own bounds (IS10, IS11, OP1). The roles are strictly apart. No key is held in
two roles, and none is the PEP's instance key. The PEP checks every two roles against each other and
each against the instance key at the anchor (P2, P4) and at every statement that adds a key, which is a
`trust.rotation` (O4), a `trust.controller` (K7) and an `install.trust` (IS11). A key retired in one
role is never added again in any role while the PEP remembers its id (K5, IS10). A PEP forgets the
oldest ids past those bounds and then cannot tell, so the sealing tool and the controller, which keep
every retired id, refuse to seal or store a statement that adds one. A key in a role this version does not know is kept and never
counts.
The role an artifact needs is a column of the kind table. Because the artifact kind is inside the
envelope and V3 runs before the envelope is read, a version with more than one role works in two steps.
V3 finds every role under which the envelope is signed (S4) and fails only when there is none. V5 then
requires the role its artifact needs to be one of them, with `dist:unknown-key` otherwise. The scanner
still reads only bytes that a held key signed (E9).

**K5.** A trust store holds at most 8 keys and remembers at most 16 retired key ids. A rotation that would
make a ninth key is refused with `dist:too-large`. When a seventeenth key is retired the oldest retired id
is forgotten, and a signature by it then reads as one by an unknown key, which is refused all the same.
The bounds are the same in every implementation, so the smallest PEP and the reference agree. The
install and operator keys are not in the trust store and have their own bounds (IS10, IS11, OP1).

**K6.** A trust store holds at most one key in the role `controller`. It is the controller's instance key
(F5). Its only power is to sign controller statements (H9). A signature by it never counts on an
envelope, so it admits nothing, commits nothing and revokes nothing. It is held apart from every other
role as K4 says, and it counts among the 8 keys of K5. The anchor names the first controller key, and
its key sequence is 0. A PEP with no controller key, or whose controller key is on the revocation list,
takes no controller statement. Whoever steals the controller key can raise the epoch id of every PEP on
a stream, so that its records read as replays until a start or a `trust.controller` begins the id again
(H15, K7). It can keep a PEP fresh while a controller withholds what the PEP lacks, and it can move the
time floor of a PEP that has no clock and has freshness on, once per start, and so expire that PEP's
release (H16). It cannot keep a good statement from giving freshness, and it admits, commits, revokes
and installs nothing. That is what the key can do, and section 21.7 lists it.

**K7.** The authority names the controller key with a `trust.controller` envelope, whose body is this.

```json
{"encoding":"canon/2","format":"prismpath.dist-controller/1","key":"<64 hex digits, the public key>"}
```

It is a trust kind. It travels on `@trust`, shares the one trust sequence (R1, O1), carries `expires` 0
(X4), reaches every PEP whatever `targets` says (V5) and is applied as soon as it verifies (B2). On
acceptance the key replaces the controller key the store held, the envelope's `seq` becomes the key
sequence, and the PEP's epoch id starts again at 0 (H15). Naming the key the store already holds is not a
replacement. The key stays and takes the new key sequence, which makes every statement signed before
worthless. A key that another key replaces is retired, and it is never named again in any role while its
id is remembered (K4). A store that holds no controller key, as one provisioned from a `/1` anchor, gains
one by this statement, and one that would then hold a ninth key is `dist:too-large` (K5). `key` is never a key the store holds as an authority key, never
the PEP's own instance key, never an install or an operator key the PEP holds or has retired, never a key
id on the revocation list and never a retired key. Each is `dist:rotation-invalid`. This statement is the way back when a controller key is lost
or stolen, or when an epoch id ran ahead of the controller.

## 6. Sequence numbers and the floor

**Q1.** A PEP keeps one floor per stream. It is the highest `seq` it has committed and the envelope ids it
committed at that `seq`. The floor is durable before the release is active (C4).

**Q2.** An envelope whose `seq` is below the floor is refused with `dist:seq-replay`.

**Q3.** An envelope whose `seq` equals the floor is accepted only when its envelope id is one committed at
the floor, which implies the committed release id. It changes nothing and the PEP reports its state. Any other envelope at the floor is
`dist:seq-replay`.

**Q4.** Nothing a controller, a relay or an envelope sends lowers a floor. Only a provisioning the operator confirms starts it again from its starting value (P3). A `trust.revocation` may raise one (R4).

**Q5.** A PEP whose floor cannot be read is locked. It admits no release, decides nothing beyond what
section 21 installs (AF1, FB1) and reports
`dist:floor-lost`. Only a provisioning step clears it. On cFS the mission chooses the response with
`PRISMPATH_APP_PLATFORM_LOST_FLOOR`, and `PP_LOST_FLOOR_LOCK` stays the default. The C core also locks a PEP
whose write did not take, and that lock is not this one. It reports `dist:save-failed` and a restart clears it
(SF3).

## 7. Clocks

The trust assumption is stated once. A PEP trusts its own clock to be within 300 seconds of true time
(`SKEW`). Time comes from the PEP's own clock and its durable time floor, and the transport is never a time source. The controller is one only in the bounded way H16 gives a
PEP that has no clock and has freshness on, once per start.

**T1.** A PEP keeps a durable time floor. It is the highest `not_before` of any envelope whose signature it
has verified, other than an install kind (IS5) and an `operator.answer` (OP2). The PEP's time is the larger of its clock and the time floor, so a clock set back cannot
bring an expired envelope back.

**T2.** A PEP with no real time clock, such as a `mesh` node, counts from its time floor with its
monotonic timer and saves the result at least once an hour. Such a PEP can run slow by the time it spent
without power and never runs fast. Its expiry is late by at most that time, and this is the stated limit
of T2. It catches up by V13, since every envelope the authority signed is evidence of a later time.

**T3.** A PEP with a clock refuses an envelope with `dist:not-yet-valid` when its time is more than
`SKEW` before `not_before`. A PEP with no clock has no ground to call an envelope early and does not
apply this rule. For that PEP the authority's `not_before` is the time source, as the attested time is
for an Uptane ECU without a clock (Uptane 5.4.1).

**T4.** An envelope is refused with `dist:expired` when the PEP's time is at or past `expires`. There is no
grace after expiry.

## 8. Messages and the two bindings

### 8.1 The messages

| Message | From | Carries | Meaning |
|---|---|---|---|
| `offer` | controller | envelope id, stream, `seq`, artifact kind, sealed length, body length | A sealed envelope exists for this PEP |
| `fetch` | PEP | a SHA-256 | Send the bytes with this hash. HTTP binding only |
| `stage` | controller | the sealed envelope and the body | Verify these and hold them |
| `stage-ack` | PEP | a state record with event `staged` or `refused` | The result of verifying one envelope |
| `commit` | controller | stream, `seq`, policy hash, delay in milliseconds | Make the staged release active |
| `abort` | controller | stream, `seq`, policy hash | Drop the staged release |
| `state` | PEP | a state record | The heartbeat, and the report of every transition |
| `epoch` | controller | a controller statement | The controller's name for the present, and freshness where it is on, signed by the controller key and echoed in state records (H9, H16) |
| `revoke` | controller | a sealed `trust.revocation` and its body | Applied when verified, with no commit |
| `rotate` | controller | a sealed `trust.rotation` and its body | Applied when verified, with no commit |
| `rekey` | controller | a sealed `trust.controller` and its body | Applied when verified, with no commit (K7) |
| `install` | controller | a sealed install statement and its body | Applied when its install set is whole and verified, with no commit (IS4) |

**B1.** No message is trusted for who sent it. `offer`, `fetch`, `commit` and `abort` are not signed. A
forged `commit` can only make active a release the authority signed for that PEP, and a forged `abort`
can only delay one. Staging a release is therefore consent to run it, and a release the owner no longer
wants is revoked (section 10), not aborted.

**B2.** `revoke`, `rotate` and `rekey` are `stage` of a trust kind. A PEP applies a trust envelope as soon as it
verifies and sends a state record with event `trust-applied` or `refused`.

### 8.2 The HTTP binding, for hosts

**B3.** A host PEP pulls. It opens every connection itself, and the controller never connects to a PEP.
The default poll interval is 30 seconds.

| Request | Answer |
|---|---|
| `GET /dist/v1/offers/<pep id>` | A JSON object with `epoch`, `offers` (a list of offer objects), `commit` and `abort` (lists of `{stream, seq, policy}`) |
| `GET /dist/v1/blob/<sha256 hex>` | The bytes whose SHA-256 that is. A sealed envelope is asked for by its envelope id and a body by `body_sha256` |
| `POST /dist/v1/state` | Body is one state record. The answer is 204 |

**B4.** A PEP checks the hash of every blob it fetched before it reads it. A sealed envelope fetched by
envelope id must contain an envelope with that id. A mismatch is `dist:body-mismatch`.

**B5.** The JSON of `offers` is not signed and is read as a hint. A wrong hint costs a fetch and a refusal
and nothing else.

### 8.3 The frame binding, for a broadcast medium

Used on ESP-NOW and on the cFS software bus, where one sender reaches every PEP at once. Integers are
little endian. A frame is at most 250 bytes on ESP-NOW (`ESP_NOW_MAX_DATA_LEN`).

```
all frames   0  1  type      1 offer, 2 chunk, 3 state, 4 commit, 5 abort, 6 epoch
             1  1  version   1
             2  2  transfer  chosen by the sender, one per sealed envelope

offer        4  16 first 16 bytes of the envelope id
             20 2  sealed length
             22 4  body length
chunk        4  1  part      0 sealed envelope, 1 body
             5  4  offset
             9  2  length, then that many bytes
commit       4  16 first 16 bytes of SHA-256 of the stream name
             20 8  seq
             28 16 first 16 bytes of the policy hash
             44 2  delay in milliseconds
abort        as commit, without the delay
state        4  n  one state record
epoch        4  n  one controller statement of 102 or 126 bytes (H9)
```

**B6.** A PEP assembles the chunks of a transfer into the lengths the offer gave. A chunk outside those
lengths, a chunk for a transfer with no offer, or an assembled part whose hash is wrong drops the
transfer with `dist:frame-invalid`. Chunks of one part may arrive in any order and may repeat. The sealed envelope comes first. A body
chunk that arrives before the sealed envelope is whole and has passed V8 is not read (B9), and the
sender sends it again.

**B7.** A PEP holds at most one transfer per part at a time and a transfer that is not complete after 5
seconds is dropped silently, so lost frames cost a retry and never a partial stage.

**B9.** A PEP never reads more than it was promised. It reads at most 2,440 bytes for a sealed envelope
(the largest S2 allows) and at most the signed `body_size` for a body, and it reads the body only after
the envelope verified through V8. An `offers` answer over 64 kilobytes is dropped. This is the bound
against endless data (TUF section 1.5.2).

**B10.** A relay passes frames between a medium and a PEP that has no radio of its own, such as an
ESP32-C6 in front of a board on a serial line. A relay holds no key, verifies nothing, and is not a PEP.
It is part of the untrusted transport, so what it drops or changes is caught by the PEP behind it. The
frame binding runs unchanged on the link behind a relay, with that link's own frame limit. A state
record travels in one frame, so a link's limit is at least 216 bytes, and 246 bytes for a PEP that holds
an install statement (H10).

**B11.** A link may be declared ordered. On an ordered link the sender sends the chunks of a part in
offset order without repeats, and the PEP drops a transfer whose chunk is out of order with
`dist:frame-invalid`. This lets a PEP that cannot hold a sealed envelope check it as it arrives.

**B12.** A PEP may be built to the constrained profile, for a board that cannot hold a sealed envelope. It is a
`mesh` PEP on one stream behind an ordered link (B11). It checks the one signature entry whose key id names its key
in a single pass as the sealed envelope arrives, hashing the signed bytes of S1 into that check and the envelope
into its id. Its scanner reads each envelope byte as it arrives and keeps only the members, and its answer waits
until V3 has passed, so the cause is still the one V1 gives. It reads a trust body as it arrives and never holds it,
so its trust bound is the one of E6. The table is the only body it holds. A table whose `seq` is below the staged
release is refused by G2 without being kept, and any other table that arrives takes the place of a staged table, so
a refused one drops the staged table with it.

What it keeps is one authority key, the trust sequence, the time floor, the floor of its stream with the two
envelope ids committed at it, and the active and the staged release by their hashes. It takes `policy.ppt`,
`trust.widening`, `trust.revocation`, `trust.rotation` and `trust.controller`, and every other kind is
`dist:target-mismatch`. From a revocation list it keeps whether the list names its key, the floor the list raises
for its stream, and whether the list names its floor's envelopes, its floor's policy or its staged release (R2, R4,
R5). It keeps no list, so V7 refuses only what it holds, and the authority reaches the rest by raising the stream's
floor past them in the same list (R4). It cannot see a list drop a key it does not hold (R6). It keeps no key a
rotation adds, so it checks no signature by one (O2) and has no bound of K5 to reach, and a rotation that retires
its key leaves it with no key that counts until it is provisioned again (section 14). It holds no controller key, so
a `trust.controller` moves its trust sequence and nothing more, and it takes no controller statement (H9). Its
expiry response is REFUSE. It carries no section 21 and sits outside IS3, so it takes a release with no action floor and no ceiling. It keeps one authority key, so it holds only an authority threshold of 1 (S4), and a trust document that asks for more is `dist:bad-format` and keeps nothing. It has no rollback and no Facet body (H5). Its scanner reads canonical
bytes only, so where the reference says `document:not-canonical` it says `dist:bad-format`, and a member name of
`meta` longer than 32 bytes or outside ASCII is `dist:bad-format` too. A board that cannot hold even this profile is
not a PEP (owner decision 13).

**B8.** A `commit` with a delay makes the release active at the PEP's own monotonic time plus the delay, so
a group flips together without a shared clock, as the mesh does today with `FLIP_DELAY`.

## 9. The PEP state machine

A PEP runs one machine per stream it follows. The states are these.

| State | Meaning |
|---|---|
| `no-policy` | Nothing is active. Every decision is a refusal with `dist:policy-lapsed` or the PEP's own fail closed cause, but for a request an action floor allows (AF1) |
| `active` | One release is active |
| `staged` | A release is verified and held beside whatever is active. It is a sub state of the two above |
| `locked` | The floor is lost (Q5), or in C a write did not take and the PEP waits for a restart (SF3) |
| `fallback` | No release is active and the installed fallback policy decides (FB1). It is a sub state of `no-policy` and of `locked` |
| `reconciling` | The active record is durable and the runtime may run something else (C6). The action floor still answers, the fallback policy decides once the runtime is withdrawn, and every other decision is a refusal with `dist:reconciling` (C8) |
| `contained` | The reconcile deadline passed and the runtime was replaced with a fresh one holding only the action floor and the fallback policy (C14, C15). No release is held, the PEP decides as FB1 says, and the state ends only by a commit or a provisioning (C16) |

### 9.1 Verify

**V1.** A PEP verifies every sealed envelope in the order V2 to V12. The first rule that fails is the only
cause reported and nothing is staged.

| Rule | Check | Cause when it fails |
|---|---|---|
| V2 | The sealed container reads (S2), and the body is no longer than the larger of the PEP's two bounds (E6) | `dist:bad-format`, `dist:too-large` |
| V3 | The signatures (S3 to S5) | `dist:below-threshold`, `dist:unknown-key`, `sig:invalid`, `sig:revoked-key` |
| V4 | The envelope reads (E1, E2, E5, E8, E11) | `document:not-canonical`, `dist:bad-format` |
| V5 | `targets` holds this PEP's kind, `artifact` is one this kind uses or a trust kind, and `stream` is this PEP's stream or `@trust` for a trust kind. A `trust.revocation`, a `trust.rotation` or a `trust.controller` is for every PEP whatever `targets` says, because one trust sequence must count the same for all of them (R1). An install kind on this PEP's stream is one it uses (IS5). An `operator.answer` on this PEP's stream is one it uses when its kind has escalation, which is `agent`, `gateway` and `cfs` (AF2, OP1), and on `host`, `mesh` and `xdp` it is `dist:target-mismatch`. Then the signed `body_size` is within the bound for that artifact (E6), which is checked before any body is read (B9) | `dist:target-mismatch`, then `dist:too-large` |
| V6 | Time (T3, T4, and X4 for a trust kind) | `dist:not-yet-valid`, `dist:expired` |
| V7 | The envelope id and the policy hash are not on the revocation list | `dist:revoked` |
| V8 | The sequence (Q2, Q3, or R1 and O1 for a trust kind) | `dist:seq-replay`, `dist:trust-replay` |
| V9 | The body has `body_size` bytes and hashes to `body_sha256` | `dist:body-mismatch` |
| V10 | The envelope agrees with what is already staged at this `seq` (E7) | `dist:incomplete` |
| V11 | The artifact's own check, from the table in section 3 | The check's existing cause, or `dist:derived-mismatch` when a recompiled artifact differs |
| V12 | The widening rule (W1 to W7) | `dist:widening-unsigned` |

**V13.** After V6 passes, the PEP raises its time floor to `not_before` (T1). An install kind and an
`operator.answer` never raise it (IS5, OP2), so neither an install key nor an operator key can expire a
release.

### 9.2 Stage, commit and abort

**G1.** An envelope that passes V2 to V12 is staged. The PEP writes it and its body durably and sends
`stage-ack` with event `staged`. A refusal sends `stage-ack` with event `refused` and the cause. Both are
written to the PEP's audit log.

**G2.** A staged release is replaced by a staged envelope with a higher `seq` on the same stream. A lower
`seq` than the staged one is `dist:seq-replay`.

**C1.** A `commit` that names no staged release is answered with a state record whose cause is
`dist:not-staged`, and nothing changes.

**C2.** A PEP commits only when every artifact its target kind needs (section 3) is staged with one
stream, one `seq` and one policy hash, and when the artifacts it staged are the whole release. The release
id computed again over the staged artifacts, trust kinds left out (E10), must be the signed `release`. So a
transport that withholds an artifact of a signed release, such as its `agent.zones`, its `sandbox.profile`
or its `policy.spiral`, cannot commit the rest. Otherwise the cause is `dist:incomplete` and nothing
changes.

**C3.** At commit the PEP checks time (T3, T4), revocation (V7) and the ceiling (CL2) again for every
staged envelope, since all three can change after staging. A failure drops the staged release and reports
the cause. It then holds the release to the widening rule (V12) again against the release active at that
moment, since a lapse, a rollback or another commit may have changed it since staging. A release staged as
a renewal of a policy that lapsed before the commit goes from no policy to one, which is larger, so without
a covering statement it is refused with `dist:widening-unsigned` and stays staged.

**C4.** A commit is durable in a fixed order, each step synced before the next. The intent record, the
floor, the audit event, the artifacts under content addressed names, the active record that names them,
then the cleanup. This is the order `policy_host.py` uses today. A death before the active record flips
leaves the previous release active, and a death after it leaves the new one. A restart finishes or
reports an interrupted commit and never reads an artifact the active record does not name. A runtime
step that fails after the active record or the install record is durable is the subject of section 9.5.

**C5.** After a commit the PEP sends a state record with event `committed`.

**A1.** An `abort` that names the staged release drops it and sends a state record with event `aborted`.
An `abort` that names anything else changes nothing. Abort never touches the active release or the floor.

### 9.3 Local rollback

**RB1.** A PEP may keep the release it replaced and return to it on a local operator command, as
`PolicyHost.rollback` does. A rollback never lowers the floor.

**RB2.** A rollback is refused unless every envelope of the kept release still passes T4 and V7, has a
counting signature (S3), is not below a floor a revocation raised (R4) and is inside the ceiling (CL2). It
is held to what a staged
release is held to at its commit, since it becomes active anew. The cause is the one the failed check
gives.

**RB3.** A rollback to a release that allows more than the active one is a widening and falls under W1 to
W11, as the kept release would if it were staged against the active one. A PEP that cannot decide treats it
as W2 says, so on a `host` or a `mesh` node a kept table that is not the active one is larger. It refuses
the rollback unless the kept release holds a widening statement that covers it, or a change statement whose
`from` is the active policy hash (W11), and refuses a kept release that is larger and says it does not widen
even with a widening statement (W6).

### 9.4 The widening rule

A release is **larger** than another when some request is treated more permissively. For a policy the
order is refuse, then escalate, then allow, and a release is larger when any reading of the finite reading
domain moves up that order, or when the two policies do not have the same fields. For `egress.hosts` and
for the address set of `net.dests`, larger means not a subset. For `gateway.routes` any change is larger,
because a path that loses its route reads as another class. For `identity.bundle` and `identity.map` a
change that only removes entries is not larger, and any other change is (ID7). For `identity.enrollment` and
`identity.binding` a change that only takes keys, roles or secrets away or revokes more is not larger (section 13.3). For `agent.zones`, larger means a protected
name is gone, and a release that drops the artifact drops every name. A `policy.ppt` image has no order.
The table format gives its nodes no meaning (the substrate does), so nothing in the image says which
outcome is the more permissive one, and any change of the image is larger. That is the rule a PEP holds a
table to. The sealing tool and the controller also compare a `host` or a `mesh` table by W8, which gives the
format one meaning. What they find changes what they report and what waits for an acknowledgement, and lets
the owner sign a change statement (W10) for a table that allows nothing more, which a `host` or a `mesh` PEP
takes in place of a widening statement (W11). A `cfs.table` is ordered by
the core image inside it, as a `policy.core` is, and any other change of the table is larger. Going from no policy to any policy is larger.

The reading domain is set by the engineer who installs PrismPath. For a category it is the values the
classifier produces, for a bool true and false, and for an int its declared min to max. A tool or any
other value outside that domain is a resource nobody accounted for, so it is never allowed. A policy
whose rule names a value outside its domain is refused when it is loaded and when it is checked (V11),
with `policy:out-of-domain`. The domain V11 checks is the one the PEP's own kind decides in, the policy its
kind builds from the image. On `agent` it is the classifier's values with those of the information points
whose evidence fields the image declares, so an image that declares `cc_certainty` is checked against the
values the Context Cloud information point gives. On `gateway` it is the classes its reading gives, and a policy whose
fields are not the gateway reading's is out of the domain too, since it decides no request. A kind with no
reading of its own in this version, `xdp`, is checked against the `agent` domain. The walk of W1 reads an
`agent` image in the same domain, so two images that read evidence fields are compared over every value of
those fields. A reading whose category value is outside the domain is refused with the
same cause before the policy decides it, and an int or a bool outside its range or kind is refused by the
core as before. Some combinations of values in the domain are ones the classifier never
gives, such as a `net_dest` for a tool that is not `connect`. The walk covers them as well, so a release
that allows more on one of them is larger, and one that refuses more there is a tightening.

**W1.** A PEP that can decide (section 3) computes whether the staged release is larger than the active
one. It does not trust `widens` for that. It walks the reading domain and holds each policy to it as the
paragraph above says.

**W2.** A PEP that cannot decide treats the release as not larger only when `widens` is `false` and
`replaces` is the policy hash it has active. In every other case it treats the release as larger. It
still makes every comparison it can, and what it computes as larger is larger whatever `widens` says
(W6). A `host` or a `mesh` PEP can make one. A table has no order, so a staged table that is not byte
for byte the active one is larger. On those kinds a release goes in on its signature alone only when it
is a renewal, or carries a change statement (W11). No PEP runs the table comparator.

**W3.** A release that is larger is staged only when a `trust.widening` envelope of the same release is
staged with it, or on `host` and `mesh` a `trust.change` envelope as W11 says. Otherwise the cause is
`dist:widening-unsigned`.

**W4.** A widening statement is an envelope with artifact `trust.widening`, the same `stream`, `seq` and
`policy_sha256` as the release, and this canon/2 body.

```json
{"encoding":"canon/2","format":"prismpath.dist-widening/1","from":["<policy hash>", "..."]}
```

`from` is sorted and holds at most 64 hashes. A longer one is `dist:too-large`. It lists the policy hashes
the release may replace. An empty list means any, including
none. The statement covers a PEP when `from` is empty or holds the PEP's active policy hash.

**W5.** A widening statement is signed by the authority. In this version every envelope is, so the rule
asks for a second, separate signed statement. That is what makes a widening an act the owner takes on
purpose and what the audit log records.

**W6.** A PEP that finds `widens` is `false` on a release it computes as larger refuses it with
`dist:widening-unsigned` even when a statement is present, because the signer's claim is wrong. A PEP that
can decide computes this of every release. Every PEP computes that a first install is larger, since it
goes from no policy to one, and a `host` or a `mesh` PEP computes that another table is.

**W7.** A controller checks W1 itself before it offers a release to a target that cannot decide, and
refuses to offer one whose `widens` is `false` and which it computes as larger. It compares the release
with the one it holds whose policy hash is `replaces`, and a `replaces` it holds no release for is
treated as larger. The sealing tool applies the same test when it sets `widens`, so for a `mesh` or a
`host` table `widens` is `false` only on a renewal or with a change statement (W11). For a `policy.ppt` both
also run W8, and a controller offers a table with a change statement only when W8 finds it not larger.

**W8.** The sealing tool and the controller compare a `host` or a `mesh` table with the table it replaces
by the table comparator. No PEP runs it and the C core does not hold it. The comparator gives the table
format one meaning beyond identity, the one every substrate already gives it. A run that reaches no
terminal node, because no edge of its node holds or because it ran `max_steps` steps, decides nothing, and a
target that decides nothing refuses (X3). On a mesh node no edge holding at the start is the deny verdict.
The staged table is not larger than the active one when these three hold.

1. The two share a frame. The field count, the intern count, the node count, the start node, the visits
   register, the flags and the safe node are the same, the same nodes are terminal, the attribute and the
   name sections are the same, and where the kind reads `meta` the signed `fields` of the two envelopes are
   the same.
2. The staged `max_steps` is not above the active one. On a table that declares the stateful profile or
   carries node attributes it is the same.
3. On every node and every register file the staged table takes the same edge to the same node as the active
   one, or takes no edge. On a table that declares the stateful profile or carries node attributes it takes
   the same edge, because there a step that takes no edge may leave the run on a node that decides.

Then every run of the staged table follows the run of the active one and ends where it ends, or ends
deciding nothing.

Each register is walked over every value a substrate can write to it, `NONE`, `BOOL`, `INT` over all of i32
and `STR` over every intern id, one value from each class the atoms of the node cut it into. An atom tests one
register against one constant. So for an integer each constant, its two neighbours, zero, one, minus one and
the two ends of i32, and for a string each id an atom names, the empty string and one id no atom names, hold
one value of every class. The walk is exhaustive at the register level, which is wider than the reading
domain the engineer sets. It never misses a widening the reading domain holds, and it may count as larger a
change that differs only outside it. The walk of one node takes at most 65,536 register files and the walk
of a pair at most 1,048,576. A pair past either bound cannot be decided. A table that cannot be decided, or
that does not read, is larger. When the staged table is larger the comparator names a witness, the member of
the frame that differs, or the node and the register file on which the staged table steps where the active
one does not, with what each table does there.

The comparison is of register files, the level W2 holds a table to. How a reading becomes a register file,
the field order and the string ids of the debug view, is the substrate's and is not in the signed image, so it
is outside both rules alike.

**W9.** What the sealing tool and the controller do with W8. A widening is a release that allows or
escalates more than the one it replaces, and only that. A table W8 finds not larger is no widening, so it
never goes with a widening statement it does not need.

1. The sealing tool shows the owner the answer of W8 and its witness. For a table W8 finds not larger it signs
   a change statement (W10) only after the owner says yes, at the terminal or with `--yes` for a script, and
   seals the release with `widens` `false`. Without a yes it signs nothing. For a table W8 finds larger or
   cannot decide it writes no statement, and the owner signs the widening statement on purpose (W4). The tool
   never signs a widening statement on its own. A command that releases in passing, as `rekey` does, refuses a
   table W8 finds larger with `dist:widening-unsigned` before it stores anything unless the owner says it
   widens, and asks the same yes for a change statement.
2. The controller shows a rollout as a widening when it allows more than the release it replaces, a table by
   W8, as a change, not larger, when it differs and allows nothing more, and as neither for a renewal. It keeps
   W8's answer and witness with the rollout (F4). It refuses to offer a release whose change statement W8 does
   not bear out, with `dist:widening-unsigned` (W7).
3. A rollout carried by a change statement is no widening and waits for no acknowledgement (H13).

The PEP cannot check what W8 found, so it takes a change statement for the signature of the authority and no
more. A signed result of the comparison from the controller in its place would make the controller the one
that says what a PEP takes as not larger, and the controller holds no authority key (K4, K6). The change
statement is signed by the authority keys, as every statement of a release is, so no PEP takes anything on a
new key's word. The cost is that the owner's yes rests on W8, and the comparator is tested against an
evaluator written apart from it.

**W10.** A change statement is an envelope with artifact `trust.change`, the same `stream`, `seq`,
`policy_sha256`, `release`, `replaces` and `widens` as the release (E7), `expires` 0 as on every trust kind
(E5), and this canon/2 body.

```json
{"basis":"prismpath.table-compare/1","encoding":"canon/2","format":"prismpath.dist-change/1","from":"<policy hash>"}
```

`from` is the one policy hash the release replaces, and `basis` names the comparison the statement rests on,
the table comparator of W8 in this version. It says that this table replaces that one and allows nothing more.
A change statement whose `from` is not its envelope's `replaces`, whose `replaces` is empty, or whose
`widens` is `true` is `dist:bad-format` (V11), because a first install and a release that says it widens are
widenings and a change statement never stands for one. Only `host` and `mesh` take the kind (V5), since a PEP
that can decide computes the answer itself and `cfs` takes the signers' word already (W2). A release carries
one statement, a widening statement or a change statement. The second of the two for one release is
`dist:bad-format`.

**W11.** On `host` and `mesh` a change statement stands in place of a widening statement. A release whose
`widens` is `false`, whose `replaces` is the active policy hash and whose table is not byte for byte the active
one is taken when a change statement of the same release, staged before it, has that hash as its `from`. A
change statement staged on a PEP with no active policy, or whose `from` is not the active policy hash, is
refused with `dist:widening-unsigned`, and at commit (C3) and at a rollback (RB3) the rule is held again
against what is active then. The PEP compares nothing more than W2 does. In every other case W2 to W6 stand
as they are.

### 9.5 Reconciling

The last step of a commit, a rollback, a lapse and an install set switches what the runtime runs. That
step can fail after the PEP's own record is durable. The PEP then holds one release and its runtime may
run another. This section says what the PEP does until the two agree. A PEP whose
switch fails withdraws the runtime at once, and it keeps track of two releases only when that
withdrawal fails too.

It uses two terms. The **held release** is the one the active record names, or none after a lapse. The
**running release** is the one the runtime may still run, or none.

**C6.** A PEP is `reconciling` when a runtime step fails after the record it switches to is durable. A
runtime step makes the runtime run what the PEP now holds. It is the last step of a commit, of a
rollback, of a lapse at expiry, by a revocation (R5) or by a ceiling (CL3), of applying a fallback policy
that changes what the runtime runs (FB8), of applying an action floor where the runtime loads the floor,
which is `xdp` (IS4), and of a start, which makes the
runtime run what the active record names. A start never refuses to run because that step failed. The
state lasts until a try succeeds (C9) or the PEP is provisioned (P5). A PEP whose switch cannot fail
never enters it, and a renewal never does (C10). The C core switches by an assignment in memory, so its
`mesh` and `cfs` targets never have the state. A `gateway` home reads its active record at each request,
so it has no runtime step and never has the state. The `host` runtime and the `xdp` loader do have one.
The `host` machine asks the action floor before its runtime (AF1), so applying a floor there has no runtime step.
An `agent` home's commit and rollback have no runtime step. Its hook, decider, egress proxy and MCP proxy
read the active record at their next decision, so the durable record is the switch, and a session that
is already running keeps its sandbox profile while the hook decides each of its calls under the new
release. Its lapse and its revocation do have a runtime step. The launcher ends every sandboxed session
still running under the release that fell, and the PEP sends the `lapsed` or `fallback` record only once
they have ended. A session that will not end keeps the PEP `reconciling`, with that release as the
running release (H14).

**C7.** A lapse is durable in the order of C4. The intent record, the audit event, the active record that
names no release, the runtime step, the state record, then the cleanup. The intent record of a commit, a
rollback, a lapse or an install set names the transition, the release it makes active or none, the cause of a lapse, and
in full the release the runtime runs when the transition starts. A restart reads the running release from
it, so a rollback that died is reported with the release it was leaving and not with none. A start that
finds no intent record takes the held release as the running release, because a runtime that outlives the
PEP may still run it. A restart that finds the intent record of a lapse beside an active record that still
names the release reports the lapse as incomplete, as C4 does a commit, and the checks of the start lapse
the release again if its cause still holds.

**C8.** A reconciling PEP asks its action floor first, as in every state (AF1). When the floor is silent
and the runtime is withdrawn (C10), a PEP that holds a fallback policy decides under it (FB1). Every
other decision is refused with `dist:reconciling`, since the PEP cannot say which release the runtime
runs. A runtime that decides without asking the PEP, as an XDP program does, may go on deciding under the
running release until the withdrawal works, and nothing on the PEP bounds that. On `xdp` a failed
withdrawal keeps passing packets under the running release and its edge table. That is detection only.
H14 names the running release in every record, and the controller files `dist:reconciling` at once. A `commit`, a commit with a delay that
falls due and a rollback are each answered with a state record with event `refused` and cause
`dist:reconciling`. Nothing changes, and a staged release stays staged for a later commit. Everything else
runs as in any other state. The PEP verifies and stages, replaces a staged release (G2), aborts, applies
trust statements and install sets, receives an anchor, takes a controller statement and sends its beats. The widening rule compares a
release against the held release.

**C9.** Only a tick and a start try the runtime again. A tick runs at least once a minute, as in X1, and
each makes one try. A try first runs the tests of C10, then the withdrawal again when it has not yet
worked. Then it makes the runtime run the held release, with the action floor the PEP holds. When no
release is held the withdrawal is the whole switch, and a withdrawal that works ends the state. When the
switch works the PEP leaves the state for `active` or `no-policy` and sends the record the transition
owed (H14). When nothing was owed, as after a start, it sends a `beat`. The cleanup of C4 follows. When
the try fails nothing changes and the next tick tries again.

**C10.** A PEP that enters the state withdraws the runtime at once, so a failed switch fails closed. To
withdraw is to make the runtime run the action floor the PEP holds, with the fallback set where it holds
one (FB1), and no release. The runtime is never left with nothing while the PEP holds a floor, so the
floor answers in every state (AF1, AF3). On `xdp` the floor lives in the runtime. On `host` the machine
asks it before the runtime. Only a
PEP with neither has the runtime run nothing. When the withdrawal works the runtime runs no release, the
PEP notes it in the intent record, and the PEP holds one release, the held one. When it fails the PEP
also holds the running release, names it in every record (H14) and tries the withdrawal again at every
tick. Only then does it track two releases. When the step that failed was the one that loads a new
action floor, which only a runtime that loads the floor has (C6), and the withdrawal fails too, the runtime
may still hold the floor before it, and every record names the floor the runtime holds (H14).

A switch between two releases whose bodies are byte for byte the same, as a renewal's are (X5), changes
nothing the runtime decides with. When its runtime step fails the PEP does not withdraw and does not
enter the state. It stays `active` under the held release with the runtime running, sends its
`committed` record, writes the failure to its audit log and tries the step again at every tick. It
withdraws only when the policy differs. A step that loads a new action floor is never such a switch, even
when the release stays the same, since the floor changes what the runtime decides with.

The PEP holds each release it holds to the test of R5, to expiry (X1) and to the ceiling (CL3). It runs
the tests before every try and whenever it applies a trust statement or an install set. HOLD is for
`mesh` and `cfs` alone (X6), which never have this state, so expiry always fells a release here.

A held release that falls was never run and is never installed. Its transition becomes a lapse with the
cause it fell for. The PEP rewrites the intent record, writes the `lapsed` audit event, which says the
release never ran, and writes an active record that names no release. It then owes `lapsed` with that
cause, or `fallback` where it holds a fallback policy (FB3), and no longer owes `committed` or
`rolled-back`. The floor stays where the commit put it (Q4). A running release that falls is named with
the cause it fell for in every record until the withdrawal works.

A PEP whose trust store does not read (K1) cannot run these tests. It treats the held release as none, so
its tries only withdraw.

**C11.** Until the withdrawal works, the PEP keeps every envelope and body of the running release. No
stage, replacement, abort, drop or cleanup removes them. The tests of C10 read those envelopes, and the
runtime may still read those bodies.

**C12.** The audit event of the transition is written once, before the active record, as C4 orders. No try
and no restart writes it again. Entering the state writes an audit event `reconciling` with the runtime's
own error and sends a record with event `reconciling`. Leaving it writes an audit event `reconciled`. A
start that finds the state again writes `reconciling` again, which is true each time. The state record a
transition owes is another matter. The intent record goes only after that record is made. A PEP that dies
between the two makes the record again at its next start with a higher counter, so the transition may be
reported twice and the same bytes are never sent twice (H3). A PEP that dies after it made the record and
before it sent it reports the transition in no record of its own. The controller is built for both (H14).

**C13.** A locked PEP stays `locked` (Q5), and its runtime must run its fallback set or nothing (X3,
FB1). When the runtime does not withdraw, the locked PEP tries again at every tick and start. Its records carry the entry of H14 with
the cause `dist:floor-lost` and no running release named, since a locked PEP reads no active record.

**C14.** Reconciling has a deadline. The engineer sets `reconcile` in seconds in the action floor's signed
`meta` beside `rate`, per target at the install threshold, with a default of 300 seconds (five tries of
C9). A longer value is a widening (IS12, H13), and a shorter one applies at once. The PEP counts
`reconcile` seconds of its own time (T1, T2) from when it enters `reconciling`, saved durably so a restart
does not move it. The controller signed epoch (H9) plays no part. At the deadline the PEP lapses the held
release with cause `dist:reconcile-timeout` (172) and runs its kind's reset (C15).

**C15.** A reset replaces the runtime rather than asking it, with a fresh one holding only the action floor
and the fallback policy (FB1).

| Kind | Reset |
|---|---|
| `host` | Stop the runtime process and start a new one with the action floor and fallback `policy.ppt` |
| `agent` | The launcher kills each session that will not end, then the hook decides under the action floor and fallback policy |
| `gateway` | None, it never reconciles (C6) |
| `xdp` | Attach a floor program built at provisioning from the action floor's edge table, kept pinned. If that fails, attach a drop all program. Detaching alone would pass every packet and is never used |
| `mesh`, `cfs` | None, they never reconcile (C6). A stuck `locked` node stays under Q5 |

When the reset works the PEP enters `contained`, status 4 (H1), holds no release, decides as FB1 says and
sends event `fallback` or `lapsed` with cause `dist:reconcile-timeout`. When the reset fails the PEP
retries each tick, speaks under AF13 and names the running release as H14 does.

**C16.** `contained` ends only by a commit of a release that passes every rule, larger from no policy as
FB5 says and needing a widening statement whose `from` is empty, or by a provisioning (P5).

**C17.** The ledger gets audit events `reconcile-timeout` and `contained` with the runtime's errors. The
controller files `dist:reconcile-timeout` while status 4 lasts.

### 9.6 A write that does not take

**SF1.** A PEP holds a change in memory only once the write it rests on is durable. A write that does not take
leaves the PEP deciding under nothing its store does not hold, and the PEP never answers with the event of a change
it did not save.

**SF2.** In Python the call raises and in Rust it returns its error, and the failed step makes no state record of its
own. Memory holds a change exactly when the write it rests on took. A write that fails before that leaves memory as
it was. One that fails after it leaves the change in force, as the next start finds it. That is a commit whose active
record is written, which a start reports as `committed` and whose record Python may have made already, and a set whose
record is written (SF4). The C core answers `refused` with `dist:save-failed` and the statement's subject. It
does so for a floor override and an operator's answer (AF8, OP3, OP4), the apply of an install set, a staged
install statement or install change statement, an `install.trust`, a revocation, a rotation, a controller
statement, a time floor, a commit, a rollback and an abort. Small state is put back as it was.

**SF3.** The C core has no room to put a release slot or the trust store back. So a commit, a rollback, a
revocation, a rotation or a controller statement whose write does not take locks the PEP. This lock is not the lost
floor of Q5. While it holds every refusal and every decision carries `dist:save-failed`, no release decides, the
fallback policy decides where one is held (FB1), and the runtime is told so at once. Nothing writes the trust part
while it holds, neither the node's time save nor a time floor, so a trust statement it refused never reaches the
store. A restart clears it. The start
reads the store and finishes or abandons a flip by its intent record (C4), and no provisioning is needed. A commit is
durable once its active part is written. A staged part that does not take after that is no failed commit, so the
release is `committed` and the start drops the staged copy left beside it. A provisioning that does not save locks
the PEP and answers `dist:floor-lost`, as Q5 does. A restart reads what the store holds, which is the state before the
provisioning when none of its writes took, and another provisioning clears it too.

**SF4.** An install set whose install part is written and whose set part is not is in force, as a start holds it
(IS10). The C core answers `dist:save-failed` for it and owes its `install-applied` or `install-widened` event (RC4,
IS12). The next write of that set part that takes makes the event. That write is the resend of the statement, the
staging of another statement or change statement of its kind, the clean up of a refused set, a start that promotes
the set, or a provisioning whose new record keeps the set. A provisioning whose new record drops the set drops the
owed event with it. The apply of the next set of the kind makes it too, before that set's own event. So in C no set
is in force without its event after a write that fails and keeps nothing. A write that took and is answered as failed,
or a power cut between a set part and its record, can still leave a set in force with no event. Python and Rust owe
the event in the witness (SI8), so the three agree.

## 10. Revocation

A revocation list is cumulative. Each one replaces the one before.

```json
{"encoding":"canon/2","envelopes":["<envelope id>"],"floors":{"<stream>":7},
 "format":"prismpath.dist-revocation/1","keys":["<key id>"],"policies":["<policy hash>"]}
```

Each list is sorted and holds at most 64 entries, and `floors` at most 16 streams. An old entry is retired
by raising a floor past it.

**R7.** A list with more entries than that is refused with `dist:too-large`.

**R1.** A `trust.revocation` travels on the stream `@trust`. Its `seq` is the trust sequence. A PEP accepts
one only when its `seq` is exactly the PEP's trust sequence plus one, as TUF takes root version N+1 and
no other (TUF 5.3.5). The same envelope again changes nothing. Any other is `dist:trust-replay`, so an
older list cannot replace a newer one and no trust statement is skipped. A controller offers the trust
statements a PEP lacks in order.

**R2.** After a revocation is applied, an envelope signed only by keys in `keys` is refused with
`sig:revoked-key`, and an envelope whose id is in `envelopes` or whose policy hash is in `policies` is
refused with `dist:revoked`.

**R3.** A revocation is applied as soon as it verifies. It is durable before the PEP reports it.

**R4.** Each stream in `floors` raises that stream's floor to the number given when the number is higher.
A release below it is `dist:seq-replay`.

**R5.** When a revocation removes the ground the active release stands on, the PEP goes to `no-policy` and
reports event `lapsed` with `dist:revoked`, or goes to its fallback policy where it has one (FB1). That is the case when an active envelope's id or policy hash
is listed, when its `seq` is below a raised floor, or when it no longer has a counting signature. A staged
release is dropped on the same test, and a reconciling PEP holds both its releases to it (C10). The owner avoids an outage by order of work. Rotate, release under
the new key, commit, then revoke the old key.

**R6.** A revocation list never restores trust, and a PEP holds the latest list and no more, so its
memory is bounded by R7. A later list drops an envelope or a policy only after a floor has passed it.
The PEP cannot check that, since an id does not tell its `seq`, so the tool that seals a list and the
controller that stores one both check it against the earlier lists and the envelopes they hold, and
refuse a list that drops an entry no floor has passed or that they cannot place (R8). A key is never
dropped. A PEP refuses a list that lacks a key id its current list holds with `dist:trust-replay`, so a
key id once in `keys` stays refused for the life of the trust store. A PEP keeps the entry of `floors`
for its own stream and need not keep the others.

**R8.** The sealing tool refuses to write, and a controller refuses to store, a revocation list that drops
a key, or that drops an envelope id or a policy hash whose every envelope it cannot show to be below a
floor that list or an earlier one raised.

## 11. Rotation

```json
{"add":"<64 hex digits, the new public key>","encoding":"canon/2",
 "format":"prismpath.dist-rotation/1","retire":"<key id, or the empty string>"}
```

A rotation may also carry `"threshold"`, an integer from 1 to 4, which sorts after `retire` (O5). A rotation
without it leaves the threshold as it is, so every rotation sealed before keeps its bytes and its meaning.

**O1.** A `trust.rotation` travels on `@trust` and its `seq` follows R1. Revocations and rotations share
the one trust sequence, so their order is total.

**O2.** A rotation is accepted only when its sealed envelope is signed under the store as it is now and
also under the store as the rotation would leave it, which is TUF's rule for a new root (TUF 5.3.4). With
a threshold of 1 that means a counting signature by a key the store trusts now and a valid signature by
the key in `add`. At a threshold of k it means k counting signatures by keys the store trusts now, and k valid
signatures by keys of the store it leaves, the key in `add` among them. A rotation signed only by keys the store
does not know is `dist:unknown-key`, and one with some counting signatures but fewer than k is
`dist:below-threshold`. One that lacks the new key's signature, or that the keys it leaves do not sign k times, is
`dist:rotation-invalid`.

**O3.** On acceptance the PEP adds the new key. When `retire` names a trusted key, that key is retired.
A retired key's signatures no longer count (S5), and a release already active under it stays active
until it expires or is replaced. `retire` that names an unknown key is `dist:rotation-invalid`.

**O4.** `add` is never the PEP's own instance key, never a key id on the revocation list, never a key
the store has retired, since a retired key does not come back, and never a key the PEP holds or has
retired in the role `install`, `operator` or `controller` (K4). Each is `dist:rotation-invalid`.

**O5.** `threshold`, when a rotation carries it, is the threshold of the store the rotation leaves, signed under
the threshold the store holds now (O2). It is `dist:bad-format` outside 1 to 4, and `dist:rotation-invalid` when
the authority keys the store leaves, which are those it holds after `add` and `retire`, neither retired nor revoked,
do not sign the envelope that many times, as when the threshold is above their number. The PEP holds it durably with the new key (O3). The rotation is the only message that changes it. A
revocation that leaves fewer unrevoked authority keys than the threshold leaves the store unable to sign anything
and fails closed, and the way back is a provisioning (P3).

## 12. Expiry

**X1.** A PEP checks the `expires` of every envelope of its active release at least once a minute and
before it reports state. When one has passed, the PEP goes to `no-policy` and reports event `lapsed` with
`dist:expired`, unless X6 and X7 put it on hold or it has a fallback policy (FB1).

**X2.** This is fail toward expiry. A PEP that is cut off from the controller, and so from any
revocation, keeps deciding under its last release until that release expires and not after. The longest a
revoked release can keep deciding at a cut off PEP is the time left on its envelope, plus the limit of T2
on a PEP without a clock. A deployment that chose HOLD (X6) has given this bound up for that PEP and
keeps only what X8 and X9 state.

**X3.** A PEP in `no-policy` or `locked` allows nothing. The cause on its receipts is
`dist:policy-lapsed`, or `dist:floor-lost` when locked, and `dist:save-failed` when locked by a write that did not
take (SF3). The two exceptions are signed by the engineer
and never by the authority. An action floor allows what it allows in every state (AF1), and a PEP with a
fallback policy decides under it (FB1). A reconciling PEP allows nothing beyond these either, its
fallback policy decides only once its runtime is withdrawn, and its cause is `dist:reconciling` (C8).

**X4.** A trust kind carries `expires` 0 and never expires, and so does an install kind (AF3). A revocation that could expire would restore
trust on its own.

**X5.** The owner keeps a fleet alive by renewing. A renewal is a new release with a higher `seq`, the same
bodies and a later `expires`. A PEP that already holds a body does not fetch it again.

**X6.** The response to expiry is a setting of the deployment on the `mesh` and `cfs` targets, as the cFS
lost floor response is. Its values are REFUSE and HOLD, and REFUSE is the default. The `host`, `agent`,
`gateway` and `xdp` targets have no such setting and always follow X1.

**X7.** Under HOLD a PEP whose active release expires keeps deciding under that release and no other. It
reports event `held` with `dist:held`, sets bit 5 of `status` in every state record while the hold lasts,
and marks every receipt it writes in that time as held. A hold is therefore visible in everything the PEP
signs.

**X8.** A held PEP still applies every other rule. A revocation that reaches the active release ends the
hold in `no-policy` (R5). The floor, the trust store, the verifier and the widening rule are unchanged, so
a replayed or expired envelope is refused as before. A lost floor still locks (Q5).

**X9.** A hold never widens what the authority signed. A held PEP refuses a local rollback with
`dist:held`. An install set is the engineer's and a held PEP takes one as any PEP does, a widening one
with its event and its finding (IS12, H13). The only way out
of a hold other than X8 is the commit of a release that passes every rule, which clears bit 5 and
reports `committed`.

**X10.** The setting is fixed when the PEP is built or provisioned. No message changes it, and a PEP that
is given HOLD on a target X6 does not allow refuses to start.

## 13. Grants

A grant is carried by a client and read on the request path, so it stays small. From this version a grant
is a sealed envelope with artifact `grant`, target `gateway`, the gateway's stream, `seq` 1 and a body of
the classes it covers.

```json
{"encoding":"canon/2","format":"prismpath.dist-grant/1","method_classes":["read"],"path_classes":["admin"]}
```

**GR1.** The header value is the sealed envelope and the body, each base64url without padding, joined by
a dot. `policy_sha256` is the policy the grant was issued under, `not_before` and `expires` are its
lifetime, and the lifetime is at most 30 days.

**GR2.** A gateway reads a grant with V2 to V7 and V9. It does not apply the floor (a grant is not a
release) or the widening rule (a grant is the owner's signed widening for one scope). The reading is
`valid`, `expired`, `invalid` or `none`, as `prismpath/gateway/grants.py` defines them.

**GR3.** A grant is revoked by its envelope id in a `trust.revocation`. A gateway under distribution reads
no other revocation list.

### 13.1 Workload identity

A gateway may read one thing about the sender of a request, the SPIFFE ID of its client certificate. It
reads the ID into a class through a map the owner signs, as it reads a path into a class through the
route table. The class is one more field of the reading, and the policy decides what each class is worth.
The rules follow the X509-SVID standard, section 2 for the one URI SAN, section 4 for the key usage and
section 5 for the path validation. The SPIFFE Workload API document was not read for them, and nothing
here depends on it.

**ID1.** `identity.bundle` is an artifact kind whose body is a trust bundle, a canon/2 object with
`domains`, `encoding` and `format` `prismpath.dist-identity-bundle/1`.

```json
{"domains":{"example.org":["MIIB..."]},"encoding":"canon/2","format":"prismpath.dist-identity-bundle/1"}
```

`domains` maps each trust domain name to the X.509 CA certificates of that domain, each the standard
base64 of its DER with padding, sorted and without repeats. A bundle names 1 to 16 trust domains and each
domain 1 to 16 certificates of at most 8,192 bytes. Each certificate is X.509 v3 and its DER is its own
canonical encoding. It has basic constraints with `cA` true and a key usage with keyCertSign, and a URI
SAN it carries is the ID of its own trust domain. Anything else is `dist:bad-format`. Whether a
certificate is in its validity is not read here. It is read for each request (ID5).

**ID2.** `identity.map` is an artifact kind whose body is an identity map, a canon/2 object with
`encoding`, `entries` and `format` `prismpath.dist-identity-map/1`.

```json
{"encoding":"canon/2","entries":[{"class":"ops","match":"spiffe://example.org/ops/*"}],"format":"prismpath.dist-identity-map/1"}
```

`entries` holds 1 to 1,000 entries in the owner's order. A `match` is a SPIFFE ID with a path, such an
ID followed by `/*`, or the ID of a trust domain followed by `/*`. A SPIFFE ID is as SPIFFE-ID section 2
gives it. The scheme and the trust domain are lower case, the trust domain is letters, digits, `.`, `-`
and `_`, each path segment is letters, digits, `.`, `-` and `_` and is never `.` or `..`, and there is no
port, user, query, fragment, percent escape or trailing `/`. The whole ID is at most 2,048 bytes. A
`class` is lower case letters, digits and `_`, starts with a letter, and is not `none`, `invalid`, `other`
or `unknown`. No match is listed twice. Anything else is `dist:bad-format`. The first entry that matches
an ID gives its class. A match that ends in `/*` matches its path and every path below it, and one that
does not matches that ID alone. An ID no entry matches is `other`.

**ID3.** A `gateway` release carries `identity.bundle` and `identity.map` when its policy has the field
`workload`, and carries neither when it does not. Every trust domain the map names is one the bundle
holds. A release that breaks either is `dist:incomplete` at commit (C2), since its envelopes disagree. A
gateway's policy has the seven fields of the HTTP reading, or those and `workload`.

**ID4.** The gateway does not terminate TLS. The front proxy that does passes the certificate chain the
client presented in one request header the owner names, as the percent encoded PEM of the leaf followed
by its intermediates. That is the form nginx and Envoy write. The gateway reads that header only from a
peer address the owner lists as the front proxy, and never passes it to the service. The header is never
one the gateway reads or passes on for another purpose. The front proxy replaces any copy of the header
the client sent. The gateway cannot check that, so the owner's list of front proxy addresses is what
makes the header the front proxy's word. A policy that reads `workload` with no header or no front proxy
set refuses every request (131), as a gateway does whose policy cannot be loaded.

**ID5.** A chain is valid when all of this holds at the gateway's time. The header value decodes to 1 to
4 PEM certificates and nothing else, in at most 16,384 bytes. The leaf is X.509 v3 with exactly one URI
SAN, and that URI is a SPIFFE ID with a path (X509-SVID section 2). The leaf has basic constraints with
`cA` false and a key usage with digitalSignature and without keyCertSign and cRLSign (section 4.3). Every
other certificate of the chain is a CA as ID1 reads one. The chain passes RFC 5280 path validation
(section 5) against the CA certificates the bundle holds for the leaf's own trust domain alone, so a CA
of another trust domain never vouches for it. Each certificate is within its validity, each signature
verifies, and the path ends at one of those CA certificates. The Python gateway validates the path with
the verifier of the `cryptography` package and its web PKI profile for the extensions, and a chain that
profile refuses is not valid.

**ID6.** The reading has the field `workload` when the policy has it. It is `none` when the request has
no certificate header. It is `invalid` when the header comes from a peer that is not the front proxy, is
sent more than once, does not decode or fails ID5. It is `other` when the SPIFFE ID is valid and no entry
matches it, and otherwise the class of the first entry that matches. No certificate reads `none` and a bad
one `invalid`, as a grant does, and the policy decides what each is worth. A request the gateway cannot
read at all reads `invalid` here as well. A policy without the field is read as before and no certificate
is looked at.

**ID7.** A changed `identity.bundle` is larger unless every certificate it holds is one the active bundle
holds for the same trust domain. A changed `identity.map` is larger unless its entries are the active
entries with some taken out and the rest in the same order, and no entry taken out matches an ID that an
entry kept after it also matches. So a release that only removes entries is not larger. Each ID then
keeps its class or reads `other`, and a certificate that chained to a removed CA reads `invalid`. A
policy that treats `other` or `invalid` more permissively than a class it names would gain from such a
release, so the owner writes the policy so that it does not. Going from no bundle or map to one is larger.

**ID8.** The two kinds are on the closed list of E8 in every implementation, so a PEP of another kind
refuses their envelopes with `dist:target-mismatch` and not `dist:bad-format`. Only the gateway, which is
Python, reads their bodies.

### 13.2 The grant format (draft)

This section states the grant in full, so a second implementation can issue and read one without reading
`prismpath/gateway/grants.py`. It adds no rule to GR1 to GR3. It writes them out and names the property
they give.

**The envelope.** A grant is an envelope of section 2 with these members fixed.

| member | value |
|---|---|
| `artifact` | `grant` |
| `targets` | `["gateway"]` |
| `stream` | the gateway's stream, never the trust stream |
| `seq` | `1` |
| `policy_sha256` | the SHA-256 of the policy image the grant was issued under |
| `not_before`, `expires` | integer seconds, `not_before < expires <= not_before + 2592000` (30 days) |
| `release` | the release id over the one entry `("grant", SHA-256 of the body)` |

It is sealed with the owner's authority key, the same key that signs the policy. A grant has no holder. It
names what it allows, not who may use it, and the party that carries it cannot sign a narrower grant from
it. Only the owner issues grants.

**The body.** A canon/2 object with exactly four members, as `kinds.read_grant` reads it.

| member | value |
|---|---|
| `encoding` | `canon/2` |
| `format` | `prismpath.dist-grant/1` |
| `path_classes` | route classes of the gateway's table, sorted, no repeats, at least one, never `other` or `unknown` |
| `method_classes` | a sorted subset of `delete`, `other`, `read`, `write` without repeats, at least one |

A class is a lower case letter followed by up to 31 lower case letters, digits or underscores.

**The header.** `X-PrismPath-Grant` carries the sealed envelope and the body, each base64url without padding
in its canonical spelling, joined by one dot, at most 4096 characters (GR1).

**GR4. The reading.** For one request with route class `p` and method class `m`, at gateway time `now`
(raised to the trust store's time floor), the gateway reads the `grant` field as follows.

1. No header is `none`. More than one header, or a value that is too long or not of the form, is `invalid`.
2. The envelope is verified with V2 to V7 and V9 under the gateway's trust store and its own kind and
   stream (GR2). A revocation list that cannot be read makes every grant `invalid` (GR3).
3. When the envelope verifies, the reading is `valid` when the body reads, `seq` is 1, the lifetime holds,
   `policy_sha256` is the policy the gateway runs, `not_before <= now`, `p` is in `path_classes` and `m` is
   in `method_classes`. Otherwise it is `invalid`.
4. When the envelope fails only because its time has ended, the reading is `expired` when the grant would
   have read `valid` one second before `expires`, and `invalid` otherwise.
5. Anything else is `invalid`.

The policy then decides the request on its reading, `grant` included. The grant reaches the decision through
this one field and changes no other.

**GR5. A grant only narrows.** Call a policy grant monotone when, for every reading, `grant` set to `invalid`
or `expired` is allowed only where `grant` set to `none` is allowed. The shipped gateway policy is grant
monotone, because it refuses `invalid` before any other rule and no allow rule reads `expired`. For a grant
monotone policy, a request allowed with a grant is allowed without one, or the grant reads `valid` for it,
which puts it inside the grant's classes, lifetime and policy, and the policy allows it with a valid grant.
So a grant opens at most the part of the policy's own grant rules that the grant covers, and a grant whose
classes and lifetime lie inside another's opens no more than that one. The owner writes the policy grant
monotone. A policy that allows more for a bad grant than for none gains nothing from GR5.

`formal/Core/Grant.lean` proves GR4's `valid` condition (`read_valid_iff`), that the decision depends on
the grant only through its state (`decision_through_state`), the narrowing (`grant_only_narrows`,
`grant_adds_only_its_scope`), attenuation (`attenuate_valid`, `attenuate_allowed`), and that a grant for
another policy, a revoked grant, a grant not yet in force, an expired one and one that does not cover the
request never read `valid`. The policy in those theorems is any function from a reading to a verdict, so
they hold for the core's evaluator. `prismpath/tests/test_grant_narrowing.py` checks that the shipped
gateway policy is grant monotone over every reading it can be given.

### 13.3 Agent identity and attached secrets

A gateway may read one more thing about the sender of a request, the agent whose own key signed it, and may attach a
secret the owner binds to that agent's roles, so the agent uses the secret without ever holding it. This is the first
step of the owner's design for hardware bound secrets. The key is a software key for now, and the design keeps room
for a key held in the Secure Enclave and an attestation of it.

**The key.** An agent's key is ECDSA P-256 with SHA-256, the curve the Secure Enclave of Apple silicon signs with. It
is one interface (`prismpath/gateway/agents.py`, `AgentKey`) that signs, gives its 65 byte uncompressed public point
and has a slot for an attestation. The only implementation is a software key in a PEM file of mode 0600. Its
attestation slot is empty, it is never read as hardware held, and its enrollment says `attestation` `none`. An
enrollment that claims any other attestation is `dist:bad-format`, since no attestation is checked yet. A key's id
is the SHA-256 hex of its point.

**The enrollment.** `identity.enrollment` is an artifact kind whose body is a canon/2 object with `agents`,
`encoding`, `format` `prismpath.dist-agent-enrollment/1` and `revoked`.

```json
{"agents":[{"attestation":"none","expires":1767225600,"key":"BH4...","name":"deployer"}],"encoding":"canon/2","format":"prismpath.dist-agent-enrollment/1","revoked":[]}
```

Each entry enrolls one key, the canonical standard base64 of a point on P-256, for the agent `name`, until the unix
time `expires`. A name is lower case letters, digits and `_`, starts with a letter, and is not `none`, `invalid`,
`other` or `unknown`. An agent may have more than one key. The entries are sorted by name and then key, at most
1,000, and no key is listed twice. `revoked` is the sorted ids of the keys the owner revoked, at most 10,000, and no
enrolled key is among them. Anything else is `dist:bad-format`.

**The binding.** `identity.binding` is an artifact kind whose body is a canon/2 object with `agents`, `encoding`,
`format` `prismpath.dist-agent-binding/1`, `roles` and `secrets`.

```json
{"agents":{"deployer":["deploy"]},"encoding":"canon/2","format":"prismpath.dist-agent-binding/1","roles":{"deploy":[{"route":"admin","secret":"admin_token"}]},"secrets":{"admin_token":"authorization"}}
```

`agents` gives each agent name its sorted roles, `roles` gives each role the sorted (route class, secret) rows it
binds, and `secrets` gives each secret name the lower case header it is attached in. A route class is one of the
route table's, never `other` or `unknown`. A header is never one the gateway reads or passes on for another purpose,
nor any `x-prismpath-` header. No agent is given two secrets in one header on one route class. Anything else is
`dist:bad-format`. Roles come from this signed binding alone. The gateway asks for an agent's roles through one
interface (`RoleSource`), so an outside identity provider could be a second source later. None is built.

**The release.** A `gateway` release carries `identity.enrollment` and `identity.binding` when its policy has the
field `agent`, and carries neither when it does not. Every agent the binding names is enrolled and every route class
it names is one the release's route table gives. A release that breaks this is `dist:incomplete` at commit (C2), as
ID3 holds the workload kinds. A gateway's policy has the seven fields of the HTTP reading, with or without
`workload`, and with or without `agent`. Only a home that follows a stream decides a policy that reads `agent`,
since the enrollment and the binding are the owner's signed artifacts. A home that holds its own policy refuses it.

**The widening rule.** A changed `identity.enrollment` is larger unless every key it enrolls is one the active
enrollment enrolls for the same agent with an `expires` no later, and every key the active one revokes it revokes too.
A changed `identity.binding` is larger unless every agent holds only roles it held, every role binds only rows it
bound, and every secret it keeps goes in the header it went in. So a release that revokes a key or takes a role away
commits without a widening statement, and one that enrolls a revoked key again, adds a key or gives a secret where
none was given needs one (W3). The sequence floor refuses an older release's envelopes sent again, so the binding is
never rolled back to an older one except by the owner's signed release.

**The request signature.** The agent signs each request it sends through the gateway. The header
`X-PrismPath-Agent-Signature` holds one value, modelled on HTTP message signatures (RFC 9421) and kept narrow.

```
keyid="<64 hex>";created=<unix seconds>;nonce="<16 to 64 of A-Z a-z 0-9 _ ->";alg="ecdsa-p256-sha256";sig=:<base64 of r||s>:
```

The signature is over the signature base of RFC 9421 section 2.5 with the components `@method`, `@request-target`
and `content-digest`, the last the SHA-256 of the body the gateway holds (RFC 9530), and the parameters in the order
above. It is the 64 byte r||s form of RFC 9421 section 3.3.4. There is no bearer token. The gateway never passes the
header to the service.

**The agent field.** The reading has the field `agent` when the policy has it. It is `none` when the request has no
signature header. It is `invalid` when the header is sent more than once or does not read, the key is not enrolled,
is revoked or is past its `expires`, `created` is more than 30 seconds from the gateway's clock or before the gateway
started, the signature does not verify, or the gateway already took the key's nonce inside the window. It is the
agent's name otherwise. The gateway remembers each nonce it takes until its signature's window is over, across
releases, and holds at most 65,536 at once. Past that a signature reads `invalid`. A signature made before the gateway
started reads `invalid`, since a nonce from before then may have been taken by the gateway that ran before it. A
request the gateway cannot read at all reads `invalid` here too.

**The store.** The secrets are in the gateway's own home, `secrets.json`, a regular file that is not a link, owned
by the user the gateway runs as, of mode 0600 or narrower, in a home only that user can write. Its body is
`{"format": "prismpath.gateway-secrets/1", "secrets": {NAME: VALUE}}`, each value one printable ASCII header value.
The gateway reads it when it starts and again on SIGHUP, never per request. A store that does not read holds
nothing.

**Attaching.** When the policy allows a request, the gateway takes the secrets the agent's roles bind on the request's
route class. When the binding gives some role a secret on that route class and the agent's roles give it none, or the
store cannot be read or does not hold the secret, the gateway refuses the request after its receipt, with cause 131,
and sends nothing to the service. Otherwise it attaches each secret in its header. Before anything is forwarded it
drops the client's copy of every header the binding names, whether the request was allowed or refused and whether or
not `--forward-header` names it. A request the policy refuses never reads the store. An answer that carries an
attached secret back is not passed to the client, which gets a 502, so the agent never holds the secret.

**Receipts.** Every receipt of a policy that reads `agent` keeps a broker record on its journal line beside the
reading, outside the sealed root as `grant` is. It names the agent, why its signature read so, the key's id and
attestation when the key is enrolled, the route class, each role, secret name and header bound there, whether the
secrets were attached, and when they were not on an allowed request, why (`not-bound`, `store-unreadable`,
`secret-absent`). A refused request says `policy`. The record never holds a secret's value. The Gemara export carries
each record as evidence and in the enforcement log's message, and an allowed request the gateway refused for its
secret is `Enforced`.

**Fail closed.** An enrollment or a binding that does not read means the release does not commit, and one that
stops reading on disk means the gateway decides nothing (131, no receipt). A store that does not read means no secret
is attached and every request on a route class that needs one is refused.

**Limits.** A software key is not hardware held. Anything that reads the agent's key file can sign as the agent until
the key is revoked, and hardware identity is the next step. A secret attached at the gateway protects only the
services reached through the gateway. That the gateway is the only route to its service is a deployment assumption
the operator arranges (SPEC.md, the gateway's route). A service that answers the secret in some form the gateway does
not recognize, encoded or split, hands it to the client. Sealed delivery, a secret encrypted to an agent that must
hold it, is not built. The identity kinds belong to the gateway, which is Python, and they are on the closed list of E8 there only. An
enforcement point that has no gateway, the Rust and C PEPs, refuses their envelopes with `dist:bad-format`.

## 14. First key provisioning

The first authority key cannot arrive over the transport, because nothing yet says whom to believe.

**P1.** A PEP with an empty trust store refuses every envelope with `dist:unknown-key`. No message installs
a first key.

**P2.** The procedure is five steps.

1. The owner makes the authority key away from every PEP and keeps the private half there.
2. Each PEP makes its own instance key. The private half never leaves it.
3. The owner installs the trust anchor on the PEP by a channel the owner already trusts. On a host that is
   a file copied by the operator, on a `mesh` node it is compiled into the firmware that is flashed, and
   on `cfs` it is the key file the ground provisioning writes. The anchor is a canon/2 document
   (`prismpath.dist-trust/2`, P4) with the trusted public keys, the threshold, the controller key (K6),
   `fresh` (H16), the PEP's target kind and its stream. Every entry of `keys` is an authority key. At
   this step the PEP checks the anchor's keys pairwise. No key is in two of `keys`, `controller`, the
   install keys and the operator keys, none is the PEP's instance key, and none is a key the PEP holds in
   another role or has retired in any role (K4). Any of these refuses the anchor and leaves the PEP as it
   was.
4. The PEP prints the fingerprint of the anchor and the operator compares it with the one the owner's
   tool printed. A host PEP does not start following a stream until the operator confirms.
5. The owner enrolls the PEP's instance public key, target kind and stream at the controller.

**P3.** Provisioning sets the trust sequence, the floor, the time floor and the epoch id (H15) to their
starting values and is the only step that clears `locked`. It is written to the audit log as its own event.
It never reopens the older forms of section 17. A stream on which the PEP refused them stays refused after
any provisioning, whether or not the PEP ever held an install statement (L2, IS9).

**P4.** An anchor of this version has format `prismpath.dist-trust/2`. It holds what a
`prismpath.dist-trust/1` anchor holds, `controller`, the first controller key (K6), and `fresh`, 0 or
the longest lifetime in seconds of a fresh statement (H16). Where the engineer installs bounds it also
holds the member `install`, which holds `keys`, `threshold` and
`operators` as the body of an `install.trust` does (IS11), `seq`, the install trust sequence they stand
at, and `domain`, the SHA-256 of the reading domain the PEP was built with (CL4). Those keys go to the
install record and never to the trust store (K3, K4). A PEP of this version reads both formats. A `/1`
anchor holds no controller key, no install part and `fresh` 0. Such a PEP takes no epoch id until a
`trust.controller` names a controller key (K7), and until its records show that statement applied the
controller enrolls it as one with no controller key (H6). Such a PEP holds no install keys, so it holds no ceiling
and takes no release (IS3) until it is provisioned with a `/2` anchor that carries an install part. A reader of `/1` alone refuses a `/2` anchor, so a PEP is never
given install keys it would not keep. In both formats `keys` holds authority keys only, and an entry
that names another role is `dist:bad-format` and refuses the anchor. An older PEP whose trust store holds
a key in a role it does not know keeps it and never counts it (K4), which is why the sealing tool never
writes one there. A `/1` anchor, or a `/2` anchor with no `install` member, that reaches a PEP holding an
install record replaces the trust store only. The install record, its keys, its sets and its sequences
stay as they are, and the anchor's keys are still checked pairwise against the held and the retired
install and operator keys (P2 step 3). An anchor with no install part is refused while the install record
is lost or the ceiling is lost, whether or not any set is held (CL4, SI5). A PEP refuses an anchor whose
`domain` is not the hash of the domain it was built with. The engineer may put install statements on the PEP in step 3 with the anchor,
and section 21 gives their rules. P3 resets nothing of an install statement. A provisioning never lowers
an install `seq` or the install trust sequence, starts them again only with a disjoint install key set
(IS6), and never reopens the older forms (IS9). A provisioning that brings install statements and no
anchor is the install provisioning of IS13.

**P5.** Provisioning first withdraws what the runtime runs. When the runtime does not withdraw,
provisioning is refused and nothing changes, so a PEP is never provisioned over a runtime that still runs
a release the new trust store cannot judge. When it withdraws, provisioning ends `reconciling`. The intent
record goes with the rest, the record the transition owed is not sent, and the PEP sends `provisioned`.

## 15. The heartbeat and the fleet view

### 15.1 The state record

**H1.** A state record is this byte string. Integers are little endian.

```
offset  size  field
0       4     magic "PPSR"
4       1     version, 1
5       1     event     0 beat, 1 staged, 2 refused, 3 committed, 4 aborted,
                        5 trust-applied, 6 lapsed, 7 rolled-back, 8 provisioned, 9 held,
                        10 fallback, 11 install-applied, 12 install-widened, 13 answered,
                        14 reconciling
                        15 floor-unable (AF13)
6       1     status    0 no-policy, 1 active, 2 locked, 3 reconciling (C6). Bit 7 set when a
                        release is staged.
                        Bit 6 set when this is a dev build (D3). Bit 5 set while the PEP is
                        on hold past expiry (X7). Bit 4 set while the installed fallback
                        policy decides (FB2)
                        Status 4 contained (C15)
7       1     cause     a registered cause code, 0 for none
8       16    PEP id, the first 16 bytes of SHA-256 of the instance public key
24      8     counter
32      8     the PEP's time, Unix seconds
40      8     epoch, the epoch id the PEP holds, 0 for none (H9)
48      16    first 16 bytes of SHA-256 of the stream name
64      16    first 16 bytes of the active policy hash, zeros for none
80      16    first 16 bytes of the active release id, zeros for none
96      8     active seq
104     8     floor
112     16    first 16 bytes of the staged release id, zeros for none
128     8     staged seq
136     8     trust sequence
144     2     m, the Facet body length, 0 to 1024
146     m     the Facet body
146+m   2     x, the extension length, 0 to 512
148+m   x     the extensions (H10)
148+m+x 64    Ed25519 signature by the instance key over the DSSE pre-authentication encoding
              (S1) of bytes 0 to 148+m+x with the payload type
              application/vnd.prismpath.dist-state
```

**H2.** The record is signed by the instance key and by no other. An authority key never signs one.

**H3.** `counter` rises by at least one with every record and is durable, so a record is never sent twice. A record
whose counter write does not take is not sent (SI9).

**H4.** A PEP sends a record after every transition (the events above) and a `beat` at least every 30
seconds on a host. A `mesh` node and the `cfs` app send theirs with their existing status line and
housekeeping packet.

**H5.** The Facet body is a grouped spiral stream of `PROTOCOL.md` section 2.6.1 at the band tier. Its
frames are the decisions the PEP made since its previous record, at most 64, the oldest dropped first. The
stream is built from the canonical flow text of the active policy, so its 42 byte preamble carries that
policy's hash and layout hash. Only decisions of the active release are frames. A request the action
floor answered, a decision of the fallback policy and one of an operator's answer are left out, since no
active policy made them, and the counts of H10 and the receipts show them (RC1). A PEP under its
fallback policy has no active policy and sends a body of length 0. A PEP that does not encode Facet sends a body of length 0. The `mesh` and
`cfs` targets send length 0 in this version. Section 2.6.1 is added to `PROTOCOL.md` by the grouped spiral
profile change (pull request 107), which lands before the heartbeat does.

### 15.2 How a mismatch is detected

A PEP on the wrong policy is found by comparing hashes, never by a decode that happens to fail.

**H6.** The controller checks a record in this order and files the first finding.

| Step | Check | Finding |
|---|---|---|
| 1 | The record reads, the PEP id is enrolled and the signature verifies under the enrolled instance key | `fleet:state-invalid` |
| 2 | `counter` is above the last one accepted from this PEP, and `epoch` is the controller's current epoch id or the one before | `fleet:state-replay` |
| 3 | The active policy hash prefix, release id prefix and `seq` are the ones the controller expects for this PEP | `fleet:policy-mismatch` |
| 4 | When the body is not empty, its preamble's policy hash and layout hash equal the ones the controller computes from the expected release. A body on a record with bit 4 set is a mismatch, since the fallback policy sends none (H5) | `fleet:policy-mismatch` |
| 5 | The body decodes under the expected policy | `wire:codebook-mismatch` |

A `provisioned` record whose PEP id is not yet enrolled is not filed at step 1. The controller keeps it,
at most four for each PEP id and 64 in all, the oldest dropped first, and checks them when the PEP is
enrolled (P2 step 5). Only a record that verifies under the enrolled instance key is used, so a forged
record cannot stand for the real one. A flood of forged ids can push the real record out. That loses the
event and nothing else, since the enrollment of the install id is the acknowledgement (H13) and the
PEP's next record carries its install id. So a first install set that arrives at provisioning is never
`fleet:state-invalid` before the enrollment that acknowledges it. The controller keeps the last counter
it accepted for a PEP id across a new enrollment of that id, so a record from before it is still a
replay at step 2.

Epoch 0 is not a replay at step 2 on a `provisioned` record, on the `trust-applied` record whose trust
sequence is that of a `trust.controller` the controller holds, or on any record of a PEP that holds no
controller key. The first two start the epoch id again (H15). The controller knows a PEP holds none from
its `/1` anchor (P4) until the PEP's records show a `trust.controller` applied (K7). On every other record
epoch 0 is a replay as before.

A record filed `fleet:state-replay` for its epoch alone, whose counter is above the last one accepted, is
still used. The controller files the finding and then reads the record's event and state as it reads any
record, marked in the fleet view as unverified for freshness. So a record sent once, such as `refused`
with `dist:install-lost`, is not lost. The records a host sends after a start and before it takes a
statement carry epoch 0 and are read this way. A record whose counter is not above the last one
accepted is dropped as before.

**H9.** A controller names the present on each stream with an epoch id, a number that rises at least once
per heartbeat interval. This is the epoch id of RFC 9334 section 10.3. It tells the controller that a
record was made after that epoch began, which the PEP's own clock cannot prove. A PEP puts the epoch id
it holds in every record. The controller counts the epoch id of each stream apart. It keeps each counter
durably, writes the next value before it signs it and never lowers one, so a controller that restarts
never signs a lower id. It sends each epoch id in a controller statement, which is 102 bytes, or 126
when it carries the freshness fields of H16. It is the one statement the controller key signs.

```
offset  size  field
0       4     magic "PPEP"
4       1     version, 1
5       8     key sequence (K6, K7)
13      16    first 16 bytes of SHA-256 of the stream name
29      8     epoch id, counted for that stream
37      1     fresh     0, or 1 when the next three fields follow (H16)
38      8     trust sequence, the end of the controller's trust chain
46      8     stream seq, the highest seq the controller holds on that stream
54      8     expires, Unix seconds
n       64    Ed25519 signature by the controller key over the DSSE pre-authentication
              encoding (S1) of the bytes before it with the payload type
              application/vnd.prismpath.dist-epoch
```

The statement rides in the `offers` answer as `epoch`, in base64url without padding, and in a frame of
type 6. The controller signs it with its instance key and with the key sequence of the latest
`trust.controller` in its chain, or 0 when the anchor named its key. A PEP reads only the statements of
its own stream, so a broadcast that carries statements for two streams starves neither. It takes an
epoch id only from a statement that reads, names its stream, whose signature verifies under the
controller key the PEP holds, whose key sequence is the one the PEP holds for that key, and whose epoch
id is above the one the PEP holds. Any other
statement changes nothing, and so does an epoch id that comes with no statement. The PEP sends no record
for either, so a forged frame on a broadcast medium cannot make every PEP answer. A PEP never lowers the
epoch id it holds. The id starts again at 0 at a start (H15), when a `trust.controller` gives a new key
sequence (K7) and at provisioning (P3), so an id that a stolen key raised to the top is undone by either. A controller statement changes nothing but that field and the freshness of
H16.

**H10.** The extensions are a run of entries, each a type byte, a two byte length and that many bytes.
The instance key's signature covers them. Type 1 is an Entity Attestation Token (RFC 9711) whose
`eat_nonce` is the SHA-256 of bytes 0 to 146+m of the record, so hardware evidence is bound to one state
record. Type 2 is reserved for the record of a member a PEP speaks for. Type 3 is the install record of a
PEP that holds an install statement or install keys, and it is 27 bytes.

```
0   16  install id, the first 16 bytes of the SHA-256 of 160 bytes. They are the set id (IS1) and
        the seq of the action floor, of the fallback policy and of the ceiling the PEP holds,
        then the install trust sequence and the install trust id (IS10). A set id and the
        install trust id are 32 raw bytes, a number is 8 bytes, and a set not held is zeros
16  2   the low 16 bits of the install trust sequence
18  1   subject. On a record with event staged, refused, answered, install-applied or install-widened it says what
                the event is about. 0 not an install kind, 1 action floor, 2 fallback policy, 3 ceiling,
        4 install trust statement, 5 operator answer
19  4   floor answers, every request the action floor allowed or escalated since provisioning
23  4   floor overrides, those of them the release or the fallback policy would not have allowed
27  4   floor unable, every request on which a matched action floor rule could not answer (AF12, AF13)
```

Integers are little endian. The two counts are cumulative and stop at 2^32 - 1. The PEP saves them with
its counter (H3), so no count goes down and a lost record loses nothing. Such a PEP sends type 3 in every
record, which makes its record 242 bytes on `mesh` and `cfs` and its frame 246 of the 250 bytes ESP-NOW
carries. So a `mesh` PEP with an install record sends no Facet body, and this version gives it none (H5).
Its record has no room for a type 1 or a type 2 entry either, so it sends neither.
Type 4 is the reconciling entry of H14. A PEP in this version sends no other type.
A controller skips a type it does not know and never treats an extension as a signature on the record.
A type 1 entry that does not read, or whose `eat_nonce` is not that hash, makes the record
`fleet:state-invalid` at step 1 of H6.

With the 4 byte `floor unable` count of AF13 at offset 27, cumulative to `2^32 - 1` and saved with the
other two counts, type 3 is 31 bytes, which makes a `mesh` or `cfs` record 246 bytes and its frame 250 of
the 250 bytes ESP-NOW carries.

**H7.** A PEP with no accepted record for three intervals is filed as `fleet:silent`.

**H8.** A PEP whose record has bit 5 set is filed as `dist:held` for as long as its records carry the bit.
A record with bit 5 from a target that has no HOLD setting is filed as `fleet:state-invalid`.

**H11.** A PEP whose record has bit 4 set is filed as `dist:fallback` for as long as its records carry
the bit. Such a record has zeros for the active policy hash, release id and `seq`, but under status 3
(FB2), and step 3 of H6
expects those zeros of it and files no `fleet:policy-mismatch` for them. A record with bit 4 from a PEP
enrolled with no fallback policy, or with bits 4 and 5 together, is filed as `fleet:state-invalid`.

**H12.** The controller keeps the install id it expects of each PEP, the enrolled one and then the one
its latest offered install statements give (IS8). A record whose type 3 extension carries another install
id, or that has no type 3 where one is expected, is filed as `fleet:policy-mismatch` at step 3 of H6. The
controller reads the install trust sequence from the record to offer the install trust statements the
PEP lacks, and the subject byte to file a refusal against the install statement or the release it was
about. The fleet view shows both counts, and a count is never a finding.

**H13.** A widening is acknowledged before a controller spreads it. A controller that is handed an
install set whose `widens` is `true`, or an `install.trust` that adds a key of either role or lowers
the threshold, files `dist:install-widened` against it, offers it to nobody, and does not expect its
install id of any PEP, until an acknowledger acknowledges it at the controller. An acknowledger is a
person the controller lets do this by its own login. It holds no key of this spec and signs nothing,
and it is not the signed operator of OP1. Its power is detection only, and it is bounded and unsigned.
An acknowledgement lets the controller offer a set and expect its install id, and that is all. No PEP
reads it, and a PEP takes only what its install signatures carry. The acknowledgement names the
envelope ids of the statements, never a release id, and goes to the controller's audit log (F5). A statement with no
envelope id on file cannot be acknowledged. A ceiling that would lapse the release it expects of a PEP narrows and is no
widening (IS12), so it is offered at once, and the fleet view names the PEPs whose release it lapses. One the
engineer sealed with `--staged` goes to its canary group first (CL7). A set that does not widen, and a set of another install kind, never waits behind an unacknowledged one.
A release carried by a change statement is no widening and waits for nothing (W9, W11), and on `host` and `mesh`
neither does an install set carried by an install change statement that W8 bears out (IS15). A set whose
`widens` is `true` waits for its acknowledgement whatever W8 finds, because its signer says it widens, and the
fleet view shows a set W8 finds not larger as a change, not larger, with the note that an install change
statement would carry it. The controller and the sealing tool compare every install
set with the one it follows and refuse one whose `widens` is `false` and which they compute as larger
(W7). On `host` and `mesh` a table that is not byte for byte the one before is larger, unless an install change
statement carries it and W8 bears that out (IS15). A `cfs.table` is compared
by the core image inside it, as section 9.4 orders it, and any other change of the table is larger. The
cFS app itself cannot make that comparison, which is why section 3 says it cannot decide and why the duty
is here. A record with event `install-widened` is filed as `dist:install-widened` against
its PEP. The finding stays open until the set it reports is an acknowledged one, and for a set the
controller never held that means the acknowledger hands the controller the statements and acknowledges
them. For a first set that arrives at provisioning, the `provisioned` record carries cause
`dist:install-widened`, and the enrollment of the install id at P2 step 5 is the acknowledgement. This
rule detects and does not prevent. A PEP applies a well signed widening set from any sender, a hostile
controller, a relay or a broadcast included, and what H13 gives is that it cannot spread or stay unseen.

**H14.** Every record of a reconciling PEP has status 3 and one extension of type 4, which is these 58
bytes.

```
offset  size  field
0       1     owed      the event of H1 the transition owes. 3 committed, 6 lapsed,
                        7 rolled-back, 10 fallback, 11 install-applied, 12 install-widened,
                        0 for none
1       1     cause     the registered cause of the lapse owed, or the one the running
                        release fell for (C10), 0 for none
2       16    first 16 bytes of the running policy hash, zeros for none
18      16    first 16 bytes of the running release id, zeros for none
34      8     running seq
42      16    first 16 bytes of the set id of the action floor the runtime holds, zeros
              for none. It differs from the held one only when the failed step installed a
              new floor and the withdrawal failed too (C10)
```

The active fields name the held release and are zeros when none is held. The staged fields and bit 7 mean
what they mean in every state, so a stage ack for a new release reads as ever. The Facet body has length
0, since no active release decided anything (H5). A locked PEP whose runtime has not withdrawn sends status
2 with the same entry (C13). Status 3 without exactly one type 4 entry, a type 4 entry under status 0 or
1, and an entry that does not read each make the record `fleet:state-invalid` at step 1 of H6.

The controller runs steps 2 and 3 of H6 on such a record as on any other, with the active fields. Then it
does four things.

1. It never counts the record as `committed` in F3, whatever the active fields say. The rollout waits for
   a record with status 1, and its window still ends in `partial`. A stage ack and an abort count as in
   any state.
2. It files `dist:reconciling` at once when the entry names a running release, since that means the
   withdrawal failed, when the floor the runtime holds is not the held one, or when the status is 2. A
   running release of none is never a reason to file. It files it in any case once the PEP's records
   have carried the entry for three intervals. The finding stays open until a record without the entry.
3. It shows the running policy hash, release id and `seq` in the fleet view beside the reported ones for
   as long as the entry is sent.
4. It takes a commit, a rollback, a lapse, a fallback and an install set from the fields of any record
   and not from its event. So a
   record that reports one the controller already took from this PEP changes nothing, and one whose
   record never came is taken from the next beat. That is how it tolerates C12.

**H15.** Every PEP keeps its epoch id in memory and in no store, so there is one rule for every kind and
no write for every heartbeat to wear a small PEP's store. The id is 0 at every start, at provisioning
(P3) and when a `trust.controller` gives a new key sequence (K7), and the `provisioned` record carries 0.
The epoch id guards nothing on the PEP, so a start costs only records the controller files as
`fleet:state-replay` until the PEP takes a current statement, which comes with the next `offers` answer
or epoch frame.

**H16.** Freshness bounds how long the transport can keep a PEP from its controller unseen. It is a
setting of the deployment, off by default. It is `fresh` in the anchor (P4), the longest lifetime in
seconds of a fresh statement, and no message changes it. A fresh statement is a controller statement
that reads, names this PEP's stream, verifies under its controller key at the key sequence it holds and
has `fresh` 1, whose trust sequence is not below the PEP's, whose stream seq is not below its floor,
whose `expires` is later than the kept one's, and whose `expires` is ahead of the PEP's time by at most
`fresh` plus `SKEW` seconds. It need not raise the epoch id, so an epoch id raised to the top keeps no
good statement from giving freshness. A statement that fails one of these gives no freshness. A PEP with freshness on keeps the
latest fresh statement durably, written before it counts, and writes a newer one only when the kept one
has used half its lifetime, so the writes are few. When the PEP's time passes the kept one's `expires`
plus `SKEW` the PEP lapses as at expiry (X1) with `dist:expired`, and HOLD applies to that lapse as to
expiry (X6 to X9).

A PEP with no clock that was off is behind true time by as long as it was off (T2), so every statement
would look too far ahead. Such a PEP, with freshness on, takes from the first statement after each start
that passes every other check its `expires` less `fresh` as a raise of its time floor (T1), and the
ahead test then holds. It does this once per start and from no other statement, and it is the one way
the controller is a time source (section 7). A PEP with a clock never takes time from a statement. Apart
from that, a fresh statement never raises the time floor, never lowers anything and authorizes nothing. Its trust sequence and stream
seq only tell the PEP what exists, and the controller offers what the PEP lacks as F6 says. It does not
bound a controller in the wrong hands, which holds the key that signs it (K6). A PEP with freshness off
reads the fields and does nothing with them.

### 15.3 The controller

**F1.** A controller holds no authority private key. It stores sealed envelopes and bodies and cannot make
one. It runs the same verifier a PEP runs (V2 to V11, with the target taken from the envelope) before it
offers anything, and refuses to store what does not verify. It always reads `meta` in full (E1, E11),
also for an envelope whose targets all skip it (E9).

**F2.** A controller keeps, per PEP, the enrolled instance key, the target kind, the stream, the group,
the expected policy hash and `seq`, the last accepted record and the open findings.

**F3.** Per group and release the controller runs this machine.

| State | Leaves when | To |
|---|---|---|
| `offered` | the first `stage-ack` arrives | `staging` |
| `staging` | the group's rule is met | `committing` |
| `staging` | a member refuses, or the stage window (default 120 seconds, 500 milliseconds on the mesh) ends, under rule `all` | `aborted` |
| `committing` | every member that staged reports `committed` | `committed` |
| `committing` | the commit window (default 120 seconds, and on the mesh the commit's delay plus 2 seconds) ends first | `partial` |

A group's rule is `each` or `all`. Under `each` the controller sends `commit` to a member as soon as that
member staged, and a single PEP is a group of one. Under `all` it sends `commit` only when every member
staged and `abort` otherwise, which is the mesh's two phase commit.

**F4.** `partial` and every finding of H6 and H7 stay open until a later record clears them. The fleet
view shows, per PEP, the expected and the reported policy hash and `seq`, so a mixed fleet in mid swap is
bounded by the windows of F3 and visible while it lasts. Each rollout is
shown in the view and in the state the controller keeps as the controller computes it, whatever its `widens`
says, so a widening the owner pushed stands out. It is a widening when nothing came before it, when a comparator
with an order finds it larger, when a gateway's routes changed, or when W8 finds its table larger or cannot
decide. It is a change, not larger, when it differs from the release it replaces and allows nothing more, as a
table carried by a change statement does, and neither for a renewal. The rollout keeps the answer of W8 and its
witness.

**F5.** The controller writes every offer, ack, commit, abort, finding and trust statement to its own
audit log, signed with the controller's instance key.

**F6.** A controller offers a PEP the trust statements it lacks, in order, and offers it no release until
the PEP reports the trust sequence of the chain's end. Install statements are not held back by this
(IS7). A state record does not say which release it
refused, so this order is what tells a refused trust statement from a refused release. A refusal that
comes while the PEP is behind on the chain, and whose subject byte names no install kind (H10), is filed
against the trust statement and never against a
rollout. One controller serves one trust chain.

## 16. Dev builds and escape hatches

**D1.** An escape hatch is any switch that skips a check of this spec or of `spec-secure-hotswap.md`.
The hatches are `PPT_NET_ALLOW_UNVERIFIED=1` in the XDP loader, `--allow-unsigned` on a swap, an attach or
an edge verify, and a verify of evidence or of in-toto envelopes without the authority key and the instance key pinned, and the install key where the run holds
an install case (RC4). In a production
build a hatch is refused with `dist:hatch-refused` and the check runs.

**D2.** Whether a build is a dev build is a fact of where the code runs from and never of its environment
or its configuration, and no build of any tracked tree is a dev build. In Python a dev build is a source
checkout that holds the marker file `.prismpath-dev-build` beside its `pyproject.toml`, one directory
above the `prismpath` package. The marker is outside the package, so no wheel and no sdist can carry it.
It is not tracked, it is in `.gitignore`, and only the command `python tools/dev_build.py on` writes it.
An installed package has no `pyproject.toml` beside it and is never a dev build. In C it is the compile
time macro `PPT_DEV_BUILD`, set only by the `dev` make target. In Rust it is the cargo feature
`dev-hatches`, which is off by default. The `mesh` and `cfs` targets have no hatch in any build.

**D3.** A dev build says so. Every audit event a hatch produces carries `dev_build` true, and a state
record sets bit 6 of `status`. A controller files a production PEP that reports the bit.

**D4.** The release check fails when the marker is tracked, when `.gitignore` does not list it, or when
a wheel built straight from the checkout, the sdist or the export tree holds it. It builds the wheel with
the marker present in the checkout to show that.

## 17. The older signed forms

Today each substrate has its own signed form. They are `ppt-pack/1` (packs), the `prismpath.core-image/1`
attestation (agent and gateway homes, and `ImageSig` in the cFS table), `prismpath.net_dests_pack/1`
(destination tables), `prismpath.grant/1` (grants), `prismpath.zones.attestation/1` (the agent home's zone
file), `prismpath.cfs-table/1` (`TableSig`) and the mesh's `PPTM1` message. Each has its own revocation or none.

**L1.** Every writer emits only distribution envelopes. The bodies are the same
bytes as before, so an image, a table or a core image keeps its hash.

**L2.** A PEP that has committed any distribution envelope on a stream refuses the older forms for that
stream from then on with `dist:legacy-refused`. This holds whatever the package version is, so the older
forms are never a way around a floor, an expiry or a revocation. The PEP keeps this as a mark in its
anchor part, apart from the trust store, so no provisioning clears it (P3), whether or not the PEP ever
held an install statement.

**L3.** A reader accepts the older forms on a PEP that L2 does not cover, and
writes a `legacy_form` audit event each time. In a later release the older forms are refused everywhere with
`dist:legacy-refused`.

**L4.** The flow manifest (`prismpath-flow-manifest/1`), the qualification envelope, the crypto registry
and root statements are not distributed artifacts in this version and keep their forms.

## 18. Refusal causes

The registry is of refusals and of deviations. Three rows below are deviations and refuse nothing.
`dist:held`, `dist:fallback` and `dist:floor-allowed` mark a decision or a record that was not made by a
release in force.

These rows are appended to `prismpath/kernel/causes.py` after 134, the highest code on main when this was
written. If another change lands first the numbers move up together and the names do not change. Section
21 appended 161 to 168 after 160, `policy:out-of-domain`, which section 9.4 registers and CL4 uses. The
owner's decision of 2026-12-04 appended 173 after 172, which section 9.5 registers (IS3).

| Code | Name | Class | Meaning |
|---|---|---|---|
| 135 | `dist:bad-format` | authority | A sealed envelope, an envelope or a trust body that does not read as its format |
| 136 | `dist:unknown-key` | authority | No counting signature by a key the trust store holds (S5) |
| 137 | `dist:target-mismatch` | authority | The envelope is not for this PEP's kind, artifact set or stream |
| 138 | `dist:body-mismatch` | authority | A body or a fetched blob whose size or SHA-256 is not the one named |
| 139 | `dist:seq-replay` | authority | A `seq` below the floor, or at it with another envelope |
| 140 | `dist:not-yet-valid` | authority | The PEP's time is more than the skew before `not_before` |
| 141 | `dist:expired` | authority | The PEP's time is at or past `expires` |
| 142 | `dist:revoked` | authority | The envelope id or the policy hash is on the revocation list, or the active release's seq is below a raised floor |
| 143 | `dist:widening-unsigned` | authority | A release that is larger, or cannot be shown not to be, without a covering widening statement |
| 144 | `dist:trust-replay` | authority | A revocation or rotation whose `seq` is not the trust sequence plus one, or a revocation list that would restore trust by dropping a key, or by dropping an entry no floor has passed (R6, R8). Also an `install.trust` that is not the install trust sequence plus one, and a provisioning whose install trust sequence is below the PEP's (IS6, IS11) |
| 145 | `dist:rotation-invalid` | authority | A rotation without the new key's signature, or that names a key it may not. Also an `install.trust` that adds a key without its signature or adds a key of another role (IS11) |
| 146 | `dist:legacy-refused` | authority | An older signed form where a distribution envelope is required |
| 147 | `dist:hatch-refused` | authority | An escape hatch asked for in a production build |
| 148 | `dist:too-large` | envelope | An envelope, a body or a list beyond the PEP's bound |
| 149 | `dist:derived-mismatch` | envelope | A derived artifact that is not what the PEP compiles from the policy |
| 150 | `dist:frame-invalid` | wire | A frame or chunk outside its transfer, or a part that does not assemble |
| 151 | `dist:not-staged` | state | A commit that names no staged release |
| 152 | `dist:incomplete` | state | A release that lacks an artifact its target needs, or whose envelopes disagree |
| 153 | `dist:policy-lapsed` | state | A decision asked of a PEP with no active release |
| 154 | `dist:floor-lost` | state | The floor cannot be read, so the PEP is locked |
| 155 | `fleet:state-invalid` | wire | A state record that does not read, is from no enrolled PEP or is not signed by its instance key |
| 156 | `fleet:state-replay` | wire | A state record whose counter is not above the last accepted, or whose epoch is neither the controller's current one nor the one before |
| 157 | `fleet:policy-mismatch` | wire | A PEP reports a policy hash, `seq` or Facet preamble other than the expected one |
| 158 | `fleet:silent` | wire | No accepted state record from a PEP for three intervals |
| 159 | `dist:held` | state | A PEP deciding under an expired release because its deployment chose HOLD, or an action refused because of that hold |
| 160 | `policy:out-of-domain` | envelope | A policy whose rule names a value outside its field's reading domain (9.4) |
| 161 | `dist:fallback` | state | A PEP deciding under its installed fallback policy because no release is active |
| 162 | `dist:floor-allowed` | state | A request the installed action floor allowed, whatever the policy says |
| 163 | `dist:install-lost` | state | An install set or an install record that no longer reads at start, so the PEP runs without it |
| 164 | `dist:install-widened` | state | An install set applied or handed over that allows more than the one before it, is the first of its kind, or says it widens. Never a set that only narrows (IS12) |
| 165 | `dist:above-ceiling` | envelope | A release or an install set that allows what the installed ceiling does not, or a ceiling the held sets are above |
| 166 | `dist:floor-rate` | routing | A request the action floor would have allowed, escalated because the signed rate of floor allows is spent, or an operator's answer past its signed rate (OP3) |
| 167 | `dist:floor-broad` | envelope | An action floor with a default or catch all, a rule that names no one action or lacks a required test, a test of a field that is not independent, or more rules or entries than its bound |
| 168 | `dist:answer-unbound` | authority | An operator's answer that names no open escalation of this PEP, or one already answered |
| 169 | `dist:reconciling` | state | A decision the action floor and the fallback policy leave, a commit or a rollback asked of a PEP whose runtime may not run what it holds (C6), and the controller's finding for it |
| 170 | `dist:save-failed` | state | A step refused because a write the PEP makes before it acts did not take. That is a floor override or an operator's answer `allow` whose count or answered mark did not save (AF8, OP3, OP4), and in C also the apply of an install set, a staged install statement or install change statement, an `install.trust`, a revocation, a rotation, a controller statement, a time floor, a commit, a rollback and an abort (SF2). It is also the cause of every refusal and decision of a C PEP locked by such a write, until a restart (SF3) |
| 171 | `dist:floor-unable` | state | A matched action floor rule that could not answer because an independent field was absent or stale, its rate was spent with no escalation, its save failed, `zone_reach` was `unknown`, the runtime did not hold the action floor, or its escalation closed unanswered (AF12), and the controller's finding for it (AF13) |
| 172 | `dist:reconcile-timeout` | state | A reconciling PEP passed its reconcile deadline, lapsed its held release and ran its kind's reset into `contained` (C14, C15), and the controller's finding while status 4 lasts (C17) |
| 173 | `dist:bounds-missing` | state | A release refused at staging, at commit or at a rollback because the PEP does not hold both an action floor and a ceiling, or only a ceiling where its layout labels no command field, a fallback policy refused because the PEP holds no ceiling, and the cause its beat carries until it has held both (IS3, SI7) |
| 178 | `dist:below-threshold` | authority | A sealed envelope with at least one counting authority signature and fewer than the threshold the trust store names (S4, S5, O2) |

Reused as they are. `sig:invalid` (2), `sig:revoked-key` (3), `wire:codebook-mismatch` (51),
`document:not-canonical` (103), and the causes of the artifact checks of section 3.

## 19. Implementations and parity

Python holds every part. Rust (`prismpath-hotswap-rs`) holds the sealed envelope, the verifier, the trust
store with revocation and rotation, the PEP machine for the `host` target with the reconciling state, the
state record, the controller key and statement, and section 21 for `host`. C holds the sealed envelope, the
strict scanner, the verifier, the trust store and the PEP machine for the `mesh` and `cfs` targets, with
section 21 on both, compiled natively for tests and unchanged for the targets. The controller, the HTTP
binding, the `agent`, `gateway` and `xdp` targets and the exports are Python only, and so are the ceiling's
lapse preview, retirement warning and staged rollout (CL5 to CL7), which live at the sealing tool and the
controller. The reconciling state (section 9.5) is Python's and Rust's, since the C core's switch cannot
fail (C6). Every PEP reads the controller statement, its freshness and the `trust.controller` kind (H9,
H16, K7).

### 19.1 Status

Each row is one part of this spec and where it stands in each implementation. `#N` is the pull request that
built it. `none` means no implementation was planned, and a dash means the part does not apply. The `xdp` column is the Python enforcement point of the
`xdp` kind in `prismpath-ebpf/`, which has its own loader. Every case of section 20 has its tests in each
implementation its row names, and `prismpath/tests/test_distribution_trace.py` holds them to that with no list
of open cases. Every pull request this table once listed as in review is merged.

| Part | P | R | C | xdp | Still open |
|---|---|---|---|---|---|
| 4 to 7, the envelope, trust store, sequence floor and clocks | #109 | #112 | #117, #120 | #130 | none |
| 8.1 and 8.2, messages and the HTTP binding | #123 | the offered epoch only | - | - | none. The Rust crate has no binding (DIVERGENCES.md) |
| 8.3, the frame binding | #115 | - | #117, #143 | - | none. Case 122 in C is tested (#153), and on the constrained profile of B12 (PR 17b) on the host. The Uno and the C6 relay wait for the board pass of the week of 2026-11-30 |
| 9.1 to 9.4, the PEP machine and the widening rule | #113, #124 | #131, #124 | #117, #124 | #130 | none |
| 9.5, reconciling | #134 | #131 | - (C6) | #154 | none. Case 273 is tested on `xdp` |
| 10 and 11, revocation and rotation | #114, #121 | #114, #121 | #114, #121 | #130 | none |
| 12, expiry and the HOLD choice | #113 | #131 | #117, #143 | #130 | none. Case 269 in C is tested (#153) |
| 13, grants | #127 | - | - | - | none |
| 13.1, workload identity (ID1 to ID8) | #135 | #151 | #153 | - | none. Case 281 is tested in all three (#151, #153) |
| 14, first key provisioning | #113 | #131 | #117 | #130 | none |
| 15, state record and fleet view | #125 | #131 | #117 | #130 | none |
| 15.3, the controller | #123, #139 | - | - | - | the controller is Python's alone |
| 15 exports, OpenTelemetry, OCSF, in-toto | #145 | - | - | - | none |
| 16, escape hatches | #122 | #122 | #117 | #122 | none. Case 97 in C is tested (#153) |
| 17, the older signed forms | #132 | - | - | - | none |
| 21.1, install statements and install trust | #136, #139 | #141 | #133 | #154 | none. Case 164 is tested on `xdp` (#154) |
| 21.1, install change statement (IS14, IS15) | #144 | #144 | #144 | - | none |
| 21.2, action floor | #138 | #141 | #133, #146 | #154 | none. On the owner's ruling of 2026-11-25 case 272 is an `xdp` case, since a `host` floor has no runtime step (C6), and it is tested there. The `xdp` parts of cases 187, 193, 194 and 223 are built (#154) |
| 21.3, fallback policy | #136 | #141 | #133, #146 | #154 | none. Case 202 in C is tested (#153) |
| 21.4, ceiling | #136, #147 | #141, #147 | #133, #147 | #154 | none. Case 206 is built on the owner's ruling of 2026-11-25. The ceiling states the grammar a set may use, and it never narrows a category's values (CL4) |
| 21.4, lapse preview, warning and staged rollout (CL5 to CL7) | #144 | - | - | - | none |
| 21.5, operator role and answers | #138 | refuses (OP1) | #140, #146 on `cfs` | #154 | none. The `xdp` part of case 225 is built (#154) and cases 230 and 235 in C are tested (#153) |
| 21.6, receipts | #138 | #141 | #133, #146 | #154 | none beyond the cases above |
| Case 104, one corpus replayed in three implementations | #156 | #156 | #156 | - | none |
| Case 105, one policy on a host, an agent and a cFS table | #155 | - | #155 | - | none |
| Cases 137 and 138, a release id that names an artifact not staged | built | #151 | built | - | none |
| C durable state, an unsaved floor override and a failed save | - | - | #152 | - | none. It has no case number |
| 21.8, state integrity (SI1 to SI11) | built | built (SI1 to SI11) | built (SI1 to SI9) | - | none. SI11 is the agent home's, built in Python and in Rust (`agent/floor.rs`, `floor_log.rs`) |

Built with the `xdp` section (#154): the edge loads its action floor in every table it loads, as a floor
node reached first, and counts the floor's passes as floor answers with no `would` and no override (AF7).
The divergence fixes of cases 306 to 308 are #149, cases 191 and 266 in Python are #148, and the install
command fix is #150. The C columns above for the cFS app, the mesh firmware and the cFS ground tools follow #137, #143 and #146.

No case is open. The last two waited on owner rulings of 2026-11-25. Case 206 is built as CL4 now reads,
and case 272 is restated for `xdp`, where a new floor loads into the runtime.

The part of this section that said section 21 was built in no implementation was written before pull
requests 136 to 147, and it is gone. The cFS app admits a policy table by its envelope (#137), decides under
its floor and fallback policy and enacts them with the evidence of RC4 (#146), and takes an operator's
answer (#140, #146). The mesh firmware runs the C core (#143). The `agent` home asks its floor first and
reads `zone_name` (#139).

**I1.** One corpus, `prismpath/portable/conformance/distribution.json`, holds the cases of section 20 as
bytes in and results out. It is generated by the Python reference with fixed test keys and replayed by
Python, Rust and C. Each case names the implementations that must pass it and the target kind of the PEP
it runs on. A case marked `C` runs on `mesh` or `cfs`, the only kinds the C core has.

## 20. Conformance cases

Each case names the rules it tests. `P` is Python, `R` Rust, `C` the C core. A case passes when the PEP
reports exactly the cause given, or none, and its state after is the one given. Numbers 144 to 160 are
not used. Cases 289
to 293 run at the sealing tool and the controller, which are Python only (section 19), and 294 and 295
are the change statement on every PEP that takes it. Cases 322 to 325 hold the domain a PEP decides in at every
start, at V11, at the sealing tool and at the controller. Case 344 is the owner's decision of 2026-12-04, that
a PEP takes no release until it holds an action floor and a ceiling and that neither is withdrawn (IS3, IS6, IS10). Case 345 is
the bound pair the owner decided the same day (IS16).

| # | Case | Expect | Rules | Runs on |
|---|---|---|---|---|
| 1 | A well formed envelope round trips through seal and read with the same envelope id | accepted | E1, E2, E3, S1, S2 | P R C |
| 2 | An envelope with a member missing | `dist:bad-format` | E1, V4 | P R C |
| 3 | An envelope with an extra member | `dist:bad-format` | E1, V4 | P R C |
| 4 | An envelope with members out of canonical order, signed as written | `document:not-canonical` | E2, V4 | P R C |
| 5 | An envelope with an unknown artifact kind, and one with an unknown target kind | `dist:bad-format` | E8 | P R C |
| 6 | `expires` not above `not_before` on a policy kind | `dist:bad-format` | E5 | P R C |
| 7 | An envelope of 2,049 bytes, and a body over the PEP's bound | `dist:bad-format`, `dist:too-large` | E6, V2 | P R C |
| 8 | A sealed container with a wrong magic, a wrong version, a short tail, unsorted entries, a repeated key id, zero entries and five entries | `dist:bad-format` each | S2, V2 | P R C |
| 9 | A signature made over the envelope bytes alone, and one made with another payload type | `sig:invalid` each | S1, S5 | P R C |
| 10 | Signed only by a key the store does not hold | `dist:unknown-key` | S3, S5, V3 | P R C |
| 11 | One good entry by a trusted key and one entry by an unknown key | accepted | S3, S4 | P R C |
| 12 | One good entry by a trusted key and one failing entry by another trusted key | accepted, the failing entry is skipped | S3, S4 | P R C |
| 13 | Signed only by a revoked key, and only by a retired key | `sig:revoked-key` each | S5 | P R C |
| 14 | A tampered envelope byte under a signature that was good, read by the strict scanner | `sig:invalid`, and the scanner is never reached | E9, V1, V3 | C |
| 15 | An envelope whose body travels unchanged, and the body's hash is the certified image hash | accepted | E4 | P |
| 16 | A PEP whose trust store file is unreadable | `dist:unknown-key`, and it allows nothing | K1, X3 | P R |
| 17 | A PEP started with an instance key that is a trusted authority key | refused at start | K2 | P R |
| 18 | A host PEP started with an authority private key in its home | refused at start | K2 | P |
| 19 | `commit`, `abort`, `offer` and a state record each fail to change the trust store | unchanged | K3 | P |
| 20 | `seq` below the floor | `dist:seq-replay` | Q1, Q2, V8 | P R C |
| 21 | `seq` at the floor with the committed envelope id | accepted, nothing changes | Q3 | P R C |
| 22 | `seq` at the floor with another envelope id | `dist:seq-replay` | Q3 | P R C |
| 23 | After a rollback and after an abort the floor is what it was | unchanged | Q4, RB1, A1 | P R |
| 24 | A floor that cannot be read | locked, `dist:floor-lost`, nothing admitted | Q5, X3 | P R C |
| 25 | The cFS app with the store lost, under LOCK and under MINIMUM | LOCK admits nothing, MINIMUM admits from the minimum up | Q5 | C |
| 26 | The clock is set back past an expiry after an envelope with a later `not_before` was verified | `dist:expired` | T1, V13 | P R C |
| 27 | A PEP with no clock restarts and still refuses an envelope that expired before its saved time | `dist:expired` | T2 | C |
| 28 | `not_before` 301 seconds ahead, and 299 seconds ahead | `dist:not-yet-valid`, accepted | T3, V6 | P R C |
| 29 | The PEP's time equals `expires`, and is one second before | `dist:expired`, accepted | T4, V6 | P R C |
| 30 | A forged `commit` for a staged release, and a forged `abort` | the release goes active, the release is dropped, and nothing unsigned ever runs | B1 | P |
| 31 | A `trust.revocation` staged without a commit | applied, event `trust-applied` | B2, R3 | P R C |
| 32 | A host PEP stages and commits with the controller never opening a connection | committed | B3 | P |
| 33 | A blob whose bytes do not hash to the name asked for, and a sealed envelope whose id is another | `dist:body-mismatch` | B4, V9 | P |
| 34 | An offer that names an envelope the controller does not hold | a failed fetch, nothing changes | B5 | P |
| 35 | Chunks out of order and repeated | staged | B6 | P C |
| 36 | A chunk past the offered length, a chunk with no offer, and an assembled part with a wrong hash | `dist:frame-invalid` | B6 | P C |
| 37 | A transfer left incomplete for 5 seconds, then sent again whole | dropped silently, then staged | B7 | P C |
| 38 | A commit with a delay of 120 milliseconds | active at the PEP's time plus the delay, not before | B8 | C |
| 39 | An envelope that fails two checks reports only the earlier one | the earlier cause | V1 | P R C |
| 40 | An envelope for another target kind, for an artifact the kind does not use, and for another stream | `dist:target-mismatch` each | V5 | P R C |
| 41 | An envelope whose id is revoked, and one whose policy hash is revoked | `dist:revoked` each | V7, R2 | P R C |
| 42 | A body one byte short, and a body with one byte changed | `dist:body-mismatch` each | V9 | P R C |
| 43 | A second envelope at the staged `seq` with another policy hash | `dist:incomplete` | E7, V10 | P R |
| 44 | A `policy.ppt` whose `meta` counts differ from the image, one over a qualification cap, and one with a wrong WCET | `manifest:count-mismatch`, `image:caps-exceeded`, `manifest:wcet-mismatch` | V11 | P R |
| 45 | A `net.edge` that is not the table compiled from the staged policy and destinations, and a `sandbox.profile` that is not the compiled profile | `dist:derived-mismatch` each | V11 | P |
| 46 | A good envelope is staged, acked and in the audit log, and a refused one is acked and in the audit log | staged, refused | G1 | P R C |
| 47 | A higher `seq` replaces a staged release, and a lower one is refused | staged, `dist:seq-replay` | G2 | P R C |
| 48 | A commit that names nothing staged | `dist:not-staged` | C1 | P R C |
| 49 | An `agent` PEP with `policy.core` staged and no `egress.hosts` is committed | `dist:incomplete`, the old release stays active | C2 | P |
| 50 | A staged release expires, and one is revoked, before its commit | `dist:expired`, `dist:revoked`, the staged release is dropped | C3 | P R C |
| 51 | The process is killed at each step of a commit and restarted | the old release before the flip, the new one after, never a mix | C4 | P R |
| 52 | A commit is followed by a state record with event `committed` and the new hash | as stated | C5, H4 | P R C |
| 53 | An abort for the staged release, and an abort for another | dropped with event `aborted`, unchanged | A1 | P R C |
| 54 | A rollback to a kept release that has expired, to one that is revoked, to one whose only signing key is revoked, to one whose only signing key was retired, and to one below a raised floor | refused with `dist:expired`, `dist:revoked`, `sig:revoked-key`, `sig:revoked-key`, `dist:seq-replay` | RB2 | P |
| 55 | A rollback to a kept release that allows more, without and with a covering statement | `dist:widening-unsigned`, rolled back | RB3 | P |
| 56 | An `agent` PEP is offered a policy that allows one more reading with `widens` false and no statement | `dist:widening-unsigned` | W1, W3, W6, V12 | P |
| 57 | An `agent` PEP is offered a policy that allows less | committed on its ordinary signature | W1 | P |
| 58 | An `agent` PEP is offered a policy that moves a reading from refuse to escalate | `dist:widening-unsigned` | W1 | P |
| 59 | An `agent` PEP is offered a host list with one more host, and a `gateway` PEP a changed route table | `dist:widening-unsigned` each | W1 | P |
| 60 | A `mesh` PEP is offered the table it has active again at a higher `seq`, with `widens` false and `replaces` its active hash, and a `cfs` PEP a table with another core image, `widens` false and `replaces` its active hash | committed each, the first as a renewal and the second on the signer's word | W2 | P C |
| 61 | A `mesh` PEP is offered `widens` false with `replaces` another hash, `widens` true, and another table with `widens` false and `replaces` its active hash, each without a statement, and the last again with a covering statement | `dist:widening-unsigned` each time, the last because the signer's word is wrong | W2, W3, W6 | P C |
| 62 | A widening statement whose `from` holds the active hash, one whose `from` is empty, and one whose `from` holds only another hash | committed, committed, `dist:widening-unsigned` | W4, W5 | P R C |
| 63 | A first install with no statement, and with one | `dist:widening-unsigned`, committed | W2, W3 | P R C |
| 64 | A statement is present and a deciding PEP computes larger while `widens` is false | `dist:widening-unsigned` | W6 | P |
| 65 | A controller is given a release for `mesh` that it computes as larger with `widens` false | it refuses to offer it | W7 | P |
| 66 | A revocation with `seq` one above the trust sequence, the same one again, an older one, and one that skips a number | applied, unchanged, `dist:trust-replay`, `dist:trust-replay` | R1 | P R C |
| 67 | After a key is revoked, a pack signed by it | `sig:revoked-key` | R2 | P R C |
| 68 | A revocation raises a stream's floor to 9, then a release at 8 | `dist:seq-replay` | R4, Q4 | P R C |
| 69 | A revocation lists the active envelope, the active policy hash, the only signing key, and a floor above the active `seq` | `no-policy`, event `lapsed`, `dist:revoked`, each time | R5 | P R C |
| 70 | A later revocation drops a key id an earlier one listed | `dist:trust-replay`, the list is not applied and the key is still refused | R6 | P R C |
| 71 | A revocation list with 65 entries | `dist:too-large` | R7 | P R C |
| 72 | A rotation signed by the old and the new key, then a pack under the new key | applied, committed | O1, O2, O3 | P R C |
| 73 | After a rotation that retires the old key, a pack signed by the old key, while the release active under it keeps deciding | `sig:revoked-key`, still active | O3, S5 | P R C |
| 74 | A rotation signed only by an unknown key, and one without the new key's signature | `dist:unknown-key`, `dist:rotation-invalid` | O2 | P R C |
| 75 | A rotation whose `retire` is unknown, whose `add` is the PEP's instance key, whose `add` is revoked, and whose `add` is a key the store retired | `dist:rotation-invalid` each | O3, O4 | P R |
| 76 | A rotation and a revocation with the same `seq` | the second is `dist:trust-replay` | O1 | P R C |
| 77 | The active release passes `expires` with no message at all | `no-policy`, event `lapsed`, `dist:expired`, and every decision refused with `dist:policy-lapsed` | X1, X2, X3 | P R C |
| 78 | A cut off PEP holds a revoked release it never heard was revoked | it decides until `expires` and not after | X2 | P |
| 79 | A trust envelope with `expires` other than 0, and a revocation read years after it was made | `dist:bad-format`, applied | X4, E5 | P R C |
| 80 | A renewal with the same bodies and a later `expires` | committed with no body fetched | X5 | P |
| 81 | A grant envelope that is valid, expired, for another policy, out of scope, tampered and revoked by id | `valid`, `expired`, then `invalid` four times | GR1, GR2, GR3 | P |
| 82 | A PEP with an empty trust store is sent a rotation that adds a key | `dist:unknown-key`, the store stays empty | P1 | P R C |
| 83 | A host PEP provisioned with an anchor whose fingerprint the operator has not confirmed | it follows no stream | P2 | P |
| 84 | Provisioning a locked PEP | unlocked, event `provisioned` in the audit log | P3, Q5 | P R |
| 85 | A state record round trips, and one with a byte changed | accepted, `fleet:state-invalid` | H1, H2, H6 | P R C |
| 86 | A state record signed by an authority key, and one from a PEP that is not enrolled | `fleet:state-invalid` each | H2, H6, F2 | P |
| 87 | The same record sent twice | the second is `fleet:state-replay` | H3, H6 | P |
| 88 | A PEP on the expected policy with a Facet body | decoded, no finding | H5, H6 | P |
| 89 | A PEP on another policy, with a body and with none | `fleet:policy-mismatch` each, from the hash and before any decode | H6 | P |
| 90 | A record with the expected header hash and a body whose preamble is another policy's | `fleet:policy-mismatch` | H6 | P |
| 91 | A record with the expected hashes and a body cut inside a code | `wire:codebook-mismatch` | H6 | P |
| 92 | A PEP that sends nothing for three intervals | `fleet:silent` | H4, H7 | P |
| 93 | A controller is handed an envelope with a bad signature to store | it refuses and offers nothing | F1 | P |
| 94 | A group of three under `all` where one member refuses | `aborted`, none commits | F3 | P |
| 95 | A group of three under `each` where one refuses a downgrade and one a bad signature | one `committed`, two findings, three audit trails | F3, F4, F5 | P |
| 96 | A commit window ends with one member silent | `partial`, open until that member reports | F3, F4 | P |
| 97 | Each hatch of D1 in a production build | `dist:hatch-refused` and the check runs | D1, D2 | P R C |
| 98 | Each hatch in a dev build | it works, the audit event says `dev_build`, and the state record carries the bit | D2, D3 | P |
| 99 | With the marker written in the checkout, a wheel built straight from it, the sdist and the export tree, and `git ls-files` | none holds the marker, and it is ignored and not tracked | D2, D4 | P |
| 100 | A writer asked for each older form | it writes a distribution envelope | L1 | P |
| 101 | A PEP that committed an envelope is given a valid `ppt-pack/1` pack with a higher version | `dist:legacy-refused` | L2 | P R |
| 102 | A PEP with no envelope yet is given each older form | accepted with a `legacy_form` audit event | L3 | P |
| 103 | A flow manifest, a qualification envelope and a root statement | verified as before | L4 | P |
| 104 | The corpus replays with the same results in all three implementations | equal | I1 | P R C |
| 105 | One policy offered to a `host` PEP, an `agent` PEP and a simulated `cfs` table | one policy hash in all three state records | E7, H1, F4 | P C |
| 106 | A `mesh` and a `cfs` PEP with the setting left alone see their release expire | `no-policy`, event `lapsed`, `dist:expired` | X6, X1 | P C |
| 107 | The same with HOLD set | still deciding under the same release, event `held` with `dist:held`, bit 5 in every record and the hold mark on every receipt until the hold ends | X6, X7 | P C |
| 108 | A held PEP is sent a revocation of its active release, and one that raises the floor past it | `no-policy`, event `lapsed`, `dist:revoked`, each time | X8, R5 | P C |
| 109 | A held PEP is sent a release below the floor, an expired one, a larger one without a statement, and its floor is then lost | `dist:seq-replay`, `dist:expired`, `dist:widening-unsigned`, then locked with `dist:floor-lost` | X8 | P C |
| 110 | A held PEP is told to roll back, then is sent a release that passes every rule | `dist:held` and nothing changes, then `committed` with bit 5 clear | X9 | P C |
| 111 | A `host`, an `agent`, a `gateway` and an `xdp` PEP are each configured with HOLD | each refuses to start | X6, X10 | P R |
| 112 | A held and a not held PEP are sent every message type in turn | the setting is what it was built with | X10 | P C |
| 113 | A controller receives records with bit 5 from a `cfs` PEP, then a record without it, and a record with bit 5 from a `host` PEP | `dist:held` open then cleared, and `fleet:state-invalid` | H8 | P |
| 114 | Two envelopes at one `seq` and policy hash with different `release`, staged together | `dist:incomplete` | E7, E10, V10 | P R C |
| 115 | The signer's release id for a release of three artifacts, and for the same three with one body changed | the first is the SHA-256 E10 gives, and the second differs | E10 | P R |
| 116 | A sealed envelope is written as a DSSE JSON envelope and read back, and a stock DSSE check of the JSON form | the same sealed bytes, and the signature verifies | S7, S1 | P |
| 117 | Entries are added to, removed from and reordered in the signature block of a signed and of an unsigned envelope | the envelope id is unchanged, the signed one needs its counting entry, and the unsigned one stays refused | S6 | P R C |
| 118 | A key held in a role this version does not know signs a release | `dist:unknown-key`, and the key is still in the store | K4, S3 | P R C |
| 119 | A PEP with no clock that lost a month without power is sent a current envelope, and a PEP with a clock is sent the same one a month early | accepted and its time moves to `not_before`, `dist:not-yet-valid` | T2, T3, V13 | P C |
| 120 | A body longer than `body_size`, a sealed envelope of 2,441 bytes, an `offers` answer of 65 kilobytes, and a body offered for an envelope that fails its signature | no more than the bound is read, and the body is never read in the last | B9 | P C |
| 121 | A release sent through a relay that drops, repeats and corrupts frames, then passes them | nothing is staged until the frames are whole, then staged, and the relay holds no key | B10 | P C |
| 122 | On an ordered link, chunks in order, and a chunk out of order | staged with the envelope never held whole, `dist:frame-invalid` | B11 | C |
| 123 | A rotation with `seq` two above the trust sequence, then the one it skipped, then the first again | `dist:trust-replay`, applied, applied | O1, R1 | P R C |
| 124 | A record with the controller's current epoch id, the one before, and one three epochs old, and a PEP sent a signed statement with a lower epoch id than it holds | accepted, accepted, `fleet:state-replay`, and the PEP keeps the higher | H9, H6 | P |
| 125 | A record with a type 1 extension whose `eat_nonce` matches, one with an unknown type, and one whose extension was changed after signing | read, skipped, `fleet:state-invalid` | H10 | P |
| 126 | A `host` release whose `policy.ppt` declares `packing`, with no `policy.spiral`, with a wrong one and with the right one | `spiral:sidecar-missing`, `spiral:sidecar-hash-mismatch`, committed | V11, C2 | P R |
| 127 | A `policy.ppt` envelope whose `fields` is a string, whose `counts` is an integer, whose `counts` lacks a member, whose `packing` has no `sidecar_sha256`, and a `ppt-pack/1` manifest whose `fields` is a string | `dist:bad-format` four times, then `manifest:bad-format`, and no check raises | E11, V4 | P R |
| 128 | One signed `policy.ppt` envelope whose `counts` is an integer, read by a `mesh` PEP, by a `host` PEP and by the controller, then for the `mesh` PEP a `meta` that is a string, one nested four levels, and one that runs past the envelope | staged on `mesh`, `dist:bad-format` on `host`, refused by the controller, then `dist:bad-format` three times | E9, E11, F1 | P C |
| 129 | An `agent` PEP is offered a release whose `agent.zones` lacks a name the active one protects, one with no `agent.zones` at all, and one that adds a name, each with no statement | `dist:widening-unsigned`, `dist:widening-unsigned`, committed | W1, W3, V11 | P |
| 130 | A list raises a floor past a revoked envelope, the next list drops that envelope, and the envelope is sent again. Then a list that drops an envelope no floor has passed is given to the sealing tool and to a controller | applied, applied with the PEP holding only the latest list, `dist:seq-replay`, then refused by both | R6, R8 | P R C |
| 131 | A rotation that would make a ninth key, and seventeen keys retired one after another, then a pack signed by the first retired | `dist:too-large`, then `dist:unknown-key` | K5 | P R C |
| 132 | A `mesh` PEP is sent a revocation list of 64 entries in each list and 16 streams, a `policy.ppt` of 641 bytes, and over frames a trust body offered at 16,385 bytes | applied, `dist:too-large` from the signed `body_size` with no body read, and the transfer dropped with `dist:too-large` | E6, V5, R7, B9 | P C |
| 133 | A PEP one trust statement behind is offered that statement and a release, refuses the statement, then takes it and the release | only the statement is offered first, the refusal is filed against the statement and the rollout is unmoved, then the release is offered and commits | F6 | P |
| 134 | A revocation whose `targets` names only `mesh` is sent to a `host` PEP and a `mesh` PEP, then a rotation naming every kind | applied on both, and both then take the rotation at the next trust sequence | V5, R1 | P R C |
| 135 | A widening statement whose `from` holds 64 hashes, and one with 65 | staged, `dist:too-large` | W4 | P R C |
| 136 | The sealing tool and a controller are given a `mesh` release whose table differs from the one it replaces by one constant, with `widens` false, then the same table again with a later `expires`, then a `cfs` table whose core image allows less and one whose core image is the same and whose rules differ | the tool writes `widens` true and the controller refuses the false one, the renewal is offered with `widens` false, the narrower `cfs` table is not larger, and the last is larger | W7, W1 | P |
| 137 | A first install whose signed release id names an artifact that is not staged, on a `host` without its `policy.spiral`, on a `mesh` node whose table's release id also names a `policy.spiral`, and on an `agent` PEP without its `agent.zones` | `dist:incomplete` each, and no release is active | C2, E10 | P R C |
| 138 | An update whose signed release id names an artifact that is not staged, on a `host` without its `policy.spiral`, on a `mesh` node whose table's release id also names a `policy.spiral`, and on an `agent` PEP that keeps its protected zones and adds a host with the `agent.zones` envelope withheld | `dist:incomplete` each, and the old release stays active | C2, E10 | P R C |
| 139 | A `host` and a `mesh` PEP are offered a first install with `widens` false and a widening statement whose `from` is empty | `dist:widening-unsigned`, and no release is active | W2, W6 | P R C |
| 140 | A `host` and a `mesh` PEP roll back from another table to a kept renewal that says it does not widen and holds a widening statement whose `from` is empty | `dist:widening-unsigned`, the active release stays | RB3, W2, W6 | P R C |
| 141 | An `agent` PEP is sent a `policy.core` whose rule allows a tool the classifier does not produce, and the agent's policy loader is given the same image | `policy:out-of-domain` both times | 9.4, V11 | P |
| 142 | An `agent` PEP is offered a `policy.core` that allows a combination the classifier never gives, and one that refuses there what the active one asks about, each with `widens` false, and a policy whose rules name only values in the domain decides a reading whose tool is outside it | `dist:widening-unsigned`, committed, and the reading is refused with `policy:out-of-domain` | 9.4, W1, W6 | P |
| 143 | A renewal staged on a `host` and a `mesh` PEP with `widens` false and no statement, whose active release then expires before the commit | `dist:widening-unsigned` at commit, and nothing is active | C3, V12, W2 | P R C |
| 161 | A `mesh`, a `cfs` and a `host` PEP are each provisioned with an anchor that holds two install keys, an action floor and a fallback policy, and each is then restarted | at P2 step 4 each prints the envelope id of every install statement beside the anchor fingerprint, the `provisioned` audit event names them, and both sets are held after the restart | IS1, IS2, IS8, IS10, P4 | P R C |
| 162 | A PEP is sent an install statement signed only by authority keys, one with `expires` 30 days on, one whose `targets` names two kinds, one for another stream, one whose body is one byte short, one whose body fails the check of the artifact `as` names, one with no `as`, and a PEP with a clock one whose `not_before` is 301 seconds ahead | `dist:unknown-key`, `dist:bad-format`, `dist:bad-format`, `dist:target-mismatch`, `dist:body-mismatch`, the check's cause, `dist:bad-format`, `dist:not-yet-valid`, and what the PEP holds is unchanged each time | IS1, IS2, IS5 | P R C |
| 163 | An anchor that holds one key in both roles, an anchor whose install key is the PEP's instance key, then a release, a widening statement, a revocation and a rotation each signed only by install keys, and a `trust.rotation` whose `add` is an install key and one whose `add` is a retired install key | refused at provisioning twice, `dist:unknown-key` four times, then `dist:rotation-invalid` twice | IS2, K4, O4 | P R C |
| 164 | A PEP of each of the six kinds is sent an action floor, a fallback policy and a ceiling in the form of its kind. Then an `agent` PEP is sent a fallback set with no `egress.hosts` and a floor set that holds an `agent.zones`, an `xdp` PEP a set whose `net.edge` is not compiled from its `policy.core` and `net.dests`, and a `gateway` PEP two statements at one `seq` with different release ids | applied on all six, then the set that is not whole is not applied and the held set still decides, `dist:bad-format`, `dist:derived-mismatch`, `dist:incomplete` | IS1, IS3, IS5, CL1 | P |
| 165 | With three install keys and an install threshold of 2, a PEP is sent an install statement with one good signature, one with two, and one with one good signature and one by a retired install key | `dist:unknown-key`, applied, `sig:revoked-key` | IS2 | P R C |
| 166 | A PEP with an install threshold of 1 is sent a well signed action floor and a well signed `install.trust` in a message, and is then provisioned with the same floor | `dist:target-mismatch` twice and nothing changes, then the floor is held | IS4, IS2 | P R C |
| 167 | With an install threshold of 2, an action floor is sent to a `mesh` PEP over the frame binding and pulled by a `host` PEP over HTTP, with no `commit`. A forged `abort` and a forged `commit` that name it follow | applied when verified, durable before the event is reported, and the forged messages change nothing | IS4 | P C |
| 168 | The fallback policy of an `agent` PEP arrives one statement at a time. One run has a restart before the last statement, one has a set at a higher `seq` arrive while the first is staged, then one at a lower | the held fallback policy decides throughout, each statement is staged with event `staged` and survives the restart, the set is applied when its last statement arrives, the higher set replaces the staged one, then `dist:seq-replay`, and no part ever reads a mix of two sets | IS4, G1, G2 | P |
| 169 | A PEP that holds an action floor at `seq` 3 is sent one at 2, another at 3, the same one again, one at 5, one at 4, and a fallback policy at 1 | `dist:seq-replay`, `dist:seq-replay`, unchanged, applied, `dist:seq-replay`, applied | IS6 | P R C |
| 170 | A PEP that holds an action floor at `seq` 5 and a fallback policy is provisioned with its own install key set and a floor at 4, with an anchor alone, with an anchor whose install trust sequence is lower, with a higher one that shares a key with the held set, drops another and brings a floor at 1, and with a higher one that shares no key and brings a floor at 1 and no fallback policy. The floor at 5 is then sent again | `dist:seq-replay`, the held floor stays, `dist:trust-replay`, then the key set changes with the dropped key retired and the install trust id the anchor's fingerprint while the floor at 1 is `dist:seq-replay`, then the floor at 1 is held with every old install key retired and the fallback policy dropped, and the old floor is `sig:revoked-key` | IS6, IS10, P4 | P R C |
| 171 | A `locked` PEP with an install threshold of 2 is sent a fallback policy at a higher `seq` | applied, and the PEP stays `locked` | IS6, FB1 | P R C |
| 172 | A PEP with an action floor is sent a revocation that lists an install key id, the floor's envelope ids and its policy hash, then a `trust.rotation` whose `retire` names an install key, and the sealing tool and a controller are given that revocation list | applied with the floor deciding as before and the install key still counting, `dist:rotation-invalid`, and the tool and the controller refuse the list | IS7, AF3 | P R C |
| 173 | A PEP two statements behind on the authority's trust chain is offered an action floor, and a PEP two behind on the install trust sequence is offered a release | each is offered and applied or committed without waiting for the other chain | IS7, IS8 | P |
| 174 | An `install.trust` signed by two old keys and a new one adds the new key, a floor signed with the new key follows, a second `install.trust` drops an old key, a floor signed by the dropped key and one other follows, and the PEP restarts holding a fallback policy the dropped key signed | applied, applied, applied, `sig:revoked-key`, and the fallback policy is still held | IS11, AF3 | P R C |
| 175 | An `install.trust` two above the install trust sequence, one without the signature of the key it adds, one with fewer signatures than the install threshold, one with five keys, one with a threshold of 0, one that adds the PEP's instance key, one that adds a trusted authority key, one that adds a key id on the revocation list, one that adds a retired install key, and one signed only by authority keys | `dist:trust-replay`, `dist:rotation-invalid`, `dist:unknown-key`, `dist:too-large`, `dist:bad-format`, `dist:rotation-invalid` four times, `dist:unknown-key`, and the trust store of section 5 is what it was | IS11, IS7 | P R C |
| 176 | A set of four install keys at a threshold of 4 is asked to add a fifth signer's key in one statement, then does it in two, first dropping a key with the threshold at 3 and then adding the new one | the sealing tool refuses the first because it needs five signatures, then both statements are applied | IS11 | P R C |
| 177 | Nine install keys are retired one after another, then a floor signed by the first retired and one current key is sent | `dist:unknown-key`, since the ninth retirement forgot the first id, and the floor is refused all the same | IS11 | P R C |
| 178 | A PEP holding an action floor, a fallback policy and a ceiling is sent the empty set of the action floor and the empty set of the ceiling, each sealed by hand at a `seq` above the held one's, is sent the held floor again, and is then sent the empty set of the fallback policy | `dist:bad-format` twice with the floor and the ceiling still held at their `seq`, the held floor changes nothing, and the fallback policy is withdrawn with event `install-applied` and the PEP holds none | IS1, IS6, IS12 | P R C |
| 179 | Two PEPs are sent different `install.trust` statements at the same install trust sequence, each well signed | both apply, their install ids differ, and the controller files `fleet:policy-mismatch` against the one it did not offer | IS11, IS10, H12 | P |
| 180 | A `mesh` PEP with no clock, whose release expires in a month, is sent an action floor whose `not_before` is a year ahead | applied, the time floor does not move and the release is still active | IS5, T1 | P C |
| 181 | A controller is handed an install statement with a bad signature and a good one, serves a PEP two install trust statements behind by its record, and receives a `refused` record with subject 1 while a release is also on offer | it refuses the first and offers the second, offers the two trust statements in order before any install set, and files the refusal against the floor and not the release | IS8, H12 | P |
| 182 | A PEP that holds an install statement and has committed nothing is given its older signed form, again after a second provisioning, and again after its install record is made unreadable | `dist:legacy-refused` each time | IS9, L2 | P R C |
| 183 | A PEP starts with one byte of its stored action floor changed and a second good copy, then with no good copy, and is then sent that same floor again and one at a new `seq`. A PEP starts with one copy of its install record unreadable, then with both | it uses the good copy, then event `refused` with `dist:install-lost`, its install id no longer counts the floor and it decides as a PEP that never had one, then unchanged with no floor held, then applied. The last PEP uses the second copy, then holds no set, reports `dist:install-lost`, keeps deciding under its release and takes no install statement by message and no release until it is provisioned | IS10, IS6 | P R C |
| 184 | A first action floor with `widens` true, a floor that allows more with `widens` true, the same table again at a higher `seq` with `widens` false and `replaces` the held policy hash, one with `widens` false and another `replaces`, and a table that allows less with `widens` false and `replaces` the held policy hash are sent to a `mesh` PEP. An `agent` PEP is sent a floor it computes as larger with `widens` false. A held `cfs` PEP is sent a floor with `widens` true, then a local rollback, then a wider table with `widens` false and `replaces` the held policy hash | event `install-widened` with `dist:install-widened` twice, `install-applied`, `dist:widening-unsigned` three times, then `dist:widening-unsigned` on the `agent` PEP, then `install-widened` with bit 5 still set and a finding that waits for its acknowledgement, `dist:held` for the rollback, and `install-applied` on the signers' word | IS12, X9, H13, W2 | P C |
| 185 | A controller is handed a narrowing `agent` floor, a widening one, a `mesh` floor table that differs by one byte with `widens` false, a `cfs` floor whose core image allows less, an `install.trust` that adds a key, the empty set of the ceiling, and a narrowing fallback policy. An acknowledger then acknowledges the widening floor by a release id, by 64 zeros, and by its envelope ids. A PEP reports `install-widened` for a set the controller never held, and the acknowledger later hands that set over and acknowledges it | the narrowing floor, the `cfs` floor and the fallback policy are offered at once, the widening floor and the trust statement are held with `dist:install-widened` open, the empty ceiling is refused with `dist:bad-format`, the `mesh` table is refused as larger, the first two acknowledgements are refused and the third lets the floor be offered and its install id expected, and the last finding stays open until the hand over and then clears | H13, IS12, AF4 | P |
| 186 | A request the action floor allows is asked of a PEP whose active release refuses it, of a held `cfs` PEP, and of a PEP in `no-policy`, in `locked` and under the fallback policy | allowed each time with basis `floor` | AF1 | P R C |
| 187 | With a release that refuses each, an `agent` PEP is asked for a call its floor's `policy.core` allows through the hook and through the MCP proxy, and for a host in its floor's `egress.hosts`. Its running sandbox profile is read. A `gateway` PEP whose floor allows `read` on the class of one exact route is asked to read that path, to write it, and to read a path beside it. An `xdp` PEP whose floor holds two addresses is sent a packet to one of them and one to a third | allowed each time with basis `floor` and the profile is the one compiled from the release's policy and the floor's together, then allowed, silent and silent on the gateway, and passed and left to the release on `xdp` | AF1, AF9, IS3 | P |
| 188 | A request the action floor escalates is asked of a `cfs` PEP whose release allows it, and requests the floor refuses and cannot read are asked of a PEP with an active release, then of a PEP in `no-policy` with no fallback policy. A `mesh` PEP is asked for a request its floor does not allow | escalated with basis `floor` and the floor's cause, then the release's own answer each time, then `dist:policy-lapsed` each time, and the `mesh` floor is silent | AF2 | P R C |
| 189 | A PEP with an action floor sees its release expire, is sent a revocation of everything the authority signed, loses its floor of section 6, is sent every unsigned message type, sees the key that signed its floor retired, and runs ten years past the floor's `not_before` | the action floor allows the same request after each | AF3 | P R C |
| 190 | A PEP whose active release refuses a request its action floor allows is offered a renewal of that release, and a controller is given the renewal | committed with no widening statement, the floor still allows the request, and the controller offers the renewal as it would with no floor | AF4 | P R C |
| 191 | A `mesh` PEP with an action floor, a fallback policy and a ceiling at their bounds and no release decides a request the floor is silent on, and is then sent an action floor of 641 bytes | two sets are asked and no more, the three sets and both copies of the install record fit the store, then `dist:too-large` from the signed `body_size` | AF5, IS5 | P C |
| 192 | A `cfs` PEP whose action floor allows a command only when the monitor agrees is asked for it with the monitor's verdict good, then bad, with no release and no fallback policy | allowed with basis `floor`, then `dist:policy-lapsed` | AF6, AF2 | P C |
| 193 | A PEP writes a receipt for a floor allow where its release would allow, where it would refuse, where it would escalate, and with no release and no fallback policy. A `cfs` PEP writes its lines for a floor allow its release would refuse. An `xdp` PEP passes a packet by its floor's edge table | `would` is allow, refuse with the release's cause, escalate with its cause, each with the release's policy hash, and none, the override count rises by two, the `cfs` PEP writes one line in the floor's case and one in a case of the release marked not enacted, and the `xdp` PEP counts the floor allow and records no `would` | AF7, RC1 | P R C |
| 194 | A `cfs` PEP whose floor has two rules and a rate of 3 in 60 seconds is asked for the first rule's action, which its release refuses, five times in one window with a restart after the second, for the second rule's action once, for an action the release allows ten times, and for the first again in the next window. A `mesh` PEP with the same rate is asked five times, an `xdp` PEP is sent a floor with a `rate`, and a release with a `not_before` two windows ahead arrives in mid window | allowed three times and escalated twice with `dist:floor-rate` and basis `floor` with the restart changing nothing, allowed, allowed ten times with no count, allowed again, on `mesh` the last two are decided by the release, `dist:bad-format`, and the window ends early | AF8, AF5 | P C |
| 195 | A `mesh` and a `host` PEP with a fallback policy each see their release expire, have their active release revoked, start with nothing committed, and lose their floor of section 6 | the fallback policy decides each time, event `fallback` with `dist:expired`, `dist:revoked`, `dist:fallback` and `dist:floor-lost`, bit 4 set, status 0 three times and 2 once, zeros for the active hash, and no decision is `dist:policy-lapsed` | FB1, FB2, FB3 | P R C |
| 196 | A `host` PEP with a fallback policy lapses, and an `agent` PEP with one lapses. The same two with none lapse | the host runtime decides under the fallback `policy.ppt` and the hook, the egress proxy and the MCP proxy of the agent home all read the fallback set, then the host withdraws its policy and every part of the agent home refuses | FB1, X3 | P |
| 197 | A PEP with an action floor and no fallback policy sees its release expire | `no-policy`, event `lapsed`, `dist:expired`, bit 4 clear, and every request the floor is silent on is `dist:policy-lapsed` | FB1, X3 | P R C |
| 198 | A PEP goes to its fallback policy on a medium where every frame it sends is recorded | it sends its state record and nothing else, and no command leaves it that was not proposed to it | FB4 | P C |
| 199 | A PEP under its fallback policy is sent a release with no widening statement, one with a statement whose `from` holds the fallback policy's hash, and one with a statement whose `from` is empty, and a `locked` PEP under its fallback policy is sent a good release and is then provisioned | `dist:widening-unsigned` twice, then `committed` with bit 4 clear, and the `locked` PEP admits no release and decides under the fallback policy until the provisioning | FB5, FB2 | P R C |
| 200 | A `cfs` PEP with HOLD and a fallback policy sees its release expire, and is then sent a revocation of that release | held with bit 5 set and bit 4 clear, then the fallback policy with bit 4 set and bit 5 clear and event `fallback` with `dist:revoked` | FB6, X7, X8 | P C |
| 201 | A cut off PEP with a fallback policy holds a release until it expires, then runs a year with no message | it decides under the release until `expires`, then under the fallback policy for the whole year | FB7, X2 | P R C |
| 202 | A PEP under its fallback policy is sent a narrower one and then a wider one, and a PEP with an active release is sent the wider one | the first decides under each at once with bit 4 still set, the wider one with event `install-widened`, and the second holds it with the same event while its release keeps deciding | FB8, IS12 | P R C |
| 203 | An `agent` PEP with a ceiling is offered a release whose policy allows a reading the ceiling refuses, one with a host the ceiling's `egress.hosts` lacks, one that drops a name the ceiling's `agent.zones` protects, and one inside the ceiling. A `gateway` PEP with a ceiling is offered a route table that gives one path another class than the ceiling's, and one that names fewer routes. A `gateway` PEP whose ceiling refuses a path of its `admin` class without a grant is offered a release whose table leaves out the `admin` route and whose policy allows `other`, and one whose policy refuses `other` without a grant. A `mesh` and a `cfs` PEP with a list are each offered a table whose body hash is on it and one off it, the `cfs` one with the listed core image and other rules, then a floor table off the list, then a list that adds that floor's hash with `widens` false and with `widens` true, then the floor again. A controller that holds each ceiling is given the same releases | `dist:above-ceiling` three times, staged, `dist:above-ceiling`, staged, `dist:above-ceiling` at commit, committed, then staged and `dist:above-ceiling` on each, `dist:above-ceiling` for the floor, `dist:widening-unsigned` and `install-widened` for the lists, then the floor is applied, and the controller refuses to offer the releases above | CL1, CL2, IS12 | P C |
| 204 | A release inside the ceiling is staged, a narrower ceiling it is above is applied, and the release is committed. The same with a kept release and a rollback | the staged and the kept release are still held after the ceiling is applied, then `dist:above-ceiling` at the commit and at the rollback and each is dropped | CL2, C3, RB2 | P R C |
| 205 | A PEP with a ceiling is sent an action floor above it, a fallback policy above it, and a ceiling its held floor is above. Then it is sent a ceiling its active release is above with `widens` false, once with a fallback policy and once without. An `agent` PEP whose ceiling protects a name is asked for a call on that name that a floor rule testing `zone_reach` allows | `dist:above-ceiling` three times with nothing changed, then the ceiling is applied with event `install-applied` and no cause and the release lapses with `dist:above-ceiling`, to the fallback policy and to `no-policy`, and the floor is silent for the call | CL3, IS12, AF1 | P R C |
| 206 | An `agent` PEP holds a ceiling whose `policy.core` defines its fields, among them an int with `min` 3 and `max` 3. It is offered a release that adds a field the ceiling does not define, one that gives the int a `max` of 4, one that makes a bool field a category, and a fallback policy that adds a field. It is sent a ceiling with a category the PEP was not built with and one whose int has no `max`. Then it is offered a release that leaves out one of the ceiling's fields and one with the ceiling's fields, and an `agent` PEP with no ceiling is offered the release with the added field | `policy:out-of-domain` six times with the held sets unchanged, then `dist:above-ceiling` and staged, and the PEP with no ceiling judges the release by the domain it was built with, so it is not out of the domain, and refuses it with `dist:bounds-missing` | CL4, IS3 | P |
| 207 | One PEP writes a receipt for a request its release allows, one its release refuses, one the action floor allows, one the fallback policy allows and one it refuses, and a PEP with no fallback policy writes one for a request it refuses in `no-policy` | basis `release` twice, `floor`, `fallback` twice, each with the policy hash of the set that decided, then no basis and `dist:policy-lapsed` | RC1 | P R C |
| 208 | A held PEP writes a receipt for a request its release allows and for one the action floor allows, in a receipt format with a cause field | `release` with the hold mark, then `floor` with the hold mark and `dist:floor-allowed` | RC2, RC3 | P C |
| 209 | A cFS core run with a case for each basis, its not enacted lines and its `rates.jsonl`, whose floor changed across an `install.trust` that dropped a key, at an install threshold of 2, is verified with the authority key and the starting install key set pinned. Then with a floor receipt moved to the release's case, with a `would` line whose outcome is changed, with a rate count that skips a number, with the `install.trust` left out, with a floor case that has one signature, and with no install key pinned | verified, then refused six times | RC4, RC3, AF7 | P |
| 210 | A `mesh` PEP with install statements sends a record after three floor allows of which one was an override, one after none, one after a restart, and one after it applied a new action floor | a type 3 extension of 27 bytes with its install id, the low bits of its install trust sequence, counts of 3 and 1 that never go down, then event `install-applied` with subject 1 and another install id, each in one frame of 246 bytes with no type 1 or type 2 entry | H10, H1, B10 | P C |
| 211 | A controller receives records with bit 4 and zeros for the active hash from a PEP enrolled with a fallback policy whose release lapsed, then one without the bit, one with bit 4 from a PEP enrolled with none, one with bits 4 and 5, one whose install id is not the expected one, one with no type 3 where one is expected, and one with counts of floor allows and overrides | `dist:fallback` open with no `fleet:policy-mismatch` then cleared, `fleet:state-invalid` twice, `fleet:policy-mismatch` twice, and the counts file nothing | H11, H12, H6 | P |
| 212 | An `agent` PEP and the sealing tool are each given an action floor whose policy allows what no rule matched, one whose rule allows every tool of a category, one whose rule tests `tool` only in one branch of an or, one that allows `tool` `unknown`, one that allows `run_command` with no test of `command_class`, one that allows `write_file` with no test of `path_scope`, one that allows it with `path_scope` and no `path_control`, one with nine allowing rules, one whose `egress.hosts` has a wildcard, and one with nine hosts. Then one with eight rules, of which one allows `run_command` with `command_class` `read_only`, and the PEP is asked for a read only command and a mutating one | `dist:floor-broad` ten times at both, then applied and sealed, and the first command is allowed with basis `floor` while the second is left to the release | AF9, IS5 | P |
| 213 | A `mesh`, a `cfs` and a `host` PEP are each sent a floor table whose outcome with no matching edge is the allow, one with an edge to the allow that tests no command, one with two decision nodes, one with nine allowing edges, one whose `command` names a register the layout does not label, one that allows a command with no bound on a parameter, one whose bound on a parameter is the field's whole domain, one whose `layout` is another layout's hash, and one with eight edges that each test one command and bound each parameter. Each PEP is then asked for that command inside and outside the bound | `dist:floor-broad` seven times, `dist:target-mismatch`, then applied, allowed with basis `floor` and left to the release | AF9, AF10 | P R C |
| 214 | An `agent` PEP whose release protects the zones `keys` and `ledger` is asked for a `write_file` call that reaches `keys`, so its reading has `zone_reach` `protected` and `zone_name` `keys`. First with a floor rule that allows `write_file` and tests no zone, then with one that tests `zone_reach` alone, then with one that tests `zone_reach` and `zone_name` `ledger`, then with one that names `keys`, then with that rule and a call that reaches both zones. A floor that newly names `keys` and drops two tools is sent with `widens` false | silent with the call refused as the release says three times, then allowed with basis `floor` and the zone override mark naming `keys`, then silent because `zone_reach` is `unknown`, and the new floor is `dist:widening-unsigned` | AF1, IS12, RC1 | P |
| 215 | A PEP with a ceiling starts with every copy of the ceiling unreadable, is offered a release, told to roll back and sent an action floor, and is then sent a ceiling at a new `seq`. A PEP that held a ceiling starts with its install record unreadable and is offered a release | event `refused` with `dist:install-lost`, its release keeps deciding, the offer, the rollback and the floor are `dist:install-lost`, then the ceiling is applied and a release inside it stages. The second PEP refuses the release with `dist:install-lost` until it is provisioned | IS10 | P R C |
| 216 | A `cfs` PEP whose layout marks `monitor_ok` independent with a staleness bound of 5 seconds and `ground_contact` as the proposer's is sent a floor whose rule tests `ground_contact`, then one whose rule tests `monitor_ok`. The second is asked with a proposal that claims the monitor agrees while the monitor's own message says it does not, then with the monitor's last message 6 seconds old, then with none ever received. A layout with a staleness bound of 0 is given to the sealing tool | `dist:floor-broad`, applied, then the floor is silent three times, and the tool refuses the layout | AF10 | P C |
| 217 | An `agent` set arrives without its `agent.zones` while the signed release id covers one, and a set whose signed release id covers none arrives with a stray `agent.zones` statement of another release id | not applied until the zones statement arrives and the computed release id is the signed one, and the second is applied without the stray statement, which is `dist:incomplete` | IS4 | P |
| 218 | A PEP is sent an `install.trust` that adds a key with `widens` false, one that lowers the threshold with `widens` true, and a floor at a higher `seq` with the same policy and a looser `rate` and `widens` false | `dist:widening-unsigned`, applied with event `install-widened`, `dist:widening-unsigned` | IS11, IS12, AF8 | P R C |
| 219 | A PEP is provisioned with a first action floor and its `provisioned` record reaches the controller before the PEP is enrolled, then it is enrolled, and three `mesh` PEPs of one group are sent a new floor that one of them refuses | the record is kept and not filed, then at the enrollment it carries `dist:install-widened` and the enrollment clears it, then two PEPs apply and one does not, with no abort and three install ids that show the mix | H13, H6, IS4 | P C |
| 220 | A `cfs` PEP with an install threshold of 2 escalates a floor action with `dist:floor-rate`. It is then sent an answer `allow` signed by an enrolled operator key, the same answer again, and the same again after a restart. Other escalations are sent an answer signed by an install key, one signed by an authority key, one whose lifetime is 601 seconds, one that arrives after `expires`, one whose `receipt` names no escalation, one for an escalation older than 600 seconds, an unsigned message that claims to be an answer, and an answer `refuse` | the request passes once and leaves a receipt with basis `operator`, the answer's envelope id and the escalation's hash, then `dist:answer-unbound` twice, then `dist:unknown-key` twice, `dist:bad-format`, `dist:expired`, `dist:answer-unbound` twice, nothing for the unsigned one, and the last request stays refused with its own `operator` receipt | OP2, OP3, AF8 | P C |
| 221 | An anchor enrolls one operator key, an `install.trust` adds a second with `widens` false and then with `widens` true, one tries to add a key that is an install key, and an operator key signs an install statement and a release | enrolled, `dist:widening-unsigned`, applied with event `install-widened` and held at the controller for its acknowledgement, `dist:rotation-invalid`, and `dist:unknown-key` twice | OP1, IS11, H13 | P R C |
| 222 | An `agent` PEP whose release protects `keys` lapses, once with a ceiling whose `agent.zones` protects `ledger`, once with a ceiling that has no `agent.zones`, and once with a restart after the lapse. Each time it is asked to write `keys` and `ledger` | with the ceiling's zones `ledger` is protected, with none the release's `keys` stays protected, and the restart changes nothing | FB9 | P |
| 223 | A `host` PEP is sent a floor whose `meta` carries `counts` that differ from the table, one with no `qualification`, and one whose members are those of its `policy.ppt`. An `xdp` PEP is sent a floor whose `net.edge` statement lacks `names_sha256`, and a `mesh` PEP a floor whose `meta` holds `counts` as a string | `manifest:count-mismatch`, `dist:bad-format`, applied, `dist:bad-format`, and applied on `mesh`, which skips it | IS1, IS5 | P R C |
| 224 | An anchor whose operator key is an authority key, one whose operator key is an install key, a `trust.rotation` whose `add` is an operator key and one whose `add` is a retired operator key, an `install.trust` that puts one key in `keys` and in `operators`, one that adds to `operators` a key the PEP retired as an install key, and one that drops an operator key and then one that adds it again | refused at provisioning twice, then `dist:rotation-invalid` four times, applied with the operator key retired, and `dist:rotation-invalid` | K4, O4, IS11 | P R C |
| 225 | A `host`, a `mesh` and an `xdp` PEP are each sent a well signed `operator.answer`, and a `cfs` PEP with an install threshold of 2 and an open floor escalation is sent a good answer whose `not_before` is above its time floor | `dist:target-mismatch` three times, then the answer is applied and the time floor does not move | V5, V13, OP1, OP2 | P R C |
| 226 | A `cfs` PEP whose second copy of its install record is in a Critical Data Store area loses the file that holds the first, and a `host` PEP with one file system loses both copies on it | the `cfs` PEP uses the second copy and holds its sets, and the `host` PEP holds no set, reports `dist:install-lost`, keeps deciding under its release, and takes no install statement by message and no release until it is provisioned | IS10 | P R C |
| 227 | A PEP with an install threshold of 1, a floor of section 6 at 7, a time floor a day ahead of its clock and an action floor at `seq` 2 is given an install provisioning with an action floor at 3, then the same again, then one with a floor at 2. It is then offered a release at `seq` 6, and a `locked` PEP is given an install provisioning | the floor at 3 is applied with event `install-applied` and the floor of section 6, the trust sequence and the time floor are unchanged, then unchanged, then `dist:seq-replay`, the release is `dist:seq-replay`, and the `locked` PEP takes the floor and stays `locked` | IS13, IS6, P3 | P R C |
| 228 | A `host` PEP with a release and an action floor decides two requests by its release and one by its floor and sends a record, then lapses to its fallback policy, decides a request and sends a record. A controller is then given a record with bit 4 set and a body that is not empty | the first body has two frames under the release's preamble, the second has length 0, and the third is `fleet:policy-mismatch` at step 4 | H5, H6, H11 | P |
| 229 | An `agent` PEP is sent a floor whose rule tests `zone_name` as not equal to `keys`, and one whose rule names a zone name the zone information point cannot read. A release whose rule allows `write_file` where `zone_name` is `keys` is then offered over one that allows it where `zone_name` is `ledger`, with `widens` false | `policy:out-of-domain` twice, then `dist:widening-unsigned`, since the walk finds `keys` allowed where it was not | AF1, W1, W6 | P |
| 230 | A PEP is given a `/1` anchor that holds an `install` member, a `/2` anchor whose `domain` is not the hash of the domain the PEP was built with, and a good `/2` anchor, and is then sent a release signed by one of its install keys | refused at provisioning twice, then provisioned with the install keys in the install record and none in the trust store, and the release is `dist:unknown-key` | P4, CL4, K3, K4 | P R C |
| 231 | A `cfs` PEP with an install threshold of 1 is sent a well signed answer, and one with a threshold of 2 is sent an answer whose `pep` is another PEP's id. Two `cfs` PEPs then write receipts of the same bytes for one escalation each, and an answer for the first is sent to both | `dist:target-mismatch`, `dist:answer-unbound`, then applied on the first and `dist:answer-unbound` on the second | OP1, OP2 | P C |
| 232 | A `cfs` PEP whose floor has an `answer_rate` of 2 in 600 seconds gets three good `allow` answers for three open escalations and a restart after the second, then a `refuse`. An `agent` PEP is sent a floor that can escalate and has no `answer_rate` | applied twice, each with a record with event `answered` and subject 5 that the fleet view shows, the restart changes nothing, the third is `dist:floor-rate` and its escalation stays open, the `refuse` is applied, and `dist:bad-format` | OP4, H1, AF8 | P C |
| 233 | A PEP with an install threshold of 1 and two operator keys is given an install provisioning that carries an `install.trust` which drops one of them, then that key signs an answer | applied with the key retired, its trust state and floor unchanged, and the answer is `dist:target-mismatch` as the threshold is 1 | IS13, IS11 | P R C |
| 234 | A PEP that never held an install statement refuses an older signed form on a stream, is provisioned again, and is then sent that form on the same stream | `dist:legacy-refused` both times | L2, P3 | P R C |
| 235 | A PEP is given an anchor whose `keys` holds an entry in the role `install`. A PEP that holds an install record is given a `/1` anchor, then a `/2` anchor with no `install` member, then a `/1` anchor whose authority key is a held install key, then one whose authority key is an operator key it retired | `dist:bad-format`, then provisioned twice with the install record, its sets and its sequences unchanged, then refused twice | P4, P2, K4 | P R C |
| 236 | A PEP is given an anchor whose operator key is its instance key, one whose install key is also an operator key, and one whose install key is the instance key | refused at provisioning three times and the PEP is unchanged | P2, K4 | P R C |
| 237 | An `agent` PEP stages a fallback set whose release id covers an `agent.zones` that has not arrived, is then given a ceiling the staged set is above, and the zones statement arrives | the ceiling is applied, then the set is dropped with `dist:above-ceiling` at apply and the held fallback policy still decides | IS4, CL3 | P |
| 238 | A controller holds a PEP's last counter at 40 and the PEP is enrolled again. It is then given that PEP's record at counter 39, and, before another PEP is enrolled, four forged `provisioned` records for its id and the real one, and later 64 forged ids that push the real record out | `fleet:state-replay`, then the real record is the one used at enrollment, and after the flood the enrollment still acknowledges the install id and the next record shows it | H6, H3, H13 | P |
| 239 | Seventeen authority keys and nine install keys are retired, then the sealing tool and a controller are given a rotation and an `install.trust` that add back the first of each | the PEP no longer holds those ids, and the tool and the controller refuse both | K4, K5, IS11 | P |
| 240 | A `host` PEP's commit has a runtime step that fails after the active record, and the withdrawal works. Then come a decision, a tick whose try fails, and a tick whose try works | `reconciling` with event `reconciling` and the runtime withdrawn, the decision refused with `dist:reconciling`, still `reconciling`, then `active` with one `committed` record | C6, C8, C9, C10, X3 | P R |
| 241 | The same for a rollback and for a lapse at expiry, and a start whose runtime step fails with no intent record | `reconciling` each time, then `rolled-back`, `lapsed` with `dist:expired`, and a `beat` with status active | C6, C7, C9 | P R |
| 242 | A reconciling PEP is sent a commit for a staged release, a commit with a delay that falls due, and a rollback command | event `refused` with `dist:reconciling` each time, nothing changes and the staged release is still staged | C8 | P R |
| 243 | A reconciling PEP is sent a new release, a higher one that replaces it, an abort, a revocation, an anchor and a controller statement | staged with a stage ack that names the new release, replaced, `aborted`, `trust-applied`, a pending anchor and the epoch taken, and no call tries the runtime | C8, C9, G2, A1, R3 | P R |
| 244 | A rollback is killed after its active record and restarted with a runtime that still fails | `reconciling`, the entry names the release the rollback was leaving, and the active fields name the kept release | C7, H14 | P R |
| 245 | A lapse is killed after its intent record and before its active record, then restarted | the release is still active, the audit log reports the lapse as incomplete, and the start's checks lapse it again | C7 | P R |
| 246 | While a commit is reconciling with its runtime withdrawn, the held release expires, in another run it is revoked, in a third a ceiling it is above is applied, and in a fourth it expires on a PEP with a fallback policy | never installed and `no-policy` at once, one `lapsed` record with `dist:expired`, `dist:revoked` and `dist:above-ceiling`, then one `fallback` record with `dist:expired`, no `committed` record, and the floor is the commit's | C10, R5, X1, CL3, Q4, H14 | P R |
| 247 | A commit's runtime step fails and the runtime refuses to withdraw, then the running release expires | every record names the running release, with `dist:expired` once it falls, each tick tries the withdrawal again, and the held release is still held to the tests | C10, H14, X1 | P R |
| 248 | A rollback is reconciling with a runtime that refuses to withdraw, the release it was leaving is staged again and then aborted, and a higher release is staged | every envelope and body of the running release is still in the store | C11 | P R |
| 249 | A commit is killed after its state record is made and before its intent record goes, and in another run before the record is made, then restarted | one `committed` audit event in each run, a second `committed` record with a higher counter in the first, one in the second | C12, C4, H3 | P R |
| 250 | A PEP with a floor that cannot be read starts with a runtime that refuses to withdraw, then the runtime obeys | `locked` with the entry and `dist:floor-lost`, a try at every tick, then `locked` with no entry | C13, Q5, X3 | P R |
| 251 | A reconciling PEP is provisioned with a runtime that refuses to withdraw, then with one that obeys | refused with nothing changed, then `provisioned`, `no-policy`, no intent record, no owed record sent, and the epoch id is 0 | P5, P3, H15 | P R |
| 252 | A record with status 3 and no type 4 entry, one with two, one with a type 4 entry under status 1, and one whose entry is 57 bytes | `fleet:state-invalid` each | H14, H10 | P |
| 253 | A controller in `committing` receives a reconciling record whose active fields name the new release and whose entry names the replaced one, a stage ack for a newer release in a reconciling record, then a `committed` record with status 1 | the member is not `committed` and nothing is filed, the ack counts for the newer rollout, then `committed` | H14, F3 | P |
| 254 | A controller receives reconciling records for three intervals that name no running release, one whose entry names a running release, one whose floor field is not the held floor, and a locked record with the entry, then a record without the entry | `dist:reconciling` filed after the third interval and at once in the other three, the running release and the floor in the fleet view, then cleared | H14, F4 | P |
| 255 | A controller receives two `committed` records for one commit with rising counters, and in another run no `committed` record and then a `beat` with status 1 and the new release | the second changes nothing, and the beat moves the member to `committed` | H14, C12 | P |
| 256 | A `host` PEP and a `mesh` PEP each restart after they took an epoch id, and each is then sent a current controller statement | each reports epoch 0 after the restart, and its records are filed `fleet:state-replay` and still used, marked unverified for freshness, then it takes the id and its records are accepted | H15, H6, H9 | P R C |
| 257 | A PEP is sent an epoch id with no statement, a controller statement signed by an authority key, one signed by an unknown key, one with a byte changed and one with another key sequence, and a PEP with no controller key is sent a good statement | nothing changes each time and no record is sent | H9, K6 | P R C |
| 258 | A signed statement with an epoch id above the one held, the same statement again, and one with a lower id | taken, unchanged, unchanged | H9 | P R C |
| 259 | A `trust.controller` names a new key. Then come a statement by the old key, one by the new key with the old key sequence, and one by the new key with the new key sequence and an epoch id below the one held before | applied with event `trust-applied` and epoch 0, nothing, nothing, taken | K7, H9, H15 | P R C |
| 260 | A `trust.controller` whose `key` is an authority key, the PEP's instance key, an install key, an operator key, a revoked key, the controller key it replaced before, and a retired key, and an anchor whose controller key is also an authority key | `dist:rotation-invalid` seven times, then refused at provisioning | K6, K7, K4 | P R C |
| 261 | A release, a revocation and a rotation are each signed only by the controller key, and a `trust.rotation` and an `install.trust` each try to add the controller key | `dist:unknown-key` three times, then `dist:rotation-invalid` twice | K6, K4, S3, O4, IS11 | P R C |
| 262 | The controller key is revoked and a good statement follows. Then a `trust.controller` names a new key and a statement under it follows | the first is not taken, the second is | K6, K7, R2 | P R |
| 263 | A PEP whose epoch id was raised far above the controller's under a stolen controller key is sent a `trust.controller` that names a new key, then the controller's statement, and another such PEP restarts | its records are `fleet:state-replay` before and accepted after, and the second starts again at 0 and takes the controller's next statement | K7, H9, H6, H15 | P |
| 264 | A controller sends each epoch id in a statement signed by its instance key, stores a `trust.controller` that names a new key, and is handed one with a bad signature | a PEP takes the first, the next is signed under the new key sequence, and the last is refused and not stored | H9, K7, F1 | P |
| 265 | A `host` PEP with an action floor and a fallback policy is reconciling with its runtime withdrawn and is asked for a request the floor allows and for one the floor is silent on. Then a second such PEP whose withdrawal failed is asked the same | allowed with basis `floor`, decided by the fallback policy with bit 4 set and status 3, then allowed with basis `floor` and refused with `dist:reconciling` | C8, AF1, FB1, FB2 | P R |
| 266 | A `host` PEP under its fallback policy applies a new fallback policy whose runtime step fails, and another has its release lapsed by a ceiling whose runtime step fails | `reconciling` each time, the entry owes 11 and then 10 with `dist:above-ceiling`, and each sends that record when a try works | C6, H14, FB8, CL3 | P R |
| 267 | An `agent` PEP commits a release while its egress proxy and MCP proxy run and a session holds an older sandbox profile. A `mesh` and a `gateway` PEP each commit a release. The `agent` release then lapses with two sandboxed sessions running, one of which will not end | none is `reconciling` at the commits, and the hook and both proxies decide their next calls under the new release. At the lapse the launcher ends one session, the PEP is `reconciling` with the lapsed release as the running release until the second ends, then sends `lapsed` | C6, H14 | P |
| 268 | A controller is given a `provisioned` record with epoch 0, the `trust-applied` record of a `trust.controller` it holds with epoch 0, a `beat` with epoch 0 from a PEP enrolled with a controller key, and a record with epoch 0 from a PEP with a `/1` anchor | accepted, accepted, `fleet:state-replay`, accepted | H6, H15, P4 | P |
| 269 | A `host` and a `mesh` PEP with `fresh` 3600 take a fresh statement and are then cut off for 3901 seconds, and a `cfs` PEP with HOLD and the same setting is cut off as long | `lapsed` with `dist:expired` on both, and the `cfs` PEP is held with bit 5 set | H16, X1, X7 | P R C |
| 270 | A PEP with `fresh` 3600 is sent a controller statement for another stream, one whose trust sequence is below its own, one whose stream seq is below its floor, one whose `expires` is 3901 seconds ahead, one whose `expires` is 3900 seconds ahead, and one with `fresh` 0 | the first changes nothing, the next three give no freshness, the fifth gives freshness, the last gives none, the epoch ids of all but the first are taken, and the time floor does not move | H16, H9, T1 | P R C |
| 271 | A PEP with `fresh` 0 is cut off for a year with a release that expires in two, and a PEP with `fresh` 3600 is restarted after it took a fresh statement | the first decides under its release the whole year, and the second still holds its fresh statement after the restart | H16, P4 | P R C |
| 272 | An `xdp` PEP with a release and an action floor applies a new action floor whose load fails and whose withdrawal fails too. Then the withdrawal works while the load of the release still fails, and then the load works | every record names the set id of the floor before as the floor the runtime holds and the controller files `dist:reconciling` at once, then the entry names the new floor and no running release, then the PEP is `active` and sends `install-applied` | C10, H14, AF3 | P |
| 273 | An `xdp` PEP with an action floor and a fallback policy has a loader swap that fails and a withdrawal that works, and another `xdp` PEP's withdrawal fails too | the first loads the floor's and the fallback's edge tables and a packet the floor allows passes, the second keeps passing packets under the running release while every record names it and the controller files `dist:reconciling` at once | C8, C10, C6 | P |
| 274 | A `host` PEP commits a renewal whose bodies are byte for byte the active release's, and its runtime step fails | the PEP stays `active` with the runtime running, sends `committed`, writes the failure to its audit log, tries again at the next tick, and never withdraws | C10, X5 | P R |
| 275 | A controller holds a PEP's last counter at 40 and receives a `refused` record with `dist:install-lost`, counter 41 and an epoch three epochs old, then a record with counter 40 | `fleet:state-replay` is filed and the install lost event is taken, marked unverified for freshness, then the second record is dropped | H6 | P |
| 276 | A broadcast carries controller statements for streams `mesh/a` and `mesh/b` in turn, to a `mesh` PEP on each stream | each PEP takes every statement of its own stream and none of the other's | H9 | P R C |
| 277 | A stolen controller key signs a statement with epoch id 2^64 - 1, then the controller sends a good fresh statement, and the PEP restarts | the epoch id is taken, the good statement still gives freshness, and after the restart the PEP takes the controller's next epoch id | H9, H16, H15 | P R C |
| 278 | A `mesh` PEP with `fresh` 3600 is off for 30 days and starts, is sent a good fresh statement and then one whose `expires` is a year ahead in the same start, and a `host` PEP with a clock is sent one a year ahead | the first raises the time floor to its `expires` less 3600 and gives freshness, the second gives none and moves nothing, and the host takes no time and no freshness from it | H16, T1, T2 | P R C |
| 279 | A PEP provisioned from a `/1` anchor is sent a `trust.controller` naming a key, then a statement under it. A PEP whose trust store holds 8 authority keys and no controller key is sent one, and a PEP is sent a `trust.controller` that names the key it already holds | it gains the key and takes the epoch id, `dist:too-large`, then the key stays at the new key sequence and a statement under the old key sequence is not taken | K7, K5, H6 | P R C |
| 280 | A PEP is given an anchor whose controller key is an install key, one whose controller key is an operator key, and one whose controller key is its instance key | refused at provisioning three times and the PEP is unchanged | P2, K4, K6 | P R C |
| 281 | An envelope of `identity.bundle` and one of `identity.map`, each for target `gateway`, verified by a `host` PEP and a `mesh` PEP and then by a `gateway` PEP, and an envelope of artifact `identity.other` | `dist:target-mismatch` on `host` and on `mesh`, accepted on `gateway`, and `dist:bad-format` for the last | E8, V5, ID8 | P R C |
| 282 | An `identity.bundle` of CA certificates, then bundles holding a leaf, a CA without keyCertSign, a CA whose URI SAN names another trust domain, a list unsorted, with a repeat or empty, a trust domain in capitals, no trust domain, base64 that is not canonical, bytes that are not a certificate and an extra member, then the first bundle spelled out of order | accepted, `dist:bad-format` each time, then `document:not-canonical` | ID1, V11 | P |
| 283 | An `identity.map`, then maps whose match is not a SPIFFE ID, is a trust domain alone, has a `*` that is not a closing `/*`, a `..` segment, a trailing `/`, a percent escape, a capital in the trust domain, a port or a user, whose class is reserved or not a class, that list a match twice, or that have no entries | accepted with the first match winning and an ID no entry matches reading `other`, then `dist:bad-format` each time | ID2, V11 | P |
| 284 | A running gateway whose policy reads `workload`, behind a front proxy on loopback, gets a request with no certificate header, one with a leaf the map does not name, a `billing` leaf, an `ops` leaf through an intermediate, and a leaf of a second trust domain the map does not name | `none`, `other`, `billing`, `ops` and `other`, each in its receipt's reading and decided by the policy, and the header never reaches the service | ID4, ID6 | P |
| 285 | The same gateway gets leaves with two URI SANs, none, a DNS name alone, a URI that is not a SPIFFE ID, a SPIFFE ID without a path, `cA` true, no basic constraints, no key usage, keyCertSign, no digitalSignature, past their validity, before it, signed by another trust domain's CA or by a CA the bundle does not hold, of a trust domain the bundle does not hold, self signed or with a changed signature, a chain through a leaf or longer than four, a header that is not percent encoded PEM or has more after it, two headers, and a valid header from a peer that is not the front proxy | `invalid` each time, refused by the policy, and a request without the header from that peer is `none` | ID4, ID5, ID6 | P |
| 286 | A `gateway` PEP is sent a bundle that only drops a CA and a trust domain with a map that only drops entries no later entry overlaps, without a widening statement, then the bundle and map before them without one. The comparators are given a CA added, a CA moved to another trust domain, a map entry added, moved, given another class, or dropped where a later entry takes its IDs | the first commits, the second is `dist:widening-unsigned`, and each change given to the comparators is larger | ID7, W1 | P |
| 287 | A `gateway` PEP is sent releases whose policy reads `workload` without a bundle, without a map, without both, and with a map naming a trust domain the bundle does not hold, then the demo policy with both identity kinds, then a complete release that drops a trust domain while a gateway runs | `dist:incomplete` five times, then committed, and the gateway's next request with a leaf of the dropped trust domain reads `invalid` | ID3, C2, ID6 | P |
| 288 | `prismpath gateway identity-bundle` and `identity-map` write the bodies, `prismpath dist seal` seals each for target `gateway`, a home that holds its own policy serves with them, and a home that follows a stream is given them at `serve` | the canonical bodies, each envelope with `widens` true and accepted by the gateway's verifier, decisions by `workload` in the first home, and a refusal to start in the second | ID1, ID2, W7, ID4 | P |
| 289 | A mesh table that raises its threshold, one whose second edge takes no reading now, one that lowers its threshold, one that sends an edge to another node, one with a higher `max_steps`, one whose field dictionary in `meta` differs, a stateful table that drops an edge, and a pair whose walk passes the bound are each compared with the table before by the table comparator | not larger twice, larger with a witness register file the old table refuses and the new one routes, larger, larger by its frame twice, larger, and cannot decide, which is larger | W8 | P |
| 290 | Against a mesh table a controller holds, the sealing tool is given a table that allows less, first with no yes and then with `--yes`, and then a table that allows more. A mesh node is sent the first table alone, then with the tool's change statement, and the second without a statement | nothing written and `dist:widening-unsigned` with the comparison shown, then the first sealed with `widens` false, shown as a change, not larger, with a change statement from the held table's hash beside it and no widening statement, the second shown as a widening with its witness and no statement, then `dist:widening-unsigned`, staged and committed, and `dist:widening-unsigned` | W8, W9, W10, W11, W2 | P |
| 291 | A controller is handed a host table that allows less with a change statement, one that allows more with a widening statement, one whose signed field dictionary differs, a table that allows more with a change statement, and a table with neither statement that says it does not widen | rollouts shown as a change, not larger, as a widening with the witness register file, and as a widening with the frame as the witness, kept across a restart, then two not offered with `dist:widening-unsigned` | W8, W9, W11, F4, W7 | P |
| 292 | `rekey` is run with a table that allows more than the one it replaces and no `--widens`, after a rekey whose table allows less went with a change statement on `--yes` | refused with `dist:widening-unsigned`, and no rotation is stored | W9, W11, R5 | P |
| 293 | A controller holds a `mesh` floor and is handed a floor set whose table allows less with `widens` true, then one whose table allows more, and a PEP reports `install-widened` for each | each is held with `dist:install-widened` open until it is acknowledged, the first shown as a change, not larger, with the note that an install change statement would carry it, the second as a widening with its witness | H13, W8, W9, IS12 | P |
| 294 | A `host` and a `mesh` PEP with a table active are sent a change statement from its policy hash and then a table that allows less with `widens` false and `replaces` that hash, and then that table alone | staged and committed, then `dist:widening-unsigned` with the held table still active | W10, W11, W2 | P R C |
| 295 | A `host` and a `mesh` PEP are sent a change statement whose `widens` is true, one on a first install, one from another policy hash, and one after a widening statement of the same release, and an `agent` PEP is sent a change statement | `dist:bad-format`, `dist:widening-unsigned` twice and `dist:bad-format`, with nothing changed, and `dist:target-mismatch` | W10, W11, V5 | P R C |
| 296 | A `host` and a `mesh` PEP holding an action floor are sent install change statements whose `widens` is true, whose `replaces` is empty, whose `from` is not its `replaces`, whose `set` is `install.ceiling`, whose policy hash is the empty set's, one signed by authority keys only, and a second one for a set that has one staged. An `agent` PEP is sent one, and a `mesh` PEP whose install threshold is 1 is sent one in a message | `dist:bad-format` five times, `dist:unknown-key`, `dist:incomplete`, and `dist:target-mismatch` twice, with nothing staged | IS14, IS2, V5, IS4 | P R C |
| 297 | A `host` and a `mesh` PEP holding an action floor are sent an install change statement from its policy hash, then a floor table that allows less with `widens` false and `replaces` that hash. They hold a fallback policy too and take a narrower one the same way. Then each is sent a narrower floor with no change statement | staged, then `install-applied` with no cause and the new floor held, the same for the fallback policy, then `dist:widening-unsigned` with the floor before it still held | IS15, IS12 | P R C |
| 298 | A `host` and a `mesh` PEP with no floor are sent an install change statement, and with a floor one whose `from` is another hash. With a rated floor each is sent a change statement and then a floor whose `rate` is looser, and then a change statement and a floor whose `widens` is true | `dist:widening-unsigned` twice with nothing staged, then staged and `dist:widening-unsigned`, then staged and `dist:incomplete` | IS15, AF8, V10 | P R C |
| 299 | A `mesh` and a `host` PEP stage an install change statement, restart, and are sent the narrower floor it carries | the statement is still staged after the restart and the floor is applied with event `install-applied` | IS15, IS4 | P R C |
| 300 | A controller holds a `mesh` floor and is handed an install change statement and a floor table that allows less with `widens` false, then a change statement and a floor table that allows more, then a change statement after the set it carries is whole. A PEP pulls | the first is offered at once with the change statement first, shown as a change, not larger, with W8's answer, and the PEP applies it with event `install-applied` and its install id is the expected one with no finding, then `dist:widening-unsigned` with nothing of it stored, then `dist:incomplete` | IS15, W8, H13, F4 | P |
| 301 | `prismpath dist install --kind fallback` is given a `mesh` fallback table that allows less than the one it follows, first with no yes and then with `--yes`, then a table that allows more without and with `--widens` | nothing written and `dist:widening-unsigned` with the comparison shown, then the set sealed with `widens` false and an install change statement beside it, then `dist:widening-unsigned`, then the set sealed with `widens` true and no change statement | IS15, W8, W9 | P |
| 302 | Against a controller whose two `mesh` nodes run one release, `prismpath dist install --kind ceiling` is given a list that drops that release's table, first with no yes and then with `--yes`, then a list that lapses nothing without and with `--yes` | the preview names the release and its two machines, nothing written, then the ceiling sealed, then a preview of zero, nothing written, then sealed | CL5, CL3, IS12 | P |
| 303 | The tool is given a ceiling with no controller state, with a directory that holds none, and with a controller that serves no PEP of the target on the stream, then with `--yes` | the fleet is shown as unknown each time with nothing written, then the ceiling sealed with the unknown preview | CL5 | P |
| 304 | The tool is given a ceiling that lapses two `mesh` nodes with no fallback policy, then once they hold one, then with a release inside it stored at the controller, then offered to them | a warning that they refuse everything, then a warning that names their fallback policy by install `seq` and set id, then no warning and the release named as stored, then as offered | CL6, FB1 | P |
| 305 | `prismpath dist install --kind ceiling --staged` seals a ceiling for a canary node and another node, and its rollout option reaches the controller's inbox with it. Then a staged ceiling lapses the canary node where the controller did not expect it, and `--staged` is given for a fallback policy | the canary node alone is offered it, the other node is offered it once the canary node reports it applied and a record after, then the rollout stops and the other node is never offered it, then a usage error | CL7, CL5, F3 | P |
| 306 | A `host` and a `mesh` PEP commit a release inside their ceiling and apply a narrower ceiling the release is above, and the power is lost after the ceiling is durable and before the lapse. Each restarts, and on Python another is not restarted and ticks. A `host` PEP reconciling a commit with its runtime withdrawn is cut the same way and restarts | the release lapses with `dist:above-ceiling` at the start and at the tick, and the reconciling PEP's held release falls with `dist:above-ceiling` at the tests of C10 and is never installed. No cut leaves a release under a ceiling it is above | CL3, C10, IS12 | P R C |
| 307 | A `host` and a `mesh` PEP whose ceiling no copy holds are sent, with `widens` false, an empty list, a wider list, a narrower list whose `replaces` is the lost list's policy hash, and the lost list with `replaces` empty, then restart, then are sent the lost list naming the lost hash. Another such PEP is sent a narrower list with `widens` true. A PEP whose ceiling is lost is provisioned with an anchor that shares its install keys and restarts. The IS12 table of `install_larger.json` is replayed | `dist:widening-unsigned` four times with the ceiling still lost after the restart, then `install-applied`, then `install-widened` with `dist:install-widened`. The provisioned PEP refuses a release with `dist:install-lost` before and after the restart. Every row answers with its event and cause | IS10, IS12, AF8, OP4 | P R C |
| 308 | A withheld artifact at commit on host. A `host` PEP with a release active, and in the C core a `mesh` PEP, is offered a release whose signed release id covers a `policy.ppt` and a `policy.spiral`, and only the `policy.ppt` is staged and committed. The same table is then sent with a release id over what is staged | `dist:incomplete` and the release active before stays active, then `committed` | C2, E10 | P R C |
| 309 | A `host` and a `mesh` PEP are sent a `policy.core` envelope sealed from a policy manifest, its `meta` naming `manifest_sha256` and `source_sha256`, and an `egress.hosts` envelope of the same release naming `manifest_sha256` and `rules_sha256` | `dist:target-mismatch` for each, after the envelope reads, since neither kind uses them | E11, V4, V5 | P R C |
| 310 | A `host` and a `mesh` PEP are sent a `policy.core` envelope whose `meta` names `rules_sha256`, an `egress.hosts` envelope whose `meta` names `source_sha256`, and a `policy.core` envelope whose `manifest_sha256` is 63 hex digits | `dist:bad-format` each on `host`. On `mesh`, whose scanner skips `meta` (E9), `dist:target-mismatch` | E9, E11, V4, V5 | P R C |
| 311 | A matched floor rule with a stale independent field | release decides, `dist:floor-unable`, event 15 | AF12, AF13 | P R |
| 312 | That rule ten times in one interval | one event 15, count 10 | AF13 | P R |
| 313 | A `cfs` and a `mesh` floor with a spent rate and a failed save | `dist:floor-unable`, EVS event, status flag | AF12, AF13 | P C |
| 314 | A floor rule with no `purpose` | `dist:floor-broad` | AF11 | P |
| 315 | A ceiling lapses a release | `dist:above-ceiling`, `ceiling-triggered` with witness, no notice | CL8 | P R C |
| 316 | A `host` withdrawal fails past `reconcile` | `dist:reconcile-timeout`, status 4, audit events `reconcile-timeout` and `contained`, and the controller finding | C14, C15, C17 | P R |
| 317 | The reset fails, then works | AF13 notice each tick, then status 4 | C15 | P R |
| 318 | An `agent` session will not end past the deadline | killed, status 4 | C15 | P |
| 319 | An `xdp` swap and withdrawal fail past the deadline | floor program, then drop all | C15 | P |
| 320 | A restart midway, and a high epoch statement | the deadline does not move | C14 | P R |
| 321 | A commit in `contained` with and without a widening from empty | refused, then `committed` | C16 | P R |
| 322 | A `host` and a `mesh` PEP provisioned at install trust sequence 2 with an install part hold a fallback policy or an action floor, a release and floor counts, and restart built with the domain they were provisioned with, then with another. They are then given an anchor of the new domain at install trust sequence 1, an anchor with no install part, an anchor of the new domain at 2, sent the set they held at its old `seq` and one at a new `seq`, restarted, and restarted built with the old domain again. A PEP holding a ceiling list and a release goes through the same change, and the first is sent the old ceiling at a new `seq` with `widens` false and true. A PEP whose ceiling is lost goes through two domain changes, and one whose ceiling's blobs are lost through one. A provisioning with a statement staged in the old domain is cut before and after the new record is written. A reader of an `agent` PEP's state in another process, the hook, the egress proxy, the sandbox and the floor of an agent home, and the edge of an `xdp` PEP read their install record before and after the kind is built with another domain | nothing refused, then `refused` with `dist:install-lost`, an install id of zeros, install trust sequence 0 and the counts kept, no install set held, the release still deciding and a release `dist:install-lost`. Then `dist:trust-replay`, refused, provisioned with the counts kept, the old set `dist:seq-replay`, the new one `install-widened`, a start with nothing refused, then `dist:install-lost` again. The held ceiling is lost and a release `dist:install-lost` until the old ceiling comes back, `dist:widening-unsigned` with `widens` false and `install-widened` with it true. The lost ceiling stays lost through every change and start, every start reports it with `refused`, `dist:install-lost` and the ceiling's subject even when only its mark says so (SI7), and a release outside it is `dist:install-lost` and never commits until a ceiling at a new `seq` comes. The cut provisioning holds no old set and stages no old statement. Every reader reads the set before and none after, and the agent home's read is refused by its release with no floor receipt | P4, CL4, IS10, IS6, IS12, K4, H10, SI7 | P R C |
| 323 | An `agent` PEP is sent a `policy.core` that declares the Context Cloud fields and reads `cc_certainty` at a value its information point gives, and one that reads a value the information point never gives. A `gateway` PEP is sent a `policy.core` whose rule names a method class its reading never gives, one that adds a field `tool` its reading does not have, and one that adds `zone_name` | staged, then `policy:out-of-domain` four times, each checked in the domain its own kind builds the policy in | 9.4, V11 | P R |
| 324 | The sealing tool is given a release `policy.core` that adds a field the held `agent` ceiling does not define and one with its grammar, a ceiling with a category an `agent` PEP is not built with, a fallback policy under the held ceiling that adds a field and one that does not, and with `--manifest` and `--ceiling` manifests whose rules are tighter than the ceiling, add a field and allow more, and under a ceiling whose `agent.zones` protects a name a manifest with no zone file and one whose zone file protects it. A controller that holds an `agent` ceiling, and one that holds none, is handed the release that adds a field and the one with the ceiling's grammar | `policy:out-of-domain` with nothing written, then sealed, `policy:out-of-domain` twice with nothing written, then sealed, then sealed, `policy:out-of-domain` and `dist:above-ceiling` with nothing written, then `dist:above-ceiling`, since the whole release is held as the PEP commits it, and sealed. The controller with the ceiling refuses the first with `policy:out-of-domain` and stores the second, and the one with none stores the first | CL4, CL2 | P |
| 325 | A signed policy manifest whose rules declare the Context Cloud fields and read `cc_certainty` is sealed for `agent` and sent to an agent home that follows its stream. An `agent` PEP holding a ceiling that states those fields, and one holding a ceiling that does not, is sent the image. Two images that read `cc_certainty`, one tighter and one looser than a third, are compared with it, sent to an `agent` PEP under a ceiling that is the third, and sent with `widens` false to one whose active release is the third | sealed, the home commits the release and decides under a policy built with the Context Cloud information point, the first PEP applies the ceiling and stages the image, and the second refuses it with `policy:out-of-domain`. The tighter image is not larger, staged under the ceiling and staged with `widens` false, and the looser one is larger, `dist:above-ceiling` and `dist:widening-unsigned` | 9.4, V11, CL4, W1, CL1 | P |
| 326 | A `host` and a `mesh` PEP that hold a ceiling and a release lose both copies of their install record and their marks file (in C the install part and the anchor part on both media), then start | `refused` `dist:install-lost`, frozen, no release commits, and never a start as a PEP that held no install part | SI3, IS10, P1 | P R C |
| 327 | A `host` and a `mesh` PEP whose ceiling was lost by a domain change lose their marks file, before and after a provisioning, then start and are sent a release outside the old ceiling | the ceiling stays lost and the release is `dist:install-lost` | SI3, IS10, P4 | P R C |
| 328 | A `host` and a `mesh` PEP are given an older copy of their install part, and in C of the install part alone, taken while a wider ceiling was held, then the whole older state on every medium with its witness | `refused` `dist:install-lost` and frozen for the install part, the release outside the ceiling never commits. The whole older copy is taken, the limit SI1 names | SI1, SI3 | P R C |
| 329 | A `host` and a `mesh` PEP start over the state of another node of the same anchor, the install part alone and the whole state | `refused` `dist:install-lost`, frozen, every mark set | SI2, SI3 | P R C |
| 330 | A `host` and a `mesh` PEP holding a ceiling at `seq` 2 that replaced one at `seq` 1, and a fallback policy at `seq` 3, lose every copy of their install record and are provisioned with the same install keys, then sent the old ceiling at `seq` 1 and 2, a release outside the held ceiling, and a ceiling at `seq` 3 (N2) | the sequences start at 2 and 3, the old ceilings are `dist:seq-replay`, the ceiling stays lost and the release `dist:install-lost`, then the new ceiling is `install-widened` | SI5, IS6, IS10, IS12 | P R C |
| 331 | A `host` PEP is provisioned in a new state directory, then started over a `dist/` the group can write and over a second medium another user owns, then provisioned again | every directory 0700 and every file 0600, then locked with `dist:floor-lost` and `dist:install-lost`, then the modes set again and unlocked | SI6, Q5 | P R |
| 332 | A `host` and a `mesh` PEP whose ceiling is lost, one whose record is lost, one locked and one held send a beat, and `prismpath dist pep status` reads the first two | beats with cause `dist:install-lost` and subject 3 and 0, `dist:floor-lost`, bit 5, each the same length as a plain beat, and status `frozen` with the lost kinds | SI7, H1, H10 | P R C |
| 333 | A `host` and a `mesh` PEP apply the empty set of the fallback policy and a fallback policy that widens, with the write after the record failing, then are sent the statement again and restarted | the set in force, then `install-widened` or `install-applied` once at the resend or the start, never a `beat` for it | SI8, SF4, IS12 | P R C |
| 334 | A Python `host` PEP is provisioned over a release with each file step of the provisioning failing in turn | the state is `no-policy` after the first failed step, never `active` with the runtime withdrawn | SI7, P5 | P |
| 335 | A `host` and a `mesh` PEP make a record whose counter write fails, then restart and make another | no record sent for the first, and every counter sent is above any sent before | SI9, H3 | P R C |
| 336 | An `agent` home and a `gateway` home that follow a stream decide under a committed release, end the session, and are verified with `prismpath agent verify`, `prismpath gateway verify` and the Rust core evidence example, then with a line changed, a root signed by another key, and an attestation the anchor's keys did not sign | the run sealed with no authority key in the home, verified by all three, then each forgery refused | SI10, RC4, K2 | P R |
| 337 | An `agent` home's floor answers three calls, then a receipt line is edited, the file cut, a line removed and the file removed | the chain verifies, then each change is found by `prismpath agent verify` | SI11, RC4 | P R |
| 338 | An `agent` home's floor spends its rate, then both copies of its rate counts are removed and then damaged | the call after each escalates with `dist:floor-rate`, never allowed | SI11, AF8 | P R |
| 339 | An `agent` home's floor receipt write stops half way, then the next call is answered | the first call refused with nothing spent, the next receipt on a line of its own with the chain whole | SI11 | P |
| 340 | An `agent` home's action floor is replaced in the middle of a session, then the hook and the MCP proxy ask it | each answered by the new floor in its own run, and the file records only answers in force | SI11, AF1 | P |
| 341 | An `agent` home's egress floor allows a host with no rate, then its receipt cannot be written, and the MCP proxy's floor cannot be asked | the receipt names the host, then the tunnel refused and the call refused, never decided by the release unseen | SI11, AF1 | P |
| 342 | An `agent` home that follows a stream answers a call on its action floor and ends the session, then its floor run is verified by `prismpath agent verify` and the Rust core evidence verifier, and so are copies whose attestation the authority keys signed in place of the install keys and whose statement another install key signed | the floor run sealed with the floor's install statement as its attestation and reported verified, then each copy refused | SI10, RC4 | P R |
| 343 | A `host` and a `mesh` PEP that held a ceiling lose both copies of their install record, start, and are provisioned with an anchor carrying no install part, then sent a release outside the ceiling. A second pair lose only their install record with no ceiling held, and a PEP whose state directory is wiped while a witness on a second medium says it held a ceiling, or whose ceiling part is lost, start and are given the same anchor. A third pair hold a ceiling with the record intact, then replace it with another at a higher `seq`, and are given the same anchor each time | the first two refused at provisioning with the same refusal as for a record of another domain, the ceiling stays lost and the release outside it is `dist:install-lost` before and after a restart, never committed. The third pair provisioned each time, as P4 says | P4, CL4, SI5, IS10 | P R C |
| 344 | A `host` and a `mesh` PEP built with a layout that labels a command field are offered a release while they hold nothing, then while they hold only a ceiling, then only an action floor, and each time are told to commit and to roll back. They then hold both and are offered the release. A `host` and a `mesh` PEP built with no such layout hold only a ceiling and are offered the release. A PEP holding both is sent the empty set of each. A PEP holding both and an active release starts with no copy of its action floor, is offered a release, told to roll back, sent a fallback policy, a ceiling and an action floor at a new `seq`, and offered the release again | `dist:bounds-missing` at staging, at commit and at the rollback each time, then staged. The PEPs with no layout stage the release. `dist:bad-format` twice with both still held. Then event `refused` with `dist:install-lost` and the floor's subject, the active release keeps deciding, the offer, the rollback and the fallback policy are `dist:install-lost`, the ceiling and the floor are applied, and the release stages | IS1, IS3, IS6, IS10, AF9 | P R C |
| 345 | A `host` and a `mesh` PEP hold an action floor table, a ceiling that lists it and the release, and the release active. Each is sent a bound pair, a floor of another table and a ceiling that lists only that table, the ceiling first, and another PEP the floor first. Each set alone is sent to a third PEP. The pair is applied again on a PEP cut by a power loss after every count of writes of its apply in turn, and a pair whose ceiling does not list its floor is sent. An `agent` PEP holding bounds over one field set and an active release is sent a pair over another field set. Another PEP stages the floor of a pair and starts with no copy of its ceiling, then is sent the pair's ceiling, and a fourth does the same with a ceiling not signed as a widening | the first set of a pair `staged`, then both applied, the ceiling's `install-widened` first and then the floor's, and the active release lapses with `dist:above-ceiling`. Each set alone is `dist:above-ceiling`, or staged and never applied when it names a pair. After each cut the PEP starts holding both old sets or both new ones. The pair whose ceiling does not list its floor is `refused` with `dist:above-ceiling` for both, with nothing applied. The `agent` PEP applies its pair the same way and then stages a release over the new field set. The pair whose PEP lost its ceiling is applied the same way and the ceiling is held again, before and after a restart. Sent with a ceiling not signed as a widening it is refused, both members with `dist:widening-unsigned`, and the ceiling stays lost | IS16, IS4, IS6, CL3, SI4, IS10 | P R C |
| 346 | An `agent` PEP whose zone protects a function is asked for an Edit to a function the protected one calls, and for an Edit to a function that calls the protected one | `zone_reach` `protected` for both, never `none`, and each escalated by `agent_default` | AF1 | P |
| 347 | An `agent` PEP whose zone protects a function is asked for an Edit that adds a call to it inside a function that reached nothing before the edit | `zone_reach` `protected` from the edit's own text, never `none`, and escalated | AF1 | P |
| 348 | An `agent` PEP is asked for an Edit to a function whose Context Cloud answer is `no` with one unresolved call in its reach | `zone_reach` `unknown`, never `none`, and escalated | AF1 | P |
| 349 | An `agent` PEP is asked for an Edit to a function whose Context Cloud answer is `no` and one other engine disagrees with a call in its reach, first where the reach widened at the other target is not reported clear of the zone, then where Context Cloud reports the disagreement absorbed | `zone_reach` and `cc_certainty` `unknown`, `cc_engine_disagreement` 1 with the disagreeing engine in the evidence, and escalated, then `cc_certainty` `none` kept as evidence with `cc_engine_disagreement` 1 and the engine still in the evidence, `zone_reach` `unknown` with `general_none_not_trusted`, and escalated | AF1 | P |
| 350 | An `agent` PEP is asked for an Edit to a function whose Context Cloud answer is `no` with no second engine, under `policy.cc_engine_agreement` 2 and then 1 | `zone_reach` `unknown` with `engine_agreement` and escalated under 2, then `zone_reach` `unknown` with `general_none_not_trusted` and escalated under 1 | AF1 | P |
| 351 | An `agent` PEP answers `no` for a file from its cache, then the file changes on disk and is not indexed again | `none` from the cache, then `unknown` for the changed file, never the cached `none` | AF1 | P |
| 352 | A `host` and a `mesh` PEP built with a layout that labels a command field and one built with none hold no ceiling and are sent a fallback policy, asked for a request no release decides, sent a ceiling and the fallback policy again, and asked again. A PEP that holds an action floor and no ceiling is asked for a request the floor allows, then holds a ceiling and is asked again. A PEP that holds a fallback policy from before this rule and no ceiling is asked for a request no release decides, and is started again or lapses. An `agent` home that holds an action floor, a fallback policy from before this rule and no ceiling is asked through its hook, its floor, its egress floor hosts, its sandbox floor image and its committed release, then holds a ceiling and is asked again. An `xdp` PEP that holds an action floor and no ceiling is sent a packet to the floor's address, then is sent a ceiling and the packet again | `dist:bounds-missing` with the fallback's subject and nothing held, plain refusal with no basis, the ceiling `install-applied` and the fallback policy `install-widened`, then basis `fallback`. Plain refusal with no basis, then basis `floor`. Plain refusal with no basis, and the runtime is withdrawn to nothing. The hook does not allow, the floor is silent, no floor host and no floor image, and no committed release, then the floor allows with basis `floor`, its host and image are read, the committed release is the fallback set and the hook allows. The packet is dropped, then the ceiling's apply loads the floor and the packet passes by it | IS3, AF1, FB1, X3 | P R C |
| 353 | A `host` and a `mesh` PEP hold a ceiling, a fallback policy, a release inside the ceiling and a staged statement, restart built with another domain and then built with the domain they were provisioned with, with no provisioning between, and start once more. They are then sent the old ceiling and the old fallback policy at their old `seq`, a release outside the ceiling, a ceiling at a new `seq` signed as a widening and the old fallback policy again. The start in the other domain is also cut by a power loss, and in Python and Rust fails a write, after every count of its writes in turn, and the PEP then starts built with its own domain, starts again, loses the first copy of its record and starts once more. The start in another domain is also failed twice in a row, and cut after a fallback policy at a new `seq` was cut. A `mesh` PEP is started built with another domain and the expiry response it was not provisioned with, and `prismpath dist pep status` is run over a `host` PEP with the wrong kind and with a qualification of another domain | the start in the other domain reports `refused` with `dist:install-lost`. Each start back in the PEP's own domain reads the record, holds neither set and nothing staged, and reports `refused` with `dist:install-lost` and the ceiling's subject. The old ceiling is `dist:seq-replay`, the fallback policy and the release `dist:install-lost`, the new ceiling `install-widened` and the old fallback policy then `dist:seq-replay`. After each cut the PEP starts holding both old sets with nothing lost, or neither with the ceiling lost, holds the same after the first copy is lost, never loses its record, and makes no `install-applied` or `install-widened` for a set it forgets. The refused start and `status` change nothing, and the PEP then holds both sets | CL4, IS10, SI4, SI5, SI8, X10 | P R C |
| 360 | An `agent` PEP whose zone file holds a `test_roots` that Context Cloud reports holds and that is bound is asked for an Edit to a test file under its globs | `zone_reach` `unknown` and escalated, since no contract statement allows an edit, and `zone_contract` `none` | AF1 | P |
| 361 | The same PEP is asked for an Edit in production code that adds `import tests.helpers` | `zone_contract` `breaks`, the journal line names `test_roots` as broken by the edit, and every reach question of the edit is asked without it | AF1 | P |
| 362 | An `agent` PEP whose zone file holds a held `test_roots` asks for a function outside the protected reach whose only unnamed call is in a test | Context Cloud answers `no` reverse, using `test_roots`, kept as evidence, and the reading is `unknown` (`general_none_not_trusted`) | AF1 | P |
| 363 | The same with `test_roots` broken by a production import of a test module | `unknown`, exactly the answer without a contract, with the statement named broken on the journal line | AF1 | P |
| 366 | A held statement whose binding digest no longer matches the disk (a test file changed and not indexed again) | the agnostic answer, the statement named `unbound` and handed to no question | AF1 | P |
| 367 | A contract naming a statement this Context Cloud does not know | the agnostic answer, the statement named `unchecked` and handed to no question | AF1 | P |
| 370 | A `host` PEP is sent a commit with a delay of 120 milliseconds, asked 119 milliseconds later and again at 120, and asked by another entry point after the time has come. Another is sent a delayed commit whose release expires inside the delay, and a delayed commit for a release that is not staged | not active at 119 and active at 120, and active after the next entry point. The expired release is dropped and a commit for it is `dist:not-staged`, and the one that is not staged is `dist:not-staged` at once | B8, C3 | P R |
| 371 | A PEP whose trust store holds the authority keys A, B and C at a threshold of 2 is sent a release signed by A and B, and one signed by all three | accepted twice | S4 | P R C |
| 372 | The same PEP is sent a release signed by A alone, and one signed by a key it does not hold alone | `dist:below-threshold`, `dist:unknown-key` | S4, S5 | P R C |
| 373 | The same PEP is sent a sealed container that holds A's entry twice | `dist:bad-format`, since no key counts twice and a repeated key id is refused before any signature is read | S2, S4 | P R C |
| 374 | The same PEP is sent a release signed by A and a key it does not hold, and one signed by A, B and a key it does not hold | `dist:below-threshold`, accepted | S3, S4, S5 | P R C |
| 375 | The same PEP is sent a release signed by A and B with a bad signature by C, and one signed by A with a bad signature by C | accepted, `dist:below-threshold` | S3, S4, S5 | P R C |
| 376 | The same PEP is sent a rotation that adds D and sets the threshold to 3, signed by A, B and D, one signed by A and D, one signed by A and B alone, one that sets 4 and is signed by A, B and D, one that sets 5, then a release signed by two keys and one by three under the store the first one leaves | accepted, `dist:below-threshold`, `dist:rotation-invalid`, `dist:rotation-invalid`, `dist:bad-format`, `dist:below-threshold`, accepted | O2, O5, S4 | P R C |
| 377 | A `host` and a `mesh` PEP whose action floor has a rate of one override in a window spend it, then both copies of the rate counts are removed and then damaged, and the call after each is asked. A rate book written by the Python PEP, with its `answers` and `open` members, is read by the Rust PEP, and the book the Rust PEP wrote is read by the Python PEP | the release decides the call after each loss, never the floor again. Each runtime reads the other's book to the same counts and finds the same rate spent | SI11, AF8 | P R |

Cases 371 to 376 are the authority threshold (S4, O5). The C core holds the threshold in its trust store and counts
it as the others do. Its anchor reader takes a `threshold` of 1 to the number of keys and at most 4, its rotation reader
takes the optional `threshold` member under O5, and it reports the same three causes. Its durable trust part writes the
threshold only above 1, as a last four byte count, so a store at 1 keeps the bytes it had. A part that holds a count it
cannot reach does not read, and the PEP then holds its trust store as lost.

Cases 346 to 351 are what reaching a zone means (AF1). Cases 326 to 341 are the state integrity of section 21.8, and each
stays on the open list until every implementation its row names has its tests. The trace test keeps them on an open cases list that only shrinks, and a case leaves it when every implementation its row names has tests for it.

## 21. The action floor, the fallback policy and the ceiling

Refusing is not always the safe answer. On a spacecraft, an industrial controller or a medical device, a
PEP that refuses everything when its policy lapses also refuses the command that enters safe mode and the
commands that recover a vehicle out of contact. The engineer who installs PrismPath on a resource defines
the bounds that resource runs within, and the policies of the process owners decide inside those bounds.
This section defines three bounds. The action floor is what is always allowed, or always sent to a
person. The fallback policy is what a PEP decides under when it has no release. The ceiling is what no
release may allow. The engineer signs all three with install keys, all three are per target, and nothing
the authority signs changes any of them. Every target kind has them. A PEP takes no release until it holds
an action floor and a ceiling (IS3), and one that holds no fallback policy refuses as before.

The owner decided these on 2026-11-23, and the rules below carry them out. Every kind takes install
statements. An install statement can change over the transport on a stream whose install threshold is 2
or more, and only by provisioning otherwise. A widening of an install set stands out and is acknowledged.
A floor allow records what the release would have decided, and the engineer may sign a rate for it. The
fallback policy decides while a PEP is `locked`. A cFS core run has one case per basis.

The owner decided on 2026-12-04 that a policy cannot be checked as inside its bounds unless the PEP holds
both an action floor and a ceiling. So a PEP refuses every release until it holds both, neither can be
withdrawn, and losing either one freezes the PEP. The fallback policy stays optional (IS3, IS6, IS10).

This section leans on the reading domain and the table order of section 9.4 and on cause 160,
`policy:out-of-domain`, which the widening change brought.

Two notes on words. Everywhere else in this spec the floor is the sequence floor of section 6, and the
bound defined here is always written **action floor**. The fallback policy is not a safe state. A
machine's safe state is physical, such as a mower that has stopped, and a machine can be in it with a
release active. The fallback policy is only what decides when no release does.

### 21.1 The install statement

**IS1.** An install statement is a sealed envelope (section 4) whose `artifact` is an install kind. They
are `install.floor`, `install.fallback`, `install.ceiling`, `install.trust` and `install.change` (IS14). For the first three the
body is one artifact a release of the target kind holds, and `meta` names that artifact in `as`.
`targets` names exactly one kind and `stream` is the stream of the PEP it is for. `policy_sha256` is the
policy hash of the set and `release` is the release id of E10 taken over the `[as, body_sha256]` pairs of
the set. For the list of a ceiling (CL1) `policy_sha256` is the SHA-256 of the list. `replaces` and
`widens` are the signer's honest statement about the set this one follows (IS12).
`expires` is 0 (E5, X4). `seq` is the install sequence of that install kind on that stream. It is the
engineer's own count and has nothing to do with the floor of section 6. Any other value is
`dist:bad-format`. An install set is every statement that shares the install kind, the stream, the `seq`
and the release id, and it holds exactly the artifacts IS3 gives its kind. The one exception is the
empty set of the fallback policy, a single `install.fallback` statement whose `as` is `none`, whose body
is empty and whose `policy_sha256` is 64 zeros. It withdraws the fallback policy (IS6). An action floor
and a ceiling have no empty set, and an `install.floor` or an `install.ceiling` whose `as` is `none` is
`dist:bad-format` at the PEP, the sealing tool and the controller. The set id is the SHA-256 of the envelope ids of
the set, sorted, as raw bytes. It covers `meta`, which the release id does not, so it is the name a
record and an acknowledgement use for a set (H10, H13). The `meta` of an install kind also carries the members section 3 gives the artifact that `as` names,
such as `fields`, `counts`, `wcet_cycles`, `qualification` and `packing` for a `policy.ppt` and
`flow_sha256`, `names_sha256` and `qualification` for a `net.edge`, because the check of that artifact
reads them. Every reader reads `as`, `layout`, `command`, `rate`, `answer_rate`, `pair_seq` and `pair_release` of an install kind (IS16), the `mesh` and
`cfs` readers too, and those two skip the rest as E9 says.

**IS2.** An install statement is signed by install keys, which are the keys a PEP holds in the role
`install` (K4). The anchor brings the first ones with the install threshold (P4). There are 1 to 4
install keys, and the install threshold is from 1 to their number. S4 counts an install statement against
the install threshold and never against the authority's. A stream whose install threshold is 1 takes
install statements by provisioning only (IS4). The two roles are strictly apart. An install key signs
install kinds and nothing else, and an authority key never signs an install kind. So a release, a
widening statement, a revocation or a rotation signed only by install keys is `dist:unknown-key`, and so
is an install statement signed only by authority keys. No key is ever held in both roles (O4, IS11). An
anchor that holds one key in both roles, or whose install key is the PEP's instance key, is refused at
provisioning, as K2 refuses its like.

**IS3.** Every target kind takes install statements. A PEP holds an action floor and a ceiling, and may
hold a fallback policy. Until it holds both an action floor and a ceiling it refuses every release, at
staging once V1 passes, at commit and at a rollback, with `dist:bounds-missing`, and a release it already
runs keeps deciding. A PEP whose layout labels no command field cannot hold an action floor (AF9), so it
needs only a ceiling, because a floor rule there could name no one action. The rule covers the fallback
policy and the action floor too. Until a PEP holds a ceiling, or knows the one it held is lost (IS10), it
refuses a fallback set and an install change statement of one with `dist:bounds-missing`, a fallback policy
it holds does not decide and an action floor it holds allows and escalates nothing, so it keeps plain refusal
(X3). A PEP whose layout labels no command field still needs its ceiling for this. Every decider that reads the
PEP's state from another process holds to the same rule, the `agent` hook, its egress and MCP proxies and its
sandbox profile, the `gateway` and the `xdp` edge, and the runtime is never handed a fallback policy that does
not decide. On `xdp` the edge loads a held action floor only once the first ceiling is applied, and that apply is
its runtime step. A PEP with no fallback
policy keeps plain refusal (X3). The form follows
the kind. A set for `host` is a `policy.ppt`, with a `policy.spiral` when it declares packing. A set for
`agent` is a `policy.core` and an `egress.hosts`, with an `agent.zones` when zones are declared. A set
for `gateway` is a `policy.core` and a `gateway.routes`. A set for `xdp` is a `policy.core`, a
`net.dests` and a `net.edge`. A set for `mesh` is a `policy.ppt` and one for `cfs` a `cfs.table`. Two
things differ from a release. An action floor never holds an `agent.zones`, since a zone protects and a
floor only allows, and one that does is `dist:bad-format`. A ceiling for a kind that cannot decide is a
policy list (CL1). HOLD is still for `mesh` and `cfs` alone (X6).

**IS4.** An install statement always arrives by provisioning (P4). It also arrives in an `install`
message, a `stage` of an install kind, on a PEP whose install threshold is 2 or more. On a PEP whose
install threshold is 1 an install kind in a message is `dist:target-mismatch` whatever its signatures. A
message travels as any sealed envelope does, in the transfers of the frame binding and in the `offers` of
the HTTP binding, so there is no new frame. A PEP applies an install set when every statement of it has
passed IS5 and the set is whole, and it needs no `commit`. Until then the PEP stages each statement as
G1 stages an envelope, durably, with `stage-ack` and event `staged`, whose subject byte names the install
kind (H10). Bit 7 of `status` stays for a release. A set at a higher `seq` of the same install kind
replaces the staged one as G2 says, and one at a lower `seq` is `dist:seq-replay`. A staged statement
survives a restart, as a staged envelope does. A set is whole when the release id the PEP
computes by E10 over the statements it holds is the signed `release`. At apply the PEP holds the set to
the ceiling it holds at that moment (CL3), as C3 holds a release at commit, since a ceiling may arrive
while the set is staged. A set that is not inside it is dropped with `dist:above-ceiling`. That is what settles an artifact
the kind needs only sometimes, such as an `agent.zones`. A PEP applies a set on its own. There is no
group commit for install sets (F3), so a fleet can be mixed while a set spreads, and the install ids show
it. The set is durable before the PEP reports its event (IS12), and a
refusal reports `refused` with its cause. A PEP stages at most one set per install kind, inside the
artifact bounds of its kind. Until a set is applied the PEP decides under what it held, and no part of a
PEP reads a mix of two sets. A `commit` or an `abort` that names an
install set changes nothing.

**IS5.** A PEP checks an install statement with the verifier it has, in the order of V1, with these
differences. V3 counts install keys against the install threshold (IS2). V5 takes an install kind on the
PEP's own stream as one the PEP uses, subject to IS4, and holds the body to the artifact bound of the
kind, or to the trust bound for a policy list and an `install.trust` (E6). V6 applies T3 where the PEP
has a clock, and an install statement never raises the time floor (T1, V13), so install keys cannot
expire a release. V7 does not apply, because the authority's revocation list is never read against an
install kind (IS7). V8 is IS6, or IS11 for an `install.trust`. V10 holds the statements of one set to one
stream, `seq`, policy hash, release id, `replaces`, `widens`, `rate` and pair (IS16) (`dist:incomplete`). V11 is the
check section 3 gives the artifact that `as` names, with a derived artifact compiled from the other
bodies of its own set, then the narrowness of an action floor (AF9), and then the ceiling (CL3). The
empty set of the fallback policy has no check beyond IS1. V12 is IS12. On `mesh` and `cfs` the C core checks an
install statement in the one pass it checks any sealed envelope in, and the one new format it reads is
the bounded canon/2 list of a policy list or an `install.trust`, which is the shape of a revocation list.

**IS6.** A PEP keeps one install sequence for each of its action floor, its fallback policy and its
ceiling, and nothing lowers one. It takes a set only at a `seq` above the one it holds for that install
kind. A lower `seq`, or the same `seq` with another set id, is `dist:seq-replay`, and the same statement again
changes nothing. An action floor and a ceiling are replaced at a higher `seq` and never withdrawn. The
empty set of the fallback policy (IS1) at a higher `seq` withdraws the held fallback policy, and the PEP
then holds none at that `seq`. A newer set is how a superseded set is kept from coming back to a PEP that
took it. The numbers need
not be consecutive, since each set replaces the one before whole. A provisioning follows the same rule,
and one that brings no set of an install kind leaves the held one in place. The anchor carries the
install trust sequence its install keys stand at (P4). A provisioning whose install trust sequence is
below the PEP's is `dist:trust-replay`, and one at the same number must bring the same key set. A provisioning with a higher install trust sequence may bring another key set. Every key it leaves out
is retired, and the install trust id becomes the fingerprint of that anchor (IS10). It starts the install
sequences again only when its key set shares no key with the held one, so that no statement signed under
the old set verifies again. Such a provisioning also drops every held set it does not bring, since
nothing the PEP then trusts signed them. A set that was lost (IS10) comes back only at a new `seq`. That is the recovery from install keys in the wrong hands. A
`locked` PEP still takes install statements, because its install record is kept apart from the store it
lost (IS10).

**IS7.** The two chains never touch. A `trust.rotation` adds a key in the role `authority` only, and one
whose `retire` names an install key is `dist:rotation-invalid`. A `trust.revocation` whose `keys` holds
an install key id does not revoke that key, and its `envelopes` and `policies` are never read against an
install kind. The sealing tool refuses to write, and a controller refuses to store, a revocation list
that names an install key id. An `install.trust` never adds, retires or revokes an authority key. Neither
chain waits for the other. A PEP behind on the authority's trust chain is still offered install
statements, and a PEP behind on the install trust sequence is still offered releases (F6).

**IS8.** A controller holds no install private key. It holds the install keys of each stream it serves,
runs the verifier of IS5 on every install statement it is handed, refuses to store one that fails, and
offers the rest subject to H13. It offers a PEP the install trust statements it lacks, in order, before
any install set, and reads what the PEP lacks from its state record (H12). At P2 step 4 the PEP prints
the envelope id of each install statement beside the fingerprint of the anchor, and at step 5 its install
id (H10) is enrolled. The `provisioned` audit event of P3 and every `install-applied` and
`install-widened` event name the envelope ids of the install statements the PEP then holds.

**IS9.** A PEP that has ever held an install statement refuses the older signed forms of section 17 on
every stream with `dist:legacy-refused`, whether or not it has committed a release (L2). An older form
knows none of the three bounds. The PEP keeps this as a mark in its anchor part, outside the install
record, and sets it before it applies its first install statement. So a lost install record does not
reopen the older forms, and no later provisioning does.

**IS10.** The install record is the install keys with their threshold, the operator keys (OP1), up to 8
retired install and operator key ids, the install trust sequence, the install trust id, the three install
sequences, the set id and envelope ids of each held set, and the rate counts of AF8. The install trust id is the
envelope id of the latest `install.trust` the PEP applied since it was last provisioned, or the
fingerprint of that anchor when it has applied none. A PEP keeps
the install record and the held statements apart from the store Q5 can lose, and keeps two copies of the
record, which is under 1,024 bytes, on two media where it has them. On a `mesh` node the second copy is
in a second NVS partition, on `cfs` in a Critical Data Store area apart from the file, and on a host on
a second file system where the deployment gives one. A PEP with one medium only keeps both copies there,
and one loss of that medium takes both. It is then a PEP with no copy of its install record that reads,
as the end of this rule says. At every start the PEP checks that each held statement is the one its
install record names and that each body has the signed hash. It does not check the signatures again,
since a key retired later does not remove what it signed (AF3). A PEP may keep more than one copy of a
statement and uses the first copy that passes. When none passes, the set is lost. The PEP reports event
`refused` with `dist:install-lost` and leaves the set out of its install id (H10). A lost
fallback policy leaves the PEP deciding as one that never had it. A lost action floor or a lost ceiling
does not fail open. The PEP keeps the release it has, which was inside both when it was committed, and
stages, commits and rolls back nothing, with `dist:install-lost`, until it holds the lost one again. While
the ceiling is lost the action floor and the fallback policy are frozen too, and the PEP takes no install
set but a ceiling, since it has nothing to hold one inside. While only the action floor is lost the
fallback policy is frozen, and the PEP takes no install set but an action floor or a ceiling. It knows it
had a ceiling by a mark in its anchor part, beside the mark of IS9, and it had an action floor when its
install sequence for the action floor is above 0 and it holds none, since nothing withdraws one (IS6). No provisioning
clears the ceiling mark, one whose key set shares no key with the old one included, so a record lost after such a
provisioning still reads as a lost ceiling. That provisioning itself starts the install sequences again under the
new keys (IS6), so the first ceiling it is then sent is a first ceiling (IS12). A PEP with no copy of its install record that reads, or whose witness does not hold the copy it reads (SI3),
holds no install set, reports `dist:install-lost`, takes no install statement by message and no release
until it is provisioned, and keeps deciding under the release it has. A PEP never decides under a body it
cannot verify.

**IS11.** An install trust statement is a sealed envelope with artifact `install.trust`. Its `stream` is
the PEP's stream, `targets` is written and not checked, as on `@trust` (V5), `policy_sha256` and
`release` are 64 zeros, `replaces` is empty, `meta` is empty and `expires` is 0. `widens` is `true` when
the statement adds a key of either role or lowers the threshold, and `false` otherwise. A PEP computes this itself and refuses a wrong `false` with `dist:widening-unsigned`. `seq` is the install trust
sequence, taken only at exactly one above the one the PEP holds, as R1 takes a trust statement, and any
other is `dist:trust-replay`. The body is this canon/2 document.

```json
{"encoding":"canon/2","format":"prismpath.dist-install-trust/1","keys":["<64 hex digits>"],
 "operators":["<64 hex digits>"],"threshold":2}
```

`keys` is sorted and holds 1 to 4 public keys, and a longer list is `dist:too-large`. `threshold` is from
1 to the number of keys. `operators` is sorted and holds 0 to 4 operator keys (OP1). The statement is accepted only when it is signed under the
install key set as it is now, at the threshold as it is now, and by every key it adds, which is the rule
of O2. An added operator key signs too, so it is shown to be held. Fewer signatures by current keys is
`dist:unknown-key`, and a missing signature of an added key is `dist:rotation-invalid`. A sealed envelope holds four signatures (S2), so a statement that would need
more, such as one that adds a key to four keys at a threshold of 4, cannot be sealed. The engineer makes
such a change in two statements, the first of which drops a key or lowers the threshold. An install key
or an operator key the new statement leaves out is retired. A signature by a retired key never counts
again (S5) and a retired key is never added again in any role (K4). When a ninth key is retired the
oldest id is forgotten, as in K5. A key the statement adds is never the PEP's instance key, a key the
trust store holds or has retired, or a key id on the revocation list. A key it adds to `keys` is never an
operator key, a key it adds to `operators` is never an install key, and no key is in both lists. Each is
`dist:rotation-invalid`. The statement is applied as soon as it verifies,
durably before its event. It is the rotation, the revocation and the withdrawal of the install role in
one statement, and a statement that lowers the threshold to 1 closes the stream to install messages.

**IS12.** A widening of an install set stands out. The signer sets `replaces` to the policy hash of the
set this one follows, or leaves it empty for the first, and sets `widens` to `true` when the set allows
or escalates more than that one, by the order of section 9.4. A first action floor and a first fallback
policy widen. A looser `rate` or a removed one widens, and every PEP can compute that. The comparison is of the
answers a PEP would give after the overlay of AF1, so a floor that overrides a zone the one before did
not is larger whatever else it drops. A list that holds a hash the one before did not is larger, and a
small PEP compares two lists itself. A first ceiling
does not widen and a ceiling that allows more does. The empty fallback policy does not widen. A PEP that can decide computes all of it, and refuses a set
it computes as larger whose `widens` is `false` with `dist:widening-unsigned`. A PEP that cannot decide,
which is `host`, `mesh` and `cfs`, takes `widens` `false` only when `replaces` is the policy hash of the
set it holds, and refuses any other with `dist:widening-unsigned`. A `host` and a `mesh` PEP also
compare bytes, as W2 does. A table that is not byte for byte the one of the set it holds is larger, and
they refuse it with `dist:widening-unsigned` when its `widens` is `false`. Only a `cfs` PEP takes the
signers' word beyond the `replaces` test, and for `cfs` the comparison is the duty of the sealing tool
and the controller (H13). On `host` and `mesh` an install change statement stands in place of the byte rule
for the table of an action floor or a fallback policy (IS14, IS15). A widening is a set that extends or
enlarges what the PEP allows, and only that. A set that widens is applied on its install signatures with event
`install-widened` and cause `dist:install-widened`. Every other set is applied with event `install-applied`.
So a narrower ceiling is no widening and a ceiling that holds a hash the one before did not is one. A ceiling that the PEP's active release is above narrows, and
it is applied with event `install-applied` whatever lapses after it. The release then lapses as CL3 says, and the
`lapsed` or `fallback` record that follows names `dist:above-ceiling`, so the lapse stands out on its own. A PEP
whose ceiling is lost (IS10) cannot tell what the lost one allowed. Every ceiling it is sent then counts as
larger, a narrower one too, except a resend whose bodies are byte for byte the ones the install
record names for the lost set. That resend is taken with `widens` `false` only when its `replaces` is the policy
hash the record names for the lost set, on every kind. Any other ceiling needs `widens` `true` and stands out. The
PEP keeps the lost set named in its record until a ceiling replaces it, and a provisioning that keeps the install
sequences keeps it lost (P4, IS6). A held PEP
takes a set that widens as any PEP does (X9), and the widening waits for its acknowledgement all the same (H13).

**IS13.** An install provisioning brings install statements and no anchor. It is how the engineer
replaces an action floor, a fallback policy or a ceiling on a PEP whose install threshold is 1, by the
channel of P2 step 3. Each statement is held to IS5 and IS6 as any install statement is, and the set is
reported with the event IS12 gives it. P3 does not apply. The trust store, the trust sequence, the floor
of section 6, the time floor, the epoch id and the PEP's state stay as they were, and a `locked` PEP stays
`locked`. It may carry an `install.trust`, held to IS11, that removes an operator key, which is how the
engineer takes one back on a PEP whose install threshold is 1. It is written to the audit log as a
provisioning.

**IS14.** An install change statement is a sealed envelope with artifact `install.change`. It says that an
action floor or a fallback policy replaces the set before it and allows nothing more. It is signed by the install
keys at the install threshold, as every install statement is (IS2), and never by the authority keys, because
install sets are the engineer's. Its `stream`, `targets`, `seq`, `policy_sha256`, `release`, `replaces` and
`widens` are those of the set it carries, `expires` is 0, `meta` is empty, and the body is this canon/2 document.

```json
{"basis":"prismpath.table-compare/1","encoding":"canon/2","format":"prismpath.dist-install-change/1",
 "from":"<policy hash>","set":"install.floor"}
```

`set` is `install.floor` or `install.fallback`, `from` is the policy hash of the set it replaces, and `basis`
names the comparison the statement rests on, the table comparator of W8 in this version. A statement whose `set`
is `install.ceiling` is `dist:bad-format`, since a `host` and a `mesh` PEP compare two policy lists themselves
(IS12) and narrowing a ceiling is never a widening. So is one whose `from` is not its envelope's `replaces`, whose
`replaces` is empty, whose `widens` is `true`, or whose policy hash is the 64 zeros of the empty set, because a
first set and a set that says it widens are widenings and the empty set never needs one (V11). Only `host` and
`mesh` take the kind, as they alone take `trust.change` (V5), and on any other kind it is `dist:target-mismatch`.
A PEP whose install threshold is 1 takes one by provisioning only, as IS4 says of every install kind. The
statement is not a member of the set. The release id and the set id are over the set's own statements, and a set
carries at most one change statement, so a second one for the same set is `dist:incomplete` (V10). V8 is IS6
against the install sequence of the kind `set` names, read once V9 has checked the body. A statement at or below
that sequence is `dist:seq-replay`, and the same statement staged again changes nothing.

**IS15.** On `host` and `mesh` an install change statement stands in place of IS12's byte rule for the table of
the set it carries. It is staged before that set, durably, with event `staged` whose subject byte names the set's
kind, and it survives a restart as a staged statement does (IS4). One staged on a PEP that holds no set of that
kind, or whose `from` is not the policy hash of the held set, is refused with `dist:widening-unsigned`. When the
set is whole the rule is held again against the set the PEP holds then (IS4). A set whose `widens` is `false`,
whose `replaces` is the held set's policy hash and whose table is not byte for byte the held one is then applied
with event `install-applied` and no cause, and it waits for no acknowledgement (H13). The PEP compares nothing
more than IS12 does, and everything IS12 compares beside the table still counts. A looser `rate` or a removed one
widens (AF8), a floor whose `layout` or `command` is not the held floor's is larger, and so is a set that does not
hold the same artifacts as the held one. Each is refused with `dist:widening-unsigned` when `widens` is `false`.
A set that does widen goes as IS12 says, with `widens` `true`, event `install-widened` and an acknowledgement. The
sealing tool and the controller do what W9 says of a release, for the install keys and the engineer.

1. The sealing tool compares an action floor's or a fallback policy's table on `host` and `mesh` with the table of
   the set it follows by W8 and shows the engineer the answer and its witness. For a table W8 finds not larger,
   with nothing else IS12 counts larger, it signs the install change statement with the install keys only after
   the engineer says yes, at the terminal or with `--yes` for a script, and seals the set with `widens` `false`.
   Without a yes it signs nothing. For a table W8 finds larger or cannot decide it writes no change statement,
   and the engineer seals the set with `widens` `true` on purpose.
2. The controller compares the same tables by W8 and shows the set as a widening, as a change, not larger, or as
   neither for a renewal, with W8's answer and witness (F4). It offers the change statement before the set, and
   refuses to store a set whose change statement W8 does not bear out, or that IS12 finds larger beside its table,
   with `dist:widening-unsigned`, dropping the statement with it. It refuses a change statement handed after the
   set it carries is whole with `dist:incomplete`, because a PEP stages it first.

The PEP cannot check what W8 found, so it takes an install change statement for the signature of the install keys
and no more, which is the trust IS12 already gives them on `cfs`. A PEP reached by a set whose change statement W8
would not bear out applies it unseen by any event, and what shows it is its install id, which the controller does
not expect (H12).

**IS16.** A bound pair. An action floor and a ceiling may be sent together as one signed change, a bound pair.
The owner decided on 2026-12-04 that this is how a PEP of `agent`, `gateway` or `xdp` moves to another field set,
since a floor needs a ceiling it is inside and a ceiling must hold the held floor (CL1, CL3), so neither can move
first. Every kind takes a pair. Every statement of the pair's ceiling carries in its `meta` `pair_seq` and
`pair_release`, the `seq` and the release id of the pair's floor, and every statement of the floor carries those of
the ceiling. Both members or neither are there, they are on no other install kind, and anything else is
`dist:bad-format`. V10 holds them alike across the statements of a set.

1. The PEP stages each set of a pair as IS4 stages a set, and a set of a pair is never applied alone. V11 holds the
   floor of a pair to AF9 and leaves its scope check of CL4 and its ceiling check of CL3 for the apply. When both
   sets are whole and each names the other, the PEP applies the two as one unit or neither.
2. At the apply each set is held to IS6 against its own install sequence, to IS10 as if it came alone, and to IS12
   against the set of its kind it replaces. The ceiling is held to the held fallback policy and the floor to the
   pair's ceiling (CL3, CL4), never to the held ones. When either is refused, both are dropped and each reports
   `refused` with that cause. A pair that becomes whole while the ceiling is lost is applied when its ceiling is
   signed as a widening and its floor is inside that ceiling, and it restores the lost ceiling (IS10). By message only a
   pair whose floor was staged before the loss can become whole that way, since a floor sent while the ceiling is lost is
   `dist:install-lost` (IS10), so a pair sent whole after the loss leaves its ceiling staged and never applied.
3. One write of the install record names both sets and both install sequences, with both owed events (SI4, SI8).
   So at every step, a power cut included, the PEP holds both old sets or both new ones, and never a floor outside
   its ceiling. The ceiling's event comes first, then the floor's, each the one IS12 gives it.
4. A release the PEP runs that is outside the new ceiling lapses as CL3 says, and a staged or a kept one is held to
   it by CL2.

A set at a higher `seq` of either kind replaces the staged set of its kind as IS4 says, and a set of a pair whose
partner can no longer come stays staged until it is replaced. The sealing tool writes a pair and holds the floor to
the pair's ceiling before it signs, and a controller holds the floor of a pair to the pair's ceiling and not to the
one it holds for the stream.

### 21.2 The action floor

**AF1.** A PEP that holds an action floor asks it first on every request, in every state. Each part of
the PEP that decides asks the floor's own artifact before the release's. The hook and the MCP proxy ask
the floor's `policy.core`, the egress proxy the floor's `egress.hosts`, the gateway the floor's routes
and policy, and the XDP program the floor's edge table. An `agent` home compiles its running sandbox
profile from the policy in force and the floor's together, so the sandbox never blocks what the action
floor allows. A zone yields to the action floor only where a floor rule names it. The reading of an `agent` call
carries `zone_reach`, which is `none`, `protected` or `unknown`, and from this version `zone_name`, the
one `agent.zones` name the call reaches. `zone_name` is empty when the call reaches none, and when it
reaches more than one `zone_reach` is `unknown`. A call reaches a zone when its change can alter what the zone's code
does through calls, because the change calls into the zone or the zone calls what it changes. Data flow is outside
the reading. A value the zone's code is handed or reads, such as a setting another function returns, is not read,
except that a store into a module's or class's attribute reads `unknown`. The reading is taken from the edit itself by
an allowlist. Every node and name of the code it reads must be of a kind with a stated rule, any other kind reads
`unknown`, and names are resolved through the scopes as Python resolves them. Lines are counted as the parser counts
them, and every added line is read with the whole statement around it, so an argument on an unchanged line of a changed
call is read. A def or class at module or class level that the edit removes, renames, or adds under a name bound another
way reads `unknown`, as does any other change outside every function. A name an import or def binds stands for one
function only when its module binds it once by a def or class and nothing may rebind it, and otherwise it is a value.
Code may run some functions without naming them. These are every special method, every method named `keys`, `items`,
`get`, `mro`, `send`, `throw`, `close`, `write` or `flush`, every generator and coroutine, every function a class
binds under a special name, every decorated function and its decorator, and every method of a class with a base
outside the project that is not a builtin type. Context Cloud also holds every function read as a value anywhere in
the project, every one a lambda names, every one imported in a class body or under another name, and every def,
class or module whose own code holds a lambda or a generator expression, since Python can bind a value to a special
name the index never sees, and anonymous code runs whenever its value is called or iterated (a computed `setattr`, `globals()`, `locals()`, an assignment
expression in a class body, a dict handed to `type`). Reflection or code run from a string anywhere in the project
reads `unknown` (`dynamic_code`) by an allowlist: a file is free of it only when every builtin, special, frame and
outside name it reads, every name an import of any module spells, every `match` keyword and every text it holds
is on a closed list, every outside chain names only what the listed module itself gives (never a module it imports or
a mutable value it holds), and it stores into no outside state. A startup file anywhere in the project, or a project
module that shadows a standard library module, reads `unknown`. A name a text
spells, a `match` class pattern's keyword and a private method's mangled name are read as values. Every node kind of
the running Python has a stated rule of the walk, and a file that holds one with none reads `unknown`. An import of project code anywhere in a reach runs that module's top level code, and a class statement runs
its body, so both are walked. A call that looks its function up by name on an object or a module may run every
function of that last name, since the object may be of another class than the code names (`__new__`, a metaclass, a
store into `__class__` or `__bases__`, `cast` or a wrong annotation) or the module replaced in `sys.modules`. Context
Cloud holds all of them in both directions of the walk, so a
forward `no` also means no such function reaches the zone. Outside code may run any method of a value it is handed
or that global state holds, or look a function up by a name in a text, so a call of outside code, given an argument
or not, reads `unknown` unless the code is on a stated list known to run only those functions and the functions
handed to it, held by probes that run every name of it on the running Python against objects whose plain methods
record a call (`json.load`, `input` and `pathlib` are not on it). When every question the rules put is answered `no`,
while every file those answers rest on is the version the index holds, that is Context Cloud's general reading of
`no`: it found no call the edit adds or changes, and no function the edit changes, that reaches the zone along a call
Context Cloud follows, through a function code runs without naming it, through a function handed on as a value it
sees, or through a name it cannot resolve. PrismPath does not allow an edit on that reading. Each round of review
found edits it answers `no` that do reach the zone, so the answer is kept as evidence (`cc_certainty` `none`) and
`zone_reach` reads `unknown` with the reason `general_none_not_trusted`. `zone_reach` reads `none` in exactly two
ways. The edit leaves the source text identical, when the old and new texts, decoded as Python decodes source (the
coding cookie and the BOM), are the same text character for character. Any other difference, a blank line, spacing or
a comment included, goes to the general reading, since a program can read its own line numbers and its own text. A
text whose cookie names any codec but UTF-8, that does not decode, or whose encoding line the edit changes reads
`unknown`. Or the edit is confined to the test roots of a held
test_roots statement, which the contract profiles add. Every other answer is `unknown`, as for an unresolved call in the reach of a forward `no`, any unresolved call not tied to outside code in
the zone's own reach, a construct or call that may run an implicitly run function that reaches the zone, an import in
a function of project code, a name the index does not hold, an engine that disagrees about a call whose other target
leads the widened reach to the zone, a `no` whose digest of every indexed file is not the index's own, any
indexed file that changed since it was indexed (a `no` rests on every one), and a Python file of the project's packages the index does not hold. These limits remain.
Data flow is not read. Outside code that keeps a value it was handed and calls it later (a registered handler, an
`atexit` or signal callback, a weak reference's finalizer) is followed only as far as the function value rule sees.
Outside code that imports project code on its own is not read. A function held under a field whose name is a method
of a builtin type is taken to be that method. A module of the stated pure list that the project replaces or patches is
still taken as pure. Git and the other writers that do not hand the information point the new text are not read. Under
`policy.cc_engine_agreement` of N a `no` needs N engines that agree across its reach. An engine that names another
target at a call site of a `no` answer's reach, or several targets of which some are not Context Cloud's, adds each
such target inside the project as one more possible edge. A target that is a method makes the answer `unknown`,
since what runs may be an override below the class the engine names, or a function of any name bound to the method's
name in a way that leaves no trace in the index. Context
Cloud walks on from them at `unknown` with the same rules and checks the call sites of the new reach in turn until
nothing is added. A function outside that final reach reads `no` and one inside it reads `unknown`, so a `no`
covers only the union of the targets inside the project that the engines name at Context Cloud's own call
sites. An engine target outside the project, and an edge an engine records at a call site Context Cloud does not
have, are not part of that union. The information point takes a `no` as Context Cloud's answer only from version 8 of these
rules (`widening_rules`), so a `no` from an older Context Cloud reads `unknown`, and it asks again
for one it cached from older rules. Such a disagreement is kept on the journal line and in `cc_engine_disagreement`,
and an engine counts as agreeing only when it names Context Cloud's target at every call site of the widened reach. Each `unknown` names its reason on the decision's journal line,
and the line of a `none` records how many questions were asked (`zone_questions`). The zone document may hold a
contract beside the protected names, a list of statements from a closed set signed with the names, so a change to it
needs the owner's signature as a protected name does. In a distributed home it is the `contracts` member of an
`agent.zones` body of format `prismpath.dist-zones/2`, and format `/1` is still read, with no contract. Two statements
are checked today. `test_roots` names globs of test files that no other file reaches (no import of a test module or a
test runner, no text an outside loader may import that names one, no entry point that names one) and that no
production file can read as data (the reflection allowlist holds on every production file and none names an outside
name that reaches the file system by a path, else the statement is unchecked), and under it protected behaviour means
what the zone's code does when no test runs. `no_rebinding` says every name outside the test
roots is bound once and looked up by name, and it narrows no walk at `widening_rules` 8. A statement narrows the
reading only when Context Cloud reports it holds on the index the answer comes from, and the digest of every indexed
file's path and sha256 it is bound to matches the disk on that call. A statement that is broken, unchecked, unknown
to Context Cloud or unbound is not used, and the question is asked as if it were not there. No statement's failure
makes a reading `none`. An edit is allowed only on a reading that names what it reaches, so no contract statement allows one (the owner's decision of 2026-12-06). A review of the
held test roots allow found 34 edits under held test roots that changed what protected code returns, because the check
rests on what it cannot show: that the index is the program (links, ignored, oversize and compiled files, files added
later), that a module has one name (a `src` layout, a script's directory, `PYTHONPATH`, a package's `__path__`), that
its allowlist reads no file, and how the program is started, which no code shows. So an edit confined to the test
roots of a held `test_roots` reads as any other edit does, and a statement that narrows a Context Cloud walk changes
only evidence, since a general `none` does not allow an edit. An edit that would break a statement that holds reads `zone_contract`
`breaks`, and its own reach questions are asked without that statement. An edit the information point cannot read for that
purpose (no text, a text that does not parse, a path that is not a Python file) reads `unknown`, and so does every
change when Context Cloud's check of the statements cannot be had. Every starter asks about both with cause 174
`agent:zone-contract-asked`, a break before the zone question. Each answer names the statements it used on the
decision's journal line (`zone_contracts`), and each statement not used names its state and witness or reason. A
profile is named and versioned, binds to the installed framework's source hash, and adds an edge only where its
precondition holds. No profile is built yet. For section 9.4 and cause 160 the domain of
`zone_name` is the empty name and every name an `agent.zones` can hold. A rule tests it only for equality
with one name, and a rule that tests it in any other way, or names a value that is not a name the zone
information point can read, is refused with `policy:out-of-domain`. The walk of 9.4 needs no list of every name,
because a rule only tests equality. It takes the empty name, each name that either compared set tests,
and one name that neither tests, which stands for every other name. A floor rule answers a call whose `zone_reach` is
`protected` only when it tests `zone_reach` for equality with `protected` and `zone_name` for equality
with one name, both as conjuncts of the whole rule. The answer is marked as a zone override on its
receipt, with the name (RC1). A floor has at most 8 rules, so it overrides at most 8 zones. Every other
floor rule is silent for such a call, and every floor rule is silent when `zone_reach` is `unknown`,
which includes a call whose reach of the ceiling's names cannot be told. A name the ceiling's
`agent.zones` protects is never overridden. The hook asks the ceiling's names first and the floor is
silent for a call that reaches one (CL3). When the action floor answers,
nothing else decides. That holds while a release is active, while the PEP is held (X7), in `no-policy`,
in `locked`, under the fallback policy and while reconciling (C8).

**AF2.** The action floor answers in two ways. An allow is allowed. An escalation is escalated with the
floor's own cause, so the engineer can sign that a request is always put to a person or a remote
operator. Any other outcome, a refusal or a request the floor cannot read, means the floor is silent. The
decision is then made exactly as it would be with no action floor, and the floor's refusal cause is never
reported. A kind whose policy form has no escalation, which is `host`, `mesh` and `xdp` and the host list
of an `agent`, has only the allow.

**AF3.** The action floor never lapses. It has no expiry. Nothing the authority signs reaches it (IS7), a
lost floor of section 6 does not take it (IS10), an install key retired later does not remove it (IS11),
and no unsigned message changes it (IS4). A failed runtime step does not take it, since a withdrawal
installs it (C10). Only the engineer changes it, with an install set at a higher `seq` or with a
provisioning, and nothing withdraws it (IS6, IS13).

**AF4.** A release cannot narrow the action floor and is never checked against it. A release that refuses
what the action floor allows is staged and committed under the rules it would meet with no action floor,
and the action floor still allows the request. The widening rule of section 9.4 compares a release with a
release and never counts the action floor, at a PEP or at a controller (W7). An install set is compared
only with the install set before it (IS12, H13).

**AF5.** The action floor costs a bounded amount. A decision asks at most two sets, the action floor and
then the active release or the fallback policy. Each is inside the artifact bound, so the worst case time
of a decision is at most the sum of the two. A PEP holds at most three install sets and one staged set
per install kind beside its releases, and two copies of the install record. On a `mesh` node that is
1,280 bytes for the floor and the fallback policy, 2,048 bytes for a policy list of 64 hashes, the
staged sets inside the same bounds,
three sealed envelopes of at most 2,440 bytes each, under 2,048 bytes for the two copies, and one write
of a few bytes for each counted override (AF8).

**AF6.** The action floor reads the request the PEP's policy reads and nothing more. On `cfs` that
includes the verdict of the runtime monitor, so the engineer chooses whether a floor action is allowed
whatever the monitor says or only when the monitor agrees. The action floor is permission. It does not
make an action physically safe.

**AF7.** A floor answer records what it overrode. When the action floor allows or escalates a request,
the PEP also asks the active release, or the fallback policy when that decides, and writes the outcome,
the cause and the policy hash of the set it asked on the receipt as `would`. It is `none` when no set
would have decided. A verifier replays `would` as it replays the decision (RC4). On `cfs` the receipt
line has no place for it, so the app writes a second line for the same reading in a case of the release
that is marked not enacted, and both lines are ordinary core receipts. This second lookup is
inside the two of AF5. An answer whose `would` is not an allow is a floor override, and the PEP counts
floor answers and floor overrides in its state record (H10). The `xdp` kind is the exception. Its
program decides each packet in the kernel and writes no receipt per packet, and a second table lookup on
every floor pass would double the cost of the path the floor is there to keep open. It counts floor
allows and leaves the override count at zero.

**AF8.** The engineer may sign a rate for the action floor, as `rate` in the `meta` of every statement of
the set. The envelope bytes are what is signed, so the rate is signed, and the set id covers it (IS1). It
limits floor overrides and nothing else. It is `allows` overrides in each `window` of seconds, counted
for each floor rule apart, so one action cannot spend the allowance of another. An entry of an
`egress.hosts` or of a `net.dests` is a rule for this count. A floor answer whose `would` is an allow is
not counted and never limited, so a request the release allows always stands. The PEP counts in fixed
windows of its own time (T1, T2) and saves the start of the window and the count of a rule before it
acts on an override of that rule, so a restart does not begin a new window. Rate windows follow the
enforcement point's own time, which a signed envelope can only move forward, so an authority envelope that raises the
time floor can end a window early. Past the rate
the action floor escalates an override it would have allowed, with `dist:floor-rate` and basis `floor`,
and an operator's signed answer lets one such request through (OP2). On a kind with no escalation (AF2)
the floor is silent past the rate, so the release decides. The `xdp` kind takes no rate, since it
records no `would` and has no durable write on the packet path, and a set for `xdp` with `rate` is
`dist:bad-format`.

**AF9.** An action floor is narrow, and that is checked. A PEP refuses an action floor at IS5, and the
sealing tool and a controller refuse it before that, with `dist:floor-broad` when any of these holds.

| Check | What is refused |
|---|---|
| No default | A policy that allows or escalates a request no rule matched |
| One action | A rule that allows or escalates without an equality test of the action field against one value as a conjunct of the whole rule. A test inside one branch of an or, a range, a negation or a set does not count |
| No dispatcher alone | A rule whose one action is a dispatcher and that lacks the further conjunct the table below asks for |
| Few rules | More than 8 rules that allow or escalate, or a table with more than one decision node |
| Short lists | An `egress.hosts` or a `net.dests` with more than 8 entries, or an entry that is not one full name or one address. A `gateway.routes` with more than 8 routes or with a route that ends in `*` |

| Kind | Action field | Dispatchers and what they need |
|---|---|---|
| `agent` | `tool` | `unknown` is never allowed. `run_command` needs an equality test of `command_class` against a value other than `unknown`. `write_file`, `delete_path`, `git` and any other tool that changes files need an equality test of `path_scope` against a value other than `unknown` and a test of `path_control`. `connect` is allowed only to a host of the floor's `egress.hosts` |
| `gateway` | `path_class` | Every rule also tests `method_class` for equality. Neither test names `other` or `unknown`, and every route is one exact path |
| `xdp` | the destination class of `net.dests` | The compiled test is `dst_ip in [...]` over the floor's own addresses, at most 8. Narrowness is checked on the `policy.core` and the `net.dests`, and the `net.edge` is then held byte for byte to what they compile to, as V11 holds any edge table |
| `cfs` | the layout field of kind `COMMAND` | Every rule also bounds each `INT` field the layout holds, from both sides, so a command class is never allowed with any parameter |
| `host`, `mesh` | the field whose register is `command` in `meta` | The register is the one the layout (AF10) labels as its command field, and a PEP built with none takes no action floor. Every rule also bounds each parameter field from both sides, as on `cfs` |

A bound that is the whole domain of its field is no bound. On a table a rule is an edge of the one
decision node whose target is the allow outcome. The bound is 8
because that is half the 16 rules a cFS table holds, it fits a `mesh` image of 640 bytes with room to
spare, and it is few enough for the engineer and an operator to read every rule.

**AF10.** A floor rule tests only what the proposer cannot write about the world. A field of a layout
is the command, a parameter of the command, or a reading of the world. A floor rule may test the command
and its parameters, which say what is asked. It may test a reading of the world only when the layout
marks that field independent, which means the PEP takes it from a source other than the component that
proposes, as the cFS app takes `MONITOR`. A floor that tests any other field is `dist:floor-broad`.
Otherwise the component the floor overrides would authorize itself, as a perception stack that misread
an obstacle would report the way clear and so allow its own resume. The layout gives each independent
field a staleness bound in seconds, which is never 0, and a rule that tests a field whose value is
absent or older than its bound is silent. The labels live with the layout. On `cfs` they are the kinds
of the layout header, on `mesh` the layout compiled into the firmware, and on `host` the qualification
envelope the tables are admitted under. The engineer writes the same labels as a layout document, the
`prismpath.dist-layout/1` canon/2 document whose `fields` give each field's `name`, `register`, `role`,
bounds `min` and `max` and staleness bound `stale`, and gives it to the sealing
tool and the controller, which is how they make the checks of AF9 and AF10. The cFS app and the mesh
firmware write and hash these same bytes, and a test holds the C and Python bytes equal. Its SHA-256 is `layout` in
the `meta` of a table floor, and a PEP refuses a floor whose `layout` is not the hash of the layout it
was built with, with `dist:target-mismatch`. On `agent`, `gateway` and `xdp` the PEP reads every field
from the request itself, so all of them are independent. The cFS app today takes a monitor staleness
bound of 0 as never stale, and PR 18 closes that before a cFS floor may test the monitor.

**AF11.** Every floor rule carries a signed `purpose`, `safe` or `recover`, in the `meta` of its set.
The sealing tool and the controller refuse a floor whose rule has none, with `dist:floor-broad`, and the
receipt carries it. No machine can check it.

**AF12.** An action floor is unable when a rule's equality test on the action field (AF9) matches and the
rule still does not answer, because an independent field is absent or stale (AF10), its rate is spent with
no escalation (AF8), its save failed (`dist:save-failed`), `zone_reach` is `unknown` (AF1), or the runtime
does not hold the action floor the PEP holds (C10, H14). An escalation that closes unanswered after 600
seconds (OP3) is unable too. The decision is still made as AF2 says, so nothing fails open. The receipt
carries cause `dist:floor-unable` (171), the rule and the reason.

**AF13.** An unable action floor tells the requester, the local log and the controller, naming the reason
and the rule's `purpose` only and never the floor's rules, in its kind's channel below. It counts the case
in the 4 byte `floor unable` count of the type 3 entry (H10), cumulative to `2^32 - 1` and saved with the
other two counts, which makes the `mesh` frame 250 of the 250 bytes ESP-NOW carries. It sends a state
record with event `floor-unable` (15) and cause `dist:floor-unable` at most once per heartbeat interval per
rule. The controller files `dist:floor-unable` until the count is still for three intervals.

| Kind | Channel |
|---|---|
| `agent` | The hook's refusal text in the session, naming the rule's `purpose` and the reason |
| `gateway` | An RFC 9457 problem body and a `PrismPath-Floor: unable` header |
| `host` | The runtime's return code and a journald warning |
| `xdp` | No per packet channel. The loader logs to journald and the count rises |
| `mesh` | A flag on the status line |
| `cfs` | A new EVS error event the mission's fault response can act on (FB4) |

### 21.3 The fallback policy

**FB1.** A PEP that holds a fallback policy decides under it whenever no release is active. That is at
start with nothing committed, after a lapse at expiry (X1) where the deployment did not choose HOLD,
after a revocation or a ceiling that removes the active release (R5, CL3), and while the PEP is `locked`
(Q5), and while a PEP is `reconciling` once its runtime is withdrawn (C8, C10). The fallback policy is a set like a release. Its policy allows, refuses and escalates with its own
causes, and the action floor still comes first (AF1). On a host kind the PEP hands the fallback set to
its runtime where it would otherwise withdraw the policy, so a `host` runtime decides under the fallback
`policy.ppt`, every part of an `agent` home reads the fallback set, a `gateway` routes by it and the XDP
program loads its edge table. A PEP with no fallback policy refuses as X3 says, and that stays the
default on every kind.

**FB2.** The fallback policy is a sub state of `no-policy`, of `locked` and of `reconciling`. The PEP's
status stays 0, 2 or 3, the active policy hash, release id and `seq` of its state record stay zero but
under status 3, where they name the held release (H14), and bit 4 of `status` is set in every record
while the fallback policy decides. A PEP under its fallback policy stages and refuses
envelopes as it would in `no-policy`, and a `locked` one still admits no release.

**FB3.** A PEP that goes to its fallback policy reports event `fallback` in place of `lapsed`. The cause
is the one that ended its release, `dist:expired`, `dist:revoked`, `dist:above-ceiling` or
`dist:floor-lost`, and it is `dist:fallback` when the PEP starts with nothing committed. No decision made
under the fallback policy is `dist:policy-lapsed`.

**FB4.** A PEP never originates an action. Going to the fallback policy changes what the PEP allows and
is reported, and that is all. What commands the resource into its physical safe state is the deployment's
own fault response, and the commands it sends are ones the action floor or the fallback policy allows. On
`cfs` the app sends an event that the mission's fault response can act on.

**FB5.** The only way out of the fallback policy is the commit of a release that passes every rule, which
clears bit 4 and reports `committed`. Going from the fallback policy to a release is going from no policy
to a policy, so the release is larger (section 9.4) and needs a widening statement whose `from` is empty.
The policy hash of the fallback policy is never the PEP's active policy hash, in W1, in W2, in W4 or in a
state record. A `locked` PEP stays under its fallback policy until a provisioning step clears the lock
(P3), or until a restart clears the lock of a write that did not take (SF3).

**FB6.** HOLD and a fallback policy may both be set on a `mesh` or `cfs` target, and X6 alone decides
what happens at expiry. Under HOLD the PEP is held (X7) and is not under its fallback policy. When a
revocation ends the hold (X8) the PEP goes to its fallback policy. Under REFUSE, and on every other kind,
it goes there at expiry. Bits 4 and 5 of `status` are never set together.

**FB7.** The fallback policy does not change the bound of X2. A cut off PEP decides under its last
release until that release expires and then under the fallback policy, for as long as it is cut off. The
fallback policy has no time bound of its own.

**FB8.** A fallback policy at a higher `seq` replaces the held one when it is applied (IS4), with the
event IS12 gives it. A PEP that is under its fallback policy then decides under the new one at once. A
PEP with an active release holds the new one, and its release keeps deciding.

**FB9.** On `agent`, zone protection never drops with the release. When no release is active the
protected names are those of the fallback policy's `agent.zones` and of the ceiling's. Where the ceiling
has no `agent.zones`, the names of the last committed release stay in force as well. The PEP keeps them
with its install record and reads them at start.

### 21.4 The ceiling

**CL1.** The ceiling says what no release may allow. For a kind that can decide (section 3), which is
`agent`, `gateway` and `xdp`, it is an install set in the form of a release (IS3), and a release is
inside it when the release is not larger than the ceiling by section 9.4. That means no reading of the
reading domain is treated more permissively, the hosts and the addresses are subsets, and every name the
ceiling protects is protected. A route table is inside the ceiling when the ceiling's table gives every
path of every route the same class, which lets a release or an action floor name fewer or narrower
routes. A path such a table leaves to `other` is still the ceiling's class at the ceiling, so the set's policy
answers `other` no more permissively than the ceiling's policy answers each class whose routes the set's table
does not fully cover. An action floor holds no `agent.zones`, so it is compared on its policy and its hosts alone, and it
never reaches a name the ceiling protects (AF1). On `cfs` the app cannot walk the order section 9.4 gives
a `cfs.table`, so `cfs` is with the kinds that take a list. For a kind that cannot decide, which is `host`,
`mesh` and `cfs`, the ceiling is one statement whose `as` is `policy.list` and whose body is this canon/2
document. A release, an action floor or a fallback policy is inside it when the `body_sha256` of its `policy.ppt`
or `cfs.table` is on the list, and one that is off the list is `dist:above-ceiling`. So the engineer
lists a new floor table in the ceiling first, which is a widening of the ceiling, and sends the floor
after. It is the body hash and not the policy hash, because a cFS app decides with the image and the
rules of its table, which the hash of the core image does not cover. A table has no order a small PEP
can walk, so the engineer lists the tables that were qualified. The table comparator of W8 runs at the
sealing tool and the controller and never in the C core, and it does not change this rule. It tells the
engineer whether a new table allows more than a listed one, so a table that allows nothing more can be listed
without a new qualification. A PEP always checks the list. A later version could let a ceiling on these
kinds be a table that W8 holds every release to at the tool and the controller, but a PEP that cannot compare
would still need the list, so that is not taken here.

```json
{"bodies":["<body hash>"],"encoding":"canon/2","format":"prismpath.dist-ceiling/1"}
```

`bodies` is sorted and holds at most 64 hashes, and a longer list is `dist:too-large`. An empty list is
inside no release, and it is a ceiling that lapses every release (IS12).

**CL2.** A PEP that holds a ceiling refuses a release that is not inside it with `dist:above-ceiling`.
The check is part of V11 for every artifact of the release, and it runs again at commit (C3) and at a
rollback (RB2), since the ceiling can change in between. Those two are the only places a staged or a
kept release meets a newer ceiling. The sealing tool and a controller that hold the ceiling make the
same check before a release is sealed or offered, on every kind.

**CL3.** Everything a PEP decides under is inside its ceiling. An action floor or a fallback policy that
is not inside the held ceiling is refused with `dist:above-ceiling` (IS5), and so is a ceiling that the
held action floor or fallback policy would be above. The engineer narrows those first, or sends the floor and the
ceiling as a bound pair (IS16). A ceiling that the
active release is above is applied, and the release then lapses with `dist:above-ceiling` as it would
under R5. The checks every entry point, every tick and every start run hold the active release to the held
ceiling as they hold it to R5, so a power loss after the ceiling is durable and before the lapse still lapses
the release at the next start. A lost ceiling bounds nothing there, since the PEP keeps the release it has
(IS10). A staged or a kept release is left for CL2, and a staged install set is held to the ceiling
again when it is applied (IS4). The fallback policy is bounded by the ceiling
and not by the release, because it has to stand when there is no release, and because a process owner's
release is not what bounds the engineer.

**CL4.** The ceiling carries the reading domain. Section 9.4 gives every PEP the domain it was built
with, and the anchor holds the hash of that domain, which the PEP checks at provisioning (P4) and at every
start. An install record whose `domain` is not the hash of the domain the PEP is built with at that start
does not read for that PEP, since what it holds was checked in another domain. The PEP holds none of its
sets and behaves as one with no copy of its install record that reads (IS10), with `dist:install-lost`,
an install id of zeros and install trust sequence 0 in its type 3 entry, and the floor counts it had. So does
every reader of the install record, the hook, the proxies and the sandbox of an agent home and the edge of
an `xdp` PEP among them, so no floor of the old domain answers. The PEP keeps the rest of the record, its
install and operator keys, its retired ids, its install trust sequence and its install sequences, so the
provisioning that follows is held to IS6 and K4 as any provisioning over a held record is. A set it dropped
is forgotten, its set id and envelope ids too, so no write of the record names it again and it comes back
only at a new `seq`. That start, when no check refuses it (X10, K2) and its store can be believed (SI6), writes
the record without the dropped sets after it writes that nothing is staged, and drops the owed event of a dropped
set (SI8), so no later start reads them again, one built with the record's own domain included. A write of it that
does not take ends the start in Python and Rust and locks the C core with `dist:save-failed`, and the next start
drops the sets again. Only the PEP starting forgets. A command that reads or acts on the PEP's state, such as
`prismpath dist pep status`, `provision` or `rollback`, forgets nothing, and `status` writes nothing at all. The same set at its old `seq` is `dist:seq-replay`. A fallback policy the empty set withdrew
stays withdrawn. A ceiling it held, or had lost already (IS10), stays lost through any number of later domain
changes and starts until a ceiling at a new `seq` is applied, or a provisioning whose key set shares no key
with the held one starts the install sequences again (IS6). The ceiling that comes back widens, since nothing
of the dropped one is known. Nothing staged in the old domain is staged after the change, and the provisioning
writes that nothing is staged before it writes the new record, so no cut between the two brings a staged
statement back. Only a provisioning with an anchor whose install part names the
PEP's own domain replaces the record, and one with no install part is refused while the record is of another
domain, while the install record is lost, or while the ceiling is lost, whether or not any set is held (P4, SI5).
So the
domain a PEP decides in is the one the engineer installed it with. On a kind that can decide, the
engineer writes the ceiling's `policy.core` with the grammar the PEP may be sent, and the owner decided
on 2026-11-25 that it states that grammar explicitly. Its `fields` define every field a release or an
install set may use. Each one is in the built domain, a category the PEP reads, a bool, or an int or a
fixed field that states its floor and its ceiling as `min` and `max`. A category's values are the ones
the PEP was built with, and a ceiling never narrows them. A release or an install set whose `policy.core`
uses a field the ceiling does not define, or defines one in another way, is refused at V11 with
`policy:out-of-domain`, the cause of section 9.4. The one other way that is allowed is an int or a fixed
field whose `min` and `max` lie inside the ceiling's. A ceiling with a category the PEP was not built
with, or with an int or a fixed field that does not state both bounds, is refused with the same cause.
The
sealing tool holds a ceiling and a set or a release it seals under a held ceiling to this rule before it
signs, and the controller holds every `policy.core` it is handed to the ceiling it holds for the stream,
each with the same cause.
This check comes before CL1, so a set that uses grammar outside the ceiling is out of domain and not
above it. A set inside that grammar is then held to CL1, under which a policy whose fields are not the
ceiling's is larger (9.4). On `agent` the categories the PEP reads are the ones the classifier
produces, those of the information points whose evidence fields the ceiling's image declares (9.4), and
`zone_name` (AF1), on `xdp` the ones the classifier produces and `zone_name`, and on `gateway` the fields
its reading gives. On a kind that cannot
decide, the domain is the layout the PEP was built for, and the list names the tables qualified for it.
A PEP with no ceiling keeps the domain it was built with.

The owner decided the next three rules on 2026-11-24. Ceilings come from the engineers. A narrower ceiling is
never a widening, so the controller offers it at once and it stays an emergency brake (IS12, H13). The check
against a mistake, a ceiling too narrow or wrong that lapses a whole fleet, is made before the ceiling is signed,
at the sealing tool, and never as a hold at the controller.

**CL5.** The sealing tool shows a lapse preview before it signs a ceiling. The preview names each active release
the new ceiling is above, as the release the controller expects of each PEP of the target on the stream, and how
many PEPs run it. The tool reads this from the controller's state and never writes it. When it has no state, or
the state serves no PEP of the target on the stream, or a PEP runs a release whose bodies the state does not hold,
the preview says the fleet or that PEP is unknown, and unknown is never counted as nothing lapsing. A ceiling that
lapses nothing shows zero. The tool signs any ceiling, a widening one too, only on the
engineer's yes, at the terminal or with `--yes`, and without one it writes nothing.

**CL6.** For each PEP the ceiling would lapse, the preview looks for a release inside the new ceiling that an
open rollout offers that PEP, or that the controller stores on its stream above the `seq` the PEP runs. Where
there is none, the tool warns that until a compliant release ships those PEPs run on their fallback policy,
named by its install `seq` and set id from the install sets the controller expects of them, or that they hold no
fallback policy and refuse everything but what an action floor allows. It also says when that fallback policy is
above the new ceiling, since CL3 then refuses the ceiling. This is a warning and not a refusal.

**CL7.** A ceiling for a planned change may be staged. With `--staged` the tool writes a rollout option beside the
set that names a canary group. The controller takes it in its inbox before the set, offers the ceiling to the
members of that group first, and offers it to the rest of the stream only when every canary member has reported
the ceiling's install id and then a later record, with no lapse the controller did not name in the ceiling's
`lapses`. A canary member that refuses the ceiling or lapses where it was not expected stops the rollout, and no
one else is offered that ceiling. The engineer then seals the next one. Without `--staged` the controller offers a
ceiling at once, which is the emergency path. The option is unsigned and no PEP reads it. It paces and never
authorizes, and a controller may withhold any set already (section 21.7), so signing it would add nothing a PEP
could check. A ceiling some PEP was already offered cannot be staged after.

**CL8.** A ceiling trigger is a ledger entry. Each CL2 refusal and CL3 lapse writes an audit event
`ceiling-triggered` with the release or set it stopped, the ceiling's set id and the witness the section
9.4 walk found. RC4 evidence holds it. No user is told. The state record keeps its event and cause
(`dist:above-ceiling`), since the controller needs them to know what the PEP runs (H6 step 3), and the
witness goes only to the ledger.

### 21.5 The operator's answer

**OP1.** An escalation by the action floor is answered by a signed operator. An operator key is a key in
the role `operator`, a third role apart from `authority` and `install`. The engineer enrolls up to 4 of
them in the install record, at provisioning or in `operators` of an `install.trust` (IS11), and adding
one is a widening (H13). No key is held in two roles (K4). An operator key signs answers and nothing
else, one signature is enough, and no other key signs an answer. Only a kind with escalation uses
operator keys, which is `agent`, `gateway` and `cfs` (AF2). A `host`, `mesh` or `xdp` PEP keeps the
`operators` it is given and never uses them, and the C core reads an answer only on `cfs`. Answers work
only on a PEP whose install threshold is 2 or more, so an operator key stands beside an install chain
that no single stolen key controls. On a PEP whose install threshold is 1 an `operator.answer` is
`dist:target-mismatch`.

**OP2.** An answer is a sealed envelope with artifact `operator.answer` and this canon/2 body.

```json
{"answer":"allow","encoding":"canon/2","format":"prismpath.dist-answer/1","pep":"<32 hex digits>",
 "receipt":"<sha256>"}
```

`answer` is `allow` or `refuse`, `pep` is the PEP id of H1 in lower case hex, and `receipt` is the
SHA-256 of the receipt of the escalation it answers. So an answer binds to one PEP and one escalation,
even when two PEPs wrote receipts with the same bytes. `stream` is the PEP's stream, `targets` names its kind, `policy_sha256` is the policy hash of
the action floor that escalated, `seq` is 1, `release` is 64 zeros, `replaces` is empty and `widens` is
`false`. Its lifetime, `expires` less `not_before`, is at most 600 seconds. It travels as a `stage` of
its kind over either binding and is applied when it verifies, on an install threshold of 2 or more
(OP1). It never raises the time floor (V13). B1 still holds,
since nothing unsigned answers an escalation. The PEP checks V2 to V6 and V9, then that `pep` is its own PEP id and that `receipt` names
an escalation it made on basis `floor`, under the action floor it still holds, that is still open. An
answer that fails that last check is `dist:answer-unbound`. An escalation by a release or by the
fallback policy keeps the path its kind already has.

**OP3.** An answer is used once. A PEP holds at most 8 open escalations, the oldest dropped first, and
each closes at its answer or after 600 seconds. Before it acts on an answer the PEP writes the
escalation as answered, durably, so the same answer after a restart is `dist:answer-unbound`. An `allow`
lets the one request of that escalation through once, uncounted by AF8. The answer leaves a receipt of
its own, with basis `operator`, the envelope id of the answer and the receipt hash it answered. A
refused answer reports `refused` with subject 5 (H10). On `agent` and `gateway` the PEP keeps the sealed answer it
verified and its body beside its floor receipts before the receipt that names it, the receipt carries `kept` as
`true`, and the PEP seals the floor receipts again, so a reader checks the answer itself (SI11 item 7). On `cfs` the
run holds each answer the PEP applied in `install.jsonl` (RC4).

**OP4.** An operator's answers are visible and bounded. Every answer the PEP applies sends a record with
event `answered` and subject 5, and the controller shows each one in the fleet view beside the PEP. An
action floor that can escalate, on `agent`, `gateway` or `cfs`, carries `answer_rate` in the `meta` of
every statement of its set, signed with it as `rate` is (AF8). It is `allows` answers `allow` in each
`window` of seconds for the whole PEP, counted and saved before the PEP acts as AF8 counts. A floor that
can escalate and has no `answer_rate` is `dist:bad-format`. An `allow` past the rate is refused with
`dist:floor-rate` and the escalation stays open until it closes. A `refuse` is never limited.

### 21.6 Receipts

**RC1.** Every receipt of a PEP that holds an install statement carries the policy hash of the set that
decided and its basis, which is `release`, `floor`, `fallback` or `operator` (OP3). A request the action floor answered is
`floor`, with `would` (AF7) and with the zone override mark and the zone's name where the rule named one (AF1), also when a release is active and would have allowed it. A decision of the
fallback policy is `fallback`. A decision of the active release is `release`. A refusal made with no set,
in `no-policy` or `locked` without a fallback policy, has no basis and carries `dist:policy-lapsed` or
`dist:floor-lost` as before (X3). So a reader tells refused, decided by the fallback policy and allowed
by the action floor apart on every line.

**RC2.** The hold mark of X7 is apart from the basis, and one receipt may carry both. A held PEP's own
decision is `release` with the hold mark, and a request the action floor allowed in that time is `floor`
with the hold mark.

**RC3.** A receipt format with a cause field also puts `dist:floor-allowed` on a request the action floor
allowed, so a reader that knows only the cause registry still sees that the allow was not the policy's. A
floor escalation carries the floor's cause or `dist:floor-rate`, and a refusal or an escalation by the
fallback policy carries the cause its policy gives. A cFS core receipt keeps its format and carries none
of this. Its case says the basis (RC4). A counted override carries its floor rule, the start of the
window and the count after it, and on `cfs` those three and the receipt's hash are one line of
`rates.jsonl` in the run, which `run.json` names by hash.

**RC4.** The evidence of a run holds every install statement its PEP decided under and every
`install.trust` it applied in that time, as sealed envelopes in the order applied. A verifier starts from
the install key set and threshold it has pinned, applies each `install.trust` by IS11, and requires each
install set to be signed at the threshold under the key set in force when it was applied. It then replays
each decision under the set its receipt names, and each `would` under the set that names (AF7), with the overlay of AF1 as the PEP applied it. It
checks that the counts of AF8 rise by one within a window and never pass `allows` without an escalation,
and that each `operator` receipt names an answer an enrolled operator key signed for an escalation in
the run. A `release` decision is checked against a body the
authority signed. In a cFS core run each basis has its own case, and so do the `would` lines of AF7, the image attestation of a `floor` or
`fallback` case is the signature block of its install statement, and the receipt lines keep their format.
`core_evidence.verify` pins the install key set beside the authority key and refuses a run that holds a
`floor` or `fallback` case without it. A run of a home that follows a stream is sealed by its instance key, and its
image attestation is the committed release's own signature block (SI10). The action floor's receipts of an agent
home are chained and sealed as SI11 says.

### 21.7 What install keys in the wrong hands can do

On a stream whose install threshold is 1 no install statement travels, so a stolen install key is of use
only to someone who also has the provisioning channel. On a stream whose threshold is 2 or more the
install keys are a live authority, and the transport is assumed hostile. This is what as many stolen
install keys as the threshold can do there, what a controller can do with none, and what stops both.

| Who | Can | Cannot |
|---|---|---|
| Fewer install keys than the threshold | Nothing | Sign anything a PEP takes |
| Install keys at the threshold | Replace the action floor and the fallback policy of every PEP on the stream, inside the held ceiling, and the floor only as narrow as AF9 holds it | Sign a release, a widening statement, a revocation or a rotation (IS2) |
| | Widen the ceiling, and then widen the rest | Add, retire or revoke an authority key, or change the trust sequence or the floor of section 6 (IS7) |
| | Sign an install `seq` so high that the engineer's own sets cannot follow | Move the time floor, and so expire a release (IS5) |
| | Replace the install key set and lock the engineer out, or enroll an operator key and answer the floor's escalations | Make a PEP originate an action. A wider floor answers only what is proposed to the PEP (FB4) |
| | Sign a ceiling that lapses every release, an empty list for one, and a fallback policy inside it that then decides everything | Change what a PEP holds unseen. Every change gives a new install id in every record (H10) |
| | On `cfs`, sign a wider table with `widens` `false`, and on `host` and `mesh` an install change statement for a wider floor or fallback table. The PEP takes their word, and only a controller or a sealing tool that compares catches it (H13, IS15) | Sign a wrong `widens` past any PEP but a `cfs` one (IS12), or a broad floor past any PEP (AF9) |
| An operator key in the wrong hands | Answer `allow` to escalations the action floor made, on PEPs of a stream whose install threshold is 2 or more, up to the signed answer rate, each shown by an `answered` record (OP4) | Answer what the floor did not escalate, answer for another PEP or twice (OP2, OP3), sign any other kind (OP1), or act where the install threshold is 1 |
| A controller, with no key | Withhold an install set for as long as it likes. No expiry bounds this | Make or change an install statement (IS8) |
| The controller key in the wrong hands | Raise the epoch ids of a stream until a start or a `trust.controller` begins them again, keep a PEP fresh while it withholds, and move the time floor of a PEP with no clock and freshness on once per start, which can expire its release (K6, H16) | Admit, commit, revoke or install anything, count on any envelope, or keep a good statement from giving freshness (K6, H16) |
| | Offer a superseded set the engineer signed, at a `seq` above the PEP's | Offer one at or below the `seq` the PEP holds (IS6), or one the PEP's ceiling does not hold (CL3) |
| | Fork a stream by giving two PEPs different `install.trust` statements that were both signed | Hide it. The install trust id is in every install id (IS10, H12) |

A widening needs the install threshold, fits under the ceiling and is recorded, and the record is what shows one that
should not have been signed. H13 is detection and not prevention. A PEP applies a well signed widening set from any
sender, a hostile controller, a relay or a broadcast included. What stands against that is the install threshold, the
ceiling, the narrowness of AF9 and the record that shows it.

The authority cannot undo any of it, by design. The recovery from stolen keys is a provisioning by the
engineer with a new and disjoint install key set (IS6). The guard against a superseded set is a newer
set at a higher `seq`, which keeps it from every PEP that took one, and the guard
against a withheld one is the state record, which shows the engineer what each PEP holds.

### 21.8 State integrity

The rules before this one defend the PEP's state against a fault, a power cut or a write that does not take. This
part defends it against a writer. It binds the install state to the node with a witness, keeps a sequence floor
that a lost record does not lower, sets owner only modes, and makes every frozen or held state visible.

**SI1.** The threat model. The state directory of a host PEP, `<state>/dist/` and its second medium, can be written
by the PEP's own user and by anyone with the disk. On a `mesh` node the parts are written by the firmware and by
anyone who can write the flash, and on `cfs` by the app and by any app or ground command that can write its Critical
Data Store area or files. Before this part such a writer owned the PEP. One removed file reopened a ceiling, an older
copy or another node's copy was taken silently, and nothing set or checked a file mode. After it a writer who does
not hold the instance key can remove, damage, mix or swap parts, and the PEP then reports `dist:install-lost` and
freezes, or locks, and never decides more than it did. Such a writer can still put back a whole older copy of every
part on every medium, the witness with it, since each piece was signed by this node. The PEP cannot tell that copy
from its own past, and the controller's counter check is what catches it (H6, `fleet:state-replay`). A writer who
also holds the instance key is the node. The sandbox of an agent home keeps the governed agent from writing its home's
`dist/`, so the thing the floor governs cannot erase it.

**SI2.** The witness. A provisioned PEP keeps a witness of its install state, a canon/2 document of format
`prismpath.dist-witness/1`, in two copies, `dist/witness.json` and `witness.json` on the second medium of IS10. The C
core keeps the same members in its anchor part, which is on both media already. Its members are these.

| member | what it holds |
|---|---|
| `node` | the PEP's instance public key, 64 hex digits |
| `gen` | a number that rises by one with each write of the witness |
| `marks` | the marks of IS9, IS10 and L2, as the implementation keeps them in its marks file |
| `floors` | the highest install sequence the PEP has applied or been provisioned at, for `install.floor`, `install.fallback`, `install.ceiling` and `install.trust` |
| `record` | the SHA-256 of the install record as the PEP stores it, empty for none |
| `prior` | the SHA-256 of the record a write under way replaces, empty when none is under way |
| `owed` | the install kinds whose event is owed, each with `install-applied` or `install-widened` (SI8) |
| `sig` | an Ed25519 signature by the instance key over the DSSE encoding (S1) of the document without `sig`, with the payload type `application/vnd.prismpath.dist-witness` |

Nothing a controller, a relay or an envelope sends lowers a floor. Only a provisioning the operator confirms starts it again from its starting value (P3). A floor is the B-0026 sequence floor. It is kept outside the
install record, so the clear of IS9 and a lost record never reach it. A rollback to an older
set is a new statement at a higher `seq`.

**SI3.** A start. A copy of the witness counts when it reads, names this PEP's instance key and its signature
verifies. The witness is the copy that counts with the highest `gen`. Then:

1. A provisioned PEP with no witness that counts has lost it. It takes every mark as set and its install record as
   lost (IS10), so it holds no install set, reports `dist:install-lost` and takes no release and no install
   statement by message until it is provisioned. A witness file that is there and does not count is lost the same
   way, and so is another node's.
2. A copy of the install record is taken only when its SHA-256 is the witness's `record` or `prior`. When no copy is
   taken and the witness names a record, the record is lost. A record the witness does not name is never held.
3. The marks are those of the marks file and the witness together, so a removed marks file reopens nothing.
4. A PEP that is not provisioned reads the witness on its second medium, so a `dist/` that was removed whole leaves
   its floors and marks for the provisioning that follows (SI5).

**SI4.** The write order. A write of the install record writes the witness first, with the new record in `record`,
the record it replaces in `prior`, each floor raised to the record's sequence and any owed event (SI8), then both
copies of the record, then the witness again with `prior` empty. A mark is written to the witness before the marks
file. So a write that does not take leaves a record the witness names, and a start finds the PEP as it was or as it
became. The second witness write that does not take leaves `prior` named until the next write. A start that takes the
record the witness names as `record` while `prior` is named writes every copy that differs with that record and
then the witness with `prior` empty, so a later loss of the first copy never brings back the record a write
replaced. The first copy is the commit point of a write. From it on the PEP holds the new record in memory, as SF2
says, so a second copy that does not take fails the call and leaves the PEP as the next start finds it, a
provisioning whose key set shares no key included. A write names as `prior` the record a start takes from the
store, never one the witness names that no copy holds, so a write cut before its first copy, tried again, never leaves
a witness that names no copy.

**SI5.** A provisioning over a record no copy of which is taken. An anchor with no install part is refused while the
install record is lost or the ceiling is lost, whether or not any set is held, with the same refusal as for a record
of another domain (P4, CL4). A PEP whose record and ceiling read takes it as P4 says. A provisioning with an install
part is refused with `dist:trust-replay` when its install trust sequence is below the witness's `install.trust` floor. Each install sequence of the record it leaves
starts at the witness's floor of its kind, not at 0, whatever key set it brings. So a set the old keys signed at or
below the floor is `dist:seq-replay`, a superseded ceiling or fallback policy never applies again, and a ceiling the
mark says was held stays lost until a ceiling at a higher `seq` arrives (IS10, IS12). A key set that shares no key with
the old one is still taken, at a higher install trust sequence, and it is still the way out of install keys in the
wrong hands (IS6). Only its sequences go on from the floor. A provisioning writes the witness with the record it
leaves.

**SI6.** File modes. On a host the PEP makes `dist/`, its `install/` and `blobs/` directories and the second medium's
directory owner only, mode 0700, and writes each file there owner only, mode 0600. At a start, a state directory or
second medium that the group or others can write, or that another user owns, is a store the PEP cannot believe. The
PEP is locked (Q5, `dist:floor-lost`) and its install record is lost (`dist:install-lost`) until it is provisioned,
and a provisioning sets the modes again. A `mesh` node and the `cfs` app have no file modes. Their stores are guarded
by the firmware and by the cFS deployment.

**SI7.** What a frozen or held PEP reports. A start reports every install set it holds lost with `refused`,
`dist:install-lost` and the set's subject, a ceiling lost only by its mark too, and a lost record with subject 0. A
`beat` of a PEP whose record or ceiling is lost carries cause `dist:install-lost`, and its type 3 entry carries the
subject of the lost kind, 3 for a ceiling and 0 for a lost record. A `beat` of a locked PEP carries its lock cause,
`dist:floor-lost` or in C `dist:save-failed`. A `beat` of a provisioned PEP that has never held the bounds it
needs (IS3), in Python and Rust, carries cause `dist:bounds-missing`. A held PEP sets bit 5 as before (H8). These are the cause byte and the
subject byte every record already has, so a frozen or held report adds no field and no byte, and a beat keeps its
size. The fixed size beat of the contested profile (B-0024) carries the same two bytes in its padded slot, and its H19
count field counts these records as it counts any other. `prismpath dist pep status` shows an `install` member with
`frozen`, `bounds_missing`, `record_lost`, `ceiling_lost`, the lost kinds and the install id. A Python provisioning withdraws the
runtime and then clears the releases it held in memory before any file step, as Rust does, so a file step that fails
leaves `no-policy`, never `active` with the runtime withdrawn.

**SI8.** The owed event in Python and Rust. The apply of an install set writes its owed event into the witness with
the record (SI4). The event is made at the end of the apply, and the witness is then written with it cleared. A
witness whose `owed` names a kind while its `record` is the record held makes that event at the next start, or at the
resend of a statement of that kind, before anything else. A write of the record carries the events owed for the
record the PEP holds, never those of a witness that names a record a write that failed left behind, so a set whose
apply did not take owes no event at the resend of the set held before it. A provisioning whose record drops the set
drops the owed event. So no set is in force without its event in any of the three, which is what SF4 gives the C core.

**SI9.** A record whose counter write does not take is not sent (H3). In Python and Rust the call fails as SF2 says.
The C core makes no record of that call and keeps the counter it raised in memory, so a record it sends later never
repeats a counter a restart could read back.

**SI10.** Runs in a home that follows a stream. Such a home holds no authority key (K2). Its runs are sealed the way
RC4 seals a run, with the root statement signed by the home's instance key. The image attestation of each run is the
signature block of the committed `policy.core` envelope, which a verifier checks against the authority keys the
anchor pins, at the anchor's threshold. `core_evidence.verify` and the Rust core evidence example take such a run,
and `prismpath agent verify` and `prismpath gateway verify` verify it. A forged run, a changed line or a receipt
under a release the anchor's keys did not sign fails. No authority key is written into such a home. A run the action
floor answered (`floor-<session>`) is sealed the same way at SessionEnd, and its image attestation is the signature
block of the floor's `install.floor` statement whose `policy.core` is the run's image, checked against the install
keys the anchor pins at its install threshold, as a cFS core run's floor case is (RC4). So every run of such a home
ends sealed, and `prismpath agent verify` reports each one verified, not open. A floor answered run whose floor the
home no longer holds stays open and is reported so.

**SI11.** Floor receipts. The action floor's own receipts (`dist/install/floor-receipts.jsonl`) go through the
Evidence layer and are held as any run's receipts are. These rules apply.

1. Each line carries `index` and `prev`, the SHA-256 of the line before or 64 zeros for the first, so a line that
   is edited, removed or added out of place breaks the chain. At the end of each session the home signs the chain
   head, its count and the hash of its last line, with its instance key, and `prismpath agent verify` checks the
   chain and that the signed head is still in it.
2. A receipt is durable before anything is spent. The floor writes the receipt, then spends the rate of AF8, then
   writes the spool of H10. A receipt that does not write spends nothing and refuses the call (item 6). A spend that
   does not take after the receipt is durable refuses the call too, and a second line names the first `void`.
3. A line left half written by a cut is cut off before the next line is written, so no receipt is joined to a
   fragment.
4. A floor whose rate counts no copy of which reads starts every window spent (AF8), as the C core does. A removed
   rates file gives back no allow. A `host`, `mesh` and `agent` PEP keep one rate book under one format name, and
   a PEP writes the first book when its action floor is applied, so a book no copy of which reads later was lost.
5. A floor replaced in the middle of a session is answered under the new floor in a run of its own, named by the new
   floor's policy hash, so the floor answers in every state (AF1) and the file never records an allow that was not
   in force.
6. Every egress floor receipt names its host. A floor that cannot be asked or whose receipt cannot be written refuses
   the call it was asked about, in the egress proxy and in the MCP proxy. It is never silent.
7. An operator answer's receipt (OP3) goes into this file. The PEP keeps the sealed answer and its body as
   `<envelope id>.sealed` and `<envelope id>.body` in `floor-receipts.jsonl.answers`, each written whole and durably
   before the receipt, and the seal names each kept file with its SHA-256 in `answers`. A cut between the two leaves a
   kept answer no receipt names, never a receipt whose answer is not kept, and a kept file swapped or removed later
   fails the seal. A reader holds each receipt with `kept` to its kept answer. Its envelope id is the one the receipt
   names, its body is the one it signs, an operator key of the anchor the reader pins signs it, and it is bound to the
   receipt's floor policy, the receipt it answers, the PEP and the receipt's outcome. A reader refuses the file when
   any of these fails. A receipt without `kept` was written before answers were kept, and a reader says its answer
   was not checked again.

Cases 326 to 343 test this part.
