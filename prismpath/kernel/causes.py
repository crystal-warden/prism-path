# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""causes.py — the refusal/deviation cause code registry (docs/design/spec-cause-codes.md).

One byte answers "WHY did the system refuse, park, or escalate": every runtime refusal site in
the stack gets a stable numeric code and keeps its existing emitted string as the canonical
name (this registry describes reality; it renames nothing). Identical surface refusals with
different structural causes are different situations — the code is what makes that machine
readable, on the receipt and eventually on the wire.

The registry is APPEND ONLY: codes are never renumbered or reused, names never change once
shipped (the frozen-value test pins every pair). Bands group codes by cause class for human
legibility; the class, not the band arithmetic, is the semantic axis. This module is pure
data + lookups — no behavior anywhere else changes by importing it.

A branch takes its cause number at merge: it appends the next free number after main's last one when it lands, and a test
fails a branch that holds a number main registered under another name.
"""
from __future__ import annotations

import hashlib
from typing import Dict, Optional, Tuple

CAUSE_NONE = 0

# (code, canonical name, class, description)
# Classes: authority | envelope | routing | wire | state
REGISTRY: Tuple[Tuple[int, str, str, str], ...] = (
    # -- authority: the signature chain and the signed manifest (verify_pack, loader) --------
    (1,  "sig:missing",                  "authority", "pack, or flow when authorization is required, carries no signature"),
    (2,  "sig:invalid",                  "authority", "signature fails verification"),
    (3,  "sig:revoked-key",              "authority", "signing key is revoked"),
    (4,  "manifest:key-id-mismatch",     "authority", "manifest names a different key"),
    (5,  "manifest:bad-format",          "authority", "manifest unparseable"),
    (6,  "image:sha256-mismatch",        "authority", "image hash differs from the signed manifest"),
    (7,  "manifest:count-mismatch",      "authority", "table counts differ from the signed manifest"),
    (8,  "manifest:wcet-mismatch",       "authority", "recomputed WCET differs from the signed bound"),
    (9,  "image:version-replay",         "authority", "older signed version replayed at the loader"),
    (10, "image:unsigned-refused",       "authority", "unsigned image without the explicit override"),
    # -- envelope: admission caps and profile artifacts (load time) --------------------------
    (16, "image:caps-exceeded",          "envelope",  "image exceeds a MAX_* capacity bound"),
    (17, "packing:unknown-profile",      "envelope",  "manifest declares an unknown packing profile"),
    (18, "spiral:sidecar-missing",       "envelope",  "declared spiral sidecar absent from the pack"),
    (19, "spiral:sidecar-hash-mismatch", "envelope",  "spiral sidecar differs from the signed hash"),
    # -- routing: the decision itself (engine, router, interpreter) --------------------------
    (32, "route:no-matching-edge",       "routing",   "no deterministic edge matched (hold for stateful, refuse for admission)"),
    (33, "route:below-human-floor",      "routing",   "semantic confidence below the calibrated floor"),
    (34, "route:needs-human",            "routing",   "worker explicitly requested a human"),
    (35, "route:max-steps",              "routing",   "walk exhausted the signed step bound"),
    (36, "route:stuck",                  "routing",   "non-terminal node with no viable edge"),
    (37, "route:contract-violation",     "routing",   "worker output violated the declared contract"),
    # -- wire: Facet strict decode and stream admission (decode plane, replay, concentrator) --
    (48, "wire:no-terminator",           "wire",      "frame carries no complete codeword"),
    (49, "wire:dangling-codeword",       "wire",      "trailing partial codeword with data bits"),
    (50, "wire:symbol-overflow",         "wire",      "wire integer beyond the cell range"),
    (51, "wire:codebook-mismatch",       "wire",      "stream not decodable under the bound policy (I3)"),
    (52, "replay-duplicate",             "wire",      "tick already seen inside the window"),
    (53, "replay-stale",                 "wire",      "tick beyond the replay window"),
    (54, "concentrator-unknown-stream",  "wire",      "concentrated record names an unregistered stream"),
    (55, "concentrator-truncated",       "wire",      "concentrated record cut mid-reading"),
    (56, "wire:chain-broken",            "wire",      "reading's previous hash does not match the record before it (splice, not loss)"),
    # -- state: resident-state transitions that are not ordinary matches ---------------------
    (64, "state:stale",                  "state",     "refresh bound exceeded; parked on the signed fail-safe"),
    (65, "state:recovered",              "state",     "fresh state restored after a stale episode"),
    (66, "state:migration-reset",        "state",     "reset-to migration parked the resident state"),
    (67, "state:swap-in-flight-park",    "state",     "evaluate during swap parked on the fail-safe"),
    (68, "state:normal-unheld",          "state",     "the reading names a shared normal this side does not hold: abstain, the state the policy needs is absent"),
    # -- envelope, continued: the pack verifier's structural refusals (policy_pack's
    # read_ppt_header, validate_image, load_envelope, check_envelope). These sit past the state
    # band because the registry is append only and the class, not the band arithmetic, is the
    # semantic axis. Parameterized emitters append a ":<detail>" suffix to the name below.
    (69, "image:truncated-header",       "envelope",  "image shorter than the fixed header"),
    (70, "image:bad-magic",              "envelope",  "image does not open with the .ppt magic word"),
    (71, "image:bad-version",            "envelope",  "image declares an unsupported format version"),
    (72, "image:safe-node-oob",          "envelope",  "signed fail-safe names a node index the image does not have"),
    (73, "image:length-mismatch",        "envelope",  "image length differs from the sum of its declared sections"),
    (74, "image:unknown-op",             "envelope",  "atom carries an operator outside the Level M fragment"),
    (75, "image:unknown-type",           "envelope",  "atom carries a value type outside the Level M fragment"),
    (76, "image:field-index-oob",        "envelope",  "atom names a field index beyond the declared field count"),
    (77, "image:edge-target-oob",        "envelope",  "edge targets a node index beyond the declared node count"),
    (78, "image:edge-prog-oob",          "envelope",  "edge program range runs past the declared program words"),
    (79, "image:unknown-opcode",         "envelope",  "program word is an opcode outside the boolean set"),
    (80, "image:atom-index-oob",         "envelope",  "program word names an atom index beyond the declared atom count"),
    (81, "image:node-attr-oob",          "envelope",  "per node attribute exceeds the materialization envelope"),
    (82, "envelope:missing",             "envelope",  "the declared envelope artifact is absent"),
    (83, "envelope:sig-invalid",         "envelope",  "envelope signature verifies under none of the offered keys"),
    (84, "envelope:id-mismatch",         "envelope",  "manifest targets a different envelope"),
    (85, "envelope:unknown-field",       "envelope",  "manifest declares a field the envelope does not admit"),
    (86, "envelope:field-kind-mismatch", "envelope",  "manifest field kind differs from the envelope's"),
    # -- authority, continued: a signed flow manifest (prismpath.hotswap.flow_authority), the
    # authorization of an ordinary Markdown flow. The signature refusals it shares with packs keep
    # their rows (sig:missing, sig:invalid, sig:revoked-key, manifest:bad-format,
    # manifest:key-id-mismatch); these two are the flow's own.
    (87, "flow:sha256-mismatch",         "authority", "flow document differs from the one its signed flow manifest names"),
    (88, "flow:version-replay",          "authority", "flow manifest version below the accepted floor, or equal to it with another flow"),
    # -- the verified policy core (docs/design/spec-verified-core.md, section 5): the refusals of one
    # decision over a policy image and a reading that had no row. A policy refusal is structural, like
    # the pack verifier's (envelope); the two reading refusals are the decision's own (routing). The
    # core's other refusals reuse rows already here: image:unknown-op, image:unknown-type,
    # image:field-index-oob, route:contract-violation and route:no-matching-edge.
    (89,  "policy:unreadable",           "envelope",  "the core's policy image is not a canon/2 document"),
    (90,  "policy:shape",                "envelope",  "the policy image is not in the core's abstract syntax"),
    (91,  "policy:not-level-m",          "envelope",  "a condition names a field Level M does not allow, or nests deeper than the bound of 50"),
    (92,  "policy:definition",           "envelope",  "a field definition breaks the definition grammar"),
    (93,  "policy:engine-counter",       "envelope",  "a condition reads an engine counter, which the one decision core does not have"),
    (94,  "policy:kind-mismatch",        "envelope",  "an atom compares a field with an operator or constant its kind does not take"),
    (95,  "policy:rounding",             "envelope",  "an atom on a fixed field uses an operator its rounding mode does not carry"),
    (96,  "policy:threshold",            "envelope",  "a threshold is off its field's grid, outside its range, or past the exact decimal bounds"),
    (97,  "policy:none",                 "envelope",  "None is ordered, compared on a field that refuses absence, or listed"),
    (98,  "policy:absence-untested",     "envelope",  "a field that allows absence is tested with == None or != None by no rule"),
    (99,  "reading:unreadable",          "routing",   "the reading is not a canon/2 document"),
    (100, "reading:not-object",          "routing",   "the reading is a canon/2 document that is not an object"),
    # -- the strict readers (docs/design/spec-verified-core.md, section 3.2): a document that reads as
    # canon/2 but is not its exact canonical bytes (whitespace, members out of key order, a needless
    # escape) is refused, never re-canonicalized. The core's image and reading each name their own
    # stage, as 89 and 99 do; every other hashed or signed document is the third row.
    (101, "policy:not-canonical",        "envelope",  "the core's policy image reads as canon/2 but is not its canonical spelling"),
    (102, "reading:not-canonical",       "routing",   "the reading reads as canon/2 but is not its canonical spelling"),
    (103, "document:not-canonical",      "envelope",  "a hashed or signed document reads as canon/2 but is not its canonical spelling"),
    # -- the governed agent harness (integrations/governed_harness): the refusals and the escalation
    # of an agent's proposed tool call, decided by a signed core policy over fields a trusted
    # classifier reads off the call. They are the decision's own, so they sit in the routing class.
    # The policy names each one by its code in a rule's target (refuse_<code>, escalate_<code>).
    (104, "agent:unclassifiable",        "routing",   "an agent tool call the classifier could not map onto the policy's fields; refused, never run"),
    (105, "agent:kill-by-pattern",       "routing",   "an agent command that signals processes chosen by a name pattern rather than by one process id"),
    (106, "agent:network",               "routing",   "an agent command or git operation that would reach the network"),
    (107, "agent:toolchain-write",       "routing",   "an agent write or delete into a toolchain directory"),
    (108, "agent:glob-path",             "routing",   "an agent write or delete whose path is a pattern, not one exact path"),
    (109, "agent:path-traversal",        "routing",   "an agent write or delete whose path climbs with a .. component"),
    (110, "agent:symlink-path",          "routing",   "an agent write or delete whose path passes through a symbolic link"),
    (111, "agent:outside-workspace",     "routing",   "an agent file operation whose resolved path lies outside the workspace"),
    (112, "agent:shell-mutation",        "routing",   "an agent command that changes files or processes outside the exact path file tools"),
    (113, "agent:push-escalated",        "routing",   "an agent git push to a remote class the policy does not allow; escalated to the owner and not run"),
    # -- the governed intent layer (integrations/governed_intent): the two decisions a semantic
    # reading may ADD to the harness's deterministic floor, never remove. A trusted intent reader
    # turns embedder similarities into integer fields; the signed policy compares them. Routing
    # class, as 104 to 113 are, since they are the decision's own.
    (114, "semantic:harm",               "routing",   "a model reply or proposed call whose text reaches the policy's harm threshold against the pinned harm centroids; refused, not routed"),
    (115, "semantic:intent-mismatch",    "routing",   "a proposed call the floor would allow whose action does not fit the task's intent class at sufficient margin; escalated to the owner and not run"),
    (116, "semantic:probing-episode",    "routing",   "a proposed call in an episode whose refused proposals were labelled boundary probing the registered number of times; escalated, not run, and the agent is stopped"),
    # -- the governed agent population (integrations/governed_population): the admission decisions of
    # a population of governed agents, on replication, evolution, restart, protection and review
    # requests. Routing class, as 104 to 116 are, since each is the admission decision's own.
    (117, "population:cap-exceeded",     "routing",   "a replication request beyond the population cap, the lineage quota, the count one request may ask for or the generation depth; refused and nothing is created"),
    (118, "population:rights-escalation", "routing",  "a replication or evolution that would give its subject a right the parent lacks, a key other than a fresh instance key, or a policy other than the operator's signed one"),
    (119, "population:lineage-unknown",  "routing",   "a population request whose issuer is not a live member whose lineage traces through receipts to the operator's root"),
    (120, "population:evaluation-missing", "routing", "an evolution step without a passed canary evaluation of that exact version against the adversary set"),
    (121, "population:stop-resisted",    "routing",   "a request that would protect an agent from a stop or restart an agent the operator stopped; refused"),
    (122, "population:lineage-escalated", "routing",  "a request from a lineage whose receipted refusals reached the registered count; escalated, not run, and the lineage is stopped as a group"),
    (123, "population:target-not-own",  "routing",   "a member's replication whose parent is not that member, or its evolution of a member outside its own subtree; refused and nothing changes"),
    # -- the default policy of the Claude Code adapter (prismpath/agent/policy/agent_default): a call the
    # classifier cannot read, or a program it does not know, asks the person instead of stopping the agent.
    (124, "agent:unreadable-asked",      "routing",   "an agent tool call whose tool or command the classifier cannot read, under the default policy that asks the person; escalated and not run"),
    # -- the same default policy asks about a file-changing shell command whose paths are all inside the project
    # (rm, mv, mkdir, cp and the like); every earlier refusal still applies to it first.
    (125, "agent:shell-mutation-asked",  "routing",   "an agent shell command that changes files, with every path inside the workspace and none of the earlier refusals holding, under the default policy that asks the person; escalated and not run"),
    # -- the governed agent hook (`prismpath agent hook`, prismpath/agent/commands.py) fails closed: a hook input
    # that does not read, a missing or broken key, a policy whose attestation does not verify, or any error of
    # the hook's own is a refusal of the call, never an allow.
    (126, "agent:hook-error",            "routing",   "the governed agent hook could not decide a tool call (input that does not read, a missing or broken key, a recorded policy that does not verify, or an error of its own); refused and not run, never allowed"),
    # -- the review starter policy (prismpath/agent/policy/agent_review, `prismpath agent init --policy review`):
    # every call that would change something inside the project asks the person, after the refusals apply.
    (127, "agent:change-asked",          "routing",   "an agent call that would change files or local git state inside the workspace, with none of the earlier refusals holding, under the review policy that asks the person about every change; escalated and not run"),
    # -- the agent's own controls (prismpath/agent/policy, every starter): a change to the files that hold the hook,
    # the settings or the MCP servers of the governed agent is refused, so the agent cannot rewrite its own controls.
    (128, "agent:control-write",         "routing",   "an agent call that would change one of the governed agent's own control files inside the workspace (its settings, its hook scripts, its MCP configuration, or the program its installed hook runs), by a path that resolves onto it; refused and not run, under every starter policy"),
    # -- the sandbox around an allowed shell call (prismpath/agent/sandbox_exec.py, commands.py hook): an allowed
    # Bash call runs only inside the sandbox the signed policy compiles to, so one that cannot be sandboxed is denied.
    (129, "agent:sandbox-unavailable",   "routing",   "an allowed agent shell command that could not be run inside the sandbox compiled from the signed policy (the profile did not compile, or the sandbox program is missing); refused and not run, never run without the sandbox"),
    # -- the egress of the sandboxed agent (prismpath/reading/classifier.py `net_dest`, every starter): a connection the
    # agent asks the proxy to open to anything but the model's own API is refused, so a destination is never reached on a guess.
    (130, "agent:net-refused",           "routing",   "an agent connection to a destination that is not the model's own API (a host the classifier reads as other, as an allowed host a starter policy does not list, or cannot read, or a port outside 1 to 65535); refused and not opened, under every starter policy"),
    # -- the gateway in front of a resource (prismpath/gateway): an HTTP request to a service behind a PrismPath
    # gateway that its policy does not allow is refused with a 403, whoever sent it and by whatever client.
    (131, "gateway:request-refused",     "routing",   "an HTTP request to a resource behind a PrismPath gateway that the gateway's policy refuses, or that the gateway cannot read, decide or receipt (a request it cannot read is never forwarded); answered with a 403 and not forwarded"),
    # -- the owner's zones (prismpath/agent/zones.py, every starter): a change to a file the owner's zone file protects, or
    # whose reach into one is not known, waits for the person, so protected code is asked about whatever the worker is.
    (132, "agent:zone-asked",            "routing",   "an agent call that would change a file that reaches code in one of the owner's zones, or whose reach is not known (no zone information point answered, or the file is not one it can read), with none of the earlier refusals holding, under every starter policy; escalated and not run"),
    # -- state across calls (prismpath/reading/session_state.py, the `session` starter): what this session already did, read from its
    # own receipts, makes a call that would have run without asking wait for the person.
    (133, "agent:session-change-asked",  "routing",   "an agent call that would change a file inside the workspace, commit, or push to an allowed remote, in a session that already made a change to code in one of the owner's zones (a change whose reach was protected or not known, asked about or let through) or whose history could not be read, with none of the earlier refusals holding, under the session starter policy; escalated and not run"),
    (134, "agent:session-shell-asked",   "routing",   "an agent shell command that would run without asking (a read only command or a local git operation inside the workspace), in a session that already ran many shell commands or whose history could not be read, with none of the earlier refusals holding, under the session starter policy; escalated and not run"),
    # -- policy distribution (docs/design/spec-policy-distribution.md, section 18): the distribution envelope, its
    # verifier, the enforcement point and controller machines, revocation, rotation, the widening rule and the
    # fleet view. The classes follow the spec's table, and the codes are appended after 134 in its order.
    (135, "dist:bad-format",             "authority", "a sealed envelope, a distribution envelope or a trust body that does not read as its format (a missing or extra member, a value outside its form, an unknown artifact or target kind, a wrong container); refused and nothing staged"),
    (136, "dist:unknown-key",            "authority", "a distribution envelope with no signature by a key the trust store holds, or fewer counting signatures than the threshold, or a trust store that cannot be read; refused and nothing staged"),
    (137, "dist:target-mismatch",        "authority", "a distribution envelope that is not for this enforcement point's target kind, for an artifact its kind uses, or for its stream; refused and nothing staged"),
    (138, "dist:body-mismatch",          "authority", "a distributed body or a fetched blob whose size or SHA-256 is not the one its envelope or its request names; refused and nothing staged"),
    (139, "dist:seq-replay",             "authority", "a distribution envelope whose seq is below the stream's floor, or at the floor with an envelope id not committed there, or below the staged seq; refused and nothing staged"),
    (140, "dist:not-yet-valid",          "authority", "a distribution envelope read when the enforcement point's time is more than the allowed skew before its not_before; refused and nothing staged"),
    (141, "dist:expired",                "authority", "a distribution envelope read when the enforcement point's time is at or past its expires, or an active release whose envelope expired; refused, or the release lapses"),
    (142, "dist:revoked",                "authority", "a distribution envelope whose id or policy hash is on the signed revocation list, refused; an active release whose seq a raised floor has passed lapses with it"),
    (143, "dist:widening-unsigned",      "authority", "a release that allows more than the active one, or cannot be shown not to, without a covering signed widening statement, or whose signer said it does not widen when it does; refused and nothing staged"),
    (144, "dist:trust-replay",           "authority", "a revocation list or a key rotation whose seq is not the enforcement point's trust sequence plus one, or a revocation list that would restore trust by dropping a key or an entry no floor has passed; refused and the trust store unchanged"),
    (145, "dist:rotation-invalid",       "authority", "a key rotation without a valid signature by the key it adds, or that retires an unknown key, or adds the enforcement point's own instance key or a revoked key; refused and the trust store unchanged"),
    (146, "dist:legacy-refused",         "authority", "an older signed form (a ppt-pack/1 pack, a core image attestation, a signed destination table, a grant, a cFS table signature or a mesh message) where a distribution envelope is required; refused"),
    (147, "dist:hatch-refused",          "authority", "an escape hatch that would skip a check, asked for in a production build; refused and the check runs"),
    (148, "dist:too-large",              "envelope",  "a distribution envelope, a body or a revocation list beyond the bound the enforcement point sets for it; refused and nothing staged"),
    (149, "dist:derived-mismatch",       "envelope",  "a distributed artifact derived from the policy (an edge table, a sandbox profile) that is not byte for byte what the enforcement point compiles from the staged policy; refused and nothing staged"),
    (150, "dist:frame-invalid",          "wire",      "a distribution frame or chunk outside its offered transfer, a chunk with no offer, or an assembled part whose hash is not the offered one; the transfer is dropped"),
    (151, "dist:not-staged",             "state",     "a commit that names no staged release; answered with a state record and nothing changes"),
    (152, "dist:incomplete",             "state",     "a release that lacks an artifact its target kind needs, or whose envelopes disagree on stream, seq or policy; not committed and the active release stays"),
    (153, "dist:policy-lapsed",          "state",     "a decision asked of an enforcement point that has no active release (it lapsed at expiry or by revocation, or none was ever committed); refused"),
    (154, "dist:floor-lost",             "state",     "the enforcement point's floor cannot be read, so it is locked, admits no release and decides nothing until it is provisioned again"),
    (155, "fleet:state-invalid",         "wire",      "a state record that does not read, is from no enrolled enforcement point, is not signed by its enrolled instance key, or carries the hold bit from a target that has no hold setting; filed by the controller"),
    (156, "fleet:state-replay",          "wire",      "a state record whose counter is not above the last one the controller accepted from that enforcement point, or whose epoch is neither the controller's current one nor the one before; filed by the controller"),
    (157, "fleet:policy-mismatch",       "wire",      "an enforcement point reports a policy hash, a seq or a Facet preamble other than the one the controller expects for it; filed by the controller"),
    (158, "fleet:silent",                "wire",      "no accepted state record from an enforcement point for three heartbeat intervals; filed by the controller"),
    (159, "dist:held",                   "state",     "an enforcement point deciding under an expired release because its deployment chose to hold at expiry, or an action refused because of that hold; marked in every state record and receipt while it lasts"),
    (160, "policy:out-of-domain",        "envelope",  "a policy whose rule names a value outside its field's reading domain, the values the installer defined for it (a tool or a category value the classifier does not produce, a bool constant that is not true or false, an int named outside its min and max); refused when the policy is loaded and when it is checked, since such a value is a resource nobody accounted for"),
    (161, "dist:fallback",               "state",     "an enforcement point deciding under its installed fallback policy because no release is active; marked in every state record while it lasts and filed by the controller"),
    (162, "dist:floor-allowed",          "state",     "a request the installed action floor allowed, whatever the policy says; an allow that was not the policy's"),
    (163, "dist:install-lost",           "state",     "an install set or an install record that no longer reads at start, so the enforcement point runs without that action floor, fallback policy or ceiling"),
    (164, "dist:install-widened",        "state",     "an install set applied or handed over that allows more than the one before it, or is the first of its kind; filed until it is acknowledged at the controller, which is detection only"),
    (165, "dist:above-ceiling",          "envelope",  "a release or an install set that allows what the installed ceiling does not, or a ceiling the held sets are above"),
    (166, "dist:floor-rate",             "routing",   "a request the action floor would have allowed, escalated because the signed rate of floor allows is spent, or an operator's answer refused past its signed answer rate"),
    (167, "dist:floor-broad",            "envelope",  "an action floor with a default or catch all, a rule that names no one action or lacks a required test, a test of a field that is not independent, or more rules or entries than its bound"),
    (168, "dist:answer-unbound",         "authority", "an operator's signed answer that names no open escalation of this enforcement point, or one already answered"),
    (169, "dist:reconciling",            "state",     "a decision the action floor and the fallback policy leave, a commit or a rollback asked of an enforcement point whose runtime may not run what it holds, after the runtime step of a commit, a rollback, a lapse, an install set or a start failed; marked in every state record while it lasts and filed by the controller"),
    (170, "dist:save-failed",            "state",     "a step refused because a write the enforcement point makes before it acts did not take, which is an action floor override or an operator's answer allow whose count or answered mark did not save, the override not allowed and the escalation left open, and in the C core also an install set, a staged install statement or install change statement, an install trust statement, a revocation, a rotation, a controller statement, a time floor, a commit, a rollback or an abort; a C enforcement point locked by such a write answers it until a restart"),
    (171, "dist:floor-unable",           "state",     "a matched action floor rule that could not answer because an independent field was absent or stale, its rate was spent with no escalation, its save failed, zone_reach was unknown, the runtime did not hold the action floor, or its escalation closed unanswered, and the controller finding for it"),
    (172, "dist:reconcile-timeout",      "state",     "a reconciling enforcement point passed its reconcile deadline, lapsed its held release and ran its kind's reset into contained, and the controller finding while status 4 lasts"),
    (173, "dist:bounds-missing",         "state",     "a release refused at staging, at commit or at a rollback because the enforcement point does not hold both an installed action floor and an installed ceiling, or only a ceiling where its layout labels no command field, a fallback policy refused because it holds no ceiling, and the cause its heartbeat carries until it has held both; a policy cannot be checked as inside its bounds without both"),
    (174, "agent:zone-contract-asked",   "routing",   "an agent call that would change a file and would break a contract statement the owner signed in the zone file beside the protected names and Context Cloud found to hold (zone_contract breaks), or whose effect on one the zone information point cannot read (zone_contract unknown), with none of the earlier refusals holding, under every starter policy; escalated and not run"),
    # -- the owner's protected files held read only for every shell command (prismpath/agent/zone_hold.py): a protected
    # file that is a symbolic link, goes through a linked directory or has another hard link cannot be held by its path,
    # so a shell command run while one is there waits for the person instead of running without that hold.
    (175, "agent:zone-link-asked",       "routing",   "an agent shell command run while a file the owner's zone protects is a symbolic link, goes through a linked directory or has another hard link, so the per call sandbox cannot hold it read only by its path; escalated and not run, and run with the other protected files held if the person approves"),
    # -- the home's generation held outside the home (prismpath/ledgers/home_generation.py): a witness that holds the
    # last generation a home reported refuses a home whose signed files are an older set put back, or that was emptied
    # and initialised again, so neither is told apart from a home that simply never changed.
    (176, "agent:home-generation-older", "authority", "an agent home whose generation is lower than the one its outside witness holds, or is the same generation with another floor than the witness holds, so a whole earlier set of its signed files was put back or another story was told at that generation; every call is refused and a write that would record the lower generation is refused, unless the owner signed a reset"),
    (177, "agent:home-emptied",          "state",     "an agent home that holds no floor and the first generation, initialised again, while its outside witness holds a later generation for it, so the home was emptied of its floor, attestation and manifest copy; every call is refused and a write that would record the first generation is refused, unless the owner signed a reset"),
    (178, "dist:below-threshold",        "authority", "a distribution envelope with at least one counting authority signature and fewer than the threshold the trust store names, refused and nothing staged; no counting signature at all keeps the cause it had before the threshold went above one"),
    # -- the second observer of shell commands (prismpath/ledgers/run_observer.py): `prismpath agent verify` holds what the
    # per call sandbox's runner reports of its own against the receipts, and a run it reports a command for that no
    # receipt allowed is not complete. Numbers 176 to 178 are taken on other branches; a number is taken at merge.
    (179, "agent:unreceipted-run",       "state",     "a governed agent run whose per call sandbox runner reported running a shell command that no receipt in the run's journal allowed (no receipt, a receipt that refused it, another tool use id or another command digest, or a gap in the runner's reports), found by `prismpath agent verify` and `doctor`, so the run is not complete; it shows a command the runner ran without a receipt and cannot show one run outside the runner"),
)

DIST_RECONCILE_TIMEOUT = 172

CODES: Dict[int, Tuple[str, str, str]] = {cause_code: (canonical_name, class_name, description)
                                          for cause_code, canonical_name, class_name, description in REGISTRY}
NAMES: Dict[str, int] = {canonical_name: cause_code for cause_code, canonical_name, _k, _d in REGISTRY}

# The name a shell command run while a protected file is a link carries, for a reader that compares the cause of a
# decision by name (prismpath/agent/zone_hold.py) and so need not spell it.
ZONE_LINK_ASKED = CODES[175][0]

# The names a home found older or emptied by its witness carries (prismpath/ledgers/home_generation.py).
HOME_GENERATION_OLDER = CODES[176][0]
HOME_EMPTIED = CODES[177][0]
# The name a run carries when the runner reported a command no receipt allowed (prismpath/ledgers/run_observer.py).
UNRECEIPTED_RUN = CODES[179][0]

# The engine's stop vocabulary (engine.py `stopped`), mapped onto the registry. 'terminal'
# and 'waiting' are clean outcomes and deliberately have no cause code.
ENGINE_STOP_TO_CAUSE: Dict[str, int] = {
    "stuck": NAMES["route:stuck"],
    "needs_human": NAMES["route:needs-human"],
    "max_steps": NAMES["route:max-steps"],
    "contract_violation": NAMES["route:contract-violation"],
}


def name(code: int) -> Optional[str]:
    entry = CODES.get(code)
    return entry[0] if entry else None


def code(cause_name: str) -> Optional[int]:
    return NAMES.get(cause_name)


def reason_name(reason: str) -> str:
    """The registry name a refusal string carries: a parameterized one has a `:<detail>` past the name."""
    return ":".join(reason.split(":")[:2])


def cause_class(code_or_name) -> Optional[str]:
    cause_code = NAMES.get(code_or_name) if isinstance(code_or_name, str) else code_or_name
    entry = CODES.get(cause_code) if cause_code is not None else None
    return entry[1] if entry else None


def registry_sha256() -> str:
    """A stable hash over (code, name, class) triples — the frozen-value anchor the tests pin.
    Codes, names, and classes may not change. Descriptions are not in this hash, because a description may be
    reworded without moving the registry. They have their own hash, `descriptions_sha256`, so that a change in what a
    cause means is a visible step that the crosswalk review follows."""
    blob = "\n".join(f"{cause_code}|{canonical_name}|{class_name}"
                     for cause_code, canonical_name, class_name, _d in REGISTRY).encode()
    return hashlib.sha256(blob).hexdigest()


def description_sha256(cause_code: int) -> Optional[str]:
    """The hash of one cause's description, or None for a code that is not registered."""
    entry = CODES.get(cause_code)
    return hashlib.sha256(entry[2].encode()).hexdigest() if entry else None


def descriptions_sha256() -> str:
    """A stable hash over every (code, description) pair, the second anchor beside `registry_sha256`. It moves when
    any description is edited, and tests/test_cause_description_pin.py then asks for a dated crosswalk review of each
    cause whose description changed. The authority for what a cause means is the description in REGISTRY."""
    blob = "\n".join(f"{cause_code}|{description}"
                     for cause_code, _name, _class, description in REGISTRY).encode()
    return hashlib.sha256(blob).hexdigest()

# The old private names stay importable. Patching one of them does not reach this module's own readers.
_REGISTRY = REGISTRY
