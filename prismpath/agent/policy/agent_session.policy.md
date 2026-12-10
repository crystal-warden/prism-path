---
name: agent-session
description: the manifest of the session starter
policy.id: agent-session-1
policy.stream: agent-session
policy.seq: 1
policy.targets: agent
policy.rules: agent_session.rules.md
policy.rules_sha256: 198197febfeee5d11412ea50246fad10056b0fad3343c20db6a97b438a065d4e
policy.image: agent_session.core.json
policy.image_sha256: e9dc0533f27ef770c949846d10d2bc7559e76340eec3882d6d18027b5c326204
policy.widens: yes
policy.valid_days: 90
policy.cc_required_certainty: likely
policy.cc_engine_agreement: 1
---
## manifest
This is the policy manifest of the session starter, `agent_session`. It names the rules source and the image it compiles to, each by path and sha256, and it names no egress hosts and no zones, so a release sealed from it reaches no extra host and declares no zone. Its Context Cloud requirements are today's defaults: a likely answer of Context Cloud alone reads a change as reaching a zone. It writes no process limit, call timeout, shell count, toolchain directory or read only mount, so a run keeps the launcher's own values.

The keys are written once here, in this file. Record it in an agent home with `prismpath agent init --policy agent_session.policy.md`, which signs a copy with the home's authority key. For a stream, sign it with `prismpath authorize sign agent_session.policy.md --version 1` (the version is `policy.seq`), and check it with `prismpath policy manifest check agent_session.policy.md --pub <authority key>`. Change the rules source and the hashes above no longer hold until they are written again.

The one rule below exists only because a signed document must parse as a flow. It refuses.
-> refuse_135: always
