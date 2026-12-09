---
name: agent-session
description: the manifest of the session starter
policy.id: agent-session-1
policy.stream: agent-session
policy.seq: 1
policy.targets: agent
policy.rules: agent_session.rules.md
policy.rules_sha256: 5432ec123e9bee50cfa68770eea18015e457b14a109409ff8fbd460cea6738b7
policy.image: agent_session.core.json
policy.image_sha256: 4cd977199fa2dea003014954e181b7173472caf83a70eb532dda4d1a965cdfe7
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
