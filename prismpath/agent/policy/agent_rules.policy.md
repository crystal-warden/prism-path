---
name: agent-rules
description: the manifest of the strict starter
policy.id: agent-rules-1
policy.stream: agent-rules
policy.seq: 1
policy.targets: agent
policy.rules: agent_rules.rules.md
policy.rules_sha256: d9e8ca15afb1554c0d7c43b09e83024cb12859c4bb43819df879429f11cda3e5
policy.image: agent_rules.core.json
policy.image_sha256: 3bfe2f68d116b6b2709811176512f9efdab471815f92ef8dd6af4c4efbf3723f
policy.widens: yes
policy.valid_days: 90
policy.cc_required_certainty: likely
policy.cc_engine_agreement: 1
---
## manifest
This is the policy manifest of the strict starter, `agent_rules`. It names the rules source and the image it compiles to, each by path and sha256, and it names no egress hosts and no zones, so a release sealed from it reaches no extra host and declares no zone. Its Context Cloud requirements are today's defaults: a likely answer of Context Cloud alone reads a change as reaching a zone. It writes no process limit, call timeout, shell count, toolchain directory or read only mount, so a run keeps the launcher's own values.

The keys are written once here, in this file. Record it in an agent home with `prismpath agent init --policy agent_rules.policy.md`, which signs a copy with the home's authority key. For a stream, sign it with `prismpath authorize sign agent_rules.policy.md --version 1` (the version is `policy.seq`), and check it with `prismpath policy manifest check agent_rules.policy.md --pub <authority key>`. Change the rules source and the hashes above no longer hold until they are written again.

The one rule below exists only because a signed document must parse as a flow. It refuses.
-> refuse_135: always
