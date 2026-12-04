---
name: agent-rules
description: the manifest of the strict starter
policy.id: agent-rules-1
policy.stream: agent-rules
policy.seq: 1
policy.targets: agent
policy.rules: agent_rules.rules.md
policy.rules_sha256: b60a208c364f37c0a802dcb9d2adf6b5693b2addc49ff14d7a9d32286a491757
policy.image: agent_rules.core.json
policy.image_sha256: 2c549ba28d366228936f3f824e25671e8ae526a0e65ecfda6ff4fbad17aaa8a6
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
