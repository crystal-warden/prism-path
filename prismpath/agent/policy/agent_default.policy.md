---
name: agent-default
description: the manifest of the default starter
policy.id: agent-default-1
policy.stream: agent-default
policy.seq: 1
policy.targets: agent
policy.rules: agent_default.rules.md
policy.rules_sha256: 5d78c02a16abeaa6343edec958a4aa83caabb1bdaf7367f3efec50b6772e2e95
policy.image: agent_default.core.json
policy.image_sha256: eeee1890b7f51d48ce99f316cb80b81d2408b1966f1c9d566fa2f6e069995a09
policy.widens: yes
policy.valid_days: 90
policy.cc_required_certainty: likely
policy.cc_engine_agreement: 1
---
## manifest
This is the policy manifest of the default starter, `agent_default`. It names the rules source and the image it compiles to, each by path and sha256, and it names no egress hosts and no zones, so a release sealed from it reaches no extra host and declares no zone. Its Context Cloud requirements are today's defaults: a likely answer of Context Cloud alone reads a change as reaching a zone. It writes no process limit, call timeout, shell count, toolchain directory or read only mount, so a run keeps the launcher's own values.

The keys are written once here, in this file. Record it in an agent home with `prismpath agent init --policy agent_default.policy.md`, which signs a copy with the home's authority key. For a stream, sign it with `prismpath authorize sign agent_default.policy.md --version 1` (the version is `policy.seq`), and check it with `prismpath policy manifest check agent_default.policy.md --pub <authority key>`. Change the rules source and the hashes above no longer hold until they are written again.

The one rule below exists only because a signed document must parse as a flow. It refuses.
-> refuse_135: always
