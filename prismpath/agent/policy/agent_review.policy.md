---
name: agent-review
description: the manifest of the review starter
policy.id: agent-review-1
policy.stream: agent-review
policy.seq: 1
policy.targets: agent
policy.rules: agent_review.rules.md
policy.rules_sha256: dcbc76e5286a6c6aeddc6be56d57de5a00e0f51ebe417bdbd1c96953f6030844
policy.image: agent_review.core.json
policy.image_sha256: 3a4137359b9588a0c7054e03e3b1b778a6ae6c8bc7040a1dedb71a96763a193c
policy.widens: yes
policy.valid_days: 90
policy.cc_required_certainty: likely
policy.cc_engine_agreement: 1
---
## manifest
This is the policy manifest of the review starter, `agent_review`. It names the rules source and the image it compiles to, each by path and sha256, and it names no egress hosts and no zones, so a release sealed from it reaches no extra host and declares no zone. Its Context Cloud requirements are today's defaults: a likely answer of Context Cloud alone reads a change as reaching a zone. It writes no process limit, call timeout, shell count, toolchain directory or read only mount, so a run keeps the launcher's own values.

The keys are written once here, in this file. Record it in an agent home with `prismpath agent init --policy agent_review.policy.md`, which signs a copy with the home's authority key. For a stream, sign it with `prismpath authorize sign agent_review.policy.md --version 1` (the version is `policy.seq`), and check it with `prismpath policy manifest check agent_review.policy.md --pub <authority key>`. Change the rules source and the hashes above no longer hold until they are written again.

The one rule below exists only because a signed document must parse as a flow. It refuses.
-> refuse_135: always
