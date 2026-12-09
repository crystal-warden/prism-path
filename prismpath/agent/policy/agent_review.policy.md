---
name: agent-review
description: the manifest of the review starter
policy.id: agent-review-1
policy.stream: agent-review
policy.seq: 1
policy.targets: agent
policy.rules: agent_review.rules.md
policy.rules_sha256: 5f1146b1de64aa406ea9969cb691be8660f9506ce88487e7f98c88245b0dba7a
policy.image: agent_review.core.json
policy.image_sha256: 0396c4ac57eae72dfb95d91d0f139d8fe6d666c2629c9c88eaf59cbf241f04e0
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
