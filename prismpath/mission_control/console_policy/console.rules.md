---
name: console_actions
description: the actions Mission Control may take on a governed resource; an action no rule allows is refused
start: core_decision
field.console_reading_version: int min=1 max=1
field.action: category
field.interface: category
---
## core_decision
The starter policy the Mission Control console decides each of its actions with before the action changes anything.
A console action is read into the fields above. `action` names what the operator asked for and `interface` names the
console interface that asked, so an action reached through an interface that does not offer it is refused.
Compile with `prismpath policy compile console.rules.md -o console.core.json`.

The operating interface starts, follows, stops, pauses and resumes a sprint, answers a run that waits for a person,
and writes a routing lock.
-> allow: when interface == "operating" and action in ["sprint.start", "sprint.select", "sprint.auto", "sprint.stop", "sprint.pause", "sprint.resume", "queue.decide", "queue.event", "quality.lock"]

The authoring interface edits a flow document or its fixtures and scaffolds a new flow.
-> allow: when interface == "authoring" and action in ["file.edit", "author.scaffold"]

Everything else is refused, so the policy does not rest on the core's own refusal of an action no rule holds.
-> refuse route:no-matching-edge: always
