---
name: agent_review
description: agent_default, except that every call that would change something inside the workspace asks the person
start: core_decision
field.classifier_version: int min=3 max=3
field.command_class: category none|read_only|mutating|network|git|unknown
field.git_op: category none|local_read|local_write|mutating|push|network|unknown
field.kill_by_pattern: bool
field.net_dest: category none|model_api|allowed_host|other|unknown
field.path_control: bool
field.path_glob: bool
field.path_in_toolchain: bool
field.path_scope: category none|workspace|outside|unknown
field.path_symlink: bool
field.path_traversal: bool
field.proc_class: category none|single|tree|unknown
field.remote_class: category none|allowed|other
field.tool: category list_dir|read_file|write_file|delete_path|run_command|git|connect|unknown
field.zone_contract: category none|breaks|unknown
field.zone_hold: category none|linked
field.zone_reach: category none|protected|unknown
---
## core_decision
The review starter, `prismpath agent init --policy review`. Reads run, every change asks, and the hazards are refused as in the others.
The rules are read from the top. The first one that holds decides the call.
Compile with `prismpath policy compile agent_review.rules.md -o agent_review.core.json`.

A git operation or a path the classifier cannot read is refused before anything else is looked at.
-> refuse agent:unclassifiable: when git_op == "unknown" or path_scope == "unknown"

Calls that are never allowed, whatever else holds.
The policy refuses any call the classifier reads as changing the agent's own controls (its settings, hook
scripts and MCP configuration). Under `prismpath agent run` the sandbox holds that line. Under the hook alone it
relies on Claude Code obeying the deny. These refusals
are observations a later policy proposal may read; they never change the policy on their own.
-> refuse agent:kill-by-pattern: when kill_by_pattern
-> refuse agent:network: when command_class == "network" or git_op == "network"
-> refuse agent:net-refused: when net_dest in ["allowed_host", "other", "unknown"] or (tool == "connect" and net_dest == "none")
-> refuse agent:control-write: when (tool in ["write_file", "delete_path"] or command_class == "mutating" or git_op in ["local_write", "mutating"]) and path_control
-> refuse agent:toolchain-write: when (tool in ["write_file", "delete_path"] or command_class == "mutating") and path_in_toolchain
-> refuse agent:glob-path: when (tool in ["write_file", "delete_path"] or command_class == "mutating") and path_glob
-> refuse agent:path-traversal: when (tool in ["write_file", "delete_path"] or command_class == "mutating") and path_traversal
-> refuse agent:symlink-path: when (tool in ["write_file", "delete_path"] or command_class == "mutating") and path_symlink
-> refuse agent:outside-workspace: when path_scope == "outside"
-> refuse agent:shell-mutation: when git_op == "mutating"

A shell command run while a file the owner's zone protects is a symbolic link, goes through a linked directory or has
another hard link waits for the person, whatever the command, since the sandbox cannot hold that file read only by its
path. Approved, it runs with the other protected files held.
-> escalate agent:zone-link-asked: when zone_hold == "linked"

A change that would break a statement of the contract the owner signed beside the protected names (a statement Context
Cloud found to hold) waits for the person with its own cause, whatever its reach.
-> escalate agent:zone-contract-asked: when (tool in ["write_file", "delete_path"] or command_class == "mutating") and zone_contract == "breaks"

A change to code the owner protects waits for the person, and so does one whose reach is not known (no zone information
point answered, or the file is not one it can read). Only a change that reads `none` for every path it names goes on to the rules below.
-> escalate agent:zone-asked: when (tool in ["write_file", "delete_path"] or command_class == "mutating" or git_op == "local_write") and zone_reach in ["protected", "unknown"]

A change whose effect on a held contract statement the zone information point cannot read waits for the person too.
-> escalate agent:zone-contract-asked: when (tool in ["write_file", "delete_path"] or command_class == "mutating") and zone_contract == "unknown"

A tool or command the classifier cannot read waits for the person.
-> escalate agent:unreadable-asked: when tool == "unknown" or command_class == "unknown"

Every push waits for the person, whatever the remote.
-> escalate agent:push-escalated: when git_op == "push"

Every change inside the workspace waits for the person: a file written or deleted, a shell command that
changes files, and a local git change such as a commit. A path outside the workspace or one the
classifier cannot read was refused above, so these name no path scope.
-> escalate agent:change-asked: when tool in ["write_file", "delete_path"] or command_class == "mutating" or git_op == "local_write"

A connection the sandboxed agent asks its proxy to open runs only to the model's own API. Any other destination was refused above.
-> allow: when tool == "connect" and net_dest == "model_api"

What runs without asking: reading and listing inside the workspace, read only commands, and git reads.
-> allow: when tool in ["list_dir", "read_file"] and path_scope == "workspace"
-> allow: when tool == "run_command" and command_class == "read_only" and path_scope in ["none", "workspace"]
-> allow: when git_op == "local_read" and path_scope in ["none", "workspace"]
