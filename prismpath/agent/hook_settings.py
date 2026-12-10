# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The hook entries `prismpath agent init` writes into a project's `.claude/settings.json`, and the launcher's own
settings file: which events run the hook, and how a settings document is merged and written. Settings are not a
decision, so they are not in `prismpath/agent/decide.py`; the launcher needs them and is not the command line."""
from __future__ import annotations

import json
from typing import Any, Dict

from prismpath.onion.home import AgentError

# (event, matcher) of the entries init writes. PreToolUse decides. The two Post events only record what became of a call
# whose receipt is already written (Run.outcome_of_hook); they cannot block anything and decide nothing.
HOOK_EVENTS = (("PreToolUse", "*"), ("SessionEnd", None), ("PostToolUse", "*"), ("PostToolUseFailure", "*"))


def is_ours(command: Any) -> bool:
    if not isinstance(command, str):
        return False
    words = command.replace('"', " ").replace("'", " ").split()
    if words[-3:] == ["||", "exit", "2"]:
        words = words[:-3]
    return len(words) >= 3 and words[-2:] == ["agent", "hook"] and words[-3].endswith("prismpath")


def merged_settings(settings: Dict[str, Any], command: str) -> Dict[str, Any]:
    """`settings` with the PreToolUse, SessionEnd, PostToolUse and PostToolUseFailure hook entries running `command`, every other key kept.
    An entry that already runs a PrismPath hook is pointed at `command` in place, so running it twice adds
    nothing."""
    out = json.loads(json.dumps(settings))
    hooks = out.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise AgentError("the settings' `hooks` is not an object; fix it by hand first")
    for event, matcher in HOOK_EVENTS:
        groups = hooks.setdefault(event, [])
        if not isinstance(groups, list):
            raise AgentError(f"the settings' `hooks.{event}` is not a list; fix it by hand first")
        found = False
        for group in groups:
            for hook in (group.get("hooks") if isinstance(group, dict) and isinstance(group.get("hooks"), list) else []):
                if isinstance(hook, dict) and is_ours(hook.get("command")):
                    hook["command"], hook["type"], found = command, "command", True
        if not found:
            entry: Dict[str, Any] = {"hooks": [{"type": "command", "command": command}]}
            if matcher is not None:
                entry = {"matcher": matcher, **entry}
            groups.append(entry)
    return out


def settings_text(settings: Dict[str, Any]) -> str:
    return json.dumps(settings, indent=2) + "\n"
