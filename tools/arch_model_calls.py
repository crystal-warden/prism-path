# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The model call rule of the architecture guard (tools/arch_guard.py, docs/design/spec-guard-onion.md step 5): a call
to a model that is not routed through a guard. Dependency free (stdlib only).

A model call is one of two things the package does. It posts to a chat completions endpoint, which shows as a string
containing `chat/completions` among the arguments of a call. Or it calls a function named `generate` with the
arguments of a model port (`AdjudicatorPort.adjudicate` takes the model as `generate`). A model call is routed through
a guard when the function it sits in also calls `guarded_exchange`, which is how a worker puts the guard's floor
before the model and after it. The adjudicator port keeps its call for a caller that passes no guard, because the
guard is an optional layer (spec-guard-onion.md section 1), and that call is routed since the same function
holds the guarded path. Every other model call is one line of the baseline, so a new one fails the guard."""
import ast
import os

GUARD_CALL = "guarded_exchange"
ENDPOINT_TEXT = "chat/completions"
PORT_CALL = "generate"


def _called_name(call):
    """The bare or attribute name a call is made through, or None."""
    if isinstance(call.func, ast.Name):
        return call.func.id
    return call.func.attr if isinstance(call.func, ast.Attribute) else None


def _is_model_call(call):
    """True for a post to a chat completions endpoint, and for a bare call of a model port's `generate`."""
    if isinstance(call.func, ast.Name) and call.func.id == PORT_CALL and call.args:
        return True
    arguments = list(call.args) + [keyword.value for keyword in call.keywords]
    return any(isinstance(part, ast.Constant) and isinstance(part.value, str) and ENDPOINT_TEXT in part.value
               for argument in arguments for part in ast.walk(argument))


def _scopes(tree):
    """(name, the nodes the scope itself holds) for the module and each function, the nodes of a nested function
    belonging to that function and not to the one around it."""
    found = []

    def collect(owner, name):
        held, pending = [], list(ast.iter_child_nodes(owner))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                collect(node, node.name)
                continue
            held.append(node)
            pending.extend(ast.iter_child_nodes(node))
        found.append((name, held))
    collect(tree, "<module>")
    return found


def unrouted_model_calls(tree):
    """[(scope name, line)] of each model call in `tree` whose scope does not also call `guarded_exchange`, in line
    order."""
    sites = []
    for name, nodes in _scopes(tree):
        calls = [node for node in nodes if isinstance(node, ast.Call)]
        if any(_called_name(call) == GUARD_CALL for call in calls):
            continue
        sites += [(name, call.lineno) for call in calls if _is_model_call(call)]
    return sorted(sites, key=lambda site: site[1])


def model_call_sites(package_directory, config):
    """([baseline lines], [problems]). Each unrouted model call is a line `file :: scope #n`, numbered in line order
    within its scope. The tests and the directories `layer_exempt_dirs` names are not read."""
    exempt = set(config.get("layer_exempt_dirs", ["tests"])) | {"__pycache__"}
    lines, problems = [], []
    for directory, subdirectories, files in os.walk(package_directory):
        subdirectories[:] = sorted(name for name in subdirectories if name not in exempt)
        for filename in sorted(name for name in files if name.endswith(".py")):
            path = os.path.relpath(os.path.join(directory, filename), package_directory).replace(os.sep, "/")
            try:
                with open(os.path.join(directory, filename), encoding="utf-8") as handle:
                    tree = ast.parse(handle.read(), filename=path)
            except (OSError, SyntaxError) as error:
                problems.append(f"{path} cannot be read by the model call rule ({type(error).__name__})")
                continue
            counts = {}
            for scope, _line in unrouted_model_calls(tree):
                counts[scope] = counts.get(scope, 0) + 1
                lines.append(f"{path} :: {scope} #{counts[scope]}")
    return sorted(lines), problems
