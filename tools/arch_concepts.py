# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The concept table of the architecture guard (tools/arch_guard.py): the idea a reader finds each production file
under, apart from the layer that says who may import whom. Dependency free (stdlib only)."""


def concept_of(path, entries):
    """The concept whose longest matching entry covers `path`, or None. An entry is a file, or a directory ending in a slash."""
    best = None
    for entry, concept in entries.items():
        if (path == entry or (entry.endswith("/") and path.startswith(entry))) and (best is None or len(entry) > len(best[0])):
            best = (entry, concept)
    return best[1] if best else None


def concept_problems(config, resolver, files):
    """Problems of the concept table: an entry listed under two concepts, one that names no file, and a production file
    no entry covers. An alias module takes the concept of the module it names, so it needs no entry of its own."""
    if "concepts" not in config:                     # a config with no concept table has no concept contract to hold
        return []
    entries, problems = {}, []
    for concept, names in config["concepts"].items():
        for entry in names:
            if entry in entries and entries[entry] != concept:
                problems.append(f"the concept entry {entry} is under two concepts, {entries[entry]} and {concept}")
            entries[entry] = concept
            if not any(path == entry or (entry.endswith("/") and path.startswith(entry)) for path in files):
                problems.append(f"the concept {concept} lists {entry}, which names no production file; remove it in the change that removes the file")
    for path in files:
        if not resolver.is_alias(path) and concept_of(path, entries) is None:
            problems.append(f"{path} is in no concept; add it to the concepts of tools/arch_guard.config.json")
    return problems
