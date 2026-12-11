# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The import direction check of the architecture guard for one Rust crate.

The config's `rust_layers` names the crate, the layer of the crate root (lib.rs) and an ordered list of layers, lowest
first, each with the modules in it. A module is a path such as `dist` or `gateway::kind` and holds its descendants, and
the longest listed prefix of a module decides its layer, so one file of a directory can sit in a lower layer than the
rest of it. A module in no layer fails, so does a listed module that is gone, and so does a `use crate::` path or a
`crate::` path in code, or a `super::` or `self::` one, that reaches a module in a higher layer than the module it is
written in. Comments and string literals are taken out first, the way the bare word scan takes them out."""
import os
import re

try:                                              # run as a script (tools/ on the path) or imported as a package
    import arch_rust_words
except ImportError:
    from tools import arch_rust_words

USE_STATEMENT = re.compile(r"\buse\s+([^;]+);")
PATH_IN_CODE = re.compile(r"(?<![\w:])(crate|super|self)((?:\s*::\s*\w+)+)")
INLINE_MODULE = re.compile(r"\bmod\s+\w+\s*\{")


def module_files(source_directory):
    """{module path tuple: file} for every module file of the crate. `bin` holds the entry points, which no layer owns."""
    modules = {}
    for directory, subdirectories, files in os.walk(source_directory):
        subdirectories[:] = sorted(name for name in subdirectories if name != "bin")
        for name in sorted(files):
            if not name.endswith(".rs"):
                continue
            relative = os.path.relpath(os.path.join(directory, name), source_directory).replace(os.sep, "/")
            parts = relative[:-3].split("/")
            if parts == ["lib"]:
                parts = []
            elif parts[-1] == "mod":
                parts = parts[:-1]
            modules[tuple(parts)] = os.path.join(directory, name)
    return modules


def known_modules(modules):
    """Every module path the crate has, a directory's own module included."""
    known = set()
    for path in modules:
        for length in range(len(path) + 1):
            known.add(path[:length])
    return known


def layer_table(layers_config):
    """({module path tuple: layer index}, [layer names])."""
    table, names = {}, []
    for index, layer in enumerate(layers_config["layers"]):
        names.append(layer["name"])
        for module in layer["modules"]:
            table[tuple(module.split("::")) if module else ()] = index
    return table, names


def layer_of(table, root_layer_index, module):
    """The layer index of `module`: its longest listed prefix, the crate root's layer for the root itself."""
    for length in range(len(module), 0, -1):
        if module[:length] in table:
            return table[module[:length]]
    return table.get((), root_layer_index)


def split_top_level(text):
    """`text` cut at the commas outside every brace."""
    parts, depth, start = [], 0, 0
    for position, character in enumerate(text):
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
        elif character == "," and depth == 0:
            parts.append(text[start:position])
            start = position + 1
    parts.append(text[start:])
    return [part.strip() for part in parts if part.strip()]


def expand_use_tree(tree):
    """Every path a `use` tree names, as a list of segments. `use crate::{a, b::c}` names crate::a and crate::b::c."""
    tree = re.sub(r"\s+", "", re.sub(r"\s+as\s+\w+", "", tree))
    if "{" not in tree:
        return [[segment for segment in tree.split("::") if segment and segment != "*"]]
    head, _, rest = tree.partition("{")
    body = rest[: rest.rindex("}")]
    prefix = [segment for segment in head.split("::") if segment]
    paths = []
    for part in split_top_level(body):
        for path in expand_use_tree(part):
            paths.append(prefix + [segment for segment in path if segment != "self"] if path != ["self"] else list(prefix))
    return paths


def inline_module_spans(code):
    """[(start, end)] character spans of the `mod name { ... }` blocks written inside the file."""
    spans = []
    for match in INLINE_MODULE.finditer(code):
        depth, position = 1, match.end()
        while position < len(code) and depth:
            depth += {"{": 1, "}": -1}.get(code[position], 0)
            position += 1
        spans.append((match.start(), position))
    return spans


def resolve(segments, module, in_inline_module, known):
    """The module a path written in `module` reaches, or None when it does not start from crate, super or self. A
    `super` written inside a `mod name { }` block of the file reaches the file's own module."""
    if not segments or segments[0] not in ("crate", "super", "self"):
        return None
    current = ()
    index = 0
    if segments[0] == "self":
        current, index = module, 1
    elif segments[0] == "super":
        current = module if in_inline_module else module[:-1]
        index = 1
        while index < len(segments) and segments[index] == "super":
            current, index = current[:-1], index + 1
    else:
        index = 1
    while index < len(segments) and current + (segments[index],) in known:
        current = current + (segments[index],)
        index += 1
    return current


def references(code, module, known):
    """[(line, target module)] for every path in `code` that starts from crate, super or self."""
    spans = inline_module_spans(code)
    found = []

    def line_of(position):
        return code.count("\n", 0, position) + 1

    def inside(position):
        return any(start <= position < end for start, end in spans)

    covered = []
    for match in USE_STATEMENT.finditer(code):
        covered.append((match.start(), match.end()))
        for path in expand_use_tree(match.group(1)):
            target = resolve(path, module, inside(match.start()), known)
            if target is not None:
                found.append((line_of(match.start()), target))
    for match in PATH_IN_CODE.finditer(code):
        if any(start <= match.start() < end for start, end in covered):
            continue
        segments = [match.group(1)] + [part for part in re.split(r"\s*::\s*", match.group(2)) if part]
        target = resolve(segments, module, inside(match.start()), known)
        if target is not None:
            found.append((line_of(match.start()), target))
    return found


def rust_layer_findings(root, config):
    """([findings], [problems]) for the crate the config's `rust_layers` names. A finding is one import of a higher layer."""
    layers_config = config.get("rust_layers")
    if not layers_config:
        return [], []
    source_directory = os.path.join(root, layers_config["crate"], "src")
    modules = module_files(source_directory)
    known = known_modules(modules)
    table, names = layer_table(layers_config)
    root_layer = names.index(layers_config["root_layer"])
    problems = []
    for module in table:
        if module not in known:
            problems.append(f"{layers_config['crate']}: the layer {names[table[module]]} lists {'::'.join(module)}, which is not a module of the crate")
    for module in sorted(modules):
        if module and not any(module[:length] in table for length in range(1, len(module) + 1)):
            problems.append(f"{layers_config['crate']}: the module {'::'.join(module)} is in no layer")
    findings = []
    for module, path in sorted(modules.items()):
        own = layer_of(table, root_layer, module)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        code = arch_rust_words.RUST_PROSE.sub(lambda match: re.sub(r"[^\n]", " ", match.group(0)), text)
        seen = set()
        for line, target in references(code, module, known):
            other = layer_of(table, root_layer, target)
            if other > own and (line, target) not in seen:
                seen.add((line, target))
                relative = os.path.relpath(path, root).replace(os.sep, "/")
                findings.append({"file": relative, "line": line, "module": "::".join(module) or "(crate root)",
                                 "layer": names[own], "imports": "::".join(target) or "(crate root)", "imported_layer": names[other],
                                 "fix": f"{names[other]} sits above {names[own]}; move what this needs down to a layer that {names[own]} may import, "
                                        f"or pass it in"})
    return findings, problems


def layer_issue_lines(root, config):
    """The findings and problems of `rust_layer_findings` as the one line each that the guard's layer section prints."""
    findings, problems = rust_layer_findings(root, config)
    return problems + [f"{finding['file']}:{finding['line']} {finding['module']} ({finding['layer']}) imports {finding['imports']} "
                       f"({finding['imported_layer']}); {finding['fix']}" for finding in findings]
