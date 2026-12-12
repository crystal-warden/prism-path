// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Alpha renaming inside one function (`_renamable`, `_rename`): a name that is local to the function and only ever bound
//! by a plain assignment, an augmented or annotated assignment, a `for` target or a `with` target is renamed to a
//! canonical name in order of first binding, so two versions that differ only by a consistent renaming are equal.
//!
//! Never renamed: parameters, names declared `global` or `nonlocal` anywhere in the function, names bound any other way
//! (`except ... as`, import, a nested def or class, a walrus, a comprehension target), names bound in a nested function,
//! lambda or class, attributes, keyword names at call sites, module and class names. No renaming at all in a function
//! that uses `locals`, `vars`, `dir`, `eval`, `exec`, `globals`, `_getframe`, `currentframe` or `f_locals`, has a `match`
//! statement, or has an f-string debug specifier.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::tables::{DYNAMIC_NAMES, FRAME_ATTRIBUTES};
use super::tree_edit::{aliases, constant_text, names_below, own_nodes, parameter_names, set};
use crate::agent::contextcloud::pyast::{NodeId, Tree};

/// Whether `str.rstrip()` of Python takes this character away. It is the White_Space property and also the four
/// separators U+001C to U+001F, which Rust's `char::is_whitespace` does not hold.
fn is_python_space(character: char) -> bool {
    character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character)
}

/// `_debug_fstring`: a text part that ends in `=` right before a replacement field, which is how `f"{name=}"` reads.
fn has_debug_specifier(tree: &Tree, function: NodeId) -> bool {
    tree.walk(function).into_iter().filter(|node| tree.kind(*node) == "JoinedStr").any(|joined| {
        let values = tree.list(joined, "values");
        values.windows(2).any(|pair| {
            tree.kind(pair[1]) == "FormattedValue"
                && tree.kind(pair[0]) == "Constant"
                && constant_text(tree, pair[0]).is_some_and(|text| text.trim_end_matches(is_python_space).ends_with('='))
        })
    })
}

/// Whether the function gives its locals to anything that can look at them.
fn shows_its_locals(tree: &Tree, function: NodeId) -> bool {
    tree.walk(function).into_iter().any(|node| match tree.kind(node) {
        "Name" => tree.text(node, "id").is_some_and(|name| DYNAMIC_NAMES.contains(&name)),
        "Attribute" => tree.text(node, "attr").is_some_and(|name| FRAME_ATTRIBUTES.contains(&name)),
        "Match" => true,
        _ => false,
    }) || has_debug_specifier(tree, function)
}

/// `_renamable`: name to order of first binding, for the names of `function` that may be renamed. Empty when none may be.
fn renamable(tree: &Tree, function: NodeId) -> BTreeMap<String, usize> {
    if shows_its_locals(tree, function) {
        return BTreeMap::new();
    }
    let mut plain: Vec<String> = Vec::new();
    let mut other: HashSet<String> = tree.child(function, "args").map(|arguments| parameter_names(tree, arguments)).unwrap_or_default().into_iter().collect();
    let own = own_nodes(tree, function);
    let own_ids: HashSet<NodeId> = own.iter().copied().collect();
    for node in &own {
        match tree.kind(*node) {
            "Name" if tree.word(*node, "ctx") == Some("Store") => {
                let name = tree.text(*node, "id").unwrap_or("").to_string();
                if !plain.contains(&name) {
                    plain.push(name);
                }
            }
            "NamedExpr" => {
                other.extend(tree.child(*node, "target").and_then(|target| tree.text(target, "id")).map(str::to_string));
            }
            "ExceptHandler" => {
                other.extend(tree.text(*node, "name").map(str::to_string));
            }
            "Import" | "ImportFrom" => {
                for (name, alias) in aliases(tree, *node) {
                    other.insert(alias.unwrap_or(name).split('.').next().unwrap_or("").to_string());
                }
            }
            "FunctionDef" | "AsyncFunctionDef" | "ClassDef" => {
                other.extend(tree.text(*node, "name").map(str::to_string));
            }
            "comprehension" => {
                if let Some(target) = tree.child(*node, "target") {
                    other.extend(names_below(tree, target));
                }
            }
            _ => {}
        }
    }
    for node in tree.walk(function) {
        if node == function {
            continue;
        }
        match tree.kind(node) {
            "Global" | "Nonlocal" => other.extend(tree.texts(node, "names")),
            "FunctionDef" | "AsyncFunctionDef" | "Lambda" => {
                if let Some(arguments) = tree.child(node, "args") {
                    other.extend(parameter_names(tree, arguments));
                }
                if tree.kind(node) != "Lambda" {
                    other.extend(tree.text(node, "name").map(str::to_string));
                }
            }
            "ClassDef" => {
                other.extend(tree.text(node, "name").map(str::to_string));
                other.extend(names_below(tree, node));
            }
            "ExceptHandler" => {
                other.extend(tree.text(node, "name").map(str::to_string));
            }
            "Name" if tree.word(node, "ctx") == Some("Store") && !own_ids.contains(&node) => {
                other.extend(tree.text(node, "id").map(str::to_string));
            }
            "comprehension" => {
                if let Some(target) = tree.child(node, "target") {
                    other.extend(names_below(tree, target));
                }
            }
            _ => {}
        }
    }
    plain.into_iter().enumerate().filter(|(_, name)| !other.contains(name)).map(|(order, name)| (name, order)).collect()
}

/// `_rename`: every function, in the order `ast.walk` finds them, gets the canonical names of its renamable locals.
pub fn rename_locals(tree: &mut Tree) {
    let functions: Vec<NodeId> = tree.walk(tree.root).into_iter().filter(|node| tree.is(*node, &["FunctionDef", "AsyncFunctionDef"])).collect();
    let mut counter = 0;
    for function in functions {
        let mapping = renamable(tree, function);
        if mapping.is_empty() {
            continue;
        }
        counter += 1;
        // a NUL cannot appear in source, so a canonical name never meets a name of the program
        let canonical: HashMap<String, String> = mapping.into_iter().map(|(name, order)| (name, format!("\0{counter}_{order}"))).collect();
        for node in tree.walk(function) {
            if tree.kind(node) == "Name" {
                if let Some(renamed) = tree.text(node, "id").and_then(|name| canonical.get(name)) {
                    let renamed = renamed.clone();
                    set(tree, node, "id", crate::agent::contextcloud::pyast::Field::Text(renamed));
                }
            }
        }
    }
}
