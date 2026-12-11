// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! `edit_kind` and `behaviour_preserving`: what an edit to a Python file is, read from the text before and after it and
//! never from the model (`parsefacts.edit_kind`, `parsefacts.behaviour_preserving`).

use super::encoding::{all_utf8_declared, too_big};
use super::names::Markers;
use super::recursion::{copy_frames, dump_frames, exhausts, transform_frames};
use super::rename::rename_locals;
use super::strip::{drop_docstrings, DropAnnotations, Strip};
use super::tree_edit::Transformer;
use crate::agent::contextcloud::pyast::{self, dump, ParseError, Tree};

pub const EDIT_KINDS: [&str; 4] = ["comment", "docstring", "annotation", "code"];

/// The class name Python gives the exception `ast.parse` raises for a text the parser refused: an indentation problem is
/// an `IndentationError` and mixed tabs a `TabError`, both kinds of `SyntaxError`, and a tree too deep is a `RecursionError`.
pub fn exception_name(error: &ParseError) -> &'static str {
    let message = error.0.as_str();
    if message.contains("recursion depth") {
        "RecursionError"
    } else if message.contains("inconsistent use of tabs") || message.contains("TabError") {
        "TabError"
    } else if message.contains("indent") || message.contains("Indent") || message.contains("unindent") || message.contains("Dedent") {
        "IndentationError"
    } else {
        "SyntaxError"
    }
}

/// The text of the tree, which two trees are equal by.
fn text_of(tree: &Tree) -> String {
    dump(tree, tree.root)
}

/// The two parses of `edit_kind`, or `None` when any doubt remains. A pass that would run out of frames in Python is a doubt.
fn parsed(old: &str, new: &str) -> Option<(Tree, Tree)> {
    if !all_utf8_declared(&[old, new]) || too_big(&[old, new]) {
        return None;
    }
    let (old_tree, new_tree) = (pyast::parse(old).ok()?, pyast::parse(new).ok()?);
    (!exhausts(dump_frames(&old_tree)) && !exhausts(dump_frames(&new_tree))).then_some((old_tree, new_tree))
}

/// `edit_kind`: `comment` when the two parses are identical, `docstring` when they are once docstrings are dropped,
/// `annotation` when they are once annotations are dropped too, else `code`. Any doubt is `code`.
pub fn edit_kind(old: &str, new: &str) -> &'static str {
    let Ok(kind) = pyast::on_large_stack(|| edit_kind_on_this_thread(old, new)) else { return "code" };
    kind
}

fn edit_kind_on_this_thread(old: &str, new: &str) -> &'static str {
    let Some((old_tree, new_tree)) = parsed(old, new) else { return "code" };
    if text_of(&old_tree) == text_of(&new_tree) {
        return "comment";
    }
    let (mut old_plain, mut new_plain) = (old_tree.clone(), new_tree.clone());
    drop_docstrings(&mut old_plain);
    drop_docstrings(&mut new_plain);
    if text_of(&old_plain) == text_of(&new_plain) {
        return "docstring";
    }
    if exhausts(transform_frames(&old_plain)) || exhausts(transform_frames(&new_plain)) {
        return "code";
    }
    let without_annotations = |mut tree: Tree| {
        let root = tree.root;
        let replaced = DropAnnotations.visit(&mut tree, root);
        tree.root = replaced;
        tree
    };
    let (old_bare, new_bare) = (without_annotations(old_plain), without_annotations(new_plain));
    if exhausts(dump_frames(&old_bare)) || exhausts(dump_frames(&new_bare)) {
        return "code";
    }
    if text_of(&old_bare) == text_of(&new_bare) {
        return "annotation";
    }
    "code"
}

/// `_normalize`: the tree with what the file does not read taken out, as the text two versions are compared by.
fn normalized(tree: &Tree, markers: &Markers) -> Result<String, &'static str> {
    if exhausts(copy_frames(tree)) || exhausts(transform_frames(tree)) {
        return Err("RecursionError");
    }
    let mut copy = tree.clone();
    let mut strip = Strip::new(markers.docstrings_inert(), markers.annotations_inert());
    let root = copy.root;
    copy.root = strip.visit(&mut copy, root);
    rename_locals(&mut copy);
    if exhausts(dump_frames(&copy)) {
        return Err("RecursionError");
    }
    Ok(text_of(&copy))
}

/// `behaviour_preserving`: (value, why). True only when both texts parse and their normalized trees are equal.
pub fn behaviour_preserving(old: &str, new: &str) -> (bool, String) {
    match pyast::on_large_stack(|| behaviour_on_this_thread(old, new)) {
        Ok(answer) => answer,
        Err(_) => (false, "the normalization failed: RecursionError".to_string()),
    }
}

fn behaviour_on_this_thread(old: &str, new: &str) -> (bool, String) {
    if !all_utf8_declared(&[old, new]) {
        return (false, "a version declares an encoding but utf-8, or has a byte order mark".to_string());
    }
    if too_big(&[old, new]) {
        return (false, "a version is too big to read".to_string());
    }
    let mut trees = Vec::with_capacity(2);
    for text in [old, new] {
        match pyast::parse(text) {
            Ok(tree) => trees.push(tree),
            Err(error) => return (false, format!("a version does not parse: {}", exception_name(&error))),
        }
    }
    let markers = Markers::read(&trees[0]).union(&Markers::read(&trees[1]));
    let (first, second) = match (normalized(&trees[0], &markers), normalized(&trees[1], &markers)) {
        (Ok(first), Ok(second)) => (first, second),
        (Err(name), _) | (_, Err(name)) => return (false, format!("the normalization failed: {name}")),
    };
    if first == second {
        (true, "the syntax trees are equal after removing docstrings, annotations and renaming local names".to_string())
    } else {
        (false, "the syntax trees differ".to_string())
    }
}
