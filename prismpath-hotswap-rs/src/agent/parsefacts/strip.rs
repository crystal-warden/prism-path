// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the comparison leaves out of a tree: docstrings and annotations, as far as the file and the node allow
//! (`_Strip`, `_inert`), and the simpler passes `edit_kind` makes (`_drop_docstrings`, `_DropAnnotations`).

use std::collections::HashSet;

use super::tables::{EXCEPTION_BASES, SAFE_DECORATORS};
use super::tree_edit::{add, constant_text, docstring_of, generic_visit, own_nodes, set, without_first, Transformer};
use crate::agent::contextcloud::pyast::{Field, NodeId, Tree};

/// `_decorator_name`: the name a decorator is known by, looking through calls.
fn decorator_name(tree: &Tree, mut decorator: NodeId) -> String {
    while tree.kind(decorator) == "Call" {
        let Some(function) = tree.child(decorator, "func") else { return "?".to_string() };
        decorator = function;
    }
    match tree.kind(decorator) {
        "Attribute" => tree.text(decorator, "attr").unwrap_or("?").to_string(),
        "Name" => tree.text(decorator, "id").unwrap_or("?").to_string(),
        _ => "?".to_string(),
    }
}

/// `_safe_decorators`: every decorator is one that leaves the text and the annotations alone.
fn safe_decorators(tree: &Tree, node: NodeId) -> bool {
    tree.list(node, "decorator_list").into_iter().all(|decorator| SAFE_DECORATORS.contains(&decorator_name(tree, decorator).as_str()))
}

/// `_inert`: an annotation that only names things, so that removing it removes no call.
pub fn is_inert(tree: &Tree, node: Option<NodeId>) -> bool {
    let Some(node) = node else { return true };
    match tree.kind(node) {
        "Name" | "Constant" => true,
        "Attribute" => is_inert(tree, tree.child(node, "value")),
        "Subscript" => is_inert(tree, tree.child(node, "value")) && is_inert(tree, tree.child(node, "slice")),
        "BinOp" => tree.word(node, "op") == Some("BitOr") && is_inert(tree, tree.child(node, "left")) && is_inert(tree, tree.child(node, "right")),
        "Tuple" | "List" => tree.list(node, "elts").into_iter().all(|element| is_inert(tree, Some(element))),
        _ => false,
    }
}

/// `_Strip(docs, anns)`.
pub struct Strip {
    pub docs: bool,
    pub anns: bool,
    /// The annotated assignments of a class body that something may read, which stay.
    keep: HashSet<NodeId>,
}

impl Strip {
    pub fn new(docs: bool, anns: bool) -> Strip {
        Strip { docs, anns, keep: HashSet::new() }
    }

    fn drop_docstring(&self, tree: &mut Tree, node: NodeId, safe: bool) {
        let body = tree.list(node, "body");
        if !(self.docs && safe) {
            return;
        }
        let Some(first) = docstring_of(tree, &body) else { return };
        let text_holds_a_doctest = tree.child(first, "value").and_then(|value| constant_text(tree, value)).is_some_and(|text| text.contains(">>>"));
        if !text_holds_a_doctest {
            let rest = without_first(tree, &body);
            set(tree, node, "body", Field::Nodes(rest));
        }
    }

    fn class(&mut self, tree: &mut Tree, node: NodeId) -> NodeId {
        let safe = safe_decorators(tree, node);
        self.drop_docstring(tree, node, safe);
        let plain_bases = tree.list(node, "bases").into_iter().all(|base| {
            tree.kind(base) == "Name" && tree.text(base, "id").is_some_and(|name| EXCEPTION_BASES.contains(&name) || name.ends_with("Error") || name.ends_with("Exception"))
        });
        let allowed = tree.list(node, "decorator_list").is_empty() && tree.list(node, "keywords").is_empty() && plain_bases;
        if !allowed {
            // a class body annotation may be read by a base or a decorator, so it stays
            let held: Vec<NodeId> = own_nodes(tree, node).into_iter().filter(|inner| tree.kind(*inner) == "AnnAssign").collect();
            self.keep.extend(held);
        }
        generic_visit(self, tree, node);
        node
    }

    fn function(&mut self, tree: &mut Tree, node: NodeId) -> NodeId {
        let safe = safe_decorators(tree, node);
        self.drop_docstring(tree, node, safe);
        generic_visit(self, tree, node);
        if self.anns && safe {
            if let Some(arguments) = tree.child(node, "args") {
                let parameters = super::tree_edit::parameter_nodes(tree, arguments);
                let inert = parameters.iter().all(|parameter| is_inert(tree, tree.child(*parameter, "annotation"))) && is_inert(tree, tree.child(node, "returns"));
                if inert {
                    for parameter in parameters {
                        set(tree, parameter, "annotation", Field::OptionalNode(None));
                    }
                    set(tree, node, "returns", Field::OptionalNode(None));
                }
            }
        }
        node
    }

    fn annotated_assignment(&mut self, tree: &mut Tree, node: NodeId) -> NodeId {
        generic_visit(self, tree, node);
        let removable = self.anns && !self.keep.contains(&node);
        match (removable, tree.child(node, "value"), tree.child(node, "target")) {
            (true, Some(value), Some(target)) if is_inert(tree, tree.child(node, "annotation")) => assign_of(tree, target, value),
            _ => node,
        }
    }
}

/// `ast.Assign(targets=[target], value=value, type_comment=None)`.
fn assign_of(tree: &mut Tree, target: NodeId, value: NodeId) -> NodeId {
    add(tree, "Assign", vec![("targets", Field::Nodes(vec![target])), ("value", Field::Node(value)), ("type_comment", Field::OptionalText(None))])
}

impl Transformer for Strip {
    fn visit(&mut self, tree: &mut Tree, id: NodeId) -> NodeId {
        match tree.kind(id) {
            "Module" => {
                self.drop_docstring(tree, id, true);
                generic_visit(self, tree, id);
                id
            }
            "ClassDef" => self.class(tree, id),
            "FunctionDef" | "AsyncFunctionDef" => self.function(tree, id),
            "AnnAssign" => self.annotated_assignment(tree, id),
            _ => {
                generic_visit(self, tree, id);
                id
            }
        }
    }
}

/// `_DropAnnotations`: every annotation of an argument or a return, and an annotated assignment as a plain one, or as
/// `pass` when it has no value.
pub struct DropAnnotations;

impl Transformer for DropAnnotations {
    fn visit(&mut self, tree: &mut Tree, id: NodeId) -> NodeId {
        match tree.kind(id) {
            "arg" => {
                set(tree, id, "annotation", Field::OptionalNode(None));
                id
            }
            "FunctionDef" | "AsyncFunctionDef" => {
                set(tree, id, "returns", Field::OptionalNode(None));
                generic_visit(self, tree, id);
                id
            }
            "AnnAssign" => {
                generic_visit(self, tree, id);
                match (tree.child(id, "value"), tree.child(id, "target")) {
                    (Some(value), Some(target)) => assign_of(tree, target, value),
                    _ => add(tree, "Pass", Vec::new()),
                }
            }
            _ => {
                generic_visit(self, tree, id);
                id
            }
        }
    }
}

/// `_drop_docstrings`: the docstring of the module, of every class and of every function, whatever the file reads.
pub fn drop_docstrings(tree: &mut Tree) {
    for id in tree.walk(tree.root) {
        if tree.is(id, &["Module", "ClassDef", "FunctionDef", "AsyncFunctionDef"]) {
            let body = tree.list(id, "body");
            if docstring_of(tree, &body).is_some() {
                let rest = without_first(tree, &body);
                set(tree, id, "body", Field::Nodes(rest));
            }
        }
    }
}
