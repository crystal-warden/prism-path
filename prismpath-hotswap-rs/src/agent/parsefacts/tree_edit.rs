// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Changing a tree the way `ast.NodeTransformer` and plain attribute assignment change an `ast` tree, and the walks
//! `parsefacts.py` makes over a scope.

use crate::agent::contextcloud::pyast::{Constant, Field, Node, NodeId, Tree};

/// A node made by hand, as `ast.Pass()` and `ast.Assign(...)` are: no position, which no comparison reads.
pub fn add(tree: &mut Tree, kind: &'static str, fields: Vec<(&'static str, Field)>) -> NodeId {
    tree.nodes.push(Node { kind, position: None, fields });
    tree.nodes.len() - 1
}

/// `node.name = value` for a field the node has.
pub fn set(tree: &mut Tree, id: NodeId, name: &str, value: Field) {
    if let Some(slot) = tree.nodes[id].fields.iter_mut().find(|(field, _)| *field == name) {
        slot.1 = value;
    }
}

/// Whether a node is a plain string, as `isinstance(node, ast.Constant) and isinstance(node.value, str)`.
pub fn is_text_constant(tree: &Tree, id: NodeId) -> bool {
    tree.kind(id) == "Constant" && matches!(tree.constant(id), Some(Constant::Text(_)))
}

/// The text of a string constant.
pub fn constant_text(tree: &Tree, id: NodeId) -> Option<&str> {
    match tree.constant(id) {
        Some(Constant::Text(text)) => Some(text),
        _ => None,
    }
}

/// The first statement of a body when it is an expression that is a plain string, which is a docstring.
pub fn docstring_of(tree: &Tree, body: &[NodeId]) -> Option<NodeId> {
    let first = *body.first()?;
    let value = tree.child(first, "value")?;
    (tree.kind(first) == "Expr" && is_text_constant(tree, value)).then_some(first)
}

/// What a body is left as when its first statement is taken away: the rest, or a lone `pass` when nothing is left.
pub fn without_first(tree: &mut Tree, body: &[NodeId]) -> Vec<NodeId> {
    let rest: Vec<NodeId> = body[1..].to_vec();
    if rest.is_empty() {
        vec![add(tree, "Pass", Vec::new())]
    } else {
        rest
    }
}

/// The names `n.names` holds of an `Import` or an `ImportFrom`, as `(name, asname)`.
pub fn aliases(tree: &Tree, id: NodeId) -> Vec<(String, Option<String>)> {
    tree.list(id, "names")
        .into_iter()
        .map(|alias| (tree.text(alias, "name").unwrap_or("").to_string(), tree.text(alias, "asname").map(str::to_string)))
        .collect()
}

/// The ids of every `Name` below `id` (any context), as `ast.walk` finds them.
pub fn names_below(tree: &Tree, id: NodeId) -> Vec<String> {
    tree.walk(id).into_iter().filter(|node| tree.kind(*node) == "Name").filter_map(|node| tree.text(node, "id").map(str::to_string)).collect()
}

/// `_own`: the nodes evaluated in a scope's own body, and what a nested scope's header evaluates here (decorators,
/// defaults, bases) but not a nested scope's body. The order is the order Python's explicit stack gives, which names
/// are numbered by.
pub fn own_nodes(tree: &Tree, scope: NodeId) -> Vec<NodeId> {
    let mut stack: Vec<NodeId> = tree.list(scope, "body");
    let mut found = Vec::new();
    while let Some(current) = stack.pop() {
        found.push(current);
        match tree.kind(current) {
            "FunctionDef" | "AsyncFunctionDef" => {
                stack.extend(tree.list(current, "decorator_list"));
                if let Some(arguments) = tree.child(current, "args") {
                    stack.extend(tree.list(arguments, "defaults"));
                    stack.extend(tree.list(arguments, "kw_defaults"));
                }
            }
            "Lambda" => {
                if let Some(arguments) = tree.child(current, "args") {
                    stack.extend(tree.list(arguments, "defaults"));
                    stack.extend(tree.list(arguments, "kw_defaults"));
                }
            }
            "ClassDef" => {
                stack.extend(tree.list(current, "decorator_list"));
                stack.extend(tree.list(current, "bases"));
                stack.extend(tree.list(current, "keywords").into_iter().filter_map(|keyword| tree.child(keyword, "value")));
            }
            _ => stack.extend(tree.children(current)),
        }
    }
    found
}

/// `_params`: the names of every parameter of an `arguments` node.
pub fn parameter_names(tree: &Tree, arguments: NodeId) -> Vec<String> {
    let mut nodes = tree.list(arguments, "posonlyargs");
    nodes.extend(tree.list(arguments, "args"));
    nodes.extend(tree.list(arguments, "kwonlyargs"));
    nodes.extend(tree.child(arguments, "vararg"));
    nodes.extend(tree.child(arguments, "kwarg"));
    nodes.into_iter().filter_map(|node| tree.text(node, "arg").map(str::to_string)).collect()
}

/// Every `arg` node of an `arguments` node, in the order `posonlyargs + args + kwonlyargs + [vararg, kwarg]`.
pub fn parameter_nodes(tree: &Tree, arguments: NodeId) -> Vec<NodeId> {
    let mut nodes = tree.list(arguments, "posonlyargs");
    nodes.extend(tree.list(arguments, "args"));
    nodes.extend(tree.list(arguments, "kwonlyargs"));
    nodes.extend(tree.child(arguments, "vararg"));
    nodes.extend(tree.child(arguments, "kwarg"));
    nodes
}

/// What a transformer does at each node: `visit` returns the node that stands in the parent's field from now on.
pub trait Transformer {
    fn visit(&mut self, tree: &mut Tree, id: NodeId) -> NodeId;
}

/// `NodeTransformer.generic_visit`: every child is visited in field order and replaced by what the visit returns.
pub fn generic_visit<T: Transformer>(transformer: &mut T, tree: &mut Tree, id: NodeId) {
    let fields = tree.nodes[id].fields.clone();
    let mut rebuilt = Vec::with_capacity(fields.len());
    for (name, field) in fields {
        let visited = match field {
            Field::Node(child) => Field::Node(transformer.visit(tree, child)),
            Field::OptionalNode(Some(child)) => Field::OptionalNode(Some(transformer.visit(tree, child))),
            Field::Nodes(children) => Field::Nodes(children.into_iter().map(|child| transformer.visit(tree, child)).collect()),
            Field::OptionalNodes(children) => Field::OptionalNodes(children.into_iter().map(|child| child.map(|inner| transformer.visit(tree, inner))).collect()),
            other => other,
        };
        rebuilt.push((name, visited));
    }
    tree.nodes[id].fields = rebuilt;
}
