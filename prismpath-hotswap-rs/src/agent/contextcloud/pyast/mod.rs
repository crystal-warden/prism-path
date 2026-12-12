// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Python syntax trees as CPython's `ast` module gives them, for the one thing the Context Cloud adapter does with
//! source it is handed: read an edit (`prismpath/information/editreach.py`, `contracts.py`, `parsefacts.py`).
//!
//! The reading is written against `ast`, so this tree has the shape `ast` has. A node has a class name (`kind`), the
//! fields of that class in the order `_fields` lists them, and, for the classes that have them, the line and column
//! attributes. `children` is `ast.iter_child_nodes`, `walk` is `ast.walk` and `dump` is the one text two trees are
//! compared by. Contexts (`Load`, `Store`, `Del`) and operators are not nodes here. They are values of a field, since
//! no reading looks at one as a node, and two trees that differ in one differ in that field.
//!
//! The parser is `rustpython-parser`, the Python 3.12 grammar. A text the parser refuses is a [`ParseError`], and the
//! adapter reads it as a text that does not parse. Where the parser reads a text differently from CPython, the row is
//! in DIVERGENCES.md.

mod convert;
mod dump;
mod fstring;
mod identifier_tables;
mod validate;

pub use convert::{on_large_stack, parse};
pub use dump::{dump, dump_with_positions};

/// The index of a node in its [`Tree`].
pub type NodeId = usize;

/// The lines and columns a node spans, as `lineno`, `col_offset`, `end_lineno` and `end_col_offset`. Lines count from 1
/// and columns are bytes of the UTF-8 line, as CPython counts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

/// A constant of the source, as `ast.Constant.value`.
#[derive(Debug, Clone, PartialEq)]
pub enum Constant {
    None,
    Bool(bool),
    /// The digits of the whole number, in base ten.
    Int(String),
    Float(f64),
    Complex(f64),
    Text(String),
    Bytes(Vec<u8>),
    Ellipsis,
}

/// What a field of a node holds.
#[derive(Debug, Clone, PartialEq)]
pub enum Field {
    Node(NodeId),
    OptionalNode(Option<NodeId>),
    Nodes(Vec<NodeId>),
    /// A list whose entries may be absent (the keys of a dict, where `**rest` has none).
    OptionalNodes(Vec<Option<NodeId>>),
    Text(String),
    OptionalText(Option<String>),
    Texts(Vec<String>),
    Number(i64),
    OptionalNumber(Option<i64>),
    Flag(bool),
    Constant(Constant),
    /// A context or an operator, by its class name.
    Word(&'static str),
    Words(Vec<&'static str>),
}

/// One node.
#[derive(Debug, Clone)]
pub struct Node {
    /// The class name (`Name`, `FunctionDef`, `arguments`).
    pub kind: &'static str,
    pub position: Option<Position>,
    pub fields: Vec<(&'static str, Field)>,
}

/// A parsed module and every node below it.
#[derive(Debug, Clone, Default)]
pub struct Tree {
    pub nodes: Vec<Node>,
    pub root: NodeId,
}

/// A text the parser refuses (`SyntaxError`, or a text CPython refuses and this parser does not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

/// The classes `ast.stmt` holds.
const STATEMENTS: [&str; 29] = [
    "FunctionDef", "AsyncFunctionDef", "ClassDef", "Return", "Delete", "Assign", "TypeAlias", "AugAssign", "AnnAssign", "For", "AsyncFor", "While", "If", "With", "AsyncWith", "Match", "Raise", "Try", "TryStar",
    "Assert", "Import", "ImportFrom", "Global", "Nonlocal", "Expr", "Pass", "Break", "Continue", "Interactive",
];

impl Tree {
    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }

    pub fn kind(&self, id: NodeId) -> &'static str {
        self.nodes[id].kind
    }

    pub fn is(&self, id: NodeId, kinds: &[&str]) -> bool {
        kinds.contains(&self.nodes[id].kind)
    }

    /// `isinstance(node, ast.stmt)`.
    pub fn is_statement(&self, id: NodeId) -> bool {
        STATEMENTS.contains(&self.nodes[id].kind)
    }

    fn field(&self, id: NodeId, name: &str) -> Option<&Field> {
        self.nodes[id].fields.iter().find(|(field, _)| *field == name).map(|(_, value)| value)
    }

    /// A field that holds one node, or none.
    pub fn child(&self, id: NodeId, name: &str) -> Option<NodeId> {
        match self.field(id, name)? {
            Field::Node(found) => Some(*found),
            Field::OptionalNode(found) => *found,
            _ => None,
        }
    }

    /// A field that holds a list of nodes (an empty list for any other field).
    pub fn list(&self, id: NodeId, name: &str) -> Vec<NodeId> {
        match self.field(id, name) {
            Some(Field::Nodes(found)) => found.clone(),
            Some(Field::OptionalNodes(found)) => found.iter().flatten().copied().collect(),
            _ => Vec::new(),
        }
    }

    /// A list of nodes with its absent entries kept (`Dict.keys`).
    pub fn optional_list(&self, id: NodeId, name: &str) -> Vec<Option<NodeId>> {
        match self.field(id, name) {
            Some(Field::OptionalNodes(found)) => found.clone(),
            Some(Field::Nodes(found)) => found.iter().copied().map(Some).collect(),
            _ => Vec::new(),
        }
    }

    pub fn text(&self, id: NodeId, name: &str) -> Option<&str> {
        match self.field(id, name)? {
            Field::Text(found) => Some(found),
            Field::OptionalText(found) => found.as_deref(),
            _ => None,
        }
    }

    pub fn texts(&self, id: NodeId, name: &str) -> Vec<String> {
        match self.field(id, name) {
            Some(Field::Texts(found)) => found.clone(),
            _ => Vec::new(),
        }
    }

    pub fn number(&self, id: NodeId, name: &str) -> Option<i64> {
        match self.field(id, name)? {
            Field::Number(found) => Some(*found),
            Field::OptionalNumber(found) => *found,
            _ => None,
        }
    }

    /// The context or operator word of a field (`Load`, `Store`, `Add`).
    pub fn word(&self, id: NodeId, name: &str) -> Option<&'static str> {
        match self.field(id, name)? {
            Field::Word(found) => Some(found),
            _ => None,
        }
    }

    pub fn constant(&self, id: NodeId) -> Option<&Constant> {
        match self.field(id, "value")? {
            Field::Constant(found) => Some(found),
            _ => None,
        }
    }

    /// `isinstance(node.ctx, (ast.Store, ast.Del))`.
    pub fn stores_or_deletes(&self, id: NodeId) -> bool {
        matches!(self.word(id, "ctx"), Some("Store" | "Del"))
    }

    pub fn loads(&self, id: NodeId) -> bool {
        self.word(id, "ctx") == Some("Load")
    }

    /// `lineno`, which the nodes of `ast.expr`, `ast.stmt` and a few others have.
    pub fn line(&self, id: NodeId) -> Option<usize> {
        self.nodes[id].position.map(|position| position.line)
    }

    pub fn end_line(&self, id: NodeId) -> Option<usize> {
        self.nodes[id].position.map(|position| position.end_line)
    }

    /// `end_col_offset`.
    pub fn position_end_column(&self, id: NodeId) -> Option<usize> {
        self.nodes[id].position.map(|position| position.end_column)
    }

    pub fn column(&self, id: NodeId) -> Option<usize> {
        self.nodes[id].position.map(|position| position.column)
    }

    /// `ast.iter_child_nodes`: the nodes of each field, in field order.
    pub fn children(&self, id: NodeId) -> Vec<NodeId> {
        let mut found = Vec::new();
        for (_, field) in &self.nodes[id].fields {
            match field {
                Field::Node(child) => found.push(*child),
                Field::OptionalNode(child) => found.extend(child),
                Field::Nodes(children) => found.extend(children),
                Field::OptionalNodes(children) => found.extend(children.iter().flatten()),
                _ => {}
            }
        }
        found
    }

    /// `ast.walk`: the node, then its children breadth first.
    pub fn walk(&self, id: NodeId) -> Vec<NodeId> {
        let mut order = vec![id];
        let mut at = 0;
        while at < order.len() {
            let current = order[at];
            order.extend(self.children(current));
            at += 1;
        }
        order
    }

    /// How many frames `ast.dump` recurses through to write the tree: a node is one, and a list of nodes is one more between a
    /// node and the nodes it holds. Python raises `RecursionError` when this passes its limit.
    pub fn dump_depth(&self) -> usize {
        let mut deepest = 0;
        let mut stack = vec![(self.root, 1usize)];
        while let Some((node, depth)) = stack.pop() {
            deepest = deepest.max(depth);
            for (_, field) in &self.nodes[node].fields {
                match field {
                    Field::Node(child) => stack.push((*child, depth + 1)),
                    Field::OptionalNode(Some(child)) => stack.push((*child, depth + 1)),
                    Field::Nodes(children) => stack.extend(children.iter().map(|child| (*child, depth + 2))),
                    Field::OptionalNodes(children) => stack.extend(children.iter().flatten().map(|child| (*child, depth + 2))),
                    _ => {}
                }
            }
        }
        deepest
    }

    /// The first of a def's or class's decorators' lines and its own (`min([lineno] + [d.lineno for d in decorators])`).
    pub fn decorated_start(&self, id: NodeId) -> Option<usize> {
        let own = self.line(id)?;
        Some(self.list(id, "decorator_list").into_iter().filter_map(|decorator| self.line(decorator)).fold(own, usize::min))
    }
}
