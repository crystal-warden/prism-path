// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The text two trees are compared by, the counterpart of `ast.dump(tree, include_attributes=False)`.
//!
//! The format is this crate's own, not `ast.dump`'s, so that a Python probe can write the same text for the same tree
//! (`prismpath/tests/edit_reader_probe.py` `canonical_dump`) and a test can compare the two parsers node for node.
//! A float is written as the bits of its value, since two spellings of one float are one constant.

use std::fmt::Write;

use super::{Constant, Field, NodeId, Tree};

/// The tree below `id` without its positions.
pub fn dump(tree: &Tree, id: NodeId) -> String {
    let mut text = String::new();
    write_node(tree, id, false, &mut text);
    text
}

/// The tree below `id` with the lines and columns of each node that has them.
pub fn dump_with_positions(tree: &Tree, id: NodeId) -> String {
    let mut text = String::new();
    write_node(tree, id, true, &mut text);
    text
}

/// A string as JSON writes it with every character outside ASCII escaped, which is what the probe writes.
fn quoted(value: &str, out: &mut String) {
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            plain if (' '..='~').contains(&plain) => out.push(plain),
            other => {
                let mut units = [0u16; 2];
                for unit in other.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
        }
    }
    out.push('"');
}

fn write_constant(constant: &Constant, out: &mut String) {
    match constant {
        Constant::None => out.push_str("C:None"),
        Constant::Bool(flag) => out.push_str(if *flag { "C:True" } else { "C:False" }),
        Constant::Int(digits) => {
            let _ = write!(out, "C:int:{digits}");
        }
        Constant::Float(number) => {
            let _ = write!(out, "C:float:{:016x}", number.to_bits());
        }
        Constant::Complex(number) => {
            let _ = write!(out, "C:complex:{:016x}", number.to_bits());
        }
        Constant::Text(text) => {
            out.push_str("C:str:");
            quoted(text, out);
        }
        Constant::Bytes(bytes) => {
            out.push_str("C:bytes:");
            for byte in bytes {
                let _ = write!(out, "{byte:02x}");
            }
        }
        Constant::Ellipsis => out.push_str("C:Ellipsis"),
    }
}

fn write_list<T>(items: &[T], out: &mut String, mut write_item: impl FnMut(&T, &mut String)) {
    out.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_item(item, out);
    }
    out.push(']');
}

fn write_field(tree: &Tree, field: &Field, positions: bool, out: &mut String) {
    match field {
        Field::Node(id) => write_node(tree, *id, positions, out),
        Field::OptionalNode(Some(id)) => write_node(tree, *id, positions, out),
        Field::OptionalNode(None) | Field::OptionalText(None) | Field::OptionalNumber(None) => out.push_str("None"),
        Field::Nodes(ids) => write_list(ids, out, |id, out| write_node(tree, *id, positions, out)),
        Field::OptionalNodes(ids) => write_list(ids, out, |id, out| match id {
            Some(id) => write_node(tree, *id, positions, out),
            None => out.push_str("None"),
        }),
        Field::Text(text) | Field::OptionalText(Some(text)) => quoted(text, out),
        Field::Texts(texts) => write_list(texts, out, |text, out| quoted(text, out)),
        Field::Number(number) | Field::OptionalNumber(Some(number)) => {
            let _ = write!(out, "{number}");
        }
        Field::Flag(flag) => out.push_str(if *flag { "True" } else { "False" }),
        Field::Constant(constant) => write_constant(constant, out),
        Field::Word(word) => out.push_str(word),
        Field::Words(words) => write_list(words, out, |word, out| out.push_str(word)),
    }
}

fn write_node(tree: &Tree, id: NodeId, positions: bool, out: &mut String) {
    let node = tree.node(id);
    out.push_str(node.kind);
    out.push('(');
    for (index, (name, field)) in node.fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(name);
        out.push('=');
        write_field(tree, field, positions, out);
    }
    out.push(')');
    if let (true, Some(position)) = (positions, node.position) {
        let _ = write!(out, "@{}:{}-{}:{}", position.line, position.column, position.end_line, position.end_column);
    }
}
