// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What an edit changes and what it adds, read from its own text (`prismpath/information/editreach.py`).
//!
//! A change reaches a zone when it can alter what the zone's code does through calls. The adapter asks Context Cloud
//! about names, and this module says which names and constructs an edit puts in question, from the file's text before
//! and after the edit and nothing else. The reader is an allowlist: every node of the code it reads must be of a kind
//! `RULES` gives a rule for, and a node of any other kind is recorded in `unsupported`, so a construct nobody thought of
//! fails closed. The rules, the unit of reading (the statement) and the meaning of each field of [`EditReading`] are
//! the Python module's, whose docstring is the specification this port follows function by function.

mod diff;
pub mod python_names;
mod reader;
mod scope;
mod tables;

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::ops::Range;

pub use scope::{dotted, level_bindings, level_bindings_of, LevelBindings, Module, TooDeep};
pub use tables::{dunder, is_builtin_name, pure, special};

use super::pyast::{self, NodeId, Tree};

pub const DEFS: [&str; 3] = ["FunctionDef", "AsyncFunctionDef", "ClassDef"];
pub const FUNCTIONS: [&str; 2] = ["FunctionDef", "AsyncFunctionDef"];

/// A count of each key, kept in the order the keys first came, as Python's `Counter` iterates them.
#[derive(Debug, Clone)]
pub struct Counter<K: Eq + Hash + Clone> {
    order: Vec<K>,
    counts: HashMap<K, i64>,
}

impl<K: Eq + Hash + Clone> Default for Counter<K> {
    fn default() -> Self {
        Counter { order: Vec::new(), counts: HashMap::new() }
    }
}

impl<K: Eq + Hash + Clone> Counter<K> {
    pub fn new() -> Counter<K> {
        Counter::default()
    }

    pub fn add(&mut self, key: K) {
        match self.counts.get_mut(&key) {
            Some(count) => *count += 1,
            None => {
                self.counts.insert(key.clone(), 1);
                self.order.push(key);
            }
        }
    }

    pub fn get(&self, key: &K) -> i64 {
        self.counts.get(key).copied().unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.order.iter()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, i64)> {
        self.order.iter().map(|key| (key, self.counts[key]))
    }
}

/// `EditReading`: what the edit from the old text to the new changes and adds.
#[derive(Debug, Clone, Default)]
pub struct EditReading {
    pub changed: BTreeSet<String>,
    pub added: BTreeSet<String>,
    pub implicit: BTreeSet<String>,
    pub outside: bool,
    pub references: Counter<(String, String)>,
    pub attribute_calls: Counter<(String, String)>,
    pub stores: Counter<String>,
    pub module_stores: Vec<String>,
    pub computed_stores: Vec<String>,
    pub value_calls: Vec<String>,
    pub dynamic: Vec<String>,
    pub attribute_access: Counter<String>,
    pub constructs: Vec<String>,
    pub escapes: Counter<String>,
    pub handed_calls: Counter<(String, String)>,
    pub handed_functions: i64,
    pub whole: BTreeSet<String>,
    pub imports: Vec<String>,
    pub texts: Vec<String>,
    pub unsupported: Vec<String>,
    pub drops: i64,
    pub own_calls: Counter<(String, String)>,
    pub arg_calls: Counter<(String, String)>,
    pub unchanged_tree: bool,
}

fn pairs<K: Eq + Hash + Clone>(counter: &Counter<K>, key: impl Fn(&K) -> Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::Value::Array(
        counter
            .iter()
            .map(|(name, count)| {
                let mut row = key(name);
                row.push(serde_json::Value::from(count));
                serde_json::Value::Array(row)
            })
            .collect(),
    )
}

impl EditReading {
    /// The reading as the corpora record it: a set sorted, a counter as its keys with their counts in the order they came, a
    /// list as it is (`prismpath/portable/gen_edit_reader_fixtures.py`, `reading_facts`).
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::{json, Value};
        let words = |items: &Vec<String>| Value::Array(items.iter().map(|item| Value::from(item.as_str())).collect());
        let set = |items: &BTreeSet<String>| Value::Array(items.iter().map(|item| Value::from(item.as_str())).collect());
        let pair = |key: &(String, String)| vec![Value::from(key.0.as_str()), Value::from(key.1.as_str())];
        json!({
            "changed": set(&self.changed), "added": set(&self.added), "implicit": set(&self.implicit), "outside": self.outside,
            "references": pairs(&self.references, pair), "attribute_calls": pairs(&self.attribute_calls, pair),
            "stores": pairs(&self.stores, |name| vec![Value::from(name.as_str())]),
            "module_stores": words(&self.module_stores), "computed_stores": words(&self.computed_stores), "value_calls": words(&self.value_calls),
            "dynamic": words(&self.dynamic), "attribute_access": pairs(&self.attribute_access, |name| vec![Value::from(name.as_str())]),
            "constructs": words(&self.constructs), "escapes": pairs(&self.escapes, |name| vec![Value::from(name.as_str())]),
            "handed_calls": pairs(&self.handed_calls, pair), "handed_functions": self.handed_functions, "whole": set(&self.whole),
            "imports": words(&self.imports), "texts": words(&self.texts), "unsupported": words(&self.unsupported), "drops": self.drops,
            "own_calls": pairs(&self.own_calls, pair), "arg_calls": pairs(&self.arg_calls, pair), "unchanged_tree": self.unchanged_tree,
        })
    }
}

/// Why an edit could not be read: a text that does not parse, or one whose line numbers cannot be matched to the
/// parser's (`SyntaxError`, `ValueError` and `RecursionError` of the Python reader). The adapter reads each as `unparsable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    Parse(String),
    Lines(&'static str),
    Recursion,
}

impl From<TooDeep> for ReadError {
    fn from(_: TooDeep) -> ReadError {
        ReadError::Recursion
    }
}

/// Whether a character is white space as Python's `str.isspace` says.
fn python_space(character: char) -> bool {
    character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character)
}

/// `str.strip()`.
fn python_strip(text: &str) -> &str {
    text.trim_matches(python_space)
}

/// `split_lines`: the lines of a text as the parser counts them, at `\n`, `\r\n` and `\r` only.
pub fn split_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\n' => lines.push(std::mem::take(&mut current)),
            '\r' => {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                lines.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    lines.push(current);
    lines
}

/// `check_lines`: the tree's line numbers must fall on the lines `split_lines` gives. A statement must start on its
/// line at its column, and no node may end past the last line.
fn check_lines(tree: &Tree, lines: &[String]) -> Result<(), ReadError> {
    for node in tree.walk(tree.root) {
        if let Some(end) = tree.end_line(node) {
            if end > lines.len() {
                return Err(ReadError::Lines("a node ends past the last line"));
            }
        }
        if tree.is_statement(node) {
            let (Some(line), Some(column)) = (tree.line(node), tree.column(node)) else { continue };
            let text = lines.get(line - 1).ok_or(ReadError::Lines("a statement starts past the last line"))?;
            let starts = text.as_bytes().get(column).is_some_and(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c));
            if !starts {
                return Err(ReadError::Lines("a statement does not start where its line says"));
            }
        }
    }
    Ok(())
}

/// One function of a tree, by its dotted name as the index spells it (`_Function`).
#[derive(Debug, Clone)]
pub struct Function {
    pub node: NodeId,
    pub name: String,
    /// Its first line, the first decorator's.
    pub start: usize,
    pub end: usize,
    /// The dotted name of the class it is a method of, or empty.
    pub cls: String,
}

/// `_functions`: every function of the tree.
fn functions_of(tree: &Tree, module: &str) -> Result<Vec<Function>, ReadError> {
    fn walk(tree: &Tree, node: NodeId, names: &[String], cls: &str, module: &str, found: &mut Vec<Function>, depth: usize) -> Result<(), ReadError> {
        if depth > scope::RECURSION_LIMIT {
            return Err(ReadError::Recursion);
        }
        for child in tree.children(node) {
            if DEFS.contains(&tree.kind(child)) {
                let mut inner = names.to_vec();
                inner.push(tree.text(child, "name").unwrap_or("").to_string());
                let mut dotted = vec![module.to_string()];
                dotted.extend(inner.iter().cloned());
                let dotted = dotted.join(".");
                let is_class = tree.kind(child) == "ClassDef";
                if !is_class {
                    let start = tree.decorated_start(child).unwrap_or(0);
                    found.push(Function { node: child, name: dotted.clone(), start, end: tree.end_line(child).unwrap_or(0), cls: cls.to_string() });
                }
                walk(tree, child, &inner, if is_class { &dotted } else { "" }, module, found, depth + 1)?;
            } else {
                walk(tree, child, names, cls, module, found, depth + 1)?;
            }
        }
        Ok(())
    }
    let mut found = Vec::new();
    walk(tree, tree.root, &[], "", module, &mut found, 0)?;
    Ok(found)
}

/// `_span`: the lines of a node, a def's or class's from its first decorator.
pub fn span(tree: &Tree, node: NodeId) -> Range<usize> {
    let Some(mut start) = tree.line(node) else { return 0..0 };
    if DEFS.contains(&tree.kind(node)) {
        start = tree.decorated_start(node).unwrap_or(start);
    }
    let end = tree.end_line(node).filter(|end| *end > 0).unwrap_or(start);
    start..end + 1
}

fn around(functions: &[Function], line: usize) -> Vec<usize> {
    (0..functions.len()).filter(|index| functions[*index].start <= line && line <= functions[*index].end).collect()
}

fn code_line(lines: &[String], line: usize) -> bool {
    let text = if line > 0 && line <= lines.len() { python_strip(&lines[line - 1]) } else { "" };
    !text.is_empty() && !text.starts_with('#')
}

fn decorator_name(tree: &Tree, node: NodeId) -> String {
    let target = if tree.kind(node) == "Call" { tree.child(node, "func").unwrap_or(node) } else { node };
    match tree.kind(target) {
        "Name" => tree.text(target, "id").unwrap_or("").to_string(),
        "Attribute" => tree.text(target, "attr").unwrap_or("").to_string(),
        _ => String::new(),
    }
}

fn own_yields(tree: &Tree, function: NodeId) -> bool {
    let mut stack = tree.children(function);
    while let Some(node) = stack.pop() {
        match tree.kind(node) {
            "Yield" | "YieldFrom" => return true,
            "FunctionDef" | "AsyncFunctionDef" | "Lambda" | "ClassDef" => {}
            _ => stack.extend(tree.children(node)),
        }
    }
    false
}

/// `_implicit`: code may run the function without a call the call graph sees: a special method other than `__init__`, a
/// method of a protocol name, a generator or coroutine, or a decorated function.
fn implicit(tree: &Tree, function: &Function) -> bool {
    let last = function.name.rsplit('.').next().unwrap_or("");
    if special(&function.name) || tables::implicit_name(last) {
        return true;
    }
    if tree.kind(function.node) == "AsyncFunctionDef" || own_yields(tree, function.node) {
        return true;
    }
    tree.list(function.node, "decorator_list").into_iter().any(|decorator| !python_names::PLAIN_DECORATORS.contains(&decorator_name(tree, decorator).as_str()))
}

/// `_statement_region`: the unit of reading is the statement. For each line, the whole of the innermost statement around
/// it (an `except` clause counts as one), or for a compound statement the whole of its header, when the line falls there.
fn statement_region(tree: &Tree, lines: &[usize]) -> BTreeSet<usize> {
    let mut spans: Vec<(usize, usize, usize)> = Vec::new();
    for node in tree.walk(tree.root) {
        if !(tree.is_statement(node) || tree.kind(node) == "ExceptHandler") {
            continue;
        }
        let range = span(tree, node);
        let (start, end) = (range.start, range.end.saturating_sub(1));
        let body = tree.list(node, "body");
        let header = if tree.kind(node) == "Match" && !tree.list(node, "cases").is_empty() {
            let first = tree.list(node, "cases")[0];
            tree.child(first, "pattern").and_then(|pattern| tree.line(pattern)).unwrap_or(1).saturating_sub(1)
        } else if let Some(first) = body.first().filter(|first| tree.is_statement(**first)) {
            tree.line(*first).unwrap_or(1).saturating_sub(1)
        } else {
            end
        };
        spans.push((start, end, header.max(start)));
    }
    let mut out = BTreeSet::new();
    for &line in lines {
        let mut best: Option<(usize, usize, usize)> = None;
        for candidate in spans.iter().filter(|candidate| candidate.0 <= line && line <= candidate.1) {
            // `max` by (start, -end), the first of equals
            if best.is_none_or(|current| (candidate.0, std::cmp::Reverse(candidate.1)) > (current.0, std::cmp::Reverse(current.1))) {
                best = Some(*candidate);
            }
        }
        if let Some((start, _end, header)) = best {
            if line <= header {
                out.extend(start..=header);
            }
        }
    }
    out
}

/// `_coding`: the source encoding a comment on the first two lines names (PEP 263), as editreach's own pattern finds it.
fn coding(lines: &[String]) -> Option<String> {
    for line in lines.iter().take(2) {
        let rest = line.trim_start_matches([' ', '\t', '\u{c}']);
        let Some(comment) = rest.strip_prefix('#') else { continue };
        let mut from = 0;
        while let Some(found) = comment[from..].find("coding") {
            let after = from + found + "coding".len();
            if matches!(comment[after..].chars().next(), Some(':' | '=')) {
                let name: String = comment[after + 1..].trim_start_matches([' ', '\t']).chars().take_while(|character| character.is_alphanumeric() || matches!(character, '_' | '-' | '.')).collect();
                if !name.is_empty() {
                    return Some(name);
                }
            }
            from += found + 1;
            while !comment.is_char_boundary(from) {
                from += 1;
            }
        }
    }
    None
}

/// `level_bindings` of a tree, with a tree too deep read as an error.
fn level_of(tree: &Tree, package: &[String]) -> Result<scope::LevelBindings, ReadError> {
    Ok(level_bindings(tree, tree.root, package)?)
}

/// `read_edit`: what the edit from `old` to `new` changes and adds, in the module `module`. `package` says the file is a
/// package's `__init__.py`, which relative imports are read from.
pub fn read_edit(old: &str, new: &str, module: &str, package: bool) -> Result<EditReading, ReadError> {
    pyast::on_large_stack(|| read_edit_here(old, new, module, package)).map_err(|error| ReadError::Parse(error.0))?
}

fn read_edit_here(old: &str, new: &str, module: &str, package: bool) -> Result<EditReading, ReadError> {
    let old_tree = pyast::parse(old).map_err(|error| ReadError::Parse(error.0))?;
    let new_tree = pyast::parse(new).map_err(|error| ReadError::Parse(error.0))?;
    let old_text = split_lines(old);
    let new_text = split_lines(new);
    check_lines(&old_tree, &old_text)?;
    check_lines(&new_tree, &new_text)?;
    // `same_tree` writes both trees with `ast.dump`, which Python recurses through once for each level
    if old_tree.dump_depth() > scope::RECURSION_LIMIT || new_tree.dump_depth() > scope::RECURSION_LIMIT {
        return Err(ReadError::Recursion);
    }
    if coding(&old_text) == coding(&new_text) && pyast::dump(&old_tree, old_tree.root) == pyast::dump(&new_tree, new_tree.root) {
        return Ok(EditReading { unchanged_tree: true, ..EditReading::default() });
    }
    let old_refs: Vec<&str> = old_text.iter().map(String::as_str).collect();
    let new_refs: Vec<&str> = new_text.iter().map(String::as_str).collect();
    let (old_lines, new_lines) = diff::changed_lines(&old_refs, &new_refs);
    let (old_lines, new_lines): (BTreeSet<usize>, BTreeSet<usize>) = (old_lines.into_iter().collect(), new_lines.into_iter().collect());
    let mut reading = EditReading::default();
    let old_functions = functions_of(&old_tree, module)?;
    let new_functions = functions_of(&new_tree, module)?;
    let old_names: BTreeSet<&str> = old_functions.iter().map(|function| function.name.as_str()).collect();
    for (tree, functions, lines, text) in [(&old_tree, &old_functions, &old_lines, &old_text), (&new_tree, &new_functions, &new_lines, &new_text)] {
        for &line in lines.iter() {
            let found = around(functions, line);
            if found.is_empty() {
                if code_line(text, line) {
                    reading.outside = true;
                }
                continue;
            }
            for index in found {
                let function = &functions[index];
                reading.changed.insert(function.name.clone());
                if implicit(tree, function) {
                    reading.implicit.insert(function.name.clone());
                }
                if !old_names.contains(function.name.as_str()) {
                    reading.added.insert(function.name.clone());
                }
            }
        }
    }
    let parts: Vec<String> = module.split('.').map(str::to_string).collect();
    let package_parts: Vec<String> = if package { parts.clone() } else { parts[..parts.len() - 1].to_vec() };
    let old_level = level_of(&old_tree, &package_parts)?;
    let new_level = level_of(&new_tree, &package_parts)?;
    let star = tree_has_star_import(&new_tree);
    let mut keys: BTreeSet<&(String, String)> = old_level.defs.keys().collect();
    keys.extend(new_level.defs.keys());
    for key in keys {
        let (before, after) = (old_level.defs.get(key), new_level.defs.get(key));
        let rebinds = after > before && (after > 1 || old_level.others.contains(key) || new_level.others.contains(key) || (key.0.is_empty() && (is_builtin_name(&key.1) || star)));
        if after < before || rebinds {
            reading.outside = true;
        }
    }
    if old_level.header.iter().any(|line| old_lines.contains(line)) || new_level.header.iter().any(|line| new_lines.contains(line)) {
        reading.outside = true;
    }
    // The code read: the added lines, each widened to its whole statement, and every line of the outermost function
    // around a binding the edit adds or removes, or around a function whose header the edit changes.
    let mut region: BTreeSet<usize> = new_lines.iter().copied().collect();
    region.extend(statement_region(&new_tree, &new_lines.iter().copied().collect::<Vec<_>>()));
    let by_name: HashMap<&str, usize> = new_functions.iter().enumerate().map(|(index, function)| (function.name.as_str(), index)).collect();
    fn whole(chosen: &[usize], functions: &[Function], region: &mut BTreeSet<usize>, reading: &mut EditReading) {
        let outer = chosen.iter().copied().min_by_key(|index| functions[*index].start).expect("a function around");
        region.extend(functions[outer].start..=functions[outer].end);
        reading.whole.insert(functions[outer].name.clone());
    }
    for (tree, functions, lines, new_side) in [(&new_tree, &new_functions, &new_lines, true), (&old_tree, &old_functions, &old_lines, false)] {
        for node in tree.walk(tree.root) {
            if !(scope::binds(tree, node) && span(tree, node).any(|line| lines.contains(&line))) {
                continue;
            }
            let mut chosen = around(functions, tree.line(node).unwrap_or(0));
            if DEFS.contains(&tree.kind(node)) {
                chosen.retain(|index| functions[*index].node != node);
            }
            if chosen.is_empty() {
                continue;
            }
            if new_side {
                whole(&chosen, functions, &mut region, &mut reading);
            } else {
                let outer = chosen.iter().copied().min_by_key(|index| functions[*index].start).expect("a function around");
                if let Some(&index) = by_name.get(functions[outer].name.as_str()) {
                    whole(&[index], &new_functions, &mut region, &mut reading);
                }
            }
        }
    }
    let header_end = |tree: &Tree, function: &Function| {
        let first = tree.list(function.node, "body").first().and_then(|statement| tree.line(*statement)).unwrap_or(0);
        first.max(tree.line(function.node).unwrap_or(0) + 1)
    };
    for function in &new_functions {
        if (function.start..header_end(&new_tree, function)).any(|line| new_lines.contains(&line)) {
            whole(&around(&new_functions, function.start), &new_functions, &mut region, &mut reading);
        }
    }
    for function in &old_functions {
        if (function.start..header_end(&old_tree, function)).any(|line| old_lines.contains(&line)) {
            if let Some(&index) = by_name.get(function.name.as_str()) {
                whole(&around(&new_functions, new_functions[index].start), &new_functions, &mut region, &mut reading);
            }
        }
    }
    let mut reader = reader::Reader::new(&mut reading, &new_tree, &new_functions, module, &package_parts);
    for (index, function) in new_functions.iter().enumerate() {
        if region.range(function.start..=function.end).next().is_some() {
            reader.read(index, &region)?;
        }
    }
    Ok(reading)
}

fn tree_has_star_import(tree: &Tree) -> bool {
    tree.list(tree.root, "body").into_iter().any(|statement| tree.kind(statement) == "ImportFrom" && tree.list(statement, "names").into_iter().any(|alias| tree.text(alias, "name") == Some("*")))
}

/// `reference_names`: the references as (kind, last name), what a name or attribute can be matched by in the index.
pub fn reference_names(reading: &EditReading) -> BTreeSet<(String, String)> {
    reading.references.keys().map(|(kind, name)| (kind.clone(), name.rsplit('.').next().unwrap_or("").to_string())).collect()
}
