// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What a function, a class body and a module bind, read as Python's compiler decides it (`_Walk`, `_Module`,
//! `_binds`, `_bound_names`, `level_bindings` and the import helpers of `prismpath/information/editreach.py`).

use std::collections::{BTreeSet, HashMap, HashSet};

use super::super::pyast::{NodeId, Tree};
use super::{span, Counter, DEFS, FUNCTIONS};

/// Python's own limit on how deep a recursive walk may go before it raises `RecursionError`. A tree deeper than this
/// is read as a text that does not parse, as Python reads the `RecursionError`.
pub const RECURSION_LIMIT: usize = 900;

/// A tree this deep for a recursive reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooDeep;

const COMPREHENSIONS: [&str; 4] = ["ListComp", "SetComp", "GeneratorExp", "DictComp"];

pub fn is_comprehension(kind: &str) -> bool {
    COMPREHENSIONS.contains(&kind)
}

/// `_all_args`: every parameter of an `arguments` node, in the order Python lists them.
pub fn all_args(tree: &Tree, arguments: NodeId) -> Vec<NodeId> {
    let mut found = tree.list(arguments, "posonlyargs");
    found.extend(tree.list(arguments, "args"));
    found.extend(tree.list(arguments, "kwonlyargs"));
    found.extend(tree.child(arguments, "vararg"));
    found.extend(tree.child(arguments, "kwarg"));
    found
}

/// The nodes a def or lambda evaluates when it is defined, outside its own body: defaults, and for a def its
/// decorators, parameter annotations and return annotation.
pub fn header_parts(tree: &Tree, function: NodeId) -> Vec<NodeId> {
    let arguments = tree.child(function, "args").unwrap_or(0);
    let mut parts = tree.list(function, "decorator_list");
    parts.extend(tree.list(arguments, "defaults"));
    parts.extend(tree.optional_list(arguments, "kw_defaults").into_iter().flatten());
    parts.extend(all_args(tree, arguments).into_iter().filter_map(|argument| tree.child(argument, "annotation")));
    parts.extend(tree.child(function, "returns"));
    parts
}

/// `_binds`: the node binds a name in the scope it sits in.
pub fn binds(tree: &Tree, node: NodeId) -> bool {
    let kind = tree.kind(node);
    match kind {
        "Name" => tree.stores_or_deletes(node),
        "Import" | "ImportFrom" | "Global" | "Nonlocal" | "arg" | "NamedExpr" | "FunctionDef" | "AsyncFunctionDef" | "ClassDef" => true,
        "ExceptHandler" => tree.text(node, "name").is_some(),
        "MatchAs" | "MatchStar" => tree.text(node, "name").is_some(),
        "MatchMapping" => tree.text(node, "rest").is_some(),
        _ => false,
    }
}

/// `_absolute`: the full name of a name an import spells with `level` leading dots, from the module's package.
fn absolute(spelled: &str, level: i64, package: &[String]) -> String {
    if level == 0 {
        return spelled.to_string();
    }
    let level = level as usize;
    let base: Vec<String> = if level - 1 <= package.len() { package[..package.len() - (level - 1)].to_vec() } else { Vec::new() };
    let mut parts = base;
    if !spelled.is_empty() {
        parts.push(spelled.to_string());
    }
    parts.join(".")
}

/// `_import_names`: [(the name an import binds, the full name it binds it to)], `*` for a star import.
pub fn import_names(tree: &Tree, node: NodeId, package: &[String]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let from_import = tree.kind(node) == "ImportFrom";
    for alias in tree.list(node, "names") {
        let name = tree.text(alias, "name").unwrap_or("").to_string();
        let asname = tree.text(alias, "asname").map(str::to_string);
        if from_import {
            let module = absolute(tree.text(node, "module").unwrap_or(""), tree.number(node, "level").unwrap_or(0), package);
            if name == "*" {
                found.push(("*".to_string(), module));
                continue;
            }
            let full = if module.is_empty() { name.clone() } else { format!("{module}.{name}") };
            found.push((asname.unwrap_or(name), full));
        } else if let Some(asname) = asname {
            found.push((asname, name));
        } else {
            let first = name.split('.').next().unwrap_or("").to_string();
            found.push((first.clone(), first));
        }
    }
    found
}

/// `_bound_names`: the names a binding node binds.
pub fn bound_names(tree: &Tree, node: NodeId, package: &[String]) -> Vec<String> {
    match tree.kind(node) {
        "Name" => vec![tree.text(node, "id").unwrap_or("").to_string()],
        "Import" | "ImportFrom" => import_names(tree, node, package).into_iter().map(|(name, _)| name).collect(),
        "FunctionDef" | "AsyncFunctionDef" | "ClassDef" => vec![tree.text(node, "name").unwrap_or("").to_string()],
        "NamedExpr" => match tree.child(node, "target") {
            Some(target) if tree.kind(target) == "Name" => vec![tree.text(target, "id").unwrap_or("").to_string()],
            _ => tree.text(node, "name").map(|name| vec![name.to_string()]).unwrap_or_default(),
        },
        "MatchMapping" => tree.text(node, "rest").map(|name| vec![name.to_string()]).unwrap_or_default(),
        _ => tree.text(node, "name").map(|name| vec![name.to_string()]).unwrap_or_default(),
    }
}

/// `_dotted`: the text of an attribute chain on a name (`a.b.c`), `?` for a root that is neither a name nor a call.
pub fn dotted(tree: &Tree, node: NodeId) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current = node;
    while tree.kind(current) == "Attribute" {
        parts.push(tree.text(current, "attr").unwrap_or("").to_string());
        current = tree.child(current, "value").unwrap_or(current);
    }
    match tree.kind(current) {
        "Name" => parts.push(tree.text(current, "id").unwrap_or("").to_string()),
        "Call" => parts.push(format!("{}()", dotted(tree, tree.child(current, "func").unwrap_or(current)))),
        _ => parts.push("?".to_string()),
    }
    parts.reverse();
    parts.join(".")
}

/// A scope inside the function being read: a class body, a lambda or a comprehension.
#[derive(Debug, Clone)]
pub struct Inner {
    pub kind: &'static str,
    pub names: HashSet<String>,
    /// It holds `global` or `nonlocal`, which no rule reads.
    pub declares: bool,
}

impl Inner {
    fn new(kind: &'static str) -> Inner {
        Inner { kind, names: HashSet::new(), declares: false }
    }
}

/// The nodes of a function's code, everything but the bodies of the functions nested in it, each with the scopes inside
/// the function it sits in, innermost first (`_Walk`).
pub struct Walk {
    pub nodes: Vec<NodeId>,
    pub where_: HashMap<NodeId, Vec<usize>>,
    pub inners: Vec<Inner>,
    /// What the function's own scope binds, {name: [what binds it]}, each `import:<full name>`, `def`, or `value`.
    pub own: HashMap<String, Vec<String>>,
    pub own_stores: HashSet<NodeId>,
    pub globals: HashSet<String>,
    pub nonlocals: HashSet<String>,
    package: Vec<String>,
}

impl Walk {
    pub fn new(tree: &Tree, function: NodeId, package: &[String]) -> Result<Walk, TooDeep> {
        let mut walk = Walk {
            nodes: Vec::new(),
            where_: HashMap::new(),
            inners: Vec::new(),
            own: HashMap::new(),
            own_stores: HashSet::new(),
            globals: HashSet::new(),
            nonlocals: HashSet::new(),
            package: package.to_vec(),
        };
        let arguments = tree.child(function, "args").unwrap_or(0);
        for argument in all_args(tree, arguments) {
            walk.own.entry(tree.text(argument, "arg").unwrap_or("").to_string()).or_default().push("value".to_string());
        }
        let skipped: Vec<NodeId> = {
            let mut header = vec![arguments];
            header.extend(tree.list(function, "decorator_list"));
            header.extend(tree.child(function, "returns"));
            header
        };
        for child in tree.children(function) {
            if skipped.contains(&child) {
                continue; // the function's own header is the scope around it
            }
            walk.visit(tree, child, &[], 0)?;
        }
        Ok(walk)
    }

    fn bind(&mut self, chain: &[usize], name: &str, what: &str, node: Option<NodeId>, walrus: bool) {
        let chain: Vec<usize> = if walrus { chain.iter().copied().filter(|index| self.inners[*index].kind != "comprehension").collect() } else { chain.to_vec() };
        if let Some(first) = chain.first() {
            self.inners[*first].names.insert(name.to_string());
            return;
        }
        self.own.entry(name.to_string()).or_default().push(what.to_string());
        if let Some(node) = node {
            self.own_stores.insert(node);
        }
    }

    fn record(&mut self, node: NodeId, chain: &[usize]) {
        self.nodes.push(node);
        self.where_.insert(node, chain.to_vec());
    }

    fn scoped(&mut self, kind: &'static str, outer: &[usize]) -> (usize, Vec<usize>) {
        self.inners.push(Inner::new(kind));
        let index = self.inners.len() - 1;
        let mut chain = vec![index];
        chain.extend_from_slice(outer);
        (index, chain)
    }

    fn visit(&mut self, tree: &Tree, node: NodeId, chain: &[usize], depth: usize) -> Result<(), TooDeep> {
        if depth > RECURSION_LIMIT {
            return Err(TooDeep);
        }
        self.record(node, chain);
        let kind = tree.kind(node);
        if FUNCTIONS.contains(&kind) {
            let name = tree.text(node, "name").unwrap_or("").to_string();
            self.bind(chain, &name, "def", None, false);
            for part in header_parts(tree, node) {
                self.visit(tree, part, chain, depth + 1)?;
            }
            return Ok(());
        }
        if kind == "Lambda" {
            let arguments = tree.child(node, "args").unwrap_or(0);
            let (index, inner_chain) = self.scoped("lambda", chain);
            let mut defaults = tree.list(arguments, "defaults");
            defaults.extend(tree.optional_list(arguments, "kw_defaults").into_iter().flatten());
            for part in defaults {
                self.visit(tree, part, chain, depth + 1)?;
            }
            for argument in all_args(tree, arguments) {
                self.inners[index].names.insert(tree.text(argument, "arg").unwrap_or("").to_string());
                self.visit(tree, argument, &inner_chain, depth + 1)?;
            }
            if let Some(body) = tree.child(node, "body") {
                self.visit(tree, body, &inner_chain, depth + 1)?;
            }
            return Ok(());
        }
        if is_comprehension(kind) {
            let (_, here) = self.scoped("comprehension", chain);
            let generators = tree.list(node, "generators");
            if let Some(first) = generators.first() {
                if let Some(iterable) = tree.child(*first, "iter") {
                    self.visit(tree, iterable, chain, depth + 1)?;
                }
            }
            for (position, generator) in generators.iter().enumerate() {
                self.record(*generator, &here);
                if let Some(target) = tree.child(*generator, "target") {
                    self.visit(tree, target, &here, depth + 1)?;
                }
                if position > 0 {
                    if let Some(iterable) = tree.child(*generator, "iter") {
                        self.visit(tree, iterable, &here, depth + 1)?;
                    }
                }
                for condition in tree.list(*generator, "ifs") {
                    self.visit(tree, condition, &here, depth + 1)?;
                }
            }
            let parts: Vec<NodeId> = if kind == "DictComp" { tree.child(node, "key").into_iter().chain(tree.child(node, "value")).collect() } else { tree.child(node, "elt").into_iter().collect() };
            for part in parts {
                self.visit(tree, part, &here, depth + 1)?;
            }
            return Ok(());
        }
        if kind == "ClassDef" {
            let name = tree.text(node, "name").unwrap_or("").to_string();
            self.bind(chain, &name, "def", None, false);
            let mut parts = tree.list(node, "decorator_list");
            parts.extend(tree.list(node, "bases"));
            parts.extend(tree.list(node, "keywords"));
            for part in parts {
                self.visit(tree, part, chain, depth + 1)?;
            }
            let (_, inner_chain) = self.scoped("class", chain);
            for statement in tree.list(node, "body") {
                self.visit(tree, statement, &inner_chain, depth + 1)?;
            }
            return Ok(());
        }
        self.bind_node(tree, node, chain);
        if kind == "NamedExpr" {
            if let Some(value) = tree.child(node, "value") {
                self.visit(tree, value, chain, depth + 1)?;
            }
            if let Some(target) = tree.child(node, "target") {
                self.record(target, chain);
            }
            return Ok(());
        }
        for child in tree.children(node) {
            self.visit(tree, child, chain, depth + 1)?;
        }
        Ok(())
    }

    /// The part of `_visit` that notes what a node binds.
    fn bind_node(&mut self, tree: &Tree, node: NodeId, chain: &[usize]) {
        match tree.kind(node) {
            "Name" if tree.stores_or_deletes(node) => {
                let name = tree.text(node, "id").unwrap_or("").to_string();
                self.bind(chain, &name, "value", Some(node), false);
            }
            "NamedExpr" => {
                if let Some(target) = tree.child(node, "target").filter(|target| tree.kind(*target) == "Name") {
                    let name = tree.text(target, "id").unwrap_or("").to_string();
                    self.bind(chain, &name, "value", Some(target), true);
                    if !chain.iter().any(|index| self.inners[*index].kind != "comprehension") {
                        self.own_stores.insert(target);
                    }
                }
            }
            "Import" | "ImportFrom" => {
                for (name, full) in import_names(tree, node, &self.package.clone()) {
                    self.bind(chain, &name, &format!("import:{full}"), None, false);
                }
            }
            "ExceptHandler" | "MatchAs" | "MatchStar" => {
                if let Some(name) = tree.text(node, "name") {
                    let name = name.to_string();
                    self.bind(chain, &name, "value", None, false);
                }
            }
            "MatchMapping" => {
                if let Some(name) = tree.text(node, "rest") {
                    let name = name.to_string();
                    self.bind(chain, &name, "value", None, false);
                }
            }
            "Global" | "Nonlocal" => {
                if let Some(first) = chain.first() {
                    self.inners[*first].declares = true;
                } else if tree.kind(node) == "Global" {
                    self.globals.extend(tree.texts(node, "names"));
                } else {
                    self.nonlocals.extend(tree.texts(node, "names"));
                }
            }
            _ => {}
        }
    }
}

/// What a module binds at its top level (`_Module`): {name: [what binds it]} as in [`Walk::own`] with a def as
/// `def:<full name>`, a binding under a compound statement as `value`, every name a function declares `global` as
/// `value`, and whether it has a star import or may bind names through its own table.
pub struct Module {
    pub bindings: HashMap<String, Vec<String>>,
    pub star: bool,
    pub dynamic: bool,
}

impl Module {
    pub fn new(tree: &Tree, module: &str, package: &[String]) -> Module {
        let mut bindings: HashMap<String, Vec<String>> = HashMap::new();
        let mut star = false;
        for statement in tree.list(tree.root, "body") {
            let kind = tree.kind(statement);
            if DEFS.contains(&kind) {
                let name = tree.text(statement, "name").unwrap_or("").to_string();
                bindings.entry(name.clone()).or_default().push(format!("def:{module}.{name}"));
            } else if kind == "Import" || kind == "ImportFrom" {
                for (name, full) in import_names(tree, statement, package) {
                    if name == "*" {
                        star = true;
                    } else {
                        bindings.entry(name).or_default().push(format!("import:{full}"));
                    }
                }
            } else {
                for node in tree.walk(statement) {
                    if binds(tree, node) && !matches!(tree.kind(node), "Global" | "Nonlocal" | "arg") {
                        for name in bound_names(tree, node, package) {
                            if name == "*" {
                                star = true;
                            } else {
                                bindings.entry(name).or_default().push("value".to_string());
                            }
                        }
                    }
                }
            }
        }
        for node in tree.walk(tree.root) {
            if tree.kind(node) == "Global" {
                for name in tree.texts(node, "names") {
                    bindings.entry(name).or_default().push("value".to_string());
                }
            }
        }
        let dynamic = rebinds_itself(tree);
        Module { bindings, star: star || dynamic, dynamic }
    }
}

/// `rebinds_itself`: the module may bind names through its own table.
pub fn rebinds_itself(tree: &Tree) -> bool {
    for node in tree.walk(tree.root) {
        match tree.kind(node) {
            "Call" => {
                let Some(function) = tree.child(node, "func").filter(|function| tree.kind(*function) == "Name") else { continue };
                let name = tree.text(function, "id").unwrap_or("");
                if ["globals", "vars", "locals", "exec", "eval", "__import__"].contains(&name) {
                    return true;
                }
                if name == "setattr" || name == "delattr" {
                    let first = tree.list(node, "args").first().copied();
                    let own = first.is_some_and(|first| tree.kind(first) == "Name" && ["self", "cls"].contains(&tree.text(first, "id").unwrap_or("")));
                    if !own {
                        return true;
                    }
                }
            }
            "Attribute" => {
                let attribute = tree.text(node, "attr").unwrap_or("");
                if (attribute == "modules" || attribute == "__dict__") && (attribute == "__dict__" || dotted(tree, tree.child(node, "value").unwrap_or(node)) == "sys") {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// What the module and its class bodies bind outside every function (`level_bindings`).
pub struct LevelBindings {
    /// Each def or class as (the dotted path of the class body or empty for the module, name), with how many times.
    pub defs: Counter<(String, String)>,
    /// Every other binding the same way.
    pub others: BTreeSet<(String, String)>,
    /// The lines of every def's decorators, defaults and annotations and every class's decorators, bases and keywords.
    pub header: BTreeSet<usize>,
}

pub fn level_bindings(tree: &Tree, root: NodeId, package: &[String]) -> Result<LevelBindings, TooDeep> {
    level_bindings_of(tree, tree.children(root), package)
}

/// `level_bindings` of a body: the statements are the module's, as `ast.Module(body=...)` makes them.
pub fn level_bindings_of(tree: &Tree, statements: Vec<NodeId>, package: &[String]) -> Result<LevelBindings, TooDeep> {
    let mut found = LevelBindings { defs: Counter::new(), others: BTreeSet::new(), header: BTreeSet::new() };
    level_children(tree, statements, "", package, &mut found, 0)?;
    Ok(found)
}

fn level_visit(tree: &Tree, node: NodeId, path: &str, package: &[String], found: &mut LevelBindings, depth: usize) -> Result<(), TooDeep> {
    level_children(tree, tree.children(node), path, package, found, depth)
}

fn level_children(tree: &Tree, children: Vec<NodeId>, path: &str, package: &[String], found: &mut LevelBindings, depth: usize) -> Result<(), TooDeep> {
    if depth > RECURSION_LIMIT {
        return Err(TooDeep);
    }
    for child in children {
        let kind = tree.kind(child);
        if DEFS.contains(&kind) {
            let name = tree.text(child, "name").unwrap_or("").to_string();
            found.defs.add((path.to_string(), name.clone()));
            let parts = if kind == "ClassDef" {
                let mut parts = tree.list(child, "decorator_list");
                parts.extend(tree.list(child, "bases"));
                parts.extend(tree.list(child, "keywords").into_iter().filter_map(|keyword| tree.child(keyword, "value")));
                let inner = if path.is_empty() { name } else { format!("{path}.{name}") };
                level_visit(tree, child, &inner, package, found, depth + 1)?;
                parts
            } else {
                header_parts(tree, child)
            };
            for part in parts {
                found.header.extend(span(tree, part));
            }
            continue;
        }
        if kind == "Lambda" || is_comprehension(kind) {
            continue;
        }
        if binds(tree, child) && !matches!(kind, "Global" | "Nonlocal" | "arg") {
            for name in bound_names(tree, child, package) {
                found.others.insert((path.to_string(), name));
            }
        }
        level_visit(tree, child, path, package, found, depth + 1)?;
    }
    Ok(())
}
