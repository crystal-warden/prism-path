// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the Context Cloud index says that the names of an edit are matched against (`ContextCloudZones._facts`,
//! `_implicit_set`, `_Sources`, `_node_of` and `_last_names` of `prismpath/information/contextcloud.py`), read once per
//! version of the index.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use prismpath_rs::reading::posix;

use super::editreach::{dunder, python_names::PLAIN_DECORATORS};
use super::pyast::{self, NodeId, Tree};
use super::sqlite::{Database, Error};

/// `_last_names`: the names code outside a class may reach `symbol` by, its last name, and for a private name (`__rank`
/// of class `Loud`) the mangled name Python stores it under (`_Loud__rank`).
pub fn last_names(symbol: &str) -> Vec<String> {
    let parts: Vec<&str> = symbol.rsplitn(3, '.').collect(); // last first
    let last = parts[0];
    if parts.len() == 3 {
        let class = parts[1];
        if last.starts_with("__") && !last.ends_with("__") && !class.trim_matches('_').is_empty() {
            return vec![last.to_string(), format!("_{}{}", class.trim_start_matches('_'), last)];
        }
    }
    vec![last.to_string()]
}

/// A parsed file, shared.
pub type SharedTree = Rc<Tree>;

/// The indexed files' text, parsed, read from the disk only when it is the version the index holds (`_Sources`).
pub struct Sources {
    project: PathBuf,
    shas: HashMap<String, String>,
    trees: RefCell<HashMap<String, Option<SharedTree>>>,
}

impl Sources {
    pub fn new(project: &Path, shas: HashMap<String, String>) -> Sources {
        Sources { project: project.to_path_buf(), shas, trees: RefCell::new(HashMap::new()) }
    }

    /// The tree of the file `rel`, or none when it is not the version the index holds, cannot be read or does not parse.
    pub fn tree(&self, rel: &str) -> Option<SharedTree> {
        if let Some(found) = self.trees.borrow().get(rel) {
            return found.clone();
        }
        let read = || -> Option<SharedTree> {
            let real = String::from_utf8_lossy(&posix::realpath(self.project.join(rel).to_string_lossy().as_bytes())).to_string();
            let inside = real.strip_prefix(&format!("{}/", self.project.to_string_lossy().trim_end_matches('/'))).is_some();
            if !inside {
                return None;
            }
            let data = std::fs::read(&real).ok()?;
            if super::cache::sha256_bytes(&data) != *self.shas.get(rel)? {
                return None;
            }
            pyast::parse(&String::from_utf8(data).ok()?).ok().map(Rc::new)
        };
        let tree = read();
        self.trees.borrow_mut().insert(rel.to_string(), tree.clone());
        tree
    }
}

/// `_node_of`: the def or class at the dotted path below the module, looked for in each body and its compound statements.
pub fn node_of(tree: &Tree, dotted: &[&str]) -> Option<NodeId> {
    node_of_in(tree, tree.children(tree.root), dotted)
}

/// `_node_of` over a body: the def or class at the dotted path, looked for from the statements of the body.
pub fn node_of_in(tree: &Tree, body: Vec<NodeId>, dotted: &[&str]) -> Option<NodeId> {
    let mut node = None;
    for part in dotted {
        let mut queue: std::collections::VecDeque<NodeId> = match node {
            None => body.clone().into(),
            Some(found) => tree.children(found).into(),
        };
        let mut found = None;
        while let Some(child) = queue.pop_front() {
            if super::editreach::DEFS.contains(&tree.kind(child)) {
                if tree.text(child, "name") == Some(part) {
                    found = Some(child);
                    break;
                }
                continue;
            }
            queue.extend(tree.children(child));
        }
        node = Some(found?);
    }
    node
}

/// `_plain_value`: a constant, or a display of constants, which a class variable holding it makes no descriptor of.
fn plain_value(tree: &Tree, node: NodeId) -> bool {
    match tree.kind(node) {
        "Constant" => true,
        "Tuple" | "List" | "Set" => tree.list(node, "elts").into_iter().all(|element| plain_value(tree, element)),
        "Dict" => {
            tree.optional_list(node, "keys").into_iter().all(|key| key.is_some_and(|key| plain_value(tree, key))) && tree.list(node, "values").into_iter().all(|value| plain_value(tree, value))
        }
        _ => false,
    }
}

/// `_yields`: a def's own body holds `yield` or `yield from`.
fn yields(tree: &Tree, function: NodeId) -> bool {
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

/// `_class_values`: the values a class body assigns to `name` (none when the file cannot be read or the class is not found).
fn class_values(sources: &Sources, file: &str, module: &str, class: &str, name: &str) -> Option<(SharedTree, Vec<NodeId>)> {
    let tree = sources.tree(file)?;
    if module.is_empty() || !class.starts_with(&format!("{module}.")) {
        return None;
    }
    let dotted: Vec<&str> = class[module.len() + 1..].split('.').collect();
    let node = node_of(&tree, &dotted).filter(|node| tree.kind(*node) == "ClassDef")?;
    let mut out = Vec::new();
    for statement in tree.list(node, "body") {
        let targets: Vec<NodeId> = match tree.kind(statement) {
            "Assign" => tree.list(statement, "targets"),
            "AnnAssign" => tree.child(statement, "target").into_iter().collect(),
            _ => Vec::new(),
        };
        let names_it = targets.iter().any(|target| tree.kind(*target) == "Name" && tree.text(*target, "id") == Some(name));
        if names_it {
            if let Some(value) = tree.child(statement, "value") {
                out.push(value);
            }
        }
    }
    Some((tree, out))
}

/// The rows `_facts` reads from the index.
struct Tables {
    symbol_rows: Vec<(String, String, String)>,
    file_rows: Vec<(String, String, String)>,
    edges: Vec<Edge>,
    read_files: HashSet<String>,
    run_symbols: HashSet<String>,
}

/// One row of the `edges` table the adapter reads: (kind, subject, name, target), each absent as the empty text.
type Edge = (String, Option<String>, Option<String>, Option<String>);

/// What the index says, as `_facts` reads it.
pub struct Facts {
    pub symbols: BTreeMap<String, String>,
    pub by_last: HashMap<String, Vec<String>>,
    pub modules: HashSet<String>,
    pub decorated: HashSet<String>,
    pub bases: HashMap<String, Vec<String>>,
    pub holders: HashSet<String>,
    pub implicit: BTreeSet<String>,
    pub variables: HashSet<String>,
    pub files: HashSet<String>,
    pub roots: Vec<String>,
    pub all_kinds: HashMap<String, BTreeSet<String>>,
    pub module_files: HashMap<String, String>,
    pub shas: BTreeMap<String, String>,
    pub sources: Sources,
    pub descriptors: HashSet<String>,
    pub module_of: HashMap<String, String>,
    pub symbol_file: HashMap<String, String>,
}

fn text_of(value: &super::sqlite::Value) -> Option<String> {
    value.text().map(str::to_string)
}

impl Facts {
    /// The rows of the tables `_facts` reads, and the files and functions value flow says were parsed or run.
    fn read_tables(database: &Database) -> Result<Tables, Error> {
        let mut symbol_rows: Vec<(String, String, String)> = Vec::new();
        database.scan("symbols", &["symbol", "symbol_kind", "file", "tier"], |values| {
            if values[3].text() == Some("saved") {
                if let (Some(symbol), Some(kind), Some(file)) = (values[0].text(), values[1].text(), values[2].text()) {
                    symbol_rows.push((symbol.to_string(), kind.to_string(), file.to_string()));
                }
            }
            true
        })?;
        let mut file_rows: Vec<(String, String, String)> = Vec::new();
        database.scan("files", &["file", "module", "sha256", "tier"], |values| {
            if values[3].text() == Some("saved") {
                if let (Some(file), Some(module), Some(sha)) = (values[0].text(), values[1].text(), values[2].text()) {
                    file_rows.push((file.to_string(), module.to_string(), sha.to_string()));
                }
            }
            true
        })?;
        let mut edges: Vec<Edge> = Vec::new();
        database.scan("edges", &["kind", "subject", "name", "target", "tier"], |values| {
            let kind = values[0].text().unwrap_or("");
            if values[4].text() == Some("saved") && ["decorated_by", "inherits", "writes_attribute", "calls"].contains(&kind) {
                edges.push((kind.to_string(), text_of(&values[1]), text_of(&values[2]), text_of(&values[3])));
            }
            true
        })?;
        // an index without value flow's tables: each file is read from the disk
        let mut read_files: HashSet<String> = HashSet::new();
        let mut run_symbols: HashSet<String> = HashSet::new();
        let flow = (|| -> Result<(), Error> {
            let mut files = HashSet::new();
            database.scan("vf_files", &["file", "parsed", "tier"], |values| {
                if values[2].text() == Some("saved") && values[1] == super::sqlite::Value::Integer(1) {
                    if let Some(file) = values[0].text() {
                        files.insert(file.to_string());
                    }
                }
                true
            })?;
            let mut symbols = HashSet::new();
            database.scan("vf_functions", &["symbol", "generator", "is_async", "tier"], |values| {
                let flagged = values[1] == super::sqlite::Value::Integer(1) || values[2] == super::sqlite::Value::Integer(1);
                if values[3].text() == Some("saved") && flagged {
                    if let Some(symbol) = values[0].text() {
                        symbols.insert(symbol.to_string());
                    }
                }
                true
            })?;
            read_files = files;
            run_symbols = symbols;
            Ok(())
        })();
        let _ = flow;
        Ok(Tables { symbol_rows, file_rows, edges, read_files, run_symbols })
    }

    /// `_facts`: read the tables. An error when the tables cannot be read.
    pub fn read(index: &str, project: &Path) -> Result<Facts, Error> {
        let database = Database::open(Path::new(index))?;
        let Tables { symbol_rows, file_rows, edges, read_files, run_symbols } = Self::read_tables(&database)?;
        let mut kinds: BTreeMap<String, String> = BTreeMap::new();
        for (symbol, kind, _) in &symbol_rows {
            kinds.insert(symbol.clone(), kind.clone());
        }
        let shas: BTreeMap<String, String> = file_rows.iter().map(|(file, _, sha)| (file.clone(), sha.clone())).collect();
        let modules: HashSet<String> = file_rows.iter().map(|(_, module, _)| module.clone()).collect();
        let symbols: BTreeMap<String, String> = kinds.iter().filter(|(_, kind)| ["function", "method", "class"].contains(&kind.as_str())).map(|(name, kind)| (name.clone(), kind.clone())).collect();
        let mut by_last: HashMap<String, Vec<String>> = HashMap::new();
        for name in symbols.keys() {
            for last in last_names(name) {
                by_last.entry(last).or_default().push(name.clone());
            }
        }
        let mut decorated: HashSet<String> = HashSet::new();
        let mut bases: HashMap<String, Vec<String>> = HashMap::new();
        let mut holders: HashSet<String> = HashSet::new();
        for (kind, subject, name, target) in &edges {
            let last_of = |text: &Option<String>| text.as_deref().unwrap_or("").rsplit('.').next().unwrap_or("").to_string();
            match kind.as_str() {
                "decorated_by" if subject.as_deref().is_some_and(|subject| !subject.is_empty()) => {
                    let named = target.as_deref().filter(|target| !target.is_empty()).or(name.as_deref()).unwrap_or("");
                    if !PLAIN_DECORATORS.contains(&named.rsplit('.').next().unwrap_or("")) {
                        decorated.insert(subject.clone().unwrap_or_default());
                    }
                }
                "inherits" if subject.as_deref().is_some_and(|subject| !subject.is_empty()) => {
                    bases.entry(subject.clone().unwrap_or_default()).or_default().push(target.clone().unwrap_or_default());
                }
                "writes_attribute" if name.as_deref().is_some_and(|name| !name.is_empty()) => {
                    holders.insert(last_of(name));
                }
                _ => {}
            }
        }
        let variables: HashSet<String> = kinds.iter().filter(|(_, kind)| kind.as_str() == "variable").map(|(name, _)| name.clone()).collect();
        for (name, kind) in &kinds {
            if kind == "variable" && name.contains('.') {
                let owner = name.rsplit_once('.').map_or("", |(owner, _)| owner);
                let owner_kind = kinds.get(owner).map(String::as_str);
                if !matches!(owner_kind, Some("function" | "method")) {
                    holders.insert(name.rsplit('.').next().unwrap_or("").to_string());
                }
            }
        }
        let mut all_kinds: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut symbol_file: HashMap<String, String> = HashMap::new();
        for (name, kind, file) in &symbol_rows {
            all_kinds.entry(name.clone()).or_default().insert(kind.clone());
            symbol_file.entry(name.clone()).or_insert_with(|| file.clone());
        }
        let module_of: HashMap<String, String> = file_rows.iter().map(|(file, module, _)| (file.clone(), module.clone())).collect();
        let module_files: HashMap<String, String> = file_rows.iter().map(|(file, module, _)| (module.clone(), file.clone())).collect();
        let sources = Sources::new(project, shas.iter().map(|(file, sha)| (file.clone(), sha.clone())).collect());
        let (implicit, descriptors) = implicit_set(&symbols, &kinds, &symbol_file, &module_of, &decorated, &bases, &edges, &read_files, &run_symbols, &sources);
        let mut roots: BTreeSet<String> = BTreeSet::new();
        for (file, module, _) in &file_rows {
            let stem = file.strip_suffix(".py").unwrap_or(file);
            let mut parts: Vec<&str> = stem.split('/').collect();
            if parts.last() == Some(&"__init__") {
                parts.pop();
            }
            let wanted: Vec<&str> = if module.is_empty() { Vec::new() } else { module.split('.').collect() };
            let depth = wanted.len();
            if depth > 0 && depth <= parts.len() && parts[parts.len() - depth..] == wanted[..] {
                roots.insert(parts[..parts.len() - depth].join("/"));
            }
        }
        let roots: Vec<String> = if roots.is_empty() { vec![String::new()] } else { roots.into_iter().collect() };
        let files = file_rows.iter().map(|(file, _, _)| file.clone()).collect();
        Ok(Facts { symbols, by_last, modules, decorated, bases, holders, implicit, variables, files, roots, all_kinds, module_files, shas, sources, descriptors, module_of, symbol_file })
    }
}

/// The classes with a base outside the index that is not a builtin type, and every class below one in the index: the
/// methods of each may be called by name by the outside base.
fn classes_with_outside_bases(symbols: &BTreeMap<String, String>, bases: &HashMap<String, Vec<String>>) -> BTreeSet<String> {
    let classes: HashSet<&String> = symbols.iter().filter(|(_, kind)| kind.as_str() == "class").map(|(name, _)| name).collect();
    let mut below: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    let mut outside_based: BTreeSet<String> = BTreeSet::new();
    for (class, targets) in bases {
        for target in targets {
            if classes.contains(target) {
                below.entry(target).or_default().insert(class);
            } else if !target.starts_with("builtins.") {
                outside_based.insert(class.clone());
            }
        }
    }
    let mut todo: Vec<String> = outside_based.iter().cloned().collect();
    while let Some(class) = todo.pop() {
        for sub in below.get(class.as_str()).into_iter().flatten() {
            if outside_based.insert((*sub).to_string()) {
                todo.push((*sub).to_string());
            }
        }
    }

    outside_based
}

/// `_implicit_set`: (every function code may run without a call that names it, the last names of the class variables
/// that may hold a descriptor).
#[allow(clippy::too_many_arguments)]
fn implicit_set(
    symbols: &BTreeMap<String, String>,
    kinds: &BTreeMap<String, String>,
    symbol_file: &HashMap<String, String>,
    module_of: &HashMap<String, String>,
    decorated: &HashSet<String>,
    bases: &HashMap<String, Vec<String>>,
    edges: &[Edge],
    read_files: &HashSet<String>,
    run_symbols: &HashSet<String>,
    sources: &Sources,
) -> (BTreeSet<String>, HashSet<String>) {
    let functions: BTreeSet<&String> = symbols.iter().filter(|(_, kind)| kind.as_str() != "class").map(|(name, _)| name).collect();
    let mut by_last: HashMap<String, Vec<&String>> = HashMap::new();
    for name in &functions {
        for last in last_names(name) {
            by_last.entry(last).or_default().push(name);
        }
    }
    let methods = |class: &str| -> BTreeSet<String> {
        functions.iter().filter(|member| member.starts_with(&format!("{class}.")) && member.matches('.').count() == class.matches('.').count() + 1).map(|member| (*member).clone()).collect()
    };
    let mut implicit: BTreeSet<String> = BTreeSet::new();
    for name in &functions {
        let last = name.rsplit('.').next().unwrap_or("");
        if dunder(last) || super::editreach::python_names::IMPLICIT_NAMES.contains(&last) || decorated.contains(*name) {
            implicit.insert((*name).clone());
        }
    }
    for (kind, subject, _name, target) in edges {
        if kind == "decorated_by" {
            if let (Some(subject), Some(target)) = (subject, target) {
                if decorated.contains(subject) && functions.contains(target) {
                    implicit.insert(target.clone());
                }
            }
        }
    }
    for name in run_symbols {
        if functions.contains(name) {
            implicit.insert(name.clone());
        }
    }
    for name in &functions {
        let file = symbol_file.get(*name).map(String::as_str).unwrap_or("");
        if read_files.contains(file) {
            continue;
        }
        let module = module_of.get(file).map(String::as_str).unwrap_or("");
        let tree = sources.tree(file);
        let node = match &tree {
            Some(tree) if !module.is_empty() && name.starts_with(&format!("{module}.")) => {
                let dotted: Vec<&str> = name[module.len() + 1..].split('.').collect();
                node_of(tree, &dotted)
            }
            _ => None,
        };
        let runs = match (&tree, node) {
            (Some(tree), Some(node)) => tree.kind(node) == "AsyncFunctionDef" || yields(tree, node),
            _ => true,
        };
        if runs {
            implicit.insert((*name).clone());
        }
    }
    let mut descriptors: HashSet<String> = HashSet::new();
    for (name, kind) in kinds {
        if kind != "variable" || !name.contains('.') {
            continue;
        }
        let (class, last) = name.rsplit_once('.').expect("a dot");
        if kinds.get(class).map(String::as_str) != Some("class") {
            continue;
        }
        let file = symbol_file.get(name).map(String::as_str).unwrap_or("");
        let found = class_values(sources, file, module_of.get(file).map(String::as_str).unwrap_or(""), class, last);
        match &found {
            Some((tree, values)) if values.iter().all(|value| plain_value(tree, *value)) => {}
            _ => {
                descriptors.insert(last.to_string());
            }
        }
        if !dunder(last) {
            continue;
        }
        let Some((tree, values)) = found else {
            implicit.extend(methods(class));
            continue;
        };
        if values.is_empty() {
            implicit.extend(methods(class));
            continue;
        }
        for value in values {
            for part in tree.walk(value) {
                let word = match tree.kind(part) {
                    "Name" => tree.text(part, "id").unwrap_or(""),
                    "Attribute" => tree.text(part, "attr").unwrap_or(""),
                    _ => "",
                };
                if let Some(named) = by_last.get(word) {
                    implicit.extend(named.iter().map(|name| (*name).clone()));
                }
            }
            if !matches!(tree.kind(value), "Name" | "Attribute") {
                implicit.extend(methods(class));
            }
        }
    }
    for class in classes_with_outside_bases(symbols, bases) {
        implicit.extend(methods(&class));
    }
    (implicit, descriptors)
}
