// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Reads the code of the functions an edit touches, node by node, by the rule each kind of node has (`_Reader`,
//! `_handed_positions` and `RULES` of `prismpath/information/editreach.py`). A node of a kind with no rule is recorded in
//! `unsupported`, so a construct nobody thought of fails closed.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use super::super::pyast::{Constant, NodeId, Tree};
use super::python_names::{CLASS_PARAMETER_NAMES, CLASS_PARAMETER_VALUES, DYNAMIC, PLAIN_DUNDERS, RULES, STATE_TABLES};
use super::scope::{all_args, dotted, import_names, Module, TooDeep, Walk};
use super::tables::{dunder, is_builtin_name};
use super::{span, EditReading, Function, DEFS, FUNCTIONS};

/// `RULES`: the rule of a node kind, none for a kind that has no rule (which reads `unknown`).
fn rule(kind: &str) -> Option<&'static str> {
    RULES.iter().find(|(name, _)| *name == kind).map(|(_, rule)| *rule)
}

/// The parts of the header of a statement a construct is read by.
fn header_fields(kind: &str) -> Option<&'static [&'static str]> {
    match kind {
        "If" | "While" => Some(&["test"]),
        "For" | "AsyncFor" => Some(&["target", "iter"]),
        "With" | "AsyncWith" => Some(&["items"]),
        _ => None,
    }
}

/// What a function's own scope binds, as [`Walk`] says (`_Scope`).
struct Scope {
    walk: Rc<Walk>,
}

/// `_handed_positions`: the nodes whose value outlives the expression that holds them (see `escapes`).
fn handed_positions(tree: &Tree, nodes: &[NodeId]) -> HashSet<NodeId> {
    let mut roots: Vec<NodeId> = Vec::new();
    for &node in nodes {
        match tree.kind(node) {
            "Call" => {
                roots.extend(tree.list(node, "args"));
                roots.extend(tree.list(node, "keywords").into_iter().filter_map(|keyword| tree.child(keyword, "value")));
            }
            "Return" | "Yield" => roots.extend(tree.child(node, "value")),
            "Assign" | "AnnAssign" | "AugAssign" | "NamedExpr" => roots.extend(tree.child(node, "value")),
            "Lambda" => {
                roots.extend(tree.child(node, "body"));
                let arguments = tree.child(node, "args").unwrap_or(0);
                roots.extend(tree.list(arguments, "defaults"));
                roots.extend(tree.optional_list(arguments, "kw_defaults").into_iter().flatten());
            }
            "FunctionDef" | "AsyncFunctionDef" => {
                let arguments = tree.child(node, "args").unwrap_or(0);
                roots.extend(tree.list(arguments, "defaults"));
                roots.extend(tree.optional_list(arguments, "kw_defaults").into_iter().flatten());
            }
            "Subscript" if tree.stores_or_deletes(node) => roots.extend(tree.child(node, "slice")),
            _ => {}
        }
    }
    let mut out: HashSet<NodeId> = HashSet::new();
    while let Some(node) = roots.pop() {
        if !out.insert(node) {
            continue;
        }
        let fields: &[&str] = match tree.kind(node) {
            "Tuple" | "List" | "Set" => &["elts"],
            "Dict" => &["keys", "values"],
            "Starred" | "NamedExpr" => &["value"],
            "IfExp" => &["body", "orelse"],
            "BoolOp" => &["values"],
            "ListComp" | "SetComp" | "GeneratorExp" => &["elt"],
            "DictComp" => &["key", "value"],
            _ => &[],
        };
        for field in fields {
            roots.extend(tree.optional_list(node, field).into_iter().flatten());
            roots.extend(tree.child(node, field));
        }
    }
    out
}

pub struct Reader<'a> {
    pub reading: &'a mut EditReading,
    tree: &'a Tree,
    functions: &'a [Function],
    package: Vec<String>,
    top: Module,
    scopes: HashMap<NodeId, Scope>,
    future_annotations: bool,
    // what the function being read holds
    own: HashSet<String>,
    class: String,
    chain: Vec<usize>,
    walk: Option<Rc<Walk>>,
    callees: HashSet<NodeId>,
    handed: HashSet<NodeId>,
}

impl<'a> Reader<'a> {
    pub fn new(reading: &'a mut EditReading, tree: &'a Tree, functions: &'a [Function], module: &str, package: &[String]) -> Reader<'a> {
        let future_annotations = tree.list(tree.root, "body").into_iter().any(|statement| {
            tree.kind(statement) == "ImportFrom"
                && tree.text(statement, "module") == Some("__future__")
                && tree.list(statement, "names").into_iter().any(|alias| tree.text(alias, "name") == Some("annotations"))
        });
        Reader {
            reading,
            tree,
            functions,
            package: package.to_vec(),
            top: Module::new(tree, module, package),
            scopes: HashMap::new(),
            future_annotations,
            own: HashSet::new(),
            class: String::new(),
            chain: Vec::new(),
            walk: None,
            callees: HashSet::new(),
            handed: HashSet::new(),
        }
    }

    fn scope_of(&mut self, function: usize) -> Result<&Scope, TooDeep> {
        let node = self.functions[function].node;
        if !self.scopes.contains_key(&node) {
            let walk = Rc::new(Walk::new(self.tree, node, &self.package)?);
            self.scopes.insert(node, Scope { walk });
        }
        Ok(&self.scopes[&node])
    }

    fn current(&self) -> &Walk {
        self.walk.as_ref().expect("a function is being read")
    }

    /// `read`: read the function `function` of the new text for the lines in `region`.
    pub fn read(&mut self, function: usize, region: &BTreeSet<usize>) -> Result<(), TooDeep> {
        let tree = self.tree;
        let node = self.functions[function].node;
        let arguments = tree.child(node, "args").unwrap_or(0);
        let mut positional = tree.list(arguments, "posonlyargs");
        positional.extend(tree.list(arguments, "args"));
        self.own = match positional.first() {
            Some(first) if ["self", "cls"].contains(&tree.text(*first, "arg").unwrap_or("")) => [tree.text(*first, "arg").unwrap_or("").to_string()].into_iter().collect(),
            _ => HashSet::new(),
        };
        self.class = self.functions[function].cls.clone();
        let (start, end) = (self.functions[function].start, self.functions[function].end);
        let mut chain: Vec<usize> = (0..self.functions.len()).filter(|index| self.functions[*index].start <= start && self.functions[*index].end >= end).collect();
        chain.sort_by(|left, right| self.functions[*right].start.cmp(&self.functions[*left].start)); // innermost first, a stable sort
        self.chain = chain;
        let own_scope = self.scope_of(function)?;
        let walk = own_scope.walk.clone();
        self.walk = Some(walk.clone());
        let mut nodes = walk.nodes.clone();
        if self.future_annotations {
            // annotations are text, never run
            let mut skip: HashSet<NodeId> = HashSet::new();
            for child in std::iter::once(node).chain(nodes.iter().copied()) {
                if FUNCTIONS.contains(&tree.kind(child)) {
                    let arguments = tree.child(child, "args").unwrap_or(0);
                    for argument in all_args(tree, arguments) {
                        if let Some(annotation) = tree.child(argument, "annotation") {
                            skip.extend(tree.walk(annotation));
                        }
                    }
                    if let Some(returns) = tree.child(child, "returns") {
                        skip.extend(tree.walk(returns));
                    }
                } else if tree.kind(child) == "AnnAssign" {
                    if let Some(annotation) = tree.child(child, "annotation") {
                        skip.extend(tree.walk(annotation));
                    }
                }
            }
            nodes.retain(|node| !skip.contains(node));
        }
        self.callees = HashSet::new();
        self.handed = handed_positions(tree, &nodes);
        for &child in &nodes {
            let kind = tree.kind(child);
            if kind == "Call" {
                self.callees.extend(tree.child(child, "func"));
            } else if DEFS.contains(&kind) {
                self.callees.extend(tree.list(child, "decorator_list"));
                if kind == "ClassDef" {
                    self.callees.extend(tree.list(child, "bases"));
                    self.callees.extend(tree.list(child, "keywords").into_iter().filter_map(|keyword| tree.child(keyword, "value")));
                }
            }
        }
        for &child in &nodes {
            let decorated_line_in_region = DEFS.contains(&tree.kind(child)) && tree.line(child).is_some_and(|line| region.contains(&line));
            if self.on(child, region) || decorated_line_in_region {
                self.node(child, region);
            }
        }
        Ok(())
    }

    /// `_on`: any line of the node is in the region; a node with no lines of its own by its children.
    fn on(&self, node: NodeId, region: &BTreeSet<usize>) -> bool {
        if self.tree.line(node).is_none() {
            return self.tree.children(node).into_iter().any(|child| self.on(child, region));
        }
        span(self.tree, node).any(|line| region.contains(&line))
    }

    // ------------------------------------------------------------------------------------------ names

    /// `resolve`: (kind, full name) of a name read at `node` in the function being read. A kind of `NAME_KINDS`, or `star`,
    /// `unbound`, `class body` or `declared`, which have no rule.
    fn resolve(&mut self, name: &str, node: Option<NodeId>) -> (&'static str, String) {
        if let Some(chain) = node.and_then(|node| self.current().where_.get(&node)) {
            for (position, inner) in chain.iter().enumerate() {
                let inner = &self.current().inners[*inner];
                if inner.declares {
                    return ("declared", name.to_string());
                }
                if inner.names.contains(name) {
                    if inner.kind == "class" {
                        if position == 0 {
                            return ("class body", name.to_string());
                        }
                        continue;
                    }
                    return ("local", name.to_string());
                }
            }
        }
        for index in self.chain.clone() {
            let Ok(scope) = self.scope_of(index) else { continue };
            let walk = scope.walk.clone();
            if walk.globals.contains(name) {
                break;
            }
            if walk.nonlocals.contains(name) {
                continue;
            }
            if let Some(kinds) = walk.own.get(name) {
                if kinds.len() == 1 {
                    if let Some(full) = kinds[0].strip_prefix("import:") {
                        return ("imported", full.to_string());
                    }
                    if kinds[0] == "def" {
                        return ("nested", name.to_string());
                    }
                }
                return ("local", name.to_string());
            }
        }
        if let Some(kinds) = self.top.bindings.get(name).filter(|kinds| !kinds.is_empty()) {
            if self.top.star {
                return ("module value", name.to_string()); // a star import may bind it again
            }
            if kinds.len() == 1 {
                if let Some(full) = kinds[0].strip_prefix("import:") {
                    return ("imported", full.to_string());
                }
                if let Some(full) = kinds[0].strip_prefix("def:") {
                    return ("defined", full.to_string());
                }
            }
            return ("module value", name.to_string());
        }
        if self.top.star {
            return ("star", name.to_string());
        }
        if is_builtin_name(name) {
            return ("builtin", format!("builtins.{name}"));
        }
        ("unbound", name.to_string())
    }

    /// `_full`: the full name an expression spells when it is an imported or defined name or an attribute chain on one.
    fn full(&mut self, node: NodeId) -> Option<String> {
        match self.tree.kind(node) {
            "Name" => {
                let (kind, full) = self.resolve(self.tree.text(node, "id").unwrap_or(""), Some(node));
                ["imported", "defined", "builtin"].contains(&kind).then_some(full)
            }
            "Attribute" => {
                let base = self.full(self.tree.child(node, "value")?)?;
                Some(format!("{base}.{}", self.tree.text(node, "attr").unwrap_or("")))
            }
            _ => None,
        }
    }

    /// `_receiver`: `own` for `self`, `cls` or `super()`, the full name of a module, class or function the file names, else `value`.
    fn receiver(&mut self, value: NodeId) -> String {
        let tree = self.tree;
        if tree.kind(value) == "Name" {
            let name = tree.text(value, "id").unwrap_or("");
            if self.own.contains(name) && self.resolve(name, Some(value)).0 == "local" {
                let shadowed = self.current().where_.get(&value).is_some_and(|chain| chain.iter().any(|inner| self.current().inners[*inner].names.contains(name)));
                if !shadowed {
                    return "own".to_string();
                }
            }
        }
        if tree.kind(value) == "Call" {
            if let Some(function) = tree.child(value, "func").filter(|function| tree.kind(*function) == "Name") {
                if tree.text(function, "id") == Some("super") {
                    return "own".to_string();
                }
            }
        }
        self.full(value).unwrap_or_else(|| "value".to_string())
    }

    fn declared(&mut self, name: &str) -> bool {
        for index in self.chain.clone() {
            let Ok(scope) = self.scope_of(index) else { continue };
            let walk = scope.walk.clone();
            if walk.globals.contains(name) || walk.nonlocals.contains(name) {
                return true;
            }
            if walk.own.contains_key(name) {
                return false;
            }
        }
        false
    }

    // ------------------------------------------------------------------------------------------ nodes

    /// `_node`: read one node by its rule.
    fn node(&mut self, child: NodeId, region: &BTreeSet<usize>) {
        let tree = self.tree;
        let kind = tree.kind(child);
        let Some(rule) = rule(kind) else {
            self.reading.unsupported.push(kind.to_string());
            return;
        };
        match rule {
            "inert" => self.inert(child),
            "construct" => self.construct(child, kind, region),
            "display" => {
                if tree.stores_or_deletes(child) {
                    self.reading.constructs.push("unpacking".to_string());
                }
            }
            "lambda" => {
                if !self.callees.contains(&child) {
                    self.reading.handed_functions += 1;
                }
            }
            "nested def" => {
                for target in tree.list(child, "decorator_list") {
                    self.callee(target, true, true, &[]);
                }
            }
            "import" => self.import(child),
            "name" => self.name(child),
            "attribute" => self.attribute(child),
            "call" => self.call(child),
            _ => {}
        }
    }

    fn inert(&mut self, child: NodeId) {
        let tree = self.tree;
        match tree.kind(child) {
            "Constant" => match tree.constant(child) {
                // An empty text spells no name, and CPython 3.12 before 3.12.4 puts one in an f string's format spec.
                Some(Constant::Text(text)) if !text.is_empty() => self.reading.texts.push(text.clone()),
                Some(Constant::Bytes(bytes)) if !bytes.is_empty() => self.reading.texts.push(bytes.iter().map(|byte| char::from(*byte)).collect()),
                _ => {}
            },
            "keyword" if tree.text(child, "arg").is_none() => self.reading.constructs.push("**".to_string()),
            _ => {}
        }
    }

    fn construct(&mut self, child: NodeId, kind: &str, region: &BTreeSet<usize>) {
        let tree = self.tree;
        if let Some(fields) = header_fields(kind) {
            let mut parts: Vec<NodeId> = Vec::new();
            for field in fields {
                parts.extend(tree.child(child, field));
                parts.extend(tree.list(child, field));
            }
            if parts.iter().any(|part| self.on(*part, region)) {
                self.reading.constructs.push(kind.to_string());
            }
        } else if kind == "ClassDef" {
            if self.on(child, region) {
                self.reading.constructs.push("class definition".to_string());
                let mut targets = tree.list(child, "decorator_list");
                targets.extend(tree.list(child, "bases"));
                targets.extend(tree.list(child, "keywords").into_iter().filter_map(|keyword| tree.child(keyword, "value")));
                for target in targets {
                    self.callee(target, true, true, &[]);
                }
            }
        } else {
            self.reading.constructs.push(kind.to_string());
        }
        if kind == "MatchClass" {
            // `case object(loud=fn)` reads `loud` and binds it, handed on
            for name in tree.texts(child, "kwd_attrs") {
                self.reading.attribute_access.add(name.clone());
                self.reading.references.add(("attr".to_string(), name.clone()));
                self.reading.escapes.add(format!(".{name}"));
            }
        }
        if kind == "Subscript" || kind == "Delete" {
            self.subscript_store(child);
            if kind == "Delete" || tree.stores_or_deletes(child) {
                self.reading.drops += 1;
            }
        }
    }

    fn subscript_store(&mut self, node: NodeId) {
        let tree = self.tree;
        let targets = if tree.kind(node) == "Delete" { tree.list(node, "targets") } else { vec![node] };
        for target in targets {
            if tree.kind(target) == "Subscript" && tree.stores_or_deletes(target) {
                let text = dotted(tree, tree.child(target, "value").unwrap_or(target));
                if text.split('.').any(|part| STATE_TABLES.contains(&part)) {
                    self.reading.computed_stores.push(format!("{text}[...]"));
                }
            }
        }
    }

    fn import(&mut self, child: NodeId) {
        let tree = self.tree;
        for (_, full) in import_names(tree, child, &self.package) {
            self.reading.references.add(("import".to_string(), full.clone()));
            self.reading.imports.push(full);
        }
        for alias in tree.list(child, "names") {
            // `from shapes import __dict__` hands out a namespace
            let name = tree.text(alias, "name").unwrap_or("");
            if name.split('.').any(|part| dunder(part) && !PLAIN_DUNDERS.contains(&part)) {
                self.reading.dynamic.push(name.to_string());
            }
        }
    }

    fn name(&mut self, node: NodeId) {
        let tree = self.tree;
        if self.callees.contains(&node) {
            return; // read by `call` or `callee`
        }
        let id = tree.text(node, "id").unwrap_or("").to_string();
        let (kind, full) = self.resolve(&id, Some(node));
        if tree.stores_or_deletes(node) {
            self.reading.drops += 1;
            if self.current().own_stores.contains(&node) && self.declared(&id) {
                self.reading.module_stores.push(id);
            }
            return;
        }
        if ["star", "unbound", "class body", "declared"].contains(&kind) {
            self.reading.unsupported.push(format!("{kind} name {id}"));
            return;
        }
        let handed = self.handed.contains(&node);
        match kind {
            "nested" => {
                if handed {
                    self.reading.handed_functions += 1;
                }
                self.reading.references.add(("name".to_string(), id));
            }
            "imported" | "defined" => {
                self.reading.references.add(("name".to_string(), full.clone()));
                if DYNAMIC.contains(&full.rsplit('.').next().unwrap_or("")) {
                    self.reading.dynamic.push(full);
                } else if handed {
                    self.reading.escapes.add(full);
                }
            }
            "builtin" => {
                if DYNAMIC.contains(&id.as_str()) {
                    self.reading.dynamic.push(id);
                }
            }
            "module value" if handed => self.reading.escapes.add(format!("value:{id}")),
            _ => {}
        }
    }

    fn attribute(&mut self, node: NodeId) {
        let tree = self.tree;
        let attribute = tree.text(node, "attr").unwrap_or("").to_string();
        self.reading.attribute_access.add(attribute.clone());
        if dunder(&attribute) && !PLAIN_DUNDERS.contains(&attribute.as_str()) && tree.loads(node) {
            self.reading.dynamic.push(format!(".{attribute}"));
        }
        if self.callees.contains(&node) {
            return; // the call is read by `call` or `callee`
        }
        if tree.loads(node) {
            self.reading.references.add(("attr".to_string(), attribute.clone()));
            let full = self.full(node);
            if let Some(full) = full.as_ref().filter(|full| !full.starts_with("builtins.")) {
                self.reading.references.add(("name".to_string(), full.clone()));
            }
            if self.handed.contains(&node) {
                self.reading.escapes.add(full.unwrap_or_else(|| format!(".{attribute}")));
            }
            return;
        }
        // a store or a delete
        self.reading.stores.add(attribute.clone());
        self.reading.drops += 1;
        let value = tree.child(node, "value").unwrap_or(node);
        let text = dotted(tree, value);
        if dunder(&attribute) || text.split('.').any(|part| STATE_TABLES.contains(&part)) {
            self.reading.computed_stores.push(format!("{text}.{attribute}"));
            return;
        }
        let receiver = self.receiver(value);
        if receiver != "own" && receiver != "value" {
            self.reading.module_stores.push(format!("{receiver}.{attribute}"));
        }
    }

    /// `_given_class`: `full`, marked so that no name is pure when the call gives the class parameter of
    /// `CLASS_PARAMETERS` or may through `**`.
    fn given_class(full: &str, keywords: &[Option<String>]) -> String {
        if let Some(at) = CLASS_PARAMETER_NAMES.iter().position(|name| *name == full) {
            let parameter = CLASS_PARAMETER_VALUES[at];
            if keywords.iter().any(|keyword| keyword.as_deref() == Some(parameter) || keyword.is_none()) {
                return format!("{full}#{parameter}");
            }
        }
        full.to_string()
    }

    fn call(&mut self, node: NodeId) {
        let tree = self.tree;
        let arguments = tree.list(node, "args");
        let keywords = tree.list(node, "keywords");
        let is_constant = |id: NodeId| tree.kind(id) == "Constant";
        let handed = arguments.iter().any(|argument| !is_constant(*argument)) || keywords.iter().any(|keyword| !tree.child(*keyword, "value").is_some_and(is_constant));
        let mut names: Vec<Option<String>> = Vec::new();
        for keyword in &keywords {
            let name = tree.text(*keyword, "arg").map(str::to_string);
            let wanted = name.is_none() || CLASS_PARAMETER_VALUES.contains(&name.as_deref().unwrap_or(""));
            if wanted && !names.contains(&name) {
                names.push(name);
            }
        }
        if let Some(function) = tree.child(node, "func") {
            self.callee(function, handed, !(arguments.is_empty() && keywords.is_empty()), &names);
        }
    }

    /// `_callee`: a call of `func` (a call's target, a decorator, a class's base or keyword), handed values when `handed`.
    fn callee(&mut self, function: NodeId, handed: bool, _given: bool, keywords: &[Option<String>]) {
        let tree = self.tree;
        match tree.kind(function) {
            "Name" => {
                let id = tree.text(function, "id").unwrap_or("").to_string();
                let (kind, full) = self.resolve(&id, Some(function));
                if ["star", "unbound", "class body", "declared"].contains(&kind) {
                    self.reading.unsupported.push(format!("{kind} name {id}"));
                } else if kind == "local" || kind == "module value" {
                    self.reading.value_calls.push(id);
                } else if kind == "nested" {
                    self.reading.references.add(("call_name".to_string(), id));
                } else if full.split('.').any(|part| DYNAMIC.contains(&part)) {
                    self.reading.dynamic.push(full);
                } else if kind == "builtin" {
                    if handed {
                        self.reading.handed_calls.add(("name".to_string(), full.clone()));
                    }
                    self.reading.arg_calls.add(("name".to_string(), Self::given_class(&full, keywords)));
                } else {
                    self.reading.references.add(("call_name".to_string(), full.clone()));
                    if handed {
                        self.reading.handed_calls.add(("name".to_string(), full.clone()));
                    }
                    self.reading.arg_calls.add(("name".to_string(), Self::given_class(&full, keywords)));
                }
            }
            "Attribute" => self.callee_attribute(function, keywords),
            other => self.reading.value_calls.push(other.to_string()),
        }
    }

    fn callee_attribute(&mut self, function: NodeId, keywords: &[Option<String>]) {
        let tree = self.tree;
        self.attribute(function);
        let attribute = tree.text(function, "attr").unwrap_or("").to_string();
        let receiver = self.receiver(tree.child(function, "value").unwrap_or(function));
        let full = if receiver != "own" && receiver != "value" { format!("{receiver}.{attribute}") } else { String::new() };
        if DYNAMIC.contains(&attribute.as_str()) || (!full.is_empty() && full.split('.').any(|part| DYNAMIC.contains(&part))) {
            self.reading.dynamic.push(if full.is_empty() { format!(".{attribute}") } else { full.clone() });
        }
        if dunder(&attribute) && !PLAIN_DUNDERS.contains(&attribute.as_str()) {
            return; // recorded as a computed access by `attribute`
        }
        self.reading.references.add(("call_attr".to_string(), attribute.clone()));
        if !full.is_empty() && !full.starts_with("builtins.") {
            self.reading.references.add(("name".to_string(), full.clone()));
        }
        self.reading.attribute_calls.add((receiver.clone(), attribute.clone()));
        self.reading.handed_calls.add((receiver.clone(), attribute.clone())); // the receiver is handed to the method
        let marked = Self::given_class(&format!("{receiver}.{attribute}"), keywords);
        self.reading.arg_calls.add((receiver.clone(), marked.rsplit('.').next().unwrap_or("").to_string()));
        if receiver == "own" && !self.class.is_empty() {
            self.reading.own_calls.add((self.class.clone(), attribute));
        }
    }
}
