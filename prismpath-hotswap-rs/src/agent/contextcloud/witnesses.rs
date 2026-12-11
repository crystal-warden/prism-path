// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What an edit adds that breaks a contract statement the zone document holds: the witnesses of `test_roots` and
//! `no_rebinding` read from the syntax tree of the new text (`prismpath/information/contracts.py`, below `TestRoots`).
//! The statements are Context Cloud's own rules, read here on the text of the edit.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::editreach::{
    dotted,
    python_names::{
        CONTRACT_DYNAMIC_NAMES, DATA_SAFE_MODULES, DATA_UNSAFE_NAMES, LOOKUP_NAMES, REFLECTIVE_ATTRIBUTES, REFLECTIVE_MODULES, REFLECTIVE_TEXTS, TEST_RUNNERS, TEST_RUNNERS_NOT,
    },
    DEFS, FUNCTIONS,
};
use super::pyast::{Constant, NodeId, Tree};

/// The test files of a `test_roots` statement, and what is known of them from the index (`TestRoots`).
pub struct TestRoots {
    pub globs: Vec<String>,
    pub modules: BTreeSet<String>,
    pub production_modules: BTreeSet<String>,
    tops: BTreeSet<String>,
    lasts: BTreeSet<String>,
    symbols: BTreeSet<String>,
}

fn first_part(module: &str) -> &str {
    module.split('.').next().unwrap_or("")
}

fn under(name: &str, module: &str) -> bool {
    name == module || (name.starts_with(module) && name[module.len()..].starts_with('.'))
}

impl TestRoots {
    pub fn new(globs: &[String], module_of: &HashMap<String, String>, symbol_file: &HashMap<String, String>) -> TestRoots {
        let tests: BTreeSet<&String> = module_of.keys().filter(|file| matches_any(file, globs)).collect();
        let modules: BTreeSet<String> = tests.iter().filter_map(|file| module_of.get(*file)).filter(|module| !module.is_empty()).cloned().collect();
        let production_modules: BTreeSet<String> = module_of.iter().filter(|(file, module)| !tests.contains(file) && !module.is_empty()).map(|(_, module)| module.clone()).collect();
        let production_tops: BTreeSet<&str> = production_modules.iter().map(|module| first_part(module)).collect();
        let tops: BTreeSet<String> = modules.iter().map(|module| first_part(module)).filter(|top| !production_tops.contains(top)).map(str::to_string).collect();
        let lasts: BTreeSet<String> = modules.iter().map(|module| module.rsplit('.').next().unwrap_or("").to_string()).collect();
        let symbols: BTreeSet<String> = symbol_file.iter().filter(|(_, file)| tests.contains(file)).map(|(symbol, _)| symbol.clone()).collect();
        TestRoots { globs: globs.to_vec(), modules, production_modules, tops, lasts, symbols }
    }

    fn names_test(&self, word: &str) -> bool {
        self.symbols.contains(word) || self.tops.contains(first_part(word)) || self.modules.iter().any(|module| under(word, module))
    }

    /// `covers`: a protected name is a test module or symbol, or lies in one.
    pub fn covers(&self, name: &str) -> bool {
        self.symbols.contains(name) || self.modules.iter().any(|module| under(name, module))
    }
}

/// One character of a glob read as the regular expression of `glob_regex` reads it.
fn glob_matches(glob: &[char], text: &[char]) -> bool {
    match glob {
        [] => text.is_empty(),
        ['*', '*', '/', rest @ ..] => {
            // `(?:.*/)?`: any directories, none included, a `.` never matching a newline
            if glob_matches(rest, text) {
                return true;
            }
            (0..text.len()).take_while(|at| text[*at] != '\n').any(|at| text[at] == '/' && glob_matches(rest, &text[at + 1..]))
        }
        ['*', '*', rest @ ..] => (0..=text.len()).take_while(|at| *at == 0 || text[*at - 1] != '\n').any(|at| glob_matches(rest, &text[at..])),
        ['*', rest @ ..] => (0..=text.len()).take_while(|at| *at == 0 || text[*at - 1] != '/').any(|at| glob_matches(rest, &text[at..])),
        ['?', rest @ ..] => text.first().is_some_and(|first| *first != '/') && glob_matches(rest, &text[1..]),
        [one, rest @ ..] => text.first() == Some(one) && glob_matches(rest, &text[1..]),
    }
}

/// `matches`: whether a path matches any glob (`**/` any directories, `**` anything, `*` and `?` within one part).
pub fn matches_any(path: &str, globs: &[String]) -> bool {
    let text: Vec<char> = path.chars().collect();
    globs.iter().any(|glob| glob_matches(&glob.chars().collect::<Vec<_>>(), &text))
}

fn word_character(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// `_WORD.fullmatch`: `[A-Za-z_][\w.]*`.
fn is_word(text: &str) -> bool {
    let mut characters = text.chars();
    characters.next().is_some_and(|first| first.is_ascii_alphabetic() || first == '_') && characters.all(|character| word_character(character) || character == '.')
}

/// `_named`: the dotted names a text may name as a module path or a file.
fn named_in(text: &str) -> Vec<String> {
    let text = text.trim_matches(|character: char| character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character));
    if text.is_empty() || text.chars().any(char::is_whitespace) {
        return Vec::new();
    }
    let mut found = Vec::new();
    for part in text.split([':', ',', ';']) {
        let word = part.replace(['/', '\\'], ".");
        let word = word.trim_matches('.');
        let word = word.strip_suffix(".py").unwrap_or(word);
        if !word.is_empty() && is_word(word) {
            found.push(word.to_string());
        }
    }
    found
}

/// `_strings`: each string or bytes constant of the tree that is not a docstring, in `ast.walk` order.
fn strings_of(tree: &Tree) -> Vec<String> {
    let mut docs: HashSet<NodeId> = HashSet::new();
    for node in tree.walk(tree.root) {
        if matches!(tree.kind(node), "Module" | "ClassDef" | "FunctionDef" | "AsyncFunctionDef") {
            if let Some(first) = tree.list(node, "body").first().filter(|first| tree.kind(**first) == "Expr") {
                if let Some(value) = tree.child(*first, "value").filter(|value| tree.kind(*value) == "Constant") {
                    docs.insert(value);
                }
            }
        }
    }
    let mut out = Vec::new();
    for node in tree.walk(tree.root) {
        if tree.kind(node) == "Constant" && !docs.contains(&node) {
            match tree.constant(node) {
                Some(Constant::Text(text)) => out.push(text.clone()),
                Some(Constant::Bytes(bytes)) => out.push(bytes.iter().map(|byte| char::from(*byte)).collect()),
                _ => {}
            }
        }
    }
    out
}

/// A slice `base[:end]` as Python takes it when `end` may be negative.
fn prefix(base: &[String], end: i64) -> Vec<String> {
    let length = base.len() as i64;
    let end = if end < 0 { (end + length).max(0) } else { end.min(length) };
    base[..end as usize].to_vec()
}

/// `_absolute` of `contracts.py`: the module an import of the tree names, from the module and whether it is a package.
fn absolute(tree: &Tree, node: NodeId, module: &str, package: bool) -> String {
    let level = tree.number(node, "level").unwrap_or(0);
    let spelled = tree.text(node, "module").unwrap_or("");
    if level == 0 {
        return spelled.to_string();
    }
    let parts: Vec<String> = if module.is_empty() { Vec::new() } else { module.split('.').map(str::to_string).collect() };
    let base = if package { parts } else { parts[..parts.len().saturating_sub(1)].to_vec() };
    let base = if level > 1 { prefix(&base, base.len() as i64 - (level - 1)) } else { base };
    let mut joined = base;
    if !spelled.is_empty() {
        joined.push(spelled.to_string());
    }
    joined.join(".")
}

fn under_any(name: &str, modules: &[&str]) -> bool {
    modules.iter().any(|module| under(name, module))
}

/// `_computed_lookup`: a call of `getattr`, `attrgetter` or `methodcaller` whose name is not a text.
fn computed_lookup(tree: &Tree, call: NodeId) -> bool {
    let function = tree.child(call, "func").unwrap_or(call);
    let name = match tree.kind(function) {
        "Name" => tree.text(function, "id"),
        "Attribute" => tree.text(function, "attr"),
        _ => None,
    };
    let arguments = tree.list(call, "args");
    let names: &[NodeId] = match name {
        Some("getattr") => arguments.get(1..2).unwrap_or(&[]),
        Some("methodcaller") => &arguments[..arguments.len().min(1)],
        Some("attrgetter") => &arguments,
        _ => return false,
    };
    let is_text = |node: NodeId| tree.kind(node) == "Constant" && matches!(tree.constant(node), Some(Constant::Text(_)));
    names.is_empty() || names.iter().any(|node| !is_text(*node)) || arguments.iter().any(|argument| tree.kind(*argument) == "Starred")
}

/// `_dynamic`: reflection or code run from a string in the text, as Context Cloud's `dynamic_code` reads it.
fn dynamic_witnesses(tree: &Tree) -> Vec<String> {
    let mut out = Vec::new();
    let called: HashSet<NodeId> = tree.walk(tree.root).into_iter().filter(|node| tree.kind(*node) == "Call").filter_map(|node| tree.child(node, "func")).collect();
    for node in tree.walk(tree.root) {
        match tree.kind(node) {
            "Name" if CONTRACT_DYNAMIC_NAMES.contains(&tree.text(node, "id").unwrap_or("")) => out.push(format!("reflection {}", tree.text(node, "id").unwrap_or(""))),
            "Attribute"
                if REFLECTIVE_ATTRIBUTES.contains(&tree.text(node, "attr").unwrap_or(""))
                    || tree.text(node, "attr") == Some("modules")
                    || (CONTRACT_DYNAMIC_NAMES.contains(&tree.text(node, "attr").unwrap_or(""))
                        && tree.child(node, "value").is_some_and(|value| tree.kind(value) == "Name" && tree.text(value, "id") == Some("builtins"))) =>
            {
                out.push(format!("reflection {}", tree.text(node, "attr").unwrap_or("")));
            }
            "Name" | "Attribute" if tree.loads(node) && !called.contains(&node) && LOOKUP_NAMES.contains(&tree.text(node, if tree.kind(node) == "Name" { "id" } else { "attr" }).unwrap_or("")) => {
                out.push("a lookup function handed on".to_string());
            }
            "Constant" if matches!(tree.constant(node), Some(Constant::Text(text)) if REFLECTIVE_TEXTS.contains(&text.as_str())) => {
                if let Some(Constant::Text(text)) = tree.constant(node) {
                    out.push(format!("a text names {text}"));
                }
            }
            "Call" if computed_lookup(tree, node) => out.push("a computed lookup".to_string()),
            "Import" | "ImportFrom" => {
                let names: Vec<String> = if tree.kind(node) == "Import" { tree.list(node, "names").into_iter().map(|alias| tree.text(alias, "name").unwrap_or("").to_string()).collect() } else { vec![tree.text(node, "module").unwrap_or("").to_string()] };
                let reflective: Vec<&str> = REFLECTIVE_MODULES.iter().copied().chain(std::iter::once("builtins")).collect();
                if names.iter().any(|name| under_any(name, &reflective)) {
                    out.push("imports a reflective module".to_string());
                } else if tree.kind(node) == "ImportFrom"
                    && tree.list(node, "names").into_iter().any(|alias| {
                        let name = tree.text(alias, "name").unwrap_or("");
                        let renamed = tree.text(alias, "asname").is_some_and(|asname| !asname.is_empty() && asname != name);
                        (LOOKUP_NAMES.contains(&name) || CONTRACT_DYNAMIC_NAMES.contains(&name)) && renamed
                    })
                {
                    out.push("a lookup function under another name".to_string());
                }
            }
            _ => {}
        }
    }
    out
}

/// `_data_witnesses`: each name of the tree by which production code may read a file under the test roots as data.
fn data_witnesses(tree: &Tree, is_project: &dyn Fn(&str) -> bool) -> Vec<String> {
    let unsafe_name = |dotted: &str| DATA_UNSAFE_NAMES.iter().any(|name| under(dotted, name));
    let safe = |dotted: &str| DATA_SAFE_MODULES.iter().any(|module| under(dotted, module)) && !unsafe_name(dotted);
    let mut out = Vec::new();
    for node in tree.walk(tree.root) {
        match tree.kind(node) {
            "Import" => {
                for alias in tree.list(node, "names") {
                    let name = tree.text(alias, "name").unwrap_or("");
                    if !is_project(name) && !safe(name) {
                        out.push(format!("may read a file: imports {name}"));
                    }
                }
            }
            "ImportFrom" if tree.number(node, "level").unwrap_or(0) == 0 && !is_project(tree.text(node, "module").unwrap_or("")) => {
                let module = tree.text(node, "module");
                for alias in tree.list(node, "names") {
                    let name = tree.text(alias, "name").unwrap_or("");
                    let full = if name == "*" { module.unwrap_or("").to_string() } else { format!("{}.{name}", module.unwrap_or("None")) };
                    if !safe(module.unwrap_or("")) || unsafe_name(&full) || full == "builtins.open" {
                        out.push(format!("may read a file: imports {full}"));
                    }
                }
            }
            "Name" if tree.text(node, "id") == Some("open") => out.push("may read a file: open".to_string()),
            "Attribute" => {
                if let Some(value) = tree.child(node, "value").filter(|value| tree.kind(*value) == "Name") {
                    let spelled = format!("{}.{}", tree.text(value, "id").unwrap_or(""), tree.text(node, "attr").unwrap_or(""));
                    if unsafe_name(&spelled) {
                        out.push(format!("may read a file: {spelled}"));
                    }
                }
            }
            _ => {}
        }
    }
    out.extend(dynamic_witnesses(tree).into_iter().map(|witness| format!("may read a file: {witness}")));
    out
}

/// `test_roots_witnesses`: what in a file outside the test roots breaks `test_roots`, as Context Cloud reads it.
pub fn test_roots_witnesses(tree: &Tree, file: &str, module: &str, roots: &TestRoots) -> Vec<String> {
    let mut out = Vec::new();
    let is_package = file.ends_with("__init__.py");
    let package = if is_package { module.to_string() } else { module.rsplit_once('.').map(|(head, _)| head.to_string()).unwrap_or_default() };
    for node in tree.walk(tree.root) {
        let imported: Vec<String> = match tree.kind(node) {
            "Import" => tree.list(node, "names").into_iter().map(|alias| tree.text(alias, "name").unwrap_or("").to_string()).collect(),
            "ImportFrom" => {
                let base = absolute(tree, node, module, is_package);
                let mut found = vec![base.clone()];
                for alias in tree.list(node, "names") {
                    let name = tree.text(alias, "name").unwrap_or("");
                    if name != "*" {
                        found.push(if base.is_empty() { name.to_string() } else { format!("{base}.{name}") });
                    }
                }
                found
            }
            _ => Vec::new(),
        };
        for dotted in imported {
            let runner = TEST_RUNNERS.iter().any(|runner| under(&dotted, runner)) && !TEST_RUNNERS_NOT.iter().any(|runner| under(&dotted, runner));
            let bare = !dotted.contains('.') && roots.lasts.contains(&dotted) && !roots.production_modules.contains(&dotted);
            if roots.names_test(&dotted) || runner || bare {
                out.push(format!("imports {dotted}"));
            }
        }
    }
    for value in strings_of(tree) {
        let word = named_in(&value).into_iter().find(|word| roots.names_test(word) || (is_package && !word.contains('.') && roots.modules.contains(&format!("{package}.{word}"))));
        if let Some(word) = word {
            out.push(format!("a text names {word}"));
        }
    }
    let tops: BTreeSet<&str> = roots.production_modules.iter().map(|module| first_part(module)).collect();
    out.extend(data_witnesses(tree, &|name| roots.production_modules.contains(name) || tops.contains(first_part(name))));
    out
}

/// `_targets`: the stores of a statement or clause, as `_targets` yields them (last first).
fn targets(tree: &Tree, node: NodeId) -> Vec<NodeId> {
    let mut roots: Vec<NodeId> = match tree.kind(node) {
        "Assign" | "Delete" => tree.list(node, "targets"),
        "AugAssign" | "AnnAssign" | "For" | "AsyncFor" | "comprehension" => tree.child(node, "target").into_iter().collect(),
        "With" | "AsyncWith" => tree.list(node, "items").into_iter().filter_map(|item| tree.child(item, "optional_vars")).collect(),
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    while let Some(target) = roots.pop() {
        match tree.kind(target) {
            "Tuple" | "List" => roots.extend(tree.list(target, "elts")),
            "Starred" => roots.extend(tree.child(target, "value")),
            _ => out.push(target),
        }
    }
    out
}

/// What a body binds, {name: [how]}, in the order the names first appear (`_body_bindings`).
fn body_bindings(tree: &Tree, body: &[NodeId]) -> Vec<(String, Vec<&'static str>)> {
    let mut order: Vec<String> = Vec::new();
    let mut found: HashMap<String, Vec<&'static str>> = HashMap::new();
    let mut note = |name: String, how: &'static str, order: &mut Vec<String>| {
        if !found.contains_key(&name) {
            order.push(name.clone());
        }
        found.entry(name).or_default().push(how);
    };
    let mut queue: std::collections::VecDeque<NodeId> = body.iter().copied().collect();
    while let Some(node) = queue.pop_front() {
        let kind = tree.kind(node);
        if DEFS.contains(&kind) {
            note(tree.text(node, "name").unwrap_or("").to_string(), "def", &mut order);
            continue;
        }
        if kind == "Import" || kind == "ImportFrom" {
            for alias in tree.list(node, "names") {
                let name = tree.text(alias, "name").unwrap_or("");
                if name != "*" {
                    let bound = tree.text(alias, "asname").map(str::to_string).unwrap_or_else(|| name.split('.').next().unwrap_or("").to_string());
                    note(bound, "import", &mut order);
                }
            }
            continue;
        }
        for target in targets(tree, node) {
            if tree.kind(target) == "Name" {
                note(tree.text(target, "id").unwrap_or("").to_string(), "assign", &mut order);
            }
        }
        if kind == "ExceptHandler" {
            if let Some(name) = tree.text(node, "name") {
                note(name.to_string(), "assign", &mut order);
            }
        }
        for child in tree.children(node) {
            if tree.is_statement(child) || matches!(tree.kind(child), "ExceptHandler" | "match_case") {
                queue.push_back(child);
            }
        }
    }
    order.into_iter().map(|name| { let how = found.remove(&name).unwrap_or_default(); (name, how) }).collect()
}

/// `_first_params`: the `self` of each method and the `cls` of each class method, as the loads of the first parameter.
fn first_params(tree: &Tree) -> (HashSet<NodeId>, HashSet<NodeId>) {
    let (mut selfs, mut classes) = (HashSet::new(), HashSet::new());
    for class in tree.walk(tree.root) {
        if tree.kind(class) != "ClassDef" {
            continue;
        }
        for function in tree.list(class, "body") {
            if !FUNCTIONS.contains(&tree.kind(function)) {
                continue;
            }
            let arguments = tree.child(function, "args").unwrap_or(0);
            let Some(first) = tree.list(arguments, "args").first().map(|first| tree.text(*first, "arg").unwrap_or("").to_string()) else { continue };
            let decorators: BTreeSet<String> = tree
                .list(function, "decorator_list")
                .into_iter()
                .map(|decorator| match tree.kind(decorator) {
                    "Name" => tree.text(decorator, "id").unwrap_or("").to_string(),
                    "Attribute" => tree.text(decorator, "attr").unwrap_or("").to_string(),
                    _ => String::new(),
                })
                .collect();
            if decorators.contains("staticmethod") {
                continue;
            }
            let is_class = decorators.contains("classmethod") || ["__new__", "__init_subclass__", "__class_getitem__"].contains(&tree.text(function, "name").unwrap_or(""));
            let inside = tree.walk(function);
            let named = |node: &NodeId| tree.kind(*node) == "Name" && tree.text(*node, "id") == Some(first.as_str());
            let rebound = inside.iter().any(|node| named(node) && tree.stores_or_deletes(*node));
            for node in inside.iter().filter(|node| named(node) && tree.loads(**node)) {
                if is_class || rebound { classes.insert(*node) } else { selfs.insert(*node) };
            }
        }
    }
    (selfs, classes)
}

/// `_DUNDER.fullmatch`: `__\w+__`.
fn is_dunder_word(name: &str) -> bool {
    name.chars().count() >= 5 && name.starts_with("__") && name.ends_with("__") && name.chars().all(word_character)
}

/// `no_rebinding_witnesses`: what in a file outside the test roots breaks `no_rebinding`, less the rule about a store of a
/// name the index does not record.
pub fn no_rebinding_witnesses(tree: &Tree) -> Vec<String> {
    let mut out = dynamic_witnesses(tree);
    let (selfs, class_parameters) = first_params(tree);
    let mut bound: BTreeSet<String> = BTreeSet::new();
    for node in tree.walk(tree.root) {
        match tree.kind(node) {
            "Import" | "ImportFrom" => {
                for alias in tree.list(node, "names") {
                    let name = tree.text(alias, "name").unwrap_or("");
                    if name != "*" {
                        bound.insert(tree.text(alias, "asname").map(str::to_string).unwrap_or_else(|| name.split('.').next().unwrap_or("").to_string()));
                    }
                }
            }
            kind if DEFS.contains(&kind) => {
                bound.insert(tree.text(node, "name").unwrap_or("").to_string());
            }
            _ => {}
        }
    }
    let mut bodies: Vec<(Vec<NodeId>, &str)> = vec![(tree.list(tree.root, "body"), "module")];
    bodies.extend(tree.walk(tree.root).into_iter().filter(|node| tree.kind(*node) == "ClassDef").map(|class| (tree.list(class, "body"), "class")));
    for (body, place) in bodies {
        for (name, how) in body_bindings(tree, &body) {
            if how.len() > 1 && (how.contains(&"def") || how.contains(&"import")) {
                out.push(format!("{name} is bound more than once in a {place} body"));
            }
            if place == "class" && how.contains(&"import") {
                out.push("an import in a class body".to_string());
            }
        }
    }
    for node in tree.walk(tree.root) {
        match tree.kind(node) {
            "Global" => out.push("a global statement".to_string()),
            "NamedExpr" => out.push("an assignment expression".to_string()),
            "Name" if matches!(tree.text(node, "id"), Some("setattr" | "delattr")) => out.push(tree.text(node, "id").unwrap_or("").to_string()),
            "Attribute" if matches!(tree.text(node, "attr"), Some("__setattr__" | "__delattr__" | "setattr" | "delattr")) => out.push(tree.text(node, "attr").unwrap_or("").to_string()),
            _ => {}
        }
        for target in targets(tree, node) {
            if tree.kind(target) != "Attribute" {
                continue;
            }
            let attribute = tree.text(target, "attr").unwrap_or("");
            let receiver = tree.child(target, "value").unwrap_or(target);
            let mut root = receiver;
            while tree.kind(root) == "Attribute" {
                root = tree.child(root, "value").unwrap_or(root);
            }
            if is_dunder_word(attribute) {
                out.push(format!("a store into the special attribute {attribute}"));
            } else if tree.kind(receiver) == "Name" && selfs.contains(&receiver) {
                continue;
            } else if tree.kind(root) == "Name" && (bound.contains(tree.text(root, "id").unwrap_or("")) || class_parameters.contains(&root)) && !(receiver != root && selfs.contains(&root)) {
                out.push(format!("a store into {}.{attribute}, a module or class", dotted(tree, receiver)));
            } else if tree.kind(receiver) == "Call" || (tree.kind(receiver) == "Attribute" && tree.text(receiver, "attr") == Some("__class__")) {
                out.push(format!("a store into an attribute {attribute} of a computed object"));
            }
        }
    }
    out
}

/// `added`: the witnesses of `new` that `old` does not hold as often (an edit adds them).
pub fn added(old: &[String], new: &[String]) -> Vec<String> {
    let mut left: Vec<&String> = old.iter().collect();
    let mut out = Vec::new();
    for item in new {
        match left.iter().position(|held| *held == item) {
            Some(at) => {
                left.remove(at);
            }
            None => out.push(item.clone()),
        }
    }
    out
}

/// The witnesses by statement that an edit adds, for the statements that hold and are bound.
pub type Broken = BTreeMap<String, String>;

/// What `gen_edit_reader_fixtures.py` records of an edit's witnesses (`witness_facts`): the witnesses the new text adds to the
/// two statements a contract may hold, and every witness of `no_rebinding` in it, or the error of a text that does not parse.
pub fn report(old: &str, new: &str, module: &str, package: bool, roots: &TestRoots) -> serde_json::Value {
    use serde_json::json;
    let (Ok(old_tree), Ok(new_tree)) = (super::pyast::parse(old), super::pyast::parse(new)) else { return json!({"error": "unparsable"}) };
    let file = format!("{}{}", module.replace('.', "/"), if package { "/__init__.py" } else { ".py" });
    super::pyast::on_large_stack(|| report_of(&old_tree, &new_tree, module, &file, roots)).unwrap_or_else(|_| json!({"error": "unparsable"}))
}

fn report_of(old_tree: &Tree, new_tree: &Tree, module: &str, file: &str, roots: &TestRoots) -> serde_json::Value {
    use serde_json::json;
    let (old_tree, new_tree) = (old_tree, new_tree);
    let file = file.to_string();
    json!({
        "no_rebinding_added": added(&no_rebinding_witnesses(old_tree), &no_rebinding_witnesses(new_tree)),
        "no_rebinding_new": no_rebinding_witnesses(new_tree),
        "test_roots_added": added(&test_roots_witnesses(old_tree, &file, module, roots), &test_roots_witnesses(new_tree, &file, module, roots)),
    })
}
