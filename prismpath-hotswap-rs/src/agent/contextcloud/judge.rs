// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the questions about an edit are and what the answers mean: `ContextCloudZones._judge` and the checks it makes
//! (`_named`, `_methods`, `_project_name`, `_class_chain`, `_not_single`, `_unlisted`, `_startup_file`, `_whole_index`
//! and `_stale`) in `prismpath/information/contextcloud.py`. The docstring of `_judge` is the specification.
//!
//! Each changed function is asked both ways, each name the added code may spell is asked both ways, and each construct
//! that may run code without a call asks every implicitly run function. Any question that cannot be put or answered, and
//! any construct with no rule, reads `unknown` with its reason. A `none` here is Context Cloud's general reading, which the
//! caller keeps as evidence and never lets allow an edit.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use prismpath_rs::reading::posix;
use serde_json::{json, Value};

use super::answer::{Answer, Direction};
use super::cache::sha256_bytes;
use super::editreach::{self, python_names::BUILTIN_METHODS, EditReading, Module};
use super::facts::{node_of, Facts};
use super::index::covered;
use super::{ContextCloudInformationPoint, MAX_ENGINES, MIN_WIDENING_RULES};

const ATTRIBUTE_HOOKS: [&str; 7] = ["__getattr__", "__getattribute__", "__setattr__", "__delattr__", "__get__", "__set__", "__delete__"];
const METACLASS_HOOKS: [&str; 7] = ["__call__", "__instancecheck__", "__subclasscheck__", "__prepare__", "__new__", "__class_getitem__", "__mro_entries__"];
/// The reasons an answer's own `info["reason"]` may give for an `unknown` (otherwise `cc_unknown`).
const ANSWER_REASONS: [&str; 12] = [
    "timeout", "cc_failed", "unknown_calls_in_reach", "unnamed_call", "engine_disagreement", "special_method", "outside_call", "dynamic_code", "function_value", "module_import", "name_lookup", "unsupported_construct",
];

fn cap_rank(cap: &str) -> i64 {
    match cap {
        "certain" => 2,
        "likely" => 1,
        _ => 0,
    }
}

fn order_rank(certainty: &str) -> i64 {
    match certainty {
        "none" => 0,
        "unknown" => 1,
        "likely" => 2,
        _ => 3,
    }
}

/// What `_judge` gives back: the answer, whether it is complete, the agreement and disagreement counts, and the engines
/// that disagreed.
pub struct Judged {
    pub certainty: String,
    pub complete: bool,
    pub agreement: i64,
    pub disagreement: i64,
    pub disagreements: Vec<Value>,
}

impl Judged {
    pub(super) fn new(certainty: &str, complete: bool, agreement: i64, disagreement: i64, disagreements: Vec<Value>) -> Judged {
        Judged { certainty: certainty.to_string(), complete, agreement, disagreement, disagreements }
    }
}

/// The words `[A-Za-z_][\w.]*` a text holds, as `re.findall` finds them.
fn dotted_words(text: &str) -> Vec<String> {
    let characters: Vec<char> = text.chars().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < characters.len() {
        if characters[at].is_ascii_alphabetic() || characters[at] == '_' {
            let mut end = at + 1;
            while end < characters.len() && (characters[end].is_alphanumeric() || characters[end] == '_' || characters[end] == '.') {
                end += 1;
            }
            found.push(characters[at..end].iter().collect());
            at = end;
        } else {
            at += 1;
        }
    }
    found
}

/// `_merge_disagreements`: combine disagreeing engine entries by engine name, with unique sorted edges.
fn merge_disagreements(items: &[Value]) -> Vec<Value> {
    let mut by_engine: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut seen: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    for item in items {
        let engine = item["engine"].as_str().unwrap_or("").to_string();
        let bucket = by_engine.entry(engine.clone()).or_default();
        let keys = seen.entry(engine).or_default();
        for edge in item["edges"].as_array().into_iter().flatten() {
            let key = ["caller", "call", "file", "line", "col", "target"].iter().map(|name| edge[*name].to_string()).collect::<Vec<_>>().join("\u{1}");
            if keys.insert(key) {
                bucket.push(edge.clone());
            }
        }
    }
    by_engine
        .into_iter()
        .map(|(engine, mut edges)| {
            edges.sort_by(|left, right| {
                let key = |edge: &Value| (edge["file"].as_str().unwrap_or("").to_string(), edge["line"].as_i64(), edge["col"].as_i64(), edge["caller"].as_str().unwrap_or("").to_string(), edge["call"].as_str().unwrap_or("").to_string(), edge["target"].as_str().unwrap_or("").to_string());
                key(left).cmp(&key(right))
            });
            json!({"engine": engine, "edges": edges})
        })
        .collect()
}

/// `_absorbed`: a `no` Context Cloud widened at every disagreement in its reach, by rules the adapter believes.
fn absorbed(answer: &Answer) -> bool {
    answer.certainty == "none" && answer.disagree > 0 && answer.info.get("absorbed").and_then(Value::as_i64).is_some_and(|rules| rules >= MIN_WIDENING_RULES)
}

/// `index_digest`: one digest over the indexed files, a `path<TAB>sha256` line each, in path order.
pub fn index_digest<'a>(pairs: impl Iterator<Item = (&'a String, &'a String)>) -> String {
    let mut sorted: Vec<(&String, &String)> = pairs.collect();
    sorted.sort();
    sha256_bytes(sorted.iter().map(|(file, sha)| format!("{file}\t{sha}\n")).collect::<String>().as_bytes())
}

/// A question to put, with the most its answer may be taken as.
type Asked = BTreeMap<(String, &'static str), (Direction, &'static str)>;

fn ask(asked: &mut Asked, name: &str, direction: Direction, cap: &'static str) {
    let key = (name.to_string(), direction.name());
    match asked.get(&key) {
        Some((_, held)) if cap_rank(cap) <= cap_rank(held) => {}
        _ => {
            asked.insert(key, (direction, cap));
        }
    }
}

impl ContextCloudInformationPoint {
    /// `_named`: every function, method or class of the index a name the edit spells can be.
    fn named(&self, name: &str, facts: &Facts) -> BTreeSet<String> {
        if facts.symbols.contains_key(name) {
            return [name.to_string()].into_iter().collect();
        }
        facts.by_last.get(name.rsplit('.').next().unwrap_or("")).map(|found| found.iter().cloned().collect()).unwrap_or_default()
    }

    /// `_methods`: the methods of each class and of every base class of it the index holds.
    fn methods(&self, classes: &[String], facts: &Facts) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut todo: Vec<String> = classes.to_vec();
        while let Some(class) = todo.pop() {
            if !seen.insert(class.clone()) {
                continue;
            }
            let depth = class.matches('.').count() + 1;
            out.extend(facts.symbols.iter().filter(|(member, kind)| member.starts_with(&format!("{class}.")) && kind.as_str() != "class" && member.matches('.').count() == depth).map(|(member, _)| member.clone()));
            for base in facts.bases.get(&class).into_iter().flatten() {
                if facts.symbols.contains_key(base) {
                    todo.push(base.clone());
                } else {
                    todo.extend(self.named(base, facts));
                }
            }
        }
        out
    }

    /// `_project_name`: a full name is project code.
    fn project_name(&self, name: &str, facts: &Facts) -> bool {
        let parts: Vec<&str> = name.split('.').collect();
        if (1..=parts.len()).rev().any(|count| facts.modules.contains(&parts[..count].join("."))) {
            return true;
        }
        for root in &facts.roots {
            let base = Path::new(&self.project).join(root);
            if base.join(parts[0]).is_dir() || base.join(format!("{}.py", parts[0])).exists() {
                return true;
            }
        }
        // a directory of the project may be on the path: the last part of any module of the index, or the stem of any file it holds
        if facts.modules.iter().any(|module| !module.is_empty() && module.rsplit('.').next() == Some(parts[0])) {
            return true;
        }
        facts.files.iter().any(|file| {
            let path = Path::new(file);
            path.file_stem().and_then(|stem| stem.to_str()) == Some(parts[0]) || path.parent().and_then(Path::file_name).and_then(|name| name.to_str()) == Some(parts[0])
        })
    }

    /// `_class_chain`: (the class and every base of it the index holds, whether one has a base outside the index that is
    /// not a builtin type or that the index cannot name, whether one has a builtin type as a base).
    fn class_chain(&self, class: &str, facts: &Facts) -> (BTreeSet<String>, bool, bool) {
        let (mut chain, mut outside, mut builtin) = (BTreeSet::new(), false, false);
        let mut todo = vec![class.to_string()];
        while let Some(current) = todo.pop() {
            if !chain.insert(current.clone()) {
                continue;
            }
            for base in facts.bases.get(&current).into_iter().flatten() {
                if facts.symbols.contains_key(base) {
                    todo.push(base.clone());
                } else if base.starts_with("builtins.") {
                    builtin = true;
                } else if !base.is_empty() && !base.contains('.') && facts.by_last.get(base).is_some_and(|named| !named.is_empty()) {
                    todo.extend(facts.by_last[base].iter().filter(|name| facts.symbols.get(*name).map(String::as_str) == Some("class")).cloned());
                } else {
                    outside = true;
                }
            }
        }
        (chain, outside, builtin)
    }

    /// `_not_single`: the empty text when the project name `full` names one def or class its module binds once and nothing
    /// else, else why not.
    fn not_single(&self, full: &str, facts: &Facts) -> String {
        let parts: Vec<&str> = full.split('.').collect();
        let Some(module) = (1..=parts.len()).rev().map(|count| parts[..count].join(".")).find(|candidate| facts.modules.contains(candidate)) else {
            return "no module of the index".to_string();
        };
        let rest: Vec<&str> = parts[module.split('.').count()..].to_vec();
        if rest.is_empty() {
            return String::new();
        }
        let kinds = facts.all_kinds.get(full).cloned().unwrap_or_default();
        if kinds.is_empty() || !kinds.iter().all(|kind| ["function", "method", "class"].contains(&kind.as_str())) {
            let named: Vec<&str> = kinds.iter().map(String::as_str).collect();
            return format!("the index holds it as {}", if named.is_empty() { "nothing".to_string() } else { named.join(", ") });
        }
        if facts.holders.contains(*rest.last().expect("a part")) {
            return "a value is stored under its name".to_string();
        }
        let file = facts.module_files.get(&module).cloned().unwrap_or_default();
        let Some(tree) = facts.sources.tree(&file) else { return format!("stale:{file}") };
        let package_parts: Vec<String> = module.split('.').map(str::to_string).collect();
        let package: Vec<String> = if file.ends_with("__init__.py") { package_parts.clone() } else { package_parts[..package_parts.len() - 1].to_vec() };
        let top = Module::new(&tree, &module, &package);
        if top.star {
            return "its module has a star import or rebinds itself".to_string();
        }
        let single_def = top.bindings.get(rest[0]).is_some_and(|kinds| kinds.len() == 1 && kinds[0].starts_with("def:"));
        if !single_def {
            return "its module binds it more than once or not by a def".to_string();
        }
        let mut node = node_of(&tree, &rest[..1]);
        for part in &rest[1..] {
            let Some(class) = node.filter(|node| tree.kind(*node) == "ClassDef") else { return "not a member of a class".to_string() };
            let body = tree.list(class, "body");
            let Ok(found) = editreach::level_bindings_of(&tree, body.clone(), &[]) else { return "its class binds it more than once or not by a def".to_string() };
            let key = (String::new(), part.to_string());
            if found.defs.get(&key) != 1 || found.others.contains(&key) {
                return "its class binds it more than once or not by a def".to_string();
            }
            node = super::facts::node_of_in(&tree, body, &[part]);
        }
        String::new()
    }

    /// `_unlisted`: the first Python file of the project's packages that the index does not hold, or that it holds and
    /// the disk does not (the empty text when none).
    fn unlisted(&self, facts: &Facts) -> String {
        let listed: &HashSet<String> = &facts.files;
        let tops: HashSet<&str> = facts.modules.iter().filter(|module| !module.is_empty()).map(|module| module.split('.').next().unwrap_or("")).collect();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for root in &facts.roots {
            let base = Path::new(&self.project).join(root);
            let prefix = if root.is_empty() { String::new() } else { format!("{root}/") };
            let Ok(entries) = std::fs::read_dir(&base) else { continue };
            let mut names: Vec<String> = entries.filter_map(|entry| entry.ok().map(|found| found.file_name().to_string_lossy().to_string())).collect();
            names.sort();
            for entry in names {
                let path = base.join(&entry);
                let is_link = std::fs::symlink_metadata(&path).is_ok_and(|status| status.file_type().is_symlink());
                if entry.starts_with('.') || is_link {
                    continue;
                }
                if entry.ends_with(".py") && path.is_file() {
                    seen.insert(format!("{prefix}{entry}"));
                } else if path.is_dir() && (tops.contains(entry.as_str()) || path.join("__init__.py").exists()) {
                    let project = self.project.clone();
                    posix::walk(path.to_string_lossy().as_bytes(), |listing| {
                        listing.dirs.retain(|name| !name.starts_with(b".") && name.as_slice() != b"__pycache__" && !posix::islink(&posix::join(&listing.here, name)));
                        listing.dirs.sort();
                        let here = String::from_utf8_lossy(&listing.here).to_string();
                        let relative = here.strip_prefix(&format!("{}/", project.trim_end_matches('/'))).unwrap_or(&here).to_string();
                        for name in &listing.files {
                            let name = String::from_utf8_lossy(name);
                            if name.ends_with(".py") && !name.starts_with('.') {
                                seen.insert(format!("{relative}/{name}"));
                            }
                        }
                        false
                    });
                }
            }
        }
        if let Some(extra) = seen.iter().find(|rel| !listed.contains(*rel)) {
            return extra.clone();
        }
        let mut sorted: Vec<&String> = listed.iter().collect();
        sorted.sort();
        for rel in sorted {
            let under = facts.roots.iter().any(|root| root.is_empty() || rel.starts_with(&format!("{root}/")));
            if under && !seen.contains(rel) && !Path::new(&self.project).join(rel).exists() {
                return rel.clone();
            }
        }
        String::new()
    }

    /// `_startup_file`: the first `.pth`, `sitecustomize.py` or `usercustomize.py` anywhere in the project, outside a
    /// virtual environment, a hidden directory or `__pycache__` (the empty text when none).
    fn startup_file(&self) -> String {
        let mut found = String::new();
        let project = self.project.clone();
        posix::walk(project.as_bytes(), |listing| {
            listing.dirs.retain(|name| !name.starts_with(b".") && name.as_slice() != b"__pycache__" && !Path::new(&String::from_utf8_lossy(&posix::join(&posix::join(&listing.here, name), b"pyvenv.cfg")).to_string()).exists());
            listing.dirs.sort();
            listing.files.sort();
            for name in &listing.files {
                let text = String::from_utf8_lossy(name).to_string();
                if text.ends_with(".pth") || text == "sitecustomize.py" || text == "usercustomize.py" {
                    let here = String::from_utf8_lossy(&listing.here).to_string();
                    let relative = here.strip_prefix(&format!("{}/", project.trim_end_matches('/'))).map(str::to_string).unwrap_or_default();
                    found = if relative.is_empty() { text } else { format!("{relative}/{text}") };
                    return true;
                }
            }
            false
        });
        found
    }

    /// `_stale`: the first file one of `answers` rests on that is not, on the disk, the version the index holds.
    fn stale<'a>(&self, answers: impl Iterator<Item = Vec<(String, String)>> + 'a) -> String {
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        for files in answers {
            for (rel, sha) in files {
                if !seen.contains_key(&rel) {
                    let real = String::from_utf8_lossy(&posix::realpath(Path::new(&self.project).join(&rel).to_string_lossy().as_bytes())).to_string();
                    let digest = if real.starts_with(&format!("{}/", self.project.trim_end_matches('/'))) { std::fs::read(&real).map(|data| sha256_bytes(&data)).unwrap_or_default() } else { String::new() };
                    seen.insert(rel.clone(), digest);
                }
                if seen[&rel] != sha {
                    return rel;
                }
            }
        }
        String::new()
    }

    /// `_whole_index`: the empty text when every `no` among `answers` rests on the index the adapter holds and every indexed
    /// file is, on the disk, the version the index holds.
    fn whole_index(&self, answers: &[&Answer], facts: &Facts) -> String {
        let whole = index_digest(facts.shas.iter());
        if answers.iter().any(|answer| answer.info.get("digest").and_then(Value::as_str) != Some(whole.as_str())) {
            return "index_digest".to_string();
        }
        self.stale(std::iter::once(facts.shas.iter().map(|(file, sha)| (file.clone(), sha.clone())).collect()))
    }

    fn answer_files(answer: &Answer) -> Vec<(String, String)> {
        answer.info.get("files").and_then(Value::as_array).map(|items| items.iter().filter_map(|pair| Some((pair.get(0)?.as_str()?.to_string(), pair.get(1)?.as_str()?.to_string()))).collect()).unwrap_or_default()
    }

    // ------------------------------------------------------------------------------------------ the questions

    /// The reasons that need no answer from Context Cloud: what the edit reads that has no rule, what it may not do, and what
    /// the index does not hold.
    fn reasons_without_answers(&mut self, reading: &EditReading, facts: &Facts) {
        if reading.outside {
            self.because("outside_function", None, None);
        }
        for name in &reading.implicit {
            self.because("implicit_function", Some(name), None);
        }
        for what in &reading.value_calls {
            self.because("value_call", Some(what), None);
        }
        for what in &reading.dynamic {
            self.because("computed_call", Some(what), None);
        }
        for what in &reading.computed_stores {
            self.because("computed_store", Some(what), None);
        }
        for what in &reading.module_stores {
            self.because("module_store", Some(what), None);
        }
        for name in reading.changed.difference(&reading.added) {
            if !facts.symbols.contains_key(name) {
                self.because("changed_not_in_index", Some(name), None);
            }
        }
    }

    /// The questions put for what the added code names: every function, method or class a reference may name, asked both
    /// ways, and the reasons that reading gives. Returns the names, the classes among them and the strongest answer by name.
    fn ask_named(&mut self, reading: &EditReading, facts: &Facts, asked: &mut Asked, fact: &mut &'static str) -> (BTreeSet<String>, Vec<String>) {
        let mut named: BTreeSet<String> = BTreeSet::new();
        for (_kind, name) in reading.references.keys() {
            named.extend(self.named(name, facts));
            if name.contains('.') && !facts.symbols.contains_key(name) && !facts.modules.contains(name) && !facts.variables.contains(name) && self.project_name(name, facts) {
                self.because("not_indexed", Some(name), None); // project code the index does not hold
            }
        }
        for name in reading.stores.keys() {
            named.extend(self.named(name, facts));
        }
        let classes: Vec<String> = named.iter().filter(|name| facts.symbols.get(*name).map(String::as_str) == Some("class")).cloned().collect();
        named.extend(self.methods(&classes, facts));
        for name in named.iter().filter(|name| facts.decorated.contains(*name)) {
            self.because("decorated_reference", Some(name), None);
        }
        if named.iter().any(|name| covered(name, &self.protected)) && order_rank(fact) < order_rank("likely") {
            *fact = "likely"; // by name: the reference may be another of its name
        }
        for name in named.iter().filter(|name| !covered(name, &self.protected) && facts.symbols.get(*name).map(String::as_str) != Some("class")) {
            ask(asked, name, Direction::Forward, "likely");
            ask(asked, name, Direction::Reverse, "likely");
        }
        (named, classes)
    }

    /// What the edit's imports, texts and calls say that no answer settles.
    fn reasons_for_names(&mut self, reading: &EditReading, facts: &Facts) {
        let imports: BTreeSet<&String> = reading.imports.iter().collect();
        for name in imports {
            if self.project_name(name, facts) {
                self.because("module_import", Some(name), None); // a function level import of project code may run its module's top level code
            }
        }
        // a text that spells a dotted name of the index may be looked up by outside code
        for text in &reading.texts {
            for word in dotted_words(text) {
                if word.contains('.') && (facts.modules.contains(&word) || facts.symbols.contains_key(&word) || facts.variables.contains(&word)) {
                    self.because("computed_call", Some(&word), None);
                    break;
                }
            }
        }
        // a name an import or def binds stands for the one function, method or class the index holds under it only when
        // its module binds it once, by a def or class, and no store elsewhere may rebind it; else it is a value
        let mut calls_of: BTreeSet<String> = reading.references.keys().filter(|(kind, name)| kind == "call_name" && name.contains('.')).map(|(_, name)| name.clone()).collect();
        calls_of.extend(reading.attribute_calls.keys().filter(|(receiver, _)| facts.modules.contains(receiver)).map(|(receiver, name)| format!("{receiver}.{name}")));
        for name in calls_of {
            let why = if self.project_name(&name, facts) { self.not_single(&name, facts) } else { String::new() };
            if !why.is_empty() {
                match why.strip_prefix("stale:") {
                    Some(file) => self.because("stale_closure", Some(file), None),
                    None => self.because("value_call", Some(&name), None),
                }
            }
        }
    }

    /// Added calls of an attribute, a call on `self`, and a call that may be outside code. Returns how many calls hand a
    /// value to code that is not project code.
    fn reasons_for_calls(&mut self, reading: &EditReading, facts: &Facts) -> i64 {
        let mut attribute_calls: Vec<&(String, String)> = reading.attribute_calls.keys().collect();
        attribute_calls.sort();
        for (receiver, name) in attribute_calls {
            let known = facts.by_last.get(name).is_some_and(|found| !found.is_empty());
            let spelled = format!("{receiver}.{name}");
            // a name a value is held under, or one no function of the index names on `self`, a module or class of the project,
            // or a value (which may hold a function under a name no store shows)
            let unresolved = facts.holders.contains(name)
                || (!known && (receiver == "own" || facts.modules.contains(receiver) || facts.symbols.contains_key(receiver)))
                || (receiver == "value" && !known && !BUILTIN_METHODS.contains(&name.as_str()));
            if unresolved {
                self.because("unresolved_attribute_call", Some(&spelled), None);
            }
        }
        // a call on `self`: project code when its class or a base the index holds defines the method, else a method
        // inherited from outside code, else an attribute of the instance
        let mut own_project: HashSet<String> = HashSet::new();
        let mut own_calls: Vec<&(String, String)> = reading.own_calls.keys().collect();
        own_calls.sort();
        for (class, name) in own_calls {
            let (chain, outside_base, builtin_base) = self.class_chain(class, facts);
            if chain.iter().any(|member| facts.symbols.contains_key(&format!("{member}.{name}"))) {
                own_project.insert(name.clone());
            } else if !outside_base && !(builtin_base && BUILTIN_METHODS.contains(&name.as_str())) {
                self.because("unresolved_attribute_call", Some(&format!("own.{name}")), None);
            }
        }
        let project = |this: &Self, receiver: &str, name: &str| -> bool {
            if receiver == "name" {
                facts.symbols.contains_key(name)
            } else if receiver == "own" {
                own_project.contains(name)
            } else if facts.modules.contains(receiver) {
                facts.symbols.contains_key(&format!("{receiver}.{name}"))
            } else {
                let _ = this;
                facts.symbols.contains_key(receiver) && facts.by_last.get(name).is_some_and(|found| !found.is_empty())
            }
        };
        let outside_calls = reading.handed_calls.keys().filter(|(receiver, name)| !project(self, receiver, name)).count() as i64;
        // outside code that is not known to run only implicitly run functions, given an argument or not, may run anything
        let mut arg_calls: Vec<&(String, String)> = reading.arg_calls.keys().collect();
        arg_calls.sort();
        for (receiver, name) in arg_calls {
            if receiver == "own" || receiver == "value" || project(self, receiver, name) {
                continue;
            }
            let full = if receiver == "name" { name.clone() } else { format!("{receiver}.{name}") };
            if self.project_name(&full, facts) || (receiver != "name" && self.project_name(receiver, facts)) {
                continue;
            }
            if !editreach::pure(&full) {
                self.because("outside_call", Some(&full), None);
            }
        }
        outside_calls
    }

    /// The questions constructs and attribute accesses put: every implicitly run function a construct may run.
    fn ask_implicit(&mut self, reading: &EditReading, facts: &Facts, asked: &mut Asked, named: &BTreeSet<String>, classes: &[String], outside_calls: i64) {
        let hooks: BTreeSet<&String> = facts.implicit.iter().filter(|name| ATTRIBUTE_HOOKS.contains(&name.rsplit('.').next().unwrap_or(""))).collect();
        let mut access: Vec<&String> = reading.attribute_access.keys().collect();
        access.sort();
        for name in access {
            let mut targets: BTreeSet<&String> = hooks.clone();
            targets.extend(facts.by_last.get(name).into_iter().flatten().filter(|member| facts.decorated.contains(*member)));
            for target in targets {
                ask(asked, target, Direction::Forward, "unknown");
            }
            if facts.descriptors.contains(name) {
                self.because("special_method", Some(name), None); // a class variable that may hold a descriptor
            }
        }
        let building = outside_calls > 0 || reading.constructs.iter().any(|construct| construct == "class definition" || construct == "Raise");
        if !reading.constructs.is_empty() || outside_calls > 0 || !named.is_empty() || !reading.attribute_calls.is_empty() || reading.drops > 0 {
            // a construct, outside code, or a call of project code that itself compares, formats, iterates or hands a value on
            // may run any implicitly run function
            for target in &facts.implicit {
                let last = target.rsplit('.').next().unwrap_or("");
                if ["__init__", "__new__", "__init_subclass__"].contains(&last) && !building {
                    continue;
                }
                if last == "__del__" && !(reading.drops > 0 || !reading.constructs.is_empty() || outside_calls > 0 || !named.is_empty()) {
                    continue;
                }
                ask(asked, target, Direction::Forward, "unknown");
            }
        }
        if !classes.is_empty() {
            // a class named may be built or tested under a metaclass of the index
            for target in facts.implicit.iter().filter(|name| METACLASS_HOOKS.contains(&name.rsplit('.').next().unwrap_or(""))) {
                ask(asked, target, Direction::Forward, "unknown");
            }
        }
    }

    /// What the edit hands on as a value (`escapes`), by what the protected reach calls through. Returns the names handed on
    /// that a function may be held under.
    fn reasons_for_escapes(&mut self, reading: &EditReading, facts: &Facts) -> Vec<String> {
        let mut handed: Vec<String> = Vec::new();
        let mut names: Vec<&String> = reading.escapes.keys().collect();
        names.sort();
        for name in names {
            let symbol_kind = facts.symbols.get(name).map(String::as_str);
            if let Some(stripped) = name.strip_prefix('.').filter(|stripped| facts.holders.contains(*stripped)) {
                self.because("function_value", Some(stripped), None); // a value held under this name may be a function
            } else if let Some(stripped) = name.strip_prefix("value:") {
                self.because("function_value", Some(stripped), None);
            } else if facts.modules.contains(name) {
                self.because("module_value", Some(name), None);
            } else if facts.variables.contains(name) || (self.project_name(name, facts) && !self.not_single(name, facts).is_empty()) {
                let why = if facts.variables.contains(name) { String::new() } else { self.not_single(name, facts) };
                match why.strip_prefix("stale:") {
                    Some(file) => self.because("stale_closure", Some(file), None),
                    None => self.because("function_value", Some(name), None),
                }
            } else if let Some(stripped) = name.strip_prefix('.') {
                if facts.by_last.get(stripped).is_some_and(|found| !found.is_empty()) {
                    handed.push(stripped.to_string());
                }
            } else if matches!(symbol_kind, Some("function" | "method")) || (symbol_kind.is_none() && facts.by_last.get(name.rsplit('.').next().unwrap_or("")).is_some_and(|found| !found.is_empty())) {
                handed.push(name.clone());
            }
        }
        if reading.handed_functions > 0 {
            handed.push("a lambda or nested function".to_string());
        }
        handed
    }

    /// `_judge`: the answer for an edit read by `read_edit`, the strongest over every question it puts, `unknown` when any
    /// question cannot be put or answered (each recorded with its reason).
    pub(super) fn judge(&mut self, reading: &EditReading, facts: &Facts, started: Instant, budget: Duration) -> Judged {
        self.reasons_without_answers(reading, facts);
        let mut fact: &'static str = if reading.changed.iter().any(|name| covered(name, &self.protected)) { "certain" } else { "none" };
        let mut asked: Asked = BTreeMap::new();
        for name in reading.changed.difference(&reading.added) {
            if facts.symbols.contains_key(name) {
                ask(&mut asked, name, Direction::Forward, "certain");
                ask(&mut asked, name, Direction::Reverse, "certain");
            }
        }
        for name in &reading.added {
            ask(&mut asked, name, Direction::Added, "likely");
            let mut others: Vec<&String> = facts.by_last.get(name.rsplit('.').next().unwrap_or("")).into_iter().flatten().collect();
            others.sort();
            for other in others {
                if facts.symbols.get(other).map(String::as_str) != Some("class") {
                    ask(&mut asked, other, Direction::Reverse, "likely");
                }
            }
        }
        for what in &reading.unsupported {
            self.because("unsupported_construct", Some(what), None);
        }
        let (named, classes) = self.ask_named(reading, facts, &mut asked, &mut fact);
        self.reasons_for_names(reading, facts);
        let outside_calls = self.reasons_for_calls(reading, facts);
        self.ask_implicit(reading, facts, &mut asked, &named, &classes, outside_calls);
        self.stats.insert("outside_calls".to_string(), Value::from(outside_calls));
        self.stats.insert("questions".to_string(), Value::from(asked.len()));
        self.questions += asked.len() as i64;
        let queries: Vec<(String, Direction)> = asked.iter().map(|((name, _), (direction, _))| (name.clone(), *direction)).collect();
        let answers = self.ask(&queries, started, budget);
        self.conclude(reading, facts, fact, &asked, &answers)
    }

    /// The second half of `_judge`: cap each answer, read what the protected reach calls through, and decide.
    fn conclude(&mut self, reading: &EditReading, facts: &Facts, fact: &'static str, asked: &Asked, answers: &super::answer::Answers) -> Judged {
        let mut capped: Vec<(String, &Answer)> = Vec::new();
        for ((name, _), (direction, cap)) in asked {
            let answer = &answers[&(name.clone(), *direction)];
            let mut certainty = answer.certainty.clone();
            if (certainty == "likely" || certainty == "certain") && cap_rank(&certainty) > cap_rank(cap) {
                certainty = cap.to_string();
                if *cap == "unknown" {
                    self.because("special_method", Some(name), Some(*direction));
                }
            } else if certainty == "unknown" {
                let reason = answer.info.get("reason").and_then(Value::as_str).filter(|reason| ANSWER_REASONS.contains(reason)).unwrap_or("cc_unknown");
                self.because(reason, Some(name), Some(*direction));
            }
            capped.push((certainty, answer));
        }
        // what the protected reach calls through: a function handed on, or an attribute stored, may be what it runs
        let profile: Vec<&Answer> = answers.iter().filter(|((_, direction), answer)| matches!(direction, Direction::Reverse | Direction::Added) && answer.settled && answer.info.contains_key("value_calls_in_reach")).map(|(_, answer)| answer).collect();
        let value_calls: Option<i64> = profile.iter().filter_map(|answer| answer.info["value_calls_in_reach"].as_i64()).max();
        let call_names: BTreeSet<String> = profile.iter().flat_map(|answer| answer.info.get("unknown_call_names").and_then(Value::as_array).into_iter().flatten().filter_map(|name| name.as_str().map(str::to_string))).collect();
        let handed = self.reasons_for_escapes(reading, facts);
        if !handed.is_empty() && value_calls.is_none_or(|count| count > 0) {
            for name in &handed {
                self.because("function_value", Some(name), None);
            }
        }
        let mut stores: Vec<&String> = reading.stores.keys().collect();
        stores.sort();
        if !stores.is_empty() && profile.is_empty() {
            for name in &stores {
                self.because("stored_name_called", Some(name), None);
            }
        }
        for name in stores.iter().filter(|name| call_names.contains(**name)) {
            self.because("stored_name_called", Some(name), None);
        }
        if !profile.is_empty() {
            let largest = |key: &str| profile.iter().map(|answer| answer.info.get(key).and_then(Value::as_i64).unwrap_or(0)).max().unwrap_or(0);
            self.stats.insert("reverse_unknown_calls".to_string(), json!({"unknown_named": largest("unknown_named"), "unknown_unnamed": largest("unknown_unnamed")}));
        }
        self.decide(facts, fact, &capped)
    }

    /// The last of `_judge`: the strongest answer, and for a `no` the checks that every file it rests on is the version the
    /// index holds.
    fn decide(&mut self, facts: &Facts, fact: &'static str, capped: &[(String, &Answer)]) -> Judged {
        let because = self.stats.get("unknown_because").and_then(Value::as_array).is_some_and(|found| !found.is_empty());
        let incomplete = capped.iter().any(|(_, answer)| !answer.settled);
        let open = incomplete || because || capped.iter().any(|(certainty, _)| certainty == "unknown"); // a `likely` is a lower bound
        let valid: Vec<&Answer> = capped.iter().filter(|(_, answer)| answer.settled).map(|(_, answer)| *answer).collect();
        let items: Vec<Value> = valid.iter().flat_map(|answer| answer.disagreements.iter().cloned()).collect();
        let disagreements = merge_disagreements(&items);
        let disagreement = valid.iter().map(|answer| answer.disagree).max().unwrap_or(0);
        // a `no` Context Cloud widened at every disagreement in its reach holds on the union of the engines' edges
        let held: Vec<bool> = valid.iter().map(|answer| absorbed(answer)).collect();
        self.judged_forcing = Some(valid.iter().zip(&held).filter(|(_, held)| !**held).map(|(answer, _)| answer.disagree).max().unwrap_or(0));
        let absorbed_count = held.iter().filter(|held| **held).count();
        if absorbed_count > 0 {
            self.stats.insert("absorbed_disagreements".to_string(), Value::from(absorbed_count));
        }
        let best = std::iter::once(fact).chain(capped.iter().map(|(certainty, _)| certainty.as_str())).fold("none", |best, next| if order_rank(next) > order_rank(best) { next } else { best });
        if best == "certain" || best == "likely" {
            // an absorbed disagreement narrows only a reading of `none`: beside a protected answer it counts in full
            self.judged_forcing = Some(disagreement);
            let reaching: Vec<&Answer> = capped.iter().filter(|(certainty, _)| certainty == "certain" || certainty == "likely").map(|(_, answer)| *answer).collect();
            let agreement = if open || reaching.is_empty() { 0 } else { reaching.iter().map(|answer| answer.agree).min().unwrap_or(0) };
            return Judged::new(best, best == "certain" || !open, agreement, disagreement, disagreements);
        }
        if incomplete || best == "unknown" || because {
            return Judged::new("unknown", true, 0, if incomplete { MAX_ENGINES } else { disagreement }, disagreements);
        }
        let nones: Vec<&Answer> = valid.iter().copied().filter(|answer| answer.certainty == "none").collect();
        let startup = self.startup_file();
        if !startup.is_empty() {
            self.because("unsupported_construct", Some(&startup), None);
            return Judged::new("unknown", true, 0, disagreement, disagreements);
        }
        let mut stale = self.unlisted(facts);
        if stale.is_empty() {
            stale = self.whole_index(&nones, facts);
        }
        if stale.is_empty() {
            stale = self.stale(nones.iter().map(|answer| Self::answer_files(answer)));
        }
        if !stale.is_empty() {
            self.because("stale_closure", Some(&stale), None);
            return Judged::new("unknown", true, 0, disagreement, disagreements);
        }
        Judged::new("none", true, valid.iter().map(|answer| answer.agree).min().unwrap_or(0), disagreement, disagreements)
    }
}
