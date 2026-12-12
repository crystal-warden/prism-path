// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The finite reading domain of a core policy, and the walk over it (`prismpath.kernel.domain`).
//!
//! A reading domain says which values each field of a reading may take. A bool is true or false, an int is its
//! min to max range (up to `MAX_INT_RANGE` values), and a category is one of the values the domain lists for it.
//! A policy whose rules name a value outside the domain is `policy:out-of-domain` (spec-policy-distribution.md,
//! 9.4), because the walk never meets that value and so no comparison could see a rule that allows it.
//!
//! The domain is an argument, a `ReadingDomain`, so the walk knows no target. A target kind supplies its own.
//! `domain_classes` walks one or more documents over the same fields by classes of values: every atom a rule has
//! on a field is true of all of a class or of none, so the first rule that holds is a function of the classes.
//!
//! Nothing here does I/O. The comparisons follow Python's, since the reference walks Python values: a bool is an
//! int, a string is only ever compared with a string, and a comparison between kinds raises, which leaves the
//! value in a class of its own.

use crate::core_image::core_policy::split_words;
use prismpath_rs::canon2::Doc;
use std::cmp::Ordering;
use std::collections::BTreeMap;

pub const MAX_INT_RANGE: i128 = 64;

/// A field has no finite domain, so the walk cannot enumerate it. The caller decides nothing from a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainError(pub String);

impl std::fmt::Display for DomainError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for DomainError {}

fn domain_error<T>(message: String) -> Result<T, DomainError> {
    Err(DomainError(message))
}

/// One value of a field in the walk: absent, a bool, an integer or a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
}

impl FieldValue {
    fn number(&self) -> Option<i128> {
        match self {
            FieldValue::Bool(flag) => Some(i128::from(*flag)),
            FieldValue::Int(number) => Some(*number),
            _ => None,
        }
    }

    fn truthy(&self) -> bool {
        match self {
            FieldValue::Null => false,
            FieldValue::Bool(flag) => *flag,
            FieldValue::Int(number) => *number != 0,
            FieldValue::Str(text) => !text.is_empty(),
        }
    }

    /// Python's `==`: a bool is an int, and nothing else is equal across kinds.
    fn same_as(&self, other: &FieldValue) -> bool {
        match (self.number(), other.number()) {
            (Some(left), Some(right)) => left == right,
            _ => self == other,
        }
    }

    /// Python's ordering, or None where Python raises `TypeError`.
    fn order(&self, other: &FieldValue) -> Option<Ordering> {
        match (self, other) {
            (FieldValue::Str(left), FieldValue::Str(right)) => Some(left.cmp(right)),
            _ => Some(self.number()?.cmp(&other.number()?)),
        }
    }

    /// The value as the JSON of a corpus or a listing.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            FieldValue::Null => serde_json::Value::Null,
            FieldValue::Bool(flag) => serde_json::Value::Bool(*flag),
            FieldValue::Int(number) => i64::try_from(*number).map_or_else(|_| serde_json::Value::String(number.to_string()), |small| small.into()),
            FieldValue::Str(text) => serde_json::Value::String(text.clone()),
        }
    }
}

/// The values a reading's fields take for one target kind.
///
///   categories   the values of each category field
///   unproduced   combinations the producer of readings never gives: (field, its empty value, the gate field, the
///                gate values), a field that is empty unless the gate field has one of the gate values
///   name_field   a category field read as one name, tested only for equality with one readable name, and walked by
///                the names the rules test rather than by a list of every name
///   defaults     the most restrictive value of each field a policy opts in to by defining any of them, given to a
///                reading that lacks them
#[derive(Debug, Clone, PartialEq)]
pub struct ReadingDomain {
    pub name: String,
    pub categories: BTreeMap<String, Vec<String>>,
    pub unproduced: Vec<(String, String, String, Vec<String>)>,
    pub name_field: Option<String>,
    pub name_max: usize,
    pub defaults: BTreeMap<String, Doc>,
}

impl ReadingDomain {
    /// A domain of categories alone.
    pub fn new(name: &str, categories: BTreeMap<String, Vec<String>>) -> ReadingDomain {
        ReadingDomain {
            name: name.to_string(),
            categories,
            unproduced: Vec::new(),
            name_field: None,
            name_max: 512,
            defaults: BTreeMap::new(),
        }
    }

    /// A domain as a corpus states it (`prismpath/portable/conformance/reading_domains.json`): its `name`,
    /// `categories`, `unproduced`, `name_field`, `name_max` and `defaults`.
    pub fn from_json(value: &serde_json::Value) -> Result<ReadingDomain, DomainError> {
        let bad = |what: &str| DomainError(format!("a reading domain with {what}"));
        let strings = |value: &serde_json::Value| -> Result<Vec<String>, DomainError> {
            value.as_array().ok_or_else(|| bad("a list that is not one"))?.iter().map(|item| item.as_str().map(str::to_string).ok_or_else(|| bad("a value that is not text"))).collect()
        };
        let name = value["name"].as_str().ok_or_else(|| bad("no name"))?.to_string();
        let mut categories = BTreeMap::new();
        for (field, values) in value["categories"].as_object().ok_or_else(|| bad("no categories"))? {
            categories.insert(field.clone(), strings(values)?);
        }
        let mut unproduced = Vec::new();
        for row in value["unproduced"].as_array().ok_or_else(|| bad("no unproduced list"))? {
            let row = row.as_array().filter(|row| row.len() == 4).ok_or_else(|| bad("an unproduced row of another length"))?;
            let text_of = |item: &serde_json::Value| item.as_str().map(str::to_string).ok_or_else(|| bad("an unproduced name that is not text"));
            unproduced.push((text_of(&row[0])?, text_of(&row[1])?, text_of(&row[2])?, strings(&row[3])?));
        }
        let name_field = match &value["name_field"] {
            serde_json::Value::Null => None,
            serde_json::Value::String(field) => Some(field.clone()),
            _ => return Err(bad("a name field that is not text")),
        };
        let name_max = value["name_max"].as_u64().ok_or_else(|| bad("no name_max"))? as usize;
        let mut defaults = BTreeMap::new();
        for (field, default) in value["defaults"].as_object().ok_or_else(|| bad("no defaults"))? {
            let doc = match default {
                serde_json::Value::String(text) => Doc::Str(text.clone()),
                serde_json::Value::Bool(flag) => Doc::Bool(*flag),
                serde_json::Value::Number(number) => Doc::Int(number.as_i64().ok_or_else(|| bad("a default that is not an integer"))?),
                _ => return Err(bad("a default that is not a bool, an integer or text")),
            };
            defaults.insert(field.clone(), doc);
        }
        Ok(ReadingDomain { name, categories, unproduced, name_field, name_max, defaults })
    }
}

// ----------------------------------------------------------------- reading a document's shape

fn items(doc: &Doc) -> Option<&[Doc]> {
    match doc {
        Doc::Arr(items) => Some(items),
        _ => None,
    }
}

/// The head word of a condition (`when[0]`), when it is a nonempty list that starts with text.
fn head(when: &Doc) -> Option<&str> {
    match items(when)?.first()? {
        Doc::Str(word) => Some(word),
        _ => None,
    }
}

fn field_of<'a>(doc: &'a Doc, key: &str) -> Option<&'a Doc> {
    crate::core_image::document::member(doc, key)
}

/// The value of a constant `[kind, value]`. The outer None is a constant that is no such pair, which the
/// reference raises on. The inner None is a value that is a list or an object, which equals nothing and orders
/// with nothing.
fn constant_value(constant: &Doc) -> Option<Option<FieldValue>> {
    let pair = items(constant).filter(|pair| pair.len() == 2)?;
    Some(match &pair[1] {
        Doc::Null => Some(FieldValue::Null),
        Doc::Bool(flag) => Some(FieldValue::Bool(*flag)),
        Doc::Int(number) => Some(FieldValue::Int(i128::from(*number))),
        Doc::Str(text) => Some(FieldValue::Str(text.clone())),
        _ => None,
    })
}

/// The field names a rule's condition mentions: every string in it that is a field name, which can only add a
/// field, never miss one.
pub fn names_read(when: &Doc, fields: &[(String, Doc)]) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![when];
    while let Some(item) = stack.pop() {
        match item {
            Doc::Str(word) if fields.iter().any(|(name, _)| name == word) && !found.contains(word) => found.push(word.clone()),
            Doc::Arr(inner) => stack.extend(inner.iter()),
            _ => {}
        }
    }
    found
}

/// Python's `int()` on the text of an option: an optional sign, then digits, a single underscore allowed between
/// two digits.
fn python_int(text: &str) -> Option<i128> {
    let (negative, body) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let bytes = body.as_bytes();
    let grouped = bytes.windows(2).all(|pair| pair != b"__") && bytes.first() != Some(&b'_') && bytes.last() != Some(&b'_');
    if bytes.is_empty() || !grouped || !bytes.iter().all(|byte| byte.is_ascii_digit() || *byte == b'_') {
        return None;
    }
    let digits: String = body.chars().filter(|ch| *ch != '_').collect();
    let value: i128 = digits.parse().ok()?;
    Some(if negative { -value } else { value })
}

/// The options of a field definition, `dict(w.split("=", 1) ...)`: the last of a repeated option wins.
fn options_of<'a>(words: &[&'a str]) -> BTreeMap<&'a str, &'a str> {
    words.iter().skip(1).filter_map(|word| word.split_once('=')).collect()
}

/// The finite list of values of a field from its definition, or a `DomainError` saying why there is none.
pub fn field_values(name: &str, text: &str, domain: &ReadingDomain) -> Result<Vec<FieldValue>, DomainError> {
    let quoted_name = python_repr_text(name);
    let words = split_words(text);
    let Some(kind) = words.first() else {
        return domain_error(format!("field {quoted_name} has an empty definition"));
    };
    let options = options_of(&words);
    let mut values: Vec<FieldValue> = match *kind {
        "bool" => vec![FieldValue::Bool(false), FieldValue::Bool(true)],
        "int" => {
            let (Some(low), Some(high)) =
                (options.get("min").and_then(|text| python_int(text)), options.get("max").and_then(|text| python_int(text)))
            else {
                return domain_error(format!("field {quoted_name} is an int without a readable min and max: {}", python_repr_text(text)));
            };
            if !(0..MAX_INT_RANGE).contains(&(high - low)) {
                return domain_error(format!(
                    "field {quoted_name} is an int with {} values, past the {MAX_INT_RANGE} the walk enumerates",
                    high - low + 1
                ));
            }
            (low..=high).map(FieldValue::Int).collect()
        }
        "category" => match domain.categories.get(name) {
            Some(listed) => listed.iter().map(|value| FieldValue::Str(value.clone())).collect(),
            None => {
                return domain_error(format!("field {quoted_name} is a category the classifier does not produce, so it has no finite domain"))
            }
        },
        other => return domain_error(format!("field {quoted_name} is a {}, which has no finite domain", python_repr_text(other))),
    };
    if options.get("absent") == Some(&"allowed") {
        values.push(FieldValue::Null);
    }
    Ok(values)
}

// ----------------------------------------------------------------- atoms and classes

/// Collect every atom of a condition (cmp, in, not in, truthy under and, or, not). False when one is not of a
/// shape this reads, so the caller enumerates every value instead of grouping them. `not in` is read as well, for
/// the boundary walk of a wide integer field.
fn atoms_of<'a>(when: &'a Doc, out: &mut Vec<&'a Doc>) -> bool {
    let Some(parts) = items(when) else { return false };
    match head(when) {
        Some("and") | Some("or") => parts[1..].iter().all(|part| atoms_of(part, out)),
        Some("not") => parts.get(1).is_some_and(|inner| atoms_of(inner, out)),
        Some("always") | Some("never") => true,
        Some("cmp") | Some("in") | Some("not in") | Some("truthy") => {
            out.push(when);
            true
        }
        _ => false,
    }
}

/// Whether an atom is true of a value, or None where Python raises (a malformed atom, or a comparison between
/// kinds). The six comparisons of a `cmp` are all made before the operator picks one, as the reference makes them,
/// so a comparison that cannot be made fails the atom whatever its operator.
pub fn atom_true(atom: &Doc, value: &FieldValue) -> Option<bool> {
    let parts = items(atom)?;
    match head(atom)? {
        "truthy" => Some(value.truthy()),
        word @ ("in" | "not in") => {
            let constants = items(parts.get(2)?)?;
            let mut listed = Vec::new();
            for constant in constants {
                listed.push(constant_value(constant)?);
            }
            let member = listed.iter().flatten().any(|constant| value.same_as(constant));
            Some(member == (word == "in"))
        }
        _ => {
            if parts.len() != 4 {
                return None;
            }
            let Doc::Str(operator) = &parts[2] else { return None };
            let constant = constant_value(&parts[3])??;
            let order = value.order(&constant)?;
            match operator.as_str() {
                "==" => Some(order == Ordering::Equal),
                "!=" => Some(order != Ordering::Equal),
                ">=" => Some(order != Ordering::Less),
                ">" => Some(order == Ordering::Greater),
                "<=" => Some(order != Ordering::Greater),
                "<" => Some(order == Ordering::Less),
                _ => None,
            }
        }
    }
}

/// The values grouped so that every atom on the field is true of all of a group or of none: the first rule that
/// holds is a function of the atoms' truth, so a group is decided as one. A value of no group (absent, or one an
/// atom cannot compare) stands alone, and so does every value if an atom is not understood. The first of a group
/// stands for it.
fn classes(values: &[FieldValue], atoms: &[&Doc]) -> Vec<Vec<FieldValue>> {
    let mut groups: Vec<(Option<Vec<bool>>, Vec<FieldValue>)> = Vec::new();
    for value in values {
        let key: Option<Vec<bool>> = if *value == FieldValue::Null { None } else { atoms.iter().map(|atom| atom_true(atom, value)).collect() };
        match key.as_ref().and_then(|key| groups.iter_mut().find(|(held, _)| held.as_ref() == Some(key))) {
            Some((_, group)) => group.push(value.clone()),
            None => groups.push((key, vec![value.clone()])),
        }
    }
    groups.into_iter().map(|(_, group)| group).collect()
}

/// True when a combination of value groups is one the domain's producer never gives (`ReadingDomain::unproduced`).
pub fn unproduced(names: &[String], combination: &[&[FieldValue]], domain: &ReadingDomain) -> bool {
    let group_of = |wanted: &str| names.iter().position(|name| name == wanted).and_then(|at| combination.get(at));
    domain.unproduced.iter().any(|(name, empty, gate, values)| match (group_of(name), group_of(gate)) {
        (Some(held), Some(gate_group)) => {
            let empty = FieldValue::Str(empty.clone());
            !held.iter().any(|value| value.same_as(&empty))
                && !values.iter().any(|value| gate_group.iter().any(|candidate| candidate.same_as(&FieldValue::Str(value.clone()))))
        }
        _ => false,
    })
}

/// The values of a wide integer field that stand for all of them: its ends and each constant an atom on it
/// compares with, with its neighbours, inside the declared range. Between two of them every atom is true or false
/// alike, so they meet every class `classes` makes of the whole range. A `DomainError` when an atom is not a
/// comparison with integer constants.
fn boundary_domain(name: &str, text: &str, atoms: &[&Doc]) -> Result<Vec<FieldValue>, DomainError> {
    let quoted_name = python_repr_text(name);
    let words = split_words(text);
    let options = options_of(&words);
    let (Some(low), Some(high)) = (options.get("min").and_then(|text| python_int(text)), options.get("max").and_then(|text| python_int(text)))
    else {
        return domain_error(format!("field {quoted_name} is an int without a readable min and max: {}", python_repr_text(text)));
    };
    let integer = |constant: &Doc| match constant_value(constant) {
        Some(Some(FieldValue::Int(number))) => Some(number),
        _ => None,
    };
    let mut stand_ins = std::collections::BTreeSet::from([low, high]);
    for atom in atoms {
        let parts = items(atom).unwrap_or(&[]);
        let constants: Vec<i128> = match head(atom) {
            Some("cmp") if parts.len() == 4 && integer(&parts[3]).is_some() => vec![integer(&parts[3]).unwrap_or(0)],
            Some("in") | Some("not in") if parts.len() == 3 && items(&parts[2]).is_some_and(|list| list.iter().all(|constant| integer(constant).is_some())) => {
                items(&parts[2]).unwrap_or(&[]).iter().filter_map(integer).collect()
            }
            Some("truthy") => vec![0],
            _ => return domain_error(format!("field {quoted_name} is an int with an atom the boundary walk does not read")),
        };
        for constant in constants {
            stand_ins.extend([constant - 1, constant, constant + 1].into_iter().filter(|value| low <= *value && *value <= high));
        }
    }
    let mut values: Vec<FieldValue> = stand_ins.into_iter().map(FieldValue::Int).collect();
    if options.get("absent") == Some(&"allowed") {
        values.push(FieldValue::Null);
    }
    Ok(values)
}

// ----------------------------------------------------------------- the name field

/// A value the name field's point can read as one name: 1 to `name_max` characters and no path.
pub fn name_ok(name: &Doc, domain: &ReadingDomain) -> bool {
    matches!(name, Doc::Str(text) if (1..=domain.name_max).contains(&text.chars().count()) && !text.contains('/') && text != "." && text != "..")
}

fn conjuncts(when: &Doc) -> Vec<&Doc> {
    match (head(when), items(when)) {
        (Some("and"), Some(parts)) => parts[1..].iter().flat_map(conjuncts).collect(),
        _ => vec![when],
    }
}

fn mentions(when: &Doc, name: &str) -> bool {
    let Some(parts) = items(when) else { return false };
    let names_it = parts.len() >= 2 && matches!(head(when), Some("cmp" | "in" | "not in" | "truthy")) && parts[1] == Doc::Str(name.to_string());
    names_it || parts[1.min(parts.len())..].iter().any(|part| mentions(part, name))
}

/// A rule tests the domain's name field other than for equality with one name the information point can read, as
/// a conjunct of the whole rule. Such a rule is `policy:out-of-domain` (spec-policy-distribution.md, 21.2).
pub fn name_problem(when: &Doc, domain: &ReadingDomain) -> bool {
    let Some(field_name) = &domain.name_field else { return false };
    conjuncts(when).into_iter().filter(|conjunct| mentions(conjunct, field_name)).any(|conjunct| {
        let parts = items(conjunct).unwrap_or(&[]);
        let plain_equality = parts.len() == 4
            && head(conjunct) == Some("cmp")
            && parts[1] == Doc::Str(field_name.clone())
            && parts[2] == Doc::Str("==".to_string())
            && matches!(items(&parts[3]), Some([Doc::Str(kind), name]) if kind == "str" && name_ok(name, domain));
        !plain_equality
    })
}

/// The walk of the name field needs no list of every name, because a rule only tests equality. It takes the empty
/// name, each name either document tests, and one name neither tests, which stands for every other.
fn names_tested(docs: &[Doc], field_name: &str) -> Vec<FieldValue> {
    let mut tested: Vec<String> = Vec::new();
    for doc in docs {
        for rule in field_of(doc, "rules").and_then(items).unwrap_or(&[]) {
            for conjunct in field_of(rule, "when").map(conjuncts).unwrap_or_default() {
                let parts = items(conjunct).unwrap_or(&[]);
                if parts.len() == 4 && parts[..3] == [Doc::Str("cmp".to_string()), Doc::Str(field_name.to_string()), Doc::Str("==".to_string())] {
                    if let Some([_, Doc::Str(name)]) = items(&parts[3]) {
                        if !tested.contains(name) {
                            tested.push(name.clone());
                        }
                    }
                }
            }
        }
    }
    tested.sort();
    let mut other = "zone".to_string();
    while tested.contains(&other) {
        other.push('_');
    }
    std::iter::once(String::new()).chain(tested).chain(std::iter::once(other)).map(FieldValue::Str).collect()
}

// ----------------------------------------------------------------- the walk

/// The result of `domain_classes`: the fields some rule reads, the first value of every other field, and the
/// classes of each named field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainWalk {
    pub names: Vec<String>,
    pub constant: BTreeMap<String, FieldValue>,
    pub groups: Vec<Vec<Vec<FieldValue>>>,
}

fn fields_of(doc: &Doc) -> Result<&[(String, Doc)], DomainError> {
    match field_of(doc, "fields") {
        Some(Doc::Obj(fields)) => Ok(fields),
        _ => domain_error("a policy document with no fields".to_string()),
    }
}

fn rules_of(doc: &Doc) -> &[Doc] {
    field_of(doc, "rules").and_then(items).unwrap_or(&[])
}

/// The finite reading domain of one or more policy documents over the same fields, as value classes. `names` are
/// the fields some rule of some document reads (and `read_also`), `constant` gives every other field its first
/// value, and `groups[i]` are the classes of `names[i]`, grouped so that every atom any of the documents has on
/// that field is true of all of a class or of none. A first rule that holds is then a function of the classes, so
/// each document decides a combination of classes as one, by its first values, and `unproduced` names the
/// combinations the producer never gives. A `DomainError` when a field has no finite domain. With `boundary_ints`
/// an integer field whose range is too wide to list stands for itself by its boundary values, which is exact when
/// every rule is read as atoms.
pub fn domain_classes(docs: &[Doc], domain: &ReadingDomain, read_also: &[&str], boundary_ints: bool) -> Result<DomainWalk, DomainError> {
    let Some(first) = docs.first() else { return domain_error("no policy document to walk".to_string()) };
    let fields = fields_of(first)?;
    let mut atoms: BTreeMap<&str, Vec<&Doc>> = fields.iter().map(|(name, _)| (name.as_str(), Vec::new())).collect();
    let mut understood = true;
    let mut read: Vec<String> = read_also.iter().map(|name| name.to_string()).collect();
    for doc in docs {
        for rule in rules_of(doc) {
            let when = field_of(rule, "when").unwrap_or(&Doc::Null);
            let mut found = Vec::new();
            understood = understood && atoms_of(when, &mut found);
            for atom in found {
                if let Some(Doc::Str(name)) = items(atom).and_then(|parts| parts.get(1)) {
                    if let Some(held) = atoms.get_mut(name.as_str()) {
                        held.push(atom);
                    }
                }
            }
            read.extend(names_read(when, fields));
        }
    }
    read.sort();
    read.dedup();

    let mut sorted_fields: Vec<&(String, Doc)> = fields.iter().collect();
    sorted_fields.sort_by(|left, right| left.0.cmp(&right.0));
    let mut domains: BTreeMap<&str, Vec<FieldValue>> = BTreeMap::new();
    for (name, definition) in sorted_fields {
        let quoted_name = python_repr_text(name);
        let Doc::Str(text) = definition else { return domain_error(format!("field {quoted_name} has a definition that is not text")) };
        let is_category = split_words(text).first() == Some(&"category");
        if domain.name_field.as_deref() == Some(name.as_str()) && is_category {
            let problem = docs.iter().flat_map(rules_of).any(|rule| field_of(rule, "when").is_some_and(|when| name_problem(when, domain)));
            if problem {
                return domain_error(format!("a rule tests {name} other than for equality with one name"));
            }
            domains.insert(name, names_tested(docs, name));
            continue;
        }
        match field_values(name, text, domain) {
            Ok(values) => {
                domains.insert(name, values);
            }
            Err(error) => {
                let wide_int = boundary_ints && split_words(text).first() == Some(&"int");
                let mut wide = Vec::new();
                let every_atom = docs.iter().flat_map(rules_of).all(|rule| atoms_of(field_of(rule, "when").unwrap_or(&Doc::Null), &mut wide));
                if !(wide_int && every_atom) {
                    return Err(error);
                }
                let own: Vec<&Doc> = wide.into_iter().filter(|atom| items(atom).and_then(|parts| parts.get(1)) == Some(&Doc::Str(name.clone()))).collect();
                domains.insert(name, boundary_domain(name, text, &own)?);
            }
        }
    }
    let mut constant = BTreeMap::new();
    for (name, values) in &domains {
        if !read.iter().any(|read_name| read_name == name) {
            let quoted_name = python_repr_text(name);
            let Some(first_value) = values.first() else { return domain_error(format!("field {quoted_name} has no value to give")) };
            constant.insert(name.to_string(), first_value.clone());
        }
    }
    let mut groups = Vec::new();
    for name in &read {
        let quoted_name = python_repr_text(name);
        let Some(values) = domains.get(name.as_str()) else { return domain_error(format!("field {quoted_name} is not a field of the policy")) };
        groups.push(if understood { classes(values, &atoms[name.as_str()]) } else { values.iter().map(|value| vec![value.clone()]).collect() });
    }
    Ok(DomainWalk { names: read, constant, groups })
}

// ----------------------------------------------------------------- values outside the domain

/// What a rule may name for a field: a set for a category the domain lists and for a bool, the range of an int.
enum Bounds {
    Categories(Vec<String>),
    Bools,
    Range(i128, i128),
}

fn bounds_of(name: &str, text: &str, domain: &ReadingDomain) -> Option<Bounds> {
    let words = split_words(text);
    match words.first().copied().unwrap_or("") {
        "category" => domain.categories.get(name).map(|listed| Bounds::Categories(listed.clone())),
        "bool" => Some(Bounds::Bools),
        "int" => {
            let options = options_of(&words);
            Some(Bounds::Range(python_int(options.get("min")?)?, python_int(options.get("max")?)?))
        }
        _ => None,
    }
}

/// Python's `repr` of a string. A code point Python holds unprintable is written as an escape, by the ranges that
/// matter in practice (the control characters, the spaces and format characters of the general punctuation block,
/// the private use area); the table of Unicode categories is not carried (DIVERGENCES.md).
pub fn python_repr_text(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut out = String::from(quote);
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if ch == quote => {
                out.push('\\');
                out.push(ch);
            }
            _ if unprintable(code) => {
                out.push_str(&if code < 0x100 { format!("\\x{code:02x}") } else if code < 0x10000 { format!("\\u{code:04x}") } else { format!("\\U{code:08x}") })
            }
            _ => out.push(ch),
        }
    }
    out.push(quote);
    out
}

fn unprintable(code: u32) -> bool {
    code < 0x20
        || (0x7f..=0xa0).contains(&code)
        || code == 0xad
        || code == 0x1680
        || (0x2000..=0x200f).contains(&code)
        || (0x2028..=0x202f).contains(&code)
        || (0x205f..=0x206f).contains(&code)
        || code == 0x3000
        || (0xe000..=0xf8ff).contains(&code)
        || code == 0xfeff
        || (0xfff9..=0xfffb).contains(&code)
}

/// Python's `repr` of a document value.
pub fn python_repr(doc: &Doc) -> String {
    match doc {
        Doc::Null => "None".to_string(),
        Doc::Bool(true) => "True".to_string(),
        Doc::Bool(false) => "False".to_string(),
        Doc::Int(number) => number.to_string(),
        Doc::Str(text) => python_repr_text(text),
        Doc::Arr(list) => format!("[{}]", list.iter().map(python_repr).collect::<Vec<_>>().join(", ")),
        Doc::Obj(members) => {
            format!("{{{}}}", members.iter().map(|(key, value)| format!("{}: {}", python_repr_text(key), python_repr(value))).collect::<Vec<_>>().join(", "))
        }
    }
}

/// The first category value of a reading outside its field's reading domain, the values the domain lists, as a
/// sentence, or None. A bool or an int out of its declared kind or range is the core's to refuse, as it always has
/// (`route:contract-violation`), and so is a key that is not one of the policy's fields, an absent value and a
/// category with no known values.
pub fn reading_outside_domain(fields: &[(String, Doc)], reading: &Doc, domain: &ReadingDomain) -> Option<String> {
    let Doc::Obj(members) = reading else { return None };
    for (name, definition) in fields {
        let Some((_, value)) = members.iter().find(|(key, _)| key == name) else { continue };
        let Doc::Str(text) = definition else { continue };
        if *value == Doc::Null || split_words(text).first() != Some(&"category") {
            continue;
        }
        let Some(listed) = domain.categories.get(name) else { continue };
        let inside = matches!(value, Doc::Str(held) if listed.contains(held));
        if !inside {
            return Some(format!("the reading gives {name} {}, which is outside the field's reading domain", python_repr(value)));
        }
    }
    None
}

/// Whether a value a rule names for a field is inside its bounds. An ordering only bounds an int, so only an
/// equality or a membership on an integer is held to the range, and a value of any other kind is no range's to
/// refuse.
fn inside_bounds(bounds: &Bounds, operator: &str, value: &Doc) -> bool {
    match bounds {
        Bounds::Range(low, high) => match value {
            Doc::Int(number) if matches!(operator, "==" | "!=" | "in" | "not in") => (*low..=*high).contains(&i128::from(*number)),
            _ => true,
        },
        Bounds::Bools => matches!(value, Doc::Bool(_)),
        Bounds::Categories(listed) => matches!(value, Doc::Str(held) if listed.contains(held)),
    }
}

/// The first value a rule of the policy document names outside its field's reading domain, as a sentence, or None
/// when every value it names is inside. The domain is what the installer defined: the values the domain lists for a
/// category, true and false for a bool, and min to max for an int, where an equality or a membership names a value
/// and an ordering only bounds one. A value outside the domain is a resource nobody accounted for. The walk of
/// `domain_classes` never meets it, so the widening comparator could not see a rule that allows it
/// (spec-policy-distribution.md, 9.4).
pub fn outside_domain(doc: &Doc, domain: &ReadingDomain) -> Option<String> {
    let Some(Doc::Obj(fields)) = field_of(doc, "fields") else { return None };
    for rule in rules_of(doc) {
        let when = field_of(rule, "when");
        let name_field_declared = domain.name_field.as_ref().is_some_and(|name| fields.iter().any(|(declared, _)| declared == name));
        if name_field_declared && matches!(rule, Doc::Obj(_)) && when.is_some_and(|when| name_problem(when, domain)) {
            return Some(format!(
                "a rule tests {} other than for equality with one name the zone information point can read",
                domain.name_field.as_deref().unwrap_or_default()
            ));
        }
        let mut stack: Vec<&Doc> = when.into_iter().collect();
        while let Some(item) = stack.pop() {
            let Some(parts) = items(item).filter(|parts| !parts.is_empty()) else { continue };
            let (name, operator, constants): (&str, &str, &[Doc]) = match (head(item), parts) {
                (Some("cmp"), [_, Doc::Str(name), operator, _]) if fields.iter().any(|(declared, _)| declared == name) => {
                    (name, if let Doc::Str(word) = operator { word } else { "" }, &parts[3..])
                }
                (Some(word @ ("in" | "not in")), [_, Doc::Str(name), Doc::Arr(listed)]) if fields.iter().any(|(declared, _)| declared == name) => (name, word, listed),
                _ => {
                    stack.extend(parts.iter());
                    continue;
                }
            };
            let Some((_, Doc::Str(definition))) = fields.iter().find(|(declared, _)| declared == name) else { continue };
            let Some(bounds) = bounds_of(name, definition, domain) else { continue };
            for constant in constants {
                if *constant == Doc::Arr(vec![Doc::Str("none".to_string())]) {
                    continue; // the absence constant of `== None`, the kernel's to check (policy:none)
                }
                let value = match constant {
                    Doc::Arr(pair) if pair.len() == 2 => &pair[1],
                    other => other,
                };
                if *value == Doc::Null {
                    continue; // absence is the kernel's to check (policy:none)
                }
                if !inside_bounds(&bounds, operator, value) {
                    return Some(format!("a rule names {name} {}, which is outside the field's reading domain", python_repr(value)));
                }
            }
        }
    }
    None
}
