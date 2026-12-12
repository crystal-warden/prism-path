// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The sandbox profile a signed policy image needs, and nothing more (`prismpath/agent/profile.py` and
//! `profile_search.py`).
//!
//! A profile says what the process tree of an allowed call may reach: the paths mounted read only, the one read write
//! path, whether a network is present, and the limits. `compile_profile` projects an image onto one by walking the
//! image's finite reading domain, deciding the representative reading of each combination of value classes through
//! the core's own decision path, and switching a capability on only when some allowed reading needs it. The walk
//! leaves a subtree unwalked when the rules already refuse all of it, when nothing its readings need is still unknown,
//! or when the classifier never gives it, so a compile takes a fraction of a second.
//!
//! It fails closed. An image that does not define the fields a profile is projected from, or that has a field with no
//! finite domain, is a `ProfileError`, and a caller that gets one runs nothing.

use std::collections::{BTreeMap, HashMap, HashSet};

use prismpath_rs::canon2::Doc;
use prismpath_rs::field_definitions::system_boundary;
use prismpath_rs::partial::{condition_names, partial_holds};
use prismpath_rs::{eval_condition, is_deterministic, Value};

use crate::core_image::domain::{domain_classes, python_repr_text, unproduced, DomainError, FieldValue};
use crate::core_image::Policy;
use crate::sandbox::profile::Profile;

use super::home::agent_domain;
use super::information_points::catalog;

/// What `compile_profile` makes a profile for: one allowed shell command, or the whole agent process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// One allowed shell command, which never has a proxy.
    Bash,
    /// The agent process tree: the fixed mounts, and `net` from the allow set.
    Agent,
}

/// The image cannot be projected onto a profile, so the caller runs nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl std::fmt::Display for ProfileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}

impl From<DomainError> for ProfileError {
    fn from(error: DomainError) -> ProfileError {
        ProfileError(error.0)
    }
}

/// The fields a profile is projected from. A policy without them cannot have its sandbox built.
const REQUIRED_FIELDS: [&str; 3] = ["path_scope", "command_class", "git_op"];
const AGENT_FIELDS: [&str; 2] = ["tool", "net_dest"];
/// The fields `reading_needs` reads, so the walk knows a combination's needs once these are assigned.
pub const NEED_FIELDS: [&str; 5] = ["path_scope", "command_class", "git_op", "tool", "net_dest"];
const OUTSIDE_SCOPES: [&str; 2] = ["outside", "unknown"];
const NETWORK_VALUES: [&str; 2] = ["network", "unknown"];
const CHANGING_TOOLS: [&str; 2] = ["write_file", "delete_path"];
const CHANGING_COMMANDS: [&str; 4] = ["mutating", "network", "git", "unknown"];
const CHANGING_GIT_OPS: [&str; 5] = ["local_write", "mutating", "push", "network", "unknown"];
/// How many things one reading can need: outside, outside write, network, model api, allowed host.
const WIDTH: usize = 5;

type Reading = BTreeMap<String, FieldValue>;
type Needs = [bool; WIDTH];

fn is_text(value: Option<&FieldValue>, wanted: &[&str]) -> bool {
    matches!(value, Some(FieldValue::Str(text)) if wanted.contains(&text.as_str()))
}

/// (outside, outside write, network, model api, allowed host) of one allowed reading. It reads only `NEED_FIELDS`,
/// which the pruned walk relies on.
fn reading_needs(reading: &Reading, tools: &[String]) -> Needs {
    let (scope, command, git, tool) = (reading.get("path_scope"), reading.get("command_class"), reading.get("git_op"), reading.get("tool"));
    // an absent scope reads as no value, which could be anywhere
    let outside = scope.is_none_or(|value| *value == FieldValue::Null) || is_text(scope, &OUTSIDE_SCOPES);
    let known_tool = matches!(tool, Some(FieldValue::Str(name)) if tools.contains(name));
    let changes = is_text(tool, &CHANGING_TOOLS) || is_text(command, &CHANGING_COMMANDS) || is_text(git, &CHANGING_GIT_OPS) || !known_tool;
    let network = is_text(command, &NETWORK_VALUES) || is_text(git, &NETWORK_VALUES);
    let connect = is_text(tool, &["connect"]);
    let destination = reading.get("net_dest");
    [outside, outside && changes, network, connect && is_text(destination, &["model_api"]), connect && is_text(destination, &["allowed_host"])]
}

fn value_of(value: &FieldValue) -> Value {
    match value {
        FieldValue::Null => Value::Null,
        FieldValue::Bool(flag) => Value::Bool(*flag),
        FieldValue::Int(number) => Value::Num(*number as f64),
        FieldValue::Str(text) => Value::Str(text.clone()),
    }
}

fn values_of(reading: &Reading) -> HashMap<String, Value> {
    reading.iter().map(|(name, value)| (name.clone(), value_of(value))).collect()
}

fn doc_of(value: &FieldValue) -> Result<Doc, ProfileError> {
    Ok(match value {
        FieldValue::Null => Doc::Null,
        FieldValue::Bool(flag) => Doc::Bool(*flag),
        FieldValue::Int(number) => Doc::Int(i64::try_from(*number).map_err(|_| ProfileError(format!("{number} is not a value a reading holds")))?),
        FieldValue::Str(text) => Doc::Str(text.clone()),
    })
}

/// A quick screen, never the answer: the two steps of the core's decision (the system boundary, then the first rule
/// that holds) without the policy check `Policy::decide` also runs.
fn first_allows(policy: &Policy, reading: &Reading) -> bool {
    let values = values_of(reading);
    if system_boundary(&policy.graph, &values).is_some() {
        return false;
    }
    let edges = policy.graph.nodes.get(&policy.graph.start).map(|node| node.edges.as_slice()).unwrap_or(&[]);
    for (target, condition) in edges {
        if !is_deterministic(condition) {
            continue;
        }
        if let Ok(true) = eval_condition(condition, &values) {
            return target == "allow";
        }
    }
    false
}

/// True when the screen passes a reading and the core runs it: how the walk decides the representative reading of a
/// combination of classes.
fn reading_allowed(policy: &Policy, reading: &Reading) -> Result<bool, ProfileError> {
    if !first_allows(policy, reading) {
        return Ok(false);
    }
    let members: Vec<(String, Doc)> = reading.iter().map(|(name, value)| Ok((name.clone(), doc_of(value)?))).collect::<Result<_, ProfileError>>()?;
    let bytes = policy.reading_bytes(&members).map_err(ProfileError)?;
    Ok(policy.decide(&bytes).runs())
}

/// Whether an allow could still come first, and the names of the first rule left open. The screen fires the first rule
/// that holds, so the subtree can allow only if an allow rule that could hold comes before every rule that holds for
/// certain.
fn allow_possible(edges: &[(String, String)], reading: &Reading, unknown: &HashSet<String>) -> (bool, Vec<String>) {
    let values = values_of(reading);
    let mut open_names: Vec<String> = Vec::new();
    let mut opened = false;
    for (target, condition) in edges {
        let truth = partial_holds(condition, &values, unknown);
        if truth == Some(false) {
            continue;
        }
        if !opened && truth.is_none() {
            opened = true;
            open_names = condition_names(condition).into_iter().filter(|name| unknown.contains(name)).collect();
        }
        if target == "allow" {
            return (true, open_names);
        }
        if truth == Some(true) {
            return (false, open_names);
        }
    }
    (false, open_names)
}

/// The walk of one policy's reading domain by classes of values (`profile_search.union_of_needs`).
struct Walk<'a> {
    policy: &'a Policy,
    names: Vec<String>,
    position: HashMap<String, usize>,
    constant: BTreeMap<String, FieldValue>,
    groups: Vec<Vec<Vec<FieldValue>>>,
    need_order: Vec<String>,
    tools: Vec<String>,
    /// The class chosen for each name so far, as an index into its groups.
    chosen: Vec<Option<usize>>,
    found: Needs,
}

impl Walk<'_> {
    fn chosen_group(&self, name: &str) -> Option<&Vec<FieldValue>> {
        let at = *self.position.get(name)?;
        self.chosen[at].map(|group| &self.groups[at][group])
    }

    /// The full walk's reading of a combination: each field's first value, then the constants.
    fn representative(&self) -> Reading {
        let mut reading = self.constant.clone();
        for name in &self.names {
            if let Some(group) = self.chosen_group(name) {
                reading.insert(name.clone(), group[0].clone());
            }
        }
        reading
    }

    /// What the readings of the chosen classes need: the union over every product of their members.
    fn gave_of(&self) -> Needs {
        let mut gave = [false; WIDTH];
        let lists: Vec<(&String, &Vec<FieldValue>)> = self.need_order.iter().filter_map(|name| self.chosen_group(name).map(|group| (name, group))).collect();
        let mut counters = vec![0usize; lists.len()];
        loop {
            let mut reading = self.constant.clone();
            for ((name, group), at) in lists.iter().zip(&counters) {
                reading.insert((*name).clone(), group[*at].clone());
            }
            for (had, has) in gave.iter_mut().zip(reading_needs(&reading, &self.tools)) {
                *had = *had || has;
            }
            let mut place = lists.len();
            loop {
                if place == 0 {
                    return gave;
                }
                place -= 1;
                counters[place] += 1;
                if counters[place] < lists[place].1.len() {
                    break;
                }
                counters[place] = 0;
            }
        }
    }

    fn is_produced_here(&self) -> bool {
        let assigned: Vec<String> = self.names.iter().filter(|name| self.chosen_group(name).is_some()).cloned().collect();
        let groups: Vec<&[FieldValue]> = assigned.iter().filter_map(|name| self.chosen_group(name).map(Vec::as_slice)).collect();
        !unproduced(&assigned, &groups, &self.policy.domain)
    }

    fn visit(&mut self, gave: Option<Needs>, edges: &[(String, String)]) -> Result<(), ProfileError> {
        if !self.is_produced_here() {
            return Ok(());
        }
        let mut gave = gave;
        if gave.is_none() && self.need_order.iter().all(|name| self.chosen_group(name).is_some()) {
            gave = Some(self.gave_of());
        }
        if let Some(gave) = gave {
            if self.found.iter().zip(gave).all(|(had, has)| *had || !has) {
                return Ok(()); // nothing a reading below needs is still unknown
            }
        }
        let reading = self.representative();
        let unknown: HashSet<String> = self.names.iter().filter(|name| self.chosen_group(name).is_none()).cloned().collect();
        let (possible, open_names) = allow_possible(edges, &reading, &unknown);
        if !possible {
            return Ok(());
        }
        if unknown.is_empty() {
            if reading_allowed(self.policy, &reading)? {
                if let Some(gave) = gave {
                    for (had, has) in self.found.iter_mut().zip(gave) {
                        *had = *had || has;
                    }
                }
            }
            return Ok(());
        }
        let following = self
            .need_order
            .iter()
            .find(|name| self.chosen_group(name).is_none())
            .cloned()
            .or_else(|| open_names.first().cloned())
            .or_else(|| self.names.iter().find(|name| self.chosen_group(name).is_none()).cloned())
            .ok_or_else(|| ProfileError("the walk has no field left to assign".to_string()))?;
        let at = self.position[&following];
        for group in 0..self.groups[at].len() {
            self.chosen[at] = Some(group);
            self.visit(gave, edges)?;
            self.chosen[at] = None;
        }
        Ok(())
    }
}

/// (outside, outside write, network, model api, allowed host): the union over the allow set of what a reading needs,
/// every reading of the finite domain decided through the core. `read_also` are fields to walk that no rule reads.
pub fn needs_all(policy: &Policy, read_also: &[&str]) -> Result<Needs, ProfileError> {
    let walk = domain_classes(std::slice::from_ref(&policy.doc), &policy.domain, read_also, false)?;
    let edges: Vec<(String, String)> = policy.graph.nodes.get(&policy.graph.start).map(|node| node.edges.clone()).unwrap_or_default();
    let position: HashMap<String, usize> = walk.names.iter().cloned().enumerate().map(|(at, name)| (name, at)).collect();
    let need_order: Vec<String> = NEED_FIELDS.iter().filter(|name| position.contains_key(**name)).map(|name| name.to_string()).collect();
    let tools = policy.domain.categories.get("tool").cloned().unwrap_or_default();
    let mut state = Walk {
        policy,
        chosen: vec![None; walk.names.len()],
        names: walk.names,
        position,
        constant: walk.constant,
        groups: walk.groups,
        need_order,
        tools,
        found: [false; WIDTH],
    };
    state.visit(None, &edges)?;
    Ok(state.found)
}

/// The profile an image needs: the strictest one its allow set permits. `Role::Bash` is one allowed shell command
/// (never a proxy), `Role::Agent` the whole agent process tree.
pub fn compile_profile(image: &[u8], role: Role) -> Result<Profile, ProfileError> {
    let policy = Policy::new(image, agent_domain()).map_err(|failure| ProfileError(format!("the image does not load: {failure}")))?;
    // an image that reads an information point's evidence is built with that point (`agent.policy.Policy`), and the profile is
    // compiled from the image alone, so it does not load here
    if let Some(field) = policy.fields.iter().find_map(|name| catalog().get(name)) {
        return Err(ProfileError(format!(
            "the image does not load: policy:out-of-domain: the policy reads {}, which only the information point {} supplies, and that point is not bound",
            field.name, field.information_point
        )));
    }
    let agent_fields: &[&str] = if role == Role::Agent { &AGENT_FIELDS } else { &[] };
    for name in REQUIRED_FIELDS.iter().chain(agent_fields) {
        if !policy.fields.iter().any(|field| field == name) {
            return Err(ProfileError(format!("the image does not define {}, so its allow set cannot be projected", python_repr_text(name))));
        }
    }
    let [outside, outside_write, network, model, allowed] = needs_all(&policy, agent_fields)?;
    let mut profile = Profile::default();
    if role == Role::Agent {
        // the fixed mounts, and never the host network
        profile.net = if allowed { "proxy_allow" } else if model { "proxy_model" } else { "none" }.to_string();
    } else {
        if outside {
            profile.ro_mounts = vec!["/".to_string()];
        }
        profile.host_write = outside_write;
        profile.network = network;
    }
    profile.validate().map_err(|failure| ProfileError(failure.to_string()))?;
    Ok(profile)
}
