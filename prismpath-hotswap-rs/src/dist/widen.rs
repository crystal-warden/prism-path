// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The widening comparators of the artifacts a kind that can decide orders (spec-policy-distribution.md 9.4, W1),
//! the Rust twin of `prismpath.distribution.widening.compare_policies` and of the agent kind's `compare_hosts` and
//! `compare_zones`.
//!
//! `policy.core` is walked over the finite reading domain of the kind that builds it, a class at a time, and a
//! reading that moves up the order refuse, escalate, allow makes the staged policy larger. `egress.hosts` is larger
//! when a staged host is not in the active list, and `agent.zones` when a name the active file protects is gone.
//! An answer that cannot be reached is `CannotDecide`, which the machine treats as larger.

use super::pep::Comparison;
use super::ArtifactKind;
use std::collections::BTreeMap;
use super::DomainFn;
use crate::core_image::domain::FieldValue;
use crate::core_image::{domain_classes, DecisionKind, Policy};
use prismpath_rs::canon2::{self, Doc};
use std::collections::BTreeSet;

fn rank(kind: DecisionKind) -> u8 {
    match kind {
        DecisionKind::Refuse => 0,
        DecisionKind::Escalate => 1,
        DecisionKind::Allow => 2,
    }
}

fn doc_of(value: &FieldValue) -> Option<Doc> {
    Some(match value {
        FieldValue::Null => Doc::Null,
        FieldValue::Bool(flag) => Doc::Bool(*flag),
        FieldValue::Int(number) => Doc::Int(i64::try_from(*number).ok()?),
        FieldValue::Str(text) => Doc::Str(text.clone()),
    })
}

/// The policy a body is, built as the kind builds it: None when the kind gives no domain for it or the image is no
/// policy under that domain, which `kinds.kind_policy` raises for and the comparator holds as `cannot-decide`.
fn built(body: &[u8], domain_of: &DomainFn) -> Option<Policy> {
    Policy::new(body, domain_of(body).ok()?).ok()
}

fn sorted_fields(policy: &Policy) -> Vec<(String, Doc)> {
    let mut fields = match &policy.doc {
        Doc::Obj(members) => match members.iter().find(|(name, _)| name == "fields") {
            Some((_, Doc::Obj(fields))) => fields.clone(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    fields.sort_by(|left, right| left.0.cmp(&right.0));
    fields
}

/// W1 for `policy.core` (`widening.compare_policies`): walk the finite reading domain once for both images, a class
/// at a time, and find the first reading the staged policy treats more permissively. A combination the classifier
/// never gives is walked too, so a release that allows more there is larger. Two policies whose fields differ are
/// larger, and policies built under two domains cannot be compared.
pub fn compare_policies(active: &[u8], staged: &[u8], domain_of: &DomainFn) -> Comparison {
    if active == staged {
        return Comparison::NotLarger;
    }
    let (Some(old), Some(new)) = (built(active, domain_of), built(staged, domain_of)) else { return Comparison::CannotDecide };
    if sorted_fields(&old) != sorted_fields(&new) {
        return Comparison::Larger;
    }
    if new.domain.name != old.domain.name {
        return Comparison::CannotDecide;
    }
    walk(&old, &new)
}

fn walk(old: &Policy, new: &Policy) -> Comparison {
    let Ok(classes) = domain_classes(&[old.doc.clone(), new.doc.clone()], &old.domain, &[], true) else { return Comparison::CannotDecide };
    if classes.groups.iter().any(Vec::is_empty) {
        return Comparison::NotLarger;
    }
    let mut constant = Vec::new();
    for (name, value) in &classes.constant {
        let Some(doc) = doc_of(value) else { return Comparison::CannotDecide };
        constant.push((name.clone(), doc));
    }
    let mut chosen = vec![0usize; classes.names.len()];
    loop {
        let mut reading = constant.clone();
        for (position, name) in classes.names.iter().enumerate() {
            let Some(first) = classes.groups[position][chosen[position]].first().and_then(doc_of) else { return Comparison::CannotDecide };
            reading.push((name.clone(), first));
        }
        if rank(new.kind_of(&reading)) > rank(old.kind_of(&reading)) {
            return Comparison::Larger;
        }
        // the next combination, the last name moving fastest as `itertools.product` does
        let mut position = chosen.len();
        loop {
            if position == 0 {
                return Comparison::NotLarger;
            }
            position -= 1;
            chosen[position] += 1;
            if chosen[position] < classes.groups[position].len() {
                break;
            }
            chosen[position] = 0;
        }
    }
}

/// One member of a name list as Python's `frozenset` holds it: a bool is the int it equals, and a list or an
/// object has no hash.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Member {
    Null,
    Number(i64),
    Text(String),
}

fn members(items: &[Doc]) -> Option<BTreeSet<Member>> {
    items
        .iter()
        .map(|item| match item {
            Doc::Null => Some(Member::Null),
            Doc::Bool(flag) => Some(Member::Number(i64::from(*flag))),
            Doc::Int(number) => Some(Member::Number(*number)),
            Doc::Str(text) => Some(Member::Text(text.clone())),
            Doc::Arr(_) | Doc::Obj(_) => None,
        })
        .collect()
}

/// `egress.hosts` read as `_names(body, _host_list)`: a canon/2 array of texts.
fn host_names(body: &[u8]) -> Option<BTreeSet<Member>> {
    let Ok(Doc::Arr(items)) = canon2::read(body) else { return None };
    if !items.iter().all(|item| matches!(item, Doc::Str(_))) {
        return None;
    }
    members(&items)
}

/// `agent.zones` read as `_names(body, _protected)`: the `protected` list of a canon/2 object.
fn protected_names(body: &[u8]) -> Option<BTreeSet<Member>> {
    let Ok(Doc::Obj(fields)) = canon2::read(body) else { return None };
    let Some((_, Doc::Arr(items))) = fields.iter().find(|(name, _)| name == "protected") else { return None };
    members(items)
}

/// W1 for `egress.hosts` (`compare_hosts`): larger when a staged host is not in the active list.
pub fn compare_hosts(active: &[u8], staged: &[u8]) -> Comparison {
    match (host_names(active), host_names(staged)) {
        (Some(old), Some(new)) if new.is_subset(&old) => Comparison::NotLarger,
        (Some(_), Some(_)) => Comparison::Larger,
        _ => Comparison::CannotDecide,
    }
}

/// W1 for `agent.zones` (`compare_zones`): larger when a name the active file protects is gone. No file protects
/// nothing.
pub fn compare_zones(active: Option<&[u8]>, staged: Option<&[u8]>) -> Comparison {
    let read = |body: Option<&[u8]>| match body {
        None => Some(BTreeSet::new()),
        Some(body) => protected_names(body),
    };
    match (read(active), read(staged)) {
        (Some(old), Some(new)) if old.is_subset(&new) => Comparison::NotLarger,
        (Some(_), Some(_)) => Comparison::Larger,
        _ => Comparison::CannotDecide,
    }
}

// ------------------------------------------------------------------ V12: the comparison of a release

/// W1 for one artifact, with no kind to build a `policy.core` under: that artifact then compares only as unchanged
/// bytes. See `compare_artifact_in`.
pub fn compare_artifact(artifact: ArtifactKind, active: Option<&[u8]>, staged: Option<&[u8]>) -> Comparison {
    compare_artifact_in(artifact, active, staged, None)
}

/// W1 for one artifact (`widening.compare_artifact`). `policy.core` is walked over the reading domain `domain_of`
/// gives the bodies, and with none cannot be decided unless it is unchanged. `egress.hosts` is larger when a host is
/// added. `policy.ppt` and `gateway.routes` have no order, so any change is larger (section 9.4).
/// `policy.spiral`, `sandbox.profile` and `net.edge` follow the policy of their release and are held to it
/// elsewhere (C2, `dist:derived-mismatch`), so they are not larger. Any other artifact compares only as unchanged
/// bytes here, so a change of one cannot be decided, which counts as larger.
pub fn compare_artifact_in(artifact: ArtifactKind, active: Option<&[u8]>, staged: Option<&[u8]>, domain_of: Option<&DomainFn>) -> Comparison {
    if matches!(artifact, ArtifactKind::PolicySpiral | ArtifactKind::SandboxProfile | ArtifactKind::NetEdge) {
        return Comparison::NotLarger;
    }
    let (Some(active), Some(staged)) = (active, staged) else {
        return if staged.is_some() { Comparison::Larger } else { Comparison::NotLarger };
    };
    match (active == staged, artifact) {
        // the hosts comparator reads both bodies even when they are the same bytes, as Python's does
        (_, ArtifactKind::EgressHosts) => compare_hosts(active, staged),
        (true, _) => Comparison::NotLarger,
        (false, ArtifactKind::PolicyPpt | ArtifactKind::GatewayRoutes) => Comparison::Larger,
        (false, ArtifactKind::PolicyCore) => domain_of.map_or(Comparison::CannotDecide, |domain_of| compare_policies(active, staged, domain_of)),
        (false, _) => Comparison::CannotDecide,
    }
}

/// W1 for a whole release, trust kinds left out. None for `active` is no policy, and any release is larger than
/// that. Larger when one artifact is, and not decided when one is not and none is larger.
pub fn compare_release(active: Option<&BTreeMap<ArtifactKind, Vec<u8>>>, staged: &BTreeMap<ArtifactKind, Vec<u8>>) -> Comparison {
    let Some(active) = active else { return Comparison::Larger };
    let run = |bodies: &BTreeMap<ArtifactKind, Vec<u8>>| -> BTreeMap<ArtifactKind, Vec<u8>> {
        bodies.iter().filter(|(artifact, _)| !artifact.is_trust()).map(|(artifact, body)| (*artifact, body.clone())).collect()
    };
    let (active, staged) = (run(active), run(staged));
    if active == staged {
        return Comparison::NotLarger;
    }
    let mut answer = Comparison::NotLarger;
    for (artifact, body) in &staged {
        match compare_artifact(*artifact, active.get(artifact).map(Vec::as_slice), Some(body)) {
            Comparison::Larger => return Comparison::Larger,
            Comparison::CannotDecide => answer = Comparison::CannotDecide,
            Comparison::NotLarger => {}
        }
    }
    answer
}
