// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The `gateway` target kind of policy distribution (`prismpath/gateway/dist_kind.py`, spec-policy-distribution.md
//! section 3). A release is its `policy.core` and its `gateway.routes`, and any change of the route table is larger
//! (9.4), so it needs a widening statement.
//!
//! This is the kind's row: the readers and comparators of `gateway.routes`, `identity.bundle`, `identity.map`,
//! `identity.enrollment` and `identity.binding`, the domain the kind is built with (CL4, P4), the check of a gateway's
//! `policy.core` (V11), and what a release carries (ID3, section 13.3). A release whose policy reads `workload` carries
//! `identity.bundle` and `identity.map` and one whose policy does not carries neither. A release whose policy reads
//! `agent` carries `identity.enrollment` and `identity.binding` and one whose policy does not carries neither.

use super::{agents, identity};
use crate::core_image::{self, Policy, ReadingDomain};
use crate::dist::pep::Comparison;
use crate::dist::verify::PepView;
use crate::dist::{Artifact, ArtifactKind, Meta, Refused, Target, AUTHORITY, BAD_FORMAT, INCOMPLETE, NOT_CANONICAL, TRUST_BOUND};
use crate::dist::envelope::Envelope;
use prismpath_rs::canon2;
use prismpath_rs::reading::http::Routes;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The artifacts a gateway needs before it commits (C2), those it needs only when the release says so, and the trust
/// kinds its machine applies.
pub const NEEDS: [&str; 2] = ["policy.core", "gateway.routes"];
pub const WHEN_DECLARED: [&str; 4] = ["identity.bundle", "identity.map", "identity.enrollment", "identity.binding"];

/// The category fields of the reading and the classes each takes, which are the reading's (`http_request.py`).
pub const METHOD_CLASSES: [&str; 5] = ["read", "write", "delete", "other", "unknown"];
pub const BODY_CLASSES: [&str; 5] = ["none", "small", "large", "oversize", "unknown"];
pub const CONTENT_CLASSES: [&str; 6] = ["none", "json", "form", "text", "other", "unknown"];
pub const QUERY_CLASSES: [&str; 3] = ["none", "present", "unknown"];
pub const GRANT_STATES: [&str; 4] = ["none", "valid", "invalid", "expired"];
/// The seven fields of the reading, and the two a policy may add.
pub const FIELDS: [&str; 7] = ["http_reading_version", "method_class", "path_class", "body_class", "content_class", "query", "grant"];
pub const OPTIONAL_FIELDS: [&str; 2] = [identity::FIELD, agents::FIELD];
pub const READING_VERSION: i64 = 1;

/// Whether a policy with these fields decides the gateway's reading: the seven, with or without `workload` and with or
/// without `agent`.
pub fn fields_ok(fields: &[String]) -> bool {
    let held: BTreeSet<&str> = fields.iter().map(String::as_str).collect();
    held.len() == fields.len() && FIELDS.iter().all(|name| held.contains(name)) && held.iter().all(|name| FIELDS.contains(name) || OPTIONAL_FIELDS.contains(name))
}

/// Every field a gateway's reading can give, the seven and the two a policy may add (CL4).
pub fn all_fields() -> Vec<&'static str> {
    FIELDS.iter().chain(OPTIONAL_FIELDS.iter()).copied().collect()
}

/// The reading domain of a gateway (9.4): the classes of each category its reading gives, and none for `path_class`,
/// `workload` and `agent`, whose classes are the owner's.
pub fn domain() -> ReadingDomain {
    let categories: BTreeMap<String, Vec<String>> = [
        ("method_class", METHOD_CLASSES.as_slice()),
        ("body_class", BODY_CLASSES.as_slice()),
        ("content_class", CONTENT_CLASSES.as_slice()),
        ("query", QUERY_CLASSES.as_slice()),
        ("grant", GRANT_STATES.as_slice()),
    ]
    .into_iter()
    .map(|(name, classes)| (name.to_string(), classes.iter().map(|class| class.to_string()).collect()))
    .collect();
    ReadingDomain::new("gateway", categories)
}

/// CL4, P4: the domain a gateway PEP is built with, as the document its anchor and ceilings state.
pub fn domain_document() -> Value {
    let categories = domain().categories;
    serde_json::json!({"kind": "gateway", "fields": FIELDS, "categories": categories})
}

/// E2: the canon/2 value of `body` read strictly. `document:not-canonical` for canon/2 in another spelling,
/// `dist:bad-format` for anything that is not canon/2.
pub fn load_canonical(body: &[u8], what: &str) -> Result<Value, Refused> {
    canon2::read(body).map(|doc| doc.to_json()).map_err(|error| {
        if error.rule() == "not-canonical" {
            Refused::new(NOT_CANONICAL, format!("the {what} is not its canonical spelling"))
        } else {
            Refused::new(BAD_FORMAT, format!("the {what} is not canon/2 ({})", error.rule()))
        }
    })
}

// ------------------------------------------------------------------ the gateway's artifacts

/// `gateway.routes`: a route table in canon/2 bytes, read by `Routes::from_doc` and spelled as `Routes::canonical` spells
/// it, so one table is one body.
pub fn read_routes(body: &[u8]) -> Result<Routes, Refused> {
    let doc = load_canonical(body, "gateway.routes")?;
    let routes = Routes::from_doc(&doc).map_err(|why| Refused::new(BAD_FORMAT, format!("gateway.routes is not a route table ({why})")))?;
    if routes.canonical() != body {
        return Err(Refused::new(BAD_FORMAT, "gateway.routes is not the table's canonical spelling"));
    }
    Ok(routes)
}

/// `identity.bundle` (section 13.1, ID1): each trust domain to its sorted base64 CA certificates.
pub fn read_identity_bundle(body: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Refused> {
    let doc = load_canonical(body, "identity.bundle")?;
    identity::bundle_doc(&doc).map_err(|why| Refused::new(BAD_FORMAT, format!("identity.bundle is not a trust bundle ({why})")))
}

/// `identity.map` (section 13.1, ID2): SPIFFE ID patterns to classes, in order.
pub fn read_identity_map(body: &[u8]) -> Result<Vec<identity::Entry>, Refused> {
    let doc = load_canonical(body, "identity.map")?;
    identity::map_doc(&doc).map_err(|why| Refused::new(BAD_FORMAT, format!("identity.map is not an identity map ({why})")))
}

/// `identity.enrollment` (section 13.3).
pub fn read_agent_enrollment(body: &[u8]) -> Result<agents::Enrollment, Refused> {
    let doc = load_canonical(body, "identity.enrollment")?;
    agents::enrollment_doc(&doc).map_err(|why| Refused::new(BAD_FORMAT, format!("identity.enrollment is not an agent enrollment ({why})")))
}

/// `identity.binding` (section 13.3).
pub fn read_agent_binding(body: &[u8]) -> Result<agents::Binding, Refused> {
    let doc = load_canonical(body, "identity.binding")?;
    agents::binding_doc(&doc).map_err(|why| Refused::new(BAD_FORMAT, format!("identity.binding is not an agent binding ({why})")))
}

// ------------------------------------------------------------------ the kind's row of the tables (section 3)

/// The row of the gateway in the target table: a gateway release is its `policy.core` and its `gateway.routes`, with the
/// identity kinds its policy reads, and it can decide whether a release is larger (W1).
pub fn target_row() -> Target {
    Target {
        needs: &[ArtifactKind::PolicyCore, ArtifactKind::GatewayRoutes],
        decides: true,
        compares: &[],
        when_declared: &[ArtifactKind::IdentityBundle, ArtifactKind::IdentityMap, ArtifactKind::IdentityEnrollment, ArtifactKind::IdentityBinding],
        applies: &[ArtifactKind::TrustWidening, ArtifactKind::TrustRevocation, ArtifactKind::TrustRotation, ArtifactKind::TrustController],
        body_bound: crate::dist::envelope::MAX_BODY,
        trust_bound: TRUST_BOUND,
        expiry_hold: false,
    }
}

/// The row of one of the gateway's artifacts: its `meta` and the check of V11, which is the artifact's own reader.
pub fn artifact_row(artifact: ArtifactKind) -> Artifact {
    let side: crate::dist::MetaReader = |doc| prismpath_rs::canon2::codec::from_doc(doc).map(Meta::SealedSide);
    let plain: crate::dist::MetaReader = |doc| prismpath_rs::canon2::codec::from_doc(doc).map(|_: crate::dist::NoMeta| Meta::None);
    let reads = |check: crate::dist::Check, meta: crate::dist::MetaReader| Artifact { meta, check: Some(check), role: AUTHORITY };
    match artifact {
        ArtifactKind::GatewayRoutes => reads(|_: &Envelope, body: &[u8], _: &PepView| read_routes(body).err().map(|refused| refused.cause.to_string()), side),
        ArtifactKind::IdentityBundle => reads(|_: &Envelope, body: &[u8], _: &PepView| read_identity_bundle(body).err().map(|refused| refused.cause.to_string()), side),
        ArtifactKind::IdentityMap => reads(|_: &Envelope, body: &[u8], _: &PepView| read_identity_map(body).err().map(|refused| refused.cause.to_string()), side),
        ArtifactKind::IdentityEnrollment => reads(|_: &Envelope, body: &[u8], _: &PepView| read_agent_enrollment(body).err().map(|refused| refused.cause.to_string()), plain),
        _ => reads(|_: &Envelope, body: &[u8], _: &PepView| read_agent_binding(body).err().map(|refused| refused.cause.to_string()), plain),
    }
}

// ------------------------------------------------------------------ the comparators (W1)

/// W1 for `identity.enrollment`: not larger when every staged key is an active one for the same agent with an `expires`
/// no later, and every key the active one revokes the staged one revokes too.
pub fn compare_enrollments(active: &[u8], staged: &[u8]) -> Comparison {
    let (Ok(old), Ok(new)) = (read_agent_enrollment(active), read_agent_enrollment(staged)) else { return Comparison::CannotDecide };
    let held = old.by_key();
    for (key, entry) in new.by_key() {
        match held.get(&key) {
            Some(before) if before.name == entry.name && entry.expires <= before.expires => {}
            _ => return Comparison::Larger,
        }
    }
    if old.revoked.is_subset(&new.revoked) {
        Comparison::NotLarger
    } else {
        Comparison::Larger
    }
}

/// W1 for `identity.binding`: not larger when every agent holds only roles it held, every role binds only (route class,
/// secret) pairs it bound, and every secret kept goes in the header it went in.
pub fn compare_bindings(active: &[u8], staged: &[u8]) -> Comparison {
    let (Ok(old), Ok(new)) = (read_agent_binding(active), read_agent_binding(staged)) else { return Comparison::CannotDecide };
    let roles_widen = new.agents.iter().any(|(agent, roles)| {
        let held: BTreeSet<&String> = old.agents.get(agent).map(|held| held.iter().collect()).unwrap_or_default();
        !roles.iter().all(|role| held.contains(role))
    });
    let pairs_widen = new.roles_of.iter().any(|(role, pairs)| {
        let held: BTreeSet<&(String, String)> = old.roles_of.get(role).map(|held| held.iter().collect()).unwrap_or_default();
        !pairs.iter().all(|pair| held.contains(pair))
    });
    let headers_move = new.secrets.iter().any(|(name, header)| old.secrets.get(name) != Some(header));
    if roles_widen || pairs_widen || headers_move {
        Comparison::Larger
    } else {
        Comparison::NotLarger
    }
}

/// W1 for `gateway.routes`: any change is larger, because a path that loses its route reads as another class.
pub fn compare_routes(active: &[u8], staged: &[u8]) -> Comparison {
    if active == staged {
        Comparison::NotLarger
    } else {
        Comparison::Larger
    }
}

/// W1 for `identity.bundle` (ID7): not larger when the staged bundle only removes CAs or trust domains.
pub fn compare_bundles(active: &[u8], staged: &[u8]) -> Comparison {
    let (Ok(old), Ok(new)) = (read_identity_bundle(active), read_identity_bundle(staged)) else { return Comparison::CannotDecide };
    let only_removes = new.iter().all(|(domain, authorities)| old.get(domain).is_some_and(|held| authorities.iter().all(|one| held.contains(one))));
    if only_removes {
        Comparison::NotLarger
    } else {
        Comparison::Larger
    }
}

/// W1 for `identity.map` (ID7): not larger only when the staged entries are the active ones with some taken out, in the
/// same order, and no entry taken out overlaps an entry kept after it.
pub fn compare_maps(active: &[u8], staged: &[u8]) -> Comparison {
    let (Ok(old), Ok(new)) = (read_identity_map(active), read_identity_map(staged)) else { return Comparison::CannotDecide };
    let (mut kept, mut at) = (Vec::new(), 0);
    for (index, entry) in old.iter().enumerate() {
        if at < new.len() && new[at] == *entry {
            kept.push(index);
            at += 1;
        }
    }
    if at != new.len() {
        return Comparison::Larger; // an entry that is not one of the active ones, in its order
    }
    let removed = (0..old.len()).filter(|index| !kept.contains(index));
    for gone in removed {
        if kept.iter().any(|later| *later > gone && old[gone].overlaps(&old[*later])) {
            return Comparison::Larger; // an ID the removed entry classed would take a later class
        }
    }
    Comparison::NotLarger
}

// ------------------------------------------------------------------ the kind

/// V11 for a gateway's `policy.core`: the check every kind runs, in the gateway's own domain, and then the fields of the
/// gateway's reading, the seven or the seven with `workload` and `agent` (which the gateway holds when it loads a
/// policy). A policy with any other field decides no request, so it is `policy:out-of-domain`, as a field outside the
/// gateway's reading is a resource nobody accounted for (9.4). The ceiling's scope check of a PEP that holds an install
/// part is not made here (DIVERGENCES.md).
pub fn check_policy_core(body: &[u8], policy_sha256: &str) -> Option<String> {
    // the core reads the body as it came, before the policy strips the one line feed a file may end with
    if let Some(refusal) = core_image::core_policy::load_policy(body) {
        return Some(refusal.cause.to_string());
    }
    if let Some(cause) = core_image::policy_cause(body, &domain()) {
        return Some(cause.to_string());
    }
    if crate::sha256_hex(body) != policy_sha256 {
        return prismpath_rs::causes::name(prismpath_rs::causes::IMAGE_SHA256_MISMATCH).map(str::to_string);
    }
    let declared = canon2::read(body).ok().and_then(|doc| doc.to_json()["fields"].as_object().map(|fields| fields.keys().cloned().collect::<Vec<String>>()));
    match declared {
        Some(fields) if fields_ok(&fields) => None,
        _ => prismpath_rs::causes::name(prismpath_rs::causes::POLICY_OUT_OF_DOMAIN).map(str::to_string),
    }
}

/// V11 of a `policy.core` on any kind: a gateway's is checked in its own domain, and a kind that decides in another domain
/// has its own check where its enforcement point is built.
pub fn check_policy_core_of(envelope: &Envelope, body: &[u8], pep: &PepView) -> Option<String> {
    match pep.kind.kind() {
        crate::dist::TargetKind::Gateway => check_policy_core(body, envelope.policy_sha256.as_str()),
        _ => None,
    }
}

/// The policy a gateway decides with, built from `image` under its domain.
pub fn policy_of(image: &[u8]) -> Result<Policy, core_image::PolicyError> {
    Policy::new(image, domain())
}

/// ID3 at commit: None when the identity artifacts of `bodies` agree with the policy, else `dist:incomplete`. The bodies
/// themselves were read by their own checks (V11).
pub fn identity_refusal(policy_body: &[u8], bodies: &BTreeMap<String, Vec<u8>>) -> Option<&'static str> {
    let Ok(policy) = policy_of(policy_body) else { return None }; // the policy's own check refuses it
    let reads = policy.fields.iter().any(|name| name == identity::FIELD);
    let held = [bodies.contains_key("identity.bundle"), bodies.contains_key("identity.map")];
    if held != [reads, reads] {
        return Some(INCOMPLETE);
    }
    if reads {
        let domains = match read_identity_bundle(&bodies["identity.bundle"]) {
            Ok(domains) => domains,
            Err(refused) => return Some(refused.cause),
        };
        let entries = match read_identity_map(&bodies["identity.map"]) {
            Ok(entries) => entries,
            Err(refused) => return Some(refused.cause),
        };
        if entries.iter().any(|entry| !domains.contains_key(&entry.domain)) {
            return Some(INCOMPLETE);
        }
    }
    None
}

/// Section 13.3: None when the agent artifacts of `bodies` agree with the policy, else `dist:incomplete`. Both are there
/// exactly when the policy reads `agent`, every agent the binding names is enrolled, and every route class it names is
/// one the release's route table gives.
pub fn agent_refusal(policy_body: &[u8], bodies: &BTreeMap<String, Vec<u8>>) -> Option<&'static str> {
    let Ok(policy) = policy_of(policy_body) else { return None };
    let reads = policy.fields.iter().any(|name| name == agents::FIELD);
    let held = [bodies.contains_key("identity.enrollment"), bodies.contains_key("identity.binding")];
    if held != [reads, reads] {
        return Some(INCOMPLETE);
    }
    if reads {
        let enrollment = match read_agent_enrollment(&bodies["identity.enrollment"]) {
            Ok(enrollment) => enrollment,
            Err(refused) => return Some(refused.cause),
        };
        let binding = match read_agent_binding(&bodies["identity.binding"]) {
            Ok(binding) => binding,
            Err(refused) => return Some(refused.cause),
        };
        let routes = match bodies.get("gateway.routes").map(|body| read_routes(body)) {
            Some(Ok(routes)) => Some(routes),
            Some(Err(refused)) => return Some(refused.cause),
            None => None,
        };
        let enrolled = enrollment.names();
        if !binding.agents.keys().all(|name| enrolled.contains(name.as_str())) {
            return Some(INCOMPLETE);
        }
        let named: BTreeSet<&str> = routes.as_ref().map(|routes| routes.entries().iter().map(|(_, _, name)| name.as_str()).collect()).unwrap_or_default();
        if routes.is_none() || !binding.routes().is_subset(&named) {
            return Some(INCOMPLETE);
        }
    }
    None
}

/// The side files of a manifest a gateway release is made from, and the artifact each one's bytes are (SPEC.md section 10).
pub const MANIFEST_INPUTS: [(&str, &str); 3] = [("routes", "gateway.routes"), ("identity_bundle", "identity.bundle"), ("identity_map", "identity.map")];

/// The bodies of a gateway release from a verified manifest: its `policy.core` (the compiled image), its
/// `gateway.routes`, and its `identity.bundle` and `identity.map`. A gateway has no route table to fall back on, so a
/// manifest that names none is refused, and the identity files are held to ID3 as the adapter holds them at commit.
pub fn derive(image: &[u8], files: &BTreeMap<String, Vec<u8>>) -> Result<BTreeMap<String, Vec<u8>>, Refused> {
    let Some(routes) = files.get("routes") else {
        return Err(Refused::new(BAD_FORMAT, "a gateway release needs its route table, and the manifest names no policy.routes"));
    };
    let mut bodies = BTreeMap::from([("policy.core".to_string(), image.to_vec()), ("gateway.routes".to_string(), routes.clone())]);
    read_routes(routes)?;
    for (key, artifact) in [("identity_bundle", "identity.bundle"), ("identity_map", "identity.map")] {
        if let Some(body) = files.get(key) {
            bodies.insert(artifact.to_string(), body.clone());
        }
    }
    if let Some(body) = bodies.get("identity.bundle") {
        read_identity_bundle(body)?;
    }
    if let Some(body) = bodies.get("identity.map") {
        read_identity_map(body)?;
    }
    if let Some(cause) = identity_refusal(image, &bodies) {
        return Err(Refused::new(cause, "the identity files are named exactly when the policy reads workload, and the map names only trust domains the bundle holds (ID3)"));
    }
    if agent_refusal(image, &bodies).is_some() {
        return Err(Refused::new(INCOMPLETE, "a policy that reads agent is released with its identity.enrollment and identity.binding, which a manifest does not name (section 13.3)"));
    }
    Ok(bodies)
}

/// AF9 for a gateway floor rule whose `path_class` is tested for equality: it tests `path_class` and `method_class` for
/// equality, never `other` or `unknown`. None when it is narrow. `equal` is what the rule tests for equality.
pub fn floor_rule_problem(equal: &BTreeMap<String, String>) -> Option<&'static str> {
    let path_class = equal.get("path_class").map(String::as_str);
    let method_class = equal.get("method_class").map(String::as_str);
    if matches!(path_class, Some("other" | "unknown")) || matches!(method_class, None | Some("other" | "unknown")) {
        return Some("a gateway floor rule tests `path_class` and `method_class` for equality, never `other` or `unknown`");
    }
    None
}
