// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The artifact checks of V11 that read a body with the core's or the table's own code: `policy.ppt`, `policy.spiral`
//! and `policy.core` (spec-policy-distribution.md 9.4, CL4, the Rust twin of `prismpath.distribution.kinds`), and the
//! reading domain a PEP's kind gives the last.

use super::envelope::Envelope;
use super::verify::PepView;
use super::{ArtifactKind, Hex64, Meta, BAD_FORMAT};
use crate::core_image::{self, core_policy, policy_cause, ReadingDomain};
use std::fmt;

/// V11: a `policy.core` body whose SHA-256 is not the envelope's `policy_sha256`.
pub const IMAGE_SHA_MISMATCH: &str = "image:sha256-mismatch";
/// V11, 9.4: a `policy.core` that reads a value, or names a field, the reading of its PEP's kind never gives.
pub const OUT_OF_DOMAIN: &str = "policy:out-of-domain";

/// What a PEP's kind builds its policy under: the reading domain of the `policy.core` body it is given
/// (`kinds.kind_policy`), or the cause when the kind has none to give. An `agent` PEP's depends on the
/// information points the body's fields name, so the body is the argument.
/// The function a kind gives for the domain of a body: the domain, or the cause when it has none to give.
pub type DomainFn = dyn Fn(&[u8]) -> Result<ReadingDomain, &'static str> + Send + Sync;

#[derive(Clone)]
pub struct DomainOf(pub std::sync::Arc<DomainFn>);

impl fmt::Debug for DomainOf {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DomainOf")
    }
}

impl PartialEq for DomainOf {
    fn eq(&self, other: &DomainOf) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

/// `policy.core` (V11): the image loads as the core reads it, with the core's own cause when it does not, every
/// value a rule names is inside the reading domain of the policy the PEP's own kind builds from it
/// (`policy:out-of-domain`, 9.4), its SHA-256 is the envelope's `policy_sha256`, and on a PEP with an install
/// part its grammar is inside the scope the held ceiling states (CL4). A PEP that supplies no domain has no
/// reading to check the policy against, so the body is `dist:bad-format`, as a Python process with no kind
/// registered refuses it.
pub fn check_policy_core(envelope: &Envelope, body: &[u8], pep: &PepView) -> Option<String> {
    if let Some(refused) = core_policy::load_policy(body) {
        return Some(refused.cause.to_string());
    }
    let Some(domain_of) = pep.domain.as_ref() else { return Some(BAD_FORMAT.to_string()) };
    let domain = match (domain_of.0)(body) {
        Ok(domain) => domain,
        Err(cause) => return Some(cause.to_string()),
    };
    if let Some(cause) = policy_cause(body, &domain) {
        return Some(cause.to_string());
    }
    if Hex64::of(body) != envelope.policy_sha256 {
        return Some(IMAGE_SHA_MISMATCH.to_string());
    }
    let ceiling = pep.install.as_ref()?.ceiling.as_ref()?.bodies.get(&super::install::AsName::Artifact(ArtifactKind::PolicyCore));
    core_image::scope::out_of_scope(body, ceiling.map(Vec::as_slice)).then(|| OUT_OF_DOMAIN.to_string())
}

fn first_cause(reasons: &[String]) -> Option<String> {
    reasons.first().map(|reason| crate::reason_name(reason).to_string())
}

/// `policy.ppt` on a target that reads `meta` (V11): `validate_image`, the signed counts, the recomputed
/// WCET, the packing profile, and the qualification envelope gate the PEP holds, each with its existing
/// cause. The members' forms were read at V4 (E11), so no check here meets another form.
pub fn check_policy_ppt(envelope: &Envelope, body: &[u8], pep: &PepView) -> Option<String> {
    let Meta::PolicyPpt(ppt) = envelope.form().artifact_form() else {
        return Some(BAD_FORMAT.to_string());
    };
    let meta = serde_json::to_value(ppt).expect("a policy.ppt meta is a JSON object");
    let (ok, reasons) = crate::validate_image(body, None);
    if !ok {
        return first_cause(&reasons);
    }
    if let Some(cause) = first_cause(&crate::check_counts(&meta, body)) {
        return Some(cause);
    }
    if ppt.packing.as_ref().is_some_and(|packing| packing.profile.as_str() != "spiral") {
        return Some("packing:unknown-profile".to_string());
    }
    let Some(qualification) = &pep.qualification else {
        return Some("envelope:missing".to_string());
    };
    let signed = serde_json::json!({"envelope_id": meta["qualification"], "fields": meta["fields"]});
    let (ok, reasons) = crate::check_envelope(&signed, body, qualification);
    if ok {
        None
    } else {
        first_cause(&reasons)
    }
}

/// `policy.spiral` has no check of its own when it is verified. Its SHA-256 is held against the
/// `sidecar_sha256` of the staged `policy.ppt` envelope's `meta.packing` when the release commits (C2),
/// with `spiral:sidecar-missing` and `spiral:sidecar-hash-mismatch`, by the host.
pub fn check_policy_spiral(_envelope: &Envelope, _body: &[u8], _pep: &PepView) -> Option<String> {
    None
}

/// The V11 check of a `policy.core` body for the PEP's kind. A gateway checks the policy under its own reading and fields
/// (`gateway::kind::check_policy_core_of`), and every other kind under the reading domain its adapter supplies.
pub fn check_policy_core_of_kind(envelope: &Envelope, body: &[u8], pep: &PepView) -> Option<String> {
    match pep.kind.kind() {
        super::TargetKind::Gateway => crate::gateway::kind::check_policy_core_of(envelope, body, pep),
        _ => check_policy_core(envelope, body, pep),
    }
}
