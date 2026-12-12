// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The V11 check of `policy.core` (spec-policy-distribution.md 9.4, CL4) held to the Python reference. The
//! `policy:out-of-domain` family of the distribution corpus (case 323) is decided through `check_policy_core` with
//! the reading domain each case's kind builds (`core_image.json`), and the rest of the check, the image the core
//! refuses, the hash, the missing domain and the scope a held ceiling states, each has its own test.
//!
//! The Rust host PEP admits no `policy.core`, and the verifier cannot describe an `agent` or `gateway` PEP, so these
//! cases are replayed here against the check itself, and `distribution.json` still marks them `P`.

use prismpath_hotswap_rs::core_image::scope::out_of_scope;
use prismpath_hotswap_rs::core_image::ReadingDomain;
use prismpath_hotswap_rs::dist::envelope::{self as env, Envelope};
use prismpath_hotswap_rs::dist::install::{AsName, InstallSet, SetKind};
use prismpath_hotswap_rs::dist::verify::{InstallView, PepView};
use prismpath_hotswap_rs::dist::{check_policy_core, ArtifactKind, DomainOf, TargetKind, BAD_FORMAT, IMAGE_SHA_MISMATCH, OUT_OF_DOMAIN};
use serde_json::{json, Value};
use std::sync::Arc;

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read the fixture")).expect("parse the fixture")
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex text")).expect("hex")
}

fn domain_named(name: &str) -> ReadingDomain {
    ReadingDomain::from_json(&fixture("core_image.json")["domains"][name]).expect("a domain of the corpus reads")
}

fn view_with(domain: Option<ReadingDomain>) -> PepView {
    let mut view = PepView::new(TargetKind::Host, "host/demo").expect("a host view");
    view.domain = domain.map(|domain| DomainOf(Arc::new(move |_body: &[u8]| Ok(domain.clone()))));
    view
}

fn envelope_of(case: &Value) -> Envelope {
    let sealed = unhex(&case["sealed"]);
    let (envelope_bytes, _) = env::unseal(&sealed).expect("the case's container reads");
    env::read(envelope_bytes).expect("the case's envelope reads")
}

fn cases_323() -> Vec<Value> {
    let distribution = fixture("distribution.json");
    distribution["cases"].as_array().unwrap().iter().filter(|case| case["case"] == 323).cloned().collect()
}

#[test]
fn the_out_of_domain_family_of_case_323_is_checked_in_each_kinds_own_domain() {
    let corpus = fixture("core_image.json");
    let adapter_checked: Vec<&str> = corpus["adapter_checked"].as_array().unwrap().iter().map(|name| name.as_str().unwrap()).collect();
    let mut decided = 0;
    for case in cases_323() {
        let name = case["name"].as_str().unwrap();
        let row = &corpus["distribution"][name];
        let view = view_with(Some(domain_named(row["domain"].as_str().unwrap())));
        let cause = check_policy_core(&envelope_of(&case), &unhex(&case["body"]), &view);
        assert_eq!(json!(cause), row["cause"], "{name}");
        // the gateway's own field check gives the one the core image does not, which is the adapter's
        if !adapter_checked.contains(&name) {
            assert_eq!(json!(cause), case["expect"]["cause"], "{name}");
            decided += 1;
        }
    }
    assert_eq!(decided, 4);
}

#[test]
fn a_kind_that_gives_no_domain_has_nothing_to_check_the_policy_against() {
    let case = &cases_323()[0];
    assert_eq!(check_policy_core(&envelope_of(case), &unhex(&case["body"]), &view_with(None)).as_deref(), Some(BAD_FORMAT));
}

#[test]
fn the_core_refuses_an_image_before_the_domain_is_asked() {
    let case = &cases_323()[0];
    let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = asked.clone();
    let mut view = view_with(None);
    view.domain = Some(DomainOf(Arc::new(move |_body: &[u8]| {
        seen.store(true, std::sync::atomic::Ordering::SeqCst);
        Err(BAD_FORMAT)
    })));
    let cause = check_policy_core(&envelope_of(case), b"not a policy", &view).expect("refused");
    assert_ne!(cause, BAD_FORMAT);
    assert!(!asked.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn a_body_that_is_not_the_envelopes_policy_hash_is_refused() {
    let case = &cases_323()[0];
    let mut body: Value = serde_json::from_slice(&unhex(&case["body"])).unwrap();
    body["fields"]["cc_engine_agreement"] = json!("int min=0 max=62");
    let changed = prismpath_rs::canon2::write_json(&body).unwrap();
    let view = view_with(Some(domain_named("agent+contextcloud")));
    assert_eq!(check_policy_core(&envelope_of(case), &changed, &view).as_deref(), Some(IMAGE_SHA_MISMATCH));
}

fn core_with(fields: Value) -> Vec<u8> {
    prismpath_rs::canon2::write_json(&json!({"fields": fields, "format": "prismpath.core/1", "rules": []})).unwrap()
}

#[test]
fn a_policy_inside_the_ceilings_grammar_is_in_scope_and_one_outside_it_is_not() {
    let ceiling = core_with(json!({"level": "int min=0 max=10", "kind": "category", "wide": "fixed scale=100 rounding=floor min=0 max=500 unit=mm"}));
    let inside = |fields: Value| !out_of_scope(&core_with(fields), Some(&ceiling));
    assert!(inside(json!({"level": "int min=2 max=9"})), "bounds inside the ceiling's");
    assert!(inside(json!({"level": "int min=0 max=10", "kind": "category"})));
    assert!(inside(json!({"wide": "fixed scale=100 rounding=floor min=1 max=2 unit=mm"})));
    assert!(!inside(json!({"level": "int min=0 max=11"})), "a bound past the ceiling's");
    assert!(!inside(json!({"level": "int min=-1 max=5"})));
    assert!(!inside(json!({"other": "bool"})), "a field the ceiling does not define");
    assert!(!inside(json!({"kind": "bool"})), "a field defined as another kind");
    assert!(!inside(json!({"level": "int min=0 max=5 absent=allowed"})), "absence the ceiling does not allow");
    assert!(!inside(json!({"wide": "fixed scale=10 rounding=floor min=1 max=2 unit=mm"})), "another scale");
    assert!(!inside(json!({"wide": "fixed scale=100 rounding=floor min=1 max=2 unit=cm"})), "another unit");
    assert!(!inside(json!({"wide": "fixed scale=100 rounding=floor min=1 max=2"})), "no unit where the ceiling has one");
    assert!(!out_of_scope(&core_with(json!({"anything": "bool"})), None), "no ceiling body states no scope");
}

#[test]
fn a_held_ceiling_that_holds_a_policy_core_bounds_the_check() {
    let case = &cases_323()[0];
    let envelope = envelope_of(case);
    let body = unhex(&case["body"]);
    let mut view = view_with(Some(domain_named("agent+contextcloud")));
    let mut held = |ceiling: Vec<u8>| {
        let mut set = InstallSet::of(SetKind::Ceiling, &envelope);
        set.bodies.insert(AsName::Artifact(ArtifactKind::PolicyCore), ceiling);
        view.install = Some(InstallView { ceiling: Some(set), ..InstallView::default() });
        check_policy_core(&envelope, &body, &view)
    };
    // the ceiling is the policy's own grammar, then the same with one field's bound narrowed
    assert_eq!(held(body.clone()), None);
    let mut narrow: Value = serde_json::from_slice(&body).unwrap();
    narrow["fields"]["cc_engine_agreement"] = json!("int min=0 max=10");
    assert_eq!(held(prismpath_rs::canon2::write_json(&narrow).unwrap()).as_deref(), Some(OUT_OF_DOMAIN));
}
