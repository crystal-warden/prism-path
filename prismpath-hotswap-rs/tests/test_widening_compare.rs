// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The widening comparators of `policy.core`, `egress.hosts` and `agent.zones` held to the Python reference by the
//! frozen vectors (`prismpath/portable/conformance/widening_compare.json`, written by `gen_widening_fixtures.py` by
//! running `prismpath.distribution.widening` and the agent kind's comparators): every pair gives the answer Python
//! gave, a policy walked in the domain the agent kind builds it under.

use prismpath_hotswap_rs::core_image::ReadingDomain;
use prismpath_hotswap_rs::dist::pep::{compare_artifact_in, Comparison};
use prismpath_hotswap_rs::dist::widen::{compare_hosts, compare_policies, compare_zones};
use prismpath_hotswap_rs::dist::{ArtifactKind, DomainFn};
use serde_json::Value;
use std::collections::BTreeMap;

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/widening_compare.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read widening_compare.json")).expect("parse widening_compare.json")
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex text")).expect("hex")
}

fn answer_of(name: &str) -> Comparison {
    match name {
        "larger" => Comparison::Larger,
        "not-larger" => Comparison::NotLarger,
        "cannot-decide" => Comparison::CannotDecide,
        other => panic!("an answer named {other}"),
    }
}

/// The domain the agent kind builds each body under, by the body's hash: what the corpus recorded.
fn domain_of(corpus: &Value) -> Box<DomainFn> {
    let domains: BTreeMap<String, ReadingDomain> = corpus["domains"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| (name.clone(), ReadingDomain::from_json(value).expect("a domain of the corpus reads")))
        .collect();
    let named: BTreeMap<String, Option<String>> =
        corpus["bodies"].as_object().unwrap().iter().map(|(hash, name)| (hash.clone(), name.as_str().map(str::to_string))).collect();
    Box::new(move |body: &[u8]| {
        let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body));
        match named.get(&hash) {
            Some(Some(name)) => Ok(domains[name].clone()),
            _ => Err("dist:bad-format"),
        }
    })
}

#[test]
fn every_policy_pair_is_compared_as_the_reference_compares_it() {
    let corpus = corpus();
    let domain_of = domain_of(&corpus);
    let mut counts = BTreeMap::new();
    for (index, pair) in corpus["policies"].as_array().unwrap().iter().enumerate() {
        let (active, staged) = (unhex(&pair["active"]), unhex(&pair["staged"]));
        let want = answer_of(pair["answer"].as_str().unwrap());
        assert_eq!(compare_policies(&active, &staged, &*domain_of), want, "policy pair {index}");
        assert_eq!(compare_artifact_in(ArtifactKind::PolicyCore, Some(&active), Some(&staged), Some(&*domain_of)), want, "policy pair {index} through the artifact");
        *counts.entry(format!("{want:?}")).or_insert(0) += 1;
    }
    assert!(counts.values().all(|count| *count >= 20), "every answer is covered: {counts:?}");
}

#[test]
fn every_hosts_pair_is_compared_as_the_reference_compares_it() {
    let corpus = corpus();
    for (index, pair) in corpus["hosts"].as_array().unwrap().iter().enumerate() {
        let (active, staged) = (unhex(&pair["active"]), unhex(&pair["staged"]));
        let want = answer_of(pair["answer"].as_str().unwrap());
        assert_eq!(compare_hosts(&active, &staged), want, "hosts pair {index}");
        assert_eq!(compare_artifact_in(ArtifactKind::EgressHosts, Some(&active), Some(&staged), None), want, "hosts pair {index} through the artifact");
    }
}

#[test]
fn every_zones_pair_is_compared_as_the_reference_compares_it() {
    let corpus = corpus();
    for (index, pair) in corpus["zones"].as_array().unwrap().iter().enumerate() {
        let read = |member: &Value| (!member.is_null()).then(|| unhex(member));
        let want = answer_of(pair["answer"].as_str().unwrap());
        assert_eq!(compare_zones(read(&pair["active"]).as_deref(), read(&pair["staged"]).as_deref()), want, "zones pair {index}");
    }
}

#[test]
fn a_policy_with_no_kind_to_build_it_cannot_be_compared_unless_it_is_unchanged() {
    let corpus = corpus();
    let pair = &corpus["policies"].as_array().unwrap()[1];
    let (active, staged) = (unhex(&pair["active"]), unhex(&pair["staged"]));
    assert_eq!(compare_artifact_in(ArtifactKind::PolicyCore, Some(&active), Some(&staged), None), Comparison::CannotDecide);
    assert_eq!(compare_artifact_in(ArtifactKind::PolicyCore, Some(&active), Some(&active), None), Comparison::NotLarger);
    assert_eq!(compare_artifact_in(ArtifactKind::PolicyCore, None, Some(&active), None), Comparison::Larger);
}
