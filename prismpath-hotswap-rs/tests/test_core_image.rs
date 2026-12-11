// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The core image library held to the Python reference by the frozen vectors
//! (`prismpath/portable/conformance/core_image.json`, written by `gen_core_image_fixtures.py` by running
//! `prismpath.kernel.decision` and `prismpath.kernel.domain`): how a policy image is built under a reading domain,
//! what its decisions are, what the reading domain walk gives, and the `policy:out-of-domain` cases of the
//! distribution corpus (`distribution.json`, case 323), which only Python replayed until the library held them.

use prismpath_hotswap_rs::core_image::domain::{field_values, python_repr_text, unproduced};
use prismpath_hotswap_rs::core_image::policy::PolicyError;
use prismpath_hotswap_rs::core_image::{
    domain_classes, outside_domain, policy_cause, reading_outside_domain, DecisionKind, FieldValue, Policy, ReadingDomain, Verdict,
};
use prismpath_rs::canon2::{self, Doc};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/core_image.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read core_image.json")).expect("parse core_image.json")
}

fn domains(corpus: &Value) -> BTreeMap<String, ReadingDomain> {
    corpus["domains"]
        .as_object()
        .expect("domains")
        .iter()
        .map(|(name, value)| (name.clone(), ReadingDomain::from_json(value).expect("a domain of the corpus reads")))
        .collect()
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex text")).expect("hex")
}

fn doc_of(value: &Value) -> Doc {
    match value {
        Value::Null => Doc::Null,
        Value::Bool(flag) => Doc::Bool(*flag),
        Value::Number(number) => Doc::Int(number.as_i64().expect("a corpus integer is small")),
        Value::String(text) => Doc::Str(text.clone()),
        Value::Array(items) => Doc::Arr(items.iter().map(doc_of).collect()),
        Value::Object(members) => Doc::Obj(members.iter().map(|(key, member)| (key.clone(), doc_of(member))).collect()),
    }
}

fn members_of(value: &Value) -> Vec<(String, Doc)> {
    match doc_of(value) {
        Doc::Obj(members) => members,
        other => panic!("a reading of the corpus is an object, not {other:?}"),
    }
}

/// A verdict as Python's dict spells it.
fn verdict_json(verdict: &Verdict) -> Value {
    match verdict {
        Verdict::Route { target } => json!({"verdict": "route", "target": target}),
        Verdict::Refuse(refusal) => {
            let mut out = json!({"verdict": "refuse", "cause": refusal.cause});
            // the out of domain refusal is the policy's own and carries a sentence in place of a code
            match &refusal.detail {
                Some(detail) => out["detail"] = json!(detail),
                None => out["code"] = json!(refusal.code),
            }
            if let Some(field) = &refusal.field {
                out["field"] = json!(field);
            }
            if let Some(reason) = &refusal.reason {
                out["reason"] = json!(reason);
            }
            out
        }
    }
}

fn walk_json(walk: &prismpath_hotswap_rs::core_image::DomainWalk) -> Value {
    json!({
        "names": walk.names,
        "constant": walk.constant.iter().map(|(name, value)| (name.clone(), value.to_json())).collect::<serde_json::Map<_, _>>(),
        "groups": walk.groups.iter().map(|classes| classes.iter().map(|class| class.iter().map(FieldValue::to_json).collect::<Vec<_>>()).collect::<Vec<_>>()).collect::<Vec<_>>(),
    })
}

/// The first `limit` combinations of one class of each field, the last field varying fastest, as the reference's
/// `itertools.product` gives them.
fn combinations(groups: &[Vec<Vec<FieldValue>>], limit: usize) -> Vec<Vec<&[FieldValue]>> {
    let mut out = Vec::new();
    if groups.iter().any(|classes| classes.is_empty()) {
        return out;
    }
    let mut counter = vec![0usize; groups.len()];
    while out.len() < limit {
        out.push(counter.iter().zip(groups).map(|(at, classes)| classes[*at].as_slice()).collect());
        let mut place = groups.len();
        loop {
            if place == 0 {
                return out;
            }
            place -= 1;
            counter[place] += 1;
            if counter[place] < groups[place].len() {
                break;
            }
            counter[place] = 0;
        }
    }
    out
}

#[test]
fn field_values_of_every_definition_are_the_references() {
    let corpus = corpus();
    let plain = &domains(&corpus)["plain"];
    for row in corpus["definitions"].as_array().unwrap() {
        let got = field_values(row["field"].as_str().unwrap(), row["definition"].as_str().unwrap(), plain);
        match (row.get("values"), row.get("error")) {
            (Some(values), None) => {
                let got: Vec<Value> = got.unwrap_or_else(|error| panic!("{row}: {error}")).iter().map(FieldValue::to_json).collect();
                assert_eq!(Value::Array(got), *values, "{row}");
            }
            (None, Some(error)) => assert_eq!(got.err().map(|error| error.0), error.as_str().map(str::to_string), "{row}"),
            _ => panic!("a row names its values or its error: {row}"),
        }
    }
}

#[test]
fn every_image_is_built_or_refused_as_the_reference_does() {
    let corpus = corpus();
    let domains = domains(&corpus);
    let mut accepted = 0;
    for case in corpus["images"].as_array().unwrap() {
        let domain = &domains[case["domain"].as_str().unwrap()];
        let image = unhex(&case["image"]);
        let built = Policy::new(&image, domain.clone());
        let expected = &case["build"];
        let name = format!("image {}", case["id"]);
        match (expected["result"].as_str().unwrap(), &built) {
            ("accepted", Ok(policy)) => {
                accepted += 1;
                if let Some(stateful) = expected.get("stateful") {
                    assert_eq!(json!(policy.stateful), *stateful, "{name}");
                }
            }
            ("outside-domain", Err(PolicyError::OutsideDomain(sentence))) => assert_eq!(json!(sentence), expected["detail"], "{name}"),
            ("refused", Err(PolicyError::Refused(refused))) => assert_eq!(json!(refused.cause), expected["detail"], "{name}"),
            ("unreadable", Err(PolicyError::Unreadable(_) | PolicyError::UnknownTarget(_))) => {}
            ("unrenderable", Err(PolicyError::Unrenderable)) => {}
            (result, other) => panic!("{name}: the reference says {result}, the port built {:?}", other.as_ref().map(|_| ())),
        }
        let cause = match expected["result"].as_str().unwrap() {
            "accepted" => None,
            "outside-domain" => Some("policy:out-of-domain"),
            "refused" => Some(expected["detail"].as_str().unwrap()),
            _ => Some("policy:unreadable"),
        };
        assert_eq!(policy_cause(&image, domain), cause, "{name}");
        let doc = canon2::read(&image).unwrap();
        let outside = outside_domain(&doc, domain);
        if case["outside_domain"].get("crash").is_some() {
            // the reference raises on a list as a constant; the port names it outside the domain (DIVERGENCES.md)
            assert!(outside.is_some(), "{name} outside_domain");
        } else {
            assert_eq!(outside.map(Value::from), Some(case["outside_domain"].clone()).filter(|value| !value.is_null()), "{name} outside_domain");
        }
        let Doc::Obj(top) = &doc else { panic!("an image is an object") };
        let Some((_, Doc::Obj(fields))) = top.iter().find(|(key, _)| key == "fields") else { panic!("an image has fields") };
        for probe in case["reading_outside"].as_array().unwrap() {
            let reading = doc_of(&probe["reading"]);
            assert_eq!(reading_outside_domain(fields, &reading, domain).map(Value::from).unwrap_or(Value::Null), probe["result"], "{name} {probe}");
        }
    }
    assert!(accepted >= 100, "the corpus builds {accepted} images");
}

#[test]
fn every_reading_is_decided_as_the_reference_decides_it() {
    let corpus = corpus();
    let domains = domains(&corpus);
    let (mut decided, mut allowed) = (0, 0);
    for case in corpus["images"].as_array().unwrap().iter().filter(|case| case["build"]["result"] == "accepted") {
        let policy = Policy::new(&unhex(&case["image"]), domains[case["domain"].as_str().unwrap()].clone()).expect("an accepted image builds");
        for row in case["readings"].as_array().unwrap() {
            let name = format!("image {} reading {}", case["id"], row["raw"]);
            let decision = policy.decide(&unhex(&row["raw"]));
            let expected = &row["decision"];
            assert_eq!(json!(decision.kind.name()), expected["kind"], "{name}");
            assert_eq!(json!(decision.cause), expected["cause"], "{name}");
            assert_eq!(json!(decision.cause_code), expected["cause_code"], "{name}");
            assert_eq!(verdict_json(&decision.verdict), expected["verdict"], "{name}");
            decided += 1;
            allowed += usize::from(decision.kind == DecisionKind::Allow);
            if !row["reading"].is_null() {
                let reading = members_of(&row["reading"]);
                assert_eq!(json!(policy.kind_of(&reading).name()), row["kind_of"], "{name} kind_of");
                assert_eq!(hex::encode(policy.reading_bytes(&reading).unwrap()), row["reading_bytes"].as_str().unwrap(), "{name} reading_bytes");
            }
        }
    }
    assert!(decided >= 800 && allowed >= 100, "the corpus decides {decided} readings, {allowed} allowed");
}

#[test]
fn the_reading_domain_walk_is_the_references() {
    let corpus = corpus();
    let domains = domains(&corpus);
    let images = corpus["images"].as_array().unwrap();
    let (mut walked, mut refused) = (0, 0);
    for walk in corpus["walks"].as_array().unwrap() {
        let docs: Vec<Doc> = walk["images"].as_array().unwrap().iter().map(|id| canon2::read(&unhex(&images[id.as_u64().unwrap() as usize]["image"])).unwrap()).collect();
        let domain = &domains[walk["domain"].as_str().unwrap()];
        let got = domain_classes(&docs, domain, &[], walk["boundary_ints"].as_bool().unwrap());
        let name = format!("walk of images {} under {} {}", walk["images"], walk["domain"], walk["boundary_ints"]);
        let expected = &walk["result"];
        if let Some(message) = expected.get("error") {
            assert_eq!(got.err().map(|error| json!(error.0)), Some(message.clone()), "{name}");
            refused += 1;
        } else if expected.get("crash").is_some() {
            // the reference raises where the port refuses (DIVERGENCES.md)
            assert!(got.is_err(), "{name}");
            refused += 1;
        } else {
            let got = got.unwrap_or_else(|error| panic!("{name}: {error}"));
            let flags: Vec<bool> = combinations(&got.groups, 80).iter().map(|combination| unproduced(&got.names, combination, domain)).collect();
            let mut shown = walk_json(&got);
            shown["unproduced"] = json!(flags);
            assert_eq!(shown, *expected, "{name}");
            walked += 1;
        }
    }
    assert!(walked >= 250 && refused >= 100, "{walked} walks and {refused} refusals");
}

#[test]
fn the_out_of_domain_cases_of_the_distribution_corpus_are_decided() {
    let corpus = corpus();
    let domains = domains(&corpus);
    let distribution: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{}/tests/fixtures/distribution.json", env!("CARGO_MANIFEST_DIR"))).expect("read distribution.json"),
    )
    .expect("parse distribution.json");
    let adapter_checked: Vec<&str> = corpus["adapter_checked"].as_array().unwrap().iter().map(|name| name.as_str().unwrap()).collect();
    let mut checked = 0;
    for case in distribution["cases"].as_array().unwrap().iter().filter(|case| case["case"] == 323) {
        let name = case["name"].as_str().unwrap();
        let row = &corpus["distribution"][name];
        let cause = policy_cause(&unhex(&case["body"]), &domains[row["domain"].as_str().expect("the case has a domain")]);
        assert_eq!(json!(cause), row["cause"], "{name}");
        // the kind's own adapter check gives the rest of what the corpus expects, which the core image does not make
        if adapter_checked.contains(&name) {
            assert_ne!(json!(cause), case["expect"]["cause"], "{name}");
        } else {
            assert_eq!(json!(cause), case["expect"]["cause"], "{name}");
        }
        checked += 1;
    }
    assert!(checked >= 5 && adapter_checked.len() == 1, "{checked} cases of the out of domain family");
}

#[test]
fn a_string_is_written_as_python_writes_it() {
    for (text, expected) in [
        ("plain", "'plain'"),
        ("it's", "\"it's\""),
        ("both ' and \"", "'both \\' and \"'"),
        ("tab\there", "'tab\\there'"),
        ("back\\slash", "'back\\\\slash'"),
        ("\u{0}\u{7f}", "'\\x00\\x7f'"),
        ("née", "'née'"),
    ] {
        assert_eq!(python_repr_text(text), expected);
    }
}

#[test]
fn an_integer_option_is_read_as_ascii_digits_only() {
    let plain = &domains(&corpus())["plain"];
    let refused = |definition: &str| field_values("free", definition, plain).err().map(|error| error.0);
    // Python's `int()` reads digits of other scripts; the port does not (DIVERGENCES.md)
    assert!(refused("int min=\u{661} max=\u{663}").is_some_and(|message| message.contains("without a readable min and max")));
    assert_eq!(field_values("free", "int min=+1 max=1_0", plain).map(|values| values.len()).ok(), Some(10));
    assert!(refused("int min=1__0 max=20").is_some());
    assert!(refused("int min=_1 max=20").is_some());
}
