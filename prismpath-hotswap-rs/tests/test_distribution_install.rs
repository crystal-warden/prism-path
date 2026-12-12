// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Section 21 in the Rust host PEP (spec-policy-distribution.md, 21.1 to 21.4): install statements and install
//! trust statements under an install record kept apart from the trust store, the fallback policy, the ceiling and
//! the action floor, as `prismpath/tests/test_distribution_install.py` and `test_distribution_floor.py` run the
//! Python machine. Each test names the conformance case of section 20 it covers, its `host` half where the case
//! names other kinds too.

#[path = "common/mod.rs"]
mod common;
#[path = "common/dist.rs"]
mod dist;
#[path = "common/install.rs"]
mod installs;

use prismpath_hotswap_rs::host::HostAudit;
use dist::*;
use installs::*;
use prismpath_hotswap_rs::host_io;
use prismpath_hotswap_rs::dist::envelope as env;
use prismpath_hotswap_rs::dist::floor;
use prismpath_hotswap_rs::dist::install::{self, AsName, SetKind};
use prismpath_hotswap_rs::dist::pep::PepError;
use prismpath_hotswap_rs::dist::state_record;
use prismpath_hotswap_rs::dist::trust::{anchor_bytes, Role};
use prismpath_hotswap_rs::dist::{ArtifactKind, Hex64, Stream, TargetKind};
use serde_json::json;

fn about(record: &state_record::StateRecord) -> (&'static str, Option<&str>) {
    Installer::about(record)
}

/// Provision `point` again with `anchor` and `brought`, the error text when it is refused.
fn provision(enforcement_point: &mut Installer, anchor: &[u8], brought: &[(Vec<u8>, Vec<u8>)]) -> Result<state_record::StateRecord, String> {
    let fingerprint = enforcement_point.pep.provision_with(anchor, brought).map_err(|error| error.to_string())?;
    let signed = enforcement_point.pep.confirm(&fingerprint).map_err(|error| error.to_string())?;
    Ok(enforcement_point.read(&signed))
}

/// The causes of the `refused` audit events since `from`.
fn refusals_since(enforcement_point: &Installer, from: usize) -> Vec<String> {
    enforcement_point.pep.audit.events()[from..]
        .iter()
        .filter(|event| event["action"] == "refused")
        .map(|event| event["data"]["cause"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// IS3: send `point` its first ceiling, listing every table of `bound_tables` and `extra`, so it takes a release once it
/// holds an action floor too where it takes one.
fn ceil(enforcement_point: &mut Installer, extra: &[&[u8]]) -> state_record::StateRecord {
    let tables = bound_tables();
    let mut listed: Vec<&[u8]> = tables.iter().map(Vec::as_slice).collect();
    listed.extend_from_slice(extra);
    enforcement_point.send(&ceiling_set(&listed, &SetArgs { widens: false, ..seq(1) }))
}

/// The statements of a first ceiling listing every table of `bound_tables` and `extra`, to bring at provisioning.
fn first_ceiling(extra: &[&[u8]]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let tables = bound_tables();
    let mut listed: Vec<&[u8]> = tables.iter().map(Vec::as_slice).collect();
    listed.extend_from_slice(extra);
    ceiling_set(&listed, &SetArgs { widens: false, ..seq(1) })
}

fn floor_decides(enforcement_point: &mut Installer, values: [i32; 4]) -> Option<&'static str> {
    enforcement_point.pep.decide_request(Some(&request(values)), || "release").unwrap().basis
}

// ------------------------------------------------------------------ IS1, IS2, IS8, IS10, P4: provisioning

/// case_161: IS1, IS2, IS8, IS10, P4, the `host` half. A host PEP provisioned with an anchor holding two install keys,
/// a ceiling, an action floor and a fallback policy prints the envelope id of every install statement beside the
/// anchor fingerprint, its `provisioned` audit event names them, and the floor and the fallback policy are held after
/// a restart. The ceiling comes first among the brought statements (IS3).
#[test]
fn case_161_an_anchor_brings_install_statements_that_are_printed_and_held_after_a_restart() {
    let floor = floor_set(&good_table(), &seq(1));
    let fallback = fallback_set(&image(9), &seq(1));
    let good = good_table();
    let brought: Vec<_> = first_ceiling(&[&good]).iter().chain(floor.iter()).chain(fallback.iter()).cloned().collect();
    let anchor = anchor2(&["N1", "N2"], 2, &[], 0);
    let scratch = common::Scratch::new("dist_install_161");
    let now = std::rc::Rc::new(std::cell::Cell::new(NOW));
    let key = test_key("I");
    let mut pep = open_installer(&scratch.join("host"), &now, &key, None).unwrap();
    let fingerprint = pep.provision_with(&anchor, &brought).unwrap();
    let ids: Vec<Hex64> = brought.iter().map(|(sealed, _)| env::envelope_id(env::unseal(sealed).unwrap().0)).collect();
    assert_eq!(fingerprint, h(&anchor));
    assert_eq!(pep.printed(), ids.as_slice());
    let signed = pep.confirm(&fingerprint).unwrap();
    let record = state_record::read(&signed, &public("I")).unwrap();
    assert_eq!(about(&record), ("provisioned", Some("dist:install-widened"))); // H13: a first set at provisioning
    let provisioned = pep.audit.events().into_iter().rev().find(|event| event["action"] == "provisioned").unwrap();
    let mut named: Vec<String> = ids.iter().map(Hex64::to_string).collect();
    named.sort();
    assert_eq!(provisioned["data"]["install"], json!(named));
    drop(pep);
    let pep = open_installer(&scratch.join("host"), &now, &key, None).unwrap();
    assert_eq!(pep.installed.held(SetKind::Floor).map(|set| set.policy_sha256().clone()), Some(h(&good_table())));
    assert_eq!(pep.installed.held(SetKind::Fallback).map(|set| set.policy_sha256().clone()), Some(h(&image(9))));
    assert!(pep.trust().keys.keys().all(|kid| *kid != key_id("N1") && *kid != key_id("N2")), "K3: never in the trust store");
}

/// case_163: IS2, K4, O4, the `host` half. An anchor that holds one key in both roles and one whose install key is
/// the instance key are refused at provisioning; a release, a widening statement, a revocation and a rotation
/// signed only by install keys are `dist:unknown-key`; a rotation adding an install key or a retired install key is
/// `dist:rotation-invalid`.
#[test]
fn case_163_install_keys_and_authority_keys_are_strictly_apart() {
    let both = anchor2_with(&["A"], "C", Some((&["A", "N2"], 1, &[], 0, domain())));
    assert!(prismpath_hotswap_rs::dist::trust::read_anchor(&both).is_err());
    let mut enforcement_point = Installer::new("163", 2);
    let instance = anchor2_with(&["A"], "C", Some((&["I", "N2"], 1, &[], 0, domain())));
    assert!(enforcement_point.pep.provision_with(&instance, &[]).is_err());
    let by_install = Args { signers: vec!["N1", "N2"], ..at(1) };
    assert_eq!(enforcement_point.send(&[(ppt(&image(5), &by_install), image(5))]).cause.as_deref(), Some("dist:unknown-key"));
    let (statement, body) = statement_of(&ppt(&image(5), &at(1)), &[]);
    let resigned = env::seal(env::unseal(&statement).unwrap().0, &[test_key("N1"), test_key("N2")]).unwrap();
    assert_eq!(enforcement_point.send(&[(resigned, body)]).cause.as_deref(), Some("dist:unknown-key"));
    let list = revocation(&[], &[], &[], &[]);
    let revoke = trust_statement(ArtifactKind::TrustRevocation, &list, 1, &["N1", "N2"], &[TargetKind::Host]);
    assert_eq!(enforcement_point.send(&[(revoke, list)]).cause.as_deref(), Some("dist:unknown-key"));
    let body = rotation("B", None);
    let rotate = trust_statement(ArtifactKind::TrustRotation, &body, 1, &["N1", "N2"], &[TargetKind::Host]);
    assert_eq!(enforcement_point.send(&[(rotate, body)]).cause.as_deref(), Some("dist:unknown-key"));
    let body = rotation("N3", None);
    let rotate = trust_statement(ArtifactKind::TrustRotation, &body, 1, &["A", "N3"], &[TargetKind::Host]);
    assert_eq!(enforcement_point.send(&[(rotate, body)]).cause.as_deref(), Some("dist:rotation-invalid"));
    enforcement_point.send(&[install_trust(&["N1", "N2"], 2, &[], 1, &["N1", "N2"], false)]); // N3 is retired
    let body = rotation("N3", None);
    let rotate = trust_statement(ArtifactKind::TrustRotation, &body, 1, &["A", "N3"], &[TargetKind::Host]);
    assert_eq!(enforcement_point.send(&[(rotate, body)]).cause.as_deref(), Some("dist:rotation-invalid"));
    assert_eq!(enforcement_point.pep.trust().trust_seq, 0);
}

/// case_230: P4, CL4, K3, K4. A `/1` anchor holding an `install` member and a `/2` anchor whose `domain` is not
/// the hash of the domain the PEP was built with are refused at provisioning; a good `/2` anchor provisions the
/// install keys into the install record and none into the trust store, and a release one of them signs is
/// `dist:unknown-key`.
#[test]
fn case_230_the_install_part_of_a_second_version_anchor_goes_to_the_install_record() {
    let one = anchor_of(&["A"]);
    let mut doc: serde_json::Value = serde_json::from_slice(&one).unwrap();
    doc["install"] = serde_json::to_value(install::anchor_part(&[public("N1")], 1, &[], 0, &domain())).unwrap();
    let with_part = prismpath_rs::canon2::write_json(&doc).unwrap();
    assert!(prismpath_hotswap_rs::dist::trust::read_anchor(&with_part).is_err());
    let scratch = common::Scratch::new("dist_install_230");
    let now = std::rc::Rc::new(std::cell::Cell::new(NOW));
    let mut pep = open_installer(&scratch.join("host"), &now, &test_key("I"), None).unwrap();
    assert!(pep.provision_with(&with_part, &[]).is_err());
    let other = anchor2_with(&["A"], "C", Some((&["N1"], 1, &[], 0, h(b"another domain"))));
    assert!(pep.provision_with(&other, &[]).is_err());
    let fingerprint = pep.provision_with(&anchor2(&["N1", "N2"], 2, &[], 0), &[]).unwrap();
    pep.confirm(&fingerprint).unwrap();
    let record = pep.installed.record.clone().unwrap();
    assert_eq!(record.keys.keys().cloned().collect::<Vec<_>>(), {
        let mut ids = vec![key_id("N1"), key_id("N2")];
        ids.sort();
        ids
    });
    assert!(!pep.trust().keys.contains_key(&key_id("N1")) && !pep.trust().keys.contains_key(&key_id("N2")));
    let signed = pep.stage(&ppt(&image(5), &Args { signers: vec!["N1"], ..at(1) }), &image(5)).unwrap();
    assert_eq!(state_record::read(&signed, &public("I")).unwrap().cause.as_deref(), Some("dist:unknown-key"));
}

/// case_235: P4, P2, K4. An anchor whose `keys` holds an entry in the role `install` is `dist:bad-format`. A PEP that
/// holds an install record is provisioned from a `/1` anchor and from a `/2` anchor with no `install` member with
/// its install record, sets and sequences unchanged, and refuses a `/1` anchor whose authority key is a held install
/// key and one whose authority key is an operator key it retired.
#[test]
fn case_235_an_anchor_without_an_install_part_leaves_the_install_record_as_it_was() {
    let install_role = anchor_bytes(&[public("A")], TargetKind::Host, &Stream::try_from(STREAM).unwrap(), &Role::try_from("install".to_string()).unwrap());
    assert_eq!(install_role.unwrap_err().cause, "dist:bad-format");
    let mut enforcement_point = Installer::with("235", &anchor2(&INSTALL_KEYS, 2, &["O1", "O2"], 0), &[], false);
    enforcement_point.send(&floor_set(&good_table(), &seq(4)));
    let before = enforcement_point.pep.installed.record.clone().unwrap();
    assert_eq!(provision(&mut enforcement_point, &anchor_of(&["A"]), &[]).unwrap().event, "provisioned");
    assert_eq!(enforcement_point.pep.installed.record.clone().unwrap(), before);
    assert_eq!(provision(&mut enforcement_point, &anchor2_with(&["A"], "C", None), &[]).unwrap().event, "provisioned");
    assert_eq!(enforcement_point.pep.installed.record.clone().unwrap(), before);
    assert!(provision(&mut enforcement_point, &anchor_of(&["N1"]), &[]).is_err());
    enforcement_point.send(&[install_trust(&INSTALL_KEYS, 2, &["O1"], 1, &["N1", "N2"], false)]); // O2 is retired
    assert!(enforcement_point.pep.installed.record.as_ref().unwrap().retired.contains(&key_id("O2")));
    assert!(provision(&mut enforcement_point, &anchor_of(&["O2"]), &[]).is_err());
}

/// case_236: P2, K4. An anchor whose operator key is the instance key, one whose install key is also an operator
/// key, and one whose install key is the instance key are refused at provisioning and the PEP is unchanged.
#[test]
fn case_236_an_anchor_whose_roles_overlap_the_instance_key_or_each_other_is_refused() {
    let mut enforcement_point = Installer::new("236", 2);
    let before = enforcement_point.pep.installed.record.clone();
    for anchor in [
        anchor2_with(&["A"], "C", Some((&["N1"], 1, &["I"], 0, domain()))),
        anchor2_with(&["A"], "C", Some((&["N1"], 1, &["N1"], 0, domain()))),
        anchor2_with(&["A"], "C", Some((&["I"], 1, &[], 0, domain()))),
    ] {
        let refused = match prismpath_hotswap_rs::dist::trust::read_anchor(&anchor) {
            Err(_) => true,
            Ok(_) => enforcement_point.pep.provision_with(&anchor, &[]).is_err(),
        };
        assert!(refused);
    }
    assert_eq!(enforcement_point.pep.installed.record, before);
    assert_eq!(enforcement_point.pep.state(), "no-policy");
}

/// case_280: P2, K4, K6, the `host` half. An anchor whose controller key is an install key, an operator key or the
/// PEP's instance key is refused at provisioning, and the PEP is unchanged.
#[test]
fn case_280_an_anchor_whose_controller_key_is_in_another_role_is_refused() {
    let mut enforcement_point = Installer::with("280", &anchor2(&INSTALL_KEYS, 2, &["O1"], 0), &[], false);
    let before = enforcement_point.pep.installed.record.clone();
    let as_install = anchor2_with(&["A"], "N1", Some((&["N1"], 1, &[], 1, domain())));
    let as_operator = anchor2_with(&["A"], "O1", Some((&["N2"], 1, &["O1"], 1, domain())));
    assert!(prismpath_hotswap_rs::dist::trust::read_anchor(&as_install).is_err());
    assert!(prismpath_hotswap_rs::dist::trust::read_anchor(&as_operator).is_err());
    let as_instance = anchor2_with(&["A"], "I", None);
    assert!(matches!(enforcement_point.pep.provision_with(&as_instance, &[]), Err(PepError::Refused(_))));
    // a held operator key named as the controller key of an anchor with no install part
    assert!(enforcement_point.pep.provision_with(&anchor2_with(&["A"], "O1", None), &[]).is_err());
    assert_eq!(enforcement_point.pep.installed.record, before);
}

/// case_224: K4, O4, IS11. An anchor whose operator key is an authority key or an install key is refused at
/// provisioning; a rotation adding an operator key or a retired operator key, an `install.trust` that puts one key
/// in both lists and one adding to `operators` a key retired as an install key are `dist:rotation-invalid`; one
/// that drops an operator key is applied with the key retired, and one that adds it again is `dist:rotation-invalid`.
#[test]
fn case_224_operator_keys_are_apart_from_every_other_role() {
    assert!(prismpath_hotswap_rs::dist::trust::read_anchor(&anchor2_with(&["A"], "C", Some((&["N1"], 1, &["A"], 0, domain())))).is_err());
    assert!(prismpath_hotswap_rs::dist::trust::read_anchor(&anchor2_with(&["A"], "C", Some((&["N1"], 1, &["N1"], 0, domain())))).is_err());
    let mut enforcement_point = Installer::with("224", &anchor2(&INSTALL_KEYS, 2, &["O1", "O2"], 0), &[], false);
    let rotate = |add: &'static str| {
        let body = rotation(add, None);
        (trust_statement(ArtifactKind::TrustRotation, &body, 1, &["A", add], &[TargetKind::Host]), body)
    };
    assert_eq!(enforcement_point.send(&[rotate("O1")]).cause.as_deref(), Some("dist:rotation-invalid"));
    assert_eq!(enforcement_point.send(&[install_trust(&["N1", "N2", "N3", "O1"], 2, &["O1", "O2"], 1, &["N1", "N2"], true)]).cause.as_deref(), Some("dist:rotation-invalid"));
    enforcement_point.send(&[install_trust(&["N1", "N2"], 2, &["O1", "O2"], 1, &["N1", "N2"], false)]); // N3 retired
    assert_eq!(enforcement_point.send(&[install_trust(&["N1", "N2"], 2, &["N3", "O1", "O2"], 2, &["N1", "N2", "N3"], true)]).cause.as_deref(), Some("dist:rotation-invalid"));
    let dropped = enforcement_point.send(&[install_trust(&["N1", "N2"], 2, &["O1"], 2, &["N1", "N2"], false)]);
    assert_eq!(dropped.event, "install-applied");
    assert!(enforcement_point.pep.installed.record.as_ref().unwrap().retired.contains(&key_id("O2")));
    assert_eq!(enforcement_point.send(&[rotate("O2")]).cause.as_deref(), Some("dist:rotation-invalid"));
    assert_eq!(enforcement_point.send(&[install_trust(&["N1", "N2"], 2, &["O1", "O2"], 3, &["N1", "N2", "O2"], true)]).cause.as_deref(), Some("dist:rotation-invalid"));
}

/// case_261: K6, K4, S3, O4, IS11, the `host` half. A release, a revocation and a rotation signed only by the
/// controller key are `dist:unknown-key`, and a rotation and an `install.trust` that try to add the controller key
/// are `dist:rotation-invalid`. The controller key is held in its own role, which counts on no envelope.
#[test]
fn case_261_the_controller_key_signs_no_envelope_and_is_never_added_in_another_role() {
    let mut enforcement_point = Installer::new("261", 2);
    assert_eq!(enforcement_point.send(&[(ppt(&image(5), &by(1, "C")), image(5))]).cause.as_deref(), Some("dist:unknown-key"));
    let list = revocation(&[], &[], &[], &[]);
    let revoke = trust_statement(ArtifactKind::TrustRevocation, &list, 1, &["C"], &[TargetKind::Host]);
    assert_eq!(enforcement_point.send(&[(revoke, list)]).cause.as_deref(), Some("dist:unknown-key"));
    let body = rotation("B", None);
    assert_eq!(enforcement_point.send(&[(trust_statement(ArtifactKind::TrustRotation, &body, 1, &["C", "B"], &[TargetKind::Host]), body)]).cause.as_deref(), Some("dist:unknown-key"));
    let body = rotation("C", None);
    assert_eq!(enforcement_point.send(&[(trust_statement(ArtifactKind::TrustRotation, &body, 1, &["A", "C"], &[TargetKind::Host]), body)]).cause.as_deref(), Some("dist:rotation-invalid"));
    assert_eq!(enforcement_point.send(&[install_trust(&["C", "N1", "N2", "N3"], 2, &[], 1, &["C", "N1", "N2"], true)]).cause.as_deref(), Some("dist:rotation-invalid"));
}

// ------------------------------------------------------------------ IS1 to IS6: what a statement must be

/// case_162: IS1, IS2, IS5. An install statement signed only by authority keys, one with `expires` 30 days on, one
/// whose `targets` names two kinds, one for another stream, one whose body is one byte short, one whose body fails
/// the check of the artifact `as` names, one with no `as`, and, on a PEP with a clock, one whose `not_before` is
/// 301 seconds ahead: each refused with its cause and what the PEP holds unchanged.
#[test]
fn case_162_an_install_statement_is_refused_for_each_thing_it_gets_wrong() {
    let mut enforcement_point = Installer::new("162", 2);
    let body = good_table();
    let doc = floor_doc(&body, &seq(1));
    let by_authority = raw_sealed(&doc, &body, &["A"]);
    let expires = raw_sealed(&prismpath_hotswap_rs::dist::envelope::EnvelopeDoc { expires: NOT_BEFORE + 30 * 86400, ..doc.clone() }, &body, &["N1", "N2"]);
    let two = raw_sealed(&prismpath_hotswap_rs::dist::envelope::EnvelopeDoc { targets: [TargetKind::Host, TargetKind::Mesh].into_iter().collect(), ..doc.clone() }, &body, &["N1", "N2"]);
    let stream = floor_set(&body, &SetArgs { stream: "host/other".into(), ..seq(1) }).remove(0).0;
    let sealed = floor_set(&body, &seq(1)).remove(0).0;
    let bad = table(&[vec![(0, EQ, 3), (1, GE, 2), (1, LE, 5)]]);
    let mut broken = bad.clone();
    broken[0] ^= 1; // not a table: the check of policy.ppt refuses it
    let broken_sealed = raw_sealed(&floor_doc(&broken, &SetArgs { meta: Some(table_meta(&bad)), ..seq(1) }), &broken, &["N1", "N2"]);
    let mut no_as = doc.clone();
    if let prismpath_rs::canon2::Doc::Obj(members) = &mut no_as.meta {
        members.retain(|(name, _)| name != "as");
    }
    let no_as = raw_sealed(&no_as, &body, &["N1", "N2"]);
    let ahead = floor_set(&body, &SetArgs { not_before: NOW + 301, ..seq(1) }).remove(0).0;
    let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
        (by_authority, body.clone(), "dist:unknown-key"),
        (expires, body.clone(), "dist:bad-format"),
        (two, body.clone(), "dist:bad-format"),
        (stream, body.clone(), "dist:target-mismatch"),
        (sealed, body[..body.len() - 1].to_vec(), "dist:body-mismatch"),
        (broken_sealed, broken.clone(), "image:bad-magic"),
        (no_as, body.clone(), "dist:bad-format"),
        (ahead, body.clone(), "dist:not-yet-valid"),
    ];
    let before = enforcement_point.pep.installed.record.clone();
    for (sealed, body, cause) in cases {
        let record = enforcement_point.send(&[(sealed, body)]);
        assert_eq!(about(&record), ("refused", Some(cause)));
        assert_eq!(enforcement_point.pep.installed.record, before);
        assert!(enforcement_point.pep.installed.staged.is_empty());
    }
}

/// case_165: IS2. With three install keys and an install threshold of 2, a statement with one good signature is
/// `dist:unknown-key`, one with two is applied, and one with one good signature and one by a retired install key is
/// `sig:revoked-key`.
#[test]
fn case_165_an_install_statement_counts_against_the_install_threshold() {
    let mut enforcement_point = Installer::new("165", 2);
    let one = floor_set(&good_table(), &SetArgs { signers: vec!["N1"], ..seq(1) });
    assert_eq!(enforcement_point.send(&one).cause.as_deref(), Some("dist:unknown-key"));
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(1))).event, "install-widened");
    enforcement_point.send(&[install_trust(&["N1", "N2", "N4"], 2, &[], 1, &["N1", "N2", "N4"], true)]); // N3 retired
    let retired = floor_set(&floor_of(4), &SetArgs { signers: vec!["N1", "N3"], ..seq(2) });
    assert_eq!(enforcement_point.send(&retired).cause.as_deref(), Some("sig:revoked-key"));
}

/// case_166: IS4, IS2. On an install threshold of 1 a well signed action floor and a well signed `install.trust` in a
/// message are `dist:target-mismatch` and nothing changes; an install provisioning of the same floor holds it.
#[test]
fn case_166_an_install_threshold_of_1_takes_install_statements_by_provisioning_only() {
    let mut enforcement_point = Installer::new("166", 1);
    let floor = floor_set(&good_table(), &SetArgs { signers: vec!["N1"], ..seq(1) });
    assert_eq!(enforcement_point.send(&floor).cause.as_deref(), Some("dist:target-mismatch"));
    assert_eq!(enforcement_point.send(&[install_trust(&INSTALL_KEYS, 1, &[], 1, &["N1"], false)]).cause.as_deref(), Some("dist:target-mismatch"));
    assert_eq!(enforcement_point.held(FLOOR), None);
    assert_eq!(enforcement_point.pep.installed.record.as_ref().unwrap().trust_seq, 0);
    let records = enforcement_point.pep.provision_install(&floor).unwrap();
    assert_eq!(enforcement_point.read(records.last().unwrap()).event, "install-widened");
    assert_eq!(enforcement_point.held(FLOOR), Some(h(&good_table())));
}

/// case_169: IS6. A PEP holding an action floor at `seq` 3 refuses one at 2 and another at 3, takes the same one again
/// as no change, applies one at 5, refuses one at 4, and applies a fallback policy at 1. It holds a ceiling first
/// that lists every table it is sent (IS3).
#[test]
fn case_169_each_install_kind_keeps_its_own_install_sequence() {
    let mut enforcement_point = Installer::new("169", 2);
    ceil(&mut enforcement_point, &[&good_table(), &floor_of(4), &floor_of(6)]);
    let held = floor_set(&good_table(), &seq(3));
    enforcement_point.send(&held);
    assert_eq!(enforcement_point.send(&floor_set(&floor_of(4), &seq(2))).cause.as_deref(), Some("dist:seq-replay"));
    assert_eq!(enforcement_point.send(&floor_set(&floor_of(4), &seq(3))).cause.as_deref(), Some("dist:seq-replay"));
    assert_eq!(about(&enforcement_point.send(&held)), ("beat", None));
    let five = SetArgs { replaces: Some(h(&good_table())), ..seq(5) };
    assert_eq!(enforcement_point.send(&floor_set(&floor_of(4), &five)).event, "install-widened");
    assert_eq!(enforcement_point.send(&floor_set(&floor_of(6), &seq(4))).cause.as_deref(), Some("dist:seq-replay"));
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    assert_eq!((enforcement_point.seq_of(FLOOR), enforcement_point.seq_of(FALLBACK), enforcement_point.held(FLOOR)), (5, 1, Some(h(&floor_of(4)))));
}

/// case_171: IS6, FB1. A `locked` PEP with an install threshold of 2 applies a fallback policy at a higher `seq` and
/// stays `locked`. It holds a ceiling first (IS3).
#[test]
fn case_171_a_locked_pep_still_takes_install_statements() {
    let mut enforcement_point = Installer::new("171", 2);
    ceil(&mut enforcement_point, &[]);
    std::fs::write(enforcement_point.dist().join("floor.json"), b"not a floor").unwrap();
    enforcement_point.reopen();
    assert_eq!(enforcement_point.pep.state(), "locked");
    let record = enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    assert_eq!((record.event, record.state, record.fallback), ("install-widened", "locked", true));
    assert_eq!(enforcement_point.pep.state(), "locked");
}

/// case_175: IS11, IS7. An `install.trust` two above the install trust sequence, one without the signature of the
/// key it adds, one with fewer signatures than the threshold, one with five keys, one with a threshold of 0, one
/// adding the instance key, a trusted authority key, a key id on the revocation list or a retired install key, and
/// one signed only by authority keys: each refused with its cause, and the trust store is what it was.
#[test]
fn case_175_an_install_trust_statement_is_refused_for_each_thing_it_gets_wrong() {
    let mut enforcement_point = Installer::new("175", 2);
    let list = revocation(&[], &[key_id("R")], &[], &[]);
    enforcement_point.send(&[(trust_statement(ArtifactKind::TrustRevocation, &list, 1, &["A"], &[TargetKind::Host]), list)]);
    enforcement_point.send(&[install_trust(&["N1", "N2"], 2, &[], 1, &["N1", "N2"], false)]); // N3 retired
    let trust = enforcement_point.pep.trust().clone();
    let keys = |extra: &'static str| vec!["N1", "N2", extra];
    let five = {
        let publics: Vec<String> = ["N1", "N2", "N4", "N5", "N6"].iter().map(|name| hex::encode(public(name))).collect();
        let mut sorted = publics.clone();
        sorted.sort();
        prismpath_rs::canon2::write_json(&json!({"encoding": "canon/2", "format": "prismpath.dist-install-trust/1",
                                                 "keys": sorted, "operators": [], "threshold": 2})).unwrap()
    };
    let pair = {
        let mut keys: Vec<String> = ["N1", "N2"].iter().map(|name| hex::encode(public(name))).collect();
        keys.sort();
        keys
    };
    let zero = prismpath_rs::canon2::write_json(&json!({"encoding": "canon/2", "format": "prismpath.dist-install-trust/1",
                                                        "keys": pair, "operators": [], "threshold": 0})).unwrap();
    let with_body = |body: &[u8], signers: &[&str]| {
        let (sealed, _) = install_trust(&["N1", "N2"], 2, &[], 2, &["N1", "N2"], true);
        let (bytes, _) = env::unseal(&sealed).unwrap();
        let doc: prismpath_hotswap_rs::dist::envelope::EnvelopeDoc = prismpath_rs::canon2::codec::from_bytes(bytes).unwrap();
        (raw_sealed(&doc, body, signers), body.to_vec())
    };
    let cases = vec![
        (install_trust(&keys("N4"), 2, &[], 3, &["N1", "N2", "N4"], true), "dist:trust-replay"),
        (install_trust(&keys("N4"), 2, &[], 2, &["N1", "N2"], true), "dist:rotation-invalid"),
        (install_trust(&keys("N4"), 2, &[], 2, &["N1", "N4"], true), "dist:unknown-key"),
        (with_body(&five, &["N1", "N2"]), "dist:too-large"),
        (with_body(&zero, &["N1", "N2"]), "dist:bad-format"),
        (install_trust(&keys("I"), 2, &[], 2, &["N1", "N2", "I"], true), "dist:rotation-invalid"),
        (install_trust(&keys("A"), 2, &[], 2, &["N1", "N2", "A"], true), "dist:rotation-invalid"),
        (install_trust(&keys("R"), 2, &[], 2, &["N1", "N2", "R"], true), "dist:rotation-invalid"),
        (install_trust(&keys("N3"), 2, &[], 2, &["N1", "N2", "N3"], true), "dist:rotation-invalid"),
        (install_trust(&keys("N4"), 2, &[], 2, &["A"], true), "dist:unknown-key"),
    ];
    for (statement, cause) in cases {
        assert_eq!(enforcement_point.send(&[statement]).cause.as_deref(), Some(cause));
    }
    assert_eq!(enforcement_point.pep.trust(), &trust);
    assert_eq!(enforcement_point.pep.installed.record.as_ref().unwrap().trust_seq, 1);
}

/// case_176: IS11. Four install keys at a threshold of 4 cannot add a fifth in one statement, which needs five
/// signatures and a sealed envelope holds four (S2), so the sealing refuses it. The engineer drops a key with the
/// threshold at 3, then adds the new one, and both statements are applied.
#[test]
fn case_176_a_statement_that_needs_five_signatures_is_made_in_two() {
    let four = ["N1", "N2", "N3", "N4"];
    let mut enforcement_point = Installer::with("176", &anchor2(&four, 4, &[], 0), &[], false);
    let body = install::trust_body(&["N1", "N2", "N3", "N4", "N5"].map(public), 4, &[]);
    assert_eq!(body.unwrap_err().cause, "dist:too-large"); // five keys is past the bound as well
    let (sealed, _) = install_trust(&["N1", "N2", "N3", "N5"], 4, &[], 1, &["N1", "N2", "N3", "N4"], true);
    let (bytes, _) = env::unseal(&sealed).unwrap();
    assert!(env::seal(bytes, &["N1", "N2", "N3", "N4", "N5"].map(test_key)).is_err(), "S2: four signatures at most");
    // the first lowers the threshold, which widens (IS11)
    assert_eq!(enforcement_point.send(&[install_trust(&["N1", "N2", "N3"], 3, &[], 1, &["N1", "N2", "N3", "N4"], true)]).event, "install-widened");
    assert_eq!(enforcement_point.send(&[install_trust(&["N1", "N2", "N3", "N5"], 3, &[], 2, &["N1", "N2", "N3", "N5"], true)]).event, "install-widened");
    assert_eq!(enforcement_point.pep.installed.record.as_ref().unwrap().threshold, 3);
}

/// case_177: IS11. Nine install keys are retired one after another, so the ninth retirement forgets the first id, and
/// a floor signed by the first retired key and one current key is `dist:unknown-key`.
#[test]
fn case_177_a_ninth_retired_install_key_forgets_the_first() {
    let mut enforcement_point = Installer::with("177", &anchor2(&["N1", "N2", "K0"], 2, &[], 0), &[], false);
    let names = ["K0", "K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8", "K9"];
    for index in 0..9 {
        let (old, new) = (names[index], names[index + 1]);
        let record = enforcement_point.send(&[install_trust(&["N1", "N2", new], 2, &[], index as i64 + 1, &["N1", "N2", new], true)]);
        assert_eq!(record.event, "install-widened", "retiring {old}");
    }
    let retired = &enforcement_point.pep.installed.record.as_ref().unwrap().retired;
    assert_eq!(retired.len(), 8);
    assert!(!retired.contains(&key_id("K0")));
    let floor = floor_set(&good_table(), &SetArgs { signers: vec!["K0", "N1"], ..seq(1) });
    assert_eq!(enforcement_point.send(&floor).cause.as_deref(), Some("dist:unknown-key"));
}

/// case_178: IS1, IS6, IS12. A PEP holding an action floor, a fallback policy and a ceiling is sent the empty set of
/// the action floor and of the ceiling, each sealed by hand at a `seq` above the held one's: `dist:bad-format` twice
/// with both still held at their `seq`. The writer refuses them too. The held floor sent again changes nothing, and the
/// empty set of the fallback policy withdraws it with event `install-applied`, so the PEP holds none.
#[test]
fn case_178_a_floor_and_a_ceiling_have_no_empty_set_and_the_fallback_policy_does() {
    let mut enforcement_point = Installer::new("178", 2);
    let held = floor_set(&good_table(), &seq(1));
    enforcement_point.send(&held);
    enforcement_point.send(&ceiling_set(&[&good_table(), &image(5), &image(9)], &SetArgs { widens: false, ..seq(1) }));
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    let (floor_id, ceiling_id) = (enforcement_point.held(FLOOR).unwrap(), enforcement_point.held(CEILING).unwrap());
    for (kind, widens) in [(FLOOR, false), (CEILING, true)] {
        let refused = enforcement_point.send(&empty_set(kind, &SetArgs { widens, ..seq(2) }));
        assert_eq!(about(&refused), ("refused", Some("dist:bad-format")), "{kind}");
    }
    assert_eq!((enforcement_point.seq_of(FLOOR), enforcement_point.held(FLOOR)), (1, Some(floor_id)));
    assert_eq!((enforcement_point.seq_of(CEILING), enforcement_point.held(CEILING)), (1, Some(ceiling_id)));
    let doc = statement_envelope(FLOOR, AsName::None, b"", &seq(2), &install::install_release_id(&[(AsName::None, h(b""))]).unwrap(), &Hex64::zero());
    assert_eq!(env::build(doc, b"").unwrap_err().cause, "dist:bad-format", "the writer refuses it too");
    let record = enforcement_point.pep.installed.record.clone();
    assert_ne!(enforcement_point.send(&held).event, "refused");
    assert_eq!(enforcement_point.pep.installed.record, record);
    let empty = enforcement_point.send(&empty_set(FALLBACK, &SetArgs { widens: false, replaces: Some(h(&image(9))), ..seq(2) }));
    assert_eq!(about(&empty), ("install-applied", None));
    assert_eq!(enforcement_point.held(FALLBACK), None);
    assert_eq!((enforcement_point.seq_of(FALLBACK), enforcement_point.seq_of(FLOOR)), (2, 1));
}

/// case_218: IS11, IS12, AF8. An `install.trust` that adds a key with `widens` false is `dist:widening-unsigned`, one
/// that lowers the threshold with `widens` true is applied with event `install-widened`, and a floor at a higher
/// `seq` with the same table and a looser `rate` and `widens` false is `dist:widening-unsigned`.
#[test]
fn case_218_a_wider_install_trust_or_a_looser_rate_must_say_it_widens() {
    let mut enforcement_point = Installer::new("218", 2);
    enforcement_point.send(&floor_set(&good_table(), &SetArgs { rate: Some((2, 60)), ..seq(1) }));
    assert_eq!(enforcement_point.send(&[install_trust(&["N1", "N2", "N3", "N4"], 2, &[], 1, &["N1", "N2", "N4"], false)]).cause.as_deref(), Some("dist:widening-unsigned"));
    let lower = enforcement_point.send(&[install_trust(&INSTALL_KEYS, 1, &[], 1, &["N1", "N2"], true)]);
    assert_eq!((lower.event, Installer::entry(&lower).subject), ("install-widened", "install.trust"));
    let looser = SetArgs { widens: false, replaces: Some(h(&good_table())), rate: Some((3, 60)), signers: vec!["N1"], ..seq(2) };
    assert_eq!(enforcement_point.pep.installed.record.as_ref().unwrap().threshold, 1);
    let records = enforcement_point.pep.provision_install(&floor_set(&good_table(), &looser)).unwrap();
    assert_eq!(enforcement_point.read(records.last().unwrap()).cause.as_deref(), Some("dist:widening-unsigned"));
    let same = SetArgs { rate: Some((2, 60)), ..looser };
    let records = enforcement_point.pep.provision_install(&floor_set(&good_table(), &same)).unwrap();
    assert_eq!(enforcement_point.read(records.last().unwrap()).event, "install-applied");
}

/// case_221: OP1, IS11, H13, the PEP half. An anchor enrolls one operator key; an `install.trust` adding a second
/// with `widens` false is `dist:widening-unsigned` and with `widens` true is applied with event `install-widened`;
/// one adding a key that is an install key is `dist:rotation-invalid`; an operator key signing an install statement
/// and a release is `dist:unknown-key` twice. The controller's half is the Python controller's (H13).
#[test]
fn case_221_an_operator_key_is_enrolled_by_the_engineer_and_signs_nothing_else() {
    let mut enforcement_point = Installer::with("221", &anchor2(&INSTALL_KEYS, 2, &["O1"], 0), &[], false);
    assert!(enforcement_point.pep.installed.record.as_ref().unwrap().operators.contains_key(&key_id("O1")));
    assert_eq!(enforcement_point.send(&[install_trust(&INSTALL_KEYS, 2, &["O1", "O2"], 1, &["N1", "N2", "O2"], false)]).cause.as_deref(), Some("dist:widening-unsigned"));
    assert_eq!(enforcement_point.send(&[install_trust(&INSTALL_KEYS, 2, &["O1", "O2"], 1, &["N1", "N2", "O2"], true)]).event, "install-widened");
    assert_eq!(enforcement_point.send(&[install_trust(&INSTALL_KEYS, 2, &["N3", "O1", "O2"], 2, &["N1", "N2"], true)]).cause.as_deref(), Some("dist:rotation-invalid"));
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &SetArgs { signers: vec!["O1"], ..seq(1) })).cause.as_deref(), Some("dist:unknown-key"));
    assert_eq!(enforcement_point.send(&[(ppt(&image(5), &by(1, "O1")), image(5))]).cause.as_deref(), Some("dist:unknown-key"));
}

/// case_223: IS1, IS5, the `host` half. A floor whose `meta` carries counts that differ from the table is
/// `manifest:count-mismatch`, one with no `qualification` is `dist:bad-format`, and one whose members are those of
/// its `policy.ppt` is applied.
#[test]
fn case_223_a_host_floor_carries_the_members_of_its_policy_ppt() {
    let mut enforcement_point = Installer::new("223", 2);
    let body = good_table();
    let mut counts = table_meta(&body);
    counts["counts"]["atoms"] = json!(9);
    assert_eq!(enforcement_point.send(&floor_set(&body, &SetArgs { meta: Some(counts), ..seq(1) })).cause.as_deref(), Some("manifest:count-mismatch"));
    let mut missing = table_meta(&body);
    missing.as_object_mut().unwrap().remove("qualification");
    let doc = floor_doc(&body, &SetArgs { meta: Some(missing), ..seq(1) });
    assert_eq!(enforcement_point.send(&[(raw_sealed(&doc, &body, &["N1", "N2"]), body.clone())]).cause.as_deref(), Some("dist:bad-format"));
    assert_eq!(enforcement_point.send(&floor_set(&body, &seq(1))).event, "install-widened");
}

/// case_225: V5, V13, OP1, OP2, the `host` half. A `host` PEP, which has no escalation, is sent a well signed
/// `operator.answer`, by an operator key it holds and by one it does not: `dist:target-mismatch` each time.
#[test]
fn case_225_a_host_takes_no_operator_answer() {
    let mut enforcement_point = Installer::with("225", &anchor2(&INSTALL_KEYS, 2, &["O1"], 0), &[], false);
    let time_floor = enforcement_point.pep.trust().time_floor;
    assert_eq!(enforcement_point.send(&[answer("O1")]).cause.as_deref(), Some("dist:target-mismatch"));
    assert_eq!(enforcement_point.send(&[answer("O9")]).cause.as_deref(), Some("dist:target-mismatch"));
    assert_eq!(enforcement_point.pep.trust().time_floor, time_floor);
}

/// K4, V5: the role an answer needs is checked before the kind it is for, as Python and the C core check it. An
/// answer signed only by an authority key passes V3 under that role and is `dist:unknown-key` at V5, not
/// `dist:target-mismatch`; one signed by an operator key, by no key the PEP holds or by one install key below the
/// threshold is `dist:target-mismatch`.
#[test]
fn an_authority_signed_answer_on_host_is_unknown_key() {
    let mut enforcement_point = Installer::with("answer-role", &anchor2(&INSTALL_KEYS, 2, &["O1"], 0), &[], false);
    for (signer, cause) in [("A", "dist:unknown-key"), ("O1", "dist:target-mismatch"), ("O9", "dist:target-mismatch"), ("N1", "dist:target-mismatch")] {
        assert_eq!(enforcement_point.send(&[answer(signer)]).cause.as_deref(), Some(cause), "{signer}");
    }
}

/// IS11: an install trust body is read in the order of its rule, as Python and the C core read it. No install key
/// is `dist:bad-format` before either list is held to its bound, so 0 keys and 5 operators is `dist:bad-format`;
/// 5 keys, or 1 key and 5 operators, is `dist:too-large`.
#[test]
fn an_install_trust_body_with_no_key_is_bad_format_before_too_large() {
    let body = |keys: &[&str], operators: &[&str]| {
        let mut keys: Vec<String> = keys.iter().map(|name| hex::encode(public(name))).collect();
        let mut operators: Vec<String> = operators.iter().map(|name| hex::encode(public(name))).collect();
        keys.sort();
        operators.sort();
        prismpath_rs::canon2::write_json(&json!({"encoding": "canon/2", "format": "prismpath.dist-install-trust/1",
                                                 "keys": keys, "operators": operators, "threshold": 1}))
        .unwrap()
    };
    let five = ["O1", "O2", "O3", "O4", "O5"];
    let cause = |keys: &[&str], operators: &[&str]| install::read_install_trust(&body(keys, operators)).err().map(|refused| refused.cause);
    assert_eq!(cause(&[], &five), Some("dist:bad-format"));
    assert_eq!(cause(&[], &[]), Some("dist:bad-format"));
    assert_eq!(cause(&["N1"], &five), Some("dist:too-large"));
    assert_eq!(cause(&["N1", "N2", "N3", "N4", "N5"], &[]), Some("dist:too-large"));
    assert_eq!(cause(&["N1"], &["O1"]), None);
}

/// P2 step 3, CL3, V10: a statement brought with an anchor is held, before anything changes, to what staging it meets
/// in order: the ceiling the provisioning leaves or one brought before it, and the statements of its set staged before
/// it. A fallback policy outside the held ceiling, one outside a ceiling brought first, and a second statement of one
/// set that disagrees with the first each refuse the provisioning and leave the PEP as it was. A set below the held
/// `seq` is `dist:seq-replay` and the provisioning goes on (case 170), and that refusal is reported beside the
/// `provisioned` record, as Python's `confirm` reports it.
#[test]
fn a_provisioning_refuses_a_brought_set_its_staging_would_refuse_and_keeps_a_seq_replay_record() {
    let anchor = anchor2(&INSTALL_KEYS, 2, &[], 0);
    let mut enforcement_point = Installer::with("brought", &anchor, &[], false);
    let listed = install::ceiling_body(&[&image(5)]).unwrap();
    enforcement_point.send(&ceiling_set(&[&image(5)], &SetArgs { widens: false, ..seq(1) }));
    let record = enforcement_point.pep.installed.record.clone();
    let refused = |enforcement_point: &mut Installer, brought: Vec<(Vec<u8>, Vec<u8>)>| {
        let error = provision(enforcement_point, &anchor, &brought).unwrap_err();
        assert_eq!(enforcement_point.pep.installed.record, record);
        assert_eq!(enforcement_point.held(FALLBACK), None);
        error
    };
    assert!(refused(&mut enforcement_point, fallback_set(&image(9), &seq(1))).contains("dist:above-ceiling"));
    let narrower = ceiling_set(&[], &SetArgs { widens: false, replaces: Some(h(&listed)), ..seq(2) });
    assert!(refused(&mut enforcement_point, [narrower, fallback_set(&image(5), &seq(1))].concat()).contains("dist:above-ceiling"));
    let spiral = b"a spiral sidecar".to_vec();
    let first = set(FALLBACK, &[(PPT, image(5)), (AsName::Artifact(ArtifactKind::PolicySpiral), spiral.clone())], &seq(1));
    let first: Vec<_> = first.into_iter().filter(|(_, body)| *body == spiral).collect();
    assert!(refused(&mut enforcement_point, [first, fallback_set(&image(5), &seq(1))].concat()).contains("dist:incomplete"));
    enforcement_point.send(&fallback_set(&image(5), &seq(2)));
    enforcement_point.pep.drain();
    provision(&mut enforcement_point, &anchor, &fallback_set(&image(5), &seq(1))).unwrap();
    let sent: Vec<_> = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).collect();
    let sent: Vec<_> = sent.iter().map(about).collect();
    assert_eq!(sent, [("refused", Some("dist:seq-replay")), ("provisioned", None)]);
    assert_eq!(enforcement_point.seq_of(FALLBACK), 2);
}

/// D5: a view of the install part built from the default takes a statement as one in a message, as Python's
/// `InstallView` does, so a provisioning is always said so and never taken for the default.
#[test]
fn the_default_install_view_is_a_message() {
    let view = prismpath_hotswap_rs::dist::verify::InstallView::default();
    assert!(view.message);
    assert!(view.record.is_none() && view.staged.is_empty() && view.ceiling.is_none() && view.layout.is_none());
}

/// case_233: IS13, IS11. On an install threshold of 1 with two operator keys, an install provisioning that carries an
/// `install.trust` dropping one of them is applied with the key retired, the trust state and the floor of section 6
/// unchanged, and an answer that key signs is `dist:target-mismatch`.
#[test]
fn case_233_an_install_provisioning_takes_an_operator_key_back() {
    let mut enforcement_point = Installer::with("233", &anchor2(&INSTALL_KEYS, 1, &["O1", "O2"], 0), &[], false);
    enforcement_point.commit(&image(5), &at(3));
    let (trust, floor) = (enforcement_point.pep.trust().clone(), enforcement_point.pep.floor().clone());
    let records = enforcement_point.pep.provision_install(&[install_trust(&INSTALL_KEYS, 1, &["O1"], 1, &["N1"], false)]).unwrap();
    assert_eq!(enforcement_point.read(records.last().unwrap()).event, "install-applied");
    let record = enforcement_point.pep.installed.record.clone().unwrap();
    assert!(record.retired.contains(&key_id("O2")) && !record.operators.contains_key(&key_id("O2")));
    assert_eq!((enforcement_point.pep.trust(), enforcement_point.pep.floor()), (&trust, &floor));
    assert!(enforcement_point.actions().contains(&"install-provisioned".to_string()));
    assert_eq!(enforcement_point.send(&[answer("O2")]).cause.as_deref(), Some("dist:target-mismatch"));
}

// ------------------------------------------------------------------ IS6, IS9, IS10, IS13: provisioning and loss

/// The older pack form of `body` (`ppt-pack/1`), signed by a key the host trusts, and the host that trusts it.
fn older_form(state_dir: &std::path::Path, scratch: &std::path::Path, body: &[u8]) -> (prismpath_hotswap_rs::host::PolicyHost, String) {
    let keys = scratch.join("keys");
    let (private, public_path, _) = prismpath_hotswap_rs::keygen(keys.to_str().unwrap(), "authority").unwrap();
    let ppt_path = scratch.join("older.ppt");
    std::fs::write(&ppt_path, body).unwrap();
    let fields = [("x".to_string(), "int".to_string())].into_iter().collect();
    prismpath_hotswap_rs::build_pack(ppt_path.to_str().unwrap(), &fields, 99, "dist-demo", &private, &public_path, "2026-01-01T00:00:00+00:00")
        .unwrap();
    let host = prismpath_hotswap_rs::host::PolicyHost::new(state_dir.to_str().unwrap(), vec![public_path], qualification(), Vec::new()).unwrap();
    (host, ppt_path.to_str().unwrap().to_string())
}

fn legacy_refused(enforcement_point_dir: &std::path::Path, scratch: &std::path::Path) -> bool {
    let (host, path) = older_form(enforcement_point_dir, scratch, &image(7));
    host.swap(&path, false).unwrap() == json!({"ok": false, "reasons": ["dist:legacy-refused"]})
}

/// case_170: IS6, IS10, P4. A PEP holding an action floor at `seq` 5 and a fallback policy is provisioned with its
/// own install key set and a floor at 4 (`dist:seq-replay`), with an anchor alone (the held floor stays), with an
/// anchor whose install trust sequence is lower (`dist:trust-replay`), with a higher one that shares a key, drops
/// another and brings a floor at 1 (the key set changes, the dropped key is retired, the install trust id is the
/// anchor's fingerprint and the floor at 1 is `dist:seq-replay`), and with a higher one that shares no key and
/// brings a floor at 1 and no fallback policy (the floor at 1 is held, every old key is retired and the fallback
/// policy dropped). The floor at 5 is then `sig:revoked-key`. The PEP holds a ceiling first that lists the floor
/// tables it is sent (IS3).
#[test]
fn case_170_a_provisioning_starts_the_install_sequences_again_only_with_a_disjoint_key_set() {
    let first = anchor2(&INSTALL_KEYS, 2, &[], 2);
    let mut enforcement_point = Installer::with("170", &first, &[], false);
    ceil(&mut enforcement_point, &[&good_table(), &floor_of(4)]);
    let five = floor_set(&good_table(), &seq(5));
    enforcement_point.send(&five);
    enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    let from = enforcement_point.pep.audit.events().len();
    provision(&mut enforcement_point, &first, &floor_set(&floor_of(4), &seq(4))).unwrap();
    assert_eq!(refusals_since(&enforcement_point, from), ["dist:seq-replay"]);
    provision(&mut enforcement_point, &first, &[]).unwrap();
    assert_eq!((enforcement_point.held(FLOOR), enforcement_point.seq_of(FLOOR)), (Some(h(&good_table())), 5));
    let lower = provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 1), &[]).unwrap_err();
    assert!(lower.contains("dist:trust-replay"), "{lower}");
    let shares = anchor2(&["N1", "N2", "N4"], 2, &[], 3);
    let from = enforcement_point.pep.audit.events().len();
    provision(&mut enforcement_point, &shares, &floor_set(&floor_of(4), &seq(1))).unwrap();
    assert_eq!(refusals_since(&enforcement_point, from), ["dist:seq-replay"]);
    let record = enforcement_point.pep.installed.record.clone().unwrap();
    assert!(record.keys.contains_key(&key_id("N4")) && record.retired == vec![key_id("N3")]);
    assert_eq!((record.trust_id, record.trust_seq), (Some(h(&shares)), 3));
    assert!(enforcement_point.held(FALLBACK).is_some());
    let disjoint = anchor2(&["M1", "M2"], 2, &[], 4);
    provision(&mut enforcement_point, &disjoint, &floor_set(&floor_of(4), &SetArgs { signers: vec!["M1", "M2"], ..seq(1) })).unwrap();
    let record = enforcement_point.pep.installed.record.clone().unwrap();
    assert_eq!((enforcement_point.held(FLOOR), enforcement_point.seq_of(FLOOR), enforcement_point.held(FALLBACK)), (Some(h(&floor_of(4))), 1, None));
    assert!(["N1", "N2", "N3", "N4"].iter().all(|name| record.retired.contains(&key_id(name))));
    assert_eq!(enforcement_point.send(&five).cause.as_deref(), Some("sig:revoked-key"));
}

/// case_172: IS7, AF3, the PEP half. A revocation that lists an install key id, the floor's envelope ids and its
/// policy hash is applied with the floor deciding as before and the install key still counting, and a rotation
/// whose `retire` names an install key is `dist:rotation-invalid`. The sealing tool and the controller are the
/// Python reference's; this crate has neither. The PEP holds a ceiling first (IS3).
#[test]
fn case_172_a_revocation_never_reaches_an_install_statement() {
    let mut enforcement_point = Installer::new("172", 2);
    ceil(&mut enforcement_point, &[&good_table()]);
    let floor = floor_set(&good_table(), &seq(1));
    enforcement_point.send(&floor);
    let ids: Vec<Hex64> = floor.iter().map(|(sealed, _)| env::envelope_id(env::unseal(sealed).unwrap().0)).collect();
    let list = revocation(&ids, &[key_id("N1")], &[h(&good_table())], &[]);
    let applied = enforcement_point.send(&[(trust_statement(ArtifactKind::TrustRevocation, &list, 1, &["A"], &[TargetKind::Host]), list)]);
    assert_eq!(applied.event, "trust-applied");
    assert_eq!(floor_decides(&mut enforcement_point, [3, 3, 0, 0]), Some("floor"));
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &SetArgs { signers: vec!["N1", "N2"], ..seq(1) })).event, "install-widened");
    let body = prismpath_rs::canon2::write_json(&json!({"encoding": "canon/2", "format": "prismpath.dist-rotation/1",
                                                        "add": hex::encode(public("B")), "retire": key_id("N1").as_str()})).unwrap();
    let rotate = trust_statement(ArtifactKind::TrustRotation, &body, 2, &["A", "B"], &[TargetKind::Host]);
    assert_eq!(enforcement_point.send(&[(rotate, body)]).cause.as_deref(), Some("dist:rotation-invalid"));
}

/// case_174: IS11, AF3. An `install.trust` signed by two old keys and a new one adds the new key, a floor the new
/// key signs follows, a second `install.trust` drops an old key, a floor the dropped key and one other sign is
/// `sig:revoked-key`, and after a restart the fallback policy the dropped key signed is still held.
#[test]
fn case_174_an_install_key_retired_later_does_not_remove_what_it_signed() {
    let mut enforcement_point = Installer::with("174", &anchor2(&["N1", "N2"], 2, &[], 0), &[], false);
    ceil(&mut enforcement_point, &[&good_table(), &floor_of(4)]);
    enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    assert_eq!(enforcement_point.send(&[install_trust(&["N1", "N2", "N4"], 2, &[], 1, &["N1", "N2", "N4"], true)]).event, "install-widened");
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &SetArgs { signers: vec!["N1", "N4"], ..seq(1) })).event, "install-widened");
    assert_eq!(enforcement_point.send(&[install_trust(&["N2", "N4"], 2, &[], 2, &["N2", "N4"], false)]).event, "install-applied");
    let dropped = floor_set(&floor_of(4), &SetArgs { signers: vec!["N1", "N2"], ..seq(2) });
    assert_eq!(enforcement_point.send(&dropped).cause.as_deref(), Some("sig:revoked-key"));
    enforcement_point.reopen();
    assert_eq!(enforcement_point.held(FALLBACK), Some(h(&image(9))));
}

/// case_182: IS9, L2. A PEP that holds an install statement and has committed nothing refuses its older signed
/// form, again after a second provisioning, and again after its install record is made unreadable.
#[test]
fn case_182_an_install_statement_closes_the_older_forms_for_good() {
    let mut enforcement_point = Installer::new("182", 2);
    enforcement_point.send(&floor_set(&good_table(), &seq(1)));
    assert!(legacy_refused(&enforcement_point.state_dir(), &enforcement_point.scratch.join("a")));
    provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 0), &[]).unwrap();
    assert!(legacy_refused(&enforcement_point.state_dir(), &enforcement_point.scratch.join("b")));
    for path in [enforcement_point.dist().join("install/record.json"), enforcement_point.dist().join("install-copy/record.json")] {
        std::fs::write(path, b"unreadable").unwrap();
    }
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.record_lost);
    assert!(legacy_refused(&enforcement_point.state_dir(), &enforcement_point.scratch.join("c")));
}

/// case_234: L2, P3. A PEP that never held an install statement and committed a release refuses an older signed
/// form, is provisioned again, and still refuses that form on the same stream.
#[test]
fn case_234_no_provisioning_reopens_the_older_forms() {
    let mut enforcement_point = EnforcementPoint::new("234");
    enforcement_point.commit_at(&image(5), 1);
    assert!(legacy_refused(&enforcement_point.state_dir(), &enforcement_point.scratch.join("a")));
    let fingerprint = enforcement_point.pep.provision(&enforcement_point.anchor()).unwrap();
    enforcement_point.pep.confirm(&fingerprint).unwrap();
    assert_eq!(enforcement_point.pep.floor().seq, 0);
    assert!(legacy_refused(&enforcement_point.state_dir(), &enforcement_point.scratch.join("b")));
}

/// case_183: IS10, IS6. A start with one byte of the first copy of the action floor changed uses the second copy; a
/// start with no good copy reports `refused` with `dist:install-lost`, no longer counts the floor in its install id
/// and decides as a PEP that never had one; the same floor again changes nothing and holds none; one at a new `seq`
/// is applied. A PEP with one copy of its install record unreadable uses the second; with both unreadable it holds
/// no set, reports `dist:install-lost`, keeps deciding under its release, and takes no install statement by message
/// and no release until it is provisioned.
#[test]
fn case_183_a_lost_install_set_or_record_fails_to_what_the_pep_would_be_without_it() {
    let mut enforcement_point = Installer::new("183", 2);
    let floor = floor_set(&good_table(), &seq(1));
    enforcement_point.send(&floor);
    let body = h(&good_table()).to_string();
    let (first, second) = (enforcement_point.dist().join("install/blobs").join(&body), enforcement_point.dist().join("install-copy/blobs").join(&body));
    let mut changed = std::fs::read(&first).unwrap();
    changed[40] ^= 1;
    std::fs::write(&first, &changed).unwrap();
    enforcement_point.reopen();
    assert_eq!(enforcement_point.held(FLOOR), Some(h(&good_table())));
    std::fs::write(&first, &changed).unwrap();
    std::fs::write(&second, &changed).unwrap();
    enforcement_point.reopen();
    let lost = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).find(|record| record.event == "refused").unwrap();
    assert_eq!(about(&lost), ("refused", Some("dist:install-lost")));
    assert_eq!(Installer::entry(&lost).subject, "install.floor");
    assert_eq!(enforcement_point.held(FLOOR), None);
    let mut without = enforcement_point.pep.installed.record.clone().unwrap();
    without.sets = [None, None, None];
    assert_eq!(Installer::entry(&lost).install_id, without.install_id());
    let decision = enforcement_point.pep.decide_request(Some(&request([3, 3, 0, 0])), || "release").unwrap();
    assert_eq!((decision.basis, decision.cause), (None, Some("dist:policy-lapsed")));
    assert_eq!(about(&enforcement_point.send(&floor)), ("beat", Some("dist:install-lost")), "a lost floor freezes the PEP (IS10)");
    assert_eq!(enforcement_point.held(FLOOR), None);
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(2))).event, "install-widened");

    let mut enforcement_point = Installer::new("183b", 2);
    enforcement_point.send(&floor_set(&good_table(), &seq(1)));
    enforcement_point.send(&ceiling_set(&[&good_table(), &image(5), &image(7)], &SetArgs { widens: false, ..seq(1) }));
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    std::fs::write(enforcement_point.dist().join("install/record.json"), b"unreadable").unwrap();
    enforcement_point.reopen();
    assert_eq!(enforcement_point.held(FLOOR), Some(h(&good_table())));
    std::fs::write(enforcement_point.dist().join("install-copy/record.json"), b"unreadable").unwrap();
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.held(FLOOR).is_none());
    assert!(enforcement_point.pep.drain().iter().any(|one| enforcement_point.read(one).cause.as_deref() == Some("dist:install-lost")));
    assert_eq!((enforcement_point.pep.state(), enforcement_point.pep.decide(|| "release").unwrap().decision), ("active", Some("release")));
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(2))).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.send(&[(ppt(&image(7), &at(2)), image(7))]).cause.as_deref(), Some("dist:install-lost"));
    provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 0), &[]).unwrap();
    // its ceiling is lost by its mark, so a ceiling comes first, and stands out (IS10, IS12)
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(2))).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.send(&ceiling_set(&[&good_table(), &image(5)], &seq(2))).event, "install-widened");
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(2))).event, "install-widened");
}

/// case_226: IS10, the `host` half. A host PEP with one file system, so both copies of its install record on it,
/// loses both: it holds no set, reports `dist:install-lost`, keeps deciding under its release, and takes no install
/// statement by message and no release until it is provisioned. With a second medium the record survives the first.
/// Each PEP holds a ceiling first that lists its fallback policy (IS3).
#[test]
fn case_226_one_medium_lost_takes_both_copies_of_the_install_record() {
    let mut enforcement_point = Installer::plain("226", 2);
    enforcement_point.send(&ceiling_set(&[&image(5), &image(7), &image(9)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    std::fs::remove_dir_all(enforcement_point.dist().join("install")).unwrap();
    std::fs::remove_dir_all(enforcement_point.dist().join("install-copy")).unwrap();
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.held(FALLBACK).is_none());
    assert!(enforcement_point.pep.drain().iter().any(|one| enforcement_point.read(one).cause.as_deref() == Some("dist:install-lost")));
    assert_eq!(enforcement_point.pep.decide(|| "release").unwrap().decision, Some("release"));
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(2))).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.send(&[(ppt(&image(7), &at(2)), image(7))]).cause.as_deref(), Some("dist:install-lost"));
    provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 0), &[]).unwrap();
    assert!(!enforcement_point.pep.installed.record_lost);

    let anchor = anchor2(&INSTALL_KEYS, 2, &[], 0);
    let mut enforcement_point = Installer::with("226b", &anchor, &[], true);
    ceil(&mut enforcement_point, &[]);
    enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    std::fs::remove_dir_all(enforcement_point.dist().join("install")).unwrap();
    enforcement_point.reopen();
    assert_eq!(enforcement_point.held(FALLBACK), Some(h(&image(9))));
}

/// A start of `point`'s PEP built with the qualification `qualification`, so with the domain its fields give (P4).
fn open_built_with(enforcement_point: &Installer, qualification: serde_json::Value) -> prismpath_hotswap_rs::dist::pep::Pep<prismpath_hotswap_rs::host_adapter::HostAdapter> {
    use prismpath_hotswap_rs::host_adapter::HostAdapter;
    use prismpath_hotswap_rs::dist::pep::{Pep, REFUSE};
    let dir = enforcement_point.state_dir();
    let host = prismpath_hotswap_rs::host::PolicyHost::new(dir.to_str().unwrap(), Vec::new(), qualification, Vec::new()).unwrap();
    let adapter = if enforcement_point.layout { HostAdapter::with_layout(host, layout()) } else { HostAdapter::new(host) };
    Pep::with_install_copy(dir.to_str().unwrap(), adapter, enforcement_point.key.clone(), clock_of(&enforcement_point.now), REFUSE, true, None).unwrap()
}

/// case_322: P4, CL4, IS10, IS6, K4, H10, the `host` half. A host PEP provisioned at install trust sequence 2 with an
/// install part, holding a ceiling, a fallback policy, a release and floor counts of 2 and 1, restarts built with the domain it
/// was provisioned with and keeps it all, with nothing refused. Built with another domain, from a qualification with
/// another field, it reports `refused` with `dist:install-lost`, an install id of zeros, trust sequence 0 and the
/// counts 2 and 1, holds no install set, keeps deciding under its release and takes no release. The record it keeps
/// without its sets holds the next provisioning to IS6: an anchor of the new domain at install trust sequence 1 is
/// refused, an anchor with no install part is refused and leaves the record lost, and one at 2 provisions with the
/// counts kept. The lost ceiling comes back at a new `seq` as a widening, the fallback policy at its old `seq` 1 is then
/// `dist:seq-replay`, since a dropped set is forgotten, and
/// one at 2 applies, after which a start reports nothing refused. Built with the old domain once more it loses that record the same way.
#[test]
fn case_322_a_pep_built_with_another_domain_holds_no_install_record_of_the_old_one() {
    let mut enforcement_point = Installer::plain_with("322", &anchor2(&INSTALL_KEYS, 2, &[], 2), &[], false);
    let listed: [&[u8]; 3] = [&image(5), &image(6), &image(9)];
    assert_eq!(enforcement_point.send(&ceiling_set(&listed, &SetArgs { widens: false, ..seq(1) })).event, "install-applied"); // IS3
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    let record = enforcement_point.pep.installed.record.clone().unwrap();
    enforcement_point.pep.installed.save(install::Record { answers: 2, overrides: 1, ..record }).unwrap();
    enforcement_point.reopen();
    assert!(enforcement_point.pep.drain().iter().all(|one| enforcement_point.read(one).event != "refused"));
    assert!(!enforcement_point.pep.installed.record_lost && enforcement_point.held(FALLBACK).is_some());
    let mut other = qualification();
    other["fields"]["y"] = json!("int");
    let other_domain = install::domain_sha256(Some(&other));
    assert_ne!(other_domain, domain());
    enforcement_point.pep = open_built_with(&enforcement_point, other.clone());
    let lost = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).find(|one| one.cause.as_deref() == Some("dist:install-lost")).expect("install-lost");
    let entry = Installer::entry(&lost);
    assert_eq!((entry.install_id, entry.trust_seq, entry.answers, entry.overrides), ([0; 16], 0, 2, 1));
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.held(FALLBACK).is_none());
    let kept = enforcement_point.pep.installed.record.as_ref().expect("the record is kept for IS6");
    assert_eq!((kept.trust_seq, kept.seq(SetKind::Fallback)), (2, 1));
    assert_eq!(enforcement_point.pep.decide(|| "release").unwrap().decision, Some("release"));
    assert_eq!(enforcement_point.send(&[(ppt(&image(7), &at(2)), image(7))]).cause.as_deref(), Some("dist:install-lost"));
    let lower = anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 1, other_domain.clone())));
    assert!(provision(&mut enforcement_point, &lower, &[]).unwrap_err().contains("trust-replay"));
    let bare = anchor2_checked(&["A"], "C", None); // an anchor with no install part replaces no record of another domain
    assert!(provision(&mut enforcement_point, &bare, &[]).unwrap_err().contains("another domain"));
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.pep.installed.record.as_ref().is_some_and(|record| record.domain == domain()));
    let anchor = anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 2, other_domain.clone())));
    let provisioned = provision(&mut enforcement_point, &anchor, &[]).unwrap();
    let entry = Installer::entry(&provisioned);
    assert_eq!((entry.answers, entry.overrides), (2, 1));
    assert!(!enforcement_point.pep.installed.record_lost);
    assert_eq!(enforcement_point.pep.installed.record.as_ref().map(|record| record.domain.clone()), Some(other_domain));
    assert!(enforcement_point.pep.installed.ceiling_lost); // IS10: the ceiling it held comes back at a new seq
    assert_eq!(enforcement_point.send(&ceiling_set(&listed, &seq(2))).event, "install-widened");
    // IS6: a dropped set is forgotten, set id and all, and comes back only at a new seq
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).cause.as_deref(), Some("dist:seq-replay"));
    assert!(enforcement_point.held(FALLBACK).is_none());
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(2))).event, "install-widened");
    enforcement_point.pep = open_built_with(&enforcement_point, other.clone());
    assert!(enforcement_point.pep.drain().iter().all(|one| enforcement_point.read(one).event != "refused"));
    assert!(enforcement_point.held(FALLBACK).is_some());
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.record_lost && enforcement_point.held(FALLBACK).is_none());
    assert!(enforcement_point.pep.drain().iter().any(|one| enforcement_point.read(one).cause.as_deref() == Some("dist:install-lost")));
}

/// case_322: P4, CL4, IS10, IS12, the ceiling rows, the `host` half. A host PEP holds a ceiling list and a release
/// inside it. Built with another domain the ceiling is lost and a release is `dist:install-lost`, before and after the
/// provisioning of the new domain. The old ceiling sent again at a new `seq` with `widens` false is
/// `dist:widening-unsigned`, and with `widens` true it is applied, after which a release inside it stages and a start
/// reports nothing refused. A ceiling is never withdrawn (IS6), so a PEP sent the empty set of its ceiling before the
/// change refuses it with `dist:bad-format`, still holds the ceiling and loses it in the change as the first did.
#[test]
fn case_322_a_ceiling_is_lost_across_a_domain_change_and_comes_back_only_as_a_widening() {
    let mut enforcement_point = Installer::plain("322c", 2);
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5), &image(6)], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    let mut other = qualification();
    other["fields"]["y"] = json!("int");
    let other_domain = install::domain_sha256(Some(&other));
    enforcement_point.pep = open_built_with(&enforcement_point, other.clone());
    assert!(enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(enforcement_point.send(&[(ppt(&image(6), &at(2)), image(6))]).cause.as_deref(), Some("dist:install-lost"));
    provision(&mut enforcement_point, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 0, other_domain.clone()))), &[]).unwrap();
    assert_eq!(enforcement_point.send(&[(ppt(&image(6), &at(2)), image(6))]).cause.as_deref(), Some("dist:install-lost"));
    let listed = install::ceiling_body(&[&image(5), &image(6)]).unwrap();
    let narrow = SetArgs { widens: false, replaces: Some(h(&listed)), ..seq(2) };
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5), &image(6)], &narrow)).cause.as_deref(), Some("dist:widening-unsigned"));
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5), &image(6)], &SetArgs { widens: true, ..seq(2) })).event, "install-widened");
    let sealed = ppt(&image(6), &at(2));
    if let Some((statement_sealed, statement)) = covering_statement(&sealed) {
        enforcement_point.pep.stage(&statement_sealed, &statement).unwrap();
    }
    assert_eq!(enforcement_point.send(&[(sealed, image(6))]).event, "staged");
    enforcement_point.pep = open_built_with(&enforcement_point, other.clone());
    assert!(enforcement_point.pep.drain().iter().all(|one| enforcement_point.read(one).event != "refused"));

    let mut emptied = Installer::plain("322w", 2);
    assert_eq!(emptied.send(&ceiling_set(&[&image(5), &image(6)], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    let held = emptied.held(CEILING);
    let empty = SetArgs { widens: true, replaces: held.clone(), ..seq(2) };
    assert_eq!(emptied.send(&empty_set(CEILING, &empty)).cause.as_deref(), Some("dist:bad-format"));
    assert_eq!(emptied.held(CEILING), held);
    emptied.pep = open_built_with(&emptied, other.clone());
    assert!(emptied.pep.installed.ceiling_lost);
    provision(&mut emptied, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 0, other_domain))), &[]).unwrap();
    emptied.pep = open_built_with(&emptied, other);
    assert!(emptied.pep.installed.ceiling_lost);
    assert_eq!(stage_release(&mut emptied, &image(6), 1).cause.as_deref(), Some("dist:install-lost"));
}

/// The qualification a host is built with when its domain is the `n`th other one (P4).
fn other_qualification(n: i64) -> serde_json::Value {
    let mut other = qualification();
    other["fields"][format!("y{n}")] = json!("int");
    other
}

/// Stage the release of `body` at `at_seq` with the widening statement that covers it, the record of the release.
fn stage_release(enforcement_point: &mut Installer, body: &[u8], at_seq: i64) -> state_record::StateRecord {
    let sealed = ppt(body, &at(at_seq));
    if let Some((statement_sealed, statement)) = covering_statement(&sealed) {
        enforcement_point.pep.stage(&statement_sealed, &statement).unwrap();
    }
    enforcement_point.send(&[(sealed, body.to_vec())])
}

/// case_322: P4, CL4, IS10, a ceiling already lost, the `host` half. A host PEP holds a ceiling listing two tables, and
/// a release of a third is `dist:above-ceiling`. Through two domain changes, each provisioned, and a restart after
/// each, and through one domain change after the ceiling's blobs were lost, the ceiling stays lost and that release is
/// `dist:install-lost` every time, until a ceiling at a new `seq` arrives, under which it is `dist:above-ceiling` again.
#[test]
fn case_322_a_lost_ceiling_stays_lost_through_every_later_domain_change() {
    let outside = image(8);
    let tables: [&[u8]; 2] = [&image(5), &image(6)];
    for blobs_lost in [false, true] {
        let mut enforcement_point = Installer::new(if blobs_lost { "322l" } else { "322d" }, 2);
        assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
        assert_eq!(stage_release(&mut enforcement_point, &outside, 1).cause.as_deref(), Some("dist:above-ceiling"));
        if blobs_lost {
            std::fs::remove_dir_all(enforcement_point.dist().join("install").join("blobs")).unwrap();
            std::fs::remove_dir_all(enforcement_point.dist().join("install-copy").join("blobs")).unwrap();
            enforcement_point.reopen();
            assert!(enforcement_point.pep.installed.ceiling_lost);
        }
        let changes = if blobs_lost { 1 } else { 2 };
        for n in 1..=changes {
            let other = other_qualification(n);
            let domain = install::domain_sha256(Some(&other));
            enforcement_point.pep = open_built_with(&enforcement_point, other.clone());
            assert!(enforcement_point.pep.installed.ceiling_lost);
            assert_eq!(stage_release(&mut enforcement_point, &outside, 1).cause.as_deref(), Some("dist:install-lost"));
            provision(&mut enforcement_point, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 0, domain))), &[]).unwrap();
            assert!(enforcement_point.pep.installed.ceiling_lost);
            assert_eq!(stage_release(&mut enforcement_point, &outside, 1).cause.as_deref(), Some("dist:install-lost"));
            enforcement_point.pep = open_built_with(&enforcement_point, other);
            assert!(enforcement_point.pep.installed.ceiling_lost);
            assert_eq!(stage_release(&mut enforcement_point, &outside, 1).cause.as_deref(), Some("dist:install-lost"));
        }
        assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: true, ..seq(2) })).event, "install-widened");
        assert_eq!(stage_release(&mut enforcement_point, &outside, 1).cause.as_deref(), Some("dist:above-ceiling"));
    }
}

/// case_322: P4, CL4, IS4, IS10, a cut provisioning, the `host` half. A host PEP holds a fallback policy and has an
/// install change statement staged, and restarts built with another domain. Its provisioning with an anchor of that
/// domain is cut where the second copy of the new record cannot be written. At the next start of the new build no
/// statement staged in the old domain is staged, no old set is held, and the fallback policy does not decide. The PEP
/// holds a ceiling first that lists both tables (IS3).
#[test]
fn case_322_a_cut_provisioning_after_a_domain_change_keeps_nothing_of_the_old_domain() {
    let mut enforcement_point = Installer::with("322cut", &anchor2(&INSTALL_KEYS, 2, &[], 2), &[], false);
    ceil(&mut enforcement_point, &[&narrower_table()]);
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    let old = h(&image(9));
    assert_eq!(enforcement_point.send(&[install_change(FALLBACK, &narrower_table(), &carried(2, &old), &old)]).event, "staged");
    assert!(!enforcement_point.pep.installed.staged.is_empty());
    let other = other_qualification(1);
    let domain = install::domain_sha256(Some(&other));
    enforcement_point.pep = open_built_with(&enforcement_point, other.clone());
    // SI6: provisioning restores directory modes before writing, so fail the second record copy write directly
    host_io::fault::fail_write("install-copy/record.json", 1);
    let cut = provision(&mut enforcement_point, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 2, domain))), &[]);
    assert!(cut.is_err(), "the second record copy could not be written");
    enforcement_point.pep = open_built_with(&enforcement_point, other);
    assert!(enforcement_point.pep.installed.staged.is_empty());
    assert!(enforcement_point.held(FALLBACK).is_none() && enforcement_point.pep.installed.held(SetKind::Fallback).is_none());
    assert!(enforcement_point.pep.drain().iter().all(|one| enforcement_point.read(one).event != "fallback"));
}

/// case_322: P4, CL4, IS6, IS10, a ceiling lost before the domain change, the `host` half. A host PEP holds a ceiling at
/// seq 1, loses both copies of its blobs, restarts built with another domain and is provisioned. The old ceiling at its
/// old seq is then `dist:seq-replay`, as in Python and C, since a set lost at that start is forgotten with its set id.
#[test]
fn case_322_a_ceiling_lost_before_the_domain_change_is_forgotten_with_its_set_id() {
    let mut enforcement_point = Installer::new("322s", 2);
    let tables: [&[u8]; 2] = [&image(5), &image(6)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    std::fs::remove_dir_all(enforcement_point.dist().join("install").join("blobs")).unwrap();
    std::fs::remove_dir_all(enforcement_point.dist().join("install-copy").join("blobs")).unwrap();
    let other = other_qualification(1);
    let domain = install::domain_sha256(Some(&other));
    enforcement_point.pep = open_built_with(&enforcement_point, other);
    assert!(enforcement_point.pep.installed.ceiling_lost);
    provision(&mut enforcement_point, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 0, domain))), &[]).unwrap();
    let again = enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) }));
    assert_eq!((again.event, again.cause.as_deref()), ("refused", Some("dist:seq-replay")));
}

/// case_322: P4, CL4, IS4, IS10, a cut provisioning seen by the old build, the `host` half. A host PEP holds a ceiling
/// and a fallback policy, restarts built with another domain, which forgets both sets on disk, and its provisioning is
/// cut before the new record is written (the first copy's path cannot be replaced). The old build then starts and
/// reads the record that start wrote from the second copy: it reads, holds neither set and keeps the ceiling lost.
#[test]
fn case_322_a_cut_before_the_new_record_leaves_the_old_build_the_record_its_start_wrote() {
    let mut enforcement_point = Installer::new("322o", 2);
    let tables: [&[u8]; 2] = [&image(5), &image(9)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    let other = other_qualification(1);
    let domain = install::domain_sha256(Some(&other));
    enforcement_point.pep = open_built_with(&enforcement_point, other);
    let first = enforcement_point.dist().join("install").join("record.json");
    std::fs::remove_file(&first).unwrap();
    std::fs::create_dir(&first).unwrap(); // the first copy of the new record cannot be written
    assert!(provision(&mut enforcement_point, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 0, domain))), &[]).is_err());
    std::fs::remove_dir(&first).unwrap();
    enforcement_point.reopen();
    assert!(!enforcement_point.pep.installed.record_lost && enforcement_point.pep.installed.ceiling_lost);
    assert!(enforcement_point.held(CEILING).is_none() && enforcement_point.held(FALLBACK).is_none());
    assert!(enforcement_point.pep.drain().iter().any(|one| {
        let read = enforcement_point.read(one);
        (read.event, read.cause.as_deref()) == ("refused", Some("dist:install-lost"))
    }));
}

/// A host PEP built with no layout holding a ceiling of two tables, a fallback policy and a release inside the ceiling,
/// for case 353.
fn held_for_353(tag: &str) -> Installer {
    let mut enforcement_point = Installer::plain(tag, 2);
    let tables: [&[u8]; 2] = [&image(5), &image(9)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    enforcement_point
}

/// case_353: CL4, IS10, SI5, the `host` half of the explorer's `ceil_new, fb_new, rel_under, startB, startA`. A host
/// PEP holding a ceiling, a fallback policy and a release inside the ceiling restarts built with another domain and then
/// with its own, with no provisioning between. The start in the other domain forgets both sets on disk, so the start
/// back in the record's domain reads the record, holds neither set, reports the ceiling lost with its subject and keeps
/// it lost through a further start. The old ceiling at its `seq` is `dist:seq-replay`, the old fallback policy and a
/// release outside the ceiling are `dist:install-lost` while it is lost, and a ceiling at a new `seq` comes back as a
/// widening, after which the old fallback policy is `dist:seq-replay`.
#[test]
fn case_353_a_start_back_in_the_records_domain_reads_no_dropped_set() {
    let mut enforcement_point = held_for_353("353");
    let tables: [&[u8]; 2] = [&image(5), &image(9)];
    let floors = enforcement_point.pep.installed.floors();
    enforcement_point.pep = open_built_with(&enforcement_point, other_qualification(1));
    assert!(enforcement_point.pep.drain().iter().any(|one| about(&enforcement_point.read(one)) == ("refused", Some("dist:install-lost"))));
    for _start in 0..2 {
        enforcement_point.reopen();
        let reported: Vec<_> = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).collect();
        assert!(reported.iter().any(|one| about(one) == ("refused", Some("dist:install-lost"))
            && Installer::entry(one).subject == "install.ceiling"));
        assert!(!enforcement_point.pep.installed.record_lost && enforcement_point.pep.installed.ceiling_lost);
        assert!(enforcement_point.held(CEILING).is_none() && enforcement_point.held(FALLBACK).is_none());
        assert_eq!((enforcement_point.seq_of(CEILING), enforcement_point.seq_of(FALLBACK)), (1, 1));
        assert_eq!(enforcement_point.pep.installed.floors(), floors);
        assert_eq!(enforcement_point.pep.decide(|| "release").unwrap().basis, Some("release"));
    }
    let old = enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) }));
    assert_eq!(about(&old), ("refused", Some("dist:seq-replay")));
    assert_eq!(about(&enforcement_point.send(&fallback_set(&image(9), &seq(1)))), ("refused", Some("dist:install-lost")));
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 2).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &seq(2))).event, "install-widened");
    assert_eq!(about(&enforcement_point.send(&fallback_set(&image(9), &seq(1)))), ("refused", Some("dist:seq-replay")));
}

/// case_353: CL4, IS10, SI4, the `host` half of a cut. The start in another domain of a host PEP holding a ceiling, a
/// fallback policy and a release fails at every count of its writes in turn, and is cut by a power loss at each. The
/// start back in the record's domain then holds both old sets with no ceiling lost, or neither with the ceiling lost,
/// and both are seen.
#[test]
fn case_353_a_cut_at_any_write_of_the_start_in_another_domain_leaves_the_old_record_or_the_forgotten_one() {
    // the start in another domain, with a write failed or cut as armed, then the start back in the record's domain:
    // whether the first start went through, and (ceiling held, fallback policy held, ceiling lost) after the second
    fn run(tag: &str, cut: bool, nth: usize) -> (bool, bool, (bool, bool, bool)) {
        use prismpath_hotswap_rs::host_adapter::HostAdapter;
        use prismpath_hotswap_rs::dist::pep::{Pep, REFUSE};
        let mut enforcement_point = held_for_353(tag);
        if cut {
            host_io::fault::cut(nth);
        } else {
            host_io::fault::fail_write("", nth);
        }
        let dir = enforcement_point.state_dir();
        let host = prismpath_hotswap_rs::host::PolicyHost::new(dir.to_str().unwrap(), Vec::new(), other_qualification(1),
                                                                 Vec::new()).unwrap();
        let started = Pep::with_install_copy(dir.to_str().unwrap(), HostAdapter::new(host), enforcement_point.key.clone(),
                                             clock_of(&enforcement_point.now), REFUSE, true, None).is_ok();
        let armed = host_io::fault::pending(); // a failure armed whose write never came
        host_io::fault::fail_write("\0never-match", usize::MAX);
        host_io::fault::restore();
        enforcement_point.reopen();
        let after = (enforcement_point.held(CEILING).is_some(), enforcement_point.held(FALLBACK).is_some(), enforcement_point.pep.installed.ceiling_lost);
        (started, armed, after)
    }
    let (old, new) = ((true, true, false), (false, false, true));
    let mut writes = 0;
    for nth in 1usize.. {
        let (started, armed, after) = run(&format!("353_fail_{nth}"), false, nth);
        assert!(after == old || after == new, "a failed write {nth}: {after:?}");
        if armed {
            assert!(started && after == new, "the start is through");
            writes = nth - 1;
            break;
        }
        assert!(nth < 200, "the start never completes");
    }
    assert!(writes > 2, "the start wrote {writes} times");
    let mut seen = Vec::new();
    for nth in 1..=writes + 1 {
        let (_started, _armed, after) = run(&format!("353_cut_{nth}"), true, nth);
        assert!(after == old || after == new, "a cut at write {nth}: {after:?}");
        seen.push(after);
    }
    assert!(seen.contains(&old) && seen.last() == Some(&new), "{seen:?}");
}

/// The start of `point`'s PEP built with another domain, with a write failed or cut as armed before it: whether it
/// started, and whether an armed failure never came.
fn start_in_another_domain(enforcement_point: &Installer, cut: Option<usize>, fail: Option<(&str, usize)>) -> (bool, bool) {
    use prismpath_hotswap_rs::host_adapter::HostAdapter;
    use prismpath_hotswap_rs::dist::pep::{Pep, REFUSE};
    if let Some(nth) = cut {
        host_io::fault::cut(nth);
    }
    if let Some((suffix, nth)) = fail {
        host_io::fault::fail_write(suffix, nth);
    }
    let dir = enforcement_point.state_dir();
    let host = prismpath_hotswap_rs::host::PolicyHost::new(dir.to_str().unwrap(), Vec::new(), other_qualification(1),
                                                             Vec::new()).unwrap();
    let started = Pep::with_install_copy(dir.to_str().unwrap(), HostAdapter::new(host), enforcement_point.key.clone(),
                                         clock_of(&enforcement_point.now), REFUSE, true, None).is_ok();
    let armed = host_io::fault::pending();
    host_io::fault::fail_write("\0never-match", usize::MAX);
    host_io::fault::restore();
    (started, armed)
}

/// case_353: CL4, IS10, SI4, a cut between the two record copies, the `host` half. The start in another domain of the
/// PEP of case 353 fails, or is cut, at every count of its writes in turn, among them the one between the first copy
/// of the record and the second. The PEP then starts built with its own domain, starts again, loses the first copy of
/// its record and starts once more. No start after one that held neither set holds an old set again, and no ceiling
/// comes back unless a start held it with nothing lost from the first.
#[test]
fn case_353_a_cut_between_the_record_copies_never_brings_the_forgotten_sets_back() {
    for cut in [false, true] {
        for nth in 1usize..=14 {
            let mut enforcement_point = held_for_353(&format!("353_copies_{cut}_{nth}"));
            if cut {
                start_in_another_domain(&enforcement_point, Some(nth), None);
            } else {
                start_in_another_domain(&enforcement_point, None, Some(("", nth)));
            }
            enforcement_point.reopen();
            let first = (enforcement_point.held(CEILING).is_some(), enforcement_point.held(FALLBACK).is_some(), enforcement_point.pep.installed.ceiling_lost);
            assert!(first == (true, true, false) || first == (false, false, true), "{cut} {nth}: {first:?}");
            enforcement_point.reopen();
            std::fs::remove_file(enforcement_point.dist().join("install").join("record.json")).unwrap();
            enforcement_point.reopen();
            let after = (enforcement_point.held(CEILING).is_some(), enforcement_point.held(FALLBACK).is_some(), enforcement_point.pep.installed.ceiling_lost);
            assert_eq!(after, first, "cut {cut} at write {nth}, then the first copy lost");
            assert!(!enforcement_point.pep.installed.record_lost, "cut {cut} at write {nth}");
        }
    }
}

/// case_353: CL4, SI4, a start in another domain tried again while the first copy of the record cannot be written,
/// the `host` half. Once, twice and three times in a row the start fails at that write. The PEP then starts built
/// with its own domain and reads its record: it holds both old sets with nothing lost, never a lost record.
#[test]
fn case_353_starts_in_another_domain_that_fail_again_and_again_never_lose_the_record() {
    for tries in 1..=3 {
        let mut enforcement_point = held_for_353(&format!("353_tries_{tries}"));
        for _ in 0..tries {
            let (started, armed) = start_in_another_domain(&enforcement_point, None, Some(("install/record.json", 1)));
            assert!(!started && !armed, "the write of the first copy fails");
        }
        enforcement_point.reopen();
        assert!(!enforcement_point.pep.installed.record_lost, "after {tries} failed starts");
        assert!(enforcement_point.held(CEILING).is_some() && enforcement_point.held(FALLBACK).is_some() && !enforcement_point.pep.installed.ceiling_lost);
    }
}

/// case_353: CL4, SI8, the `host` half. A fallback policy at a new `seq` whose apply fails at the first copy of the
/// record leaves an owed event in the witness for a record that never reached the disk. A start built with the PEP's
/// own domain makes no event and holds the old fallback policy. A start built with another domain makes no
/// `install-applied` or `install-widened` either, since the set was never in force and the forget drops it.
#[test]
fn case_353_a_start_in_another_domain_makes_no_event_for_a_set_never_in_force() {
    for other in [false, true] {
        let mut enforcement_point = held_for_353(&format!("353_owed_{other}"));
        host_io::fault::fail_write("install/record.json", 1);
        let (sealed, body) = &fallback_set(&image(5), &seq(2))[0];
        assert!(enforcement_point.pep.stage(sealed, body).is_err());
        host_io::fault::fail_write("\0never-match", usize::MAX);
        enforcement_point.pep = if other { open_built_with(&enforcement_point, other_qualification(1)) } else { enforcement_point.open().unwrap() };
        let events: Vec<_> = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one).event).collect();
        assert!(!events.iter().any(|event| event.starts_with("install-")), "{other}: {events:?}");
        if !other {
            assert_eq!(enforcement_point.seq_of(FALLBACK), 1);
        }
    }
}

/// case_353: CL4, IS4, the `host` half of the staged statement. A host PEP holds a ceiling and a fallback policy and
/// has an install change statement of its fallback policy staged. Built with another domain and then with its own, it
/// holds neither set and nothing staged, and the ceiling is lost.
#[test]
fn case_353_a_statement_staged_before_a_start_in_another_domain_is_not_staged_after_it() {
    let mut enforcement_point = Installer::with("353_staged", &anchor2(&INSTALL_KEYS, 2, &[], 2), &[], false);
    ceil(&mut enforcement_point, &[&narrower_table()]);
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    let old = h(&image(9));
    assert_eq!(enforcement_point.send(&[install_change(FALLBACK, &narrower_table(), &carried(2, &old), &old)]).event, "staged");
    assert!(!enforcement_point.pep.installed.staged.is_empty());
    enforcement_point.pep = open_built_with(&enforcement_point, other_qualification(1));
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.staged.is_empty());
    assert!(enforcement_point.held(CEILING).is_none() && enforcement_point.held(FALLBACK).is_none());
    assert!(enforcement_point.pep.installed.ceiling_lost && !enforcement_point.pep.installed.record_lost);
}

/// case_322: IS6, IS10, a ceiling after a replacement cut between its mark and its record, the `host` half. A host
/// PEP replaces its ceiling at a higher seq and is then sent a ceiling whose record cannot be written after its mark
/// is. At the next start no ceiling is lost, since the record still holds the replacement, and a release inside it
/// commits.
#[test]
fn case_322_a_ceiling_after_a_replacement_cut_after_its_mark_does_not_freeze_the_pep() {
    let mut enforcement_point = Installer::plain("322m", 2);
    let tables: [&[u8]; 2] = [&image(5), &image(6)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    let wider: [&[u8]; 3] = [&image(5), &image(6), &image(8)];
    assert_eq!(enforcement_point.send(&ceiling_set(&wider, &seq(2))).event, "install-widened");
    let first = enforcement_point.dist().join("install").join("record.json");
    std::fs::remove_file(&first).unwrap();
    std::fs::create_dir(&first).unwrap(); // the record of the next ceiling cannot be written after its mark is
    let ceiling = ceiling_set(&tables, &SetArgs { widens: false, replaces: enforcement_point.held(CEILING), ..seq(3) });
    let (sealed, body) = &ceiling[0];
    assert!(enforcement_point.pep.stage(sealed, body).is_err());
    std::fs::remove_dir(&first).unwrap();
    enforcement_point.reopen();
    assert!(!enforcement_point.pep.installed.ceiling_lost && enforcement_point.seq_of(CEILING) == 2);
    assert!(enforcement_point.pep.drain().iter().all(|one| enforcement_point.read(one).event != "refused"));
    assert_eq!(enforcement_point.commit(&image(8), &at(1)).event, "committed");
}

/// case_322: P4, CL4, IS6, IS10, a fallback policy lost at an earlier start, the `host` half. A host PEP holds a
/// fallback policy and a ceiling, loses both copies of its blobs, restarts with both lost, takes a ceiling at a new
/// seq as a widening, so the record is written again, restarts built with another domain and is provisioned. The old fallback policy at its
/// old seq is then `dist:seq-replay`, as in Python and C, since the record kept it named as lost.
#[test]
fn case_322_a_set_lost_at_an_earlier_start_is_forgotten_at_a_domain_change() {
    let mut enforcement_point = Installer::plain("322e", 2);
    let tables: [&[u8]; 2] = [&image(5), &image(9)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    std::fs::remove_dir_all(enforcement_point.dist().join("install").join("blobs")).unwrap();
    std::fs::remove_dir_all(enforcement_point.dist().join("install-copy").join("blobs")).unwrap();
    enforcement_point.reopen();
    assert!(enforcement_point.held(FALLBACK).is_none() && enforcement_point.pep.installed.ceiling_lost);
    let replaced = enforcement_point.send(&ceiling_set(&tables, &seq(2)));
    assert_eq!(replaced.event, "install-widened", "{:?}", replaced.cause);
    let other = other_qualification(1);
    let domain = install::domain_sha256(Some(&other));
    enforcement_point.pep = open_built_with(&enforcement_point, other);
    provision(&mut enforcement_point, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 0, domain))), &[]).unwrap();
    assert!(enforcement_point.pep.installed.ceiling_lost); // the ceiling of the old domain comes back at a new seq first
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &seq(3))).event, "install-widened");
    let again = enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    assert_eq!((again.event, again.cause.as_deref()), ("refused", Some("dist:seq-replay")));
}

/// Make the first copy of the install record unwritable for one call, `f`, and put it back.
fn with_first_record_copy_unwritable<T>(enforcement_point: &mut Installer, f: impl FnOnce(&mut Installer) -> T) -> T {
    let first = enforcement_point.dist().join("install").join("record.json");
    let kept = std::fs::read(&first).ok();
    let _ = std::fs::remove_file(&first);
    std::fs::create_dir(&first).unwrap();
    let out = f(enforcement_point);
    std::fs::remove_dir(&first).unwrap();
    if let Some(raw) = kept {
        std::fs::write(&first, raw).unwrap();
    }
    out
}

/// case_322: IS10, CL1, a failed record write while a ceiling is lost, the `host` half (round 6 B1). A host PEP whose
/// ceiling is lost with its blobs is sent a ceiling at a new seq whose record write fails, and is then provisioned
/// again with its own anchor. The ceiling is still lost, a release outside it is `dist:install-lost`, and after a
/// restart the ceiling is still lost and marked.
#[test]
fn case_322_a_lost_ceiling_stays_lost_after_a_failed_record_write_and_a_provisioning() {
    let mut enforcement_point = Installer::plain("322f", 2);
    let tables: [&[u8]; 2] = [&image(5), &image(6)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    std::fs::remove_dir_all(enforcement_point.dist().join("install").join("blobs")).unwrap();
    std::fs::remove_dir_all(enforcement_point.dist().join("install-copy").join("blobs")).unwrap();
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.ceiling_lost);
    let ceiling = ceiling_set(&tables, &SetArgs { widens: true, ..seq(2) });
    let failed = with_first_record_copy_unwritable(&mut enforcement_point, |enforcement_point| enforcement_point.pep.stage(&ceiling[0].0, &ceiling[0].1).is_err());
    assert!(failed);
    assert!(enforcement_point.pep.installed.ceiling_lost);
    provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 0), &[]).unwrap();
    assert!(enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).cause.as_deref(), Some("dist:install-lost"));
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.ceiling_lost && enforcement_point.pep.installed.marks.ceiling);
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).cause.as_deref(), Some("dist:install-lost"));
}

/// case_322: P4, CL4, IS10, a replacement answered as failed, the `host` half (round 6 S2). A host PEP holding a
/// ceiling is sent a ceiling at a higher seq and the record write fails, so it keeps the ceiling it held. It restarts
/// built with another domain and is provisioned. The ceiling is lost, since the mark stayed set, and a release outside
/// it is `dist:install-lost`.
#[test]
fn case_322_a_ceiling_whose_record_did_not_save_leaves_the_ceiling_marked() {
    let mut enforcement_point = Installer::plain("322w2", 2);
    let tables: [&[u8]; 2] = [&image(5), &image(6)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    let held = enforcement_point.held(CEILING);
    let wider = ceiling_set(&[&image(5), &image(6), &image(7)], &seq(2));
    let failed = with_first_record_copy_unwritable(&mut enforcement_point, |enforcement_point| enforcement_point.pep.stage(&wider[0].0, &wider[0].1).is_err());
    assert!(failed && enforcement_point.pep.installed.marks.ceiling && enforcement_point.held(CEILING) == held && enforcement_point.seq_of(CEILING) == 1);
    let other = other_qualification(1);
    let domain = install::domain_sha256(Some(&other));
    enforcement_point.pep = open_built_with(&enforcement_point, other);
    provision(&mut enforcement_point, &anchor2_checked(&["A"], "C", Some((&INSTALL_KEYS, 2, &[], 0, domain))), &[]).unwrap();
    assert!(enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).cause.as_deref(), Some("dist:install-lost"));
}

/// Make `path` a directory that holds a file for one call, `f`, so a write or a removal of it fails, and put it back.
fn with_unwritable<T>(enforcement_point: &mut Installer, path: std::path::PathBuf, f: impl FnOnce(&mut Installer) -> T) -> T {
    let kept = std::fs::read(&path).ok();
    let _ = std::fs::remove_file(&path);
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("in-the-way"), b"x").unwrap();
    let out = f(enforcement_point);
    std::fs::remove_dir_all(&path).unwrap();
    if let Some(raw) = kept {
        std::fs::write(&path, raw).unwrap();
    }
    out
}

/// case_322: IS4, the one rule for a failed write, the `host` half: an install statement whose staged.json write
/// fails is not staged in memory, and sent again it is applied. The PEP holds a ceiling first (IS3).
#[test]
fn case_322_an_install_statement_whose_staged_write_fails_is_not_staged() {
    let mut enforcement_point = Installer::new("322wa", 2);
    ceil(&mut enforcement_point, &[]);
    let pairs = fallback_set(&image(9), &seq(1));
    let staged = enforcement_point.dist().join("install").join("staged.json");
    let failed = with_unwritable(&mut enforcement_point, staged, |enforcement_point| enforcement_point.pep.stage(&pairs[0].0, &pairs[0].1).is_err());
    assert!(failed && enforcement_point.pep.installed.staged.is_empty() && enforcement_point.held(FALLBACK).is_none());
    assert_eq!(enforcement_point.send(&pairs).event, "install-widened");
}

/// case_322: IS15, the one rule for a failed write, the `host` half: an install change statement whose staged.json
/// write fails is not staged in memory. The PEP holds a ceiling first that lists the narrower table (IS3).
#[test]
fn case_322_an_install_change_statement_whose_staged_write_fails_is_not_staged() {
    let mut enforcement_point = Installer::with("322wb", &anchor2(&INSTALL_KEYS, 2, &[], 2), &[], false);
    ceil(&mut enforcement_point, &[&narrower_table()]);
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).event, "install-widened");
    let old = h(&image(9));
    let change = install_change(FALLBACK, &narrower_table(), &carried(2, &old), &old);
    let staged = enforcement_point.dist().join("install").join("staged.json");
    let failed = with_unwritable(&mut enforcement_point, staged, |enforcement_point| enforcement_point.pep.stage(&change.0, &change.1).is_err());
    assert!(failed && enforcement_point.pep.installed.staged.is_empty());
}

/// case_322: A1, the one rule for a failed write, the `host` half: an abort whose removal of staged.json fails leaves
/// the release staged in memory, as on disk.
#[test]
fn case_322_an_abort_whose_removal_fails_leaves_the_release_staged() {
    let mut enforcement_point = Installer::plain("322wc", 2);
    ceil(&mut enforcement_point, &[]);
    let sealed = ppt(&image(6), &at(1));
    if let Some((statement_sealed, statement)) = covering_statement(&sealed) {
        enforcement_point.pep.stage(&statement_sealed, &statement).unwrap();
    }
    assert_eq!(enforcement_point.send(&[(sealed, image(6))]).event, "staged");
    let staged = enforcement_point.state_dir().join("dist").join("staged.json");
    let failed = with_unwritable(&mut enforcement_point, staged, |enforcement_point| enforcement_point.pep.abort(STREAM, 1, &h(&image(6))).is_err());
    assert!(failed && enforcement_point.pep.staged().is_some());
}

/// case_322: T1, V13, the one rule for a failed write, the `host` half: a time floor raised by an envelope whose trust
/// store write fails is not raised in memory.
#[test]
fn case_322_a_time_floor_whose_write_fails_is_not_raised() {
    let mut enforcement_point = Installer::new("322wd", 2);
    let before = enforcement_point.pep.trust().time_floor;
    let sealed = ppt(&image(6), &Args { not_before: NOW - 60, ..at(1) });
    let trust = enforcement_point.state_dir().join("dist").join("trust.json");
    let failed = with_unwritable(&mut enforcement_point, trust, |enforcement_point| enforcement_point.pep.stage(&sealed, &image(6)).is_err());
    assert!(failed);
    assert_eq!(enforcement_point.pep.trust().time_floor, before);
}

/// case_322: IS6, IS10, the one rule for a failed write, the `host` half: a PEP whose ceiling is lost is provisioned
/// with a key set that shares no key, and the record write fails. The ceiling is still lost in memory, as on disk,
/// and a release outside it is `dist:install-lost`.
#[test]
fn case_322_a_provisioning_whose_record_write_fails_keeps_the_ceiling_lost() {
    let mut enforcement_point = Installer::plain("322we", 2);
    let tables: [&[u8]; 2] = [&image(5), &image(6)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    std::fs::remove_dir_all(enforcement_point.dist().join("install").join("blobs")).unwrap();
    std::fs::remove_dir_all(enforcement_point.dist().join("install-copy").join("blobs")).unwrap();
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.ceiling_lost);
    let disjoint = anchor2_checked(&["A"], "C", Some((&["N4", "N5"], 2, &[], 1, domain())));
    let failed = with_first_record_copy_unwritable(&mut enforcement_point, |enforcement_point| provision(enforcement_point, &disjoint, &[]).is_err());
    assert!(failed && enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(stage_release(&mut enforcement_point, &image(8), 1).cause.as_deref(), Some("dist:install-lost"));
}

/// case_322: IS10, the one rule for a failed write, the `host` half: a lost ceiling healed by a ceiling at a new seq
/// whose record is written and whose write of install/staged.json after it fails. The PEP holds the new ceiling, as
/// the disk does, so the ceiling is no longer lost and a release inside it stages.
#[test]
fn case_322_a_ceiling_that_heals_a_lost_one_is_not_lost_when_its_staged_write_fails() {
    let mut enforcement_point = Installer::plain("322wf", 2);
    let tables: [&[u8]; 2] = [&image(5), &image(6)];
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    enforcement_point.commit(&image(5), &at(1));
    std::fs::remove_dir_all(enforcement_point.dist().join("install").join("blobs")).unwrap();
    std::fs::remove_dir_all(enforcement_point.dist().join("install-copy").join("blobs")).unwrap();
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.ceiling_lost);
    let healing = ceiling_set(&tables, &SetArgs { widens: true, ..seq(2) });
    // the first write of install/staged.json stages the statement, the second drops it once its record is written
    host_io::fault::fail_write("install/staged.json", 2);
    let failed = healing.iter().map(|(sealed, body)| enforcement_point.pep.stage(sealed, body)).any(|answer| answer.is_err());
    assert!(failed && enforcement_point.held(CEILING).is_some());
    assert!(!enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(stage_release(&mut enforcement_point, &image(6), 2).event, "staged");
}

/// case_322: RB1, CL2, the one rule for a failed write, the `host` half: a rollback to a kept release above the
/// ceiling drops it, and the write of active.json that says so fails. The PEP still keeps the release, as the disk
/// does, and the rollback asked again is `dist:above-ceiling`.
#[test]
fn case_322_a_kept_release_dropped_while_its_record_cannot_be_written_is_still_kept() {
    let mut enforcement_point = Installer::plain("322wg", 2);
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5), &image(6)], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    enforcement_point.commit(&image(5), &at(1));
    enforcement_point.commit(&image(6), &at(2));
    assert!(enforcement_point.pep.previous().is_some());
    let narrower = SetArgs { widens: false, replaces: enforcement_point.held(CEILING), ..seq(2) };
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(6)], &narrower)).event, "install-applied");
    let active = enforcement_point.state_dir().join("dist").join("active.json");
    let failed = with_unwritable(&mut enforcement_point, active, |enforcement_point| enforcement_point.pep.rollback().is_err());
    assert!(failed && enforcement_point.pep.previous().is_some());
    let rolled = enforcement_point.pep.rollback().unwrap();
    assert_eq!(enforcement_point.read(&rolled).cause.as_deref(), Some("dist:above-ceiling"));
    assert!(enforcement_point.pep.previous().is_none());
}

/// case_227: IS13, IS6, P3. A PEP with an install threshold of 1, a floor of section 6 at 7, a time floor a day ahead
/// of its clock and an action floor at `seq` 2 applies an install provisioning with an action floor at 3 with event
/// `install-applied` and its floor of section 6, trust sequence and time floor unchanged; the same again changes
/// nothing; one at 2 is `dist:seq-replay`; a release at `seq` 6 is `dist:seq-replay`; a `locked` PEP takes an install
/// provisioning and stays `locked`.
#[test]
fn case_227_an_install_provisioning_changes_only_the_install_part() {
    let mut enforcement_point = Installer::new("227", 1);
    let one = |seq: i64, widens: bool| SetArgs { signers: vec!["N1"], widens, replaces: (!widens).then(|| h(&good_table())), ..SetArgs { seq, ..SetArgs::default() } };
    enforcement_point.pep.provision_install(&floor_set(&good_table(), &one(2, true))).unwrap();
    let tables = bound_tables();
    let mut listed: Vec<&[u8]> = tables.iter().map(Vec::as_slice).collect();
    let floor = good_table();
    listed.push(&floor);
    enforcement_point.pep.provision_install(&ceiling_set(&listed, &SetArgs { signers: vec!["N1"], widens: false, ..seq(1) })).unwrap(); // IS3
    assert_eq!(enforcement_point.commit(&image(5), &at(7)).event, "committed");
    enforcement_point.now.set(NOW - 86_400);
    let (floor, trust_seq, time_floor) = (enforcement_point.pep.floor().clone(), enforcement_point.pep.trust().trust_seq, enforcement_point.pep.trust().time_floor);
    assert!(time_floor > NOW - 86_400);
    let three = floor_set(&good_table(), &one(3, false));
    let records = enforcement_point.pep.provision_install(&three).unwrap();
    assert_eq!(about(&enforcement_point.read(records.last().unwrap())), ("install-applied", None));
    assert_eq!((enforcement_point.pep.floor(), enforcement_point.pep.trust().trust_seq, enforcement_point.pep.trust().time_floor), (&floor, trust_seq, time_floor));
    let records = enforcement_point.pep.provision_install(&three).unwrap();
    assert_eq!(enforcement_point.read(records.last().unwrap()).event, "beat");
    let records = enforcement_point.pep.provision_install(&floor_set(&good_table(), &one(2, false))).unwrap();
    assert_eq!(enforcement_point.read(records.last().unwrap()).cause.as_deref(), Some("dist:seq-replay"));
    assert_eq!(enforcement_point.send(&[(ppt(&image(7), &at(6)), image(7))]).cause.as_deref(), Some("dist:seq-replay"));
    std::fs::write(enforcement_point.dist().join("floor.json"), b"not a floor").unwrap();
    enforcement_point.reopen();
    let records = enforcement_point.pep.provision_install(&floor_set(&good_table(), &one(4, false))).unwrap();
    let last = enforcement_point.read(records.last().unwrap());
    assert_eq!((last.event, last.state), ("install-applied", "locked"));
    assert_eq!(enforcement_point.pep.state(), "locked");
}

/// case_215: IS10. A PEP whose every copy of its ceiling is unreadable reports `refused` with `dist:install-lost`,
/// keeps its release deciding, refuses an offered release, a rollback and an action floor with `dist:install-lost`,
/// then applies a ceiling at a new `seq` and stages a release inside it. A PEP that held a ceiling and whose install
/// record does not read refuses a release with `dist:install-lost` until it is provisioned.
#[test]
fn case_215_a_lost_ceiling_never_fails_open() {
    let mut enforcement_point = Installer::plain("215", 2);
    let tables: [&[u8]; 3] = [&image(5), &image(7), &good_table()];
    enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.commit(&image(5), &at(1));
    enforcement_point.commit(&image(7), &at(2));
    let list = h(&install::ceiling_body(&tables).unwrap()).to_string();
    for dir in ["install/blobs", "install-copy/blobs"] {
        std::fs::write(enforcement_point.dist().join(dir).join(&list), b"unreadable").unwrap();
    }
    enforcement_point.reopen();
    assert!(enforcement_point.pep.drain().iter().any(|one| about(&enforcement_point.read(one)) == ("refused", Some("dist:install-lost"))));
    assert_eq!(enforcement_point.pep.decide(|| "release").unwrap().decision, Some("release"));
    assert_eq!(enforcement_point.send(&[(ppt(&image(5), &at(3)), image(5))]).cause.as_deref(), Some("dist:install-lost"));
    let rolled = enforcement_point.pep.rollback().unwrap();
    assert_eq!(enforcement_point.read(&rolled).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(1))).cause.as_deref(), Some("dist:install-lost"));
    // IS12: the resend follows the lost set, so it names that set's policy hash and not the empty string
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(2) })).cause.as_deref(), Some("dist:widening-unsigned"));
    let lost = h(&install::ceiling_body(&tables).unwrap());
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, replaces: Some(lost), ..seq(2) })).event, "install-applied");
    let sealed = ppt(&image(5), &Args { widens: false, replaces: Some(h(&image(7))), ..at(3) });
    assert_eq!(enforcement_point.send(&[(sealed, image(5))]).cause.as_deref(), Some("dist:widening-unsigned"));
    assert_eq!(enforcement_point.send(&[covering_statement(&ppt(&image(5), &at(3))).unwrap(), (ppt(&image(5), &at(3)), image(5))]).event, "staged");

    let mut enforcement_point = Installer::plain("215b", 2);
    enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.commit(&image(5), &at(1));
    for path in ["install/record.json", "install-copy/record.json"] {
        std::fs::write(enforcement_point.dist().join(path), b"unreadable").unwrap();
    }
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.ceiling_lost);
    assert_eq!(enforcement_point.send(&[(ppt(&image(7), &at(2)), image(7))]).cause.as_deref(), Some("dist:install-lost"));
    provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 0), &[]).unwrap();
    // SI5: the provisioning starts the ceiling's sequence at the witness's floor, so the ceiling the mark names stays
    // lost until a ceiling at a higher seq arrives
    assert_eq!(enforcement_point.send(&[covering_statement(&ppt(&image(7), &at(2))).unwrap(), (ppt(&image(7), &at(2)), image(7))]).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: true, ..seq(2) })).event, "install-widened");
    assert_eq!(enforcement_point.send(&[covering_statement(&ppt(&image(7), &at(2))).unwrap(), (ppt(&image(7), &at(2)), image(7))]).event, "staged");
}

// ------------------------------------------------------------------ FB1 to FB8: the fallback policy

/// A plain host PEP, which takes no action floor, with a ceiling and the fallback policy `image(9)`.
fn fallback_enforcement_point(tag: &str) -> Installer {
    let mut enforcement_point = Installer::plain(tag, 2);
    ceil(&mut enforcement_point, &[]);
    enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    enforcement_point
}

fn lock(enforcement_point: &mut Installer) {
    std::fs::write(enforcement_point.dist().join("floor.json"), b"not a floor").unwrap();
    enforcement_point.reopen();
    assert_eq!(enforcement_point.pep.state(), "locked");
}

fn assert_fallback(enforcement_point: &mut Installer, record: &state_record::StateRecord, cause: &str, state: &str) {
    assert_eq!(about(record), ("fallback", Some(cause)));
    assert!(record.fallback, "FB2: bit 4");
    assert_eq!((record.state, record.active_policy, record.active_seq), (state, [0u8; 16], 0));
    let decision = enforcement_point.pep.decide(|| "fallback").unwrap();
    assert_eq!((decision.decision, decision.basis), (Some("fallback"), Some("fallback")));
    assert_eq!(decision.policy_sha256, Some(h(&image(9))));
    assert_eq!(enforcement_point.host_active(), json!(h(&image(9)).as_str()), "FB1: the host runs the fallback table");
}

/// case_195: FB1, FB2, FB3, the `host` half. A host PEP with a fallback policy whose release expires, whose active
/// release is revoked, which starts with nothing committed and which loses its floor of section 6 goes to the
/// fallback policy each time: event `fallback` with `dist:expired`, `dist:revoked`, `dist:fallback` and
/// `dist:floor-lost`, bit 4 set, status 0 three times and 2 once, zeros for the active hash, and no decision is
/// `dist:policy-lapsed`.
#[test]
fn case_195_the_fallback_policy_decides_whenever_no_release_does() {
    let mut enforcement_point = fallback_enforcement_point("195a");
    enforcement_point.commit(&image(5), &at(1));
    enforcement_point.now.set(EXPIRES);
    let signed = enforcement_point.pep.tick().unwrap().unwrap();
    let record = enforcement_point.read(&signed);
    assert_fallback(&mut enforcement_point, &record, "dist:expired", "no-policy");

    let mut enforcement_point = fallback_enforcement_point("195b");
    enforcement_point.commit(&image(5), &at(1));
    let release = env::envelope_id(env::unseal(&ppt(&image(5), &at(1))).unwrap().0);
    let list = revocation(&[release], &[], &[], &[]);
    enforcement_point.send(&[(trust_statement(ArtifactKind::TrustRevocation, &list, 1, &["A"], &[TargetKind::Host]), list)]);
    let lapsed = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).find(|record| record.event == "fallback").unwrap();
    assert_fallback(&mut enforcement_point, &lapsed, "dist:revoked", "no-policy");

    let mut enforcement_point = fallback_enforcement_point("195c");
    enforcement_point.reopen();
    let started = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).find(|record| record.event == "fallback").unwrap();
    assert_fallback(&mut enforcement_point, &started, "dist:fallback", "no-policy");

    let mut enforcement_point = fallback_enforcement_point("195d");
    enforcement_point.commit(&image(5), &at(1));
    lock(&mut enforcement_point);
    let locked = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).find(|record| record.event == "fallback").unwrap();
    assert_fallback(&mut enforcement_point, &locked, "dist:floor-lost", "locked");
}

/// case_197: FB1, X3. A PEP with an action floor and no fallback policy whose release expires is `no-policy` with
/// event `lapsed` and `dist:expired`, bit 4 clear, and every request the floor is silent on is `dist:policy-lapsed`.
#[test]
fn case_197_with_no_fallback_policy_a_lapse_refuses_as_before() {
    let mut enforcement_point = floor_enforcement_point("197");
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    enforcement_point.now.set(EXPIRES);
    let signed = enforcement_point.pep.tick().unwrap().unwrap();
    let record = enforcement_point.read(&signed);
    assert_eq!((about(&record), record.state, record.fallback), (("lapsed", Some("dist:expired")), "no-policy", false));
    let silent = enforcement_point.pep.decide_request(Some(&request([9, 3, 0, 0])), || "release").unwrap();
    assert_eq!((silent.basis, silent.cause), (None, Some("dist:policy-lapsed")));
}

/// case_199: FB5, FB2. A PEP under its fallback policy refuses a release with no widening statement and one whose
/// statement's `from` holds the fallback policy's hash with `dist:widening-unsigned`, and commits one whose
/// statement's `from` is empty with bit 4 clear. A `locked` PEP under its fallback policy admits no release and
/// decides under the fallback policy until it is provisioned.
#[test]
fn case_199_only_a_widening_release_ends_the_fallback_policy() {
    let mut enforcement_point = fallback_enforcement_point("199");
    let sealed = ppt(&image(5), &at(1));
    assert_eq!(enforcement_point.send(&[(sealed.clone(), image(5))]).cause.as_deref(), Some("dist:widening-unsigned"));
    let from_fallback = statement_of(&sealed, &[h(&image(9))]);
    enforcement_point.send(&[from_fallback]);
    assert_eq!(enforcement_point.send(&[(sealed.clone(), image(5))]).cause.as_deref(), Some("dist:widening-unsigned"));
    let record = enforcement_point.commit(&image(5), &at(2));
    assert_eq!((record.event, record.fallback, record.state), ("committed", false, "active"));

    let mut enforcement_point = fallback_enforcement_point("199b");
    lock(&mut enforcement_point);
    let refused = enforcement_point.send(&[covering_statement(&ppt(&image(5), &at(1))).unwrap(), (ppt(&image(5), &at(1)), image(5))]);
    assert_eq!(refused.cause.as_deref(), Some("dist:floor-lost"));
    assert_eq!(enforcement_point.pep.decide(|| "fallback").unwrap().basis, Some("fallback"));
    provision(&mut enforcement_point, &anchor2(&INSTALL_KEYS, 2, &[], 0), &[]).unwrap();
    assert_eq!(enforcement_point.pep.state(), "no-policy");
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
}

/// case_201: FB7, X2. A cut off PEP with a fallback policy decides under its release until `expires`, then under the
/// fallback policy for a whole year with no message.
#[test]
fn case_201_a_cut_off_pep_falls_to_its_fallback_policy_for_as_long_as_it_is_cut_off() {
    let mut enforcement_point = fallback_enforcement_point("201");
    enforcement_point.commit(&image(5), &at(1));
    enforcement_point.now.set(EXPIRES - 1);
    assert_eq!(enforcement_point.pep.decide(|| "x").unwrap().basis, Some("release"));
    enforcement_point.now.set(EXPIRES);
    assert_eq!(enforcement_point.pep.decide(|| "x").unwrap().basis, Some("fallback"));
    enforcement_point.now.set(EXPIRES + 365 * 86_400);
    enforcement_point.pep.tick().unwrap();
    assert_eq!(enforcement_point.pep.decide(|| "x").unwrap().basis, Some("fallback"));
}

/// case_202: FB8, IS12, the `host` half. A PEP under its fallback policy decides under each new fallback policy at
/// once with bit 4 still set; on `host` every changed table is larger (IS12), so each says it widens and is applied
/// with event `install-widened`. A PEP with an active release holds the new one with the same event while its
/// release keeps deciding.
#[test]
fn case_202_a_new_fallback_policy_decides_at_once_where_the_fallback_policy_decides() {
    let mut enforcement_point = fallback_enforcement_point("202");
    for (seq, table) in [(2, image(8)), (3, image(3))] {
        let record = enforcement_point.send(&fallback_set(&table, &SetArgs { replaces: Some(enforcement_point.held(FALLBACK).unwrap()), ..SetArgs { seq, ..SetArgs::default() } }));
        assert_eq!((record.event, record.fallback), ("install-widened", true));
        assert_eq!(enforcement_point.host_active(), json!(h(&table).as_str()));
    }
    let unsigned = fallback_set(&image(2), &SetArgs { widens: false, replaces: Some(h(&image(3))), ..seq(4) });
    assert_eq!(enforcement_point.send(&unsigned).cause.as_deref(), Some("dist:widening-unsigned"));

    let mut enforcement_point = fallback_enforcement_point("202b");
    enforcement_point.commit(&image(5), &at(1));
    let record = enforcement_point.send(&fallback_set(&image(3), &SetArgs { replaces: Some(h(&image(9))), ..seq(2) }));
    assert_eq!((record.event, record.fallback, record.state), ("install-widened", false, "active"));
    assert_eq!(enforcement_point.held(FALLBACK), Some(h(&image(3))));
    assert_eq!(enforcement_point.host_active(), json!(h(&image(5)).as_str()));
}

// ------------------------------------------------------------------ CL1 to CL3: the ceiling

/// case_204: CL2, C3, RB2. A release inside the ceiling is staged, a narrower ceiling it is above is applied and it
/// is still staged, and its commit is `dist:above-ceiling` and drops it. The same with a kept release and a rollback.
#[test]
fn case_204_a_staged_or_kept_release_meets_a_newer_ceiling_at_commit_and_at_rollback() {
    let mut enforcement_point = Installer::plain("204", 2);
    enforcement_point.send(&ceiling_set(&[&image(5), &image(7)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.commit(&image(5), &at(1));
    let sealed = ppt(&image(7), &at(2));
    enforcement_point.send(&[covering_statement(&sealed).unwrap(), (sealed, image(7))]);
    let narrower = SetArgs { widens: false, replaces: enforcement_point.held(CEILING), ..seq(2) };
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5)], &narrower)).event, "install-applied");
    assert!(enforcement_point.pep.staged().is_some());
    let signed = enforcement_point.pep.commit(STREAM, 2, &h(&image(7)), 0).unwrap();
    let record = enforcement_point.read(&signed);
    assert_eq!(record.cause.as_deref(), Some("dist:above-ceiling"));
    assert!(enforcement_point.pep.staged().is_none());

    let mut enforcement_point = Installer::plain("204b", 2);
    enforcement_point.send(&ceiling_set(&[&image(5), &image(7)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.commit(&image(5), &at(1));
    enforcement_point.commit(&image(7), &at(2));
    let narrower = SetArgs { widens: false, replaces: enforcement_point.held(CEILING), ..seq(2) };
    enforcement_point.send(&ceiling_set(&[&image(7)], &narrower));
    assert!(enforcement_point.pep.previous().is_some());
    let rolled = enforcement_point.pep.rollback().unwrap();
    assert_eq!(enforcement_point.read(&rolled).cause.as_deref(), Some("dist:above-ceiling"));
    assert!(enforcement_point.pep.previous().is_none());
}

/// case_205: CL3, IS12, AF1, the `host` half. A PEP with a ceiling refuses an action floor above it, a fallback
/// policy above it and a ceiling its held floor is above with `dist:above-ceiling`, nothing changed. A ceiling its
/// active release is above, with `widens` false, narrows, so it is applied with event `install-applied` and the release lapses with
/// `dist:above-ceiling`, to the fallback policy where it holds one and to `no-policy` where it does not.
#[test]
fn case_205_everything_a_pep_decides_under_is_inside_its_ceiling() {
    let mut enforcement_point = Installer::new("205", 2);
    enforcement_point.send(&ceiling_set(&[&image(5), &good_table()], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.send(&floor_set(&good_table(), &seq(1)));
    let before = enforcement_point.pep.installed.record.clone();
    assert_eq!(enforcement_point.send(&floor_set(&floor_of(4), &seq(2))).cause.as_deref(), Some("dist:above-ceiling"));
    assert_eq!(enforcement_point.send(&fallback_set(&image(9), &seq(1))).cause.as_deref(), Some("dist:above-ceiling"));
    let replaces = enforcement_point.held(CEILING);
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5)], &SetArgs { widens: false, replaces: replaces.clone(), ..seq(2) })).cause.as_deref(), Some("dist:above-ceiling"));
    assert_eq!(enforcement_point.pep.installed.record, before);

    for (tag, fallback) in [("205b", true), ("205c", false)] {
        let mut enforcement_point = Installer::plain(tag, 2);
        let (five, seven, nine) = (image(5), image(7), image(9));
        let listed: Vec<&[u8]> = if fallback { vec![&five, &nine] } else { vec![&five, &seven] };
        enforcement_point.send(&ceiling_set(&listed, &SetArgs { widens: false, ..seq(1) }));
        if fallback {
            enforcement_point.send(&fallback_set(&image(9), &seq(1)));
        }
        enforcement_point.commit(&image(5), &at(1));
        let narrower: Vec<&[u8]> = if fallback { vec![&nine] } else { vec![&seven] };
        let applied = enforcement_point.send(&ceiling_set(&narrower, &SetArgs { widens: false, replaces: enforcement_point.held(CEILING), ..seq(2) }));
        assert_eq!(about(&applied), ("install-applied", None)); // IS12: a narrower ceiling is no widening
        let lapse = enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).last().unwrap();
        let event = if fallback { "fallback" } else { "lapsed" };
        assert_eq!((about(&lapse), lapse.state), ((event, Some("dist:above-ceiling")), "no-policy"));
    }
}

// ------------------------------------------------------------------ AF1 to AF10: the action floor

fn floor_enforcement_point(tag: &str) -> Installer {
    let mut enforcement_point = Installer::new(tag, 2);
    enforcement_point.send(&floor_set(&good_table(), &seq(1)));
    let floors = floor_tables();
    ceil(&mut enforcement_point, &floors.iter().map(Vec::as_slice).collect::<Vec<_>>());
    enforcement_point
}

/// The floor tables the tests of a `floor_point` hold, which its ceiling lists.
fn floor_tables() -> Vec<Vec<u8>> {
    let mut out = vec![good_table(), narrower_table(), table(&[vec![(0, EQ, 3), (1, GE, 4), (1, LE, 5)]])];
    out.extend((1..=9).map(floor_of));
    out
}

/// case_186: AF1, the `host` half. A request the action floor allows is allowed with basis `floor` by a PEP whose
/// active release refuses it, in `no-policy`, in `locked` and under the fallback policy.
#[test]
fn case_186_the_action_floor_allows_in_every_state() {
    let inside = [3, 3, 0, 0];
    let mut enforcement_point = floor_enforcement_point("186");
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"), "no-policy");
    enforcement_point.commit(&image(5), &at(1));
    assert_eq!(enforcement_point.pep.decide_request(None, || "refuse").unwrap().basis, Some("release"));
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"), "a release that refuses cmd 3");
    lock(&mut enforcement_point);
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"), "locked");
    let mut enforcement_point = floor_enforcement_point("186b");
    enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    assert!(enforcement_point.pep.fallback_decides());
    let decision = enforcement_point.pep.decide_request(Some(&request(inside)), || "fallback").unwrap();
    assert_eq!((decision.basis, decision.cause, decision.decision), (Some("floor"), Some("dist:floor-allowed"), None));
}

/// case_188: AF2, the `host` half. A table floor only allows, so a request it refuses, and a decision with no request
/// it can read, leave the release's own answer, and in `no-policy` with no fallback policy `dist:policy-lapsed`.
#[test]
fn case_188_a_floor_that_does_not_allow_is_silent() {
    let mut enforcement_point = floor_enforcement_point("188");
    enforcement_point.commit(&image(5), &at(1));
    let refused = enforcement_point.pep.decide_request(Some(&request([9, 3, 0, 0])), || "release").unwrap();
    assert_eq!((refused.basis, refused.decision), (Some("release"), Some("release")));
    assert_eq!(enforcement_point.pep.decide_request(None, || "release").unwrap().basis, Some("release"));
    let mut enforcement_point = floor_enforcement_point("188b");
    for asked in [Some(request([9, 3, 0, 0])), None] {
        let decision = enforcement_point.pep.decide_request(asked.as_ref(), || "release").unwrap();
        assert_eq!((decision.basis, decision.cause), (None, Some("dist:policy-lapsed")));
    }
}

/// case_189: AF3. A PEP with an action floor whose release expires, which is sent a revocation of everything the
/// authority signed, loses its floor of section 6, is sent every unsigned message type, sees the key that signed its
/// floor retired and runs ten years past the floor's `not_before`, still has its floor allow the same request.
#[test]
fn case_189_the_action_floor_never_lapses() {
    let inside = [3, 3, 0, 0];
    let mut enforcement_point = floor_enforcement_point("189");
    enforcement_point.commit(&image(5), &at(1));
    enforcement_point.now.set(EXPIRES);
    enforcement_point.pep.tick().unwrap();
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"));
    let release = env::envelope_id(env::unseal(&ppt(&image(5), &at(1))).unwrap().0);
    let list = revocation(&[release], &[key_id("A")], &[h(&image(5))], &[(STREAM, 99)]);
    enforcement_point.send(&[(trust_statement(ArtifactKind::TrustRevocation, &list, 1, &["A"], &[TargetKind::Host]), list)]);
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"));
    lock(&mut enforcement_point);
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"));
    enforcement_point.pep.commit(STREAM, 2, &h(&image(7)), 0).unwrap();
    enforcement_point.pep.abort(STREAM, 2, &h(&image(7))).unwrap();
    enforcement_point.pep.rollback().unwrap();
    enforcement_point.pep.tick().unwrap();
    enforcement_point.pep.record("beat", None).unwrap();
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"));
    enforcement_point.send(&[install_trust(&["N2", "N3"], 2, &[], 1, &["N2", "N3"], false)]); // N1 signed the floor
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"));
    enforcement_point.now.set(NOT_BEFORE + 10 * 365 * 86_400);
    enforcement_point.reopen();
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"));
}

/// case_190: AF4, the PEP half. A PEP whose release refuses a request the floor allows commits a renewal of that
/// release with no widening statement, and the floor still allows the request. The controller's half is the Python
/// controller's.
#[test]
fn case_190_a_release_is_never_held_to_the_action_floor() {
    let mut enforcement_point = floor_enforcement_point("190");
    enforcement_point.commit(&image(5), &at(1));
    let renewal = renewal(2, &image(5));
    enforcement_point.send(&[(ppt(&image(5), &renewal), image(5))]);
    let signed = enforcement_point.pep.commit(STREAM, 2, &h(&image(5)), 0).unwrap();
    let record = enforcement_point.read(&signed);
    assert_eq!(record.event, "committed");
    assert_eq!(floor_decides(&mut enforcement_point, [3, 3, 0, 0]), Some("floor"));
}

/// case_193: AF7, RC1, the `host` half. A floor allow records `would`: allow where the release would allow, refuse
/// with the release's cause where it would refuse, each with the release's policy hash, and none with no release and
/// no fallback policy; the override count rises by two. A table has no escalation (AF2), so the escalating half is
/// the kinds' that have one.
#[test]
fn case_193_a_floor_allow_records_what_the_release_would_have_done() {
    let mut enforcement_point = floor_enforcement_point("193");
    let ask = |enforcement_point: &mut Installer| enforcement_point.pep.decide_request(Some(&request([3, 3, 0, 0])), || "release").unwrap().floor.unwrap();
    let none = ask(&mut enforcement_point);
    assert_eq!((none.would.clone(), none.overrides), (None, true));
    enforcement_point.commit(&image(2), &at(1));
    let allows = ask(&mut enforcement_point);
    assert_eq!((allows.would.clone(), allows.overrides), (Some(("allow", None, h(&image(2)))), false));
    enforcement_point.commit(&image(5), &at(2));
    let refuses = ask(&mut enforcement_point);
    assert_eq!((refuses.would.clone(), refuses.overrides), (Some(("refuse", Some("route:no-matching-edge".to_string()), h(&image(5)))), true));
    let signed = enforcement_point.pep.record("beat", None).unwrap();
    let record = enforcement_point.read(&signed);
    let entry = Installer::entry(&record);
    assert_eq!((entry.answers, entry.overrides), (3, 2));
}

/// case_207: RC1, the `host` half. Decisions name their basis and the policy hash of the set that decided: `release`
/// for one the release allows and one it refuses, `floor` for one the floor allows, `fallback` for one the fallback
/// policy allows and one it refuses, and no basis with `dist:policy-lapsed` for a refusal in `no-policy` with no
/// fallback policy. This crate has no receipt writer of its own; the decision carries the receipt's fields.
#[test]
fn case_207_every_decision_names_its_basis_and_the_set_that_decided() {
    let mut enforcement_point = floor_enforcement_point("207");
    let none = enforcement_point.pep.decide(|| "refuse").unwrap();
    assert_eq!((none.basis, none.cause, none.policy_sha256), (None, Some("dist:policy-lapsed"), None));
    enforcement_point.commit(&image(5), &at(1));
    for answer in ["allow", "refuse"] {
        let decision = enforcement_point.pep.decide(|| answer).unwrap();
        assert_eq!((decision.decision, decision.basis, decision.policy_sha256), (Some(answer), Some("release"), Some(h(&image(5)))));
    }
    let floor = enforcement_point.pep.decide_request(Some(&request([3, 3, 0, 0])), || "release").unwrap();
    assert_eq!((floor.basis, floor.policy_sha256), (Some("floor"), Some(h(&good_table()))));
    let mut enforcement_point = floor_enforcement_point("207b");
    enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    for answer in ["allow", "refuse"] {
        let decision = enforcement_point.pep.decide(|| answer).unwrap();
        assert_eq!((decision.decision, decision.basis, decision.policy_sha256), (Some(answer), Some("fallback"), Some(h(&image(9)))));
    }
}

/// case_213: AF9, AF10, the `host` half. A floor table whose edge to the allow tests nothing, one with an edge that
/// tests no command, one with two decision nodes, one with nine allowing edges, one whose `command` names a register
/// the layout does not label, one that allows a command with no bound on a parameter and one whose bound is the
/// field's whole domain are `dist:floor-broad`; one whose `layout` is another layout's hash is
/// `dist:target-mismatch`; one with eight edges that each test one command and bound the parameter is applied,
/// allowing that command inside the bound with basis `floor` and leaving it to the release outside. The PEP holds a
/// ceiling that lists the narrow table before it is asked (IS3).
#[test]
fn case_213_a_host_floor_table_is_narrow() {
    let mut enforcement_point = Installer::new("213", 2);
    let bound = |command: i32| vec![(0, EQ, command), (1, GE, 2), (1, LE, 5)];
    let broad: Vec<(Vec<u8>, SetArgs)> = vec![
        (table(&[vec![]]), seq(1)),
        (table(&[vec![(1, GE, 2), (1, LE, 5)]]), seq(2)),
        (table_with(&[bound(3)], 2, false), seq(3)),
        (table(&(0..9).map(bound).collect::<Vec<_>>()), seq(4)),
        (good_table(), SetArgs { command: Some(7), ..seq(5) }),
        (table(&[vec![(0, EQ, 3)]]), seq(6)),
        (table(&[vec![(0, EQ, 3), (1, GE, 0), (1, LE, 100)]]), seq(7)),
    ];
    for (body, args) in broad {
        assert_eq!(enforcement_point.send(&floor_set(&body, &args)).cause.as_deref(), Some("dist:floor-broad"), "seq {}", args.seq);
    }
    let other = floor::layout_body(&[field("cmd", 0, "command", 0, 9, 0)]).unwrap();
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &SetArgs { layout: Some(h(&other)), ..seq(8) })).cause.as_deref(), Some("dist:target-mismatch"));
    assert_eq!(enforcement_point.held(FLOOR), None);
    let eight = table(&(0..8).map(bound).collect::<Vec<_>>());
    ceil(&mut enforcement_point, &[&eight]);
    assert_eq!(enforcement_point.send(&floor_set(&eight, &seq(9))).event, "install-widened");
    assert_eq!(floor_decides(&mut enforcement_point, [6, 3, 0, 0]), Some("floor"));
    let outside = enforcement_point.pep.decide_request(Some(&request([6, 7, 0, 0])), || "release").unwrap();
    assert_eq!((outside.basis, outside.cause), (None, Some("dist:policy-lapsed")));
}

/// AF10: a floor rule that tests an independent register is silent when its value is absent or older than its
/// staleness bound, and a floor that tests the proposer's own register is `dist:floor-broad`. The PEP holds a ceiling
/// that lists both tables first (IS3).
#[test]
fn a_floor_rule_reads_an_independent_field_only_while_it_is_fresh() {
    let mut enforcement_point = Installer::new("af10", 2);
    let proposer = table(&[vec![(0, EQ, 3), (1, GE, 2), (1, LE, 5), (3, EQ, 1)]]);
    let independent = table(&[vec![(0, EQ, 3), (1, GE, 2), (1, LE, 5), (2, EQ, 1)]]);
    ceil(&mut enforcement_point, &[&proposer, &independent]);
    assert_eq!(enforcement_point.send(&floor_set(&proposer, &seq(1))).cause.as_deref(), Some("dist:floor-broad"));
    enforcement_point.send(&floor_set(&independent, &seq(2)));
    let mut asked = request([3, 3, 1, 0]);
    assert_eq!(enforcement_point.pep.decide_request(Some(&asked), || "x").unwrap().basis, None, "absent");
    asked.ages.insert(2, 6);
    assert_eq!(enforcement_point.pep.decide_request(Some(&asked), || "x").unwrap().basis, None, "stale");
    asked.ages.insert(2, 5);
    assert_eq!(enforcement_point.pep.decide_request(Some(&asked), || "x").unwrap().basis, Some("floor"));
}

/// AF8: past the signed rate a `host` floor, which may only allow, is silent on an override and the release decides;
/// an allow the release would make too is never counted.
#[test]
fn a_host_floor_is_silent_past_its_rate() {
    let mut enforcement_point = Installer::new("af8", 2);
    enforcement_point.send(&floor_set(&good_table(), &SetArgs { rate: Some((2, 60)), ..seq(1) }));
    ceil(&mut enforcement_point, &[&good_table()]);
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    let inside = [3, 3, 0, 0];
    let first = enforcement_point.pep.decide_request(Some(&request(inside)), || "release").unwrap().floor.unwrap();
    assert_eq!(first.counted, Some((NOW, 1)));
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"));
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("release"), "past the rate");
    enforcement_point.reopen();
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("release"), "a restart does not begin a new window");
    enforcement_point.now.set(NOW + 60);
    assert_eq!(floor_decides(&mut enforcement_point, inside), Some("floor"));
}

// ------------------------------------------------------------------ IS14, IS15: the install change statement

fn narrower_table() -> Vec<u8> {
    table(&[vec![(0, EQ, 3), (1, GE, 3), (1, LE, 5)]])
}

fn carried(seq_: i64, replaces: &Hex64) -> SetArgs {
    SetArgs { widens: false, replaces: Some(replaces.clone()), ..seq(seq_) }
}

/// case_296: IS14, IS2, V5, IS4, the `host` half. A host PEP holding an action floor refuses an install change
/// statement that says it widens, replaces nothing, names another hash than its `replaces`, carries a ceiling or the
/// empty set with `dist:bad-format`, one signed by authority keys with `dist:unknown-key`, and a second one for a set
/// that has one staged with `dist:incomplete`. A PEP whose install threshold is 1 takes none in a message.
#[test]
fn case_296_an_install_change_statement_out_of_its_form_is_refused() {
    let mut enforcement_point = floor_enforcement_point("296");
    let held = h(&good_table());
    let narrow = narrower_table();
    let good = carried(2, &held);
    let staged_before = enforcement_point.pep.installed.staged.clone();
    let wrong = [
        install_change(FLOOR, &narrow, &SetArgs { widens: true, ..good.clone() }, &held),
        install_change(FLOOR, &narrow, &SetArgs { replaces: None, ..good.clone() }, &held),
        install_change(FLOOR, &narrow, &carried(2, &h(&image(9))), &held),
        change_body_of("install.ceiling", &narrow, &good, &held),
        install_change(FLOOR, &narrow, &SetArgs { policy: Some(Hex64::zero()), ..good.clone() }, &held),
    ];
    for one in &wrong {
        assert_eq!(enforcement_point.send(std::slice::from_ref(one)).cause.as_deref(), Some("dist:bad-format"));
    }
    let by_authority = install_change(FLOOR, &narrow, &SetArgs { signers: vec!["A"], ..good.clone() }, &held);
    assert_eq!(enforcement_point.send(&[by_authority]).cause.as_deref(), Some("dist:unknown-key"));
    assert_eq!(enforcement_point.pep.installed.staged, staged_before);
    let staged = enforcement_point.send(&[install_change(FLOOR, &narrow, &good, &held)]);
    assert_eq!((about(&staged), Installer::entry(&staged).subject), (("staged", None), "install.floor"));
    let again = install_change(FLOOR, &narrow, &SetArgs { not_before: NOT_BEFORE + 1, ..good.clone() }, &held);
    let refused = enforcement_point.send(&[again]);
    assert_eq!((about(&refused), Installer::entry(&refused).subject), (("refused", Some("dist:incomplete")), "install.floor"));
    let floor = floor_set(&good_table(), &seq(1));
    let mut one = Installer::with("296b", &anchor2(&INSTALL_KEYS, 1, &[], 0), &floor, false);
    let refused = one.send(&[install_change(FLOOR, &narrow, &SetArgs { signers: vec!["N1"], ..good }, &held)]);
    assert_eq!(about(&refused), ("refused", Some("dist:target-mismatch")));
}

/// case_297: IS15, IS12, the `host` half. With a change statement from the held set's policy hash, a floor table and
/// a fallback table that allow less with `widens` false are applied with event `install-applied` and no cause, and a
/// narrower floor with no change statement is `dist:widening-unsigned` with the floor before it still held.
#[test]
fn case_297_a_narrower_floor_or_fallback_carried_by_a_change_statement_is_applied() {
    let mut enforcement_point = floor_enforcement_point("297");
    enforcement_point.send(&fallback_set(&image(9), &seq(1)));
    let narrow = narrower_table();
    let staged = enforcement_point.send(&[install_change(FLOOR, &narrow, &carried(2, &h(&good_table())), &h(&good_table()))]);
    assert_eq!(about(&staged), ("staged", None));
    let applied = enforcement_point.send(&floor_set(&narrow, &carried(2, &h(&good_table()))));
    assert_eq!(about(&applied), ("install-applied", None));
    assert_eq!(enforcement_point.held(FLOOR), Some(h(&narrow)));
    let applied = enforcement_point.send(&[
        install_change(FALLBACK, &image(7), &carried(2, &h(&image(9))), &h(&image(9))),
        fallback_set(&image(7), &carried(2, &h(&image(9))))[0].clone(),
    ]);
    assert_eq!(about(&applied), ("install-applied", None));
    let event = enforcement_point.pep.audit.events().into_iter().rev().find(|event| event["action"] == "install-applied").unwrap();
    assert!(event["data"]["change"].is_string(), "IS15: the audit names the change statement the set was taken on");
    let alone = table(&[vec![(0, EQ, 3), (1, GE, 4), (1, LE, 5)]]);
    let refused = enforcement_point.send(&floor_set(&alone, &carried(3, &h(&narrow))));
    assert_eq!(about(&refused), ("refused", Some("dist:widening-unsigned")));
    assert_eq!(enforcement_point.held(FLOOR), Some(h(&narrow)));
}

/// case_298: IS15, AF8, V10, the `host` half. A change statement on a PEP with no floor, and one from another hash,
/// are `dist:widening-unsigned` with nothing staged. Beside a change statement a floor with a looser rate is
/// `dist:widening-unsigned`, and a set that says it widens is `dist:incomplete`.
#[test]
fn case_298_a_change_statement_stands_only_for_a_set_it_can_carry() {
    let mut enforcement_point = Installer::new("298", 2);
    let narrow = narrower_table();
    let held = h(&good_table());
    let refused = enforcement_point.send(&[install_change(FLOOR, &narrow, &carried(2, &held), &held)]);
    assert_eq!(about(&refused), ("refused", Some("dist:widening-unsigned")));
    enforcement_point.send(&floor_set(&good_table(), &SetArgs { rate: Some((3, 60)), ..seq(1) }));
    let other = h(&image(9));
    let refused = enforcement_point.send(&[install_change(FLOOR, &narrow, &carried(2, &other), &other)]);
    assert_eq!(about(&refused), ("refused", Some("dist:widening-unsigned")));
    assert!(enforcement_point.pep.installed.staged.is_empty());
    let looser = SetArgs { rate: Some((5, 60)), ..carried(2, &held) };
    assert_eq!(about(&enforcement_point.send(&[install_change(FLOOR, &narrow, &looser, &held)])), ("staged", None));
    assert_eq!(about(&enforcement_point.send(&floor_set(&narrow, &looser))), ("refused", Some("dist:widening-unsigned")));
    let rated = SetArgs { rate: Some((3, 60)), ..carried(3, &held) };
    let widens = SetArgs { widens: true, ..rated.clone() };
    assert_eq!(about(&enforcement_point.send(&[install_change(FLOOR, &narrow, &rated, &held)])), ("staged", None));
    assert_eq!(about(&enforcement_point.send(&floor_set(&narrow, &widens))), ("refused", Some("dist:incomplete")));
}

/// case_299: IS15, IS4, the `host` half. A change statement staged survives a restart, and the narrower floor it
/// carries is then applied with event `install-applied`.
#[test]
fn case_299_a_staged_change_statement_survives_a_restart() {
    let mut enforcement_point = floor_enforcement_point("299");
    let narrow = narrower_table();
    let args = carried(2, &h(&good_table()));
    enforcement_point.send(&[install_change(FLOOR, &narrow, &args, &h(&good_table()))]);
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.staged.get(&SetKind::Floor).is_some_and(|set| set.change_body.is_some()));
    assert_eq!(about(&enforcement_point.send(&floor_set(&narrow, &args))), ("install-applied", None));
}

// ------------------------------------------------------------------ IS10, IS12: a ceiling after a lost one

fn lose_ceiling(enforcement_point: &mut Installer, tables: &[&[u8]]) {
    let list = h(&install::ceiling_body(tables).unwrap()).to_string();
    for dir in ["install/blobs", "install-copy/blobs"] {
        std::fs::write(enforcement_point.dist().join(dir).join(&list), b"unreadable").unwrap();
    }
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.ceiling_lost, "lost at the start");
}

/// case_307: IS10, IS12, the `host` half. A PEP whose ceiling no copy holds is sent, with `widens` false, an empty
/// list, a wider list, a narrower list whose `replaces` is the lost list's policy hash and the lost list again with
/// `replaces` empty, each `dist:widening-unsigned` with the ceiling still lost, also after a restart; then the lost
/// list again naming the lost hash is `install-applied`. On another such PEP a narrower list with `widens` true is
/// `install-widened`. A PEP whose ceiling is lost and that is provisioned with an anchor sharing its install keys
/// stays lost, before and after a restart, and refuses a release with `dist:install-lost`.
#[test]
fn case_307_a_ceiling_after_a_lost_one_stands_out_unless_it_is_the_lost_one_again() {
    let tables: [&[u8]; 2] = [&image(5), &image(7)];
    let lost = h(&install::ceiling_body(&tables).unwrap());
    let mut enforcement_point = Installer::plain("307", 2);
    enforcement_point.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.commit(&image(5), &at(1));
    lose_ceiling(&mut enforcement_point, &tables);
    let quiet = |replaces: Option<Hex64>| SetArgs { widens: false, replaces, ..seq(2) };
    let unsigned = Some("dist:widening-unsigned");
    assert_eq!(enforcement_point.send(&ceiling_set(&[], &quiet(None))).cause.as_deref(), unsigned); // a list that holds no table
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5), &image(7), &image(9)], &quiet(Some(lost.clone())))).cause.as_deref(), unsigned);
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5)], &quiet(Some(lost.clone())))).cause.as_deref(), unsigned);
    assert_eq!(enforcement_point.send(&ceiling_set(&tables, &quiet(None))).cause.as_deref(), unsigned);
    assert!(enforcement_point.pep.installed.ceiling_lost);
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.ceiling_lost, "still named, still lost after a restart");
    assert_eq!(enforcement_point.pep.installed.lost_ceiling.as_ref().map(|doc| doc.policy_sha256.clone()), Some(lost.clone()));
    assert_eq!(about(&enforcement_point.send(&ceiling_set(&tables, &quiet(Some(lost.clone()))))), ("install-applied", None));
    assert!(!enforcement_point.pep.installed.ceiling_lost);

    let mut other = Installer::plain("307b", 2);
    other.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) }));
    lose_ceiling(&mut other, &tables);
    let widened = other.send(&ceiling_set(&[&image(5)], &SetArgs { widens: true, ..seq(2) }));
    assert_eq!(about(&widened), ("install-widened", Some("dist:install-widened")));

    let mut kept = Installer::plain("307c", 2);
    kept.send(&ceiling_set(&tables, &SetArgs { widens: false, ..seq(1) }));
    kept.commit(&image(5), &at(1));
    lose_ceiling(&mut kept, &tables);
    provision(&mut kept, &anchor2(&INSTALL_KEYS, 2, &[], 1), &[]).unwrap(); // IS6: a higher install trust seq, the same keys
    assert!(kept.pep.installed.ceiling_lost && kept.pep.installed.marks.ceiling);
    let release = ppt(&image(7), &at(2));
    let staged = |enforcement_point: &mut Installer| {
        let statement = covering_statement(&release).unwrap();
        enforcement_point.send(&[statement, (release.clone(), image(7))])
    };
    assert_eq!(staged(&mut kept).cause.as_deref(), Some("dist:install-lost"));
    kept.reopen();
    assert!(kept.pep.installed.ceiling_lost, "the mark is kept, so the restart knows a ceiling was held");
    assert_eq!(staged(&mut kept).cause.as_deref(), Some("dist:install-lost"));
}

/// IS10: a crash between the first ceiling's mark and its record leaves the mark set and the record's ceiling
/// sequence at 0, which no ceiling ever reached, so the PEP is not frozen as one whose ceiling is lost (Python's
/// `seqs[CEILING]` test). It holds no ceiling, so a release is `dist:bounds-missing` and not `dist:install-lost`, and
/// once a first ceiling arrives the release stages (IS3).
#[test]
fn a_first_ceiling_cut_between_its_mark_and_its_record_is_no_lost_ceiling() {
    let mut enforcement_point = Installer::new("first_mark", 2);
    enforcement_point.send(&floor_set(&good_table(), &seq(1)));
    let marks = std::fs::read_to_string(enforcement_point.dist().join("marks.json")).unwrap();
    std::fs::write(enforcement_point.dist().join("marks.json"), marks.replace("\"ceiling\":false", "\"ceiling\":true")).unwrap();
    enforcement_point.reopen();
    assert!(enforcement_point.pep.installed.marks.ceiling && !enforcement_point.pep.installed.ceiling_lost);
    let release = ppt(&image(5), &at(1));
    let statement = covering_statement(&release).unwrap();
    let pair = [statement, (release, image(5))];
    assert_eq!(enforcement_point.send(&pair).cause.as_deref(), Some("dist:bounds-missing"));
    assert_eq!(ceil(&mut enforcement_point, &[&good_table()]).event, "install-applied");
    assert_eq!(enforcement_point.send(&pair).event, "staged");
}

/// IS12, OP4: a looser `answer_rate` is larger, as a looser `rate` is, so with `widens` false it is
/// `dist:widening-unsigned`, and a tighter one is applied.
#[test]
fn a_looser_answer_rate_widens_an_action_floor() {
    let mut enforcement_point = Installer::new("answer_rate", 2);
    let meta = |allows: i64, window: i64| {
        let mut meta = table_meta(&good_table());
        meta["answer_rate"] = json!({"allows": allows, "window": window});
        meta
    };
    enforcement_point.send(&floor_set(&good_table(), &SetArgs { meta: Some(meta(5, 60)), ..seq(1) }));
    let held = Some(h(&good_table()));
    let quiet = |seq_: i64, meta_: serde_json::Value| SetArgs { meta: Some(meta_), widens: false, replaces: held.clone(), ..seq(seq_) };
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &quiet(2, meta(9, 60)))).cause.as_deref(), Some("dist:widening-unsigned"));
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &quiet(2, meta(5, 30)))).cause.as_deref(), Some("dist:widening-unsigned"));
    assert_eq!(about(&enforcement_point.send(&floor_set(&good_table(), &quiet(2, meta(3, 60))))), ("install-applied", None));
}

// ------------------------------------------------------------------ IS3, IS10: a release needs both bounds (case 344)

/// The causes a release of `body` at `seq` meets at staging, at commit and at a rollback.
fn offered(enforcement_point: &mut Installer, body: &[u8], at_seq: i64) -> [Option<String>; 3] {
    let staged = stage_release(enforcement_point, body, at_seq).cause;
    let signed = enforcement_point.pep.commit(STREAM, at_seq, &h(body), 0).unwrap();
    let committed = enforcement_point.read(&signed).cause;
    let signed = enforcement_point.pep.rollback().unwrap();
    let rolled = enforcement_point.read(&signed).cause;
    [staged, committed, rolled]
}

fn missing() -> [Option<String>; 3] {
    std::array::from_fn(|_| Some("dist:bounds-missing".to_string()))
}

/// A host PEP built with the layout holding a ceiling that lists `tables` and the good table, and the good table as
/// its action floor.
fn bounded(tag: &str, tables: &[&[u8]]) -> Installer {
    let mut enforcement_point = Installer::new(tag, 2);
    let floor = good_table();
    let mut listed = tables.to_vec();
    listed.push(&floor);
    assert_eq!(enforcement_point.send(&ceiling_set(&listed, &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(enforcement_point.send(&floor_set(&floor, &seq(1))).event, "install-widened");
    enforcement_point
}

/// case_344: IS3, AF9, the `host` half. A host PEP built with a layout that labels a command field is offered a release
/// while it holds nothing, then only a ceiling, and another only an action floor, and each time staging, commit and
/// the rollback are `dist:bounds-missing`. Holding both, the release stages and commits.
#[test]
fn case_344_a_pep_with_a_layout_takes_no_release_until_it_holds_a_floor_and_a_ceiling() {
    let body = image(5);
    let mut enforcement_point = Installer::new("344_both", 2);
    assert_eq!(offered(&mut enforcement_point, &body, 1), missing(), "nothing held");
    assert_eq!(enforcement_point.send(&ceiling_set(&[&body, &good_table()], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(offered(&mut enforcement_point, &body, 1), missing(), "only a ceiling");
    let mut floored = Installer::new("344_floor", 2);
    assert_eq!(floored.send(&floor_set(&good_table(), &seq(1))).event, "install-widened");
    assert_eq!(offered(&mut floored, &body, 1), missing(), "only a floor");
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(1))).event, "install-widened");
    assert_eq!(stage_release(&mut enforcement_point, &body, 1).event, "staged");
    let signed = enforcement_point.pep.commit(STREAM, 1, &h(&body), 0).unwrap();
    assert_eq!(enforcement_point.read(&signed).event, "committed");
}

/// case_344: IS3, AF9, the `host` half. A host PEP built with no layout cannot hold an action floor, so a release is
/// `dist:bounds-missing` only until it holds a ceiling, and then stages.
#[test]
fn case_344_a_pep_whose_layout_labels_no_command_needs_only_a_ceiling() {
    assert!(!install::takes_floor(TargetKind::Host, None) && install::takes_floor(TargetKind::Host, Some(&layout())));
    let body = image(5);
    let mut enforcement_point = Installer::plain("344_plain", 2);
    assert_eq!(offered(&mut enforcement_point, &body, 1), missing());
    assert_eq!(enforcement_point.send(&ceiling_set(&[&body], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(stage_release(&mut enforcement_point, &body, 1).event, "staged");
}

/// case_344: IS3, SI7, the `host` half. A PEP that never held the bounds it needs says so in its install status and
/// with `dist:bounds-missing` in its beat, and says nothing of it once it holds both.
#[test]
fn case_344_status_and_the_beat_say_the_bounds_were_never_held() {
    let mut enforcement_point = Installer::new("344_status", 2);
    let status = enforcement_point.pep.install_status();
    assert!(status.bounds_missing && !status.frozen);
    let signed = enforcement_point.pep.record("beat", None).unwrap();
    assert_eq!(enforcement_point.read(&signed).cause.as_deref(), Some("dist:bounds-missing"));
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5), &good_table()], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert!(enforcement_point.pep.install_status().bounds_missing, "a floor is still missing");
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(1))).event, "install-widened");
    assert!(!enforcement_point.pep.install_status().bounds_missing);
    let signed = enforcement_point.pep.record("beat", None).unwrap();
    assert_eq!(enforcement_point.read(&signed).cause, None);
}

/// case_344: IS1, IS6, the `host` half. A PEP holding both bounds is sent the empty set of each, sealed by hand at a new
/// `seq`: `dist:bad-format` twice, and both are still held at their `seq`.
#[test]
fn case_344_the_empty_floor_and_the_empty_ceiling_are_bad_format_with_both_still_held() {
    let mut enforcement_point = bounded("344_empty", &[&image(5)]);
    let held = (enforcement_point.held(FLOOR), enforcement_point.held(CEILING));
    for (kind, widens) in [(FLOOR, false), (CEILING, true)] {
        let refused = enforcement_point.send(&empty_set(kind, &SetArgs { widens, ..seq(2) }));
        assert_eq!(about(&refused), ("refused", Some("dist:bad-format")), "{kind}");
    }
    assert_eq!((enforcement_point.held(FLOOR), enforcement_point.held(CEILING)), held);
    assert_eq!((enforcement_point.seq_of(FLOOR), enforcement_point.seq_of(CEILING)), (1, 1));
}

/// case_344: IS10, SI7, the `host` half. A PEP holding both bounds and an active release starts with no copy of its
/// action floor. It reports event `refused` with `dist:install-lost` and the floor's subject, at that start, at the
/// next and in a beat, status says frozen with the floor lost, and its release keeps deciding. A release offer, a
/// rollback and a fallback policy are `dist:install-lost`. A ceiling at a new `seq` is applied and does not end the
/// freeze, an action floor at a new `seq` does, and the release then stages.
#[test]
fn case_344_a_lost_floor_freezes_the_pep_until_a_floor_comes_at_a_new_seq() {
    let (first, second) = (image(5), image(6));
    let mut enforcement_point = bounded("344_lost", &[&first, &second]);
    assert_eq!(enforcement_point.commit(&first, &at(1)).event, "committed");
    let held = enforcement_point.pep.installed.held(SetKind::Floor).unwrap().clone();
    let blobs: Vec<String> = held.doc.statements.values().flat_map(|one| [one.sealed.to_string(), one.body.to_string()]).collect();
    for copy in ["install/blobs", "install-copy/blobs"] {
        for name in &blobs {
            let path = enforcement_point.dist().join(copy).join(name);
            if path.exists() {
                std::fs::write(&path, b"gone").unwrap();
            }
        }
    }
    let lost_floor = |enforcement_point: &mut Installer| {
        enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).any(|one| {
            one.event == "refused" && one.cause.as_deref() == Some("dist:install-lost") && Installer::entry(&one).subject == "install.floor"
        })
    };
    for start in ["the start that finds it lost", "the start after"] {
        enforcement_point.reopen();
        assert!(lost_floor(&mut enforcement_point), "{start}");
        assert!(enforcement_point.pep.installed.floor_lost() && enforcement_point.held(FLOOR).is_none(), "{start}");
        let status = enforcement_point.pep.install_status();
        assert!(status.frozen && status.lost.contains(&SetKind::Floor), "{start}");
    }
    let signed = enforcement_point.pep.record("beat", None).unwrap();
    let beat = enforcement_point.read(&signed);
    assert_eq!((beat.cause.as_deref(), Installer::entry(&beat).subject), (Some("dist:install-lost"), "install.floor"));
    let decided = enforcement_point.pep.decide(|| "release").unwrap();
    assert_eq!((decided.basis, enforcement_point.pep.active().map(|active| active.seq)), (Some("release"), Some(1)));
    assert_eq!(stage_release(&mut enforcement_point, &second, 2).cause.as_deref(), Some("dist:install-lost"));
    let signed = enforcement_point.pep.rollback().unwrap();
    assert_eq!(enforcement_point.read(&signed).cause.as_deref(), Some("dist:install-lost"));
    assert_eq!(enforcement_point.send(&fallback_set(&second, &seq(1))).cause.as_deref(), Some("dist:install-lost"));
    let replaces = SetArgs { widens: false, replaces: enforcement_point.held(CEILING), ..seq(2) };
    assert_eq!(enforcement_point.send(&ceiling_set(&[&first, &second, &good_table()], &replaces)).event, "install-applied");
    assert!(enforcement_point.pep.installed.floor_lost(), "the ceiling alone does not end the freeze");
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(2))).event, "install-widened");
    assert!(!enforcement_point.pep.installed.floor_lost() && !enforcement_point.pep.install_status().frozen);
    assert_eq!(stage_release(&mut enforcement_point, &second, 2).event, "staged");
}

// ------------------------------------------------------------------ IS3: no fallback policy and no floor answer unbounded (case 352)

/// case_352: IS3, the `host` half. A host PEP that holds no ceiling, built with a layout that labels a command field or
/// with none, is sent a fallback policy: `dist:bounds-missing` with the fallback's subject, nothing held, and with no
/// release it keeps plain refusal. Holding a ceiling, the same set is applied and decides.
#[test]
fn case_346_a_pep_that_holds_no_ceiling_refuses_a_fallback_set() {
    let body = image(5);
    for (tag, mut enforcement_point) in [("layout", Installer::new("352_fb", 2)), ("no layout", Installer::plain("352_fb_plain", 2))] {
        let fallback = fallback_set(&body, &seq(1));
        let refused = enforcement_point.send(&fallback);
        assert_eq!(about(&refused), ("refused", Some("dist:bounds-missing")), "{tag}");
        assert_eq!(Installer::entry(&refused).subject, "install.fallback", "{tag}");
        assert!(enforcement_point.held(FALLBACK).is_none() && !enforcement_point.pep.fallback_decides(), "{tag}");
        let decided = enforcement_point.pep.decide(|| "fallback").unwrap();
        assert_eq!((decided.decision, decided.basis), (None, None), "{tag}");
        assert_eq!(enforcement_point.send(&ceiling_set(&[&body, &good_table()], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
        assert_eq!(enforcement_point.send(&fallback).event, "install-widened", "{tag}");
        assert!(enforcement_point.pep.fallback_decides(), "{tag}");
        assert_eq!(enforcement_point.pep.decide(|| "fallback").unwrap().basis, Some("fallback"), "{tag}");
    }
}

/// case_352: IS3, AF1, the `host` half. A host PEP that holds an action floor and no ceiling is asked for a request the
/// floor allows: plain refusal with no basis. Once a ceiling is applied the floor allows it.
#[test]
fn case_346_an_action_floor_alone_allows_nothing() {
    let mut enforcement_point = Installer::new("352_floor", 2);
    assert_eq!(enforcement_point.send(&floor_set(&good_table(), &seq(1))).event, "install-widened");
    let decided = enforcement_point.pep.decide_request(Some(&request([3, 3, 0, 0])), || "release").unwrap();
    assert_eq!((decided.decision, decided.basis), (None, None));
    assert_eq!(enforcement_point.send(&ceiling_set(&[&image(5), &good_table()], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(floor_decides(&mut enforcement_point, [3, 3, 0, 0]), Some("floor"));
}

/// case_352: IS3, FB1, the `host` half of the runtime. A host PEP that holds a fallback policy and no ceiling, as a
/// PEP of an earlier version may hold one (the ceiling taken out of the record in memory stands in for it), lapses:
/// its runtime is given nothing to run, as the C core's, and never the fallback set. With the ceiling it runs it.
#[test]
fn case_346_a_runtime_is_never_given_a_fallback_policy_with_no_ceiling() {
    let mut enforcement_point = Installer::new("352_withdraw", 2);
    let body = image(5);
    assert_eq!(enforcement_point.send(&ceiling_set(&[&body, &good_table()], &SetArgs { widens: false, ..seq(1) })).event, "install-applied");
    assert_eq!(enforcement_point.send(&fallback_set(&body, &seq(1))).event, "install-widened");
    assert_eq!(enforcement_point.host_active(), json!(h(&body).as_str()), "FB8: the fallback set held with its ceiling runs");
    enforcement_point.pep.installed.record.as_mut().unwrap().sets[SetKind::Ceiling as usize] = None;
    assert!(enforcement_point.held(FALLBACK).is_some() && !enforcement_point.pep.fallback_decides());
    enforcement_point.pep.lapse("dist:expired").unwrap();
    assert_eq!(enforcement_point.host_active(), json!(null), "IS3: no fallback policy is run on a PEP that holds no ceiling");
}

// ------------------------------------------------------------------ IS16: the bound pair (case 345)

/// The floor table of a pair, which a bounded point's ceiling does not list.
fn pair_floor() -> Vec<u8> {
    table(&[vec![(0, EQ, 3), (1, GE, 3), (1, LE, 4)]])
}

type Statements = Vec<(Vec<u8>, Vec<u8>)>;

/// IS16: the (ceiling, floor) of a bound pair at `at`, the ceiling listing `listed` and the floor holding `floor_body`,
/// each naming the other by its `seq` and release id.
fn pair_at(floor_body: &[u8], listed: &[&[u8]], at: i64) -> (Statements, Statements) {
    pair_signed(floor_body, listed, at, true)
}

/// IS16: `pair_at` with the ceiling saying it widens when `widens`.
fn pair_signed(floor_body: &[u8], listed: &[&[u8]], at: i64, widens: bool) -> (Statements, Statements) {
    let ceiling_body = install::ceiling_body(listed).unwrap();
    let ceiling_release = install::install_release_id(&[(AsName::PolicyList, h(&ceiling_body))]).unwrap();
    let floor_release = install::install_release_id(&[(PPT, h(floor_body))]).unwrap();
    let ceiling = ceiling_set(listed, &SetArgs { pair: Some((at, floor_release)), widens, ..seq(at) });
    let floor = floor_set(floor_body, &SetArgs { pair: Some((at, ceiling_release)), ..seq(at) });
    (ceiling, floor)
}

/// The set ids a point holds of its (ceiling, action floor).
fn bounds_held(enforcement_point: &Installer) -> (Option<Hex64>, Option<Hex64>) {
    let id = |kind: SetKind| enforcement_point.pep.installed.held(kind).map(|set| set.set_id());
    (id(SetKind::Ceiling), id(SetKind::Floor))
}

/// The set id the statements of `set` make once held.
fn set_id_of(set: &Statements) -> Hex64 {
    let ids: Vec<Hex64> = set.iter().map(|(sealed, _)| env::envelope_id(env::unseal(sealed).unwrap().0)).collect();
    install::set_id(ids.iter())
}

/// The (event, cause, subject) of every record the point made since the last drain.
fn made(enforcement_point: &mut Installer) -> Vec<(&'static str, Option<String>, &'static str)> {
    enforcement_point.pep.drain().iter().map(|one| enforcement_point.read(one)).map(|one| (one.event, one.cause.clone(), Installer::entry(&one).subject)).collect()
}

/// case_345: IS16, IS4, CL3, the `host` half. A host PEP holding GOOD_TABLE as its action floor, a ceiling that lists it
/// and the release, and the release active, is sent a bound pair, a floor of another table and a ceiling that lists only
/// that table, the ceiling first and, on another PEP, the floor first. The first set is `staged`, then both are
/// applied, the ceiling's `install-widened` first and then the floor's, and the active release lapses with
/// `dist:above-ceiling`. Both new sets are held, and still after a restart.
#[test]
fn case_345_a_bound_pair_moves_the_floor_and_the_ceiling_together() {
    let release = image(5);
    for (first, tag) in [(CEILING, "345_ceiling_first"), (FLOOR, "345_floor_first")] {
        let mut enforcement_point = bounded(tag, &[&release]);
        assert_eq!(enforcement_point.commit(&release, &at(1)).event, "committed");
        enforcement_point.pep.drain();
        let floor_body = pair_floor();
        let (ceiling, floor_set) = pair_at(&floor_body, &[&floor_body], 2);
        let order = if first == CEILING { [&ceiling, &floor_set] } else { [&floor_set, &ceiling] };
        for statements in order {
            enforcement_point.send(statements);
        }
        let events = made(&mut enforcement_point);
        assert_eq!(events[0], ("staged", None, first.name()), "{tag}");
        let rest: Vec<_> = events.into_iter().filter(|one| one.0 != "staged").collect();
        assert_eq!(
            rest,
            vec![
                ("install-widened", Some("dist:install-widened".to_string()), "install.ceiling"),
                ("install-widened", Some("dist:install-widened".to_string()), "install.floor"),
                ("lapsed", Some("dist:above-ceiling".to_string()), "none"),
            ],
            "{tag}"
        );
        assert!(enforcement_point.pep.active().is_none(), "{tag}");
        assert_eq!(enforcement_point.held(FLOOR), Some(h(&floor_body)), "{tag}");
        assert_eq!(enforcement_point.held(CEILING), Some(h(&install::ceiling_body(&[&floor_body]).unwrap())), "{tag}");
        let held = bounds_held(&enforcement_point);
        assert_eq!(held, (Some(set_id_of(&ceiling)), Some(set_id_of(&floor_set))), "{tag}");
        enforcement_point.reopen();
        assert_eq!(bounds_held(&enforcement_point), held, "{tag}: after a restart");
        assert!(enforcement_point.pep.installed.staged.is_empty(), "{tag}");
    }
}

/// case_345: IS16, IS10, the `host` half. A host PEP holding both bounds stages the floor of a bound pair, then starts
/// with no copy of its ceiling, and the pair's ceiling is sent. Signed as a widening, with the floor inside it, the pair
/// is applied, the ceiling's `install-widened` first and then the floor's, and the lost ceiling is restored, also after
/// a restart. Not signed as a widening, both members are refused with `dist:widening-unsigned`, nothing of the pair is
/// held, and the ceiling stays lost.
#[test]
fn case_345_a_pair_whole_while_the_ceiling_is_lost_restores_it() {
    for signed in [true, false] {
        let release = image(5);
        let mut enforcement_point = bounded(&format!("345_lost_{signed}"), &[&release]);
        let old_floor = bounds_held(&enforcement_point).1;
        let floor_body = pair_floor();
        let (ceiling, floor_set) = pair_signed(&floor_body, &[&floor_body], 2, signed);
        assert_eq!(enforcement_point.send(&floor_set).event, "staged");
        let held = enforcement_point.pep.installed.held(SetKind::Ceiling).unwrap().clone();
        let blobs: Vec<String> = held.doc.statements.values().flat_map(|one| [one.sealed.to_string(), one.body.to_string()]).collect();
        for copy in ["install/blobs", "install-copy/blobs"] {
            for name in &blobs {
                let path = enforcement_point.dist().join(copy).join(name);
                if path.exists() {
                    std::fs::write(&path, b"gone").unwrap();
                }
            }
        }
        enforcement_point.reopen();
        enforcement_point.pep.drain();
        assert!(enforcement_point.pep.installed.ceiling_lost);
        enforcement_point.send(&ceiling);
        let events = made(&mut enforcement_point);
        if signed {
            let applied: Vec<_> = events.iter().filter(|one| one.0 == "install-widened").cloned().collect();
            let widened = Some("dist:install-widened".to_string());
            assert_eq!(applied, vec![("install-widened", widened.clone(), "install.ceiling"),
                                     ("install-widened", widened, "install.floor")], "{events:?}");
            assert!(!enforcement_point.pep.installed.ceiling_lost && enforcement_point.pep.installed.staged.is_empty());
            let now = bounds_held(&enforcement_point);
            assert_eq!(now, (Some(set_id_of(&ceiling)), Some(set_id_of(&floor_set))));
            enforcement_point.reopen();
            assert!(!enforcement_point.pep.installed.ceiling_lost);
            assert_eq!(bounds_held(&enforcement_point), now);
        } else {
            let unsigned = Some("dist:widening-unsigned".to_string());
            assert!(events.contains(&("refused", unsigned.clone(), "install.ceiling")), "{events:?}");
            assert!(events.contains(&("refused", unsigned, "install.floor")), "{events:?}");
            assert!(enforcement_point.pep.installed.ceiling_lost && enforcement_point.pep.installed.staged.is_empty());
            assert_eq!(bounds_held(&enforcement_point), (None, old_floor));
        }
    }
}

/// case_345: IS16, IS4, CL3, the `host` half. The same ceiling and floor sent without pair members are each
/// `dist:above-ceiling`. A bound pair's ceiling alone is `staged` and never applied, and after a restart the PEP still
/// holds the old sets.
#[test]
fn case_345_each_set_alone_is_above_the_ceiling_and_a_pair_set_alone_is_never_applied() {
    let release = image(5);
    let mut enforcement_point = bounded("345_alone", &[&release]);
    let held = bounds_held(&enforcement_point);
    let floor_body = pair_floor();
    let plain_ceiling = ceiling_set(&[&floor_body], &seq(2));
    let plain_floor = floor_set(&floor_body, &seq(2));
    assert_eq!(enforcement_point.send(&plain_ceiling).cause.as_deref(), Some("dist:above-ceiling"));
    assert_eq!(enforcement_point.send(&plain_floor).cause.as_deref(), Some("dist:above-ceiling"));
    let (ceiling, _floor) = pair_at(&floor_body, &[&floor_body], 2);
    assert_eq!(about(&enforcement_point.send(&ceiling)), ("staged", None));
    assert_eq!(bounds_held(&enforcement_point), held);
    enforcement_point.reopen();
    assert_eq!(bounds_held(&enforcement_point), held, "after a restart");
    assert_eq!((enforcement_point.seq_of(CEILING), enforcement_point.seq_of(FLOOR)), (1, 1));
}

/// case_345: IS16, CL3, the `host` half. A bound pair whose ceiling does not list its floor is `refused` with
/// `dist:above-ceiling` for both sets, each with its own subject, and nothing is applied or left staged.
#[test]
fn case_345_a_pair_whose_ceiling_does_not_list_its_floor_is_refused_whole() {
    let release = image(5);
    let mut enforcement_point = bounded("345_refused", &[&release]);
    let held = bounds_held(&enforcement_point);
    let floor_body = pair_floor();
    let (ceiling, floor_set) = pair_at(&floor_body, &[&release], 2);
    enforcement_point.send(&ceiling);
    enforcement_point.pep.drain();
    enforcement_point.send(&floor_set);
    let refused: Vec<_> = made(&mut enforcement_point).into_iter().filter(|one| one.0 == "refused").collect();
    assert_eq!(
        refused,
        vec![
            ("refused", Some("dist:above-ceiling".to_string()), "install.ceiling"),
            ("refused", Some("dist:above-ceiling".to_string()), "install.floor"),
        ]
    );
    assert_eq!(bounds_held(&enforcement_point), held);
    assert!(enforcement_point.pep.installed.staged.is_empty());
    enforcement_point.reopen();
    assert_eq!(bounds_held(&enforcement_point), held);
    assert!(enforcement_point.pep.installed.staged.is_empty());
}

/// case_345: IS16, SI4, the `host` half. The apply of a bound pair fails at the first write, the second, the third and
/// so on until it completes, and after each the PEP is opened again. It holds both old sets or both new ones by set id,
/// never one of each, and it holds both new ones once the apply is through.
#[test]
fn case_345_a_cut_at_any_write_of_a_pair_leaves_both_old_sets_or_both_new_ones() {
    let release = image(5);
    let floor_body = pair_floor();
    let (mut old_seen, mut new_seen) = (false, false);
    for nth in 1usize.. {
        let mut enforcement_point = bounded(&format!("345_cut_{nth}"), &[&release]);
        assert_eq!(enforcement_point.commit(&release, &at(1)).event, "committed");
        let old = bounds_held(&enforcement_point);
        let (ceiling, floor_set) = pair_at(&floor_body, &[&floor_body], 2);
        let new = (Some(set_id_of(&ceiling)), Some(set_id_of(&floor_set)));
        enforcement_point.send(&ceiling);
        host_io::fault::fail_write("", nth);
        let mut cut = false;
        for (sealed, body) in &floor_set {
            cut |= enforcement_point.pep.stage(sealed, body).is_err();
        }
        let through = host_io::fault::pending(); // the armed write never came, so the apply had fewer writes
        host_io::fault::fail_write("\0never-match", usize::MAX);
        enforcement_point.reopen();
        let after = bounds_held(&enforcement_point);
        assert!(after == old || after == new, "cut at write {nth}: {after:?}");
        assert!(after.0.is_some() && after.1.is_some(), "cut at write {nth}");
        (old_seen, new_seen) = (old_seen || after == old, new_seen || after == new);
        if through {
            assert!(!cut, "no write failed");
            assert_eq!(after, new, "the apply is through");
            assert!(nth > 3, "the apply has more writes than {nth}");
            break;
        }
        assert!(nth < 200, "the apply never completes");
    }
    assert!(old_seen && new_seen);
}

/// case_345: IS16, the `host` half. A statement of a pair with `pair_seq` and no `pair_release`, one with
/// `pair_release` and no `pair_seq`, and a fallback policy that carries both are `dist:bad-format`.
#[test]
fn case_345_one_pair_member_alone_or_a_pair_member_on_another_kind_is_bad_format() {
    let mut enforcement_point = bounded("345_format", &[&image(5)]);
    let floor_body = pair_floor();
    let release = h(b"a release");
    let sealed = |kind: ArtifactKind, name: AsName, body: &[u8], meta: serde_json::Value| {
        let args = SetArgs { seq: 2, meta: Some(meta), ..SetArgs::default() };
        let release_id = install::install_release_id(&[(name, h(body))]).unwrap();
        let doc = statement_envelope(kind, name, body, &args, &release_id, &h(body));
        vec![(raw_sealed(&doc, body, &args.signers), body.to_vec())]
    };
    let list = install::ceiling_body(&[&floor_body]).unwrap();
    let mut fields = table_meta(&floor_body);
    fields["pair_seq"] = json!(2);
    let mut release_only = table_meta(&floor_body);
    release_only["pair_release"] = json!(release.as_str());
    let mut both = table_meta(&floor_body);
    both["pair_seq"] = json!(2);
    both["pair_release"] = json!(release.as_str());
    let attempts = [
        sealed(CEILING, AsName::PolicyList, &list, json!({"pair_seq": 2})),
        sealed(FLOOR, PPT, &floor_body, fields),
        sealed(FLOOR, PPT, &floor_body, release_only),
        sealed(FALLBACK, PPT, &floor_body, both),
    ];
    for (n, attempt) in attempts.iter().enumerate() {
        assert_eq!(enforcement_point.send(attempt).cause.as_deref(), Some("dist:bad-format"), "attempt {n}");
    }
    assert!(enforcement_point.pep.installed.staged.is_empty());
}

/// case_345: IS16, IS13, the `host` half. A host PEP at install threshold 1 takes only provisioned install statements.
/// Given a bound pair by install provisioning, the ceiling's statements first, it applies both, and given the pair's
/// ceiling alone it applies nothing. A pair brought with an anchor is applied the same way after the first sets.
#[test]
fn case_345_a_pair_by_install_provisioning_is_applied_whole_and_a_ceiling_alone_is_not() {
    let release = image(5);
    let floor_body = pair_floor();
    let first: Statements = {
        let mut out = ceiling_set(&[&release, &good_table()], &SetArgs { widens: false, ..seq(1) });
        out.extend(floor_set(&good_table(), &seq(1)));
        out
    };
    let (ceiling, floor_set) = pair_at(&floor_body, &[&floor_body], 2);
    let new = (Some(set_id_of(&ceiling)), Some(set_id_of(&floor_set)));

    let mut enforcement_point = Installer::new("345_prov", 1);
    enforcement_point.pep.provision_install(&first).unwrap();
    let old = bounds_held(&enforcement_point);
    assert!(old.0.is_some() && old.1.is_some());
    enforcement_point.pep.provision_install(&ceiling).unwrap();
    assert_eq!(bounds_held(&enforcement_point), old, "the ceiling of a pair alone is not applied");
    enforcement_point.reopen();
    assert_eq!(bounds_held(&enforcement_point), old, "after a restart");
    let records: Vec<_> = enforcement_point.pep.provision_install(&floor_set).unwrap().iter().map(|one| enforcement_point.read(one).event).collect();
    assert_eq!(records.iter().filter(|event| **event == "install-widened").count(), 2);
    assert_eq!(bounds_held(&enforcement_point), new);
    enforcement_point.reopen();
    assert_eq!(bounds_held(&enforcement_point), new, "after a restart");

    let mut brought = first.clone();
    brought.extend(ceiling.clone());
    let alone = Installer::with("345_anchor_alone", &anchor2(&INSTALL_KEYS, 1, &[], 0), &brought, false);
    assert_eq!(bounds_held(&alone).0, Some(h_set(&first[..1])), "the ceiling of a pair brought alone is not applied");
    brought.extend(floor_set.clone());
    let both = Installer::with("345_anchor_pair", &anchor2(&INSTALL_KEYS, 1, &[], 0), &brought, false);
    assert_eq!(bounds_held(&both), new);
}

/// The set id the statements `set` make, as `set_id_of` does.
fn h_set(set: &[(Vec<u8>, Vec<u8>)]) -> Hex64 {
    set_id_of(&set.to_vec())
}

#[test]
fn floor_unable_stale_and_absent_independent_field_reports_cause_and_throttles_event() {
    let independent = table(&[vec![(0, EQ, 3), (1, GE, 2), (1, LE, 5), (2, EQ, 1)]]);
    let mut enforcement_point = Installer::new("floor_voice_stale", 2);
    enforcement_point.send(&ceiling_set(&[&independent, &image(5)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.send(&floor_set(
        &independent,
        &SetArgs { purpose: Some(json!({"policy.ppt:0": "safe"})), ..seq(1) },
    ));
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    enforcement_point.pep.drain();

    // Ten stale requests inside one heartbeat interval count all ten and emit one floor-unable record.
    let mut stale = request([3, 4, 1, 0]);
    stale.ages.insert(2, 31);
    for _ in 0..10 {
        let decision = enforcement_point.pep.decide_request(Some(&stale), || "release").unwrap();
        assert_eq!(decision.basis, Some("release"));
        let unable = decision.floor_unable.expect("unable notice");
        assert_eq!(unable.cause, "dist:floor-unable");
        assert_eq!(unable.code, 171);
        assert_eq!(unable.rule, "policy.ppt:0");
        assert_eq!(unable.reason, "independent_field_stale");
        assert_eq!(unable.purpose.as_deref(), Some("safe"));
    }
    let drained: Vec<_> = enforcement_point.pep.drain().iter().map(|raw| enforcement_point.read(raw)).collect();
    let unable_events: Vec<_> = drained.iter().filter(|record| record.event == "floor-unable").collect();
    assert_eq!(unable_events.len(), 1);
    assert_eq!(unable_events[0].cause.as_deref(), Some("dist:floor-unable"));
    let raw_beat = enforcement_point.pep.record("beat", None).unwrap();
    let beat = enforcement_point.read(&raw_beat);
    assert_eq!(Installer::entry(&beat).unable, 10);

    // Advance past the heartbeat interval and send a request with the independent register absent.
    enforcement_point.now.set(enforcement_point.now.get() + 30);
    let absent = request([3, 4, 1, 0]);
    let decision = enforcement_point.pep.decide_request(Some(&absent), || "release").unwrap();
    assert_eq!(decision.basis, Some("release"));
    assert_eq!(decision.floor_unable.expect("unable").reason, "independent_field_stale");
    let next_events: Vec<_> = enforcement_point.pep.drain().iter().map(|raw| enforcement_point.read(raw)).filter(|record| record.event == "floor-unable").collect();
    assert_eq!(next_events.len(), 1);
    assert_eq!(Installer::entry(&next_events[0]).unable, 11);
}

#[test]
fn floor_unable_rate_spent_and_purpose_carried_on_floor_answer() {
    let mut enforcement_point = Installer::new("floor_voice_rate", 2);
    enforcement_point.send(&ceiling_set(&[&good_table(), &image(5)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.send(&floor_set(
        &good_table(),
        &SetArgs {
            rate: Some((1, 600)),
            purpose: Some(json!({"policy.ppt:0": "recover"})),
            ..seq(1)
        },
    ));
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    enforcement_point.pep.drain();

    let first = enforcement_point.pep.decide_request(Some(&request([3, 4, 1, 0])), || "release").unwrap();
    assert_eq!(first.basis, Some("floor"));
    assert_eq!(first.floor.expect("floor answer").purpose.as_deref(), Some("recover"));

    let second = enforcement_point.pep.decide_request(Some(&request([3, 4, 1, 0])), || "release").unwrap();
    assert_eq!(second.basis, Some("release"));
    let unable = second.floor_unable.expect("rate spent unable");
    assert_eq!(unable.cause, "dist:floor-unable");
    assert_eq!(unable.reason, "rate_spent");
    assert_eq!(unable.purpose.as_deref(), Some("recover"));
    let records: Vec<_> = enforcement_point.pep.drain().iter().map(|raw| enforcement_point.read(raw)).collect();
    assert!(records.iter().any(|record| record.event == "floor-unable" && Installer::entry(record).unable == 1));
}

#[test]
fn floor_unable_save_failed_stays_fail_closed() {
    let mut enforcement_point = Installer::new("floor_voice_save", 2);
    enforcement_point.send(&ceiling_set(&[&good_table(), &image(5)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.send(&floor_set(
        &good_table(),
        &SetArgs {
            rate: Some((2, 600)),
            purpose: Some(json!({"policy.ppt:0": "safe"})),
            ..seq(1)
        },
    ));
    enforcement_point.pep.drain();
    // Place a directory where rates.json lives so saving the rate count fails. Applying the floor wrote the first book.
    std::fs::remove_file(enforcement_point.dist().join("install/rates.json")).unwrap();
    std::fs::create_dir_all(enforcement_point.dist().join("install/rates.json")).unwrap();
    let decision = enforcement_point.pep.decide_request(Some(&request([3, 4, 1, 0])), || "release").unwrap();
    assert_eq!(decision.decision, None);
    assert_eq!(decision.cause, Some("dist:policy-lapsed"));
    let unable = decision.floor_unable.expect("save failed unable");
    assert_eq!(unable.cause, "dist:floor-unable");
    assert_eq!(unable.reason, "save_failed");
    let _ = std::fs::remove_dir_all(enforcement_point.dist().join("install/rates.json"));
}

#[test]
fn ceiling_triggered_audit_event_records_witness_without_state_record_leak() {
    let mut enforcement_point = Installer::new("ceiling_ledger", 2);
    enforcement_point.send(&ceiling_set(&[&good_table(), &image(5)], &SetArgs { widens: false, ..seq(1) }));
    enforcement_point.send(&floor_set(&good_table(), &seq(1)));
    assert_eq!(enforcement_point.commit(&image(5), &at(1)).event, "committed");
    enforcement_point.pep.drain();

    // Stage an unlisted table; the state record refuses with dist:above-ceiling and carries no witness, while the
    // local audit log records ceiling-triggered with the stopped release, ceiling set id, and body hash witness.
    let unlisted = image(7);
    let refused_raw = enforcement_point.pep.stage(&ppt(&unlisted, &at(2)), &unlisted).unwrap();
    let refused = enforcement_point.read(&refused_raw);
    assert_eq!(refused.event, "refused");
    assert_eq!(refused.cause.as_deref(), Some("dist:above-ceiling"));
    let unlisted_hash = h(&unlisted).to_string();
    assert!(!refused_raw.windows(unlisted_hash.len()).any(|slice| slice == unlisted_hash.as_bytes()));

    let log_text = std::fs::read_to_string(enforcement_point.dist().join("audit.log")).unwrap();
    let triggers: Vec<serde_json::Value> = log_text
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["action"] == "ceiling-triggered")
        .collect();
    assert_eq!(triggers.len(), 1);
    assert_eq!(triggers[0]["data"]["trigger"], "stage");
    assert_eq!(triggers[0]["data"]["witness"]["body_sha256"], unlisted_hash);

    // Narrow the ceiling to drop the active release; the lapse also writes a ceiling-triggered ledger entry.
    let current_ceiling = enforcement_point.held(CEILING).unwrap();
    enforcement_point.send(&ceiling_set(
        &[&good_table()],
        &SetArgs { widens: false, replaces: Some(current_ceiling), ..seq(2) },
    ));
    let log_text = std::fs::read_to_string(enforcement_point.dist().join("audit.log")).unwrap();
    let triggers: Vec<serde_json::Value> = log_text
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["action"] == "ceiling-triggered")
        .collect();
    assert!(triggers.len() >= 2);
    assert_eq!(triggers.last().unwrap()["data"]["trigger"], "lapse");
    assert_eq!(triggers.last().unwrap()["data"]["witness"]["body_sha256"], h(&image(5)).to_string());
}
