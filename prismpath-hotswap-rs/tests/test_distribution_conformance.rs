// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Policy distribution cross language gate (spec-policy-distribution.md, I1): replay
//! `tests/fixtures/distribution.json`, a byte identical copy of the corpus the Python verifier wrote
//! (`prismpath/portable/conformance/distribution.json`), through the Rust verifier. Every case marked
//! `R` has its own test named for it and must report exactly the cause, the unchanged flag, the time
//! floor and the envelope id Python recorded. The Rust writers are held to the same bytes: each sealed
//! container is written again entry for entry, each envelope that reads is written again from its
//! members, each trust store from its document, and each container the Python writer sealed with the
//! fixed test keys is sealed again by Rust to the same bytes.

use prismpath_hotswap_rs::host::HostAudit;
use ed25519_dalek::{Signer, SigningKey};
use prismpath_hotswap_rs::dist::envelope::{self as env, Entry};
use prismpath_hotswap_rs::dist::trust::TrustStore;
use prismpath_hotswap_rs::dist::verify::{self, PepView};
use prismpath_hotswap_rs::dist::{ArtifactKind, Hex64};
use prismpath_rs::canon2::{self, codec};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// The names the corpus generator's test keys are made from (`gen_distribution_corpus.test_key`).
const KEY_NAMES: [&str; 8] = ["A", "B", "C", "D", "R", "Q", "U", "X"];

fn corpus() -> &'static Value {
    static CORPUS: OnceLock<Value> = OnceLock::new();
    CORPUS.get_or_init(|| {
        let path = format!("{}/tests/fixtures/distribution.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).expect("read distribution.json")).expect("parse distribution.json")
    })
}

fn cases() -> &'static [Value] {
    corpus()["cases"].as_array().expect("the corpus has cases")
}

fn case(name: &str) -> &'static Value {
    cases().iter().find(|case| case["name"] == name).unwrap_or_else(|| panic!("the corpus has no case {name}"))
}

fn runs_on(case: &Value, implementation: &str) -> bool {
    case["runs_on"].as_array().unwrap().iter().any(|item| item == implementation)
}

fn bytes(case: &Value, member: &str) -> Vec<u8> {
    hex::decode(case[member].as_str().unwrap()).unwrap()
}

/// The test key whose seed is the SHA-256 of `prismpath.dist test key <name>`.
fn test_key(name: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(format!("prismpath.dist test key {name}").as_bytes()).into())
}

/// The case's trust store, which Rust writes back to the very bytes it read.
fn trust_of(case: &Value) -> TrustStore {
    if case["trust"].is_null() {
        return TrustStore::unreadable();
    }
    let raw = canon2::write_json(&case["trust"]).unwrap();
    let store = TrustStore::from_bytes(&raw).unwrap_or_else(|refused| panic!("{}: {refused}", case["name"]));
    assert_eq!(store.to_bytes().unwrap(), raw, "{}: the trust store is written again byte for byte", case["name"]);
    store
}

fn pep_of(case: &Value) -> PepView {
    codec::from_doc(canon2::from_json(&case["pep"]).unwrap()).unwrap_or_else(|error| panic!("{}: {error}", case["name"]))
}

/// The verdict of the Rust verifier on one case, in the corpus's `expect` form.
fn decide(case: &Value) -> Value {
    let verdict = verify::verify(&bytes(case, "sealed"), &bytes(case, "body"), &trust_of(case), &pep_of(case), case["now"].as_i64().unwrap());
    json!({"cause": verdict.cause, "unchanged": verdict.unchanged, "time_floor": verdict.time_floor,
           "envelope_id": verdict.envelope.map(|envelope| envelope.envelope_id().to_string())})
}

/// True when the Rust writers give back the case's bytes, and whether its container was the Python
/// writer's own and so was sealed again here.
fn written_again(case: &Value) -> bool {
    let sealed = bytes(case, "sealed");
    let Ok((envelope_bytes, entries)) = env::unseal(&sealed) else { return false };
    assert_eq!(env::seal_entries(envelope_bytes, &entries), sealed, "{}: the container entry for entry", case["name"]);
    if let Ok(envelope) = env::read(envelope_bytes) {
        assert_eq!(envelope.to_bytes().unwrap(), envelope_bytes, "{}: the envelope from its members", case["name"]);
    }
    let message = env::signed_message(envelope_bytes);
    let signers: Option<Vec<SigningKey>> = entries.iter().map(|entry: &Entry| {
        KEY_NAMES.iter().map(|name| test_key(name)).find(|key| {
            env::key_id(&key.verifying_key().to_bytes()).raw() == entry.key_id && key.sign(&message).to_bytes() == entry.signature
        })
    }).collect();
    match signers.map(|signers| env::seal(envelope_bytes, &signers)) {
        Some(Ok(resealed)) => {
            assert_eq!(resealed, sealed, "{}: sealed again by the Rust writer", case["name"]);
            true
        }
        _ => false,
    }
}

fn replay(name: &str) {
    let case = case(name);
    assert!(runs_on(case, "R"), "{name} does not run on Rust");
    assert_eq!(decide(case), case["expect"], "{name}");
    written_again(case);
}

macro_rules! rust_cases {
    ($($(#[$doc:meta])* $test:ident => $name:literal,)+) => {
        $(
            $(#[$doc])*
            #[test]
            fn $test() {
                replay($name);
            }
        )+
        /// Every corpus case a test above replays.
        const NAMED: &[&str] = &[$($name),+];
    };
}

rust_cases! {
    /// case_001: E1, E2, E3, S1, S2.
    case_001_round_trip => "001_round_trip",
    /// case_002: E1, V4.
    case_002_member_missing => "002_member_missing",
    /// case_003: E1, V4.
    case_003_member_extra => "003_member_extra",
    /// case_004: E2, V4.
    case_004_members_out_of_order => "004_members_out_of_order",
    /// case_005: E8.
    case_005_unknown_artifact => "005_unknown_artifact",
    /// case_005: E8.
    case_005_unknown_target => "005_unknown_target",
    /// case_006: E5.
    case_006_expires_not_above_not_before => "006_expires_not_above_not_before",
    /// case_007: E6, V2.
    case_007_envelope_2049_bytes => "007_envelope_2049_bytes",
    /// case_007: E6, V2.
    case_007_body_over_bound => "007_body_over_bound",
    /// case_008: S2, V2.
    case_008_wrong_magic => "008_wrong_magic",
    /// case_008: S2, V2.
    case_008_wrong_version => "008_wrong_version",
    /// case_008: S2, V2.
    case_008_short => "008_short",
    /// case_008: S2, V2.
    case_008_unsorted_entries => "008_unsorted_entries",
    /// case_008: S2, V2.
    case_008_repeated_key => "008_repeated_key",
    /// case_008: S2, V2.
    case_008_zero_entries => "008_zero_entries",
    /// case_008: S2, V2.
    case_008_five_entries => "008_five_entries",
    /// case_009: S1, S5.
    case_009_over_the_envelope_bytes_alone => "009_over_the_envelope_bytes_alone",
    /// case_009: S1, S5.
    case_009_another_payload_type => "009_another_payload_type",
    /// case_010: S3, S5, V3.
    case_010_unknown_key_only => "010_unknown_key_only",
    /// case_011: S3, S4.
    case_011_trusted_and_unknown => "011_trusted_and_unknown",
    /// case_012: S3, S4.
    case_012_trusted_good_and_trusted_failing_is_skipped => "012_trusted_good_and_trusted_failing_is_skipped",
    /// case_013: S5.
    case_013_revoked_key_only => "013_revoked_key_only",
    /// case_013: S5.
    case_013_retired_key_only => "013_retired_key_only",
    /// case_016: K1, the verifier's half; the PEP's half, that it allows nothing, is in test_distribution_pep.rs.
    case_016_trust_store_unreadable => "016_trust_store_unreadable",
    /// case_020: Q1, Q2, V8.
    case_020_seq_below_floor => "020_seq_below_floor",
    /// case_021: Q3.
    case_021_seq_at_floor_committed_id => "021_seq_at_floor_committed_id",
    /// case_022: Q3.
    case_022_seq_at_floor_other_id => "022_seq_at_floor_other_id",
    /// case_028: T3, V6.
    case_028_not_before_301_ahead => "028_not_before_301_ahead",
    /// case_028: T3, V6.
    case_028_not_before_299_ahead => "028_not_before_299_ahead",
    /// case_029: T4, V6.
    case_029_time_equals_expires => "029_time_equals_expires",
    /// case_029: T4, V6.
    case_029_time_one_second_before_expires => "029_time_one_second_before_expires",
    /// case_039: V1.
    case_039_two_failures_report_the_earlier => "039_two_failures_report_the_earlier",
    /// case_040: V5.
    case_040_another_target_kind => "040_another_target_kind",
    /// case_040: V5.
    case_040_an_artifact_the_kind_does_not_use => "040_an_artifact_the_kind_does_not_use",
    /// case_040: V5.
    case_040_another_stream => "040_another_stream",
    /// case_041: V7, R2.
    case_041_envelope_id_revoked => "041_envelope_id_revoked",
    /// case_041: V7, R2.
    case_041_policy_hash_revoked => "041_policy_hash_revoked",
    /// case_042: V9.
    case_042_body_one_byte_short => "042_body_one_byte_short",
    /// case_042: V9.
    case_042_body_one_byte_changed => "042_body_one_byte_changed",
    /// case_044: V11.
    case_044_counts_differ => "044_counts_differ",
    /// case_044: V11.
    case_044_over_a_qualification_cap => "044_over_a_qualification_cap",
    /// case_044: V11.
    case_044_wrong_wcet => "044_wrong_wcet",
    /// case_127: E11, V4.
    case_127_fields_a_string => "127_fields_a_string",
    /// case_127: E11, V4.
    case_127_counts_an_integer => "127_counts_an_integer",
    /// case_127: E11, V4.
    case_127_counts_lacking_a_member => "127_counts_lacking_a_member",
    /// case_127: E11, V4.
    case_127_packing_without_its_sidecar => "127_packing_without_its_sidecar",
    /// case_114: E7, E10, V10.
    case_114_staged_release_id_differs => "114_staged_release_id_differs",
    /// case_117: S6.
    case_117_signed_with_an_entry_added => "117_signed_with_an_entry_added",
    /// case_117: S6.
    case_117_signed_with_its_counting_entry_removed => "117_signed_with_its_counting_entry_removed",
    /// case_117: S6.
    case_117_unsigned_with_a_failing_entry_added => "117_unsigned_with_a_failing_entry_added",
    /// case_118: K4, S3.
    case_118_unknown_role_signs => "118_unknown_role_signs",
    /// case_072: O1, O2, O3, the verdict; applying the rotation and the commit are in test_distribution_pep.rs.
    case_072_signed_by_the_old_and_the_new_key => "072_signed_by_the_old_and_the_new_key",
    /// case_072: O1, O2, O3, the verdict; applying the rotation and the commit are in test_distribution_pep.rs.
    case_072_a_pack_under_the_new_key => "072_a_pack_under_the_new_key",
    /// case_073: O3, S5, the verdict; the release staying active is in test_distribution_pep.rs.
    case_073_a_pack_signed_by_the_retired_key => "073_a_pack_signed_by_the_retired_key",
    /// case_074: O2.
    case_074_signed_only_by_an_unknown_key => "074_signed_only_by_an_unknown_key",
    /// case_074: O2.
    case_074_without_the_new_key => "074_without_the_new_key",
    /// case_075: O3, O4.
    case_075_retiring_an_unknown_key => "075_retiring_an_unknown_key",
    /// case_075: O3, O4.
    case_075_adding_a_revoked_key => "075_adding_a_revoked_key",
    /// case_075: O4, a retired key never added again.
    case_075_adding_a_retired_key => "075_adding_a_retired_key",
    /// case_135: W4.
    case_135_a_statement_from_64_hashes => "135_a_statement_from_64_hashes",
    /// case_135: W4.
    case_135_a_statement_from_65_hashes => "135_a_statement_from_65_hashes",
    /// case_134: V5, R1, the verdict; applying the two statements is in test_distribution_pep.rs.
    case_134_a_revocation_naming_only_mesh => "134_a_revocation_naming_only_mesh",
    case_134_then_a_rotation_naming_every_kind => "134_then_a_rotation_naming_every_kind",
    /// case_076: O1.
    case_076_a_rotation_after_a_revocation_at_its_seq => "076_a_rotation_after_a_revocation_at_its_seq",
    /// case_131: K5.
    case_131_a_ninth_key => "131_a_ninth_key",
    /// case_131: K5.
    case_131_a_pack_by_the_first_of_seventeen_retired => "131_a_pack_by_the_first_of_seventeen_retired",
    /// case_123: O1, R1, the verdict; applying the rotations is in test_distribution_pep.rs.
    case_123_two_above_the_trust_sequence => "123_two_above_the_trust_sequence",
    /// case_123: O1, R1, the verdict; applying the rotations is in test_distribution_pep.rs.
    case_123_the_same_once_the_skipped_one_is_in => "123_the_same_once_the_skipped_one_is_in",
    /// case_066: R1, the verdict; applying the list is in test_distribution_pep.rs.
    case_066_one_above_the_trust_sequence => "066_one_above_the_trust_sequence",
    /// case_066: R1, the verdict; applying the list is in test_distribution_pep.rs.
    case_066_the_same_one_again => "066_the_same_one_again",
    /// case_066: R1, the verdict; applying the list is in test_distribution_pep.rs.
    case_066_an_older_one => "066_an_older_one",
    /// case_066: R1, the verdict; applying the list is in test_distribution_pep.rs.
    case_066_one_that_skips_a_number => "066_one_that_skips_a_number",
    /// case_067: R2.
    case_067_a_pack_signed_by_a_revoked_key => "067_a_pack_signed_by_a_revoked_key",
    /// case_068: R4, Q4.
    case_068_a_release_below_a_raised_floor => "068_a_release_below_a_raised_floor",
    /// case_070: R6, the verdict; applying the list is in test_distribution_pep.rs.
    case_070_a_later_list_dropping_the_key => "070_a_later_list_dropping_the_key",
    /// case_070: R6, the verdict; applying the list is in test_distribution_pep.rs.
    case_070_the_key_still_refused => "070_the_key_still_refused",
    /// case_130: R6, R8, the verdict; applying the list is in test_distribution_pep.rs.
    case_130_a_floor_past_a_revoked_envelope => "130_a_floor_past_a_revoked_envelope",
    /// case_130: R6, R8, the verdict; applying the list is in test_distribution_pep.rs.
    case_130_the_next_list_dropping_it => "130_the_next_list_dropping_it",
    /// case_130: R6, R8, the verdict; applying the list is in test_distribution_pep.rs.
    case_130_the_envelope_again => "130_the_envelope_again",
    /// case_071: R7.
    case_071_sixty_five_entries => "071_sixty_five_entries",
    /// case_079: X4, E5, the verdict; applying the list is in test_distribution_pep.rs.
    case_079_trust_kind_with_expires => "079_trust_kind_with_expires",
    /// case_079: X4, E5, the verdict; applying the list is in test_distribution_pep.rs.
    case_079_revocation_read_years_later => "079_revocation_read_years_later",
    /// case_309: E11, V4, V5, an envelope sealed from a policy manifest reads and its kind is not the host's.
    case_309_policy_core_sealed_from_a_manifest => "309_policy_core_sealed_from_a_manifest",
    /// case_309: E11, V4, V5.
    case_309_egress_hosts_sealed_from_a_manifest => "309_egress_hosts_sealed_from_a_manifest",
    /// case_310: E11, V4, a member the artifact does not carry.
    case_310_policy_core_naming_rules_sha256 => "310_policy_core_naming_rules_sha256",
    /// case_310: E11, V4, a member the artifact does not carry.
    case_310_egress_hosts_naming_source_sha256 => "310_egress_hosts_naming_source_sha256",
    /// case_310: E11, V4, a member of the wrong form.
    case_310_manifest_sha256_not_a_hash => "310_manifest_sha256_not_a_hash",
    /// case_323: 9.4, V11, a gateway's `policy.core` names only the classes its reading gives.
    case_323_gateway_names_the_classes_its_reading_gives => "323_gateway_names_the_classes_its_reading_gives",
    /// case_323: 9.4, V11, a method class the reading never gives is `policy:out-of-domain`.
    case_323_gateway_names_a_method_class_its_reading_never_gives => "323_gateway_names_a_method_class_its_reading_never_gives",
    /// case_323: 9.4, V11, a field the reading does not have is `policy:out-of-domain`.
    case_323_gateway_reads_a_field_its_reading_does_not_have => "323_gateway_reads_a_field_its_reading_does_not_have",
    /// case_371: S4, two of three authority keys and all three meet a threshold of 2.
    case_371_two_of_three => "371_two_of_three",
    /// case_371: S4.
    case_371_three_of_three => "371_three_of_three",
    /// case_372: S4, S5, one signature short of the threshold, and an unknown key alone.
    case_372_one_of_three => "372_one_of_three",
    /// case_372: S5, no counting signature keeps its older cause.
    case_372_an_unknown_key_alone => "372_an_unknown_key_alone",
    /// case_373: S2, S4, a key that signs twice is refused before any signature is read.
    case_373_a_key_signing_twice => "373_a_key_signing_twice",
    /// case_374: S3, S4, an unknown key does not count.
    case_374_one_held_key_and_one_unknown => "374_one_held_key_and_one_unknown",
    /// case_374: S3, S4, and does not refuse an envelope that reaches the threshold without it.
    case_374_two_held_keys_and_one_unknown => "374_two_held_keys_and_one_unknown",
    /// case_375: S3, S4, a bad extra signature does not refuse an envelope that reaches the threshold.
    case_375_two_good_and_one_bad => "375_two_good_and_one_bad",
    /// case_375: S3, S4, and does not count toward it.
    case_375_one_good_and_one_bad => "375_one_good_and_one_bad",
    /// case_376: O2, O5, a rotation that sets the threshold, signed by the old keys' threshold and by the new store's.
    case_376_raising_to_three_signed_by_two_and_the_new_key => "376_raising_to_three_signed_by_two_and_the_new_key",
    /// case_376: O2, one old signature is under the old threshold.
    case_376_raising_to_three_with_one_old_signature => "376_raising_to_three_with_one_old_signature",
    /// case_376: O2, the new key does not sign.
    case_376_raising_to_three_without_the_new_key => "376_raising_to_three_without_the_new_key",
    /// case_376: O5, the keys the rotation leaves do not sign the threshold it sets.
    case_376_raising_to_four_signed_three_times => "376_raising_to_four_signed_three_times",
    /// case_376: O5, a threshold above four does not read.
    case_376_raising_to_five => "376_raising_to_five",
    /// case_376: S4, S5, a release under the store the rotation leaves.
    case_376_a_release_by_two_after_raising_to_three => "376_a_release_by_two_after_raising_to_three",
    /// case_376: S4, S5.
    case_376_a_release_by_three_after_raising_to_three => "376_a_release_by_three_after_raising_to_three",
}

#[test]
fn every_case_the_corpus_runs_on_rust_has_its_test() {
    let mut rust: Vec<&str> = cases().iter().filter(|case| runs_on(case, "R")).map(|case| case["name"].as_str().unwrap()).collect();
    let mut named = NAMED.to_vec();
    rust.sort_unstable();
    named.sort_unstable();
    assert_eq!(named, rust);
}

/// case_104: I1, Rust's part. Every corpus case on the host kind and the gateway kind replays to the verdict Python recorded.
#[test]
fn every_case_on_a_kind_rust_has_built_decides_as_python_did() {
    // the host cases that run on Python alone included: one verifier answers alike everywhere it runs. The
    // mesh cases are the C core's, and the agent cases Python's, kinds this crate has not built.
    let mut decided = 0;
    for case in cases().iter().filter(|case| matches!(case["pep"]["kind"].as_str(), Some("host" | "gateway"))) {
        assert_eq!(decide(case), case["expect"], "{}", case["name"]);
        decided += 1;
    }
    assert!(decided > NAMED.len(), "{decided} host cases");
}

#[test]
fn the_rust_writer_seals_every_container_the_python_writer_sealed_to_the_same_bytes() {
    let resealed = cases().iter().filter(|case| written_again(case)).count();
    // every case but the containers written by hand to be refused, and the signatures made over other bytes
    assert!(resealed >= 38, "only {resealed} containers were sealed again");
}

/// case_001: E1, E2, E3, S1, S2. The round trip written from the envelope's members by the Rust writer.
#[test]
fn case_001_round_trip_is_built_and_sealed_from_its_members_byte_for_byte() {
    let case = case("001_round_trip");
    let sealed = bytes(case, "sealed");
    let (envelope_bytes, _) = env::unseal(&sealed).unwrap();
    let read = env::read(envelope_bytes).unwrap();
    let mut doc = (*read).clone();
    doc.body_sha256 = Hex64::zero();
    doc.body_size = 0;
    let built = env::build(doc, &bytes(case, "body")).unwrap();
    assert_eq!(built, envelope_bytes);
    assert_eq!(env::seal(&built, &[test_key("A")]).unwrap(), sealed);
    assert_eq!(env::envelope_id(&built).to_string(), case["expect"]["envelope_id"].as_str().unwrap());
}

/// case_115: E10. The signer's release id for three artifacts, and for the same three with one body changed.
#[test]
fn case_115_release_ids_are_the_sha256_of_the_sorted_pairs() {
    let vectors = corpus()["release_ids"].as_array().unwrap();
    assert!(!vectors.is_empty());
    for vector in vectors {
        assert_eq!(vector["case"], 115);
        assert!(runs_on(vector, "R"));
        let pairs: Vec<(ArtifactKind, Hex64)> = vector["artifacts"].as_array().unwrap().iter().map(|pair| {
            (ArtifactKind::from_name(pair[0].as_str().unwrap()).unwrap(), Hex64::try_from(pair[1].as_str().unwrap()).unwrap())
        }).collect();
        assert_eq!(env::release_id(&pairs).unwrap().to_string(), vector["release"].as_str().unwrap(), "{}", vector["name"]);
        let mut reversed = pairs.clone();
        reversed.reverse();
        assert_eq!(env::release_id(&reversed).unwrap(), env::release_id(&pairs).unwrap(), "the order given does not matter");
    }
    assert_ne!(vectors[0]["release"], vectors[1]["release"]);
}

/// The verdict on case 001's envelope with `change` made to its `meta`, written by hand (the writer
/// refuses it) and sealed by the authority key.
fn with_meta(change: impl Fn(&mut serde_json::Map<String, Value>)) -> Option<String> {
    let case = case("001_round_trip");
    let sealed = bytes(case, "sealed");
    let (envelope_bytes, _) = env::unseal(&sealed).unwrap();
    let mut doc: Value = serde_json::from_slice(envelope_bytes).unwrap();
    change(doc["meta"].as_object_mut().unwrap());
    let raw = canon2::write_json(&doc).unwrap();
    assert!(env::read(&raw).is_err() && doc_refused_by_writer(&raw), "the writer refuses what the reader refuses");
    let resealed = env::seal(&raw, &[test_key("A")]).unwrap();
    verify::verify(&resealed, &bytes(case, "body"), &trust_of(case), &pep_of(case), case["now"].as_i64().unwrap()).cause
}

fn doc_refused_by_writer(raw: &[u8]) -> bool {
    codec::from_bytes::<env::EnvelopeDoc>(raw).map_or(true, |doc| doc.to_bytes().is_err())
}

// E11 and V4: the forms of every meta member beyond the four parts of case 127 the corpus holds.
#[test]
fn each_other_meta_form_is_held_at_v4() {
    let refused: [(&str, Value); 8] = [
        ("counts", json!({"atoms": 70000, "nodes": 1, "edges": 1, "prog_words": 1, "max_steps": 1, "max_stack": 1})),
        ("fields", json!({"x": 1})),
        ("wcet_cycles", json!(-1)),
        ("qualification", json!("")),
        ("qualification", json!("q".repeat(129))),
        ("flow_sha256", json!("AB".repeat(32))),
        ("overlay_of", json!(null)),
        ("packing", json!({"profile": "spiral", "sidecar_sha256": "ab".repeat(32), "note": "x"})),
    ];
    for (member, value) in refused {
        let cause = with_meta(|meta| { meta.insert(member.into(), value.clone()); });
        assert_eq!(cause.as_deref(), Some("dist:bad-format"), "meta.{member} = {value}");
    }
    // a well formed packing with another profile reads, and V11 then names the profile
    let case = case("001_round_trip");
    let sealed = bytes(case, "sealed");
    let (envelope_bytes, _) = env::unseal(&sealed).unwrap();
    let mut doc: Value = serde_json::from_slice(envelope_bytes).unwrap();
    doc["meta"]["packing"] = json!({"profile": "zigzag", "sidecar_sha256": "ab".repeat(32)});
    let raw = canon2::write_json(&doc).unwrap();
    let resealed = env::seal(&raw, &[test_key("A")]).unwrap();
    let verdict = verify::verify(&resealed, &bytes(case, "body"), &trust_of(case), &pep_of(case), case["now"].as_i64().unwrap());
    assert_eq!(verdict.cause.as_deref(), Some("packing:unknown-profile"));
}

#[test]
fn the_net_edge_and_sandbox_profile_meta_forms_are_read_at_v4() {
    let case = case("001_round_trip");
    let sealed = bytes(case, "sealed");
    let (envelope_bytes, _) = env::unseal(&sealed).unwrap();
    let reads = |artifact: &str, meta: Value| {
        let mut doc: Value = serde_json::from_slice(envelope_bytes).unwrap();
        doc["artifact"] = json!(artifact);
        doc["meta"] = meta;
        env::read(&canon2::write_json(&doc).unwrap()).map(|_| ()).map_err(|refused| refused.cause)
    };
    let hash = "ab".repeat(32);
    assert_eq!(reads("net.edge", json!({"flow_sha256": hash, "names_sha256": hash, "qualification": "q"})), Ok(()));
    assert_eq!(reads("net.edge", json!({"flow_sha256": hash, "names_sha256": "x", "qualification": "q"})), Err("dist:bad-format"));
    assert_eq!(reads("net.edge", json!({"flow_sha256": hash, "qualification": "q"})), Err("dist:bad-format"));
    assert_eq!(reads("sandbox.profile", json!({"compiler": 1})), Ok(()));
    assert_eq!(reads("sandbox.profile", json!({"compiler": 0})), Err("dist:bad-format"));
    assert_eq!(reads("sandbox.profile", json!({"compiler": "1"})), Err("dist:bad-format"));
    assert_eq!(reads("policy.core", json!({})), Ok(()));
    assert_eq!(reads("policy.core", json!({"note": "x"})), Err("dist:bad-format"));
}

/// Case 001's envelope rewritten as a trust kind, sealed by the authority key, and its verdict on the host.
fn as_trust_kind(artifact: &str, stream: &str) -> Option<String> {
    let case = case("001_round_trip");
    let sealed = bytes(case, "sealed");
    let (envelope_bytes, _) = env::unseal(&sealed).unwrap();
    let mut doc: Value = serde_json::from_slice(envelope_bytes).unwrap();
    doc["artifact"] = json!(artifact);
    doc["stream"] = json!(stream);
    doc["meta"] = json!({});
    doc["expires"] = json!(0);
    if stream == env::TRUST_STREAM {
        doc["policy_sha256"] = json!("0".repeat(64));
        doc["release"] = json!("0".repeat(64));
    }
    let raw = canon2::write_json(&doc).unwrap();
    let resealed = env::seal(&raw, &[test_key("A")]).unwrap();
    verify::verify(&resealed, &bytes(case, "body"), &trust_of(case), &pep_of(case), case["now"].as_i64().unwrap()).cause
}

#[test]
fn v5_admits_only_the_trust_kinds_the_host_machine_applies() {
    // the host applies all three trust kinds. A revocation or a rotation passes V5 to V9, since its body is the
    // image it names, and V11 then reads no trust body there
    assert_eq!(as_trust_kind("trust.revocation", env::TRUST_STREAM).as_deref(), Some("dist:bad-format"));
    assert_eq!(as_trust_kind("trust.rotation", env::TRUST_STREAM).as_deref(), Some("dist:bad-format"));
    // a widening passes V5 to V9, since its body is the image it names, and V11 then reads no widening there
    assert_eq!(as_trust_kind("trust.widening", "host/demo").as_deref(), Some("dist:bad-format"));
}

#[test]
fn the_body_bound_is_the_smaller_of_the_peps_and_its_kinds() {
    let case = case("001_round_trip");
    let mut pep = pep_of(case);
    pep.body_bound = i64::MAX;
    let body = vec![0u8; (env::MAX_BODY + 1) as usize];
    let verdict = verify::verify(&bytes(case, "sealed"), &body, &trust_of(case), &pep, case["now"].as_i64().unwrap());
    assert_eq!(verdict.cause.as_deref(), Some("dist:too-large"));
}

#[path = "common/mod.rs"]
mod common;

/// The host's `allow_unsigned` swap, in whichever build this test is compiled for: the image of case 001, which
/// carries no pack signature.
fn unsigned_swap() -> (Value, Value) {
    use prismpath_hotswap_rs::host::PolicyHost;
    let case = case("001_round_trip");
    let work = common::Scratch::new("dist_hatch");
    let image = work.join("raw.ppt");
    std::fs::write(&image, bytes(case, "body")).unwrap();
    let state = work.join("host");
    let host = PolicyHost::new(state.to_str().unwrap(), Vec::new(), case["pep"]["qualification"].clone(), Vec::new()).unwrap();
    let result = host.swap(image.to_str().unwrap(), true).unwrap();
    let hatch = host.audit.events().into_iter().find(|event| event["action"] == "hatch").unwrap();
    (result, hatch["data"].clone())
}

/// case_097: D1, D2. Without the `dev-hatches` feature the host refuses `allow_unsigned` with dist:hatch-refused,
/// writes that to its audit log, and checks the pack as signed, which an unsigned image is not.
#[cfg(not(feature = "dev-hatches"))]
#[test]
fn case_097_a_production_build_refuses_the_unsigned_swap_and_checks_the_pack() {
    let (result, hatch) = unsigned_swap();
    assert_eq!(result, json!({"ok": false, "reasons": ["sig:missing"]}));
    assert_eq!(hatch, json!({"hatch": "--allow-unsigned", "dev_build": false, "result": "refused", "cause": "dist:hatch-refused"}));
}

/// D2, D3. With the `dev-hatches` feature the hatch works and its audit event says dev_build.
#[cfg(feature = "dev-hatches")]
#[test]
fn a_dev_build_takes_the_unsigned_swap_and_says_so() {
    let (result, hatch) = unsigned_swap();
    assert_eq!(result["ok"], json!(true));
    assert_eq!(hatch, json!({"hatch": "--allow-unsigned", "dev_build": true, "result": "allowed"}));
}

// ------------------------------------------------------------------ the widening cases (V12, W1 to W7)

fn widening_cases() -> &'static [Value] {
    corpus()["widening"].as_array().expect("the corpus has widening cases")
}

fn hex_or_none(entry: &Value, member: &str) -> Option<Vec<u8>> {
    entry[member].as_str().map(|text| hex::decode(text).unwrap())
}

/// V12 on the Rust host PEP's rule, in the corpus's `expect` form: the table compared with the active one, as a
/// kind that cannot decide compares it (W2), then the rule with the staged statement (W3 to W6).
fn decide_widening(entry: &Value) -> Value {
    use prismpath_hotswap_rs::dist::pep::{compare_artifact, widening_check};
    use prismpath_hotswap_rs::dist::TargetKind;
    let sealed = bytes(entry, "sealed");
    let envelope = env::read(env::unseal(&sealed).unwrap().0).unwrap();
    let target = TargetKind::Host.target().unwrap();
    let active_table = hex_or_none(entry, "active_table");
    let answer = active_table.as_deref().filter(|_| target.compares.contains(&envelope.artifact)).map(|active| {
        compare_artifact(envelope.artifact, Some(active), Some(&bytes(entry, "table")))
    });
    let active_policy = entry["active_policy"].as_str().map(|text| Hex64::try_from(text).unwrap());
    let statement = hex_or_none(entry, "statement");
    let cause = widening_check(&target, envelope.widens, &envelope.replaces, active_policy.as_ref(), answer, statement.as_deref(), None);
    json!({"cause": cause})
}

fn replay_widening(name: &str) {
    let entry = widening_cases().iter().find(|entry| entry["name"] == name).unwrap_or_else(|| panic!("no widening case {name}"));
    assert!(runs_on(entry, "R") && entry["kind"] == "host", "{name} does not run on Rust");
    assert_eq!(decide_widening(entry), entry["expect"], "{name}");
}

macro_rules! widening_cases {
    ($($(#[$doc:meta])* $test:ident => $name:literal,)+) => {
        $(
            $(#[$doc])*
            #[test]
            fn $test() {
                replay_widening($name);
            }
        )+
        /// Every widening case a test above replays.
        const WIDENING_NAMED: &[&str] = &[$($name),+];
    };
}

widening_cases! {
    /// case_062: W4, W5, the rule's half; the commits are in test_distribution_pep.rs.
    case_062_a_statement_from_the_active_hash => "062_a_statement_from_the_active_hash",
    /// case_062: W4, W5.
    case_062_a_statement_from_any => "062_a_statement_from_any",
    /// case_062: W4, W5.
    case_062_a_statement_from_another_hash_only => "062_a_statement_from_another_hash_only",
    /// case_063: W2, W3.
    case_063_a_first_install_with_no_statement => "063_a_first_install_with_no_statement",
    /// case_063: W2, W3.
    case_063_a_first_install_with_a_statement => "063_a_first_install_with_a_statement",
    /// case_139: W2, W6.
    case_139_a_first_install_that_says_it_does_not_widen_with_a_statement => "139_a_first_install_that_says_it_does_not_widen_with_a_statement",
    /// case_140: RB3, W2, W6.
    case_140_a_rollback_to_a_kept_renewal_that_says_it_does_not_widen_with_a_statement => "140_a_rollback_to_a_kept_renewal_that_says_it_does_not_widen_with_a_statement",
}

#[test]
fn every_widening_case_the_corpus_runs_on_rust_has_its_test() {
    let mut rust: Vec<&str> = widening_cases().iter().filter(|entry| runs_on(entry, "R")).map(|entry| entry["name"].as_str().unwrap()).collect();
    let mut named = WIDENING_NAMED.to_vec();
    rust.sort_unstable();
    named.sort_unstable();
    assert_eq!(named, rust);
}

/// Every widening case on `host`, the ones that run on Python alone included, decides as Python recorded.
#[test]
fn every_widening_case_on_host_decides_as_python_did() {
    let host: Vec<_> = widening_cases().iter().filter(|entry| entry["kind"] == "host").collect();
    assert!(host.len() >= WIDENING_NAMED.len());
    for entry in host {
        assert_eq!(decide_widening(entry), entry["expect"], "{}", entry["name"]);
    }
}

fn floor_voice_cases() -> &'static [Value] {
    corpus()["floor_voice"].as_array().expect("the corpus has floor_voice")
}

fn replay_floor_voice_entry(entry: &Value) -> Value {
    use prismpath_hotswap_rs::dist::floor::Request;
    use prismpath_hotswap_rs::host_adapter::HostAdapter;
    use prismpath_hotswap_rs::dist::pep::{Pep, REFUSE};
    use prismpath_hotswap_rs::dist::state_record;
    use prismpath_hotswap_rs::host::PolicyHost;
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    let name = entry["name"].as_str().unwrap();
    let dir = std::env::temp_dir().join(format!("pp-fv-corpus-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let qualification = json!({
        "caps": {"max_atoms": 2048, "max_edges": 1024, "max_nodes": 512, "max_prog_words": 4096, "max_stack": 64, "max_steps": 64},
        "envelope_id": "dist-demo",
        "fields": {"x": "int"}
    });
    let layout = hex::decode(entry["layout"].as_str().unwrap()).unwrap();
    let anchor = hex::decode(entry["anchor"].as_str().unwrap()).unwrap();
    let instance_key = test_key("I");
    let instance_pub = instance_key.verifying_key().to_bytes();
    let now = Rc::new(Cell::new(entry["now"].as_i64().unwrap()));
    let clock_now = Rc::clone(&now);
    let host = PolicyHost::new(dir.to_str().unwrap(), Vec::new(), qualification, Vec::new()).unwrap();
    let adapter = HostAdapter::with_layout(host, layout);
    let mut pep = Pep::new(dir.to_str().unwrap(), adapter, instance_key, Box::new(move || clock_now.get()), REFUSE, true).unwrap();
    let fingerprint = pep.provision(&anchor).unwrap();
    pep.confirm(&fingerprint).unwrap();
    pep.drain();

    let mut last_basis: Option<&'static str> = None;
    let mut last_unable_cause: Option<&'static str> = None;
    let mut last_unable_reason: Option<&'static str> = None;
    let mut last_unable_purpose: Option<String> = None;
    let mut unable_events = 0u64;
    let mut lapse_event: Option<&'static str> = None;
    let mut lapse_cause: Option<String> = None;
    let mut all_raw_records: Vec<Vec<u8>> = Vec::new();

    for step in entry["steps"].as_array().unwrap() {
        if let Some(at) = step["at"].as_i64() {
            now.set(at);
        }
        match step["op"].as_str().unwrap() {
            "stage" => {
                let sealed = hex::decode(step["sealed"].as_str().unwrap()).unwrap();
                let body = hex::decode(step["body"].as_str().unwrap()).unwrap();
                let _ = pep.stage(&sealed, &body).unwrap();
            }
            "commit" => {
                let seq = step["seq"].as_i64().unwrap();
                let policy = Hex64::try_from(step["policy_sha256"].as_str().unwrap()).unwrap();
                let _ = pep.commit("host/demo", seq, &policy, 0).unwrap();
            }
            "ask" => {
                let regs = hex::decode(step["regs"].as_str().unwrap()).unwrap();
                let mut ages = BTreeMap::new();
                for (reg, age) in step["ages"].as_object().unwrap() {
                    ages.insert(reg.parse::<usize>().unwrap(), age.as_i64().unwrap());
                }
                let decision = pep.decide_request(Some(&Request { regs, ages }), || "release").unwrap();
                last_basis = decision.basis;
                if let Some(unable) = decision.floor_unable {
                    last_unable_cause = Some(unable.cause);
                    last_unable_reason = Some(unable.reason);
                    last_unable_purpose = unable.purpose;
                } else {
                    last_unable_cause = None;
                    last_unable_reason = None;
                    last_unable_purpose = None;
                }
            }
            "beat" => {
                let _ = pep.record("beat", None).unwrap();
            }
            other => panic!("unexpected floor_voice op {other}"),
        }
        for raw_rec in pep.drain() {
            let parsed = state_record::read(&raw_rec, &instance_pub).unwrap();
            if parsed.event == "floor-unable" {
                unable_events += 1;
            }
            if parsed.event == "lapsed" {
                lapse_event = Some(parsed.event);
                lapse_cause = parsed.cause.clone();
            }
            all_raw_records.push(raw_rec);
        }
    }

    let beat_raw = pep.record("beat", None).unwrap();
    let beat = state_record::read(&beat_raw, &instance_pub).unwrap();
    let unable_count = state_record::install_entry(&beat).unwrap().map_or(0, |entry| entry.unable);

    let audit_text = std::fs::read_to_string(dir.join("dist/audit.log")).unwrap_or_default();
    let triggers: Vec<Value> = audit_text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["action"] == "ceiling-triggered")
        .collect();
    let witness_hash = triggers
        .last()
        .and_then(|event| event["data"]["witness"]["body_sha256"].as_str())
        .map(str::to_string);
    let witness_in_state_record = witness_hash.as_ref().is_some_and(|hash| {
        all_raw_records.iter().any(|raw| raw.windows(hash.len()).any(|slice| slice == hash.as_bytes()))
    });

    let _ = std::fs::remove_dir_all(&dir);
    json!({
        "last_basis": last_basis,
        "floor_unable_cause": last_unable_cause,
        "floor_unable_reason": last_unable_reason,
        "floor_unable_purpose": last_unable_purpose,
        "unable_events": unable_events,
        "unable_count": unable_count,
        "lapse_event": lapse_event,
        "lapse_cause": lapse_cause,
        "ceiling_triggered": !triggers.is_empty(),
        "witness_body_sha256": witness_hash,
        "witness_in_state_record": witness_in_state_record,
    })
}

#[test]
fn every_floor_voice_case_on_host_replays_as_python_recorded() {
    let host_cases: Vec<_> = floor_voice_cases().iter().filter(|entry| runs_on(entry, "R")).collect();
    assert!(!host_cases.is_empty());
    for entry in host_cases {
        assert_eq!(entry["kind"], "host");
        assert_eq!(replay_floor_voice_entry(entry), entry["expect"], "{}", entry["name"]);
    }
}

fn reconcile_deadline_cases() -> &'static [Value] {
    corpus()["reconcile_deadline"].as_array().expect("the corpus has reconcile_deadline")
}

/// The runtime steps a reconcile deadline case makes fail, kept outside the adapter so a restart keeps them
/// (`reconcile_corpus.FAILURES`).
#[derive(Clone, Default)]
struct CorpusFailures {
    activate: std::rc::Rc<std::cell::Cell<bool>>,
    withdraw: std::rc::Rc<std::cell::Cell<bool>>,
    reset: std::rc::Rc<std::cell::Cell<bool>>,
}

/// The host adapter of `reconcile_corpus.CorpusHostAdapter`: its install, withdrawal and reset fail while the
/// switches say so.
struct CorpusResetAdapter {
    inner: prismpath_hotswap_rs::host_adapter::HostAdapter,
    failing: CorpusFailures,
}

impl prismpath_hotswap_rs::dist::pep::Adapter for CorpusResetAdapter {
    fn kind(&self) -> prismpath_hotswap_rs::dist::TargetKind {
        self.inner.kind()
    }
    fn home(&self) -> Option<String> {
        self.inner.home()
    }
    fn qualification(&self) -> Option<Value> {
        self.inner.qualification()
    }
    fn floor_layout(&self) -> Option<Vec<u8>> {
        self.inner.floor_layout()
    }
    fn check(&self, artifact: ArtifactKind, body: &[u8], staged: &prismpath_hotswap_rs::dist::pep::Release) -> Option<String> {
        self.inner.check(artifact, body, staged)
    }
    fn activate(&self, release: &prismpath_hotswap_rs::dist::pep::Release) -> Result<(), prismpath_hotswap_rs::dist::pep::PepError> {
        if self.failing.activate.get() {
            return Err(prismpath_hotswap_rs::dist::pep::PepError::Refused("injected install failure".to_string()));
        }
        self.inner.activate(release)
    }
    fn deactivate(&self, cause: &str) -> Result<(), prismpath_hotswap_rs::dist::pep::PepError> {
        if self.failing.withdraw.get() {
            return Err(prismpath_hotswap_rs::dist::pep::PepError::Refused("injected withdrawal failure".to_string()));
        }
        self.inner.deactivate(cause)
    }
    fn reset(
        &mut self,
        fallback: Option<&prismpath_hotswap_rs::dist::pep::Release>,
        cause: &str,
        floor: Option<&prismpath_hotswap_rs::dist::install::InstallSet>,
    ) -> Result<(), prismpath_hotswap_rs::dist::pep::PepError> {
        if self.failing.reset.get() {
            return Err(prismpath_hotswap_rs::dist::pep::PepError::Refused("injected reset failure".to_string()));
        }
        self.inner.reset(fallback, cause, floor)
    }
}

type CorpusPep = prismpath_hotswap_rs::dist::pep::Pep<CorpusResetAdapter>;

/// A host PEP over `dir`, opened as a start opens it (`reconcile_corpus.open_host_pep`).
fn open_corpus_host_pep(dir: &std::path::Path, layout: &[u8], failing: &CorpusFailures, now: &std::rc::Rc<std::cell::Cell<i64>>) -> CorpusPep {
    use prismpath_hotswap_rs::host_adapter::HostAdapter;
    use prismpath_hotswap_rs::dist::pep::{Pep, REFUSE};
    use prismpath_hotswap_rs::host::PolicyHost;
    let qualification = json!({
        "caps": {"max_atoms": 2048, "max_edges": 1024, "max_nodes": 512, "max_prog_words": 4096, "max_stack": 64, "max_steps": 64},
        "envelope_id": "dist-demo",
        "fields": {"x": "int"}
    });
    let host = PolicyHost::new(dir.to_str().unwrap(), Vec::new(), qualification, Vec::new()).unwrap();
    let adapter = CorpusResetAdapter { inner: HostAdapter::with_layout(host, layout.to_vec()), failing: failing.clone() };
    let clock_now = std::rc::Rc::clone(now);
    Pep::new(dir.to_str().unwrap(), adapter, test_key("I"), Box::new(move || clock_now.get()), REFUSE, true).unwrap()
}

/// What the trace keeps of one state record (`reconcile_corpus.record_summary`).
fn reconcile_record_summary(parsed: &prismpath_hotswap_rs::dist::state_record::StateRecord) -> Value {
    use prismpath_hotswap_rs::dist::state_record;
    let reconciling = state_record::reconciling_entry(parsed).unwrap();
    let installed = state_record::install_entry(parsed).unwrap();
    json!({
        "event": parsed.event,
        "state": parsed.state,
        "status": parsed.status().unwrap() & 0x0F,
        "fallback": parsed.fallback,
        "cause": parsed.cause,
        "running_seq": reconciling.map(|entry| entry.running_seq),
        "unable": installed.map(|entry| entry.unable),
    })
}

/// Make one step on the PEP (`reconcile_corpus.run_step`). Returns what a step that sends no record of its own
/// reports.
fn run_reconcile_step(pep: &mut CorpusPep, step: &Value, failing: &CorpusFailures) -> Option<Value> {
    match step["op"].as_str().unwrap() {
        "stage" => {
            let sealed = hex::decode(step["sealed"].as_str().unwrap()).unwrap();
            let body = hex::decode(step["body"].as_str().unwrap()).unwrap();
            pep.stage(&sealed, &body).unwrap();
        }
        "commit" => {
            let policy = Hex64::try_from(step["policy_sha256"].as_str().unwrap()).unwrap();
            pep.commit("host/demo", step["seq"].as_i64().unwrap(), &policy, 0).unwrap();
        }
        "fail_withdraw" => failing.withdraw.set(true),
        "runtime" => {
            let named: Vec<&str> = step["fail"].as_array().unwrap().iter().map(|name| name.as_str().unwrap()).collect();
            failing.activate.set(named.contains(&"activate"));
            failing.withdraw.set(named.contains(&"withdraw"));
            failing.reset.set(named.contains(&"reset"));
        }
        "lapse" => {
            pep.lapse(step["cause"].as_str().unwrap()).unwrap();
        }
        "tick" => {
            pep.tick().unwrap();
        }
        "rollback" => {
            pep.rollback().unwrap();
        }
        "statement" => {
            let statement = hex::decode(step["statement"].as_str().unwrap()).unwrap();
            return Some(json!({"taken": pep.take_statement(&statement).unwrap()}));
        }
        "decide" => {
            let decision = pep.decide(|| "release").unwrap();
            return Some(json!({"decided": decision.decision.is_some(), "cause": decision.cause, "basis": decision.basis}));
        }
        "restart" => {}
        other => panic!("unexpected reconcile deadline step {other}"),
    }
    None
}

/// C17: whether the ledger holds `reconcile-timeout` and `contained`, and whether both carry runtime errors
/// (`reconcile_corpus.audit_summary`).
fn reconcile_audit_summary(dir: &std::path::Path) -> (bool, bool, bool) {
    let audit_text = std::fs::read_to_string(dir.join("dist/audit.log")).unwrap_or_default();
    let events: Vec<Value> = audit_text.lines().filter_map(|line| serde_json::from_str::<Value>(line).ok()).collect();
    let last_errors = |action: &str| {
        events
            .iter()
            .rfind(|event| event["action"] == action)
            .map(|event| event["data"]["errors"].as_array().is_some_and(|errors| !errors.is_empty()))
    };
    let (timeout, contained) = (last_errors("reconcile-timeout"), last_errors("contained"));
    (timeout.is_some(), contained.is_some(), timeout == Some(true) && contained == Some(true))
}

fn replay_reconcile_deadline_entry(entry: &Value) -> Value {
    use prismpath_hotswap_rs::dist::state_record;
    use std::cell::Cell;
    use std::rc::Rc;

    let name = entry["name"].as_str().unwrap();
    let dir = std::env::temp_dir().join(format!("pp-rd-corpus-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let layout = hex::decode(entry["layout"].as_str().unwrap()).unwrap();
    let anchor = hex::decode(entry["anchor"].as_str().unwrap()).unwrap();
    let instance_pub = test_key("I").verifying_key().to_bytes();
    let now = Rc::new(Cell::new(entry["now"].as_i64().unwrap()));
    let failing = CorpusFailures::default();
    let mut pep = open_corpus_host_pep(&dir, &layout, &failing, &now);
    let fingerprint = pep.provision(&anchor).unwrap();
    pep.confirm(&fingerprint).unwrap();
    pep.drain();

    let mut before_deadline_state: Option<&'static str> = None;
    let mut lapse_event: Option<&'static str> = None;
    let mut lapse_cause: Option<String> = None;
    let mut after_deadline_status: Option<u8> = None;
    let mut trace = Vec::new();
    for step in entry["steps"].as_array().unwrap() {
        if let Some(at) = step["at"].as_i64() {
            now.set(at);
        }
        if step["op"] == "restart" {
            pep = open_corpus_host_pep(&dir, &layout, &failing, &now);
        }
        let said = run_reconcile_step(&mut pep, step, &failing);
        if step.get("check").and_then(Value::as_str) == Some("before_deadline") {
            before_deadline_state = Some(pep.state());
        }
        let mut records = Vec::new();
        for raw_record in pep.drain() {
            let parsed = state_record::read(&raw_record, &instance_pub).unwrap();
            if matches!(parsed.event, "lapsed" | "fallback") && parsed.state == "contained" {
                lapse_event = Some(parsed.event);
                lapse_cause = parsed.cause.clone();
                after_deadline_status = Some(parsed.status().unwrap() & 0x0F);
            }
            records.push(reconcile_record_summary(&parsed));
        }
        let mut traced = json!({"op": step["op"], "state": pep.state(), "records": records});
        if let Some(said) = said {
            traced["said"] = said;
        }
        trace.push(traced);
    }

    let (deadline_seconds, deadline_defaulted) = pep.reconcile_deadline();
    let (audit_reconcile_timeout, audit_contained, audit_errors_recorded) = reconcile_audit_summary(&dir);
    let after_deadline_state = pep.state();
    let _ = std::fs::remove_dir_all(&dir);
    json!({
        "reconcile_deadline": deadline_seconds,
        "reconcile_defaulted": deadline_defaulted,
        "before_deadline_state": before_deadline_state,
        "after_deadline_state": after_deadline_state,
        "after_deadline_status": after_deadline_status,
        "lapse_event": lapse_event,
        "lapse_cause": lapse_cause,
        "audit_reconcile_timeout": audit_reconcile_timeout,
        "audit_contained": audit_contained,
        "audit_errors_recorded": audit_errors_recorded,
        "trace": trace,
    })
}

#[test]
fn every_reconcile_deadline_case_on_host_replays_as_python_recorded() {
    let host_cases: Vec<_> = reconcile_deadline_cases().iter().filter(|entry| runs_on(entry, "R")).collect();
    assert!(!host_cases.is_empty());
    for entry in host_cases {
        assert_eq!(entry["kind"], "host");
        assert_eq!(replay_reconcile_deadline_entry(entry), entry["expect"], "{}", entry["name"]);
    }
}
