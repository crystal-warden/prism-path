// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Producing a run: decide every case and sign what was decided (`core_evidence.produce`).

use crate::core_image::core_policy;
use crate::core_image::decision::{reading_verdict, Verdict};
use crate::core_image::document::{obj, text};
use crate::core_image::evidence::cases::{flow_problem, read_cases, Case};
use crate::core_image::evidence::root::make_root_statement;
use crate::core_image::evidence::scope::outside_core;
use crate::core_image::evidence::{IMAGE_DOMAIN, IMAGE_FORMAT, RECEIPT_FORMAT, RUN_FORMAT};
use crate::keys::{keygen, FileKey, Replace};
use crate::sha256_hex;
use ed25519_dalek::{Signer, SigningKey};
use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::parse;
use std::path::Path;

/// Every reading's verdict, or None for a case the port has no decision on (an image with no flow).
pub fn case_verdicts(case: &Case) -> Result<Option<Vec<Verdict>>, String> {
    if let Err(error) = canon2::read(&case.image) {
        let refused = Verdict::refuse(core_policy::unreadable_image_cause(error), None, Some(error.rule()));
        return Ok(Some(case.readings.iter().map(|_| refused.clone()).collect()));
    }
    let Some(flow) = &case.flow else { return Ok(None) };
    let graph = parse(flow);
    if graph.refusal().is_some() {
        let cause = graph.field_error_cause.ok_or_else(|| format!("case {}: an uncoded refusal", case.id))?;
        let refused = Verdict::refuse(cause, graph.field_error_field.as_deref(), graph.field_error_reason);
        return Ok(Some(case.readings.iter().map(|_| refused.clone()).collect()));
    }
    Ok(Some(case.readings.iter().map(|bytes| reading_verdict(&graph, bytes)).collect()))
}

/// The two key pairs of a run, generated in `keys` when they are not there.
struct RunKeys {
    authority: SigningKey,
    instance: SigningKey,
}

fn load_keys(keys: &Path) -> Result<RunKeys, String> {
    // as `swap keygen` and `ledger keygen` write them: PKCS8 PEM, the authority key replaced and the instance key never
    if !keys.join("authority.key").exists() {
        keygen(keys, "authority", Replace::Yes).map_err(|error| error.to_string())?;
    }
    if !keys.join("instance.key").exists() {
        keygen(keys, "instance", Replace::Never).map_err(|error| error.to_string())?;
    }
    let load = |name: &str| FileKey::load(keys.join(name)).map(|key| key.signing_key().clone()).map_err(|error| error.to_string());
    let authority = load("authority.key")?;
    let instance = load("instance.key")?;
    if sha256_hex(&authority.verifying_key().to_bytes()) == sha256_hex(&instance.verifying_key().to_bytes()) {
        return Err("the instance key is also the authority key".to_string());
    }
    Ok(RunKeys { authority, instance })
}

/// The image attestations, one canon/2 line per case: the authority key's signature over the image.
fn attest_images(cases: &[Case], authority: &SigningKey) -> Result<Vec<u8>, String> {
    let authority_id = sha256_hex(&authority.verifying_key().to_bytes());
    let mut images = Vec::new();
    for case in cases {
        let mut signed = IMAGE_DOMAIN.to_vec();
        signed.extend(&case.image);
        let attestation = obj(vec![
            ("format", text(IMAGE_FORMAT)),
            ("case", text(&case.id)),
            ("image_sha256", text(&sha256_hex(&case.image))),
            ("key_id", text(&authority_id)),
            ("sig", text(&hex::encode(authority.sign(&signed).to_bytes()))),
        ]);
        images.extend(canon2::write(&attestation).map_err(|error| error.to_string())?);
        images.push(b'\n');
    }
    Ok(images)
}

/// What deciding the cases gave: the receipts' bytes, their leaf hashes and the cases a run leaves out.
struct Decided {
    receipts: Vec<u8>,
    leaves: Vec<String>,
    excluded: Vec<Doc>,
}

fn decide_cases(cases: &[Case]) -> Result<Decided, String> {
    let mut decided = Decided { receipts: Vec::new(), leaves: Vec::new(), excluded: Vec::new() };
    for case in cases {
        if let Some(why) = outside_core(&case.image, case.flow.as_deref()) {
            decided.excluded.push(obj(vec![("case", text(&case.id)), ("why", text(why))]));
            continue;
        }
        let Some(verdicts) = case_verdicts(case)? else {
            return Err(format!("case {}: no decision on a case inside the core", case.id));
        };
        for (index, (raw, verdict)) in case.readings.iter().zip(verdicts).enumerate() {
            let mut members = vec![
                ("format", text(RECEIPT_FORMAT)),
                ("idx", Doc::Int(decided.leaves.len() as i64)),
                ("case", text(&case.id)),
                ("reading", Doc::Int(index as i64)),
                ("image_sha256", text(&sha256_hex(&case.image))),
                ("reading_sha256", text(&sha256_hex(raw))),
                ("decider", text("rust")),
            ];
            members.extend(verdict.receipt_members()?);
            let line = canon2::write(&obj(members)).map_err(|error| error.to_string())?;
            decided.leaves.push(sha256_hex(&line));
            decided.receipts.extend(line);
            decided.receipts.push(b'\n');
        }
    }
    Ok(decided)
}

/// Produce a run of `source`'s cases in `out`, signed with the keys in `keys` (made when none are there), and say
/// what was produced.
pub fn produce(source: &Path, out: &Path, keys: &Path) -> Result<String, String> {
    let run_keys = load_keys(keys)?;
    let authority_raw = run_keys.authority.verifying_key().to_bytes();
    let instance_raw = run_keys.instance.verifying_key().to_bytes();
    std::fs::create_dir_all(out).map_err(|error| error.to_string())?;
    let cases_bytes = std::fs::read(source).map_err(|error| error.to_string())?;
    std::fs::write(out.join("cases.jsonl"), &cases_bytes).map_err(|error| error.to_string())?;
    let cases = read_cases(&cases_bytes)?;
    if let Some(problem) = cases.iter().find_map(flow_problem) {
        return Err(format!("{problem}; write the cases with `core_evidence.write_cases`"));
    }

    let images = attest_images(&cases, &run_keys.authority)?;
    std::fs::write(out.join("images.jsonl"), &images).map_err(|error| error.to_string())?;
    let decided = decide_cases(&cases)?;
    std::fs::write(out.join("receipts.jsonl"), &decided.receipts).map_err(|error| error.to_string())?;

    let excluded_count = decided.excluded.len();
    let manifest = obj(vec![
        ("format", text(RUN_FORMAT)),
        ("decider", text("rust")),
        ("cases", Doc::Int(cases.len() as i64)),
        ("receipts", Doc::Int(decided.leaves.len() as i64)),
        ("excluded", Doc::Arr(decided.excluded)),
        ("cases_sha256", text(&sha256_hex(&cases_bytes))),
        ("images_sha256", text(&sha256_hex(&images))),
        ("authority_key_id", text(&sha256_hex(&authority_raw))),
        ("instance_key_id", text(&sha256_hex(&instance_raw))),
    ]);
    let manifest_bytes = canon2::write(&manifest).map_err(|error| error.to_string())?;
    let mut manifest_line = manifest_bytes.clone();
    manifest_line.push(b'\n');
    std::fs::write(out.join("run.json"), manifest_line).map_err(|error| error.to_string())?;
    std::fs::write(out.join("authority.pub"), authority_raw).map_err(|error| error.to_string())?;
    std::fs::write(out.join("instance.pub"), instance_raw).map_err(|error| error.to_string())?;
    std::fs::write(out.join("receipts.roots.jsonl"), make_root_statement(&decided.leaves, &run_keys.instance, &manifest_bytes)?)
        .map_err(|error| error.to_string())?;
    Ok(format!(
        "core_evidence: produced {}: decider rust, {} cases, {} receipts, {} excluded",
        out.display(),
        cases.len(),
        decided.leaves.len(),
        excluded_count
    ))
}
