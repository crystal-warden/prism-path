// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Verifying a run (`core_evidence.verify`): the keys, the root statement over the receipts, every image
//! attestation, every receipt, and a sample of the decisions replayed through the oracle.

use crate::deciders::{allowed_deciders, receipts_match};
use crate::core_image::document::{int_of, lines, member, str_of, text, unhex};
use crate::core_image::evidence::cases::{flow_problem, read_cases, Case};
use crate::core_image::evidence::oracle::{normal_decision, replay};
use crate::core_image::evidence::release::check_release_image;
use crate::core_image::evidence::root::verify_root_statement;
use crate::core_image::evidence::scope::outside_core;
use crate::core_image::evidence::{FILES, IMAGE_DOMAIN, IMAGE_FORMAT, RECEIPT_FORMAT, RUN_FORMAT, STREAM_FILES};
use crate::{sha256_hex, verify_ed25519};
use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::causes;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// How to verify a run: how many decisions to replay through the oracle (all when None), the seed of the sample,
/// the keys to pin the run's own to, and the oracle binary.
pub struct Options {
    pub sample: Option<usize>,
    pub seed: u64,
    pub pin_authority: Option<PathBuf>,
    pub pin_instance: Option<PathBuf>,
    pub oracle: PathBuf,
}

/// What a run says about itself before any of its parts is checked: its manifest and keys.
struct Header {
    /// A run of a home that follows a stream, which carries the anchor in place of the authority key.
    stream: bool,
    manifest: Doc,
    manifest_bytes: Vec<u8>,
    deciders: Vec<String>,
    authority_raw: Vec<u8>,
    instance_raw: Vec<u8>,
    pinned: bool,
}

fn read_file(run: &Path, name: &str) -> Result<Vec<u8>, String> {
    std::fs::read(run.join(name)).map_err(|error| format!("{name}: {error}"))
}

/// The manifest and the keys of a run: pinned when the reader names them, else the ones the run carries.
fn read_header(run: &Path, options: &Options) -> Result<Header, String> {
    let stream = run.join("anchor.json").exists() && !run.join("authority.pub").exists();
    for name in if stream { STREAM_FILES } else { FILES } {
        if !run.join(name).exists() {
            return Err(format!("the run has no {name}"));
        }
    }
    let manifest_file = read_file(run, "run.json")?;
    let manifest_bytes = manifest_file.strip_suffix(b"\n").unwrap_or(&manifest_file).to_vec();
    let manifest = canon2::read(&manifest_bytes).map_err(|error| format!("run.json: {error}"))?;
    if member(&manifest, "format") != Some(&text(RUN_FORMAT)) || canon2::write(&manifest).ok().as_deref() != Some(&manifest_bytes[..]) {
        return Err("run.json is not a canonical prismpath.core-run/1 manifest".to_string());
    }
    let deciders = allowed_deciders(member(&manifest, "decider").map(Doc::to_json).as_ref(), member(&manifest, "deciders").map(Doc::to_json).as_ref())?;

    let (authority_raw, instance_raw) = (read_file(run, if stream { "anchor.json" } else { "authority.pub" })?, read_file(run, "instance.pub")?);
    for (pin, raw, role) in [(&options.pin_authority, &authority_raw, "authority"), (&options.pin_instance, &instance_raw, "instance")] {
        if let Some(pin) = pin {
            if &std::fs::read(pin).map_err(|error| error.to_string())? != raw {
                return Err(format!("the run's {role} key is not the pinned {role} key"));
            }
        }
    }
    let (authority_id, instance_id) = (sha256_hex(&authority_raw), sha256_hex(&instance_raw));
    if str_of(&manifest, "authority_key_id")? != authority_id || str_of(&manifest, "instance_key_id")? != instance_id {
        return Err("run.json names other keys than the run carries".to_string());
    }
    if authority_id == instance_id {
        return Err("the instance key is also the authority key".to_string());
    }
    let pinned = options.pin_authority.is_some() && options.pin_instance.is_some();
    Ok(Header { stream, manifest, manifest_bytes, deciders, authority_raw, instance_raw, pinned })
}

/// The image attestation of every case: the authority key's signature over the image, or for a run of a home that
/// follows a stream the sealed release the anchor's keys signed.
fn check_attestations(header: &Header, cases: &[Case], image_lines: &[&[u8]]) -> Result<(), String> {
    let authority_id = sha256_hex(&header.authority_raw);
    for (case, line) in cases.iter().zip(image_lines) {
        let attestation = canon2::read(line).map_err(|error| format!("images.jsonl: {error}"))?;
        if header.stream {
            if canon2::write(&attestation).ok().as_deref() != Some(*line) {
                return Err(format!("case {}: the image attestation does not match the image", case.id));
            }
            check_release_image(&case.id, &case.image, &attestation, &header.authority_raw)?;
            continue;
        }
        let mut signed = IMAGE_DOMAIN.to_vec();
        signed.extend(&case.image);
        let sound = canon2::write(&attestation).ok().as_deref() == Some(*line)
            && str_of(&attestation, "format")? == IMAGE_FORMAT
            && str_of(&attestation, "case")? == case.id
            && str_of(&attestation, "key_id")? == authority_id
            && str_of(&attestation, "image_sha256")? == sha256_hex(&case.image);
        if !sound {
            return Err(format!("case {}: the image attestation does not match the image", case.id));
        }
        if !verify_ed25519(&header.authority_raw, &signed, &unhex(str_of(&attestation, "sig")?)?) {
            return Err(format!("case {}: the image signature does not verify", case.id));
        }
    }
    Ok(())
}

/// The cases the manifest leaves out of the run, each with its reason, held against what each image says.
fn check_exclusions(manifest: &Doc, cases: &[Case]) -> Result<HashMap<String, String>, String> {
    let mut excluded: HashMap<String, String> = HashMap::new();
    let Some(Doc::Arr(rows)) = member(manifest, "excluded") else { return Err("run.json lists no excluded cases".to_string()) };
    for row in rows {
        match row {
            Doc::Obj(members) if members.len() == 2 => {
                excluded.insert(str_of(row, "case")?.to_string(), str_of(row, "why")?.to_string());
            }
            _ => return Err("run.json lists an excluded case without its reason".to_string()),
        }
    }
    for case in cases {
        let why = outside_core(&case.image, case.flow.as_deref());
        if excluded.get(&case.id).map(String::as_str) != why {
            return Err(format!("case {}: excluded as {:?}, but the image says {why:?}", case.id, excluded.get(&case.id)));
        }
    }
    Ok(excluded)
}

/// A receipt's members beside its case and reading: a route names its target and nothing else, a refusal a
/// registered nonzero cause and code (`idx` is the receipt's place, for the messages).
fn check_receipt_members(receipt: &Doc, idx: usize) -> Result<(), String> {
    let Doc::Obj(members) = receipt else { unreachable!("a receipt read as an object") };
    let keys: BTreeSet<&str> = members.iter().map(|(key, _)| key.as_str()).collect();
    let base = ["format", "idx", "case", "reading", "image_sha256", "reading_sha256", "decider", "decision"];
    match str_of(receipt, "decision")? {
        "route" => {
            if keys != base.iter().copied().chain(["target"]).collect() {
                return Err(format!("receipt {idx}: a route names a target and nothing else"));
            }
        }
        "refuse" => {
            let cause = str_of(receipt, "cause")?;
            let code = int_of(receipt, "cause_code")?;
            let allowed: BTreeSet<&str> = base.iter().copied().chain(["cause", "cause_code", "field", "reason"]).collect();
            if causes::code(cause).map(i64::from) != Some(code) || code == 0 || !keys.is_subset(&allowed) {
                return Err(format!("receipt {idx}: a refusal carries a registered nonzero cause code"));
            }
        }
        _ => return Err(format!("receipt {idx}: the decision is a route or a refusal")),
    }
    Ok(())
}

/// A receipt as the run holds it, with the case and reading it decides.
struct Receipt<'run> {
    case: &'run Case,
    reading: usize,
    json: serde_json::Value,
}

/// Every receipt, in order: every reading of every case the run did not exclude, once.
fn check_receipts<'run>(
    cases: &'run [Case],
    excluded: &HashMap<String, String>,
    receipt_lines: &[&[u8]],
    deciders: &[String],
) -> Result<Vec<Receipt<'run>>, String> {
    let expected: Vec<(&Case, usize)> = cases
        .iter()
        .filter(|case| !excluded.contains_key(&case.id))
        .flat_map(|case| (0..case.readings.len()).map(move |index| (case, index)))
        .collect();
    if expected.len() != receipt_lines.len() {
        return Err(format!("{} receipts for {} decisions", receipt_lines.len(), expected.len()));
    }
    let mut receipts = Vec::new();
    let mut seen = BTreeSet::new();
    for (idx, ((case, index), line)) in expected.iter().zip(receipt_lines).enumerate() {
        let receipt = canon2::read(line).map_err(|error| format!("receipt {idx}: {error}"))?;
        if canon2::write(&receipt).ok().as_deref() != Some(*line) {
            return Err(format!("receipt {idx} is not in its canonical canon/2 spelling"));
        }
        let binds = str_of(&receipt, "format")? == RECEIPT_FORMAT
            && int_of(&receipt, "idx")? == idx as i64
            && str_of(&receipt, "case")? == case.id
            && int_of(&receipt, "reading")? == *index as i64
            && str_of(&receipt, "image_sha256")? == sha256_hex(&case.image)
            && str_of(&receipt, "reading_sha256")? == sha256_hex(&case.readings[*index]);
        if !binds {
            return Err(format!("receipt {idx} does not bind case {} reading {index}", case.id));
        }
        check_receipt_members(&receipt, idx)?;
        seen.insert(str_of(&receipt, "decider")?.to_string());
        receipts.push(Receipt { case, reading: *index, json: receipt.to_json() });
    }
    if !receipts_match(deciders, &seen) {
        return Err("run.json names a decider no receipt names".to_string());
    }
    Ok(receipts)
}

/// The receipts to replay: all of them, or a seeded partial Fisher Yates shuffle (xorshift64*), so a run replays
/// the same sample.
fn choose_sample(sample: Option<usize>, seed: u64, total: usize) -> Vec<usize> {
    match sample {
        Some(count) if count < total => {
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut order: Vec<usize> = (0..total).collect();
            for slot in 0..count {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let pick = slot + (state.wrapping_mul(0x2545_F491_4F6C_DD1D) % (total - slot) as u64) as usize;
                order.swap(slot, pick);
            }
            order.truncate(count);
            order
        }
        _ => (0..total).collect(),
    }
}

/// The oracle's input for the chosen receipts: for each, `case r<number> 1`, the image, then the reading.
fn oracle_frames(receipts: &[Receipt], chosen: &[usize]) -> Vec<u8> {
    let mut frames = Vec::new();
    for (number, which) in chosen.iter().enumerate() {
        let receipt = &receipts[*which];
        let reading = &receipt.case.readings[receipt.reading];
        frames.extend(format!("case r{number} 1\n{}\n", receipt.case.image.len()).into_bytes());
        frames.extend(&receipt.case.image);
        frames.extend(format!("\n{}\n", reading.len()).into_bytes());
        frames.extend(reading);
        frames.push(b'\n');
    }
    frames
}

/// Replay the chosen receipts through the oracle and hold each decision to its answer. Every receipted case is
/// inside the core, so every decision must be the oracle's. Returns how many agree.
fn replay_sample(receipts: &[Receipt], chosen: &[usize], oracle: &Path) -> Result<usize, String> {
    let rows = replay(oracle, oracle_frames(receipts, chosen))?;
    let mut agree = 0usize;
    for (number, which) in chosen.iter().enumerate() {
        let receipt = &receipts[*which];
        let row = rows.get(&format!("r{number}")).ok_or("the oracle skipped a case")?;
        let answer = &row["readings"][0];
        if normal_decision(answer) != normal_decision(&receipt.json) {
            return Err(format!("a replayed decision differs from the oracle: case {} receipt {} oracle {answer}", receipt.case.id, receipt.json));
        }
        agree += 1;
    }
    Ok(agree)
}

/// Verify the run in `run`, and say what was verified.
pub fn verify(run: &Path, options: &Options) -> Result<String, String> {
    let header = read_header(run, options)?;

    // the root statement over the receipts, and the manifest it binds
    let receipts_bytes = read_file(run, "receipts.jsonl")?;
    let receipt_lines = lines(&receipts_bytes);
    let leaves: Vec<String> = receipt_lines.iter().map(|line| sha256_hex(line)).collect();
    verify_root_statement(&read_file(run, "receipts.roots.jsonl")?, &leaves, &header.manifest_bytes, &header.instance_raw)?;
    if int_of(&header.manifest, "receipts")? != leaves.len() as i64 {
        return Err("run.json counts other receipts than the run holds".to_string());
    }

    // the cases and the image attestations
    let (cases_bytes, images_bytes) = (read_file(run, "cases.jsonl")?, read_file(run, "images.jsonl")?);
    if sha256_hex(&cases_bytes) != str_of(&header.manifest, "cases_sha256")? || sha256_hex(&images_bytes) != str_of(&header.manifest, "images_sha256")? {
        return Err("cases.jsonl or images.jsonl is not the file run.json names".to_string());
    }
    let cases = read_cases(&cases_bytes)?;
    let image_lines = lines(&images_bytes);
    if cases.len() as i64 != int_of(&header.manifest, "cases")? || image_lines.len() != cases.len() {
        return Err("run.json, cases.jsonl and images.jsonl count other cases".to_string());
    }
    if let Some(problem) = cases.iter().find_map(flow_problem) {
        return Err(problem);
    }
    check_attestations(&header, &cases, &image_lines)?;

    let excluded = check_exclusions(&header.manifest, &cases)?;
    let receipts = check_receipts(&cases, &excluded, &receipt_lines, &header.deciders)?;
    let chosen = choose_sample(options.sample, options.seed, receipts.len());
    let agree = replay_sample(&receipts, &chosen, &options.oracle)?;
    Ok(format!(
        "core_evidence: verified {}: decider {}, {} receipts, {} image attestations, root statement {}, {} replayed: {agree} agree, 0 disagree",
        run.display(),
        header.deciders.join("+"),
        receipts.len(),
        cases.len(),
        if header.pinned { "signed" } else { "signed-unpinned" },
        chosen.len()
    ))
}
