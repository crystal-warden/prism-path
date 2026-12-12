// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A differential run as evidence, the Rust twin of `formal/diff/core_evidence.py`
//! (docs/design/spec-verified-core.md, section 11). The run format is that module's, byte for byte:
//! `run.json` (the manifest), `cases.jsonl` (the inputs), `images.jsonl` (an image attestation per case,
//! Ed25519 with the authority key over `prismpath.core-image/1\0` and the image's canon/2 bytes),
//! `receipts.jsonl` (a canon/2 receipt per decision; a receipt is not signed by itself) and
//! `receipts.roots.jsonl` (one canon/2 root statement, `prismpath.core-run-root/2`, signed with the
//! instance key over its own domain prefix, over the receipts' RFC 6962 Merkle root, binding the manifest, its time
//! an integer count of microseconds), with the two public keys beside them.
//!
//! `produce` decides every case with the Rust port, composed as the differential harness's Rust leg composes it
//! (`prismpath-rs/examples/core_diff.rs`), and signs with test keys it generates in `keys` when none are there
//! (`keygen`, the pack signing code); a case outside the core is excluded with its reason (`outside_core`).
//! `verify` re-checks the root statement, every receipt, every image attestation and that every stored flow is its
//! image's canonical rendering (`core_render`), and replays a sample of the decisions through the Lean oracle; it
//! verifies a run the Python module produced, and the Python module verifies one produced here.

mod cases;
mod oracle;
mod produce;
mod release;
mod root;
mod scope;
mod verify;

pub use cases::{read_cases, Case};
pub use produce::{case_verdicts, produce};
pub use scope::{outside_core, policy_lines, render_lines};
pub use verify::{verify, Options};

const RUN_FORMAT: &str = "prismpath.core-run/1";
const IMAGE_FORMAT: &str = "prismpath.core-image/1";
const RECEIPT_FORMAT: &str = "prismpath.core-receipt/1";
const IMAGE_DOMAIN: &[u8] = b"prismpath.core-image/1\x00";
const LOG_CORE_RUN: &str = "core-run";
const FILES: [&str; 7] = ["run.json", "cases.jsonl", "images.jsonl", "receipts.jsonl", "receipts.roots.jsonl", "authority.pub", "instance.pub"];
/// SI10: a run of a home that follows a stream carries the home's trust anchor in place of authority.pub, and each image
/// attestation is the sealed `policy.core` envelope the anchor's authority keys signed.
const STREAM_FILES: [&str; 7] = ["run.json", "cases.jsonl", "images.jsonl", "receipts.jsonl", "receipts.roots.jsonl", "anchor.json", "instance.pub"];
