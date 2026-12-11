// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The command line of `prismpath_hotswap_rs::core_image::evidence`, the Rust twin of `formal/diff/core_evidence.py`
//! (docs/design/spec-verified-core.md, section 11). The library holds the code and this file only reads arguments.
//!
//!     core_evidence produce --from CASES.jsonl --out RUN --keys KEYS   # the Rust port decides
//!     core_evidence policy --from CASES.jsonl   # the ported oracle check of every image, one line each
//!     core_evidence render --from CASES.jsonl   # every image's canonical rendering, one line each
//!     core_evidence verify RUN [--sample N|all] [--seed S] [--pin-authority PUB --pin-instance PUB] [--oracle BIN]

use prismpath_hotswap_rs::core_image::evidence::{policy_lines, produce, render_lines, verify, Options};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|arg| arg == name).and_then(|at| args.get(at + 1)).cloned();
    let outcome = match args.first().map(String::as_str) {
        Some("produce") => match (flag("--from"), flag("--out"), flag("--keys")) {
            (Some(source), Some(out), Some(keys)) => produce(Path::new(&source), Path::new(&out), Path::new(&keys)),
            _ => Err("produce --from CASES --out RUN --keys KEYS".to_string()),
        },
        Some("policy") => match flag("--from") {
            Some(source) => policy_lines(Path::new(&source)),
            None => Err("policy --from CASES".to_string()),
        },
        Some("render") => match flag("--from") {
            Some(source) => render_lines(Path::new(&source)),
            None => Err("render --from CASES".to_string()),
        },
        Some("verify") if args.len() > 1 => {
            let sample = match flag("--sample").as_deref() {
                Some("all") => None,
                Some(count) => Some(count.parse().unwrap_or(200)),
                None => Some(200),
            };
            let oracle = flag("--oracle").map(PathBuf::from).or_else(|| std::env::var_os("PRISMPATH_CORE_ORACLE").map(PathBuf::from)).unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../formal/.lake/build/bin/core-oracle"));
            let options = Options {
                sample,
                seed: flag("--seed").and_then(|seed| seed.parse().ok()).unwrap_or(0),
                pin_authority: flag("--pin-authority").map(PathBuf::from),
                pin_instance: flag("--pin-instance").map(PathBuf::from),
                oracle,
            };
            verify(Path::new(&args[1]), &options).map_err(|why| format!("core_evidence: REFUSED {}: {why}", args[1]))
        }
        _ => Err("usage: core_evidence produce --from CASES --out RUN --keys KEYS | policy --from CASES | render --from CASES | verify RUN [--sample N|all] [--seed S] [--pin-authority PUB --pin-instance PUB] [--oracle BIN]".to_string()),
    };
    match outcome {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            println!("{why}");
            ExitCode::FAILURE
        }
    }
}
