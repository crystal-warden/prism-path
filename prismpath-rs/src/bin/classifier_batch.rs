// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust classifier as the differential harness's third reader: `classifier_batch --batch` reads one case per line
//! on standard input and answers one line each, in the protocol of the Lean oracle (`formal/diff/classifier_diff.py`).
//! Point `PRISMPATH_CLASSIFIER_ORACLE` at this binary to run the harness's generated cases against Rust.

use std::io::{stdin, stdout, BufWriter};
use std::process::ExitCode;

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() != Some("--batch") {
        eprintln!("usage: classifier_batch --batch   (cases on standard input, answers on standard output)");
        return ExitCode::from(2);
    }
    match prismpath_rs::reading::batch::run_batch(stdin().lock(), BufWriter::new(stdout().lock())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("classifier_batch: {error}");
            ExitCode::FAILURE
        }
    }
}
