// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust disk reader as the parity tests' second reader: `disk_batch --batch` reads one request per line on standard
//! input and answers one line each (`prismpath::reading::disk_batch`). The tests build the same directory tree for Python
//! and for this binary, ask both the same questions of it, and compare the answers.

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    use std::io::{stdin, stdout, BufWriter};
    use std::process::ExitCode;
    if std::env::args().nth(1).as_deref() != Some("--batch") {
        eprintln!("usage: disk_batch --batch   (requests on standard input, answers on standard output)");
        return ExitCode::from(2);
    }
    match prismpath_rs::reading::disk_batch::run_batch(stdin().lock(), BufWriter::new(stdout().lock())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("disk_batch: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("disk_batch reads a Unix disk");
}
