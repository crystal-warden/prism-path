// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! `prismpath-sandbox-run`: the per call sandbox runner as one native program, the Rust twin of
//! `prismpath/agent/sandbox_exec.py` run as a program. The hook rewrites an allowed shell command to run under it. It
//! runs one shell command string under a profile and exits with the command's status (124 at the time limit, 126 when
//! the sandbox could not be set up, in which case the command is not run).

#[cfg(target_os = "linux")]
fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(prismpath_hotswap_rs::sandbox::exec::main(&arguments));
}

/// The sandbox is Linux only, so elsewhere nothing is run.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("PrismPath did not run this command: the per call sandbox is not available on this platform");
    std::process::exit(126);
}
