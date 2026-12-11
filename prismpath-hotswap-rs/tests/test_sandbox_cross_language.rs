// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The OS sandbox bindings against the Python reference. Two kinds of proof, because no corpus can hold what a kernel
//! does.
//!
//! The corpus half replays `fixtures/sandbox.json`, the pure data Python makes: the seccomp program, the rights each
//! Landlock ABI handles, the rules made for a workspace tree, the bubblewrap command lines, and the command the hook
//! rewrites a Bash call into.
//!
//! The behaviour half runs the same shell commands over the same tree under the Python runner and under this crate's
//! runner (this very program, started with `--sandbox-runner`, which is why the test has its own `main`: a libtest
//! header would land on the runner's standard output), and compares what each one did to the disk, what it printed and
//! how it exited. A leg skips with its reason when Landlock, bubblewrap or Python is absent. `PRISMPATH_REQUIRE_LANDLOCK`,
//! the name the Python Landlock tests and CI already use, turns a missing Landlock or Python into a failure. The
//! bubblewrap legs skip and are never required, since a host can forbid the user namespaces bubblewrap needs.

mod common;
#[path = "sandbox/behaviour.rs"]
mod behaviour;
#[path = "sandbox/corpus.rs"]
mod corpus;
#[path = "sandbox/process_limit.rs"]
mod process_limit;

use std::panic::{catch_unwind, AssertUnwindSafe};

type Case = (&'static str, fn());

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    // a systemd scope starts a copy of this program to confine the command, and the copy must run as the runner
    prismpath_hotswap_rs::sandbox::landlock_run::set_child_prefix(vec!["--sandbox-runner".to_string()]);
    if arguments.get(1).map(String::as_str) == Some("--sandbox-runner") {
        std::process::exit(prismpath_hotswap_rs::sandbox::exec::main(&arguments[2..]));
    }
    let filters: Vec<&String> = arguments.iter().skip(1).filter(|argument| !argument.starts_with("--")).collect();
    let mut cases: Vec<Case> = corpus::cases();
    cases.extend(behaviour::cases());
    cases.extend(process_limit::cases());
    let mut failed = Vec::new();
    let mut ran = 0;
    for (name, body) in cases {
        if !filters.is_empty() && !filters.iter().any(|filter| name.contains(filter.as_str())) {
            continue;
        }
        ran += 1;
        match catch_unwind(AssertUnwindSafe(body)) {
            Ok(()) => println!("test {name} ... ok"),
            Err(_) => {
                println!("test {name} ... FAILED");
                failed.push(name);
            }
        }
    }
    // the summary line in libtest's words, so tools that count a cargo test run (tools/run_corpora.py) read this one
    println!("\ntest result: {}. {} passed; {} failed; 0 ignored; 0 measured; 0 filtered out",
             if failed.is_empty() { "ok" } else { "FAILED" }, ran - failed.len(), failed.len());
    if !failed.is_empty() {
        println!("failures: {failed:?}");
        std::process::exit(1);
    }
}
