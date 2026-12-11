// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! `prismpath-agent-hook`: the Claude Code hook as one native program, the Rust twin of `prismpath agent hook`.
//!
//! It reads one hook input from standard input, answers on standard output with one JSON object and a line feed, and
//! exits 0, since a nonzero exit would let Claude Code run the call. Everything that can go wrong is a deny
//! (`prismpath_hotswap_rs::agent::hook`).

use std::io::{Read, Write};

use prismpath_hotswap_rs::agent::{hook_within, Environment, Options, HOOK_DEADLINE};

fn main() {
    let mut raw = Vec::new();
    let options = Options::new(Environment::from_process());
    let text = match std::io::stdin().read_to_end(&mut raw) {
        Ok(_) => hook_within(&raw, &options, HOOK_DEADLINE),
        Err(failure) => prismpath_hotswap_rs::agent::hook::unreadable_input(&options, &failure.to_string()),
    };
    // nothing is left to tell when standard output is gone: Claude Code treats no answer as no decision
    let _ = writeln!(std::io::stdout(), "{text}").and_then(|()| std::io::stdout().flush());
}
