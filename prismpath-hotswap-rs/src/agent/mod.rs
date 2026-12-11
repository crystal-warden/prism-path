// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The agent enforcement point's hook, in Rust: a Claude Code PreToolUse, PostToolUse and SessionEnd input read,
//! decided under the agent home's recorded policy, receipted in the session's journal and answered
//! (`prismpath agent hook`, `prismpath/agent/decide.py` and the adapter `claude_code.py`).
//!
//!   hook      the decision use case: load the checked policy, decide one call, write its receipt, answer
//!   home      the agent home: its keys, the recorded policy and its sealed attestation
//!   evaluate  one input read into a reading and decided
//!   session   what the session already did, from its own receipts
//!   search    the walk below a Grep or Glob for a link out of the workspace
//!   answer    the text the hook prints
//!   pyerr     what Python says when the input does not read
//!
//! Python is the reference. The same input, workspace and home give the same standard output, exit code, journal
//! lines and outcome lines (`prismpath/portable/conformance/hook_io.json`). The reading is `prismpath_rs::reading`.

pub mod answer;
pub mod evaluate;
pub mod floor;
pub mod follower;
pub mod home;
pub mod install_read;
pub mod hook;
pub mod legacy;
pub mod manifest;
pub mod manifest_text;
pub mod pyerr;
pub mod search;
pub mod session;
pub mod tables;

pub use evaluate::ZoneSetting;
pub use home::{AgentError, Environment};
pub use hook::{hook, hook_within, Options, SandboxMode, HOOK_DEADLINE};
