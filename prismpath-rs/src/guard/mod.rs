// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The guard onion in Rust: the deterministic safety floor, its optional semantic layer, and the verdicts it writes
//! to the audit trail. It is the second implementation of `prismpath/safety/guard.py`, `guard_semantic.py` and
//! `guard_ledger.py`, held to them by `conformance/safety.json` and `conformance/guard.json`.
//!
//! It is a module of its own behind the `guard` feature, and not part of the portable kernel, because the design
//! (`docs/design/spec-guard-onion.md` section 1.5) says a conformant kernel is not a content guarded one: the guard is
//! an optional layer composed at a worker boundary.

pub mod ledger;
pub mod normalize;
pub mod pattern;
mod pattern_syntax;
pub mod policy;
pub mod semantic;
pub mod unicode;
mod unicode_tables;
