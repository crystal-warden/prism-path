// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A signed core policy image, decided and held as evidence: the Rust twin of `prismpath.kernel` (`core_policy`,
//! `core_render`, `core_reference`, `domain`, `decision`) and of `prismpath.ledgers.core_evidence`.
//!
//!   core_policy   the oracle's check of an image (`loadPolicy` of the Lean semantics)
//!   core_render   an image's canonical rendering as the flow text the kernels parse
//!   decision      the verdict on one reading and the decision a target kind makes of it
//!   domain        the finite reading domain of a policy, and the walk over it
//!   policy        `Policy::new(image, domain)`, the one decision API a target kind of any name calls
//!   evidence      a run of decisions as signed evidence: produce it, verify it
//!
//! Python is the reference. The `core_evidence` command line (`produce`, `policy`, `render` and `verify`) is a thin
//! caller of this module, and the cross language tests hold both to Python's bytes.

pub mod core_policy;
pub mod core_render;
pub mod decision;
mod document;
pub mod domain;
pub mod evidence;
pub mod policy;
pub mod run_port;
pub mod scope;

pub use decision::{decision_of, reading_verdict, target_decision, Decision, DecisionKind, Refusal, Verdict};
pub use domain::{domain_classes, outside_domain, reading_outside_domain, DomainError, DomainWalk, FieldValue, ReadingDomain};
pub use policy::{policy_cause, Policy, PolicyError};
