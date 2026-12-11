// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The reader of an install part outside the PEP that wrote it (`prismpath/distribution/install.py`,
//! `load_installed`): a hook, a status tool or a test reads what a PEP holds as the PEP reads it at a start, and writes
//! nothing.

use crate::dist::install::Installed;
use crate::dist::Hex64;

/// SI3: the instance public key a home keeps beside its `dist/` (`instance.pub`, 32 raw bytes), so a reader in another
/// process takes only this node's witness. None where there is none.
fn home_node(dist: &str) -> Option<[u8; 32]> {
    let parent = std::path::Path::new(dist).parent()?;
    let raw = std::fs::read(parent.join("instance.pub")).ok()?;
    <[u8; 32]>::try_from(raw.as_slice()).ok()
}

/// The install part over `dist` read as a start reads it (IS10) and held to the domain a PEP is built with (P4, CL4,
/// `Installed.hold_domain`). Every reader of the install record outside the PEP machine goes through this, so none
/// asks a set the PEP no longer holds. It writes nothing. `node` is the instance public key that signs the witness,
/// the home's own (`instance.pub`) when none is given.
pub fn load_installed(dist: &str, domain: &Hex64, node: Option<[u8; 32]>) -> Installed {
    let mut installed = Installed::new(dist, None, None, node.or_else(|| home_node(dist)));
    installed.load();
    installed.hold_domain(domain);
    installed
}
