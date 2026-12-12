// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The fresh runtime a reset of a `host` target starts (spec-policy-distribution.md, section 9.5, C15).

use crate::host::PolicyHost;
use crate::host_audit::HostAudit;
use crate::host_io::HostError;

impl PolicyHost {
    /// A new host over the same state directory, key paths, qualification, revoked list, audit file and clock,
    /// holding nothing of this one in memory, with nothing active. A reset replaces the host with this rather than
    /// asking the old one, so a commit hook or a cached record of the old runtime cannot reach the new one. The
    /// old host stays in place when the new one cannot be built or cannot withdraw, so the reset is tried again.
    pub fn fresh_withdrawn(&self, cause: &str) -> Result<PolicyHost, HostError> {
        let fresh = PolicyHost::new_with(
            &self.state_dir,
            self.pubkey_paths.clone(),
            self.envelope.clone(),
            self.revoked.clone(),
            Some(&self.audit.path_text()),
            self.clock.clone(),
        )?;
        fresh.withdraw(cause)?;
        Ok(fresh)
    }
}
