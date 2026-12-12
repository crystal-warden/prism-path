// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The `host` adapter of the distribution point (spec-policy-distribution.md section 3): `PolicyHost` as a
//! distribution target. It sits above both `host` and `dist::pep`, because the host asks the distribution code whether
//! the older forms are closed and the distribution point must not import the host back.

use crate::dist::pep::{refused, Adapter, PepError, Release};
use crate::dist::install::InstallSet;
use crate::dist::{ArtifactKind, Hex64, Meta, TargetKind, SIDECAR_MISMATCH, SIDECAR_MISSING};
use crate::host::PolicyHost;
use crate::host_io::{abspath, HostError};
use serde_json::{json, Map, Value};

/// The `host` adapter: the software tier of `PolicyHost` as a distribution target (section 3). A committed
/// release is installed with `PolicyHost::install_verified`, the commit half `swap` also ends in, and a PEP
/// with no release is `PolicyHost::withdraw`, so the host holds nothing and allows nothing (X3). The adapter's
/// own check is the spiral sidecar: when the `policy.ppt` envelope's `meta.packing` declares one, the release
/// needs a `policy.spiral` whose SHA-256 is the declared `sidecar_sha256` (C2, V11).
///
/// The fallback set is run the same way, in place of a withdrawn release (FB1). `layout` is the layout document the
/// deployment built the host with (AF10), whose labels the action floor is held to; a host with none takes no
/// action floor.
pub struct HostAdapter {
    pub host: PolicyHost,
    pub layout: Option<Vec<u8>>,
}

impl HostAdapter {
    pub fn new(host: PolicyHost) -> HostAdapter {
        HostAdapter { host, layout: None }
    }

    /// A host built with the layout document `layout` (AF10).
    pub fn with_layout(host: PolicyHost, layout: Vec<u8>) -> HostAdapter {
        HostAdapter { host, layout: Some(layout) }
    }
}

fn packing_of(release: &Release) -> Option<Hex64> {
    match release.envelopes.get(&ArtifactKind::PolicyPpt).map(|envelope| envelope.form().artifact_form()) {
        Some(Meta::PolicyPpt(meta)) => meta.packing.as_ref().map(|packing| packing.sidecar_sha256.clone()),
        _ => None,
    }
}

fn host_error(error: HostError) -> PepError {
    PepError::Host(error)
}

impl Adapter for HostAdapter {
    fn kind(&self) -> TargetKind {
        TargetKind::Host
    }

    fn home(&self) -> Option<String> {
        Some(self.host.state_dir.clone())
    }

    fn qualification(&self) -> Option<Value> {
        Some(self.host.envelope.clone())
    }

    fn floor_layout(&self) -> Option<Vec<u8>> {
        self.layout.clone()
    }

    fn check(&self, artifact: ArtifactKind, body: &[u8], staged: &Release) -> Option<String> {
        let declared = packing_of(staged);
        if artifact == ArtifactKind::PolicyPpt && declared.is_some() && !staged.held.contains_key(&ArtifactKind::PolicySpiral) {
            return Some(SIDECAR_MISSING.to_string());
        }
        if artifact == ArtifactKind::PolicySpiral && declared != Some(Hex64::of(body)) {
            return Some(SIDECAR_MISMATCH.to_string());
        }
        None
    }

    fn activate(&self, release: &Release) -> Result<(), PepError> {
        let (Some(image), Some(envelope)) =
            (release.bodies.get(&ArtifactKind::PolicyPpt), release.envelopes.get(&ArtifactKind::PolicyPpt))
        else {
            return Err(refused("a host release holds a policy.ppt"));
        };
        let sha256 = crate::sha256_hex(image);
        let current = self.host.active_info();
        if current["active"] == json!(sha256) && current["version"] == json!(release.seq) {
            return Ok(()); // a restart that finds the host already there
        }
        let Meta::PolicyPpt(meta) = envelope.form().artifact_form() else {
            return Err(refused("a policy.ppt envelope whose meta is not its form"));
        };
        let counts = crate::read_ppt_header(image).map_err(refused)?.to_value();
        let mut distribution = json!({"stream": release.stream, "seq": release.seq, "release": release.release.as_str(),
                                      "envelope_id": envelope.envelope_id().as_str()});
        if let Some(spiral) = release.bodies.get(&ArtifactKind::PolicySpiral) {
            distribution["spiral_sha256"] = json!(crate::sha256_hex(spiral));
        }
        let mut record = Map::new();
        record.insert("sha256".into(), json!(sha256));
        record.insert("version".into(), json!(release.seq));
        record.insert("key_id".into(), Value::Null);
        record.insert("envelope_id".into(), json!(meta.qualification.as_str()));
        record.insert("unsigned".into(), json!(false));
        record.insert("overlay_of".into(), meta.overlay_of.as_ref().map_or(Value::Null, |overlay| json!(overlay.as_str())));
        record.insert("counts".into(), counts);
        record.insert("since".into(), json!(self.host.now_iso()));
        record.insert("ppt_path".into(), json!(abspath(&release.paths[&ArtifactKind::PolicyPpt])));
        record.insert("distribution".into(), distribution.clone());
        self.host.install_verified(image.clone(), record, vec![("distribution", distribution)]).map_err(host_error)?;
        Ok(())
    }

    fn deactivate(&self, cause: &str) -> Result<(), PepError> {
        self.host.withdraw(cause).map_err(host_error)?;
        Ok(())
    }

    fn reset(&mut self, fallback: Option<&Release>, cause: &str, _floor: Option<&InstallSet>) -> Result<(), PepError> {
        self.host = self.host.fresh_withdrawn(cause).map_err(host_error)?; // C15
        if let Some(release) = fallback {
            self.activate(release)?;
        }
        Ok(())
    }
}
