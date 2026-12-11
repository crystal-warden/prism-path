// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The attestation of a run of a home that follows a stream: a sealed `policy.core` envelope the anchor's
//! authority keys signed, or the action floor's install statement (SI10, RC4).

use crate::core_image::document::{str_of, unhex};
use crate::sha256_hex;
use prismpath_rs::canon2::Doc;

/// SI10: the attestation of an image a home that follows a stream decided under.
pub(super) const RELEASE_IMAGE_FORMAT: &str = "prismpath.core-image-release/1";
/// SI10, RC4: a floor answered run's attestation, the action floor's install statement.
pub(super) const INSTALL_IMAGE_FORMAT: &str = "prismpath.core-image-install/1";

/// SI10: the attestation is a sealed `policy.core` envelope over `image`, signed at the anchor's threshold by its
/// authority keys.
pub(super) fn check_release_image(case_id: &str, image: &[u8], attestation: &Doc, anchor_raw: &[u8]) -> Result<(), String> {
    use crate::dist::{envelope, install, trust, ArtifactKind, AUTHORITY};
    let format = str_of(attestation, "format")?;
    if (format != RELEASE_IMAGE_FORMAT && format != INSTALL_IMAGE_FORMAT) || str_of(attestation, "case")? != case_id
        || str_of(attestation, "image_sha256")? != sha256_hex(image)
    {
        return Err(format!("case {case_id}: the image attestation does not match the image"));
    }
    let sealed = unhex(str_of(attestation, "sealed")?)?;
    let (envelope_bytes, entries) = envelope::unseal(&sealed).map_err(|refused| format!("case {case_id}: {refused}"))?;
    let read = envelope::read(envelope_bytes).map_err(|refused| format!("case {case_id}: {refused}"))?;
    if read.body_sha256.to_string() != sha256_hex(image) {
        return Err(format!("case {case_id}: the sealed envelope is not the release of this image"));
    }
    let anchor = trust::read_anchor(anchor_raw).map_err(|refused| format!("anchor.json: {refused}"))?;
    if format == INSTALL_IMAGE_FORMAT {
        // the action floor's install statement, signed at the install threshold by the install keys the anchor pins
        let floor_core = read.artifact == ArtifactKind::InstallFloor
            && install::install_meta(&read).is_some_and(|meta| meta.as_name == install::AsName::Artifact(ArtifactKind::PolicyCore));
        if !floor_core {
            return Err(format!("case {case_id}: the sealed envelope is not the action floor of this image"));
        }
        let signed = anchor.install.as_ref().is_some_and(|part| part.counting(&entries, &envelope::signed_message(envelope_bytes)).cause.is_none());
        if !signed {
            return Err(format!("case {case_id}: the image is not signed by the anchor's install keys"));
        }
        return Ok(());
    }
    if read.artifact != ArtifactKind::PolicyCore {
        return Err(format!("case {case_id}: the sealed envelope is not the release of this image"));
    }
    let store = anchor.store();
    if store.counting(&entries, &envelope::signed_message(envelope_bytes), AUTHORITY).cause.is_some() {
        return Err(format!("case {case_id}: the image is not signed by the anchor's authority keys"));
    }
    Ok(())
}
