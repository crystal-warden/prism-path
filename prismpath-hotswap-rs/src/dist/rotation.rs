// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Section 11: the body of a `trust.rotation`, read strictly. `read_rotation` is the reader the artifact check and the
//! trust store use, and `trust.rs` applies a rotation to a store (O1 to O5).

use super::{load, require, Canon2Tag, Hex64, MaybeHex64, Refused, RotationFormat, MAX_THRESHOLD};
use serde::{Deserialize, Serialize};

/// Section 11: a rotation, the new public key in `add`, the key id it retires, or none, and from O5 the authority
/// threshold it sets, 1 to 4, which a rotation without one leaves as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    pub add: Hex64,
    pub encoding: Canon2Tag,
    pub format: RotationFormat,
    pub retire: MaybeHex64,
    #[serde(default, deserialize_with = "super::present", skip_serializing_if = "Option::is_none")]
    pub threshold: Option<i64>,
}

pub fn read_rotation(body: &[u8]) -> Result<Rotation, Refused> {
    let rotation: Rotation = load(body, "rotation body")?;
    require(rotation.threshold.is_none_or(|threshold| (1..=MAX_THRESHOLD).contains(&threshold)), "a rotation threshold outside 1 to 4 (O5)")?;
    Ok(rotation)
}
