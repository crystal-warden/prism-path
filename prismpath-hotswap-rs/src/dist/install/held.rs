// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! An install set as the install record names it (`prismpath/distribution/install_record.py`, `HeldSet.document` and
//! `from_document`), which is the Python PEP's form: the members of a staged set but the change statement, and the set
//! id.

use crate::dist::install::{set_id, AsName, SetDoc};
use crate::dist::pep::HeldDoc;
use crate::dist::{Hex64, MaybeHex64, MAX_SEQ};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One install set as the install record names it (`HeldSet.document`): what a staged set names, less the change
/// statement, and the set id. The record keeps the set id so a reader that holds none of the statements still names
/// the set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeldSetDoc {
    pub(super) policy_sha256: Hex64,
    pub(super) release: Hex64,
    pub(super) replaces: MaybeHex64,
    pub(super) seq: i64,
    pub(super) set_id: Hex64,
    pub(super) statements: BTreeMap<AsName, HeldDoc>,
    pub(super) widens: bool,
}

impl HeldSetDoc {
    pub(super) fn of(doc: &SetDoc) -> HeldSetDoc {
        let ids: Vec<&Hex64> = doc.statements.values().map(|held| &held.envelope_id).collect();
        HeldSetDoc {
            policy_sha256: doc.policy_sha256.clone(),
            release: doc.release.clone(),
            replaces: doc.replaces.clone(),
            seq: doc.seq,
            set_id: set_id(ids),
            statements: doc.statements.clone(),
            widens: doc.widens,
        }
    }

    /// The set as the record names it, or None when it holds no statement, a sequence out of bounds, or a set id that is
    /// not the one its statements make (`HeldSet.from_document`).
    pub(super) fn read(self) -> Option<SetDoc> {
        let ids: Vec<&Hex64> = self.statements.values().map(|held| &held.envelope_id).collect();
        if self.statements.is_empty() || !(1..=MAX_SEQ).contains(&self.seq) || set_id(ids) != self.set_id {
            return None;
        }
        Some(SetDoc { policy_sha256: self.policy_sha256, release: self.release, replaces: self.replaces, seq: self.seq, statements: self.statements, widens: self.widens, change: None })
    }
}
