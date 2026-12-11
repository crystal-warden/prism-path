// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The marks of a PEP's anchor part (`prismpath/distribution/install.py`, `read_marks` and `older_forms_refused`): an
//! install statement was held (IS9), a ceiling was (IS10) and the streams a release was committed on (L2). They are
//! kept in `marks.json` and in the witness, and a mark is set once and never cleared, so no provisioning reopens
//! the older signed forms.

use crate::dist::{Canon2Tag, MarksFormat};
use prismpath_rs::canon2::Doc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The marks of the anchor part (IS9, IS10, L2), each set once and never cleared: an install statement was held, a
/// ceiling was, and the streams a release was committed on (`install.py`, `read_marks`). A stream is a stream
/// the older signed forms stay refused on, whatever provisioning follows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Marks {
    pub ceiling: bool,
    pub encoding: Canon2Tag,
    pub format: MarksFormat,
    pub install: bool,
    pub streams: BTreeSet<String>,
}

/// Every mark set, which is what marks that do not read are taken as, so a lost file never reopens anything (IS9,
/// IS10, L2).
fn marks_all_set() -> (bool, bool, BTreeSet<String>, bool) {
    (true, true, BTreeSet::new(), false)
}

/// The marks the witness under `dist` names, read without its signature (`_witness_marks`). A witness only adds marks,
/// so an unchecked one can make a reader refuse more and never less (SI3).
fn witness_marks_unchecked(dist: &str) -> Option<(bool, bool, BTreeSet<String>)> {
    let raw = std::fs::read(format!("{dist}/witness.json")).ok()?;
    let Doc::Obj(members) = prismpath_rs::canon2::read(&raw).ok()? else { return None };
    let Some((_, Doc::Obj(marks))) = members.iter().find(|(name, _)| name == "marks") else { return None };
    let flag = |name: &str| marks.iter().any(|(member, value)| member == name && *value == Doc::Bool(true));
    let streams = match marks.iter().find(|(name, _)| name == "streams") {
        Some((_, Doc::Arr(items))) => items.iter().filter_map(|item| if let Doc::Str(text) = item { Some(text.clone()) } else { None }).collect(),
        _ => return None,
    };
    Some((flag("ceiling"), flag("install"), streams))
}

/// The marks of the anchor part under `dist` (`read_marks`): (ceiling, install, the streams committed on, readable). A
/// file that does not read is taken as every mark set. The witness's marks count beside the file's, and a provisioned
/// PEP with neither has lost them (SI3).
pub fn read_marks(dist: &str) -> (bool, bool, BTreeSet<String>, bool) {
    let path = format!("{dist}/marks.json");
    let (mut ceiling, mut install, mut streams, readable) = match std::fs::read(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (false, false, BTreeSet::new(), true),
        Err(_) => marks_all_set(),
        Ok(raw) => match load_lenient_marks(&raw) {
            Some(read) => read,
            None => marks_all_set(),
        },
    };
    match witness_marks_unchecked(dist) {
        Some((witness_ceiling, witness_install, witnessed)) => {
            ceiling |= witness_ceiling;
            install |= witness_install;
            streams.extend(witnessed);
        }
        None if readable && !std::path::Path::new(&path).exists() && std::path::Path::new(&format!("{dist}/anchor.json")).exists() => {
            return (true, true, streams, false);
        }
        None => {}
    }
    (ceiling, install, streams, readable)
}

/// `_read_marks_file` for a file that exists: the marks document when it is one of this format, whatever other members
/// it holds, with `ceiling` and `install` set only by a true value.
fn load_lenient_marks(raw: &[u8]) -> Option<(bool, bool, BTreeSet<String>, bool)> {
    let Doc::Obj(members) = prismpath_rs::canon2::read(raw).ok()? else { return None };
    let member = |name: &str| members.iter().find(|(key, _)| key == name).map(|(_, value)| value);
    if member("format") != Some(&Doc::Str(MarksFormat::TEXT.to_string())) {
        return None;
    }
    let streams = match member("streams") {
        None => BTreeSet::new(),
        Some(Doc::Arr(items)) => items.iter().map(|item| if let Doc::Str(text) = item { Some(text.clone()) } else { None }).collect::<Option<BTreeSet<_>>>()?,
        Some(_) => return None,
    };
    Some((member("ceiling") == Some(&Doc::Bool(true)), member("install") == Some(&Doc::Bool(true)), streams, true))
}

/// L2, IS9, SI3: whether the older signed forms are closed in the state directory whose `dist/` is `dist` for a PEP
/// that follows `stream`: an install statement was held there or a release committed on that stream, or the marks do
/// not read, which is answered the same way (`older_forms_refused`). A directory with no readable marks fails closed
/// once provisioned.
pub fn older_forms_closed(dist: &str, stream: Option<&str>) -> bool {
    let (_ceiling, install, streams, readable) = read_marks(dist);
    !readable || install || stream.is_some_and(|stream| streams.contains(stream))
}

/// `older_forms_closed` for the stream the anchor under `dist` names, and closed when that anchor cannot be read, as
/// `PolicyHost` asks it.
pub fn older_forms_closed_at(dist: &str) -> bool {
    let stream = match std::fs::read(format!("{dist}/anchor.json")) {
        Ok(raw) => match crate::dist::trust::read_anchor(&raw) {
            Ok(anchor) => Some(anchor.stream),
            Err(_) => return true,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return true,
    };
    older_forms_closed(dist, stream.as_ref().map(|stream| stream.as_str()))
}
