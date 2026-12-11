// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Small readers and builders of canon/2 documents that the image modules share.

use prismpath_rs::canon2::Doc;

pub(crate) fn obj(members: Vec<(&str, Doc)>) -> Doc {
    Doc::Obj(members.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

pub(crate) fn text(value: &str) -> Doc {
    Doc::Str(value.to_string())
}

pub(crate) fn member<'a>(doc: &'a Doc, key: &str) -> Option<&'a Doc> {
    match doc {
        Doc::Obj(members) => members.iter().find(|(name, _)| name == key).map(|(_, value)| value),
        _ => None,
    }
}

pub(crate) fn str_of<'a>(doc: &'a Doc, key: &str) -> Result<&'a str, String> {
    match member(doc, key) {
        Some(Doc::Str(value)) => Ok(value),
        _ => Err(format!("no string member {key:?}")),
    }
}

pub(crate) fn int_of(doc: &Doc, key: &str) -> Result<i64, String> {
    match member(doc, key) {
        Some(Doc::Int(value)) => Ok(*value),
        _ => Err(format!("no integer member {key:?}")),
    }
}

/// The lines of a file, a final line feed ending the last line rather than starting an empty one.
pub(crate) fn lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out: Vec<&[u8]> = bytes.split(|byte| *byte == b'\n').collect();
    if out.last().is_some_and(|line| line.is_empty()) {
        out.pop();
    }
    out
}

pub(crate) fn unhex(value: &str) -> Result<Vec<u8>, String> {
    hex::decode(value).map_err(|error| error.to_string())
}
