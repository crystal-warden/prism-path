// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Who decided the receipts of a run, as a run's manifest says it (`core_evidence.decider_members` and
//! `manifest_deciders`). A receipt names its own decider. A manifest names `decider` when one name decided every
//! receipt, or `deciders` (sorted, two or more, each known) when the Rust and the Python hook both wrote to the run.

use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Who may decide a receipt of a run that holds more than one decider.
pub const KNOWN_DECIDERS: [&str; 2] = ["python", "rust"];

/// The manifest member for the deciders `seen` in the receipts: its name and value. `fallback` names a run that
/// holds no receipt. Several deciders must each be known, or the run is not sealed.
pub fn decider_member(seen: &BTreeSet<String>, fallback: &str) -> Result<(&'static str, Value), String> {
    if seen.len() <= 1 {
        return Ok(("decider", json!(seen.iter().next().map_or(fallback, String::as_str))));
    }
    if let Some(unknown) = seen.iter().find(|name| !KNOWN_DECIDERS.contains(&name.as_str())) {
        return Err(format!("a run holding receipts of several deciders names only known ones, not {unknown}"));
    }
    Ok(("deciders", json!(seen)))
}

/// The deciders a manifest allows its receipts to name, from its `decider` and `deciders` members, or why it is refused.
pub fn allowed_deciders(single: Option<&Value>, several: Option<&Value>) -> Result<Vec<String>, String> {
    match (single, several) {
        (Some(name), None) => match name.as_str() {
            Some(name) => Ok(vec![name.to_string()]),
            None => Err("run.json's decider is not a name".to_string()),
        },
        (None, Some(names)) => {
            let names: Option<Vec<String>> = names.as_array().map(|list| list.iter().map(|name| name.as_str().map(str::to_string)).collect::<Option<_>>()).unwrap_or(None);
            let sorted_once = |names: &[String]| names.windows(2).all(|pair| pair[0] < pair[1]);
            match names {
                Some(names) if names.len() >= 2 && sorted_once(&names) && names.iter().all(|name| KNOWN_DECIDERS.contains(&name.as_str())) => Ok(names),
                _ => Err("run.json's deciders are not two or more known names, sorted, once each".to_string()),
            }
        }
        _ => Err("run.json names its decider as `decider` or as `deciders`, one of them".to_string()),
    }
}

/// Whether the receipts' deciders `seen` are those a manifest naming `allowed` records: each receipt names an allowed
/// one, and where there are several every one of them is named by some receipt.
pub fn receipts_match(allowed: &[String], seen: &BTreeSet<String>) -> bool {
    seen.iter().all(|name| allowed.contains(name)) && (allowed.len() < 2 || allowed.iter().all(|name| seen.contains(name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn one_decider_is_named_as_it_always_was() {
        assert_eq!(decider_member(&names(&["rust"]), "python").unwrap(), ("decider", json!("rust")));
        assert_eq!(decider_member(&names(&[]), "python").unwrap(), ("decider", json!("python")));
    }

    #[test]
    fn two_known_deciders_are_listed_and_an_unknown_one_is_refused() {
        assert_eq!(decider_member(&names(&["rust", "python"]), "python").unwrap(), ("deciders", json!(["python", "rust"])));
        assert!(decider_member(&names(&["rust", "other"]), "python").is_err());
    }

    #[test]
    fn a_manifest_names_one_form() {
        assert!(allowed_deciders(Some(&json!("python")), Some(&json!(["python", "rust"]))).is_err());
        assert!(allowed_deciders(None, None).is_err());
        assert!(allowed_deciders(None, Some(&json!(["rust"]))).is_err());
        assert!(allowed_deciders(None, Some(&json!(["rust", "python"]))).is_err());
        assert_eq!(allowed_deciders(None, Some(&json!(["python", "rust"]))).unwrap(), ["python", "rust"]);
    }

    #[test]
    fn receipts_must_use_what_the_manifest_allows() {
        let both = ["python".to_string(), "rust".to_string()];
        assert!(receipts_match(&both, &names(&["python", "rust"])));
        assert!(!receipts_match(&both, &names(&["rust"])));
        assert!(!receipts_match(&["python".to_string()], &names(&["rust"])));
    }
}
