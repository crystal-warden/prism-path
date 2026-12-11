// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The rows of DIVERGENCES.md that no frozen corpus can hold, because the difference is a refusal, a type or a
//! wording that a recorded Python answer cannot carry. Each test states the Rust side of one row.

use ed25519_dalek::{Signer, SigningKey};
use prismpath_hotswap_rs::agent::pyerr;
use prismpath_hotswap_rs::agent::{Environment, Options};
use prismpath_hotswap_rs::core_image::domain::python_repr_text;
use prismpath_hotswap_rs::dist::statement::{decode_offered, encode_offered};
use prismpath_hotswap_rs::governor::GovernorPolicy;
use prismpath_hotswap_rs::root_statement::{key_id_of, signed_bytes, STATEMENT_FORMAT};
use prismpath_hotswap_rs::sandbox::bwrap::{bwrap_argv, HostFacts, Mounts};
use prismpath_hotswap_rs::sandbox::profile::Profile;
use prismpath_hotswap_rs::sandbox::SandboxError;
use prismpath_hotswap_rs::witness_verify::{subject_of, SubjectError};
use serde_json::{json, Value};

/// The `epoch` member of an `offers` answer is read strictly: the base64url alphabet only, no padding, and zero
/// bits past the last whole byte. Python pads what it is given and passes over characters outside the alphabet.
#[test]
fn an_offered_epoch_is_read_strictly() {
    let data = [0xfbu8, 0xff, 0x01, 0x02];
    let spelled = encode_offered(&data);
    assert_eq!(decode_offered(&spelled).as_deref(), Some(&data[..]));
    assert_eq!(decode_offered("AQ").as_deref(), Some(&[1u8][..]));
    assert!(decode_offered("AQ==").is_none(), "padding is not part of the spelling");
    assert!(decode_offered("+/8").is_none(), "the standard alphabet is not the url alphabet");
    assert!(decode_offered("AQ!").is_none(), "a character outside the alphabet");
    assert!(decode_offered("AR").is_none(), "a bit past the last byte is set");
    assert!(decode_offered("").is_none());
}

fn assert_send_and_sync<T: ?Sized + Send + Sync>() {}

/// A governor serves the threads of a gateway, so the policy it decides under is `Send + Sync`. Python's is an
/// object with no thread bound.
#[test]
fn a_governor_policy_is_send_and_sync() {
    assert_send_and_sync::<dyn GovernorPolicy>();
}

/// The hook's code paths are named by its caller and are none by default, and an unset `HOME` reads as the root.
/// Python reads the paths off the running interpreter and asks the password file for the home.
#[test]
fn the_hook_names_no_code_paths_by_default_and_an_unset_home_reads_as_the_root() {
    let environment = Environment::default();
    assert_eq!(environment.user_home(), "/");
    assert!(Options::new(environment).hook_code.is_empty());
    let named = Environment { home: Some("/home/someone".into()), ..Environment::default() };
    assert_eq!(named.user_home(), "/home/someone");
}

/// Hook input that Python reads and a Rust string or `serde_json::Value` cannot hold: a lone surrogate escape is
/// flagged and read as U+FFFD, `NaN` and the infinities read as 0, an object keeps key order, and an integer past
/// 64 bits is a float.
#[test]
fn hook_input_python_reads_and_rust_cannot_hold_reads_as_the_row_says() {
    let lone = pyerr::loads(r#"{"command": "a\ud800b"}"#).unwrap();
    assert!(lone.lone_surrogate);
    assert_eq!(lone.value["command"], "a\u{fffd}b");
    for text in ["NaN", "Infinity", "-Infinity"] {
        assert_eq!(pyerr::loads(text).unwrap().value, json!(0), "{text}");
    }
    let object = pyerr::loads(r#"{"b": 1, "a": 2}"#).unwrap().value;
    assert_eq!(pyerr::repr(&object), "{'a': 2, 'b': 1}", "Python keeps the order the document wrote, {{'b': 1, 'a': 2}}");
    let huge = pyerr::loads("123456789012345678901234567890").unwrap().value;
    assert!(huge.is_f64());
}

/// A code point Python holds unprintable but the crate carries no category table for is written as it is, and only
/// ASCII digits count where Python's `\d` takes any decimal digit.
#[test]
fn a_code_point_the_crate_has_no_table_for_is_written_as_it_is() {
    assert_eq!(python_repr_text("a\u{378}"), "'a\u{378}'", "Python writes '\\u0378'");
    assert_eq!(python_repr_text("a\u{7f}"), "'a\\x7f'", "the ranges it does carry are escaped");
    assert_eq!(python_repr_text("it's"), "\"it's\"");
}

/// A bubblewrap word is text, so a path that is not UTF-8 refuses the call as `Unavailable` and runs nothing.
/// Python carries the path as it is.
#[cfg(unix)]
#[test]
fn a_path_that_is_not_utf8_refuses_the_bubblewrap_line() {
    use std::os::unix::ffi::OsStrExt;
    let workspace = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/work/\xff\xfe"));
    let command: Vec<String> = ["/usr/bin/bash", "-c", "true"].iter().map(|word| word.to_string()).collect();
    let host = HostFacts { usr_lib64: false, workspace_dir: false };
    let answer = bwrap_argv(workspace, &Profile::default(), &command, &Mounts::default(), "", "", &[], host);
    assert!(matches!(answer, Err(SandboxError::Unavailable(_))), "{answer:?}");
}

fn root_statement(signer: &SigningKey) -> Value {
    let public = signer.verifying_key().to_bytes();
    let mut statement = json!({
        "format": STATEMENT_FORMAT, "encoding": "canon/2", "log": "audit-log", "seq": 1, "root": "ab",
        "leaves": 1, "prev": "", "time_us": 1762257600250000i64, "trigger": "run-end", "key_id": key_id_of(&public),
        "public_key": hex::encode(public), "policy": null,
    });
    let signature = signer.sign(&signed_bytes(&statement).unwrap());
    statement["sig"] = json!(hex::encode(signature.to_bytes()));
    statement
}

/// A statement or record the Python verify functions raise on is an error with a short sentence here, told apart
/// from a verdict, and a `log` member that is not a string is refused, where Python compares it with itself.
#[test]
fn a_damaged_statement_is_an_error_and_a_log_that_is_not_a_string_is_refused() {
    let signer = SigningKey::from_bytes(&[7u8; 32]);
    let good = root_statement(&signer);
    assert!(subject_of(&good).is_ok());
    let mut damaged = good.clone();
    damaged["leaves"] = json!("1");
    assert!(matches!(subject_of(&damaged), Err(SubjectError::Refused(_))));
    let mut not_text = good.clone();
    not_text["log"] = json!(5);
    assert!(matches!(subject_of(&not_text), Err(SubjectError::Refused(_))));
}

/// An image that does not load is refused with the same lead as Python's and the Rust core's own words after it.
#[test]
fn a_compile_of_an_image_that_does_not_load_leads_with_python_s_words() {
    use prismpath_hotswap_rs::agent::profile::{compile_profile, Role};
    let refusal = compile_profile(b"this is not an image", Role::Bash).err().expect("a refusal");
    assert!(refusal.to_string().starts_with("the image does not load: "), "{refusal}");
}
