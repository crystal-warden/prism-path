// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The program of a table floor's edge is a stack machine, so a few words make a tree as deep as the image is long. A
//! tree deeper than the bound reads as no table and the floor is `dist:floor-broad`, where a walk over it would
//! overflow the stack. One tree at the bound is still read.
#[path = "common/mod.rs"]
mod common;
#[path = "common/dist.rs"]
mod dist;
#[path = "common/install.rs"]
mod installs;

use installs::*;
use prismpath_hotswap_rs::dist::floor;
use prismpath_hotswap_rs::dist::Hex64;

/// A one edge table whose one program is the atom `cmd == 3` under `nots` negations, with the image's own header.
fn negated(nots: usize) -> Vec<u8> {
    let mut words: Vec<u16> = vec![0];
    words.extend(std::iter::repeat_n(floor::OPC_NOT, nots));
    let mut out = Vec::new();
    for word in [0x5050u16, 0x4D54, 1, 4, 0, 1, 2, 1, words.len() as u16, 0, 0, 1, 4, 0] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&[floor::OP_EQ, 2]);
    out.extend_from_slice(&3i32.to_le_bytes());
    for (offset, count) in [(0u16, 1u16), (1, 0)] {
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
    }
    for word in [1u16, 0, words.len() as u16] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

fn narrow(image: &[u8]) -> Option<&'static str> {
    let built = layout();
    floor::narrow(image, Some(0), Some(&Hex64::of(&built)), Some(&built))
}

/// A table whose one edge tests the command and bounds the parameter, with `extra` more bounds ANDed on, so the
/// program is a left leaning chain of `extra + 3` tests.
fn chain(extra: usize) -> Vec<u8> {
    let mut tests = vec![(0, EQ, 3), (1, LE, 5)];
    tests.extend(std::iter::repeat_n((1, GE, 2), extra + 1));
    table(&[tests])
}

#[test]
fn a_program_tree_as_deep_as_the_image_is_long_is_refused_and_does_not_overflow_the_stack() {
    let image = negated(60_000);
    assert_eq!(narrow(&image), Some("dist:floor-broad"));
}

#[test]
fn a_chain_of_tests_at_the_depth_bound_is_read_and_one_past_it_is_refused() {
    assert_eq!(narrow(&chain(61)), None, "a tree 64 deep is the bound and reads");
    assert_eq!(narrow(&chain(62)), Some("dist:floor-broad"), "a tree 65 deep does not");
}

/// What Python's `narrow_table` says of the same image and layout, read through its own code.
fn python_narrow(python: &str, repo: &str, image: &[u8], built: &[u8]) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};
    const SCRIPT: &str = r#"
import sys
from prismpath.distribution import floor_layout, floor_narrow
image_hex, layout_hex = sys.stdin.read().split()
layout = floor_layout.read_layout(bytes.fromhex(layout_hex))
print(floor_narrow.narrow_table(bytes.fromhex(image_hex), 0, layout))
"#;
    let mut child = Command::new(python)
        .args(["-c", SCRIPT])
        .env_clear()
        .env("HOME", std::env::temp_dir())
        .env("PYTHONPATH", common::python_path_for_cross_language(repo))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(format!("{} {}", hex::encode(image), hex::encode(built)).as_bytes()).unwrap();
    let done = child.wait_with_output().unwrap();
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    String::from_utf8(done.stdout).unwrap().trim().to_string()
}

#[test]
fn python_and_rust_refuse_the_same_deep_tree_and_read_the_same_tree_at_the_bound() {
    let repo = std::fs::canonicalize(format!("{}/..", env!("CARGO_MANIFEST_DIR"))).unwrap().to_string_lossy().to_string();
    let Some(python) = common::python_for_cross_language(&repo, "the floor tree depth leg") else {
        return;
    };
    let built = layout();
    let cases: [(&str, Vec<u8>, Option<&str>); 4] = [
        ("deep negations", negated(60_000), Some("dist:floor-broad")),
        ("just past the bound", negated(64), Some("dist:floor-broad")),
        ("chain at the bound", chain(61), None),
        ("chain past the bound", chain(62), Some("dist:floor-broad")),
    ];
    for (label, image, expected) in cases {
        let python_said = python_narrow(&python, &repo, &image, &built);
        assert_eq!(python_said, expected.unwrap_or("None"), "python, {label}");
        assert_eq!(narrow(&image), expected, "rust, {label}");
    }
}
