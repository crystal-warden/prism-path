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
