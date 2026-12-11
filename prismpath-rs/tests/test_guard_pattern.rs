// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The pattern matcher's own properties, beyond the frozen vectors: it agrees with the closed form the folding uses,
//! it never overflows the stack or hangs on hostile input, and the whitespace and word classes it reads are the ones
//! the rest of the crate reads for Python.
#![cfg(feature = "guard")]

use prismpath_rs::guard::normalize::normalize;
use prismpath_rs::guard::pattern::{Flags, Pattern, Search};
use prismpath_rs::guard::policy::{compose, parse_policy};
use prismpath_rs::guard::unicode::{is_space, is_word};
use prismpath_rs::py_trim;

fn compile(source: &str) -> Pattern {
    Pattern::compile(source, Flags::default()).unwrap_or_else(|error| panic!("{source}: {error}"))
}

/// `re.sub` of the spaced run pattern with the join the reference uses, driven through the matcher.
fn collapse_with_the_matcher(text: &str) -> String {
    let pattern = compile("\\b(?:\\w[ .\\-_]){2,}\\w\\b");
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut cursor = 0;
    while cursor <= chars.len() {
        match pattern.search_from(&chars, cursor) {
            Search::Found(captures) => {
                let (start, end) = captures[0].unwrap();
                out.extend(&chars[cursor..start]);
                out.extend(chars[start..end].iter().filter(|character| !matches!(character, ' ' | '.' | '-' | '_')));
                cursor = end;
                if start == end {
                    if let Some(&character) = chars.get(cursor) {
                        out.push(character);
                    }
                    cursor += 1;
                }
            }
            _ => {
                out.extend(&chars[cursor.min(chars.len())..]);
                break;
            }
        }
    }
    out
}

#[test]
fn the_closed_form_of_the_spaced_run_collapse_is_the_pattern_it_replaces() {
    let alphabet: Vec<char> = "abk .-_xy\u{4e00}".chars().collect();
    let mut state = 0x2545f4914f6cdd1du64;
    for _ in 0..30_000 {
        let mut text = String::new();
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let length = (state % 14) as usize;
        for _ in 0..length {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            text.push(alphabet[(state % alphabet.len() as u64) as usize]);
        }
        assert_eq!(normalize(&text), collapse_with_the_matcher(&text).to_lowercase(), "{text:?}");
    }
}

#[test]
fn the_whitespace_the_matcher_reads_is_the_whitespace_python_strips() {
    for code in 0..0x110000u32 {
        let Some(character) = char::from_u32(code) else { continue };
        assert_eq!(is_space(character), py_trim(&character.to_string()).is_empty(), "U+{code:04X}");
    }
}

#[test]
fn the_word_class_follows_python_and_not_the_standard_library() {
    assert!(is_word('\u{e9}') && is_word('_') && is_word('\u{4e00}') && is_word('\u{b2}'));
    assert!(!is_word('\u{300}'), "a combining mark is not a Python word character");
    assert!(!is_word('-') && !is_word(' '));
}

#[test]
fn a_long_literal_phrase_matches_without_running_out_of_depth() {
    let phrase = "x".repeat(6000);
    let source = format!("---\nname: long\nauthority: a\nprecedence: floor\n---\n\n## r\ndeny: {phrase}\n");
    let guard = compose(vec![parse_policy(&source).unwrap()]).unwrap();
    assert!(!guard.check_inbound(&format!("a {phrase} b")).allowed);
    assert!(guard.check_inbound(&"x".repeat(5999)).allowed);
}

#[test]
fn a_search_that_runs_out_of_budget_or_depth_denies_and_does_not_hang_or_overflow() {
    let hostile = compile("(a|aa)+$");
    let text: Vec<char> = "a".repeat(60).chars().chain(std::iter::once('b')).collect();
    assert_eq!(hostile.search(&text), Search::Exhausted);
    assert!(hostile.search(&text).denies());

    let deep = compile("(?:ab|cd)*e");
    let long: Vec<char> = "ab".repeat(50_000).chars().collect();
    assert_eq!(deep.search(&long), Search::Exhausted);

    let source = "---\nname: slow\nauthority: a\nprecedence: floor\n---\n\n## slow-rule\ndeny: /(a|aa)+$/\n";
    let guard = compose(vec![parse_policy(source).unwrap()]).unwrap();
    assert_eq!(guard.check_inbound(&format!("{}b", "a".repeat(60))).rule, "slow-rule", "a floor that cannot finish reading a text denies it");
}

#[test]
fn a_pattern_that_cannot_match_empty_text_finds_nothing_in_it() {
    assert_eq!(compile("\\b").search_str(""), Search::Missing);
    assert_eq!(compile("\\B").search_str(""), Search::Missing);
    assert!(matches!(compile("a*").search_str(""), Search::Found(_)));
}
