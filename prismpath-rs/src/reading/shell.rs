// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Python's `shlex.split(text)`, which is how the classifier reads the command of an installed hook.
//!
//! It is the state machine of CPython's `shlex.read_token` in POSIX mode with `whitespace_split` on and no comment
//! character, written out so that the words, and the cases that fail (a quote or a backslash left open), are the same.

use super::Raised;

const WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Between,
    Word,
    SingleQuote,
    DoubleQuote,
    Escape,
}

fn is_quote(character: char) -> bool {
    character == '\'' || character == '"'
}

/// The words of `text`, or `Err` where Python raises `ValueError` (no closing quotation, no escaped character).
pub fn split(text: &str) -> Result<Vec<String>, Raised> {
    let mut words = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    let mut state = State::Between;
    let mut escaped_from = State::Between;
    for character in text.chars() {
        match state {
            State::Between | State::Word => {
                if WHITESPACE.contains(&character) {
                    if !token.is_empty() || quoted {
                        words.push(std::mem::take(&mut token));
                    }
                    quoted = false;
                    state = State::Between;
                } else if character == '\\' {
                    escaped_from = State::Word;
                    state = State::Escape;
                } else if is_quote(character) {
                    state = if character == '\'' { State::SingleQuote } else { State::DoubleQuote };
                } else {
                    token.push(character);
                    state = State::Word;
                }
            }
            State::SingleQuote | State::DoubleQuote => {
                quoted = true;
                let closing = if state == State::SingleQuote { '\'' } else { '"' };
                if character == closing {
                    state = State::Word;
                } else if character == '\\' && state == State::DoubleQuote {
                    escaped_from = state;
                    state = State::Escape;
                } else {
                    token.push(character);
                }
            }
            State::Escape => {
                // In a double quote only the quote itself or the backslash can be escaped, so another character keeps its backslash.
                let quote = match escaped_from {
                    State::SingleQuote => Some('\''),
                    State::DoubleQuote => Some('"'),
                    _ => None,
                };
                if let Some(quote) = quote {
                    if character != '\\' && character != quote {
                        token.push('\\');
                    }
                }
                token.push(character);
                state = escaped_from;
            }
        }
    }
    match state {
        State::SingleQuote | State::DoubleQuote | State::Escape => Err(Raised),
        State::Between | State::Word => {
            if !token.is_empty() || quoted {
                words.push(token);
            }
            Ok(words)
        }
    }
}
