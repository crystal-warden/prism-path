// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Where the parts of an f-string are, as CPython 3.12 places them.
//!
//! `rustpython-parser` gives every part of an f-string (each run of text, each `{...}` field and each format
//! specification) the span of the whole string. CPython gives each its own, and the reading counts a node as on a
//! changed line by the lines of its span, so a multi-line f-string where one line changed needs the real lines. This
//! module reads the source of the string and gives the spans the parts have in CPython.
//!
//! A run of text runs from the end of the last part to the next `{`, a doubled brace staying inside it. A field runs
//! from its `{` to its closing `}`. A format specification runs from its `:` to the closing `}` of the field. Plain
//! strings written beside an f-string (`"a" f"{x}"`) join the runs around them, and a plain string stands as its whole
//! token, quotes included.

/// One string token of the source: where it starts and ends, and how it is written.
#[derive(Debug, Clone, Copy)]
pub(super) struct StringToken {
    pub start: usize,
    pub end: usize,
}

/// What a part of an f-string is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Part {
    /// A run of text, as the span it covers in the source.
    Text { start: usize, end: usize },
    /// A `{...}` field with the specification it carries, if any.
    Field { start: usize, end: usize, expression_end: usize, specification: Option<Specification> },
}

/// A format specification: from its colon to the closing brace, and the parts between.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Specification {
    pub start: usize,
    pub end: usize,
    pub parts: Vec<Part>,
}

struct Scanner<'a> {
    bytes: &'a [u8],
}

impl<'a> Scanner<'a> {
    /// The end of a string literal that starts at `at` (its first quote or prefix letter), inside an expression.
    fn skip_string(&self, at: usize) -> usize {
        let mut cursor = at;
        while cursor < self.bytes.len() && self.bytes[cursor] != b'\'' && self.bytes[cursor] != b'"' {
            cursor += 1;
        }
        let quote = self.bytes.get(cursor).copied().unwrap_or(b'"');
        let triple = self.bytes.get(cursor + 1) == Some(&quote) && self.bytes.get(cursor + 2) == Some(&quote);
        cursor += if triple { 3 } else { 1 };
        while cursor < self.bytes.len() {
            if self.bytes[cursor] == b'\\' {
                cursor += 2;
            } else if self.bytes[cursor] == quote && (!triple || (self.bytes.get(cursor + 1) == Some(&quote) && self.bytes.get(cursor + 2) == Some(&quote))) {
                return cursor + if triple { 3 } else { 1 };
            } else {
                cursor += 1;
            }
        }
        cursor
    }

    /// Whether the `=` at `at` is the one of `{x=}` (it is followed, past blanks, by `!`, `:` or `}`, and is not part of
    /// `==`, `!=`, `<=`, `>=`). Returns where the text it asks to be shown ends, which is after the blanks that follow it.
    fn debug_end(&self, at: usize) -> Option<usize> {
        let before = self.bytes[at - 1];
        if matches!(before, b'=' | b'!' | b'<' | b'>') {
            return None;
        }
        let mut cursor = at + 1;
        while self.bytes.get(cursor).is_some_and(|byte| byte.is_ascii_whitespace()) {
            cursor += 1;
        }
        matches!(self.bytes.get(cursor), Some(b'!' | b':' | b'}')).then_some(cursor)
    }

    /// The field that starts at `{` at `start`: where it ends (after its `}`), its specification, and where the text
    /// of a `{x=}` ends.
    fn field(&self, start: usize, raw: bool) -> (usize, Option<Specification>, Option<usize>, usize) {
        let mut cursor = start + 1;
        let mut depth = 0usize;
        let mut debug = None;
        let mut expression_end = None;
        while cursor < self.bytes.len() {
            match self.bytes[cursor] {
                b'=' if depth == 0 && debug.is_none() => {
                    debug = self.debug_end(cursor);
                    if debug.is_some() {
                        expression_end.get_or_insert(cursor);
                    }
                    cursor += 1;
                }
                b'!' if depth == 0 && self.bytes.get(cursor + 1) != Some(&b'=') => {
                    expression_end.get_or_insert(cursor);
                    cursor += 1;
                }
                b'\'' | b'"' => cursor = self.skip_string(cursor),
                b'(' | b'[' | b'{' => {
                    depth += 1;
                    cursor += 1;
                }
                b')' | b']' => {
                    depth = depth.saturating_sub(1);
                    cursor += 1;
                }
                b'}' if depth == 0 => return (cursor + 1, None, debug, expression_end.unwrap_or(cursor)),
                b'}' => {
                    depth -= 1;
                    cursor += 1;
                }
                b':' if depth == 0 => {
                    let (end, parts) = self.parts(cursor + 1, raw, true);
                    return (end + 1, Some(Specification { start: cursor, end, parts }), debug, expression_end.unwrap_or(cursor));
                }
                _ => cursor += 1,
            }
        }
        (cursor, None, debug, expression_end.unwrap_or(cursor))
    }

    /// The parts from `from` to the `}` that closes the field (inside a specification) or to `limit` (a string body).
    /// Returns where the parts end, which is the closing brace of a specification.
    fn parts(&self, from: usize, raw: bool, in_specification: bool) -> (usize, Vec<Part>) {
        self.parts_until(from, self.bytes.len(), raw, in_specification)
    }

    fn parts_until(&self, from: usize, limit: usize, raw: bool, in_specification: bool) -> (usize, Vec<Part>) {
        let mut parts = Vec::new();
        let mut cursor = from;
        let mut run_start = from;
        let flush = |parts: &mut Vec<Part>, run_start: usize, end: usize| {
            if end > run_start {
                parts.push(Part::Text { start: run_start, end });
            }
        };
        while cursor < limit {
            let byte = self.bytes[cursor];
            if byte == b'\\' && !raw {
                match self.bytes.get(cursor + 1) {
                    Some(b'N') if self.bytes.get(cursor + 2) == Some(&b'{') => {
                        cursor = self.bytes[cursor..limit].iter().position(|found| *found == b'}').map_or(limit, |length| cursor + length + 1);
                    }
                    Some(b'{') | Some(b'}') | None => cursor += 1,
                    Some(_) => cursor += 2,
                }
            } else if byte == b'{' && self.bytes.get(cursor + 1) == Some(&b'{') && !in_specification {
                cursor += 2;
            } else if byte == b'{' {
                flush(&mut parts, run_start, cursor);
                let (end, specification, debug, expression_end) = self.field(cursor, raw);
                if let Some(shown_end) = debug {
                    // the text `x=` shown before the value joins the run before it
                    match parts.last_mut() {
                        Some(Part::Text { end: run_end, .. }) => *run_end = shown_end,
                        _ => parts.push(Part::Text { start: cursor + 1, end: shown_end }),
                    }
                }
                parts.push(Part::Field { start: cursor, end, expression_end, specification });
                cursor = end;
                run_start = end;
            } else if byte == b'}' && in_specification {
                flush(&mut parts, run_start, cursor);
                return (cursor, parts);
            } else if byte == b'}' && self.bytes.get(cursor + 1) == Some(&b'}') {
                cursor += 2;
            } else {
                cursor += 1;
            }
        }
        flush(&mut parts, run_start, cursor.min(limit));
        (cursor, parts)
    }
}

/// The parts of one f-string token, and of a plain string token as one run of its whole span.
fn token_parts(text: &str, token: StringToken) -> Vec<Part> {
    let bytes = text.as_bytes();
    let body = &bytes[token.start..token.end];
    let prefix = body.iter().take_while(|byte| byte.is_ascii_alphabetic()).count();
    let flags = &body[..prefix];
    let quote = body.get(prefix).copied().unwrap_or(b'"');
    let triple = body.len() >= prefix + 6 && body[prefix + 1] == quote && body[prefix + 2] == quote;
    if !flags.iter().any(|flag| flag.eq_ignore_ascii_case(&b'f')) {
        return vec![Part::Text { start: token.start, end: token.end }];
    }
    let raw = flags.iter().any(|flag| flag.eq_ignore_ascii_case(&b'r'));
    let quote_length = if triple { 3 } else { 1 };
    let (body_start, body_end) = (token.start + prefix + quote_length, token.end - quote_length);
    Scanner { bytes }.parts_until(body_start, body_end, raw, false).1
}

/// The parts of the strings written together as one expression, a plain string beside a text run joining it.
pub(super) fn joined_parts(text: &str, tokens: &[StringToken]) -> Vec<Part> {
    let mut parts: Vec<Part> = Vec::new();
    for token in tokens {
        for part in token_parts(text, *token) {
            match (parts.last_mut(), &part) {
                (Some(Part::Text { end, .. }), Part::Text { end: next_end, .. }) => *end = *next_end,
                _ => parts.push(part),
            }
        }
    }
    parts
}
