// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The parser for the Python regular expression syntax the guard accepts.
//!
//! Accepted: literals, `.`, `^`, `$`, `\A`, `\Z`, `\b`, `\B`, `\d \D \s \S \w \W`, the escapes `\n \t \r \f \v \a`,
//! `\xhh`, `\uhhhh`, `\Uhhhhhhhh`, `\0` octal, backreferences `\1` to `\99`, any escaped punctuation, character
//! classes with ranges and the class escapes, groups `( )` and `(?: )`, lookahead `(?= )` and `(?! )`, alternation,
//! and the quantifiers `* + ? {m} {m,} {,n} {m,n}` with the lazy `?` suffix.
//!
//! Refused, though Python reads them: inline flags and flag groups `(?i)`, named groups and references `(?P`,
//! lookbehind `(?<`, comments `(?#`, conditionals, atomic groups and possessive quantifiers, `\N{name}`, three digit
//! octal escapes, and a quantifier on an anchor or an assertion. Each refusal is a `PatternError`, so a policy that
//! uses one fails to load, which is the fail closed answer. DIVERGENCES.md lists the difference.

use super::pattern::{Anchor, Category, CharacterSet, Flags, Node, PatternError, SetItem};

fn refuse<T>(message: impl Into<String>) -> Result<T, PatternError> {
    Err(PatternError(message.into()))
}

/// Parse `source` into a node tree and the number of capturing groups it holds.
pub(super) fn parse(source: &str, flags: Flags) -> Result<(Node, usize), PatternError> {
    let mut parser = Parser { chars: source.chars().collect(), position: 0, flags, group_total: 0, open_groups: Vec::new() };
    let root = parser.parse_alternation()?;
    if parser.position < parser.chars.len() {
        return refuse("unbalanced parenthesis");
    }
    Ok((root, parser.group_total))
}

/// An escape outside or inside a class, once read.
enum Escape {
    Character(char),
    Category(Category, bool),
    Anchor(Anchor),
    BackReference(usize),
}

struct Parser {
    chars: Vec<char>,
    position: usize,
    flags: Flags,
    group_total: usize,
    open_groups: Vec<usize>,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.position).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.position + offset).copied()
    }

    fn eat(&mut self, expected: char) -> bool {
        if self.peek() == Some(expected) {
            self.position += 1;
            return true;
        }
        false
    }

    fn parse_alternation(&mut self) -> Result<Node, PatternError> {
        let mut branches = vec![self.parse_sequence()?];
        while self.eat('|') {
            branches.push(self.parse_sequence()?);
        }
        Ok(if branches.len() == 1 { branches.remove(0) } else { Node::Alternation(branches) })
    }

    fn parse_sequence(&mut self) -> Result<Node, PatternError> {
        let mut nodes = Vec::new();
        while let Some(character) = self.peek() {
            if character == '|' || character == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            nodes.push(self.parse_quantifiers(atom)?);
        }
        Ok(match nodes.len() {
            0 => Node::Empty,
            1 => nodes.remove(0),
            _ => Node::Sequence(nodes),
        })
    }

    /// The bounds of a `{m,n}` quantifier at the cursor and the position after it, or None when the braces are
    /// literal text, which is how Python reads a `{` that does not open a valid bound.
    fn bounds_at(&self) -> Option<(usize, Option<usize>, usize)> {
        if self.peek() != Some('{') || self.peek_at(1) == Some('}') {
            return None;
        }
        let mut cursor = self.position + 1;
        let digits = |cursor: &mut usize| {
            let mut text = String::new();
            while let Some(&digit) = self.chars.get(*cursor).filter(|digit| digit.is_ascii_digit()) {
                text.push(digit);
                *cursor += 1;
            }
            text
        };
        let low = digits(&mut cursor);
        let high = if self.chars.get(cursor) == Some(&',') {
            cursor += 1;
            digits(&mut cursor)
        } else {
            low.clone()
        };
        if self.chars.get(cursor) != Some(&'}') {
            return None;
        }
        cursor += 1;
        let min = if low.is_empty() { 0 } else { low.parse().ok()? };
        let max = if high.is_empty() { None } else { Some(high.parse().ok()?) };
        Some((min, max, cursor))
    }

    fn parse_quantifiers(&mut self, atom: Node) -> Result<Node, PatternError> {
        let (min, max) = match self.peek() {
            Some('*') => {
                self.position += 1;
                (0, None)
            }
            Some('+') => {
                self.position += 1;
                (1, None)
            }
            Some('?') => {
                self.position += 1;
                (0, Some(1))
            }
            Some('{') => match self.bounds_at() {
                Some((min, max, after)) => {
                    self.position = after;
                    (min, max)
                }
                None => return Ok(atom),
            },
            _ => return Ok(atom),
        };
        if max.is_some_and(|high| high < min) {
            return refuse("min repeat greater than max repeat");
        }
        if matches!(atom, Node::Anchor(_) | Node::Lookahead { .. } | Node::Empty) {
            return refuse("nothing to repeat");
        }
        let greedy = !self.eat('?');
        if self.peek() == Some('+') {
            return refuse("possessive quantifiers are not implemented");
        }
        if matches!(self.peek(), Some('*') | Some('?')) || (self.peek() == Some('{') && self.bounds_at().is_some()) {
            return refuse("multiple repeat");
        }
        Ok(Node::Repeat { node: Box::new(atom), min, max, greedy })
    }

    fn parse_atom(&mut self) -> Result<Node, PatternError> {
        let Some(character) = self.peek() else { return refuse("unexpected end of pattern") };
        self.position += 1;
        match character {
            '(' => self.parse_group(),
            '[' => self.parse_class(),
            '.' => Ok(Node::AnyCharacter),
            '^' => Ok(Node::Anchor(if self.flags.multi_line { Anchor::LineStart } else { Anchor::TextStart })),
            '$' => Ok(Node::Anchor(if self.flags.multi_line { Anchor::LineEnd } else { Anchor::TextEndOrBeforeFinalNewline })),
            '*' | '+' | '?' => refuse("nothing to repeat"),
            '{' => {
                self.position -= 1;
                if self.bounds_at().is_some() {
                    return refuse("nothing to repeat");
                }
                self.position += 1;
                Ok(Node::Literal('{'))
            }
            '\\' => match self.parse_escape(false)? {
                Escape::Character(escaped) => Ok(Node::Literal(escaped)),
                Escape::Category(category, negated) => {
                    Ok(Node::Set(CharacterSet { negated: false, items: vec![SetItem::Category(category, negated)] }))
                }
                Escape::Anchor(anchor) => Ok(Node::Anchor(anchor)),
                Escape::BackReference(index) => Ok(Node::BackReference(index)),
            },
            other => Ok(Node::Literal(other)),
        }
    }

    fn parse_group(&mut self) -> Result<Node, PatternError> {
        let mut index = None;
        let mut lookahead = None;
        if self.eat('?') {
            match self.peek() {
                Some(':') => self.position += 1,
                Some('=') => {
                    self.position += 1;
                    lookahead = Some(false);
                }
                Some('!') => {
                    self.position += 1;
                    lookahead = Some(true);
                }
                _ => return refuse("this group form is not implemented"),
            }
        } else {
            self.group_total += 1;
            index = Some(self.group_total);
            self.open_groups.push(self.group_total);
        }
        let inner = self.parse_alternation()?;
        if !self.eat(')') {
            return refuse("missing closing parenthesis");
        }
        if index.is_some() {
            self.open_groups.pop();
        }
        Ok(match lookahead {
            Some(negate) => Node::Lookahead { node: Box::new(inner), negate },
            None => Node::Group { node: Box::new(inner), index },
        })
    }

    fn read_hex(&mut self, digits: usize) -> Result<char, PatternError> {
        let mut value = 0u32;
        for _ in 0..digits {
            let Some(digit) = self.peek().and_then(|character| character.to_digit(16)) else {
                return refuse("incomplete hexadecimal escape");
            };
            value = value * 16 + digit;
            self.position += 1;
        }
        char::from_u32(value).map_or_else(|| refuse("bad character in escape"), Ok)
    }

    /// Read the escape after a backslash. `in_class` changes `\b` to a backspace and refuses anchors and
    /// backreferences, as Python does inside brackets.
    fn parse_escape(&mut self, in_class: bool) -> Result<Escape, PatternError> {
        let Some(code) = self.peek() else { return refuse("bad escape (end of pattern)") };
        self.position += 1;
        let plain = |character: char| Ok(Escape::Character(character));
        match code {
            'd' | 'D' => Ok(Escape::Category(Category::Digit, code == 'D')),
            's' | 'S' => Ok(Escape::Category(Category::Space, code == 'S')),
            'w' | 'W' => Ok(Escape::Category(Category::Word, code == 'W')),
            'b' if in_class => plain('\u{8}'),
            'b' => Ok(Escape::Anchor(Anchor::WordBoundary)),
            'B' | 'A' | 'Z' if in_class => refuse("bad escape in a character class"),
            'B' => Ok(Escape::Anchor(Anchor::NotWordBoundary)),
            'A' => Ok(Escape::Anchor(Anchor::TextStart)),
            'Z' => Ok(Escape::Anchor(Anchor::TextEnd)),
            'n' => plain('\n'),
            't' => plain('\t'),
            'r' => plain('\r'),
            'f' => plain('\u{c}'),
            'v' => plain('\u{b}'),
            'a' => plain('\u{7}'),
            'x' => Ok(Escape::Character(self.read_hex(2)?)),
            'u' => Ok(Escape::Character(self.read_hex(4)?)),
            'U' => Ok(Escape::Character(self.read_hex(8)?)),
            '0' => {
                let mut value = 0u32;
                for _ in 0..2 {
                    match self.peek().and_then(|character| character.to_digit(8)) {
                        Some(digit) => {
                            value = value * 8 + digit;
                            self.position += 1;
                        }
                        None => break,
                    }
                }
                plain(char::from_u32(value).unwrap_or('\0'))
            }
            '1'..='9' => {
                if in_class {
                    return refuse("this escape is not implemented in a character class");
                }
                let mut number = code.to_digit(10).unwrap_or(0) as usize;
                if let Some(second) = self.peek().and_then(|character| character.to_digit(10)) {
                    if self.peek_at(1).is_some_and(|third| third.is_ascii_digit()) && code <= '3' && second < 8 {
                        return refuse("three digit octal escapes are not implemented");
                    }
                    number = number * 10 + second as usize;
                    self.position += 1;
                }
                if number > self.group_total || self.open_groups.contains(&number) {
                    return refuse("invalid group reference");
                }
                Ok(Escape::BackReference(number))
            }
            'N' => refuse("named unicode escapes are not implemented"),
            letter if letter.is_ascii_alphabetic() => refuse(format!("bad escape \\{letter}")),
            other => plain(other),
        }
    }

    fn parse_class(&mut self) -> Result<Node, PatternError> {
        let negated = self.eat('^');
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let Some(character) = self.peek() else { return refuse("unterminated character set") };
            self.position += 1;
            if character == ']' && !first {
                break;
            }
            first = false;
            let low = match self.class_member(character)? {
                Escape::Category(category, negate_category) => {
                    if self.peek() == Some('-') && self.peek_at(1).is_some_and(|after| after != ']') {
                        return refuse("bad character range");
                    }
                    items.push(SetItem::Category(category, negate_category));
                    continue;
                }
                Escape::Character(low) => low,
                _ => return refuse("bad escape in a character class"),
            };
            if self.peek() == Some('-') && self.peek_at(1).is_some_and(|after| after != ']') {
                self.position += 1;
                let Some(raw_high) = self.peek() else { return refuse("unterminated character set") };
                self.position += 1;
                let Escape::Character(high) = self.class_member(raw_high)? else { return refuse("bad character range") };
                if high < low {
                    return refuse("bad character range");
                }
                items.push(SetItem::Range(low, high));
            } else {
                items.push(SetItem::Character(low));
            }
        }
        Ok(Node::Set(CharacterSet { negated, items }))
    }

    fn class_member(&mut self, character: char) -> Result<Escape, PatternError> {
        if character == '\\' {
            return self.parse_escape(true);
        }
        Ok(Escape::Character(character))
    }
}
