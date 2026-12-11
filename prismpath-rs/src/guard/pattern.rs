// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A backtracking matcher for the part of Python's `re` the guard reads: the policy patterns authors write between
//! slashes and the fixed patterns the policy parser uses. It answers as Python does on every pattern it accepts
//! and refuses, at compile time, every construct it does not implement (see `pattern_syntax.rs` for the list), so
//! a pattern is never read differently from Python, only refused.
//!
//! Two limits turn a runaway match into a refusal to answer instead of a hang or a stack overflow: a step budget and
//! a nesting depth. A search that reaches either returns `Search::Exhausted`, and the guard reads that as a match,
//! which is the fail closed side.

use super::pattern_syntax;
use super::unicode as unicode_rules;

/// A pattern that cannot be compiled: invalid in Python, or valid there and not implemented here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError(pub String);

impl std::fmt::Display for PatternError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The three `re` flags a policy pattern can name: `i`, `s` and `m`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    pub ignore_case: bool,
    pub dot_all: bool,
    pub multi_line: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Category {
    Digit,
    Space,
    Word,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum SetItem {
    Character(char),
    Range(char, char),
    Category(Category, bool),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct CharacterSet {
    pub negated: bool,
    pub items: Vec<SetItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Anchor {
    TextStart,
    LineStart,
    TextEnd,
    TextEndOrBeforeFinalNewline,
    LineEnd,
    WordBoundary,
    NotWordBoundary,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Node {
    Empty,
    Literal(char),
    AnyCharacter,
    Set(CharacterSet),
    Sequence(Vec<Node>),
    Alternation(Vec<Node>),
    Group { node: Box<Node>, index: Option<usize> },
    Repeat { node: Box<Node>, min: usize, max: Option<usize>, greedy: bool },
    Anchor(Anchor),
    Lookahead { node: Box<Node>, negate: bool },
    BackReference(usize),
}

/// A compiled pattern.
#[derive(Debug, Clone)]
pub struct Pattern {
    root: Node,
    group_count: usize,
    flags: Flags,
    source: String,
}

/// The span of each group of a match, group zero being the whole match, in characters.
pub type Captures = Vec<Option<(usize, usize)>>;

/// The answer of one search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Search {
    Found(Captures),
    Missing,
    /// The step budget or the nesting depth ran out before the search could answer.
    Exhausted,
}

impl Search {
    /// Whether the guard treats the answer as a match: a found span, and also an exhausted search, because a floor
    /// that cannot finish reading a text must not let it through.
    pub fn denies(&self) -> bool {
        !matches!(self, Search::Missing)
    }
}

const STEP_BUDGET: usize = 20_000_000;
const DEPTH_LIMIT: usize = 1_200;

impl Pattern {
    /// Compile `source` as Python would with the given flags, or say why it cannot be.
    pub fn compile(source: &str, flags: Flags) -> Result<Pattern, PatternError> {
        let (root, group_count) = pattern_syntax::parse(source, flags)?;
        Ok(Pattern { root, group_count, flags, source: source.to_string() })
    }

    /// A pattern that matches `phrase` as written, ignoring case: `re.compile(re.escape(phrase), re.IGNORECASE)`.
    pub fn literal_ignoring_case(phrase: &str) -> Pattern {
        let nodes = phrase.chars().map(Node::Literal).collect();
        let flags = Flags { ignore_case: true, ..Flags::default() };
        Pattern { root: Node::Sequence(nodes), group_count: 0, flags, source: phrase.to_string() }
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// `pattern.search(text)`: the leftmost match.
    pub fn search(&self, text: &[char]) -> Search {
        self.find(text, 0, false)
    }

    /// `pattern.search(text)` over a string.
    pub fn search_str(&self, text: &str) -> Search {
        self.search(&text.chars().collect::<Vec<char>>())
    }

    /// `pattern.match(text)`: a match that starts at the beginning.
    pub fn match_start(&self, text: &[char]) -> Search {
        self.find(text, 0, true)
    }

    /// `pattern.search(text, pos)`: the leftmost match that starts at or after `from`.
    pub fn search_from(&self, text: &[char], from: usize) -> Search {
        self.find(text, from, false)
    }

    fn find(&self, text: &[char], from: usize, anchored: bool) -> Search {
        let mut run = Run { text, flags: self.flags, captures: vec![None; self.group_count + 1], steps: 0, depth: 0, exhausted: false };
        let last_start = if anchored { from.min(text.len()) } else { text.len() };
        for start in from..=last_start {
            run.captures.iter_mut().for_each(|slot| *slot = None);
            let mut end = None;
            let matched = run.run(&self.root, start, &mut |_, finish| {
                end = Some(finish);
                true
            });
            if matched {
                let mut captures = run.captures.clone();
                captures[0] = Some((start, end.unwrap_or(start)));
                return Search::Found(captures);
            }
            if run.exhausted {
                return Search::Exhausted;
            }
        }
        Search::Missing
    }
}

type Next<'a, 't> = &'a mut dyn FnMut(&mut Run<'t>, usize) -> bool;

struct Run<'t> {
    text: &'t [char],
    flags: Flags,
    captures: Captures,
    steps: usize,
    depth: usize,
    exhausted: bool,
}

fn is_single(node: &Node) -> bool {
    matches!(node, Node::Literal(_) | Node::AnyCharacter | Node::Set(_))
}

fn category_holds(category: Category, character: char) -> bool {
    match category {
        Category::Digit => unicode_rules::is_decimal(character),
        Category::Space => unicode_rules::is_space(character),
        Category::Word => unicode_rules::is_word(character),
    }
}

impl<'t> Run<'t> {
    fn tick(&mut self) -> bool {
        self.steps += 1;
        if self.steps > STEP_BUDGET {
            self.exhausted = true;
        }
        !self.exhausted
    }

    fn characters_equal(&self, pattern: char, text: char) -> bool {
        if self.flags.ignore_case {
            unicode_rules::equal_ignoring_case(pattern, text)
        } else {
            pattern == text
        }
    }

    fn set_holds(&self, set: &CharacterSet, character: char) -> bool {
        let lowered = unicode_rules::simple_lower(character);
        let hit = set.items.iter().any(|item| match *item {
            SetItem::Character(member) => self.characters_equal(member, character),
            SetItem::Range(low, high) => {
                if self.flags.ignore_case {
                    unicode_rules::range_holds_ignoring_case(low, high, character)
                } else {
                    (low..=high).contains(&character)
                }
            }
            SetItem::Category(category, negated) => {
                let tested = if self.flags.ignore_case { lowered } else { character };
                category_holds(category, tested) != negated
            }
        });
        hit != set.negated
    }

    /// Whether a single character node matches at `position`.
    fn single_at(&self, node: &Node, position: usize) -> bool {
        let Some(&character) = self.text.get(position) else { return false };
        match node {
            Node::Literal(expected) => self.characters_equal(*expected, character),
            Node::AnyCharacter => self.flags.dot_all || character != '\n',
            Node::Set(set) => self.set_holds(set, character),
            _ => false,
        }
    }

    fn is_word_at(&self, position: usize) -> bool {
        self.text.get(position).is_some_and(|&character| unicode_rules::is_word(character))
    }

    fn anchor_holds(&self, anchor: Anchor, position: usize) -> bool {
        let length = self.text.len();
        match anchor {
            Anchor::TextStart => position == 0,
            Anchor::LineStart => position == 0 || self.text[position - 1] == '\n',
            Anchor::TextEnd => position == length,
            Anchor::TextEndOrBeforeFinalNewline => position == length || (position + 1 == length && self.text[position] == '\n'),
            Anchor::LineEnd => position == length || self.text[position] == '\n',
            Anchor::WordBoundary | Anchor::NotWordBoundary => {
                // Neither a boundary nor a non boundary exists in an empty text, as in Python.
                if self.text.is_empty() {
                    return false;
                }
                let before = position > 0 && self.is_word_at(position - 1);
                let after = self.is_word_at(position);
                (before != after) == (anchor == Anchor::WordBoundary)
            }
        }
    }

    fn run(&mut self, node: &Node, position: usize, next: Next<'_, 't>) -> bool {
        if !self.tick() {
            return false;
        }
        if self.depth >= DEPTH_LIMIT {
            self.exhausted = true;
            return false;
        }
        self.depth += 1;
        let answer = self.dispatch(node, position, next);
        self.depth -= 1;
        answer
    }

    fn dispatch(&mut self, node: &Node, position: usize, next: Next<'_, 't>) -> bool {
        match node {
            Node::Empty => next(self, position),
            Node::Literal(_) | Node::AnyCharacter | Node::Set(_) => self.single_at(node, position) && next(self, position + 1),
            Node::Anchor(anchor) => self.anchor_holds(*anchor, position) && next(self, position),
            Node::Sequence(nodes) => self.run_sequence(nodes, position, next),
            Node::Alternation(branches) => {
                for branch in branches {
                    if self.run(branch, position, &mut *next) {
                        return true;
                    }
                    if self.exhausted {
                        return false;
                    }
                }
                false
            }
            Node::Group { node: inner, index: None } => self.run(inner, position, next),
            Node::Group { node: inner, index: Some(index) } => {
                let index = *index;
                self.run(inner, position, &mut |run, end| {
                    let previous = run.captures[index];
                    run.captures[index] = Some((position, end));
                    if next(run, end) {
                        return true;
                    }
                    run.captures[index] = previous;
                    false
                })
            }
            Node::Repeat { node: inner, min, max, greedy } => {
                if is_single(inner) {
                    self.repeat_single(inner, *min, *max, *greedy, position, next)
                } else {
                    self.repeat_general(inner, (*min, *max, *greedy), 0, position, next)
                }
            }
            Node::Lookahead { node: inner, negate } => {
                let saved = self.captures.clone();
                let matched = self.run(inner, position, &mut |_, _| true);
                if self.exhausted {
                    return false;
                }
                if matched == *negate {
                    self.captures = saved;
                    return false;
                }
                if *negate {
                    self.captures = saved.clone();
                }
                if next(self, position) {
                    return true;
                }
                self.captures = saved;
                false
            }
            Node::BackReference(index) => {
                let Some((start, end)) = self.captures.get(*index).copied().flatten() else { return false };
                let length = end - start;
                if position + length > self.text.len() {
                    return false;
                }
                let same = (0..length).all(|offset| self.characters_equal(self.text[start + offset], self.text[position + offset]));
                same && next(self, position + length)
            }
        }
    }

    /// Run a sequence. The nodes that cannot backtrack are consumed in a loop, so a long literal phrase costs
    /// no nesting; only a node that can try again recurses.
    fn run_sequence(&mut self, nodes: &[Node], mut position: usize, next: Next<'_, 't>) -> bool {
        for (index, node) in nodes.iter().enumerate() {
            if !self.tick() {
                return false;
            }
            match node {
                Node::Literal(_) | Node::AnyCharacter | Node::Set(_) => {
                    if !self.single_at(node, position) {
                        return false;
                    }
                    position += 1;
                }
                Node::Anchor(anchor) => {
                    if !self.anchor_holds(*anchor, position) {
                        return false;
                    }
                }
                _ => {
                    let rest = &nodes[index + 1..];
                    return self.run(node, position, &mut |run, middle| run.run_sequence(rest, middle, &mut *next));
                }
            }
        }
        next(self, position)
    }

    fn repeat_single(&mut self, node: &Node, min: usize, max: Option<usize>, greedy: bool, position: usize, next: Next<'_, 't>) -> bool {
        let limit = max.unwrap_or(usize::MAX);
        if greedy {
            let mut count = 0usize;
            while count < limit && self.single_at(node, position + count) {
                count += 1;
                if !self.tick() {
                    return false;
                }
            }
            if count < min {
                return false;
            }
            loop {
                if next(self, position + count) {
                    return true;
                }
                if self.exhausted || count == min || !self.tick() {
                    return false;
                }
                count -= 1;
            }
        }
        for offset in 0..min {
            if !self.single_at(node, position + offset) {
                return false;
            }
        }
        let mut count = min;
        loop {
            if next(self, position + count) {
                return true;
            }
            if self.exhausted || count >= limit || !self.single_at(node, position + count) || !self.tick() {
                return false;
            }
            count += 1;
        }
    }

    /// Repeat a node that is not one character. An iteration that matches nothing ends the loop, as in Python,
    /// so `(a*)*` cannot spin.
    fn repeat_general(&mut self, node: &Node, bounds: (usize, Option<usize>, bool), count: usize, position: usize, next: Next<'_, 't>) -> bool {
        let (min, max, greedy) = bounds;
        let may_repeat = max.is_none_or(|limit| count < limit);
        if greedy {
            if may_repeat {
                let matched = self.run(node, position, &mut |run, end| {
                    if end == position {
                        return next(run, end);
                    }
                    run.repeat_general(node, bounds, count + 1, end, &mut *next)
                });
                if matched {
                    return true;
                }
                if self.exhausted {
                    return false;
                }
            }
            return count >= min && next(self, position);
        }
        if count >= min && next(self, position) {
            return true;
        }
        if self.exhausted || !may_repeat {
            return false;
        }
        self.run(node, position, &mut |run, end| {
            if end == position {
                return next(run, end);
            }
            run.repeat_general(node, bounds, count + 1, end, &mut *next)
        })
    }
}
