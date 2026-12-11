// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What CPython refuses after its grammar has read a text, which `rustpython-parser` reads.
//!
//! CPython's parser accepts a place in a text only for the kinds of expression its grammar names there. An assignment takes
//! `star_targets` and not any expression, `del` takes `del_targets`, an augmented assignment takes one name, attribute or
//! subscript, a call takes its positional arguments before its keywords, and a name holds only the characters Python calls
//! an identifier. The parser this crate uses reads an expression first and a target after, so it reads some texts CPython
//! calls `SyntaxError`. A text such as `1 = x` would then read here as an edit that changes a comment and nothing else, and
//! read `comment` and `true`, where Python cannot parse it and reads `code` and `false`. This pass walks the tree `ast.parse`
//! would have built and refuses each of those places, in CPython's words. The grammar is `Grammar/python.gram` of Python 3.12.
//!
//! The tree does not keep a parenthesis, and CPython tells a few places apart by one (`(a).b: int` is refused where
//! `a.b: int` is not), so those read the text at the node's start. What the parser already refuses is not checked again: a
//! starred expression where the grammar lists none, an assignment expression to anything but a name, and a name with a
//! character no lexer reads. `tests/test_pyast_validate.rs` holds a row for each, and a check no row needs is removed.

use super::convert::Lines;
use std::collections::BTreeMap;

use rustpython_parser::lexer::lex_starts_at;
use rustpython_parser::text_size::TextSize;
use rustpython_parser::{Mode, Tok};

use super::identifier_tables::{CONTINUE, START};
use super::{Constant, Field, NodeId, ParseError, Tree};

/// Where a starred expression may stand: the kind of the node that holds it and the field it is in. A call's arguments,
/// the elements of a display, and the places the grammar gives `star_expressions` or `star_targets`.
const STARRED_PLACES: [(&str, &str); 20] = [
    ("Tuple", "elts"),
    ("List", "elts"),
    ("Set", "elts"),
    ("Call", "args"),
    ("ClassDef", "bases"),
    ("Assign", "targets"),
    ("Assign", "value"),
    ("AugAssign", "value"),
    ("AnnAssign", "value"),
    ("Return", "value"),
    ("For", "iter"),
    ("AsyncFor", "iter"),
    ("For", "target"),
    ("AsyncFor", "target"),
    ("comprehension", "target"),
    ("withitem", "optional_vars"),
    ("Yield", "value"),
    ("Expr", "value"),
    ("FormattedValue", "value"),
    ("Subscript", "slice"),
];

struct Check<'a> {
    /// The offset of each opening parenthesis and of its closing one.
    pairs: BTreeMap<usize, usize>,
    tree: &'a Tree,
    text: &'a str,
    lines: Lines,
    parents: Vec<Option<(NodeId, &'static str)>>,
}

fn refuse<T>(message: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError(message.into()))
}

/// Refuse a tree that CPython's grammar would not have built.
pub(super) fn validate(tree: &Tree, text: &str) -> Result<(), ParseError> {
    let mut parents = vec![None; tree.nodes.len()];
    for (id, node) in tree.nodes.iter().enumerate() {
        for (name, field) in &node.fields {
            let held: Vec<NodeId> = match field {
                Field::Node(child) => vec![*child],
                Field::OptionalNode(child) => child.iter().copied().collect(),
                Field::Nodes(children) => children.clone(),
                Field::OptionalNodes(children) => children.iter().flatten().copied().collect(),
                _ => Vec::new(),
            };
            for child in held {
                parents[child] = Some((id, *name));
            }
        }
    }
    token_rules(text)?;
    // the names inside an f-string are not tokens of the text, so every name the tree holds is looked at too
    for node in &tree.nodes {
        for (_, field) in &node.fields {
            let bad = match field {
                Field::Text(name) => !is_identifier(name),
                Field::OptionalText(Some(name)) => !is_identifier(name),
                Field::Texts(names) => names.iter().any(|name| !is_identifier(name)),
                _ => false,
            };
            if bad {
                return refuse("invalid character in identifier");
            }
        }
    }
    let check = Check { pairs: parenthesis_pairs(text), tree, text, lines: Lines::new(text), parents };
    for id in 0..tree.nodes.len() {
        check.node(id)?;
    }
    Ok(())
}

/// The offset of each opening parenthesis of the text and of the one that closes it.
fn parenthesis_pairs(text: &str) -> BTreeMap<usize, usize> {
    let (mut open, mut pairs) = (Vec::new(), BTreeMap::new());
    for (token, range) in lex_starts_at(text, Mode::Module, TextSize::default()).map_while(Result::ok) {
        match token {
            Tok::Lpar => open.push(range.start().to_usize()),
            Tok::Rpar => {
                if let Some(start) = open.pop() {
                    pairs.insert(start, range.start().to_usize());
                }
            }
            _ => {}
        }
    }
    pairs
}

/// A statement that starts after a line that holds only a backslash, with the line it joins indented, is indented by that line
/// in CPython (the first backslash of the indentation fixes its level, and a backslash in the first column fixes none), and
/// the Rust lexer reads the statement at the level of the backslash. So the two nest the statement differently, or CPython
/// refuses it (`x = 1`, then `\`, then `    y = 2`), and the text is refused here. It is the restrictive side for the few texts
/// of the kind CPython reads (the continuation line in the block's own level).
fn indented_after_a_line_continuation(text: &str, tokens: &[(Tok, usize, usize)]) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(found) = text[at..].find("\\\n").or_else(|| text[at..].find("\\\r")) {
        let place = at + found;
        at = place + 1;
        let first_column = place == 0 || bytes[place - 1] == b'\n' || bytes[place - 1] == b'\r';
        if !first_column {
            continue;
        }
        // it is not part of a string or a bracket, and the statement before it has ended (this lexer gives no token for a comment)
        let before = tokens.partition_point(|(_, start, _)| *start < place);
        let inside = before > 0 && tokens[before - 1].2 > place;
        let depth: isize = tokens[..before].iter().map(|(token, _, _)| match token {
            Tok::Lpar | Tok::Lsqb | Tok::Lbrace => 1,
            Tok::Rpar | Tok::Rsqb | Tok::Rbrace => -1,
            _ => 0,
        }).sum();
        let ended = before == 0 || matches!(tokens[before - 1].0, Tok::Newline | Tok::Indent | Tok::Dedent);
        let next = text[place..].find(['\n', '\r']).map(|end| place + end + 1 + usize::from(bytes[place + end] == b'\r' && bytes.get(place + end + 1) == Some(&b'\n')));
        let indented = next.and_then(|line| bytes.get(line)).is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\x0c'));
        if !inside && depth == 0 && ended && indented {
            return true;
        }
    }
    false
}

/// Whether a word holds only the characters Python lets an identifier hold (`str.isidentifier`). The ASCII ones are the lexer's,
/// and every other is looked up in the table written from the running Python (`gen_identifier_chars_rs.py`).
fn is_identifier(word: &str) -> bool {
    let inside = |table: &[(u32, u32)], character: char| {
        let at = u32::from(character);
        table.binary_search_by(|(low, high)| if at < *low { std::cmp::Ordering::Greater } else if at > *high { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }).is_ok()
    };
    word.chars().enumerate().all(|(place, character)| character.is_ascii() || inside(if place == 0 { &START } else { &CONTINUE }, character))
}

/// Whether the text right after a number continues it as a word, which CPython's tokenizer refuses (`1as`, `1e3from`), unless the
/// word is one that may follow a number in code that runs (`1if x else y`, which only warns): `and`, `else`, `for`, `if`,
/// `in`, `is`, `not` and `or`. It looks at the first letters only, as the tokenizer does.
fn number_runs_into_a_word(after: &[u8]) -> bool {
    let Some(first) = after.first().copied() else { return false };
    if !(first.is_ascii_alphanumeric() || first == b'_' || first >= 128) {
        return false;
    }
    let follows = |word: &[u8]| after.starts_with(word);
    let allowed = match first {
        b'a' => follows(b"and"),
        b'e' => follows(b"else"),
        b'f' => follows(b"for"),
        b'i' => matches!(after.get(1), Some(b'f' | b'n' | b's')),
        b'o' => follows(b"or"),
        b'n' => follows(b"not"),
        _ => false,
    };
    !allowed
}

/// Two things of a parameter list the tree cannot show. `*, **kwargs` has a bare `*` with no keyword only parameter after it,
/// which the grammar refuses and which reads as `**kwargs` alone. No valid text holds a `*` and a `,` before a `**`. And a `**`
/// with no name after it reads as no parameter at all.
fn token_rules(text: &str) -> Result<(), ParseError> {
    // the lexer may go on giving errors for ever on a text it cannot finish, so the walk stops at the first (the parse says what it was)
    let lexed: Vec<(Tok, usize, usize)> = lex_starts_at(text, Mode::Module, TextSize::default()).map_while(Result::ok).map(|(token, range)| (token, range.start().to_usize(), range.end().to_usize())).collect();
    if indented_after_a_line_continuation(text, &lexed) {
        return refuse("unexpected indent");
    }
    for (token, _, end) in &lexed {
        if matches!(token, Tok::Int { .. } | Tok::Float { .. } | Tok::Complex { .. }) && number_runs_into_a_word(&text.as_bytes()[*end..]) {
            return refuse("invalid decimal literal");
        }
    }
    let tokens: Vec<Tok> = lexed.into_iter().map(|(token, _, _)| token).collect();
    if tokens.windows(3).any(|window| matches!(window, [Tok::Star, Tok::Comma, Tok::DoubleStar])) {
        return refuse("named arguments must follow bare *");
    }
    // `**` with no name after it (`def f(**)`), which no other place reads either
    if tokens.windows(2).any(|window| matches!(window, [Tok::DoubleStar, Tok::Rpar | Tok::Colon | Tok::Comma])) {
        return refuse("invalid syntax");
    }
    Ok(())
}

/// CPython's name for a kind of expression, as its messages give it.
fn expression_name(kind: &str) -> &'static str {
    match kind {
        "Constant" => "literal",
        "Call" => "function call",
        "Attribute" => "attribute",
        "Subscript" => "subscript",
        "Starred" => "starred",
        "Name" => "name",
        "List" => "list",
        "Tuple" => "tuple",
        "Lambda" => "lambda",
        "BoolOp" | "BinOp" | "UnaryOp" => "expression",
        "GeneratorExp" => "generator expression",
        "Yield" | "YieldFrom" => "yield expression",
        "Await" => "await expression",
        "ListComp" => "list comprehension",
        "SetComp" => "set comprehension",
        "DictComp" => "dict comprehension",
        "Dict" => "dict literal",
        "Set" => "set display",
        "JoinedStr" | "FormattedValue" => "f-string expression",
        "Compare" => "comparison",
        "IfExp" => "conditional expression",
        "NamedExpr" => "named expression",
        _ => "expression",
    }
}

impl Check<'_> {
    fn node(&self, id: NodeId) -> Result<(), ParseError> {
        let tree = self.tree;
        match tree.kind(id) {
            "Assign" => tree.list(id, "targets").into_iter().try_for_each(|target| self.star_target(target, true, "assign to")),
            "AugAssign" => self.augmented_target(tree.child(id, "target")),
            "AnnAssign" => self.annotated_target(tree.child(id, "target")),
            "Delete" => tree.list(id, "targets").into_iter().try_for_each(|target| self.delete_target(target)),
            "For" | "AsyncFor" => tree.child(id, "target").map_or(Ok(()), |target| self.star_target(target, true, "assign to")),
            "comprehension" => tree.child(id, "target").map_or(Ok(()), |target| self.star_target(target, true, "assign to")),
            "withitem" => tree.child(id, "optional_vars").map_or(Ok(()), |target| self.star_target(target, true, "assign to")),
            "FormattedValue" => match tree.child(id, "value") {
                // `f'{a for a in b}'` is refused and `f'{(a for a in b)}'` is not, and only the parenthesis tells them apart
                Some(value) if tree.kind(value) == "GeneratorExp" && !self.group_closes_at_end(value) => refuse("f-string: expecting '=', or '!', or ':', or '}'"),
                // a field of only a comment (`{#a` and a line end) is read by the f-string parser as `()`, whose start is the brace
                Some(value) if tree.kind(value) == "Tuple" && tree.list(value, "elts").is_empty() && self.start(value).and_then(|at| self.text.as_bytes().get(at)) != Some(&b'(') => refuse("f-string: valid expression required before '}'"),
                _ => Ok(()),
            },
            "Call" => self.arguments(id, "args"),
            "ClassDef" => self.arguments(id, "bases"),
            "Starred" => self.starred_place(id),
            "MatchStar" => self.star_pattern(id),
            "MatchClass" => match tree.child(id, "cls") {
                Some(class) if self.rooted_at_wildcard(class) => refuse("invalid syntax"),
                _ => Ok(()),
            },
            "MatchMapping" => match tree.text(id, "rest") {
                Some("_") => refuse("invalid syntax"),
                _ => Ok(()),
            },
            "MatchValue" => match tree.child(id, "value") {
                Some(value) if self.rooted_at_wildcard(value) => refuse("invalid syntax"),
                Some(value) => self.complex_literal(value),
                None => Ok(()),
            },
            _ => Ok(()),
        }
    }

    /// `star_targets`: a name, an attribute, a subscript, or a tuple or list of them, with one starred at each level. A starred
    /// target is a target of the one it holds (`*a`), which is not itself starred.
    fn star_target(&self, id: NodeId, starred_allowed: bool, verb: &str) -> Result<(), ParseError> {
        let tree = self.tree;
        match tree.kind(id) {
            "Name" | "Attribute" | "Subscript" => Ok(()),
            "Tuple" | "List" => tree.list(id, "elts").into_iter().try_for_each(|element| self.star_target(element, true, verb)),
            "Starred" if starred_allowed => match tree.child(id, "value") {
                Some(value) if tree.kind(value) == "Starred" => refuse("cannot use starred expression here"),
                Some(value) => self.star_target(value, false, verb),
                None => Ok(()),
            },
            "Starred" => refuse("cannot use starred expression here"),
            other => refuse(format!("cannot {verb} {}", expression_name(other))),
        }
    }

    /// `del_targets`: a name, an attribute, a subscript, or a tuple or list of them.
    fn delete_target(&self, id: NodeId) -> Result<(), ParseError> {
        let tree = self.tree;
        match tree.kind(id) {
            "Name" | "Attribute" | "Subscript" => Ok(()),
            "Tuple" | "List" => tree.list(id, "elts").into_iter().try_for_each(|element| self.delete_target(element)),
            other => refuse(format!("cannot delete {}", expression_name(other))),
        }
    }

    /// `single_target` of an augmented assignment.
    fn augmented_target(&self, target: Option<NodeId>) -> Result<(), ParseError> {
        match target.map(|id| self.tree.kind(id)) {
            Some("Name" | "Attribute" | "Subscript") | None => Ok(()),
            Some(other) => refuse(format!("'{}' is an illegal expression for augmented assignment", expression_name(other))),
        }
    }

    /// The target of an annotated assignment: a name, an attribute or a subscript. An attribute or subscript of a
    /// parenthesized expression (`(a).b: int`) is refused here, though an assignment takes it, since the grammar reads
    /// the group's first parenthesis as the start of `(single_target)`.
    fn annotated_target(&self, target: Option<NodeId>) -> Result<(), ParseError> {
        let tree = self.tree;
        match target.map(|id| tree.kind(id)) {
            Some("Attribute" | "Subscript") => {
                let target = target.unwrap_or_default();
                let mut base = target;
                while let Some(inner) = ["value", "func"].iter().find_map(|name| tree.child(base, name)).filter(|_| matches!(tree.kind(base), "Attribute" | "Subscript" | "Call")) {
                    base = inner;
                }
                if base != target && self.before(base) == Some(b'(') && self.start(base) != self.start(target) {
                    return refuse("illegal target for annotation");
                }
                Ok(())
            }
            Some("Name") | None => Ok(()),
            Some(other @ ("Tuple" | "List")) => refuse(format!("only single target (not {}) can be annotated", expression_name(other))),
            Some(_) => refuse("illegal target for annotation"),
        }
    }

    /// The byte offset in the text of a node's start.
    fn start(&self, id: NodeId) -> Option<usize> {
        let (line, column) = (self.tree.line(id)?, self.tree.column(id)?);
        Some(self.lines.offset(line, column)).filter(|at| *at <= self.text.len())
    }

    /// The byte offset in the text of a node's end.
    fn end(&self, id: NodeId) -> Option<usize> {
        let (line, column) = (self.tree.end_line(id)?, self.tree.position_end_column(id)?);
        Some(self.lines.offset(line, column)).filter(|at| *at <= self.text.len())
    }

    /// Whether a node is a parenthesized expression whose parentheses are its own (a generator expression, a tuple, a group).
    fn parenthesized(&self, id: NodeId) -> bool {
        match (self.start(id), self.end(id)) {
            (Some(start), Some(end)) => end > 0 && self.pairs.get(&start) == Some(&(end - 1)),
            _ => false,
        }
    }

    /// Whether the first character of a node is a parenthesis that closes at the node's last character, counting the
    /// parentheses of the text between them (the tokens of an f-string are not the text's, so the pairs do not hold them).
    fn group_closes_at_end(&self, id: NodeId) -> bool {
        let (Some(start), Some(end)) = (self.start(id), self.end(id)) else { return false };
        let bytes = self.text.as_bytes();
        if end == 0 || bytes.get(start) != Some(&b'(') || bytes.get(end - 1) != Some(&b')') {
            return false;
        }
        let mut depth = 0usize;
        for (at, byte) in bytes[start..end].iter().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return start + at + 1 == end;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// The offset of the last character before the node that is not a space, a tab or a line end, and the character.
    fn before_at(&self, id: NodeId) -> Option<(usize, u8)> {
        let at = self.start(id)?;
        self.text.as_bytes()[..at].iter().enumerate().rev().map(|(offset, byte)| (offset, *byte)).find(|(_, byte)| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'\\'))
    }

    fn before(&self, id: NodeId) -> Option<u8> {
        self.before_at(id).map(|(_, byte)| byte)
    }

    /// A starred expression stands where the grammar lists one (the parser refuses a parenthesized one, `(*a) = 1`, itself).
    fn starred_place(&self, id: NodeId) -> Result<(), ParseError> {
        let Some((parent, field)) = self.parents[id] else { return refuse("can't use starred expression here") };
        let place = (self.tree.kind(parent), field);
        if !STARRED_PLACES.contains(&place) {
            return refuse("can't use starred expression here");
        }
        Ok(())
    }

    /// `star_pattern` stands as an element of a sequence pattern (`[*rest]`, `*rest, last`) and nowhere else: not alone, not in
    /// an alternative, not as a mapping value or the argument of a class pattern.
    fn star_pattern(&self, id: NodeId) -> Result<(), ParseError> {
        match self.parents[id] {
            // a parenthesis that is not the sequence's own groups the star, which the grammar does not allow (`case [(*a)]`)
            Some((parent, "patterns")) if self.tree.kind(parent) == "MatchSequence" => match self.before_at(id) {
                Some((at, b'(')) if self.start(parent) != Some(at) => refuse("invalid syntax"),
                _ => Ok(()),
            },
            _ => refuse("invalid syntax"),
        }
    }

    /// Whether a name or a dotted name starts at `_`, which a pattern reads as the wildcard and never as a name to look up: `_.a` and
    /// `_()` are refused, where `a._` is read.
    fn rooted_at_wildcard(&self, id: NodeId) -> bool {
        let mut at = id;
        while self.tree.kind(at) == "Attribute" {
            match self.tree.child(at, "value") {
                Some(inner) => at = inner,
                None => return false,
            }
        }
        self.tree.kind(at) == "Name" && self.tree.text(at, "id") == Some("_")
    }

    /// The value of a literal pattern. Only a sum or difference spells a complex number: a real number on the left
    /// and an imaginary one on the right.
    fn complex_literal(&self, value: NodeId) -> Result<(), ParseError> {
        let tree = self.tree;
        if tree.kind(value) != "BinOp" {
            return Ok(());
        }
        let number = |id: Option<NodeId>, imaginary: bool| -> bool {
            let Some(mut id) = id else { return false };
            if !imaginary && tree.kind(id) == "UnaryOp" && tree.word(id, "op") == Some("USub") {
                match tree.child(id, "operand") {
                    Some(operand) => id = operand,
                    None => return false,
                }
            }
            let literal = tree.kind(id) == "Constant";
            literal && matches!(tree.constant(id), Some(Constant::Complex(_))) == imaginary && (imaginary || matches!(tree.constant(id), Some(Constant::Int(_) | Constant::Float(_))))
        };
        if !matches!(tree.word(value, "op"), Some("Add" | "Sub")) {
            return refuse("invalid syntax");
        }
        if !number(tree.child(value, "left"), false) {
            return refuse("real number required in complex literal");
        }
        if !number(tree.child(value, "right"), true) {
            return refuse("imaginary number required in complex literal");
        }
        Ok(())
    }

    /// The arguments of a call or the bases of a class, which the grammar reads in order: positional arguments and
    /// `*iterables`, then keywords and `*iterables`, then keywords and `**mappings`. A `**mapping` ends the `*iterables`, and
    /// the first keyword ends the positional arguments. A class holds no generator expression of its own, and a call holds
    /// one unparenthesized only as its one argument.
    fn arguments(&self, id: NodeId, positional: &str) -> Result<(), ParseError> {
        let tree = self.tree;
        let (is_class, count) = (tree.kind(id) == "ClassDef", tree.list(id, positional).len() + tree.list(id, "keywords").len());
        // (offset, kind): 0 positional, 1 `*iterable`, 2 keyword, 3 `**mapping`
        let mut order: Vec<(usize, u8)> = Vec::new();
        for argument in tree.list(id, positional) {
            let at = self.start(argument).unwrap_or(0);
            if tree.kind(argument) == "GeneratorExp" && (is_class || count > 1) && !self.parenthesized(argument) {
                return refuse(if is_class { "invalid syntax" } else { "Generator expression must be parenthesized" });
            }
            // a call's one generator expression is placed at the call's own parentheses, and a comma before the last of them
            // makes it an argument among others, which the grammar does not read
            if !is_class && count == 1 && tree.kind(argument) == "GeneratorExp" && self.end(argument).is_some_and(|end| self.text.as_bytes()[..end - 1].iter().rev().find(|byte| !byte.is_ascii_whitespace()) == Some(&b',')) {
                return refuse("Generator expression must be parenthesized");
            }
            order.push((at, if tree.kind(argument) == "Starred" { 1 } else { 0 }));
        }
        for keyword in tree.list(id, "keywords") {
            order.push((self.start(keyword).unwrap_or(0), if tree.text(keyword, "arg").is_some() { 2 } else { 3 }));
        }
        order.sort();
        let (mut keyword_seen, mut mapping_seen) = (false, false);
        for (_, kind) in order {
            match kind {
                0 if mapping_seen => return refuse("positional argument follows keyword argument unpacking"),
                0 if keyword_seen => return refuse("positional argument follows keyword argument"),
                1 if mapping_seen => return refuse("iterable argument unpacking follows keyword argument unpacking"),
                2 => keyword_seen = true,
                3 => mapping_seen = true,
                _ => {}
            }
        }
        Ok(())
    }
}
