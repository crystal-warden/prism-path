// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Parsing a text and building the tree of [`super::Tree`] from what `rustpython-parser` gives.
//!
//! The parser's own tree differs from `ast` in small ways that the reading would feel. Its arguments hold each default
//! beside its argument, where `ast` keeps `defaults` and `kw_defaults` lists. Its line and column are byte offsets into the
//! text, where `ast` counts lines at `\n`, `\r\n` and `\r` and columns in UTF-8 bytes of the line. This module rebuilds
//! the `ast` shape.

use std::collections::BTreeMap;

use rustpython_parser::ast::{self, Ranged};
use rustpython_parser::lexer::lex_starts_at;
use rustpython_parser::text_size::{TextRange, TextSize};
use rustpython_parser::{Mode, Parse, Tok};

use super::validate::validate;
use super::fstring::{joined_parts, Part, StringToken};
use super::{Constant, Field, Node, NodeId, ParseError, Position, Tree};

/// The start of each line of a text, with a line ended by `\n`, `\r\n` or `\r` (what the tokenizer counts).
pub(super) struct Lines {
    starts: Vec<usize>,
}

impl Lines {
    pub(super) fn new(text: &str) -> Lines {
        let bytes = text.as_bytes();
        let mut starts = vec![0];
        let mut at = 0;
        while at < bytes.len() {
            match bytes[at] {
                b'\n' => starts.push(at + 1),
                b'\r' => {
                    if bytes.get(at + 1) == Some(&b'\n') {
                        at += 1;
                    }
                    starts.push(at + 1);
                }
                _ => {}
            }
            at += 1;
        }
        Lines { starts }
    }

    /// The offset of a 1 based line and a byte column.
    pub(super) fn offset(&self, line: usize, column: usize) -> usize {
        self.starts[line - 1] + column
    }

    /// The 1 based line and the byte column of an offset.
    fn place(&self, offset: usize) -> (usize, usize) {
        let line = match self.starts.binary_search(&offset) {
            Ok(found) => found,
            Err(after) => after - 1,
        };
        (line + 1, offset - self.starts[line])
    }
}

type Fields = Vec<(&'static str, Field)>;

struct Builder {
    nodes: Vec<Node>,
    lines: Lines,
    /// Every parenthesis and bracket of the text as (start, end, opens), in order. A call whose only argument is a
    /// generator expression is read from these (`call_genexp_range`).
    brackets: BTreeMap<usize, (usize, bool)>,
    /// Every string token of the text, in order (`place_joined`).
    strings: BTreeMap<usize, StringToken>,
    text: String,
    /// The f-strings built, with their spans, and the generator expressions that are the only argument of a call, with the
    /// call's span. Both are placed once the whole tree is built (`finish`), since the tokens of a string written inside
    /// a field are not known until the string around it is read.
    joined: Vec<(NodeId, TextRange)>,
    generators: Vec<(NodeId, TextRange)>,
    depth: usize,
    too_deep: bool,
}

/// Whether the text spells a surrogate code point by an escape (`\ud800` to `\udfff`, `\U0000d800` to `\U0000dfff`), which
/// Python keeps in a `str` and the parser, which makes a Rust `String`, turns into U+FFFD.
fn spells_a_surrogate(text: &str) -> bool {
    let bytes = text.as_bytes();
    let hex = |at: usize, count: usize| bytes.get(at..at + count).is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit));
    (0..bytes.len()).any(|at| {
        bytes[at] == b'\\'
            && match bytes.get(at + 1) {
                Some(b'u') => hex(at + 2, 4) && matches!(bytes[at + 2], b'd' | b'D') && matches!(bytes[at + 3], b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F'),
                Some(b'U') => hex(at + 2, 8) && bytes[at + 2..at + 6].iter().all(|digit| *digit == b'0') && matches!(bytes[at + 6], b'd' | b'D') && matches!(bytes[at + 7], b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F'),
                _ => false,
            }
    })
}

/// Parse a module. Anything the parser refuses is an error carrying its message. A text Python reads and this parser cannot
/// read exactly is refused too, so it is never read as something else: a null byte, a surrogate spelled by an escape in a
/// string, and a tree nested deeper than Python's own limit.
pub fn parse(text: &str) -> Result<Tree, ParseError> {
    if text.contains('\0') {
        return Err(ParseError("source code string cannot contain null bytes".to_string()));
    }
    if text.starts_with('\u{feff}') {
        // as `ast.parse` of a `str` reads it: a byte order mark is not a character a program may start with
        return Err(ParseError("invalid non-printable character U+FEFF".to_string()));
    }
    let tree = parse_text(text)?;
    validate(&tree, text)?;
    let replaced = tree.nodes.iter().any(|node| node.fields.iter().any(|(_, field)| matches!(field, Field::Constant(Constant::Text(found)) if found.contains('\u{FFFD}'))));
    if replaced && spells_a_surrogate(text) {
        return Err(ParseError("a string holds a surrogate code point, which this parser cannot keep".to_string()));
    }
    Ok(tree)
}

/// How deep Python lets a tree grow before `ast.parse` gives up with a `RecursionError`, which is a text that does not parse.
const MAX_TREE_DEPTH: usize = 9995;
/// CPython's limits on nested brackets and on indentation levels (`MAXLEVEL` and `MAXINDENT` of its tokenizer).
const MAX_BRACKET_DEPTH: usize = 200;
const MAX_INDENT_LEVELS: usize = 100;
/// The stack the parse runs on. A tree as deep as Python reads is read by code that recurses once for each level, and a
/// thread's default stack is too small for it, so the reading would end the process.
const PARSE_STACK_BYTES: usize = 512 * 1024 * 1024;

/// Run `work` on a thread with a stack deep enough for a tree as deep as Python reads. A thread that cannot be made, or
/// work that panics, is an error and never a crash, which is how a text that cannot be read is told from one that can.
pub fn on_large_stack<T: Send>(work: impl FnOnce() -> T + Send) -> Result<T, ParseError> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(PARSE_STACK_BYTES)
            .spawn_scoped(scope, work)
            .map_err(|error| ParseError(error.to_string()))?
            .join()
            .map_err(|_| ParseError("the reading failed".to_string()))
    })
}

fn parse_text(text: &str) -> Result<Tree, ParseError> {
    on_large_stack(|| parse_on_this_thread(text))?
}

/// The limits of CPython's tokenizer, read from the tokens: nesting of brackets and levels of indentation.
// A lexer that meets an error may go on to give errors for ever, so the walk stops at the first one (the parse says what it was).
fn check_token_limits(text: &str) -> Result<(), ParseError> {
    let (mut brackets, mut indents) = (0usize, 0usize);
    for (token, _) in lex_starts_at(text, Mode::Module, TextSize::default()).map_while(Result::ok) {
        match token {
            Tok::Lpar | Tok::Lsqb | Tok::Lbrace => {
                brackets += 1;
                if brackets > MAX_BRACKET_DEPTH {
                    return Err(ParseError("too many nested parentheses".to_string()));
                }
            }
            Tok::Rpar | Tok::Rsqb | Tok::Rbrace => brackets = brackets.saturating_sub(1),
            Tok::Indent => {
                indents += 1;
                if indents >= MAX_INDENT_LEVELS {
                    return Err(ParseError("too many levels of indentation".to_string()));
                }
            }
            Tok::Dedent => indents = indents.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn parse_on_this_thread(text: &str) -> Result<Tree, ParseError> {
    check_token_limits(text)?;
    let module = ast::ModModule::parse(text, "<edit>").map_err(|error| ParseError(error.to_string()))?;
    let mut builder =
        Builder { nodes: Vec::new(), lines: Lines::new(text), brackets: BTreeMap::new(), strings: BTreeMap::new(), text: text.to_string(), joined: Vec::new(), generators: Vec::new(), depth: 0, too_deep: false };
    builder.read_tokens(text, 0);
    let body: Vec<NodeId> = module.body.iter().map(|statement| builder.statement(statement)).collect();
    if builder.too_deep {
        return Err(ParseError("maximum recursion depth exceeded during ast construction".to_string()));
    }
    builder.finish();
    let root = builder.add("Module", None, vec![("body", Field::Nodes(body)), ("type_ignores", Field::Nodes(Vec::new()))]);
    Ok(Tree { nodes: builder.nodes, root })
}

fn expression_context(context: &ast::ExprContext) -> Field {
    Field::Word(match context {
        ast::ExprContext::Load => "Load",
        ast::ExprContext::Store => "Store",
        ast::ExprContext::Del => "Del",
    })
}

fn operator_word(operator: &ast::Operator) -> &'static str {
    use ast::Operator::*;
    match operator {
        Add => "Add",
        Sub => "Sub",
        Mult => "Mult",
        MatMult => "MatMult",
        Div => "Div",
        Mod => "Mod",
        Pow => "Pow",
        LShift => "LShift",
        RShift => "RShift",
        BitOr => "BitOr",
        BitXor => "BitXor",
        BitAnd => "BitAnd",
        FloorDiv => "FloorDiv",
    }
}

fn comparison_word(operator: &ast::CmpOp) -> &'static str {
    use ast::CmpOp::*;
    match operator {
        Eq => "Eq",
        NotEq => "NotEq",
        Lt => "Lt",
        LtE => "LtE",
        Gt => "Gt",
        GtE => "GtE",
        Is => "Is",
        IsNot => "IsNot",
        In => "In",
        NotIn => "NotIn",
    }
}

fn constant_of(value: &ast::Constant) -> Constant {
    match value {
        ast::Constant::None => Constant::None,
        ast::Constant::Bool(flag) => Constant::Bool(*flag),
        ast::Constant::Str(text) => Constant::Text(text.clone()),
        ast::Constant::Bytes(bytes) => Constant::Bytes(bytes.clone()),
        ast::Constant::Int(number) => Constant::Int(number.to_string()),
        ast::Constant::Float(number) => Constant::Float(*number),
        ast::Constant::Complex { imag, .. } => Constant::Complex(*imag),
        ast::Constant::Ellipsis => Constant::Ellipsis,
        // the parser never builds a tuple constant from source
        ast::Constant::Tuple(_) => Constant::None,
    }
}

impl Builder {
    fn add(&mut self, kind: &'static str, range: Option<TextRange>, fields: Fields) -> NodeId {
        let position = range.map(|span| {
            let (line, column) = self.lines.place(span.start().to_usize());
            let (end_line, end_column) = self.lines.place(span.end().to_usize());
            Position { line, column, end_line, end_column }
        });
        self.nodes.push(Node { kind, position, fields });
        self.nodes.len() - 1
    }

    /// Remember the parentheses and strings of a piece of the text that starts at `offset`.
    fn read_tokens(&mut self, piece: &str, offset: usize) {
        for (token, range) in lex_starts_at(piece, Mode::Module, TextSize::try_from(offset).unwrap_or_default()).map_while(Result::ok) {
            let (start, end) = (range.start().to_usize(), range.end().to_usize());
            match token {
                Tok::Lpar => {
                    self.brackets.insert(start, (end, true));
                }
                Tok::Rpar => {
                    self.brackets.insert(start, (end, false));
                }
                Tok::String { .. } => {
                    self.strings.insert(start, StringToken { start, end });
                }
                _ => {}
            }
        }
    }

    /// Whether the text from `start` to `end` is one parenthesized group, `( ... )` with the first parenthesis closed by the last.
    fn wrapped_in_parentheses(&self, start: usize, end: usize) -> bool {
        if !self.brackets.get(&start).is_some_and(|(_, opens)| *opens) {
            return false;
        }
        let mut depth = 0usize;
        for (_, (bracket_end, opens)) in self.brackets.range(start..) {
            depth = if *opens { depth + 1 } else { depth.saturating_sub(1) };
            if depth == 0 {
                return *bracket_end == end;
            }
        }
        false
    }

    /// Place what could not be placed while the tree was being built: the parts of each f-string, outermost first, and
    /// the span of each generator expression that is the only argument of a call, which CPython gives the call's own
    /// parentheses and the parser leaves out. One with parentheses of its own keeps them.
    fn finish(&mut self) {
        for (id, span) in std::mem::take(&mut self.joined).into_iter().rev() {
            self.place_joined(id, span);
        }
        for (id, call) in std::mem::take(&mut self.generators) {
            let Some(position) = self.nodes[id].position else { continue };
            let start = self.lines.offset(position.line, position.column);
            let end = self.lines.offset(position.end_line, position.end_column);
            if self.wrapped_in_parentheses(start, end) {
                continue;
            }
            let Some((open, _)) = self.brackets.range(..start).rev().find(|(_, (_, opens))| *opens) else { continue };
            self.set_span(id, *open, call.end().to_usize());
        }
    }

    fn set_span(&mut self, id: NodeId, start: usize, end: usize) {
        let (line, column) = self.lines.place(start);
        let (end_line, end_column) = self.lines.place(end);
        self.nodes[id].position = Some(Position { line, column, end_line, end_column });
    }

    /// Give the parts of an f-string the spans CPython gives them (`fstring.rs`).
    fn place_joined(&mut self, id: NodeId, span: TextRange) {
        let (start, end) = (span.start().to_usize(), span.end().to_usize());
        let tokens: Vec<StringToken> = self.strings.range(start..).map(|(_, token)| *token).take_while(|token| token.end <= end).collect();
        let parts = joined_parts(&self.text, &tokens);
        self.place_parts(id, &parts, None);
    }

    /// Assign each value of a joined string the span of the part in the same place. A value the parts do not match is left
    /// as the parser had it. `closing` is where a specification ends, where CPython puts an empty run after its last field.
    fn place_parts(&mut self, owner: NodeId, parts: &[Part], closing: Option<usize>) {
        let values = match &self.nodes[owner].fields[0].1 {
            Field::Nodes(found) => found.clone(),
            _ => return,
        };
        for (value, part) in values.iter().zip(parts) {
            match (self.nodes[*value].kind, part) {
                ("Constant", Part::Text { start, end }) => self.set_span(*value, *start, *end),
                ("FormattedValue", Part::Field { start, end, expression_end, specification }) => {
                    self.set_span(*value, *start, *end);
                    let expression = self.text[start + 1..*expression_end].to_string();
                    self.read_tokens(&expression, start + 1);
                    let specification_node = self.nodes[*value].fields.iter().find(|(name, _)| *name == "format_spec").and_then(|(_, field)| match field {
                        Field::OptionalNode(found) => *found,
                        _ => None,
                    });
                    if let (Some(node), Some(found)) = (specification_node, specification) {
                        self.set_span(node, found.start, found.end);
                        self.place_parts(node, &found.parts, Some(found.end));
                    }
                }
                _ => return,
            }
        }
        // CPython ends a specification that ends with a field with an empty run of text
        if let (Some(end), Some(Part::Field { .. })) = (closing, parts.last()) {
            if values.len() == parts.len() {
                let empty = self.add("Constant", None, vec![("value", Field::Constant(Constant::Text(String::new()))), ("kind", Field::OptionalText(None))]);
                self.set_span(empty, end, end);
                if let Field::Nodes(found) = &mut self.nodes[owner].fields[0].1 {
                    found.push(empty);
                }
            }
        }
    }

    fn expressions(&mut self, items: &[ast::Expr]) -> Field {
        Field::Nodes(items.iter().map(|item| self.expression(item)).collect())
    }

    fn statements(&mut self, items: &[ast::Stmt]) -> Field {
        Field::Nodes(items.iter().map(|item| self.statement(item)).collect())
    }

    fn optional_expression(&mut self, item: &Option<Box<ast::Expr>>) -> Field {
        Field::OptionalNode(item.as_ref().map(|inner| self.expression(inner)))
    }

    fn names(items: &[ast::Identifier]) -> Field {
        Field::Texts(items.iter().map(|name| name.to_string()).collect())
    }

    fn optional_name(item: &Option<ast::Identifier>) -> Field {
        Field::OptionalText(item.as_ref().map(|name| name.to_string()))
    }

    fn type_parameters(&mut self, items: &[ast::TypeParam]) -> Field {
        let mut found = Vec::new();
        for item in items {
            let id = match item {
                ast::TypeParam::TypeVar(inner) => {
                    let bound = self.optional_expression(&inner.bound);
                    self.add("TypeVar", Some(inner.range), vec![("name", Field::Text(inner.name.to_string())), ("bound", bound)])
                }
                ast::TypeParam::ParamSpec(inner) => self.add("ParamSpec", Some(inner.range), vec![("name", Field::Text(inner.name.to_string()))]),
                ast::TypeParam::TypeVarTuple(inner) => self.add("TypeVarTuple", Some(inner.range), vec![("name", Field::Text(inner.name.to_string()))]),
            };
            found.push(id);
        }
        Field::Nodes(found)
    }

    fn argument(&mut self, item: &ast::Arg) -> NodeId {
        let annotation = self.optional_expression(&item.annotation);
        let comment = Field::OptionalText(item.type_comment.clone());
        self.add("arg", Some(item.range), vec![("arg", Field::Text(item.arg.to_string())), ("annotation", annotation), ("type_comment", comment)])
    }

    /// The `arguments` node, with `defaults` and `kw_defaults` kept as `ast` keeps them.
    fn arguments(&mut self, item: &ast::Arguments) -> NodeId {
        let mut defaults = Vec::new();
        let mut positional = |builder: &mut Builder, group: &[ast::ArgWithDefault]| -> Vec<NodeId> {
            group
                .iter()
                .map(|entry| {
                    if let Some(default) = &entry.default {
                        defaults.push(builder.expression(default));
                    }
                    builder.argument(&entry.def)
                })
                .collect()
        };
        let posonly = positional(self, &item.posonlyargs);
        let regular = positional(self, &item.args);
        let vararg = item.vararg.as_ref().map(|inner| self.argument(inner));
        let mut keyword_only = Vec::new();
        let mut keyword_defaults = Vec::new();
        for entry in &item.kwonlyargs {
            keyword_only.push(self.argument(&entry.def));
            keyword_defaults.push(entry.default.as_ref().map(|default| self.expression(default)));
        }
        let kwarg = item.kwarg.as_ref().map(|inner| self.argument(inner));
        self.add(
            "arguments",
            None,
            vec![
                ("posonlyargs", Field::Nodes(posonly)),
                ("args", Field::Nodes(regular)),
                ("vararg", Field::OptionalNode(vararg)),
                ("kwonlyargs", Field::Nodes(keyword_only)),
                ("kw_defaults", Field::OptionalNodes(keyword_defaults)),
                ("kwarg", Field::OptionalNode(kwarg)),
                ("defaults", Field::Nodes(defaults)),
            ],
        )
    }

    fn keywords(&mut self, items: &[ast::Keyword]) -> Field {
        let mut found = Vec::new();
        for item in items {
            let value = self.expression(&item.value);
            found.push(self.add("keyword", Some(item.range), vec![("arg", Self::optional_name(&item.arg)), ("value", Field::Node(value))]));
        }
        Field::Nodes(found)
    }

    fn aliases(&mut self, items: &[ast::Alias]) -> Field {
        let mut found = Vec::new();
        for item in items {
            found.push(self.add("alias", Some(item.range), vec![("name", Field::Text(item.name.to_string())), ("asname", Self::optional_name(&item.asname))]));
        }
        Field::Nodes(found)
    }

    fn comprehensions(&mut self, items: &[ast::Comprehension]) -> Field {
        let mut found = Vec::new();
        for item in items {
            let target = self.expression(&item.target);
            let iterable = self.expression(&item.iter);
            let conditions = self.expressions(&item.ifs);
            found.push(self.add(
                "comprehension",
                None,
                vec![("target", Field::Node(target)), ("iter", Field::Node(iterable)), ("ifs", conditions), ("is_async", Field::Number(i64::from(item.is_async)))],
            ));
        }
        Field::Nodes(found)
    }

    fn with_items(&mut self, items: &[ast::WithItem]) -> Field {
        let mut found = Vec::new();
        for item in items {
            let context = self.expression(&item.context_expr);
            let variables = self.optional_expression(&item.optional_vars);
            found.push(self.add("withitem", None, vec![("context_expr", Field::Node(context)), ("optional_vars", variables)]));
        }
        Field::Nodes(found)
    }

    fn handlers(&mut self, items: &[ast::ExceptHandler]) -> Field {
        let mut found = Vec::new();
        for item in items {
            let ast::ExceptHandler::ExceptHandler(inner) = item;
            let class = self.optional_expression(&inner.type_);
            let body = self.statements(&inner.body);
            found.push(self.add("ExceptHandler", Some(inner.range), vec![("type", class), ("name", Self::optional_name(&inner.name)), ("body", body)]));
        }
        Field::Nodes(found)
    }

    fn patterns(&mut self, items: &[ast::Pattern]) -> Field {
        Field::Nodes(items.iter().map(|item| self.pattern(item)).collect())
    }

    fn pattern(&mut self, item: &ast::Pattern) -> NodeId {
        if self.depth >= MAX_TREE_DEPTH {
            self.too_deep = true;
            return self.add("Pass", None, Vec::new());
        }
        self.depth += 1;
        let found = self.pattern_node(item);
        self.depth -= 1;
        found
    }

    fn pattern_node(&mut self, item: &ast::Pattern) -> NodeId {
        match item {
            ast::Pattern::MatchValue(inner) => {
                let value = self.expression(&inner.value);
                self.add("MatchValue", Some(inner.range), vec![("value", Field::Node(value))])
            }
            ast::Pattern::MatchSingleton(inner) => self.add("MatchSingleton", Some(inner.range), vec![("value", Field::Constant(constant_of(&inner.value)))]),
            ast::Pattern::MatchSequence(inner) => {
                let patterns = self.patterns(&inner.patterns);
                self.add("MatchSequence", Some(inner.range), vec![("patterns", patterns)])
            }
            ast::Pattern::MatchMapping(inner) => {
                let keys = self.expressions(&inner.keys);
                let patterns = self.patterns(&inner.patterns);
                self.add("MatchMapping", Some(inner.range), vec![("keys", keys), ("patterns", patterns), ("rest", Self::optional_name(&inner.rest))])
            }
            ast::Pattern::MatchClass(inner) => {
                let class = self.expression(&inner.cls);
                let patterns = self.patterns(&inner.patterns);
                let keyword_patterns = self.patterns(&inner.kwd_patterns);
                self.add(
                    "MatchClass",
                    Some(inner.range),
                    vec![("cls", Field::Node(class)), ("patterns", patterns), ("kwd_attrs", Self::names(&inner.kwd_attrs)), ("kwd_patterns", keyword_patterns)],
                )
            }
            ast::Pattern::MatchStar(inner) => self.add("MatchStar", Some(inner.range), vec![("name", Self::optional_name(&inner.name))]),
            ast::Pattern::MatchAs(inner) => {
                let pattern = inner.pattern.as_ref().map(|nested| self.pattern(nested));
                self.add("MatchAs", Some(inner.range), vec![("pattern", Field::OptionalNode(pattern)), ("name", Self::optional_name(&inner.name))])
            }
            ast::Pattern::MatchOr(inner) => {
                let patterns = self.patterns(&inner.patterns);
                self.add("MatchOr", Some(inner.range), vec![("patterns", patterns)])
            }
        }
    }

    fn cases(&mut self, items: &[ast::MatchCase]) -> Field {
        let mut found = Vec::new();
        for item in items {
            let pattern = self.pattern(&item.pattern);
            let guard = self.optional_expression(&item.guard);
            let body = self.statements(&item.body);
            found.push(self.add("match_case", None, vec![("pattern", Field::Node(pattern)), ("guard", guard), ("body", body)]));
        }
        Field::Nodes(found)
    }

    fn statement(&mut self, item: &ast::Stmt) -> NodeId {
        if self.depth >= MAX_TREE_DEPTH {
            self.too_deep = true;
            return self.add("Pass", None, Vec::new());
        }
        self.depth += 1;
        let found = self.statement_node(item);
        self.depth -= 1;
        found
    }

    fn statement_node(&mut self, item: &ast::Stmt) -> NodeId {
        use ast::Stmt as S;
        let range = Some(item.range());
        match item {
            S::FunctionDef(inner) => self.function("FunctionDef", range, &inner.name, &inner.args, &inner.body, &inner.decorator_list, &inner.returns, &inner.type_comment, &inner.type_params),
            S::AsyncFunctionDef(inner) => {
                self.function("AsyncFunctionDef", range, &inner.name, &inner.args, &inner.body, &inner.decorator_list, &inner.returns, &inner.type_comment, &inner.type_params)
            }
            S::ClassDef(inner) => {
                let bases = self.expressions(&inner.bases);
                let keywords = self.keywords(&inner.keywords);
                let body = self.statements(&inner.body);
                let decorators = self.expressions(&inner.decorator_list);
                let parameters = self.type_parameters(&inner.type_params);
                self.add(
                    "ClassDef",
                    range,
                    vec![("name", Field::Text(inner.name.to_string())), ("bases", bases), ("keywords", keywords), ("body", body), ("decorator_list", decorators), ("type_params", parameters)],
                )
            }
            S::Return(inner) => {
                let value = self.optional_expression(&inner.value);
                self.add("Return", range, vec![("value", value)])
            }
            S::Delete(inner) => {
                let targets = self.expressions(&inner.targets);
                self.add("Delete", range, vec![("targets", targets)])
            }
            S::Assign(inner) => {
                let targets = self.expressions(&inner.targets);
                let value = self.expression(&inner.value);
                self.add("Assign", range, vec![("targets", targets), ("value", Field::Node(value)), ("type_comment", Field::OptionalText(inner.type_comment.clone()))])
            }
            S::TypeAlias(inner) => {
                let name = self.expression(&inner.name);
                let parameters = self.type_parameters(&inner.type_params);
                let value = self.expression(&inner.value);
                self.add("TypeAlias", range, vec![("name", Field::Node(name)), ("type_params", parameters), ("value", Field::Node(value))])
            }
            S::AugAssign(inner) => {
                let target = self.expression(&inner.target);
                let value = self.expression(&inner.value);
                self.add("AugAssign", range, vec![("target", Field::Node(target)), ("op", Field::Word(operator_word(&inner.op))), ("value", Field::Node(value))])
            }
            S::AnnAssign(inner) => {
                let target = self.expression(&inner.target);
                let annotation = self.expression(&inner.annotation);
                let value = self.optional_expression(&inner.value);
                // `simple` is a bare name, not one in parentheses, which the parser does not tell apart
                let simple = matches!(&*inner.target, ast::Expr::Name(_)) && inner.target.range().start() == inner.range.start();
                self.add("AnnAssign", range, vec![("target", Field::Node(target)), ("annotation", Field::Node(annotation)), ("value", value), ("simple", Field::Number(i64::from(simple)))])
            }
            S::For(inner) => self.for_loop("For", range, &inner.target, &inner.iter, &inner.body, &inner.orelse, &inner.type_comment),
            S::AsyncFor(inner) => self.for_loop("AsyncFor", range, &inner.target, &inner.iter, &inner.body, &inner.orelse, &inner.type_comment),
            S::While(inner) => {
                let test = self.expression(&inner.test);
                let body = self.statements(&inner.body);
                let orelse = self.statements(&inner.orelse);
                self.add("While", range, vec![("test", Field::Node(test)), ("body", body), ("orelse", orelse)])
            }
            S::If(inner) => {
                let test = self.expression(&inner.test);
                let body = self.statements(&inner.body);
                let orelse = self.statements(&inner.orelse);
                self.add("If", range, vec![("test", Field::Node(test)), ("body", body), ("orelse", orelse)])
            }
            S::With(inner) => {
                let items = self.with_items(&inner.items);
                let body = self.statements(&inner.body);
                self.add("With", range, vec![("items", items), ("body", body), ("type_comment", Field::OptionalText(inner.type_comment.clone()))])
            }
            S::AsyncWith(inner) => {
                let items = self.with_items(&inner.items);
                let body = self.statements(&inner.body);
                self.add("AsyncWith", range, vec![("items", items), ("body", body), ("type_comment", Field::OptionalText(inner.type_comment.clone()))])
            }
            S::Match(inner) => {
                let subject = self.expression(&inner.subject);
                let cases = self.cases(&inner.cases);
                self.add("Match", range, vec![("subject", Field::Node(subject)), ("cases", cases)])
            }
            S::Raise(inner) => {
                let exception = self.optional_expression(&inner.exc);
                let cause = self.optional_expression(&inner.cause);
                self.add("Raise", range, vec![("exc", exception), ("cause", cause)])
            }
            S::Try(inner) => self.attempt("Try", range, &inner.body, &inner.handlers, &inner.orelse, &inner.finalbody),
            S::TryStar(inner) => self.attempt("TryStar", range, &inner.body, &inner.handlers, &inner.orelse, &inner.finalbody),
            S::Assert(inner) => {
                let test = self.expression(&inner.test);
                let message = self.optional_expression(&inner.msg);
                self.add("Assert", range, vec![("test", Field::Node(test)), ("msg", message)])
            }
            S::Import(inner) => {
                let names = self.aliases(&inner.names);
                self.add("Import", range, vec![("names", names)])
            }
            S::ImportFrom(inner) => {
                let names = self.aliases(&inner.names);
                let level = inner.level.map_or(0, |level| i64::from(level.to_u32()));
                self.add("ImportFrom", range, vec![("module", Self::optional_name(&inner.module)), ("names", names), ("level", Field::Number(level))])
            }
            S::Global(inner) => self.add("Global", range, vec![("names", Self::names(&inner.names))]),
            S::Nonlocal(inner) => self.add("Nonlocal", range, vec![("names", Self::names(&inner.names))]),
            S::Expr(inner) => {
                let value = self.expression(&inner.value);
                self.add("Expr", range, vec![("value", Field::Node(value))])
            }
            S::Pass(_) => self.add("Pass", range, Vec::new()),
            S::Break(_) => self.add("Break", range, Vec::new()),
            S::Continue(_) => self.add("Continue", range, Vec::new()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn function(
        &mut self,
        kind: &'static str,
        range: Option<TextRange>,
        name: &ast::Identifier,
        arguments: &ast::Arguments,
        body: &[ast::Stmt],
        decorators: &[ast::Expr],
        returns: &Option<Box<ast::Expr>>,
        comment: &Option<String>,
        parameters: &[ast::TypeParam],
    ) -> NodeId {
        let arguments = self.arguments(arguments);
        let body = self.statements(body);
        let decorators = self.expressions(decorators);
        let returns = self.optional_expression(returns);
        let parameters = self.type_parameters(parameters);
        self.add(
            kind,
            range,
            vec![
                ("name", Field::Text(name.to_string())),
                ("args", Field::Node(arguments)),
                ("body", body),
                ("decorator_list", decorators),
                ("returns", returns),
                ("type_comment", Field::OptionalText(comment.clone())),
                ("type_params", parameters),
            ],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn for_loop(
        &mut self,
        kind: &'static str,
        range: Option<TextRange>,
        target: &ast::Expr,
        iterable: &ast::Expr,
        body: &[ast::Stmt],
        orelse: &[ast::Stmt],
        comment: &Option<String>,
    ) -> NodeId {
        let target = self.expression(target);
        let iterable = self.expression(iterable);
        let body = self.statements(body);
        let orelse = self.statements(orelse);
        self.add(kind, range, vec![("target", Field::Node(target)), ("iter", Field::Node(iterable)), ("body", body), ("orelse", orelse), ("type_comment", Field::OptionalText(comment.clone()))])
    }

    fn attempt(
        &mut self,
        kind: &'static str,
        range: Option<TextRange>,
        body: &[ast::Stmt],
        handlers: &[ast::ExceptHandler],
        orelse: &[ast::Stmt],
        finalbody: &[ast::Stmt],
    ) -> NodeId {
        let body = self.statements(body);
        let handlers = self.handlers(handlers);
        let orelse = self.statements(orelse);
        let finalbody = self.statements(finalbody);
        self.add(kind, range, vec![("body", body), ("handlers", handlers), ("orelse", orelse), ("finalbody", finalbody)])
    }

    fn expression(&mut self, item: &ast::Expr) -> NodeId {
        if self.depth >= MAX_TREE_DEPTH {
            self.too_deep = true;
            return self.add("Pass", None, Vec::new());
        }
        self.depth += 1;
        let found = self.expression_node(item);
        self.depth -= 1;
        found
    }

    fn expression_node(&mut self, item: &ast::Expr) -> NodeId {
        use ast::Expr as E;
        let span = item.range();
        let range = Some(span);
        match item {
            E::BoolOp(inner) => {
                let values = self.expressions(&inner.values);
                let word = if matches!(inner.op, ast::BoolOp::And) { "And" } else { "Or" };
                self.add("BoolOp", range, vec![("op", Field::Word(word)), ("values", values)])
            }
            E::NamedExpr(inner) => {
                let target = self.expression(&inner.target);
                let value = self.expression(&inner.value);
                self.add("NamedExpr", range, vec![("target", Field::Node(target)), ("value", Field::Node(value))])
            }
            E::BinOp(inner) => {
                let left = self.expression(&inner.left);
                let right = self.expression(&inner.right);
                self.add("BinOp", range, vec![("left", Field::Node(left)), ("op", Field::Word(operator_word(&inner.op))), ("right", Field::Node(right))])
            }
            E::UnaryOp(inner) => {
                let operand = self.expression(&inner.operand);
                let word = match inner.op {
                    ast::UnaryOp::Invert => "Invert",
                    ast::UnaryOp::Not => "Not",
                    ast::UnaryOp::UAdd => "UAdd",
                    ast::UnaryOp::USub => "USub",
                };
                self.add("UnaryOp", range, vec![("op", Field::Word(word)), ("operand", Field::Node(operand))])
            }
            E::Lambda(inner) => {
                let arguments = self.arguments(&inner.args);
                let body = self.expression(&inner.body);
                self.add("Lambda", range, vec![("args", Field::Node(arguments)), ("body", Field::Node(body))])
            }
            E::IfExp(inner) => {
                let test = self.expression(&inner.test);
                let body = self.expression(&inner.body);
                let orelse = self.expression(&inner.orelse);
                self.add("IfExp", range, vec![("test", Field::Node(test)), ("body", Field::Node(body)), ("orelse", Field::Node(orelse))])
            }
            E::Dict(inner) => {
                let keys: Vec<Option<NodeId>> = inner.keys.iter().map(|key| key.as_ref().map(|found| self.expression(found))).collect();
                let values = self.expressions(&inner.values);
                self.add("Dict", range, vec![("keys", Field::OptionalNodes(keys)), ("values", values)])
            }
            E::Set(inner) => {
                let elements = self.expressions(&inner.elts);
                self.add("Set", range, vec![("elts", elements)])
            }
            E::ListComp(inner) => {
                let element = self.expression(&inner.elt);
                let generators = self.comprehensions(&inner.generators);
                self.add("ListComp", range, vec![("elt", Field::Node(element)), ("generators", generators)])
            }
            E::SetComp(inner) => {
                let element = self.expression(&inner.elt);
                let generators = self.comprehensions(&inner.generators);
                self.add("SetComp", range, vec![("elt", Field::Node(element)), ("generators", generators)])
            }
            E::DictComp(inner) => {
                let key = self.expression(&inner.key);
                let value = self.expression(&inner.value);
                let generators = self.comprehensions(&inner.generators);
                self.add("DictComp", range, vec![("key", Field::Node(key)), ("value", Field::Node(value)), ("generators", generators)])
            }
            E::GeneratorExp(inner) => {
                let element = self.expression(&inner.elt);
                let generators = self.comprehensions(&inner.generators);
                self.add("GeneratorExp", range, vec![("elt", Field::Node(element)), ("generators", generators)])
            }
            _ => self.expression_rest(item, range),
        }
    }

    /// The expressions `expression_node` leaves to this: awaits and yields, comparisons and calls, the parts of a string,
    /// attributes, names and slices.
    fn expression_rest(&mut self, item: &ast::Expr, range: Option<TextRange>) -> NodeId {
        use ast::Expr as E;
        let span = range.expect("an expression has a span");
        match item {
            E::Await(inner) => {
                let value = self.expression(&inner.value);
                self.add("Await", range, vec![("value", Field::Node(value))])
            }
            E::Yield(inner) => {
                let value = self.optional_expression(&inner.value);
                self.add("Yield", range, vec![("value", value)])
            }
            E::YieldFrom(inner) => {
                let value = self.expression(&inner.value);
                self.add("YieldFrom", range, vec![("value", Field::Node(value))])
            }
            E::Compare(inner) => {
                let left = self.expression(&inner.left);
                let comparators = self.expressions(&inner.comparators);
                let operators = inner.ops.iter().map(comparison_word).collect();
                self.add("Compare", range, vec![("left", Field::Node(left)), ("ops", Field::Words(operators)), ("comparators", comparators)])
            }
            E::Call(inner) => {
                let function = self.expression(&inner.func);
                let arguments = self.expressions(&inner.args);
                if let (Field::Nodes(found), [ast::Expr::GeneratorExp(_)], true) = (&arguments, inner.args.as_slice(), inner.keywords.is_empty()) {
                    self.generators.push((found[0], inner.range));
                }
                let keywords = self.keywords(&inner.keywords);
                self.add("Call", range, vec![("func", Field::Node(function)), ("args", arguments), ("keywords", keywords)])
            }
            E::FormattedValue(inner) => {
                let value = self.expression(&inner.value);
                let specification = self.optional_expression(&inner.format_spec);
                if let Field::OptionalNode(Some(spec)) = &specification {
                    // a specification is placed with the field that holds it
                    self.joined.retain(|(id, _)| id != spec);
                }
                self.add(
                    "FormattedValue",
                    range,
                    vec![("value", Field::Node(value)), ("conversion", Field::Number(inner.conversion as i64)), ("format_spec", specification)],
                )
            }
            E::JoinedStr(inner) => {
                let values = self.expressions(&inner.values);
                let id = self.add("JoinedStr", range, vec![("values", values)]);
                self.joined.push((id, span));
                id
            }
            E::Constant(inner) => {
                self.add("Constant", range, vec![("value", Field::Constant(constant_of(&inner.value))), ("kind", Field::OptionalText(inner.kind.clone()))])
            }
            E::Attribute(inner) => {
                let value = self.expression(&inner.value);
                self.add("Attribute", range, vec![("value", Field::Node(value)), ("attr", Field::Text(inner.attr.to_string())), ("ctx", expression_context(&inner.ctx))])
            }
            E::Subscript(inner) => {
                let value = self.expression(&inner.value);
                let slice = self.expression(&inner.slice);
                self.add("Subscript", range, vec![("value", Field::Node(value)), ("slice", Field::Node(slice)), ("ctx", expression_context(&inner.ctx))])
            }
            E::Starred(inner) => {
                let value = self.expression(&inner.value);
                self.add("Starred", range, vec![("value", Field::Node(value)), ("ctx", expression_context(&inner.ctx))])
            }
            E::Name(inner) => self.add("Name", range, vec![("id", Field::Text(inner.id.to_string())), ("ctx", expression_context(&inner.ctx))]),
            E::List(inner) => {
                let elements = self.expressions(&inner.elts);
                self.add("List", range, vec![("elts", elements), ("ctx", expression_context(&inner.ctx))])
            }
            E::Tuple(inner) => {
                let elements = self.expressions(&inner.elts);
                self.add("Tuple", range, vec![("elts", elements), ("ctx", expression_context(&inner.ctx))])
            }
            E::Slice(inner) => {
                let lower = self.optional_expression(&inner.lower);
                let upper = self.optional_expression(&inner.upper);
                let step = self.optional_expression(&inner.step);
                self.add("Slice", range, vec![("lower", lower), ("upper", upper), ("step", step)])
            }
            _ => unreachable!("expression_node holds the other kinds"),
        }
    }
}
