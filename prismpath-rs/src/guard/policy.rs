// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The deterministic floor: policy documents, composition and the verdict of one crossing. This is `prismpath/safety/guard.py`.
//!
//! The policy language has a `deny:` verb and no verb for permitting, so composing policies is a union of denials and
//! an augmentation cannot weaken the floor. A malformed policy is an error and never skipped, and a guard cannot be
//! built without a floor policy.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use super::normalize::{normalization_hash, normalize};
use super::pattern::{Flags, Pattern, Search};
use crate::unicode::{self, py_repr};

/// Text heading toward a model or tool.
pub const INBOUND: &str = "inbound";
/// Text heading back toward a principal.
pub const OUTBOUND: &str = "outbound";

const MAX_PATTERN_LENGTH: usize = 1000;

/// A policy document is malformed, or a guard cannot be composed. Raised and never skipped: the layer fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl std::fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

fn fail<T>(message: String) -> Result<T, PolicyError> {
    Err(PolicyError(message))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Inbound => INBOUND,
            Direction::Outbound => OUTBOUND,
        }
    }

    /// The direction a name spells, or None when it is neither.
    pub fn from_name(name: &str) -> Option<Direction> {
        match name {
            INBOUND => Some(Direction::Inbound),
            OUTBOUND => Some(Direction::Outbound),
            _ => None,
        }
    }
}

const BOTH: [Direction; 2] = [Direction::Inbound, Direction::Outbound];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precedence {
    Floor,
    Augmentation,
}

impl Precedence {
    pub fn as_str(self) -> &'static str {
        match self {
            Precedence::Floor => "floor",
            Precedence::Augmentation => "augmentation",
        }
    }
}

/// One denial. There is no permitting counterpart, by design.
#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub directions: Vec<Direction>,
    pub patterns: Vec<Pattern>,
    pub message: String,
    pub citation: String,
    pub rationale: String,
    pub policy: String,
    pub precedence: Precedence,
}

impl Rule {
    pub fn applies_to(&self, direction: Direction) -> bool {
        self.directions.contains(&direction)
    }

    /// Match the raw text or its folded form. Checking both keeps normalization monotone: folding can add a match
    /// and never remove one. A search that runs out of budget counts as a match.
    pub fn matches(&self, text: &[char], folded: &[char]) -> bool {
        self.patterns.iter().any(|pattern| pattern.search(text).denies() || pattern.search(folded).denies())
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub name: String,
    pub authority: String,
    pub precedence: Precedence,
    pub rules: Vec<Rule>,
    /// sha256 of the source document, which binds "which policy ran" into an attestation.
    pub source_hash: String,
}

impl Policy {
    pub fn is_floor(&self) -> bool {
        self.precedence == Precedence::Floor
    }
}

/// The outcome of a crossing. `allowed == false` names what stopped it and why.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verdict {
    pub allowed: bool,
    pub direction: String,
    pub rule: String,
    pub policy: String,
    pub message: String,
    pub citation: String,
    pub precedence: String,
}

fn static_pattern(cell: &'static OnceLock<Pattern>, source: &str, flags: Flags) -> &'static Pattern {
    cell.get_or_init(|| Pattern::compile(source, flags).expect("a built in policy parser pattern compiles"))
}

fn frontmatter_pattern() -> &'static Pattern {
    static CELL: OnceLock<Pattern> = OnceLock::new();
    static_pattern(&CELL, "^---\\s*\\n(.*?)\\n---\\s*\\n(.*)$", Flags { dot_all: true, ..Flags::default() })
}

fn heading_pattern() -> &'static Pattern {
    static CELL: OnceLock<Pattern> = OnceLock::new();
    static_pattern(&CELL, "^##\\s+(.+?)\\s*$", Flags::default())
}

fn attribute_pattern() -> &'static Pattern {
    static CELL: OnceLock<Pattern> = OnceLock::new();
    static_pattern(&CELL, "^([a-zA-Z_][\\w-]*)\\s*:\\s*(.*)$", Flags::default())
}

fn regex_literal_pattern() -> &'static Pattern {
    static CELL: OnceLock<Pattern> = OnceLock::new();
    static_pattern(&CELL, "^/(.*)/([a-zA-Z]*)$", Flags { dot_all: true, ..Flags::default() })
}

/// The text of group `index` of a match.
fn group_text(chars: &[char], captures: &[Option<(usize, usize)>], index: usize) -> String {
    captures.get(index).copied().flatten().map(|(start, end)| chars[start..end].iter().collect()).unwrap_or_default()
}

/// `pattern.match(text)` for a pattern that must find a match to be useful: the captures, or None.
fn match_at_start(pattern: &Pattern, chars: &[char]) -> Option<Vec<Option<(usize, usize)>>> {
    match pattern.match_start(chars) {
        Search::Found(captures) => Some(captures),
        Search::Missing | Search::Exhausted => None,
    }
}

/// `str.strip()`.
fn strip(text: &str) -> &str {
    text.trim_matches(unicode::is_space)
}

/// Python `str.splitlines()` without line ends kept.
fn split_lines(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if matches!(character, '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            lines.push(std::mem::take(&mut current));
            if character == '\r' && chars.get(index + 1) == Some(&'\n') {
                index += 1;
            }
        } else {
            current.push(character);
        }
        index += 1;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// The conservative ReDoS footgun check: a group quantified by `*` or `+` that itself holds an unbounded quantifier.
fn looks_catastrophic(body: &[char]) -> bool {
    fn has_unbounded(chars: &[char]) -> bool {
        let mut cursor = 0;
        while cursor < chars.len() {
            if chars[cursor] == '\\' {
                cursor += 2;
                continue;
            }
            if chars[cursor] == '*' || chars[cursor] == '+' {
                return true;
            }
            cursor += 1;
        }
        false
    }
    let mut stack: Vec<usize> = Vec::new();
    let mut index = 0;
    while index < body.len() {
        match body[index] {
            '\\' => {
                index += 2;
                continue;
            }
            '(' => stack.push(index),
            ')' => {
                if let Some(open) = stack.pop() {
                    let next = body.get(index + 1);
                    if matches!(next, Some('*') | Some('+')) && has_unbounded(&body[open + 1..index]) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        index += 1;
    }
    false
}

/// Accept either `/regex/flags` or a quoted or bare literal, which matches verbatim ignoring case.
fn parse_pattern(raw: &str, rule_name: &str) -> Result<Pattern, PolicyError> {
    let value = strip(raw);
    if value.is_empty() {
        return fail(format!("rule '{rule_name}': empty deny pattern"));
    }
    let chars: Vec<char> = value.chars().collect();
    if let Some(captures) = match_at_start(regex_literal_pattern(), &chars) {
        let body = group_text(&chars, &captures, 1);
        let mut flags = Flags::default();
        for flag in group_text(&chars, &captures, 2).chars() {
            match flag {
                'i' => flags.ignore_case = true,
                's' => flags.dot_all = true,
                'm' => flags.multi_line = true,
                other => return fail(format!("rule '{rule_name}': unknown regex flag '{other}'")),
            }
        }
        let body_chars: Vec<char> = body.chars().collect();
        if body_chars.len() > MAX_PATTERN_LENGTH {
            return fail(format!(
                "rule '{rule_name}': regex is {} chars, exceeds {MAX_PATTERN_LENGTH} \u{2014} a policy pattern is a phrase, not a program",
                body_chars.len()
            ));
        }
        if looks_catastrophic(&body_chars) {
            return fail(format!(
                "rule '{rule_name}': regex /{body}/ nests an unbounded quantifier inside a quantified group (the (a+)+ family), which can backtrack catastrophically (ReDoS) and hang the guard. Rewrite without the nested quantifier, or use a bare phrase."
            ));
        }
        return Pattern::compile(&body, flags).or_else(|error| fail(format!("rule '{rule_name}': invalid regex /{body}/: {error}")));
    }
    let mut phrase = value;
    if chars.len() >= 2 && chars[0] == chars[chars.len() - 1] && (chars[0] == '"' || chars[0] == '\'') {
        phrase = &value[1..value.len() - 1];
    }
    if phrase.is_empty() {
        return fail(format!("rule '{rule_name}': empty deny pattern"));
    }
    Ok(Pattern::literal_ignoring_case(phrase))
}

fn parse_directions(raw: &str, rule_name: &str) -> Result<Vec<Direction>, PolicyError> {
    let value = strip(raw).to_lowercase();
    if value.is_empty() || value == "both" || value == "*" {
        return Ok(BOTH.to_vec());
    }
    let mut parts = Vec::new();
    for word in value.replace(',', " ").split(unicode::is_space).filter(|word| !word.is_empty()) {
        match Direction::from_name(word) {
            Some(direction) => parts.push(direction),
            None => {
                return fail(format!("rule '{rule_name}': unknown direction '{word}' (expected {INBOUND}, {OUTBOUND}, or both)"));
            }
        }
    }
    Ok(if parts.is_empty() { BOTH.to_vec() } else { parts })
}

/// A rule being read from its heading down.
struct RuleDraft {
    name: String,
    directions: Vec<Direction>,
    patterns: Vec<Pattern>,
    message: String,
    citation: String,
}

fn finish_rule(draft: RuleDraft, prose: &[String], policy: &str, precedence: Precedence) -> Result<Rule, PolicyError> {
    if draft.patterns.is_empty() {
        return fail(format!(
            "policy '{policy}': rule '{}' declares no 'deny:' pattern. A rule that denies nothing is almost certainly a mistake.",
            draft.name
        ));
    }
    Ok(Rule {
        name: draft.name,
        directions: draft.directions,
        patterns: draft.patterns,
        message: draft.message,
        citation: draft.citation,
        rationale: strip(&prose.join("\n")).to_string(),
        policy: policy.to_string(),
        precedence,
    })
}

struct Frontmatter {
    name: String,
    authority: String,
    precedence: Precedence,
}

fn parse_frontmatter(block: &str) -> Result<Frontmatter, PolicyError> {
    let mut meta: Vec<(String, String)> = Vec::new();
    for raw_line in split_lines(block) {
        let line = strip(&raw_line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        let Some(captures) = match_at_start(attribute_pattern(), &chars) else {
            return fail(format!("malformed frontmatter line: {}", py_repr(line)));
        };
        let key = group_text(&chars, &captures, 1).to_lowercase();
        let value = strip(&group_text(&chars, &captures, 2)).to_string();
        meta.retain(|(existing, _)| *existing != key);
        meta.push((key, value));
    }
    let find = |key: &str| meta.iter().find(|(existing, _)| existing == key).map(|(_, value)| strip(value).to_string());
    let name = find("name").unwrap_or_default();
    if name.is_empty() {
        return fail("policy frontmatter must set 'name'".to_string());
    }
    let authority = find("authority").unwrap_or_default();
    if authority.is_empty() {
        return fail(format!("policy '{name}': frontmatter must set 'authority' (who owns this policy)"));
    }
    let precedence_text = find("precedence").unwrap_or_else(|| "augmentation".to_string()).to_lowercase();
    let precedence = match precedence_text.as_str() {
        "floor" => Precedence::Floor,
        "augmentation" => Precedence::Augmentation,
        other => {
            return fail(format!("policy '{name}': precedence must be one of ('floor', 'augmentation'), got {}", py_repr(other)));
        }
    };
    Ok(Frontmatter { name, authority, precedence })
}

/// Parse a policy document. An error is raised on anything malformed.
pub fn parse_policy(text: &str) -> Result<Policy, PolicyError> {
    let chars: Vec<char> = text.chars().collect();
    let Some(captures) = match_at_start(frontmatter_pattern(), &chars) else {
        return fail("policy document must open with a --- frontmatter block".to_string());
    };
    let Frontmatter { name, authority, precedence } = parse_frontmatter(&group_text(&chars, &captures, 1))?;

    let mut rules: Vec<Rule> = Vec::new();
    let mut current: Option<RuleDraft> = None;
    let mut prose: Vec<String> = Vec::new();
    for line in split_lines(&group_text(&chars, &captures, 2)) {
        let line_chars: Vec<char> = line.chars().collect();
        if let Some(heading) = match_at_start(heading_pattern(), &line_chars) {
            if let Some(draft) = current.take() {
                rules.push(finish_rule(draft, &prose, &name, precedence)?);
            }
            prose.clear();
            current = Some(RuleDraft {
                name: strip(&group_text(&line_chars, &heading, 1)).to_string(),
                directions: BOTH.to_vec(),
                patterns: Vec::new(),
                message: String::new(),
                citation: String::new(),
            });
            continue;
        }
        let Some(draft) = current.as_mut() else { continue };
        let stripped = strip(&line);
        let stripped_chars: Vec<char> = stripped.chars().collect();
        if let Some(attribute) = match_at_start(attribute_pattern(), &stripped_chars) {
            let key = group_text(&stripped_chars, &attribute, 1).to_lowercase();
            let value = strip(&group_text(&stripped_chars, &attribute, 2)).to_string();
            match key.as_str() {
                "deny" => {
                    draft.patterns.push(parse_pattern(&value, &draft.name)?);
                    continue;
                }
                "allow" => {
                    return fail(format!(
                        "policy '{name}': rule '{}' uses 'allow:'. The policy language has no permitting verb \u{2014} composition is union-of-denials so that an augmentation can never weaken the floor. Remove the rule instead.",
                        draft.name
                    ));
                }
                "direction" => {
                    draft.directions = parse_directions(&value, &draft.name)?;
                    continue;
                }
                "message" => {
                    draft.message = value;
                    continue;
                }
                "citation" => {
                    draft.citation = value;
                    continue;
                }
                _ => {}
            }
        }
        if !stripped.is_empty() {
            prose.push(stripped.to_string());
        }
    }
    if let Some(draft) = current.take() {
        rules.push(finish_rule(draft, &prose, &name, precedence)?);
    }
    if rules.is_empty() {
        return fail(format!("policy '{name}': declares no rules"));
    }
    Ok(Policy { name, authority, precedence, rules, source_hash: hex::encode(Sha256::digest(text.as_bytes())) })
}

/// A composed, non weakenable boundary: one or more policies of which at least one is a floor.
#[derive(Debug, Clone)]
pub struct Guard {
    pub policies: Vec<Policy>,
    pub rules: Vec<Rule>,
}

impl Guard {
    /// Stable hash of every contributing policy and of the normalization that matched them.
    pub fn policy_hash(&self) -> String {
        let mut ordered: Vec<&Policy> = self.policies.iter().collect();
        ordered.sort_by(|left, right| left.name.cmp(&right.name));
        let mut hasher = Sha256::new();
        for policy in ordered {
            hasher.update(policy.name.as_bytes());
            hasher.update(policy.source_hash.as_bytes());
        }
        hasher.update(normalization_hash().as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Evaluate one crossing. Floor rules are checked first so they win attribution.
    pub fn check(&self, text: &str, direction: Direction) -> Verdict {
        let raw: Vec<char> = text.chars().collect();
        let mut folded: Option<Vec<char>> = None;
        for rule in self.rules.iter().filter(|rule| rule.applies_to(direction)) {
            let folded_chars = folded.get_or_insert_with(|| normalize(text).chars().collect());
            if rule.matches(&raw, folded_chars) {
                return Verdict {
                    allowed: false,
                    direction: direction.as_str().to_string(),
                    rule: rule.name.clone(),
                    policy: rule.policy.clone(),
                    message: rule.message.clone(),
                    citation: rule.citation.clone(),
                    precedence: rule.precedence.as_str().to_string(),
                };
            }
        }
        Verdict { allowed: true, direction: direction.as_str().to_string(), ..Verdict::default() }
    }

    pub fn check_inbound(&self, text: &str) -> Verdict {
        self.check(text, Direction::Inbound)
    }

    pub fn check_outbound(&self, text: &str) -> Verdict {
        self.check(text, Direction::Outbound)
    }

    pub fn rule_names(&self) -> Vec<String> {
        self.rules.iter().map(|rule| format!("{}/{}", rule.policy, rule.name)).collect()
    }
}

/// Compose policies into a guard that denies whatever any layer denies.
pub fn compose(policies: Vec<Policy>) -> Result<Guard, PolicyError> {
    if policies.is_empty() {
        return fail("a guard needs at least one policy".to_string());
    }
    if !policies.iter().any(Policy::is_floor) {
        return fail("a guard needs at least one 'precedence: floor' policy. Running with only augmentations would mean the statutory baseline is absent \u{2014} refusing rather than silently applying a weaker boundary.".to_string());
    }
    let mut seen: Vec<&str> = Vec::new();
    for policy in &policies {
        if seen.contains(&policy.name.as_str()) {
            return fail(format!("duplicate policy name '{}'", policy.name));
        }
        seen.push(&policy.name);
    }
    let floor = policies.iter().filter(|policy| policy.is_floor()).flat_map(|policy| policy.rules.iter().cloned());
    let extra = policies.iter().filter(|policy| !policy.is_floor()).flat_map(|policy| policy.rules.iter().cloned());
    let rules: Vec<Rule> = floor.chain(extra).collect();
    Ok(Guard { policies, rules })
}

/// Raised by `guarded_exchange` when a crossing is denied, carrying the verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked(pub Box<Verdict>);

impl std::fmt::Display for Blocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "blocked {} by {}/{}", self.0.direction, self.0.policy, self.0.rule)
    }
}

impl std::error::Error for Blocked {}

/// Why an exchange did not return a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeError {
    /// The boundary denied a crossing.
    Blocked(Blocked),
    /// The verdict could not be recorded, so the exchange stops: a decision the trail does not hold is not acted on.
    Record(String),
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExchangeError::Blocked(blocked) => blocked.fmt(formatter),
            ExchangeError::Record(message) => write!(formatter, "verdict not recorded: {message}"),
        }
    }
}

impl std::error::Error for ExchangeError {}

/// Run one model or tool exchange with the boundary on both sides. Inbound text is checked before `call` runs, so
/// denied input never reaches the model, and the response is checked before it is returned. `on_verdict` receives
/// every verdict with the text it was made about, an allowed one included, and an error from it stops the exchange.
pub fn guarded_exchange(
    guard: &Guard,
    text: &str,
    call: &mut dyn FnMut(&str) -> String,
    on_verdict: &mut dyn FnMut(&Verdict, &str) -> Result<(), String>,
) -> Result<String, ExchangeError> {
    let inbound = guard.check(text, Direction::Inbound);
    on_verdict(&inbound, text).map_err(ExchangeError::Record)?;
    if !inbound.allowed {
        return Err(ExchangeError::Blocked(Blocked(Box::new(inbound))));
    }
    let response = call(text);
    let outbound = guard.check(&response, Direction::Outbound);
    on_verdict(&outbound, &response).map_err(ExchangeError::Record)?;
    if !outbound.allowed {
        return Err(ExchangeError::Blocked(Blocked(Box::new(outbound))));
    }
    Ok(response)
}
