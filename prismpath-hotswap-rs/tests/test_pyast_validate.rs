// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the Rust syntax tree reader refuses after its parser has read a text, rule by rule (`pyast/validate.rs`), against
//! CPython's `ast.parse`.
//!
//! Each row is a rule, a text and whether CPython 3.12 accepts it. A text CPython refuses must be refused here, and a text
//! it accepts must be read here too, so the pass cannot refuse more than the grammar does. The rows are checked against
//! the Python that is running when one is found (a row that Python reads differently is a stale row), so the table cannot
//! drift from CPython unseen. `test_pyast_fuzz.rs` holds the same to random texts.
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;

use std::io::Write;

use prismpath_hotswap_rs::agent::contextcloud::pyast;

/// (rule, text, whether `ast.parse` of Python 3.12 accepts the text).
const ROWS: &[(&str, &str, bool)] = &[
    ("assignment target", "1 = x\n", false),
    ("assignment target", "f() = x\n", false),
    ("assignment target", "a + 1 = x\n", false),
    ("assignment target", "{} = yield\n", false),
    ("assignment target", "[x for x in y] = 1\n", false),
    ("assignment target", "a = 1 = b\n", false),
    ("assignment target", "(a, 1) = x\n", false),
    ("assignment target", "a, b = c, d\n", true),
    ("assignment target", "(a).b = 1\n", true),
    ("assignment target", "[a, *b] = x\n", true),
    ("assignment target", "*a, = x\n", true),
    ("assignment target", "x = *a\n", true),
    ("starred target", "(*a) = 1\n", false),
    ("starred target", "x = (*a)\n", false),
    ("starred target", "*a = 1\n", true),
    ("starred target", "(*a,) = 1\n", true),
    ("starred target", "[*a] = 1\n", true),
    ("augmented target", "a, b += 1\n", false),
    ("augmented target", "(a, b) += 1\n", false),
    ("augmented target", "[a] += 1\n", false),
    ("augmented target", "f() += 1\n", false),
    ("augmented target", "(a := 1) += 1\n", false),
    ("augmented target", "a.b += 1\n", true),
    ("augmented target", "(a) += 1\n", true),
    ("annotated target", "(a, b): int\n", false),
    ("annotated target", "[a]: int\n", false),
    ("annotated target", "(a).b: int\n", false),
    ("annotated target", "(a)[0]: int = 1\n", false),
    ("annotated target", "(a)(b).c: int\n", false),
    ("annotated target", "(a): int\n", true),
    ("annotated target", "a.b: int = 1\n", true),
    ("annotated target", "(a, b).c: int\n", true),
    ("annotated target", "(a.b): int\n", true),
    ("deletion target", "del f()\n", false),
    ("deletion target", "del [1]\n", false),
    ("deletion target", "del (a, 1)\n", false),
    ("deletion target", "del [*a]\n", false),
    ("deletion target", "del ([*a])\n", false),
    ("deletion target", "del (a, b), c.d, e[0]\n", true),
    ("for target", "for 0 in a: pass\n", false),
    ("for target", "for f() in b: pass\n", false),
    ("for target", "for a.b, (c, *d) in e: pass\n", true),
    ("for target", "async def f():\n    async for 1 in b:\n        pass\n", false),
    ("comprehension target", "[x for 1 in y]\n", false),
    ("comprehension target", "(x for f() in y)\n", false),
    ("comprehension target", "{x for a, 1 in y}\n", false),
    ("comprehension target", "[x for *a in y]\n", true),
    ("with target", "with a as 1: pass\n", false),
    ("with target", "with a as f(): pass\n", false),
    ("with target", "with (a as 1): pass\n", false),
    ("with target", "with a as (b, *c): pass\n", true),
    ("named expression target", "(a.b := 1)\n", false),
    ("named expression target", "(a[0] := 1)\n", false),
    ("starred place", "*a if b else c\n", false),
    ("starred place", "x = [(*a)]\n", false),
    ("starred place", "print(*a, b)\n", true),
    ("starred place", "a[*b] = 1\n", true),
    ("starred place", "return (*a)\n", false),
    ("starred place", "for x in (*a): pass\n", false),
    ("starred place", "del *a\n", false),
    ("starred place", "[*a for a in b]\n", false), ("starred place", "match *a:\n    case 1: pass\n", false), ("starred place", "match *a, b:\n    case 1: pass\n", true), ("starred place", "[*a, b]\n", true),
    ("wildcard pattern", "match x:\n    case _.type: pass\n", false), ("wildcard pattern", "match x:\n    case {'k': _.type}: pass\n", false), ("wildcard pattern", "match x:\n    case _.a(): pass\n", false), ("wildcard pattern", "match x:\n    case a._: pass\n", true), ("wildcard pattern", "match x:\n    case {_.a: 1}: pass\n", true), ("wildcard pattern", "match x:\n    case _ | a: pass\n", true),
    ("f-string comment", "x = f\'\'\'{#a\n}\'\'\'\n", false), ("f-string comment", "x = f\'\'\'{ #a\n}\'\'\'\n", false), ("f-string comment", "x = f\'\'\'{#a\n!r}\'\'\'\n", false), ("f-string comment", "x = f\'\'\'{#a\nb}\'\'\'\n", true), ("f-string comment", "x = f\'\'\'{()}\'\'\'\n", true), ("f-string comment", "x = f\'\'\'{(\n)}\'\'\'\n", true),
    ("call order", "f(a=1, b)\n", false),
    ("call order", "f(**a, *b)\n", false),
    ("call order", "f(**a, b)\n", false),
    ("call order", "f(a=1, *b, c=2, **d)\n", true),
    ("call order", "f(*a, b, *c, d=1)\n", true),
    ("call order", "f(**a, b=1)\n", true),
    ("call order", "class C(a=1, b): pass\n", false),
    ("call order", "class C(**a, *b): pass\n", false),
    ("call order", "class C(a, *b, c=1, **d): pass\n", true),
    ("generator argument", "f(a for a in b, c)\n", false),
    ("generator argument", "f(a, b for b in c)\n", false),
    ("generator argument", "f((a) for a in b, c)\n", false),
    ("generator argument", "exec ((x for m in (a) if t) for f in {((a))} for type in 0x1f, {})\n", false),
    ("generator argument", "f(a for a in b,)\n", false),
    ("generator argument", "f(a for a in b)\n", true),
    ("generator argument", "f((a for a in b), c)\n", true),
    ("generator argument", "f((a for a in b),)\n", true),
    ("generator base", "class C(a for a in b): pass\n", false),
    ("generator base", "class C((a for a in b)): pass\n", true),
    ("f-string generator", "f'{a for a in b}'\n", false),
    ("f-string generator", "f'{(a) for a in (b)}'\n", false),
    ("f-string generator", "f'{(a for a in b)}'\n", true),
    ("f-string generator", "f'{((a for a in b))}'\n", true),
    ("star pattern", "match x:\n    case *a: pass\n", false),
    ("star pattern", "match x:\n    case (*a): pass\n", false),
    ("star pattern", "match x:\n    case a | *b: pass\n", false),
    ("star pattern", "match x:\n    case {'k': *a}: pass\n", false),
    ("star pattern", "match x:\n    case c(*a): pass\n", false),
    ("star pattern", "match x:\n    case [(*a)]: pass\n", false),
    ("star pattern", "match x:\n    case [*a, b]: pass\n", true),
    ("star pattern", "match x:\n    case *a, b: pass\n", true),
    ("star pattern", "match x:\n    case (*a,): pass\n", true),
    ("mapping rest", "match x:\n    case {**_}: pass\n", false),
    ("mapping rest", "match x:\n    case {1: 2, **rest}: pass\n", true),
    ("class pattern", "match x:\n    case _(): pass\n", false),
    ("class pattern", "match x:\n    case _(a=1): pass\n", false),
    ("class pattern", "match x:\n    case a.b(): pass\n", true),
    ("complex literal", "match x:\n    case 1+2: pass\n", false),
    ("complex literal", "match x:\n    case 2j+1: pass\n", false),
    ("complex literal", "match x:\n    case 1+2j: pass\n", true),
    ("complex literal", "match x:\n    case -1-2j: pass\n", true),
    ("bare star", "def f(*, **k): pass\n", false),
    ("bare star", "def f(a, *, **k): pass\n", false),
    ("bare star", "lambda *, **k: 1\n", false),
    ("bare star", "def f(*, a, **k): pass\n", true),
    ("bare double star", "def f(**): pass\n", false),
    ("bare double star", "def f(a, **): pass\n", false),
    ("bare double star", "lambda **: 1\n", false),
    ("bare double star", "def f(**k): pass\n", true),
    ("number then word", "with 1as x: pass\n", false),
    ("number then word", "raise 1e3from y\n", false),
    ("number then word", "with 0x1as x: pass\n", false),
    ("number then word", "a = 1if b else 2\n", true),
    ("number then word", "a = [1for x in y]\n", true),
    ("number then word", "a = 1or 2\n", true),
    ("number then word", "a = 1 if b else 2\n", true),
    ("line continuation", "x = 1\n\\\n    y = 2\n", false), ("line continuation", "\\\n    x\n", false), ("line continuation", "\\\nx\n", true), ("line continuation", "x = 1 + \\\n\\\n  2\n", true), ("line continuation", "x = (1,\n\\\n  2)\n", true),
    ("identifier", "\u{1f600} = 1\n", false),
    ("identifier", "a.\u{1f600}\n", false),
    ("identifier", "f'{\u{1f600}}'\n", false),
    ("identifier", "def \u{1f600}(): pass\n", false),
    ("identifier", "\u{e9} = 1\n", true),
    ("identifier", "f'{\u{e9}}'\n", true),
    ("identifier", "\u{65e5}\u{672c} = 1\n", true),
];

#[test]
fn the_rust_parser_reads_each_row_as_cpython_does() {
    let mut wrong = Vec::new();
    for (rule, text, accepted) in ROWS {
        let reads = pyast::parse(text).is_ok();
        if reads != *accepted {
            wrong.push(format!("{rule}: {text:?} is {} by CPython and {} here", if *accepted { "read" } else { "refused" }, if reads { "read" } else { "refused" }));
        }
    }
    assert!(wrong.is_empty(), "{} rows differ:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn every_rule_has_a_row_that_is_refused_and_the_table_is_what_cpython_says() {
    let mut rules: Vec<&str> = ROWS.iter().map(|row| row.0).collect();
    rules.sort_unstable();
    rules.dedup();
    assert!(rules.len() >= 20, "{} rules", rules.len());
    for rule in &rules {
        assert!(ROWS.iter().any(|row| row.0 == *rule && !row.2), "the rule {rule} has no row that CPython refuses");
    }
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let Some(python) = common::python_for_cross_language(&repo, "CPython's ast.parse") else { return };
    let scratch = common::Scratch::new("pyast_validate");
    let script = "import ast, json, sys, warnings\nwarnings.simplefilter('ignore')\n\ndef reads(text):\n    try:\n        ast.parse(text)\n        return True\n    except (SyntaxError, ValueError):\n        return False\n\njson.dump([reads(text) for text in json.load(sys.stdin)], sys.stdout)\n";
    let texts: Vec<&str> = ROWS.iter().map(|row| row.1).collect();
    let mut child = std::process::Command::new(&python)
        .args(["-I", "-c", script])
        .current_dir(&*scratch)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("start Python");
    child.stdin.take().unwrap().write_all(serde_json::to_string(&texts).unwrap().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let verdicts: Vec<bool> = serde_json::from_slice(&out.stdout).expect("a list of verdicts");
    let stale: Vec<String> = ROWS.iter().zip(&verdicts).filter(|(row, now)| row.2 != **now).map(|(row, _)| format!("{}: {:?}", row.0, row.1)).collect();
    assert!(stale.is_empty(), "rows that Python no longer reads as recorded: {stale:?}");
}
