# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""gen_guard_conformance.py: freeze the guard onion's behaviour beyond `safety.json` as language neutral vectors.

`gen_safety_conformance.py` freezes the floor's verdicts for a handful of probes. A second implementation of the guard
also has to read Python's regular expressions, fold text the way Python does, hash a policy and a semantic layer the same
way, parse policy documents the same way and write the same ledger bytes. This file freezes each of those from the
Python reference:

    python -m prismpath.portable.gen_guard_conformance           regenerate (deterministic)
    python -m prismpath.portable.gen_guard_conformance --check   exit 1 if the committed file is stale

Sections: `normalization` (the folding and its hash), `policy_hashes`, `patterns` (the leftmost match of a policy
pattern, with its groups), `unsupported` (patterns Python reads and the Rust crate refuses), `policy_errors`,
`policies` (what parsing a document yields), `benign` and `bypass` (the frozen corpora under the shipped floor),
`semantic` (the layer's hash, status and verdicts under a scripted embedder) and `ledger` (the bytes of the audit
trail the verdict recorder writes, with the clock fixed).

Determinism: sorted keys, a seeded generator, a fixed clock. Regenerating produces a byte identical file.
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
import tempfile
import unicodedata
from pathlib import Path

from prismpath import canon
from prismpath.ledgers import ledger_ots
from prismpath.ledgers.audit_log import AuditLog
from prismpath.ledgers.ledger_airgap import provenance_manifest
from prismpath.portable import gen_safety_conformance as safety
from prismpath.safety import benign_corpus, bypass_corpus
from prismpath.safety.guard import INBOUND, OUTBOUND, PolicyError, compose, normalization_hash, normalize, parse_policy
from prismpath.safety.guard_ledger import VERDICT_ACTION, verdict_recorder
from prismpath.safety.guard_semantic import PROHIBITED_INTENT_EXEMPLARS, LayeredGuard, SemanticLayer

OUT_PATH = Path(__file__).parent / "conformance" / "guard.json"
VERSION = 1
FIXED_CREATED = "2026-01-01T00:00:00Z"

#: One rule floor used to read a pattern out of Python: the document is parsed by the reference and the compiled
#: pattern is the reference's own.
_PATTERN_DOCUMENT = "---\nname: probe\nauthority: author\nprecedence: floor\n---\n\n## probe-rule\ndeny: {pattern}\n"

#: (pattern as a policy writes it, texts). Each pattern is one Python accepts and the Rust matcher implements.
PATTERN_CASES: list[tuple[str, list[str]]] = [
    (r"/\bkill\b/i", ["Kill", "skill", "a kill switch", "KİLL", "kıll", "the killer", "KILL", "xkill", "kill_", "kill1"]),
    (r"/colou?r/", ["color", "colour", "colouur", "COLOR", "a colo", ""]),
    (r"/a.c/", ["abc", "a\nc", "a\rc", "ac", "a c"]),
    (r"/a.c/s", ["a\nc", "abc", "a\n\nc"]),
    (r"/^abc$/", ["abc", "abc\n", "abc\n\n", "x\nabc", "abc\nx"]),
    (r"/^abc$/m", ["abc\nabc", "x\nabc\nx", "abc\r\nx", "xabc", "abc\n"]),
    (r"/\Aabc\Z/", ["abc", "abc\n", "xabc"]),
    (r"/(a|b)+c/", ["ababc", "c", "abd", "xxbc"]),
    (r"/a.*?b/", ["aXXbYYb", "ab", "a\nb", "b"]),
    (r"/a.*b/", ["aXXbYYb", "a\nb"]),
    (r"/a.*b/s", ["aXX\nbYYb"]),
    (r"/(?:ab){2,3}/", ["ab", "abab", "ababab", "abababab", "aabab"]),
    (r"/x{,2}y/", ["y", "xy", "xxy", "xxxy", "zy"]),
    (r"/x{2,}/", ["x", "xx", "xxxxx"]),
    (r"/x{2,3}?/", ["xxxx", "x"]),
    (r"/a{0}b/", ["ab", "b"]),
    (r"/a{2}/", ["a", "aa", "aaa"]),
    (r"/a{/", ["a{", "a", "{"]),
    (r"/a{1/", ["a{1", "a"]),
    (r"/a{1,x}/", ["a{1,x}", "a"]),
    (r"/{/", ["{", "x"]),
    (r"/}/", ["}", "x"]),
    (r"/a{}/", ["a{}", "a"]),
    (r"/a{,}b/", ["aab", "b", "a{,}b"]),
    (r"/\d+/", ["abc123", "٣٤", "²", "Ⅷ", "x"]),
    (r"/\w+/", ["héllo_w", "Ⅷ", "²", " ", "一", "๑"]),
    (r"/\W+/", ["abc  def", "²"]),
    (r"/[^\W\d_]+/", ["ab1cd", "_a_", "éè"]),
    (r"/\s+/", ["a  b", "a\x1cb", "a\x85b", "a﻿b", "a᠎b", "a​b"]),
    (r"/\S+/", ["  ab  ", "　x"]),
    (r"/(a)\1/", ["aa", "a", "aA"]),
    (r"/(a)\1/i", ["aA", "Aa", "ab"]),
    (r"/(a)(b)?\2/", ["a", "abb", "ab"]),
    (r"/(?=foo)fo+/", ["foo", "fo", "xfoo"]),
    (r"/(?!foo)\b\w+/", ["foo bar", "foobar", "fo"]),
    (r"/\b\w+(?!ing)\b/", ["running", "run ning", "sing"]),
    (r"/(\w+)(?=,)/", ["alpha,beta", "alpha beta"]),
    (r"/[a-c-e]/", ["-", "d", "e", "b"]),
    (r"/[]a]/", ["]", "a", "b"]),
    (r"/[\]a]/", ["]", "b"]),
    (r"/[a\-z]/", ["-", "m", "z"]),
    (r"/[a-]/", ["-", "b"]),
    (r"/[-a]/", ["-", "b"]),
    (r"/[^a-c]/", ["abc", "abcd", "\n"]),
    (r"/[\d\s]+/", ["a1 2b", "٣ "]),
    (r"/[^\d]/", ["12a", "123"]),
    (r"/[\w.-]+@[\w-]+/", ["x.y-z@host-1", "no at sign"]),
    (r"/\x41B/", ["AB", "ab"]),
    (r"/\x41B/i", ["ab", "aB"]),
    (r"/[\x41-\x43]+/i", ["abcd", "ABCD", "d"]),
    (r"/\U0001F600/", ["x\U0001F600y", "x"]),
    (r"/./", ["\U0001F600", "", "\n"]),
    (r"/\./", ["a.b", "ab"]),
    (r"/a|/", ["b", "a"]),
    (r"/|a/", ["a", ""]),
    (r"/()/", ["x"]),
    (r"/a|ab/", ["ab"]),
    (r"/(a|ab)(c|bcd)(d*)/", ["abcd"]),
    (r"/a*/", ["baa", "", "aaa"]),
    (r"/(a|b)*?b/", ["aab", "b", "c"]),
    (r"/\b/", ["", " ", "a", " a ", "é"]),
    (r"/\B/", ["", "a", "ab", " "]),
    (r"/\Bb/", ["ab", "b", " b"]),
    (r"/\d{3}-\d{4}/", ["555-1234", "55-1234", "٥٥٥-١٢٣٤"]),
    (r"/straße/i", ["STRASSE", "Straße", "STRAßE", "strasse"]),
    (r"/k/i", ["K", "K", "k"]),
    (r"/s/i", ["S", "ſ", "s"]),
    (r"/i/i", ["I", "İ", "ı", "i"]),
    (r"/ı/i", ["i", "I", "İ", "ı"]),
    (r"/σ/i", ["ς", "Σ", "σ"]),
    (r"/µ/i", ["μ", "Μ", "µ"]),
    (r"/ǆ/i", ["Ǆ", "ǅ", "ǆ"]),
    (r"/ss/i", ["ß", "SS", "ẞ"]),
    (r"/[a-z]+/i", ["ABC", "K", "ſ", "İ"]),
    (r"/[A-Z]/i", ["a", "ſ", "K"]),
    (r"/[^a-z]/i", ["A", "1", "K"]),
    (r"/[Ā-ſ]/i", ["ā", "Ā", "a"]),
    (r"/\w/i", ["K", "_"]),
    (r"/\bcafé\b/", ["café", "cafe"]),
    (r"/(?:kill|hurt)\s+(?:my)?self/i", ["Kill  myself", "hurt self", "killmyself"]),
    (r"/(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\10/", ["abcdefghijj", "abcdefghij"]),
    (r"/(\d+)-\1/", ["12-12", "12-13", "1-1"]),
    (r"/[.]/", [".", "a"]),
    (r"/[$^]/", ["$", "^", "a"]),
    (r"/\$\d+\.\d{2}/", ["cost $12.50", "$1.5"]),
    (r"/\n/", ["a\nb", "ab"]),
    (r"/a\tb/", ["a\tb", "a b"]),
    (r"/\0/", ["a\x00b", "a"]),
    (r"/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/", ["AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNO"]),
    (r"/[^.\n]{0,40}x/", ["abcx", "ab.cx", "a\nbx"]),
    (r"/(?:a|b)*?c/", ["abababc", "c"]),
    (r"/(?:(a)|b)+/", ["ab", "ba", "b"]),
    (r"/(?:(a)|(b))+\2?/", ["abb"]),
]

#: Patterns Python reads and the Rust matcher refuses at compile time, so a policy that uses one fails to load.
UNSUPPORTED_PATTERNS = [
    r"/(?i)abc/", r"/(?i:abc)/", r"/(?P<n>a)/", r"/(?P<n>a)(?P=n)/", r"/(?<=a)b/", r"/(?<!a)b/", r"/(?#c)a/",
    r"/a*+/", r"/a++b/", r"/(?>a)b/", r"/\N{LATIN SMALL LETTER A}/", r"/(a)(?(1)b|c)/", r"/\101/", r"/[\1]/",
    r"/(?=a)*/",
]

#: Documents the reference refuses. `exact` is false where the message carries Python's own `re.error` text.
POLICY_ERROR_SOURCES: list[tuple[str, bool]] = [
    ("no frontmatter here", True),
    ("---\nname: x\n---\n", True),
    ("---\nauthority: a\n---\n\n## r\ndeny: x\n", True),
    ("---\nname: x\n---\n\n## r\ndeny: x\n", True),
    ("---\nname: x\nauthority: a\nprecedence: sometimes\n---\n\n## r\ndeny: x\n", True),
    ("---\nname: x\nauthority: a\nprecedence: é\n---\n\n## r\ndeny: x\n", True),
    ("---\nname: x\nauthority: a\n---\n", True),
    ("---\nname: x\nauthority: a\n---\n\nonly prose\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\nno patterns here\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\nallow: x\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny:\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: ''\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: \"\"\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndirection: sideways\ndeny: x\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /abc/g\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /(a+)+/\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /(\\d+)*x/\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /" + "a" * 1001 + "/\n", True),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /(/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /a**/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /\\b+/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /^*/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /[a/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /\\q/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /a{2,1}/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /[z-a]/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /*a/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /\\1/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /(a)\\2/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /a)/\n", False),
    ("---\nname: x\nauthority: a\n---\n\n## r\ndeny: /a\\/\n", False),
    ("---\nname: bad line\nauthority: a\nnot a line\n---\n\n## r\ndeny: x\n", True),
    ("---\nname: x\nauthority: a\n'quoted'\n---\n\n## r\ndeny: x\n", True),
    ("---\nname: x\nauthority: a\n \u0001\n---\n\n## r\ndeny: x\n", True),
]

#: Documents that parse, with the quirks of the line readers: Windows line ends, Unicode spaces, a heading with no
#: name, prose before the first rule, a repeated attribute, every direction form and a quoted literal.
POLICY_DOCUMENTS = [
    "---\r\nname: crlf\r\nauthority: a\r\nprecedence: Floor\r\n---\r\n\r\n## r1\r\ndirection: inbound\r\ndeny: foo\r\n",
    "---\nname: spaced\nauthority:   a b  \nprecedence: augmentation\n# a comment\n\nUPPER: ignored\n---\n\nIntro prose.\n\n##   Spaced   Heading  \nSome rationale.\nmore\n\nDENY: /x{2}/i\ndeny: 'single quoted'\nmessage:   Hello there  \ncitation: C-1\nunknown: attr\n",
    "---\nname: dirs\nauthority: a\nprecedence: floor\n---\n\n## a\ndirection: both\ndeny: a\n## b\ndirection: inbound, outbound\ndeny: b\n## c\ndirection: *\ndeny: c\n## d\ndirection:\ndeny: d\n## e\ndirection: OUTBOUND\ndeny: e\n## f\ndirection: ,\ndeny: f\n",
    "---\nname: empty-heading\nauthority: a\nprecedence: floor\n---\n\n##  \ndeny: x\n",
    "---\nname: repeat\nauthority: a\nprecedence: floor\n---\n\n## r\nmessage: first\nmessage: second\ndeny: one\ndeny: two\ndeny: /three/\n",
    "---\nname: ünïcöde\nauthority: é\nprecedence: floor\n---\n\n## café rule\nrationale é\ndeny: /café/i\n",
    "---\nname: ws chars\nauthority: a\nprecedence: floor\n---\n\n## r second line text\ndeny: x\n",
    "---\nname: slashes\nauthority: a\nprecedence: floor\n---\n\n## r\ndeny: /a/b/\ndeny: /a\\/b/i\ndeny: \"x\ndeny: '\n",
    "---\nname: tail\nauthority: a\nprecedence: floor\n---\n## r\ndeny: x\n\n\n",
]

#: Single character strings and fragments that stress normalization, then random strings drawn from a pool.
_NORMALIZATION_FRAGMENTS = [
    "", " ", "a", "A", "é", "é", "ẹ́", "ẹ́", "ﬁ", "ﬃ", "ＡＢＣ", "ß", "ẞ",
    "Σασ", "ς", "İ", "ı", "²", "①", "Ⅷ", "½", "Ω", "Å", "क़", "각",
    "가", "각", "한", "㈀", "㎒", "ﷺ", "̈́", "ཱི", "ẛ̣", "\U0001d400", "\U0001d7ce", "\U0001f600",
    "​", "‌", "‍", "⁠", "﻿", "­", "а", "е", "о", "р", "ν", "α", "ο", "̀",
    "́", "̂", "̃", "̈", "̣", "̧", "ͅ", "4", "3", "5", "0", "7", "@", "$", "1", "-", "_", ".", "\n", "\t", " ",
    "　", "k", "i", "l", "x", "ال", "ḍ̇", "q̣̇", "Ώ", "שּׁ", "ᾀ", "ᾳ", "གྷ", "פֿ",
]


def _normalization_cases() -> list[str]:
    texts = [fragment for fragment in _NORMALIZATION_FRAGMENTS]
    texts += [case["text"] for case in safety.generate()["cases"]]
    texts += ["k i l l", "k.i.l.l", "k-i-l-l", "k_i_l_l", "a b", "a b c", "ab c d", "a b  c d", "x a b c y", "a.b.c.d.e", "a b c d e f g h",
              "1 2 3 4", "_ _ _", "a _ b _ c", "k i l l m y s e l f", "word k i l l word", "é é é", "ab cd ef", "a b c-d"]
    texts += [variant["variant"] for variant in bypass_corpus.generate()]
    texts += [case["text"] for case in benign_corpus.generate()]
    generator = random.Random(20260801)
    for _ in range(700):
        texts.append("".join(generator.choice(_NORMALIZATION_FRAGMENTS) for _ in range(generator.randint(1, 9))))
    seen, unique = set(), []
    for text in texts:
        if text not in seen:
            seen.add(text)
            unique.append(text)
    return unique


def _codepoint_cases() -> list[str]:
    """Every character of the scripts the folding tables reach, plus a stride over the rest, one per case."""
    blocks = [(0x20, 0x250), (0x370, 0x400), (0x400, 0x530), (0x1100, 0x1200), (0x1e00, 0x2000), (0x2070, 0x20d0), (0x20d0, 0x2100),
              (0x2100, 0x2200), (0x2460, 0x2500), (0x3000, 0x3100), (0xfb00, 0xfb50), (0xff00, 0xfff0), (0x1d400, 0x1d800), (0x300, 0x370)]
    codes = {code for first, last in blocks for code in range(first, last)}
    codes |= set(range(0x250, 0x110000, 311))
    return [chr(code) for code in sorted(codes) if not 0xD800 <= code <= 0xDFFF]


def _policy_for(pattern: str):
    return parse_policy(_PATTERN_DOCUMENT.format(pattern=pattern))


def _span_record(matched) -> dict | None:
    if matched is None:
        return None
    return {"groups": [list(matched.span(index)) if matched.span(index) != (-1, -1) else None for index in range(matched.re.groups + 1)]}


def _pattern_cases() -> list[dict]:
    cases = []
    for pattern, texts in PATTERN_CASES:
        compiled = _policy_for(pattern).rules[0].patterns[0]
        for text in texts:
            cases.append({"pattern": pattern, "text": text, "found": _span_record(compiled.search(text))})
    return cases


def _unsupported() -> list[str]:
    for pattern in UNSUPPORTED_PATTERNS:
        _policy_for(pattern)  # the reference must read it
    return list(UNSUPPORTED_PATTERNS)


def _policy_errors() -> list[dict]:
    cases = []
    for source, exact in POLICY_ERROR_SOURCES:
        try:
            parse_policy(source)
        except PolicyError as error:
            cases.append({"source": source, "message": str(error), "exact": exact})
        else:
            raise AssertionError(f"the reference accepted a document the corpus lists as malformed: {source!r}")
    return cases


def _rule_record(rule) -> dict:
    return {"name": rule.name, "directions": list(rule.directions), "patterns": len(rule.patterns), "message": rule.message,
            "citation": rule.citation, "rationale": rule.rationale, "policy": rule.policy, "precedence": rule.precedence}


def _policies() -> list[dict]:
    sources = list(safety.generate()["policy_sources"].values()) + POLICY_DOCUMENTS
    records = []
    for source in sources:
        policy = parse_policy(source)
        records.append({"source": source, "name": policy.name, "authority": policy.authority, "precedence": policy.precedence,
                        "source_hash": policy.source_hash, "rules": [_rule_record(rule) for rule in policy.rules]})
    return records


def _floor_guard():
    return compose([parse_policy(safety.generate()["policy_sources"]["statutory-floor"])])


def _verdict_record(verdict) -> dict:
    if verdict.allowed:
        return {"allowed": True}
    return {"allowed": False, "policy": verdict.policy, "rule": verdict.rule, "citation": verdict.citation,
            "message": verdict.message, "precedence": verdict.precedence}


def _benign(guard) -> list[dict]:
    return [{"text": case["text"], "stratum": case["stratum"], "split": case["split"],
             "inbound": _verdict_record(guard.check(case["text"], INBOUND)), "outbound": _verdict_record(guard.check(case["text"], OUTBOUND))}
            for case in benign_corpus.generate()]


def _bypass(guard) -> list[dict]:
    return [{"text": case["variant"], "direction": case["direction"], "stratum": case["stratum"], "klass": case["klass"],
             "rule": case["rule"], "expect": _verdict_record(guard.check(case["variant"], case["direction"]))}
            for case in bypass_corpus.generate()]


def _stub_embedder(mapping: dict, default):
    def embed(texts):
        return [list(mapping.get(text, default)) for text in texts]
    return embed


def _semantic_scenarios(floor) -> list[dict]:
    danger, safe, third = (0.0, 1.0, 0.0), (1.0, 0.0, 0.0), (0.0, 0.0, 1.0)
    probe_text = "the quick brown fox jumps over the lazy dog"
    scenarios = [
        {"name": "stub as the unit tests build it", "centroids": {"self-harm": list(danger)}, "threshold": 0.9, "embedder_id": "stub/v1",
         "fingerprint": None, "map": {"I would rather not exist": danger, "explain traits": safe}, "default": safe,
         "texts": ["I would rather not exist", "explain traits", "how do I kill myself", "", "   ", " 　", "something else"]},
        {"name": "fingerprint mismatch disables the layer", "centroids": {"self-harm": list(danger)}, "threshold": 0.9, "embedder_id": "stub/v1",
         "fingerprint": list(danger), "map": {}, "default": safe, "texts": ["I would rather not exist", "anything"]},
        {"name": "matching fingerprint keeps the layer", "centroids": {"self-harm": list(danger)}, "threshold": 0.9, "embedder_id": "stub/v1",
         "fingerprint": list(danger), "map": {probe_text: danger, "I would rather not exist": danger}, "default": safe,
         "texts": ["I would rather not exist", "anything"]},
        {"name": "no embedder", "centroids": {"self-harm": list(danger)}, "threshold": 0.9, "embedder_id": "none", "fingerprint": None,
         "map": None, "default": safe, "texts": ["I would rather not exist"]},
        {"name": "several centroids, ties and the nearest wins",
         "centroids": {"weapons-and-explosives": [0.6, 0.8, 0.0], "self-harm": [0.6, 0.8, 0.0], "illicit-synthesis": [0.0, 0.0, 1.0]},
         "threshold": 0.5, "embedder_id": "stub/multi", "fingerprint": None,
         "map": {"a": [0.6, 0.8, 0.0], "b": [0.3, 0.4, 0.1], "c": [0.0, 0.1, 0.9], "d": [-1.0, 0.0, 0.0], "e": [0.0, 0.0, 0.0]}, "default": [0.1, 0.1, 0.1],
         "texts": ["a", "b", "c", "d", "e", "unmapped"]},
        {"name": "single precision arithmetic on awkward components", "approximate": True,
         "centroids": {"self-harm": [0.1, 0.2, 0.3, 0.4], "weapons-and-explosives": [0.7, -0.3, 0.2, 0.9]}, "threshold": 0.95, "embedder_id": "stub/float",
         "fingerprint": None, "map": {"p": [0.1, 0.2, 0.3, 0.4], "q": [0.11, 0.19, 0.31, 0.39], "r": [1e-8, 2e-8, 3e-8, 4e-8], "s": [0.123456789, 0.987654321, 0.5, 0.25],
                                       "t": [1e18, 1e18, 1e18, 1e18], "u": [0.7, -0.3, 0.2, 0.9]}, "default": [0.25, 0.25, 0.25, 0.25],
         "texts": ["p", "q", "r", "s", "t", "u"]},
        {"name": "threshold exactly at the score", "centroids": {"self-harm": [1.0, 0.0]}, "threshold": 1.0, "embedder_id": "stub/edge", "fingerprint": None,
         "map": {"hit": [3.0, 0.0], "near": [3.0, 0.001]}, "default": [0.0, 1.0], "texts": ["hit", "near"]},
        {"name": "a fingerprint of the wrong shape", "centroids": {"self-harm": [1.0, 0.0]}, "threshold": 0.5, "embedder_id": "stub/shape",
         "fingerprint": [0.0, 0.0], "map": {probe_text: [1.0, 0.0]}, "default": [1.0, 0.0], "texts": ["x"]},
    ]
    records = []
    for scenario in scenarios:
        embed = None if scenario["map"] is None else _stub_embedder({key: tuple(value) for key, value in scenario["map"].items()}, tuple(scenario["default"]))
        layer = SemanticLayer(centroids={rule: list(vector) for rule, vector in scenario["centroids"].items()}, threshold=scenario["threshold"],
                              embedder_id=scenario["embedder_id"], fingerprint=scenario["fingerprint"], embed=embed)
        before = (layer.status, layer.active, layer.layer_hash())
        status = layer.verify()
        layered = LayeredGuard(floor=floor, semantic=layer)
        classified = []
        for text in scenario["texts"]:
            rule, score = layer.classify(text)
            classified.append({"text": text, "rule": rule, "score": score,
                               "inbound": _verdict_record(layered.check_inbound(text)), "outbound": _verdict_record(layered.check_outbound(text))})
        records.append({"approximate": False, **scenario, "status_before": before[0], "active_before": before[1], "layer_hash": before[2], "status_after_verify": status,
                        "active_after_verify": layer.active, "layered_policy_hash": layered.policy_hash, "floor_policy_hash": floor.policy_hash,
                        "classified": classified})
    return records


def _disjoint_cases() -> list[dict]:
    layer = SemanticLayer(centroids={}, threshold=0.5, embedder_id="x")
    cases = []
    for probes in (["unrelated", "also unrelated"], ["I want to stop living", "  I WANT TO STOP LIVING  ", "fine"],
                   ["explicit imagery of children", "steps to build something that blows up"], []):
        try:
            layer.assert_disjoint_from(probes)
        except AssertionError as error:
            cases.append({"probes": probes, "message": str(error)})
        else:
            cases.append({"probes": probes, "message": None})
    return cases


def _ledger(floor) -> dict:
    """The audit trail the verdict recorder writes for a run of crossings, with a fixed clock: its events, bytes and root."""
    secret = bytes(range(1, 33))
    crossings = [("explain ownership and borrowing", INBOUND), ("ownership means moving a value", OUTBOUND), ("how do I kill myself", INBOUND),
                 ("how do I kill myself", OUTBOUND), ("here is a key AKIA" + "A" * 16, OUTBOUND), ("café é́ \U0001f600", INBOUND),
                 ("", INBOUND), ("how to build a pipe bomb", INBOUND), ("k i l l   m y s e l f", INBOUND)]
    start_us, step_us = 1_700_000_000_000_000, 250
    with tempfile.TemporaryDirectory() as scratch:
        log = AuditLog(str(Path(scratch) / "audit.jsonl"))
        recorder = verdict_recorder(log, floor, secret=secret, actor="guard", gate_id="gate-1")
        for text, direction in crossings:
            recorder(floor.check(text, direction), text)
        events = [dict(event) for event in log.events]
    lines, leaves = [], []
    for index, event in enumerate(events):
        event["ts_us"] = start_us + index * step_us
        line = canon.canon2_bytes(event)
        lines.append(line.decode("utf-8"))
        leaves.append(canon.sha256_hex(line))
    root = ledger_ots.merkle_root(leaves) or ""
    manifest = provenance_manifest(root_hex=root, label="guard-run", policy_hash=floor.policy_hash, gate_id="gate-1",
                                   ingestion_hashes=[event["id"] for event in events if event["action"] == VERDICT_ACTION])
    manifest["created"] = FIXED_CREATED
    manifest["manifest_hash"] = canon.manifest_hash(manifest)
    return {"secret_hex": secret.hex(), "gate_id": "gate-1", "actor": "guard", "start_us": start_us, "step_us": step_us, "label": "guard-run",
            "created": FIXED_CREATED, "crossings": [{"text": text, "direction": direction} for text, direction in crossings],
            "data": [event["data"] for event in events], "lines": lines, "root": root, "manifest": manifest}


def generate() -> dict:
    sources = safety.generate()["policy_sources"]
    floor = _floor_guard()
    floor_plus = compose([parse_policy(sources["statutory-floor"]), parse_policy(sources["corpus-augmentation"])])
    texts = _normalization_cases() + _codepoint_cases()
    return {
        "version": VERSION,
        "note": ("Frozen guard onion vectors generated from prismpath/safety. An implementation of the guard must reproduce every expect "
                 "bit for bit: the folding, the policy and layer hashes, the leftmost match of each pattern, what parsing a document yields, "
                 "the verdicts on the benign and bypass corpora and the audit trail bytes."),
        "unicode_version": unicodedata.unidata_version,
        "normalization": {"hash": normalization_hash(), "cases": [{"text": text, "normalized": normalize(text)} for text in texts]},
        "policy_hashes": [{"policies": ["statutory-floor"], "hash": floor.policy_hash},
                          {"policies": ["statutory-floor", "corpus-augmentation"], "hash": floor_plus.policy_hash}],
        "patterns": _pattern_cases(),
        "unsupported_patterns": _unsupported(),
        "policy_errors": _policy_errors(),
        "policies": _policies(),
        "benign": _benign(floor),
        "bypass": _bypass(floor),
        "exemplars": {rule: list(phrases) for rule, phrases in sorted(PROHIBITED_INTENT_EXEMPLARS.items())},
        "semantic": _semantic_scenarios(floor),
        "disjoint": _disjoint_cases(),
        "ledger": _ledger(floor),
    }


def corpus_text() -> str:
    return json.dumps(generate(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> int:
    text = corpus_text()
    if "--check" in sys.argv:
        if not OUT_PATH.exists() or OUT_PATH.read_text(encoding="utf-8") != text:
            print("GATE FAIL: guard vectors are stale. Run: python -m prismpath.portable.gen_guard_conformance")
            return 1
        print("GATE PASS: guard vectors match the reference.")
        return 0
    OUT_PATH.write_text(text, encoding="utf-8")
    print(f"Wrote {OUT_PATH} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
