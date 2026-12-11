# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Python half of the fuzz test of the Rust syntax tree reader (`prismpath-hotswap-rs/tests/test_pyast_fuzz.rs`).

    python -m prismpath.tests.pyast_fuzz_probe SEED COUNT
    python -m prismpath.tests.pyast_fuzz_probe identifiers
    python -m prismpath.tests.pyast_fuzz_probe lines SEED COUNT

writes COUNT random small Python texts, one JSON object a line, each with whether CPython's `ast.parse` accepts it. The texts are
made two ways. The first builds statements from templates whose holes (assignment targets, deletion targets, `for` and `with`
targets, parameters, call arguments, class bases, patterns, strings and numbers) are filled with every kind of expression,
valid or not, since what CPython refuses after parsing is mostly an expression in a place that takes a narrower one. The second
mutates those texts a token at a time. The generator is deterministic for a seed and reads no clock.
"""
from __future__ import annotations

import ast
import json
import os
import random
import sys
import warnings

NAMES = ["a", "b", "x", "self", "f", "k", "__debug__", "print", "match", "case", "type", "_"]
CONSTANTS = ["1", "0x1f", "1.5", "1j", "'s'", '"s"', "b's'", "None", "True", "False", "...", "0", "1_0", "1e3", "0b1", "0o7"]
STRINGS = ["'\\N{DIGIT ONE}'", "'\\N{nothing}'", "'\\x4'", "'\\u123'", "b'\\xff'", "b'\u00e9'", "'a' b'b'", "'a' 'b'", "f'{a}'", "f'{}'",
           "f'{a!x}'", "f'{a=}'", "f'{a:{b}}'", "f'{'", "f'}'", "f'{a b}'", "u'x'", "r'\\'", "rb'x'", "f'{a!r:>{b}}'", "'''x'''",
           "f'{lambda: 1}'", "f'{a:=1}'", "f'{(a:=1)}'", "f'{*a}'", "f'{yield}'", "'\\400'", "b'\\400'", "'\\U00110000'", "'\\ud800'",
           "f'{a}' 'b'", "b'a' f'b'", "f\'\'\'{#a\n}\'\'\'", "f\'\'\'{a#c\n}\'\'\'", "f\'\'\'{\na\n}\'\'\'", "f\'\'\'{a!r#c\n}\'\'\'", "f\'\'\'{a:#c\n}\'\'\'", "f\'\'\'{#a\nb}\'\'\'", "f'{a:{b}}{c:{d}}'", "f'{\"a\"}'", "f\"{'a'}\"", "f'{a}' f'{b}'", "f'{a for a in b}'", "f'{(a for a in b)}'", "f'{(a) for a in (b)}'", "f'{a, b for a in c}'", "f'{[a for a in b]}'", "f'{a:{b for b in c}}'", "f'{{{a}}}'", "f'{a!r:{b}}{c}'", "f'{a}{b}{c}'", "f\"{a['x']}\"", "f'{a\n}'", "f'''{a\n}'''", "'\\", "f'{a!}'", "f'{a:}}'", "f'{{}}'", "f'{a}}'"]
WALRUS = ["f(a:=1)", "x[a:=1]", "{a:=1}", "x = a:=1", "(a:=1, b)", "[a:=1]", "if a:=1:\n    pass", "while a:=1:\n    pass", "assert a:=1", "print(a:=1, b:=2)",
          "x[a:=1, c]", "x[a:=1:2]", "lambda: a:=1", "def f(a=b:=1): pass", "{a:=1: 2}", "{1: a:=2}", "f(x=a:=1)", "(yield a:=1)", "return a:=1", "x: a:=1",
          "with a:=1: pass", "del a:=1", "x if a:=1 else y", "f(**a:=1)", "f(*a:=1)", "[*a:=1]", "x = (a := 1)", "(a.b := 1)", "(a[0] := 1)", "((a) := 1)",
          "[x for x in y if a:=1]", "{**a:=1}", "f'{a:=1}'", "f'{(a:=1)}'", "class C(a:=1): pass", "@a:=1\ndef f(): pass", "@(a:=1)\ndef f(): pass",
          "for a in b:=1: pass", "import a:=1", "a: int = b:=1", "try: pass\nexcept a:=1: pass", "raise a:=1", "a = b = c:=1", "a += b:=1"]
DECORATORS = ["@a", "@a.b", "@a()", "@a[0]", "@(a)", "@a if b else c", "@lambda f: f", "@a:=1", "@(a:=1)", "@*a", "@a, b", "@a.b.c(d)[e]", "@-a", "@await a", "@yield", "@(yield)"]
NUMBERS = ["0_1", "1_", "0b12", "0o8", "1e", "1__2", "00", "01", "0_0", "1.e5", ".5j", "0xg", "1if a else b", "0_x1", "1 .real", "1.real",
           "1_000", "0xdead_beef", "1e+", "1e-3", "0.0_1", "09.5", "09", "0e0", "1jx", "1_j", "100000000000000000000"]
INFIX = ["+", "-", "*", "/", "//", "%", "**", "<<", ">>", "&", "|", "^", "@"]
UNICODE_NAMES = ["\u00e9", "\u65e5\u672c", "x\u00b2", "\U0001f600", "\u210c", "a\u00b7b", "\u00aa", "x\u0301", "\u0301x", "\u2118", "\u1e9e", "a\u200b", "\u00a0", "\u03bb", "\u0e01", "\u30a2"]
COMPARE = ["<", ">", "==", "!=", "<=", ">=", "in", "not in", "is", "is not"]


class Maker:
    def __init__(self, seed: int):
        self.random = random.Random(seed)

    def pick(self, items):
        return items[self.random.randrange(len(items))]

    def name(self) -> str:
        return self.pick(UNICODE_NAMES) if self.random.randrange(40) == 0 else self.pick(NAMES)

    def atom(self) -> str:
        choice = self.random.randrange(10)
        if choice < 4:
            return self.name()
        if choice < 7:
            return self.pick(CONSTANTS)
        if choice < 8:
            return self.pick(STRINGS)
        if choice < 9:
            return self.pick(NUMBERS)
        return self.pick(["()", "[]", "{}", "(a)", "((a))", "[a]", "{a}", "{a: b}", "..."])

    def expr(self, depth: int = 2) -> str:
        if depth <= 0 or self.random.randrange(4) == 0:
            return self.atom()
        sub = lambda: self.expr(depth - 1)      # noqa: E731
        kind = self.random.randrange(34)
        if kind == 0:
            return f"{sub()}({self.args(depth - 1)})"
        if kind == 1:
            return f"{sub()}.{self.name()}"
        if kind == 2:
            return f"{sub()}[{sub()}]"
        if kind == 3:
            return f"{sub()}[{sub()}:{sub()}]"
        if kind == 4:
            return f"({sub()}, {sub()})"
        if kind == 5:
            return f"[{sub()}, {sub()}]"
        if kind == 6:
            return f"{{{sub()}: {sub()}}}"
        if kind == 7:
            return f"{{{sub()}}}"
        if kind == 8:
            return f"[{sub()} for {self.target(depth - 1)} in {sub()}]"
        if kind == 9:
            return f"({sub()} for {self.target(depth - 1)} in {sub()} if {sub()})"
        if kind == 10:
            return f"lambda {self.params(depth - 1)}: {sub()}"
        if kind == 11:
            return f"({sub()} if {sub()} else {sub()})"
        if kind == 12:
            return f"({sub()} {self.pick(INFIX)} {sub()})"
        if kind == 13:
            return f"(-{sub()})"
        if kind == 14:
            return f"(not {sub()})"
        if kind == 15:
            return f"({sub()} {self.pick(COMPARE)} {sub()})"
        if kind == 16:
            return f"({sub()} and {sub()})"
        if kind == 17:
            return f"(await {sub()})"
        if kind == 18:
            return f"(yield {sub()})"
        if kind == 19:
            return f"(*{sub()})"
        if kind == 20:
            return f"({self.target(depth - 1)} := {sub()})"
        if kind == 21:
            return f"({sub()})"
        if kind == 22:
            return f"{{**{sub()}}}"
        if kind == 23:
            return f"[*{sub()}]"
        if kind == 24:
            return f"({sub()},)"
        if kind == 25:
            return f"{sub()}, {sub()}"
        if kind == 26:
            return f"{sub()} {self.pick(INFIX)}= {sub()}"
        if kind == 27:
            return f"{sub()}: {sub()}"
        if kind == 28:
            return f"{{{sub()} for {self.target(depth - 1)} in {sub()}}}"
        if kind == 29:
            return f"{{{sub()}: {sub()} for {self.target(depth - 1)} in {sub()}}}"
        if kind == 30:
            return f"({sub()} for {self.target(depth - 1)} in {sub()} for {self.target(depth - 1)} in {sub()})"
        if kind == 31:
            return f"(yield from {sub()})"
        if kind == 32:
            return f"{sub()} if {sub()} else {sub()}"
        return f"{sub()}[{sub()}, {sub()}]"

    def target(self, depth: int = 2) -> str:
        """A target, valid more often than not, and any expression the rest of the time."""
        if self.random.randrange(5) == 0:
            return self.expr(depth)
        if depth <= 0 or self.random.randrange(3) == 0:
            return self.name()
        kind = self.random.randrange(9)
        sub = lambda: self.target(depth - 1)      # noqa: E731
        if kind == 0:
            return f"{self.expr(depth - 1)}.{self.name()}"
        if kind == 1:
            return f"{self.expr(depth - 1)}[{self.expr(depth - 1)}]"
        if kind == 2:
            return f"({sub()}, {sub()})"
        if kind == 3:
            return f"[{sub()}, {sub()}]"
        if kind == 4:
            return f"*{sub()}, {sub()}"
        if kind == 5:
            return f"({sub()})"
        if kind == 6:
            return f"{sub()}, *{sub()}"
        if kind == 7:
            return f"({sub()},)"
        return f"[*{sub()}]"

    def params(self, depth: int = 1) -> str:
        pieces = ["a", "b=1", "*c", "*", "**k", "/", "a: int", "x: int = 2", "*, d", "e=1", "*a", "**b", "a=1", "c"]
        pieces += [f"{self.name()}={self.expr(depth)}", f"*{self.name()}: {self.expr(depth)}", f"{self.name()}: {self.expr(depth)}"]
        return ", ".join(self.pick(pieces) for _ in range(self.random.randrange(5)))

    def args(self, depth: int = 1) -> str:
        pieces = ["a", "b=1", "*c", "**k", "a for a in b", "1=2", "a.b=1", "(a)=1", "a:=1", "*c=1", "None=1", "True=1", "a=1, a=2",
                  "**k, *c", "**k, a", "*a, b", "b=1, *c", "b=1, a", "b=1, **k, a=3", "**k, **j", "*a, *b", "a, b for b in c", "(a for a in b), c",
                  "a for a in b, c", "lambda: 1=2", "f(x)=1", "'s'=1", "*", "**", "a,,", ",", "a=", "=1", "a b"]
        pieces += [f"{self.expr(depth)}", f"{self.name()}={self.expr(depth)}", f"*{self.expr(depth)}", f"**{self.expr(depth)}"]
        return ", ".join(self.pick(pieces) for _ in range(self.random.randrange(4)))

    def pattern(self, depth: int = 2) -> str:
        if depth <= 0:
            return self.pick(["_", "a", "1", "'s'", "None", "-1", "1+2j", "a.b", "x.y.z", "*a", "**k", "1 | 2", "a | b", "a as b"])
        sub = lambda: self.pattern(depth - 1)      # noqa: E731
        kind = self.random.randrange(14)
        if kind == 0:
            return f"[{sub()}, {sub()}]"
        if kind == 1:
            return f"({sub()}, {sub()})"
        if kind == 2:
            return f"{{'k': {sub()}}}"
        if kind == 3:
            return f"{self.name()}({sub()})"
        if kind == 4:
            return f"{self.name()}(a={sub()})"
        if kind == 5:
            return f"{sub()} | {sub()}"
        if kind == 6:
            return f"{sub()} as {self.name()}"
        if kind == 7:
            return f"{{**{self.name()}}}"
        if kind == 8:
            return f"[*{self.name()}, {sub()}]"
        if kind == 9:
            return f"{{{sub()}: {sub()}}}"
        if kind == 10:
            return f"{self.name()}({sub()}, a={sub()}, {sub()})"
        if kind == 11:
            return f"{self.expr(1)}"
        if kind == 12:
            return f"{{**{self.name()}, 'k': 1}}"
        return f"[*_, *_]"

    def statement(self, depth: int = 2) -> str:
        t, e, n = (lambda: self.target(depth)), (lambda: self.expr(depth)), self.name      # noqa: E731
        kind = self.random.randrange(66)
        kind = kind if kind < 60 else 20
        simple = {
            0: lambda: f"{t()} = {e()}", 1: lambda: f"{t()} = {t()} = {e()}", 2: lambda: f"{t()} {self.pick(INFIX)}= {e()}",
            3: lambda: f"{t()}: {e()} = {e()}", 4: lambda: f"{t()}: {e()}", 5: lambda: f"del {t()}", 6: lambda: f"del {t()}, {t()}",
            7: lambda: f"for {t()} in {e()}:\n    pass", 8: lambda: f"async def g():\n    async for {t()} in {e()}:\n        pass",
            9: lambda: f"with {e()} as {t()}:\n    pass", 10: lambda: f"with ({e()} as {t()}, {e()} as {t()}):\n    pass",
            11: lambda: f"try:\n    pass\nexcept {e()} as {t()}:\n    pass", 12: lambda: f"import {n()} as {self.pick(NAMES + ['a.b'])}",
            13: lambda: f"def f({self.params()}):\n    pass", 14: lambda: f"{e()}({self.args()})", 15: lambda: f"class C({self.args()}):\n    pass",
            16: lambda: f"@{e()}\ndef f():\n    pass", 17: lambda: f"match {e()}:\n    case {self.pattern()}:\n        pass",
            18: lambda: f"global {n()}", 19: lambda: f"nonlocal {n()}", 20: lambda: f"{e()}", 21: lambda: f"return {e()}",
            22: lambda: f"assert {e()}, {e()}", 23: lambda: f"raise {e()} from {e()}", 24: lambda: f"if {e()}:\n    pass",
            25: lambda: f"*{e()}", 26: lambda: f"*{t()}, = {e()}", 27: lambda: f"print(*{e()}, **{e()})",
            28: lambda: f"from {self.pick(['x', '.', '..', 'x.y', '__future__', '.x'])} import {self.pick(['a', '(a, b)', '*', 'a as b', '(a,)', 'a,', '()', 'a as b.c'])}",
            29: lambda: f"{n()} = lambda {self.params()}: {e()}", 30: lambda: f"x = {self.pick(STRINGS)}", 31: lambda: f"x = {self.pick(NUMBERS)}",
            32: lambda: f"{self.pick(['if', 'while', 'for', 'else', 'elif', 'try', 'except', 'finally', 'with', 'def', 'class'])} {e()}:\n    pass",
            33: lambda: f"def f():\n    {self.pick(['yield', 'return', 'await a', 'yield from a', 'nonlocal x', 'global x'])}",
            34: lambda: f"class C:\n    {self.pick(['return', 'yield', 'x = (yield)'])}", 35: lambda: f"break", 36: lambda: f"continue",
            37: lambda: f"type {n()} = {e()}", 38: lambda: f"type {n()}[{self.pick(['T', 'T: int', '*T', '**P', 'T = int', 'T, T'])}] = {e()}",
            39: lambda: f"def f[{self.pick(['T', 'T: int', '*T', '**P', 'T = int', 'T, T', 'T: (int, str)'])}]():\n    pass",
            40: lambda: f"class C[{self.pick(['T', 'T: int', '*T', '**P', 'T, T'])}]:\n    pass",
            41: lambda: f"try:\n    pass\nexcept* {e()}:\n    pass", 42: lambda: f"try:\n    pass\nexcept {e()}, {e()}:\n    pass",
            43: lambda: f"try:\n    pass\nfinally:\n    pass\nexcept:\n    pass", 44: lambda: f"with {e()}, {e()}:\n    pass",
            45: lambda: f"with ({e()}, {e()}):\n    pass", 46: lambda: f"x = {e()}; y = {e()}",
            47: lambda: f"if {e()}:\n  pass\n else:\n  pass", 48: lambda: f"while {e()}:\n    break\nelse:\n    pass",
            49: lambda: f"async with {e()} as {t()}:\n    pass", 50: lambda: f"await {e()}", 51: lambda: f"print >> {e()}",
            52: lambda: f"exec {e()}", 53: lambda: f"{e()} = yield", 54: lambda: f"x = *{e()}", 55: lambda: f"x = *{e()}, {e()}",
            56: lambda: f"for {t()} in *{e()}, {e()}:\n    pass", 57: lambda: f"return {e()}, *{e()}", 58: lambda: f"del ({t()})",
            59: lambda: f"[{e()} for {t()} in {e()}] = {e()}",
        }
        if kind == 20 and self.random.randrange(3) == 0:
            return self.pick(WALRUS) if self.random.randrange(2) else f"{self.pick(DECORATORS)}\ndef f():\n    pass"
        return simple[kind]()

    def text(self) -> str:
        count = self.random.choice([1, 1, 1, 2, 3])
        return "\n".join(self.statement(self.random.choice([1, 2, 3])) for _ in range(count)) + self.random.choice(["", "\n"])

    def mutate(self, text: str) -> str:
        """A copy of `text` with one to three edits of a character or a token."""
        pieces = [text]
        for _ in range(self.random.choice([1, 1, 2, 3])):
            current = pieces[0]
            if not current:
                break
            at = self.random.randrange(len(current))
            kind = self.random.randrange(6)
            if kind == 0:
                current = current[:at] + current[at + 1:]
            elif kind == 1:
                current = current[:at] + self.pick(list("()[]{}:,.=*!@#'\"\\ \n\t+-0a<>|&~%^;")) + current[at:]
            elif kind == 2:
                current = current[:at] + self.pick(["not ", "lambda ", "yield ", "await ", "*", "**", " as ", " for ", " in ", " if ", " else ", ":=", "->"]) + current[at:]
            elif kind == 3:
                words = current.split(" ")
                if len(words) > 1:
                    first, second = self.random.randrange(len(words)), self.random.randrange(len(words))
                    words[first], words[second] = words[second], words[first]
                    current = " ".join(words)
            elif kind == 4:
                end = min(len(current), at + self.random.randrange(1, 6))
                current = current[:end] + current[at:end] + current[end:]
            else:
                current = current[:at] + self.random.choice(["", "\n", "\n    ", "\n  ", " "]) + current[at:]
            pieces[0] = current
        return pieces[0]


def accepted(text: str) -> bool:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(text)
        return True
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False


def real_lines(seed: int, count: int) -> int:
    """Single statements of the standard library, one or two together, with a character or a token changed in most, so the shapes
    are those of real programs and not of the templates."""
    import glob
    maker = Maker(seed)
    pool = []
    for path in sorted(glob.glob(os.path.join(os.path.dirname(os.__file__), "*.py")))[:150]:
        try:
            with open(path, encoding="utf-8") as handle:
                source = handle.read()
            tree = ast.parse(source)
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.stmt) and not any(hasattr(node, name) for name in ("body", "handlers", "orelse")):
                segment = ast.get_source_segment(source, node)
                if segment and "\n" not in segment and len(segment) < 160:
                    pool.append(segment)
    seen = set()
    while len(seen) < count:
        start = maker.random.randrange(len(pool))
        text = "\n".join(pool[start:start + maker.random.choice([1, 1, 2])]) + "\n"
        if maker.random.randrange(5):
            text = maker.mutate(text)
        if text in seen:
            continue
        seen.add(text)
        sys.stdout.write(json.dumps({"text": text, "accepted": accepted(text)}) + "\n")
    return 0


def identifiers() -> int:
    """Every character of the first three planes and of the variation selectors supplement, as a name by itself and after a letter."""
    for scalar_value in list(range(128, 0x30000)) + list(range(0xE0000, 0xE0200)):
        if 0xD800 <= scalar_value < 0xE000:
            continue
        for text in (f"{chr(scalar_value)} = 1\n", f"a{chr(scalar_value)} = 1\n"):
            sys.stdout.write(json.dumps({"text": text, "accepted": accepted(text)}) + "\n")
    return 0


def main(argv) -> int:
    if argv[1] == "identifiers":
        return identifiers()
    if argv[1] == "lines":
        return real_lines(int(argv[2]), int(argv[3]))
    seed, count = int(argv[1]), int(argv[2])
    maker = Maker(seed)
    seen = set()
    while len(seen) < count:
        text = maker.text()
        if maker.random.randrange(3) == 0:
            text = maker.mutate(text)
        if text in seen:
            continue
        seen.add(text)
        sys.stdout.write(json.dumps({"text": text, "accepted": accepted(text)}) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
