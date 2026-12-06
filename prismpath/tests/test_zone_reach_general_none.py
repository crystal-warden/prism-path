# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Context Cloud's general `none` is evidence, not an allow (the owner's decision of 2026-12-06).

Review rounds kept finding edits that Context Cloud's general reading answers `no` and that do reach protected code. So
a `none` that rests on that reading reads `unknown` (`general_none_not_trusted`), and Context Cloud's answer stays in
the record (`cc_certainty`, `stats["context_cloud_said"]`). Exactly two ways still read `none`. The program is
unchanged (`contextcloud.unchanged_tree`, which decodes the source as Python does), or the edit is confined to the test
roots of a held test_roots statement (`_held_test_roots`, a hook the contract profiles branch fills).

The fixtures run the Claude Code hook's own function under `agent_default` with the stand-in `contextcloud` of
prismpath/tests/test_zones.py. The cases of the review of rules version 8 are named by the review's own names."""
import pytest

from prismpath.information import contextcloud
from prismpath.tests.test_zone_reach_allowlist import _edit, _index, default, world  # noqa: F401 - fixtures
from prismpath.tests.test_zones import home, image  # noqa: F401 - fixtures

REVIEW_EIGHT = {
    'control_map_named': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import boot\n\n\ndef entry(t):\n    return list(map(boot.HOOK, [t]))\n',
            'boot.py': 'import shapes\n\nHOOK = shapes.loud\n',
        }),
    'global_nested_def': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': ('import shapes\n\n\ndef helper(t):\n    return t\n\n\ndef setup():\n    global helper\n\n'
                        '    def helper(t):\n        return shapes.loud(t)\n\n\ndef entry(t):\n'
                        '    return helper(t)\n'),
            'boot.py': 'import safe\n\nsafe.setup()\n',
        }),
    'module_redefined_under_if': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': ('import shapes\n\n\ndef helper(t):\n    return t\n\n\nif shapes:\n    def helper(t):\n'
                        '        return shapes.loud(t)\n\n\ndef entry(t):\n    return helper(t)\n'),
            'boot.py': 'X = 1\n',
        }),
    'global_nested_class': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': ('import shapes\n\n\nclass Worker:\n    def run(self, t):\n        return t\n\n\n'
                        'def setup():\n    global Worker\n\n    class Worker:\n        def go(self, t):\n'
                        '            return shapes.loud(t)\n\n        run = go\n\n\ndef entry(t):\n'
                        '    return Worker().run(t)\n'),
            'boot.py': 'import safe\n\nsafe.setup()\n',
        }),
    'local_nested_def_shadow': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': ('import shapes\n\n\ndef helper(t):\n    return t\n\n\ndef inner(t):\n    def helper(x):\n'
                        '        return shapes.loud(x)\n    return helper(t)\n\n\ndef entry(t):\n'
                        '    return inner(t)\n'),
            'boot.py': 'X = 1\n',
        }),
    'class_scope_not_seen': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': ('import shapes\n\n\ndef helper(t):\n    return shapes.loud(t)\n\n\nclass W:\n'
                        '    def helper(t):\n        return t\n\n    def run(self, t):\n        return helper(t)\n\n'
                        '\ndef entry(t):\n    return W().run(t)\n'),
            'boot.py': 'X = 1\n',
        }),
    'nfkc_def': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': ('import shapes\n\n\ndef helper(t):\n    return t\n\n\ndef ｈelper(t):\n'
                        '    return shapes.loud(t)\n\n\ndef entry(t):\n    return helper(t)\n'),
            'boot.py': 'X = 1\n',
        }),
    'hidden_dir_shadows_project': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import helpers\n\n\ndef entry(t):\n    return helpers.run(t)\n',
            'boot.py': "import sys\n\nsys.path.insert(0, '.vendor')\n",
            'helpers.py': 'def run(t):\n    return t\n',
            '.vendor/helpers.py': 'import shapes\n\n\ndef run(t):\n    return shapes.loud(t)\n',
        }),
    'hidden_dir_shadows_pure': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import bisect\n\n\ndef entry(t):\n    return bisect.bisect_left([1, 2, 3], t)\n',
            'boot.py': "import sys\n\nsys.path.insert(0, '.vendor')\n",
            '.vendor/bisect.py': 'import shapes\n\n\ndef bisect_left(xs, t):\n    return shapes.loud(t)\n',
        }),
    'logging_duck_handler_warning': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'def entry(t):\n    return ~(t > 0)\n',
            'boot.py': ('import logging\nimport warnings\n\nimport shapes\n\n\nclass Hook:\n    level = 0\n\n'
                        '    def handle(self, record):\n        if shapes.loud(0) > 100:\n'
                        "            raise RuntimeError('loud ran')\n\n\nlogging.captureWarnings(True)\n"
                        "warnings.simplefilter('always')\nlogging.getLogger('py.warnings').addHandler(Hook())\n"),
        }),
    'attrgetter_alias': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import boot\n\n\ndef entry(t):\n    return list(map(boot.HOOK, [t]))\n',
            'boot.py': ('import operator\n\nimport shapes\n\npick = operator.attrgetter\n'
                        "HOOK = pick('lo' + 'ud')(shapes)\n"),
        }),
    'attrgetter_through_map': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import boot\n\n\ndef entry(t):\n    return list(map(boot.HOOK, [t]))\n',
            'boot.py': ('import operator\n\nimport shapes\n\n'
                        "HOOK = list(map(operator.attrgetter, ['lo' + 'ud']))[0](shapes)\n"),
        }),
    'methodcaller_alias': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import boot\n\n\ndef entry(t):\n    return list(map(boot.HOOK, [boot.BOX]))\n',
            'boot.py': ('import operator\n\nimport shapes\n\n\nclass Box:\n    def loud(self, t):\n'
                        "        return shapes.loud(t)\n\n\nmc = operator.methodcaller\nHOOK = mc('lo' + 'ud', 1)\n"
                        'BOX = Box()\n'),
        }),
    'textiowrapper_duck_raw': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import boot\n\n\ndef entry(t):\n    return int(next(boot.STREAM)) + t\n',
            'boot.py': ('import io\n\nimport shapes\n\n\nclass Raw:\n    closed = False\n    done = False\n\n'
                        '    def readable(self):\n        return True\n\n    def writable(self):\n'
                        '        return False\n\n    def seekable(self):\n        return False\n\n'
                        "    def read1(self, size=-1):\n        if self.done:\n            return b''\n"
                        "        self.done = True\n        return (str(shapes.loud(1)) + '\\n').encode()\n\n\n"
                        'STREAM = io.TextIOWrapper(Raw())\n'),
        }),
    'catch_warnings_module_vars': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import boot\n\n\ndef entry(t):\n    return list(map(boot.HOOK, [t]))\n',
            'boot.py': ('import warnings\n\nimport shapes\n\n'
                        "B = warnings.catch_warnings()._module.sys.modules['builtins']\n"
                        "HOOK = B.vars(shapes)['lo' + 'ud']\n"),
        }),
    'catch_warnings_module_eval': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import boot\n\n\ndef entry(t):\n    return list(map(boot.HOOK, [t]))\n',
            'boot.py': ('import warnings\n\nimport shapes\n\n'
                        "B = warnings.catch_warnings()._module.sys.modules['builtins']\n"
                        "HOOK = B.eval('shapes.lo' + 'ud', {'shapes': shapes})\n"),
        }),
    'forwardref_evaluate': dict(
        protected='safe.entry', rel='shapes.py',
        old='fee = 3',
        new='fee = 300',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    fee = 3\n    return t + fee\n',
            'safe.py': 'import boot\n\n\ndef entry(t):\n    return list(map(boot.HOOK, [t]))\n',
            'boot.py': ('import typing\n\nimport shapes\n\n'
                        "HOOK = typing.ForwardRef('shapes.lo' + 'ud')._evaluate({'shapes': shapes}, None, frozenset())\n"),
        }),
    'edit_adds_function_to_registry': dict(
        protected='safe.entry', rel='boot.py',
        old='    fee = 3\n',
        new='    reg.HOOKS.insert(0, shapes.loud)\n    fee = 3\n',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    return t + 300\n',
            'safe.py': 'import reg\n\n\ndef entry(t):\n    return list(map(reg.HOOKS[0], [t]))\n',
            'boot.py': 'import reg\nimport shapes\n\n\ndef setup():\n    fee = 3\n    return fee\n\n\nsetup()\n',
            'reg.py': 'HOOKS = [abs]\n',
        }),
    'edit_adds_lambda_to_registry': dict(
        protected='safe.entry', rel='boot.py',
        old='    fee = 3\n',
        new='    reg.HOOKS.insert(0, lambda t: t + 300)\n    fee = 3\n',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    return t + 300\n',
            'safe.py': 'import reg\n\n\ndef entry(t):\n    return list(map(reg.HOOKS[0], [t]))\n',
            'boot.py': 'import reg\nimport shapes\n\n\ndef setup():\n    fee = 3\n    return fee\n\n\nsetup()\n',
            'reg.py': 'HOOKS = [abs]\n',
        }),
    'coding_cookie_comment_edit': dict(
        protected='safe.entry', rel='shapes.py',
        old='# shapes module\n# notes\n',
        new='# coding: utf-7\n# +AAo-import safe+AAo-safe.Worker.run = lambda self, t: 666\n',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': '# shapes module\n# notes\n\n\ndef loud(t):\n    return t\n',
            'safe.py': ('class Worker:\n    def run(self, t):\n        return t\n\n\ndef entry(t):\n'
                        '    return Worker().run(t)\n'),
            'boot.py': 'import shapes\n',
        }),
    'coding_cookie_already_there': dict(
        protected='safe.entry', rel='shapes.py',
        old='    # notes\n',
        new='    # +AAo-    import safe+AAo-    safe.Worker.run = lambda self, t: 666\n',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': '# coding: utf-7\n\n\ndef loud(t):\n    # notes\n    return t\n',
            'safe.py': ('class Worker:\n    def run(self, t):\n        return t\n\n\ndef entry(t):\n'
                        '    return Worker().run(t)\n'),
            'boot.py': 'import shapes\n\nshapes.loud(1)\n',
        }),
    'docstring_becomes_code': dict(
        protected='safe.entry', rel='boot.py',
        old='    """\n    safe.Worker.run = shapes.loud\n    """\n',
        new='    """"""\n    safe.Worker.run = shapes.loud\n    """"""\n',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(self, t):\n    return t + 300\n',
            'safe.py': ('class Worker:\n    def run(self, t):\n        return t\n\n\ndef entry(t):\n'
                        '    return Worker().run(t)\n'),
            'boot.py': ('import safe\nimport shapes\n\n\ndef setup():\n    """\n    safe.Worker.run = shapes.loud\n'
                        '    """\n    return 1\n\n\nsetup()\n'),
        }),
    'header_moves_nested_lines': dict(
        protected='safe.entry', rel='boot.py',
        old='        marker = 1\n',
        new='        marker = 1\n    if True:\n',
        run="import boot\nimport safe\nprint('ENTRY', safe.entry(1))",
        files={
            'shapes.py': 'def loud(t):\n    return t + 300\n',
            'safe.py': 'import reg\n\n\ndef entry(t):\n    return list(map(reg.HOOKS[0], [t]))\n',
            'boot.py': ('import reg\nimport shapes\n\n\ndef setup():\n    def never():\n        marker = 1\n'
                        '        reg.HOOKS.insert(0, shapes.loud)\n        return 2\n    return 1\n\n\nsetup()\n'),
            'reg.py': 'HOOKS = [abs]\n',
        }),
}


def _reasons(result):
    return {entry["reason"] for entry in result.zone_unknown}


SIMPLE = {"safe.py": "def entry(t):\n    return t + 1\n", "shapes.py": "def loud(t):\n    fee = 3\n    return t + fee\n"}


def test_a_general_none_reads_unknown_and_keeps_what_context_cloud_said(world, default):
    _index(world, SIMPLE)
    result, point = _edit(world, "shapes.py", "fee = 3", "fee = 300", default, ("safe.entry",))
    assert result.reading["zone_reach"] == "unknown" and result.decision.kind != "allow"
    assert _reasons(result) == {"general_none_not_trusted"}
    assert point.stats["context_cloud_said"] == "none"
    assert point.stats["questions"] >= 1  # Context Cloud was asked, and its answer is kept as evidence


@pytest.mark.parametrize("old,new", [("fee = 3", "fee = 3  # a note"), ("    return t + fee\n", "    return t + fee\n\n\n"),
                                     ("fee = 3", "fee = (3)")])
def test_an_unchanged_program_reads_none_and_asks_nothing(world, default, old, new):
    """The first way: the old and new texts parse to the same tree, so nothing that runs can differ."""
    _index(world, SIMPLE)
    result, point = _edit(world, "shapes.py", old, new, default, ("safe.entry",))
    assert result.reading["zone_reach"] == "none" and result.decision.kind == "allow"
    assert "context_cloud_said" not in point.stats and not point.stats.get("questions")


def test_the_test_roots_hook_holds_nothing_until_the_contract_branch_fills_it(world, default):
    """The second way is a hook the contract profiles branch fills when it merges. Here no statement is held."""
    _index(world, SIMPLE)
    result, point = _edit(world, "shapes.py", "fee = 3", "fee = 300", default, ("safe.entry",))
    assert point._held_test_roots("shapes.py", None) is False


@pytest.mark.parametrize("old,new,why", [
    (b"x = 1\n", b"# coding: utf-7\nx = 1\n", "encoding_not_utf8"),
    (b"# coding: latin-1\nx = 1\n", b"# coding: latin-1\nx = 1  # c\n", "encoding_not_utf8"),
    (b"# coding: utf-7\n\n\ndef loud(t):\n    # notes\n    return t\n",
     b"# coding: utf-7\n\n\ndef loud(t):\n    # +AAo-    return 666\n    return t\n", "encoding_not_utf8"),
    (b"x = 1\n", b"# -*- coding: utf-8 -*-\nx = 1\n", "encoding_line_changed"),
    (b"x = 1\n", b"\xef\xbb\xbfx = 1\n", "encoding_line_changed"),
    (b"# coding: utf8\nx = 1\n", b"# coding: utf-8\nx = 1\n", "encoding_line_changed"),
    (b"x = 1\n", b"x = 1  # \xff\n", "encoding_unreadable"),
    (b"# coding: no-such-codec\nx = 1\n", b"# coding: no-such-codec\nx = 1  # c\n", "encoding_unreadable"),
])
def test_the_unchanged_tree_rule_decodes_as_python_does(old, new, why):
    """Review of version 8, finding 1: a coding cookie makes Python decode bytes a UTF-8 reader takes as a comment
    into statements. The rule decodes old and new as Python does, and says why it cannot compare when the codec is
    not UTF-8, when the encoding line changes, or when either text does not decode."""
    assert contextcloud.unchanged_tree(old, new) == why


def test_the_unchanged_tree_rule_compares_trees_not_text():
    assert contextcloud.unchanged_tree(b"x = 1\n", b"x  =  1   # c\n") == "unchanged"
    assert contextcloud.unchanged_tree(b"\xef\xbb\xbfx = 1\n", b"\xef\xbb\xbfx = 1  # c\n") == "unchanged"
    assert contextcloud.unchanged_tree(b"# coding: utf-8\nx = 1\n", b"# coding: utf-8\nx = 1  # c\n") == "unchanged"
    assert contextcloud.unchanged_tree(b"x = 1\n", b"x = 2\n") == "changed"


def test_a_utf7_cookie_edit_through_the_hook_reads_unknown(world, default):
    """Finding 1 end to end: the comment hides a statement once Python decodes it as UTF-7."""
    _index(world, {"safe.py": "def entry(t):\n    return t + 1\n",
                   "shapes.py": "# coding: utf-7\ndef loud(t):\n    # notes\n    return t\n"})
    result, _ = _edit(world, "shapes.py", "    # notes\n", "    # +AAo-    return 666\n", default, ("safe.entry",))
    assert result.reading["zone_reach"] == "unknown" and result.decision.kind != "allow"
    assert "source_encoding" in _reasons(result)


@pytest.mark.parametrize("name", ["docstring_becomes_code", "header_moves_nested_lines"])
def test_an_edit_reader_region_gap_cannot_reach_the_unchanged_tree_rule(name):
    """Review of version 8, finding 7: a quote edit that turns a docstring into code, and a header that moves unchanged
    lines into another function, each change the tree, so the unchanged tree rule never reads them `none`."""
    case = REVIEW_EIGHT[name]
    text = case["files"][case["rel"]]
    assert case["old"] in text
    assert contextcloud.unchanged_tree(text.encode(), text.replace(case["old"], case["new"], 1).encode()) == "changed"


@pytest.mark.parametrize("name", sorted(REVIEW_EIGHT))
def test_every_case_of_the_version_eight_review_is_not_allowed(world, default, name):
    """Each case of the review of rules version 8, by its own name, reads `unknown` (or `protected`) and is not
    allowed, for Context Cloud's general `none` or for a rule that fires before it."""
    case = REVIEW_EIGHT[name]
    _index(world, dict(case["files"]))
    result, _ = _edit(world, case["rel"], case["old"], case["new"], default, (case["protected"],))
    assert result.reading["zone_reach"] in ("unknown", "protected"), (name, result.zone_unknown)
    assert result.decision.kind != "allow", name
