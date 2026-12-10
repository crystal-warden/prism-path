"""The agent's control paths are written once, from the classifier's constants, and every prose copy agrees.

The classifier decides which names are control paths. SPEC.md, the Dictionary's control file entry and the governed
agent guide list them in sentences, and the docstring of prismpath/agent/controls.py lists them again. Each list is
the one prismpath/agent/control_list.py writes from the constants, so a name added to the classifier changes every
document or fails here."""
import re

import pytest

from prismpath.agent import classifier, control_list, controls
from prismpath.tests._repo import REPO_ROOT

DOCUMENTS = ("SPEC.md", "docs/DICTIONARY.md", "docs/guides/governed-agent.md")


def _text(relative):
    return (REPO_ROOT / relative).read_text(encoding="utf-8")


@pytest.mark.parametrize("relative", DOCUMENTS)
@pytest.mark.parametrize("span", sorted(control_list.SPANS))
def test_each_document_carries_each_control_list_exactly_as_the_code_writes_it(relative, span):
    assert control_list.SPANS[span]() in _text(relative), f"{relative} has no current {span} list"


@pytest.mark.parametrize("relative", DOCUMENTS)
def test_each_document_names_the_control_names_read_at_any_depth(relative):
    """The five names the classifier folds to lower case are written in their own case in prose, so they are compared
    without regard to case."""
    text = _text(relative).lower()
    for name in classifier.CONTROL_NAMES + tuple(f"{name}/" for name in classifier.CONTROL_DIR_NAMES):
        assert name in text, f"{relative} does not name {name}"


def _braces_expanded(text):
    """`a/{b,c}.json` as `a/b.json, a/c.json`, the spelling the controls docstring uses to save space."""
    def expand(match):
        return ", ".join(f"{match.group(1)}{part}{match.group(3)}" for part in match.group(2).split(","))
    return re.sub(r"([\w./-]*)\{([^}]*)\}([\w./-]*)", expand, text)


def test_the_controls_docstring_names_every_path_the_classifier_does():
    docstring = _braces_expanded(controls.__doc__).lower()
    names = (classifier.GIT_CONTROL_FILES + tuple(f"{tree}/" for tree in classifier.GIT_CONTROL_TREES)
             + classifier.TOOL_CONTROL_NAMES + classifier.TOOL_CONTROL_FILES + classifier.CONTROL_NAMES)
    assert [name for name in names if name not in docstring] == []
