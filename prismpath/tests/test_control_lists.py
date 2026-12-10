"""The agent's control paths are written once, from the classifier's constants, and every prose copy agrees.

The classifier decides which names are control paths. SPEC.md, the Dictionary's control file entry and the governed
agent guide list them in sentences, and the docstring of prismpath/reading/controls.py lists them again. Each list is
the one prismpath/reading/control_list.py writes from the constants, so a name added to the classifier changes every
document or fails here."""
import importlib.util
import re

import pytest

from prismpath.reading import classifier
from prismpath.reading import control_list
from prismpath.reading import controls
from prismpath.reading import fields
from prismpath.tests._repo import REPO_ROOT, repo_file

TOOL = REPO_ROOT / "tools" / "gen_control_lists.py"
DOCUMENTS = ("SPEC.md", "docs/DICTIONARY.md", "docs/guides/governed-agent.md")


def _text(relative):
    """A document of the repo. An installed wheel carries none of them, so a test that reads one skips there."""
    return repo_file(relative).read_text(encoding="utf-8")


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


def _tool():
    spec = importlib.util.spec_from_file_location("gen_control_lists", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.skipif(not TOOL.is_file(), reason="tools/gen_control_lists.py is not in this tree")
def test_the_generated_lists_in_the_documents_are_what_the_generator_writes_from_the_classifier():
    tool = _tool()
    assert tool.documents()
    for path in tool.documents():
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        assert tool.build(text, path) == text, f"{path} is out of date: run python -m tools.gen_control_lists"
    assert tool.main(["--check"]) == 0


@pytest.mark.skipif(not TOOL.is_file(), reason="tools/gen_control_lists.py is not in this tree")
def test_the_generator_refuses_a_document_that_lacks_a_list_or_holds_it_twice():
    tool = _tool()
    with pytest.raises(SystemExit):
        tool.build("a document with no list\n", "planted.md")
    begin, end = tool.markers("control-git-paths")
    with pytest.raises(SystemExit):
        tool.build((begin + "x" + end) * 2, "planted.md")


def test_the_path_control_meaning_in_the_field_table_is_written_from_the_same_lists():
    meaning = next(field.meaning for field in fields.FIELDS if field.name == "path_control")
    for write in (control_list.git_paths, control_list.tool_files, control_list.dependency_trees):
        assert write(quote=False) in meaning
