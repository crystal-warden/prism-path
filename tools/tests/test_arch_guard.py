# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The architecture guard's layer contract, its ratchet and its frozen paths, tried on small planted trees.

Each test builds a tiny package in a temporary directory, runs the real guard over it, and plants one fault."""
import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tools import arch_guard, arch_kind_names, arch_rust_layers

ROOT = Path(arch_guard.ROOT)
GUARD = ROOT / "tools" / "arch_guard.py"

FILES = {
    "__init__.py": ("surface", ""),
    "kernel/__init__.py": ("kernel", ""),
    "kernel/core.py": ("kernel", "def decide():\n    return 1\n\n\ndef _hidden():\n    return 2\n"),
    "ports/__init__.py": ("ports", ""),
    "ports/target.py": ("ports", "from prismpath.kernel import core\n"),
    "onion/__init__.py": ("onion", ""),
    "onion/governor.py": ("onion", "from prismpath.kernel import core\n\n\ndef govern(policy, journal, raw):\n    d = policy.decide(raw)\n    journal.append(raw, d)\n"),
    "alpha/__init__.py": ("adapter", ""),
    "alpha/one.py": ("adapter", "from prismpath.onion import governor\n"),
    "beta/__init__.py": ("adapter", ""),
    "beta/two.py": ("adapter", "from prismpath.kernel.core import decide\n"),
    "cli.py": ("surface", "from prismpath.alpha import one\nfrom prismpath.beta import two\n"),
    "tools_gen.py": ("tooling", "from prismpath import cli\n"),
}


def make_tree(root: Path, extra=None, replace=None):
    """A small repository under `root`: a package with one file per layer, the two docs the guard reads, a config
    that declares every file, an empty baseline and the frozen list."""
    files = {name: value for name, value in FILES.items()}
    files.update(extra or {})
    for name, (_layer, source) in {**files, **(replace or {})}.items():
        path = root / "prismpath" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    (root / "docs").mkdir(exist_ok=True)
    for name in ("vocabulary.json", "DICTIONARY.md"):
        shutil.copy(ROOT / "docs" / name, root / "docs" / name)
    (root / "tools").mkdir(exist_ok=True)
    layers = {layer: [] for layer in arch_guard.LAYER_RANK}
    for name, (layer, _source) in files.items():
        layers[layer].append(name)
    config = {"package_dir": "prismpath", "core_modules": [], "adapters": {}, "orchestration_fallback": [], "console": [],
              "vocabulary": "docs/vocabulary.json", "dictionary": "docs/DICTIONARY.md", "scan_roots": ["prismpath"],
              "layers": {layer: sorted(names) for layer, names in layers.items()}, "layer_exempt_dirs": ["tests"],
              "adapter_allowed_pairs": [], "baseline": "tools/arch_baseline.json", "frozen_paths": "tools/frozen_paths.txt"}
    (root / "tools" / "arch_guard.config.json").write_text(json.dumps(config, indent=2))
    (root / "tools" / "frozen_paths.txt").write_text("prismpath/tests/fixtures/\n")
    if not (root / "tools" / "arch_baseline.json").exists():
        arch_guard.write_baseline(str(root / "tools" / "arch_baseline.json"), {s: [] for s in arch_guard.BASELINE_SECTIONS})
    return root


def configure(root: Path, **changes):
    path = root / "tools" / "arch_guard.config.json"
    config = json.loads(path.read_text())
    config.update(changes)
    path.write_text(json.dumps(config, indent=2))
    return config


def guard(root: Path, *args, branch="main"):
    """Run the guard as a process over `root`, and answer (exit code, the summary it printed)."""
    done = subprocess.run([sys.executable, str(GUARD), "--root", str(root), "--config", str(root / "tools" / "arch_guard.config.json"),
                           "--branch", branch, *args], capture_output=True, text=True, cwd=str(root), timeout=120)
    try:
        summary = json.loads(done.stdout[done.stdout.index("{"):done.stdout.rindex("}") + 1])
    except ValueError:
        summary = {}
    return done.returncode, summary, done.stdout + done.stderr


def baseline_of(root: Path) -> dict:
    return arch_guard.read_baseline(str(root / "tools" / "arch_baseline.json"))


def adopt(root: Path):
    """Write the baseline from the tree, as the contract package does."""
    code, _summary, out = guard(root, "--regenerate-baseline")
    assert "baseline written" in out, out


@pytest.fixture()
def tree(tmp_path):
    return make_tree(tmp_path)


# ------------------------------------------------------------------------------------------ the clean tree
def test_a_clean_tree_passes(tree):
    code, summary, out = guard(tree)
    assert code == 0, out
    assert summary["layer_problems"] == [] and summary["baseline_new"] == {s: [] for s in arch_guard.BASELINE_SECTIONS}


def test_the_real_repository_passes_with_its_baseline():
    result, failures = arch_guard.run(str(ROOT), str(ROOT / "tools" / "arch_guard.config.json"), branch="main")
    assert failures == 0, json.dumps({"layers": result["layers"], "ratchet": result["ratchet"]}, indent=1)[:2000]


# ------------------------------------------------------------------------------- S1, every file in one layer
def test_a_planted_undeclared_file_fails(tree):
    (tree / "prismpath" / "kernel" / "planted.py").write_text("X = 1\n")
    code, summary, out = guard(tree)
    assert code == 1
    assert any("kernel/planted.py is in no layer" in problem for problem in summary["layer_problems"])


def test_a_file_in_two_layers_fails(tree):
    config = configure(tree)
    config["layers"]["onion"].append("kernel/core.py")
    configure(tree, layers=config["layers"])
    code, summary, _ = guard(tree)
    assert code == 1 and any("two layers" in problem for problem in summary["layer_problems"])


def test_a_declared_file_that_is_gone_fails(tree):
    (tree / "prismpath" / "beta" / "two.py").unlink()
    code, summary, _ = guard(tree)
    assert code == 1 and any("beta/two.py is declared in a layer and does not exist" in p for p in summary["layer_problems"])


def test_a_tests_directory_is_not_production(tree):
    (tree / "prismpath" / "tests").mkdir()
    (tree / "prismpath" / "tests" / "test_x.py").write_text("from prismpath.cli import main\n")
    assert guard(tree)[0] == 0


# ------------------------------------------------------------------------------------ S2 and S3, direction
def test_a_planted_wrong_way_import_fails(tree):
    (tree / "prismpath" / "kernel" / "core.py").write_text("from prismpath.onion import governor\n")
    code, summary, _ = guard(tree)
    assert code == 1
    assert summary["baseline_new"]["import_direction"] == ["kernel/core.py -> onion/governor.py (kernel -> onion)"]


def test_a_function_level_import_counts(tree):
    (tree / "prismpath" / "kernel" / "core.py").write_text("def late():\n    from prismpath.onion import governor\n    return governor\n")
    assert guard(tree)[0] == 1


def test_an_import_of_a_name_resolves_to_the_module_that_holds_it_and_an_import_of_a_module_to_that_module(tree):
    (tree / "prismpath" / "kernel" / "core.py").write_text("from prismpath.onion.governor import govern\n")
    code, summary, _ = guard(tree)
    assert summary["baseline_new"]["import_direction"] == ["kernel/core.py -> onion/governor.py (kernel -> onion)"]
    (tree / "prismpath" / "kernel" / "core.py").write_text("from prismpath.onion import govern\n")
    code, summary, _ = guard(tree)
    assert summary["baseline_new"]["import_direction"] == ["kernel/core.py -> onion/__init__.py (kernel -> onion)"]


def test_a_relative_import_is_resolved(tree):
    (tree / "prismpath" / "kernel" / "core.py").write_text("from ..onion import governor\n")
    assert guard(tree)[1]["baseline_new"]["import_direction"] == ["kernel/core.py -> onion/governor.py (kernel -> onion)"]


def test_a_type_checking_import_and_a_main_block_are_exempt(tree):
    (tree / "prismpath" / "kernel" / "core.py").write_text(
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from prismpath.onion import governor\n"
        "if __name__ == '__main__':\n    from prismpath.cli import main\n")
    assert guard(tree)[0] == 0


def test_an_adapter_importing_another_adapter_package_fails_unless_listed(tree):
    (tree / "prismpath" / "alpha" / "one.py").write_text("from prismpath.beta import two\n")
    code, summary, _ = guard(tree)
    assert code == 1 and summary["baseline_new"]["import_direction"] == \
        ["alpha/one.py -> beta/two.py (adapter -> adapter, another package)"]
    configure(tree, adapter_allowed_pairs=[["alpha", "beta"]])
    assert guard(tree)[0] == 0


def test_an_adapter_importing_its_own_package_is_fine(tree):
    (tree / "prismpath" / "alpha" / "one.py").write_text("from prismpath.alpha import __init__\n")
    assert guard(tree)[0] == 0


def test_tooling_is_imported_by_nothing(tree):
    (tree / "prismpath" / "cli.py").write_text("from prismpath import tools_gen\n")
    assert guard(tree)[1]["baseline_new"]["import_direction"] == ["cli.py -> tools_gen.py (surface -> tooling)"]


def test_an_alias_module_is_judged_as_the_module_it_names(tree):
    alias = ("# moved\nimport sys as _sys\nfrom prismpath.onion import governor as _m\n_sys.modules[__name__] = _m\n")
    make_tree(tree, extra={"old_gov.py": ("onion", alias)})
    (tree / "prismpath" / "kernel" / "core.py").write_text("from prismpath import old_gov\n")
    assert guard(tree)[1]["baseline_new"]["import_direction"] == ["kernel/core.py -> onion/governor.py (kernel -> onion)"]


def test_an_alias_inside_a_package_is_judged_as_the_module_it_names_and_must_sit_in_its_layer(tree):
    alias = ("# moved\nimport sys as _sys\nfrom prismpath.onion import governor as _m\n_sys.modules[__name__] = _m\n")
    make_tree(tree, extra={"alpha/old_gov.py": ("onion", alias)})
    (tree / "prismpath" / "kernel" / "core.py").write_text("from prismpath.alpha import old_gov\n")
    assert guard(tree)[1]["baseline_new"]["import_direction"] == ["kernel/core.py -> onion/governor.py (kernel -> onion)"]
    make_tree(tree, extra={"alpha/old_gov.py": ("adapter", alias)})
    code, _summary, out = guard(tree)
    assert code != 0 and "alpha/old_gov.py is an alias of onion/governor.py and must sit in its layer" in out


# ------------------------------------------------------------------------------------------------ the reading layer
def test_a_reading_file_importing_an_adapter_fails_and_an_adapter_importing_a_reading_file_does_not(tree):
    make_tree(tree, extra={"gamma/__init__.py": ("reading", ""), "gamma/reader.py": ("reading", "from prismpath.alpha import one\n")})
    assert guard(tree)[1]["baseline_new"]["import_direction"] == ["gamma/reader.py -> alpha/one.py (reading -> adapter)"]
    (tree / "prismpath" / "gamma" / "reader.py").write_text("from prismpath.onion import governor\n")
    (tree / "prismpath" / "alpha" / "one.py").write_text("from prismpath.gamma import reader\n")
    assert guard(tree)[0] == 0                       # an adapter reads a reading file in another package, with no pair listed


def test_a_reading_file_may_import_a_reading_file_of_another_package(tree):
    extra = {"gamma/__init__.py": ("reading", ""), "gamma/reader.py": ("reading", "from prismpath.delta import more\n"),
             "delta/__init__.py": ("reading", ""), "delta/more.py": ("reading", "")}
    make_tree(tree, extra=extra)
    assert guard(tree)[0] == 0


def test_a_surface_or_tooling_file_may_import_a_reading_file_and_a_reading_file_may_not_import_either(tree):
    extra = {"gamma/__init__.py": ("reading", ""), "gamma/reader.py": ("reading", "from prismpath import cli\n")}
    make_tree(tree, extra=extra)
    assert guard(tree)[1]["baseline_new"]["import_direction"] == ["gamma/reader.py -> cli.py (reading -> surface)"]


def test_the_layers_are_ranked_with_reading_between_the_onion_and_the_adapters():
    assert list(arch_guard.LAYER_RANK) == ["kernel", "ports", "onion", "reading", "adapter", "surface", "tooling"]
    assert arch_guard.ALLOWED["reading"] == {"kernel", "ports", "onion", "reading"}
    assert arch_guard.ALLOWED["adapter"] == {"kernel", "ports", "onion", "reading", "adapter"}
    assert arch_guard.ALLOWED["tooling"] == set(arch_guard.LAYER_RANK)


def test_the_real_reading_layer_holds_the_producers_and_no_pair_lets_the_agent_reach_information():
    config = json.loads((ROOT / "tools" / "arch_guard.config.json").read_text())
    reading = set(config["layers"]["reading"])
    assert {"reading/classifier.py", "reading/fields.py", "reading/session_state.py", "reading/mcp_map.py", "reading/controls.py",
            "reading/http_request.py"} <= reading
    assert {path for path in config["layers"]["adapter"] if path.startswith("information/")} == set()
    assert {path for path in reading if path.startswith("information/")} == {
        f"information/{path.name}" for path in (ROOT / "prismpath" / "information").glob("*.py")}
    assert ["agent", "information"] not in config["adapter_allowed_pairs"]


# ------------------------------------------------------------------------------------------------ concepts
CONCEPTS = {"decision core": ["kernel/", "ports/", "onion/governor.py"], "enforcement point kind": ["onion/", "alpha/", "beta/"],
            "surface": ["__init__.py", "cli.py"], "tooling": ["tools_gen.py"]}


def test_a_file_with_no_concept_fails_and_the_most_specific_entry_wins(tree):
    configure(tree, concepts=CONCEPTS)
    assert guard(tree)[0] == 0                       # onion/governor.py is the decision core, the rest of onion/ is a kind
    configure(tree, concepts={**CONCEPTS, "tooling": []})
    code, _summary, out = guard(tree)
    assert code != 0 and "tools_gen.py is in no concept" in out


def test_a_concept_entry_that_names_no_file_or_sits_under_two_concepts_fails(tree):
    configure(tree, concepts={**CONCEPTS, "tooling": ["tools_gen.py", "gone/"]})
    code, _summary, out = guard(tree)
    assert code != 0 and "the concept tooling lists gone/, which names no production file" in out
    configure(tree, concepts={**CONCEPTS, "tooling": ["tools_gen.py", "cli.py"]})
    assert "the concept entry cli.py is under two concepts" in guard(tree)[2]


def test_an_alias_needs_no_concept_of_its_own(tree):
    alias = "import sys as _sys\nfrom prismpath.onion import governor as _m\n_sys.modules[__name__] = _m\n"
    make_tree(tree, extra={"old_gov.py": ("onion", alias)})
    configure(tree, concepts=CONCEPTS)
    assert guard(tree)[0] == 0


def test_a_config_with_no_concept_table_holds_no_concept_contract(tree):
    assert "concepts" not in json.loads((tree / "tools" / "arch_guard.config.json").read_text())
    assert guard(tree)[0] == 0


def test_the_real_concepts_are_the_ones_architecture_md_prints():
    config = json.loads((ROOT / "tools" / "arch_guard.config.json").read_text())
    text = (ROOT / "docs" / "design" / "architecture.md").read_text()
    section = text[text.index("### Concepts"):text.index("## 5.")]
    printed = [line.split("|")[1].strip().strip("`") for line in section.splitlines() if line.startswith("| `")]
    assert sorted(printed) == sorted(config["concepts"])


def test_the_real_core_list_is_the_decision_core_and_what_it_stands_on():
    from tools import arch_concepts
    config = json.loads((ROOT / "tools" / "arch_guard.config.json").read_text())
    entries = {entry: concept for concept, names in config["concepts"].items() for entry in names}
    core = config["core_modules"]
    assert len(core) == len(set(core)) == 24
    assert {arch_concepts.concept_of(path, entries) for path in core} <= {"decision core", "policy", "flow language"}
    decision_files = [path for path in (ROOT / "prismpath").rglob("*.py") if "tests" not in path.parts]
    decision_core = [str(path.relative_to(ROOT / "prismpath")) for path in decision_files
                     if arch_concepts.concept_of(str(path.relative_to(ROOT / "prismpath")), entries) == "decision core"]
    assert sorted(path for path in decision_core if not path.startswith("safety/")) == sorted(path for path in core if path in decision_core)


def test_a_domain_noun_in_a_core_file_fails_the_guard(tmp_path):
    root = make_tree(tmp_path)
    configure(root, core_modules=["kernel/core.py"])
    (root / "prismpath" / "kernel" / "core.py").write_text("# the learner decides\ndef decide():\n    return 1\n")
    code, summary, _out = guard(root)
    assert code != 0 and summary["signal_1_violations"] == 1


# ------------------------------------------------------------------------------------------- S7, private
def test_a_planted_new_private_use_fails(tree):
    (tree / "prismpath" / "beta" / "two.py").write_text("from prismpath.kernel import core\n\n\ndef f():\n    return core._hidden()\n")
    code, summary, _ = guard(tree)
    assert code == 1
    assert summary["baseline_new"]["private_use"] == ["beta/two.py -> kernel/core.py :: _hidden #1"]


def test_a_private_name_imported_by_name_fails_and_each_site_is_a_line(tree):
    (tree / "prismpath" / "beta" / "two.py").write_text(
        "from prismpath.kernel.core import _hidden\nfrom prismpath.kernel import core\n\n\ndef f():\n    return core._hidden(), core._hidden()\n")
    new = guard(tree)[1]["baseline_new"]["private_use"]
    assert new == [f"beta/two.py -> kernel/core.py :: _hidden #{n}" for n in (1, 2, 3)]


def test_a_module_may_use_its_own_private_names_and_a_dunder_is_not_private(tree):
    (tree / "prismpath" / "kernel" / "core.py").write_text("def _a():\n    return 1\n\n\nB = _a()\n")
    (tree / "prismpath" / "beta" / "two.py").write_text("from prismpath.kernel import core\n\nNAME = core.__name__\n")
    assert guard(tree)[0] == 0


# ------------------------------------------------------------------------------------------- S5, the governor
def test_a_file_outside_the_onion_that_decides_and_appends_fails(tree):
    (tree / "prismpath" / "alpha" / "one.py").write_text(
        "def hook(policy, run, raw):\n    verdict = policy.decide(raw)\n    return run.append(raw, verdict)\n")
    assert guard(tree)[1]["baseline_new"]["decides_outside_onion"] == ["alpha/one.py"]


def test_a_list_append_alone_or_a_decide_alone_is_not_the_sequence(tree):
    (tree / "prismpath" / "alpha" / "one.py").write_text(
        "def hook(policy, raw, items):\n    items.append(raw)\n    return policy.decide(raw)\n")
    assert guard(tree)[0] == 0


# a decision followed to what it does: the shapes the name match above does not see, each one scope of one file
FLOW_SHAPES = {
    "run.append": ("def f(p, r, raw):\n    v = p.decide(raw)\n    return r.append(raw, v)\n", "appends a receipt"),
    "run.record": ("def f(p, r, raw):\n    v = p.decide(raw)\n    return r.record(raw, v)\n", "appends a receipt"),
    "no receipt, then act": ("def f(p, raw):\n    d = p.decide(raw)\n    return run_it() if d.runs else None\n",
                             "acts with no receipt"),
    "handle.write": ("def f(p, h, raw):\n    d = p.decide(raw)\n    h.write(raw)\n", "writes a file"),
    "a helper of another file": ("from x import write\n\n\ndef f(p, r, raw):\n    write(r, raw, p.decide(raw))\n",
                                 "writes a file"),
    "an alias of append": ("def f(p, r, raw):\n    a = r.append\n    return a(raw, p.decide(raw))\n", "appends a receipt"),
    "a main block": ("if __name__ == '__main__':\n    v = p.decide(raw)\n    r.append(raw, v)\n", "appends a receipt"),
    "act, then return the decision": ("def f(p, raw):\n    d = p.decide(raw)\n    if d.kind == 'allow':\n"
                                      "        forward(raw)\n    return d\n", "acts with no receipt"),
    "a proposal never governed": ("def f(p, raw):\n    d = p.decide(raw)\n    Proposal(raw, d)\n"
                                  "    if d.kind == 'allow':\n        forward(raw)\n", "acts with no receipt"),
    "a receiver named governor": ("def f(governor, h, raw):\n    v = governor.decide(raw)\n    h.write(raw)\n",
                                  "writes a file"),
    "a class named FakeGovernor": ("def f(image, h, raw):\n    v = FakeGovernor(image).decide(raw)\n    h.write(raw)\n",
                                   "writes a file"),
}


def _flows(sources, governor=True):
    """decision_flows over {file: source}, with the real shape of `onion/governor.py` beside them when `governor`,
    resolved as the guard resolves the package."""
    files = dict(sources)
    if governor:
        files["onion/governor.py"] = ("class Proposal:\n    pass\n\n\nclass Governor:\n    def decide(self, r):\n"
                                      "        return r\n\n    def govern(self, propose):\n        return propose(None)\n")
    trees = {path: ast.parse(source) for path, source in files.items()}
    resolver = arch_guard.Resolver("/nonexistent", set(trees))
    return [(path, what) for path, _scope, what, _line in
            arch_guard.decision_flows(trees, resolver, {"onion/governor.py": "onion"})]


@pytest.mark.parametrize("shape", sorted(FLOW_SHAPES))
def test_a_decision_that_reaches_a_write_or_acts_with_none_is_found_with_its_kind(shape):
    source, what = FLOW_SHAPES[shape]
    assert sorted(set(_flows({"x.py": source}))) == sorted({("x.py", "decides"), ("x.py", what)})


def test_the_name_match_sees_one_of_these_shapes():
    assert {shape for shape, (source, _what) in FLOW_SHAPES.items()
            if arch_guard.decides_outside_onion(ast.parse(source))} == {"run.append"}


GOVERNED = """from prismpath.onion.governor import Governor, Proposal
from prismpath.onion import governor as onion_governor


class Gate:
    def decide(self, reading):
        return onion_governor.Governor(self.policy, self.journal).decide(reading)


class Server:
    def __init__(self, gate: Gate):
        self.gate = gate


def handed(p, raw, journal):
    d = p.decide(raw)
    return Governor(None, journal).govern(lambda _s: Proposal(raw, d))


def proposed(p, raw, journal):
    def propose(_state):
        return Proposal(raw, p.decide(raw))
    governor = Governor(None, journal)
    outcome = governor.govern(propose)
    if outcome.kind == "allow":
        forward(raw)


def served(server: Server, raw):
    gate = server.gate
    outcome = gate.decide(raw)
    if outcome.kind == "allow":
        forward(raw)


def returned(p, raw):
    d = p.decide(raw)
    return d if d.runs else None


def listed(p, raw, items):
    items.append(raw)
    return p.decide(raw)
"""


def test_a_decision_handed_to_the_governor_or_back_to_the_caller_is_not_a_finding():
    """The governor is known from the code: `onion/governor.py`'s class called or imported, a class whose own decide
    is the governor's, an annotation, and an attribute set from one. Nothing here is a finding."""
    assert _flows({"x.py": GOVERNED}) == []


def test_the_governor_exemption_reads_the_code_and_not_the_name():
    """A variable named like a governed class, a `Governor` that is not the onion's, and a proposal nothing governs
    are decisions outside the governor."""
    planted = {
        "a variable named gate": GOVERNED + "\n\ndef named(gate, h, raw):\n    v = gate.decide(raw)\n    h.write(raw)\n",
        "a Governor of another module": "class Governor:\n    def decide(self, r):\n        return r\n\n\n"
                                        "def mine(j, h, raw):\n    v = Governor(j).decide(raw)\n    h.write(raw)\n",
        "a proposal not handed over": GOVERNED + "\n\ndef kept(p, raw):\n    d = p.decide(raw)\n    Proposal(raw, d)\n"
                                                 "    if d.kind == 'allow':\n        forward(raw)\n",
    }
    for name, source in planted.items():
        assert _flows({"x.py": source}), name


def test_the_answer_to_the_caller_is_not_taken_for_a_receipt():
    answered = "import sys\n\n\ndef f(p, raw):\n    d = p.decide(raw)\n    if d.runs:\n        sys.stdout.write(str(d))\n"
    assert sorted(set(_flows({"x.py": answered}))) == [("x.py", "acts with no receipt"), ("x.py", "decides")]


#: what the rule is known to miss today, each asserted as a miss so that it cannot be forgotten or quietly claimed
#: closed (North Star section 5). When the rule learns one, its test here fails and the gap is closed on purpose.
KNOWN_GAPS = {
    "steer by `and`, no if": "def f(p, raw):\n    d = p.decide(raw)\n    d.kind == 'allow' and forward(raw)\n",
    "steer by match": "def f(p, raw):\n    d = p.decide(raw)\n    match d.kind:\n        case 'allow':\n"
                      "            forward(raw)\n",
    "steer by assert": "def f(p, raw):\n    d = p.decide(raw)\n    assert d.kind == 'allow'\n    forward(raw)\n",
    "decide in one method, act in another": "class P:\n    def a(self, p, raw):\n        self.d = p.decide(raw)\n\n"
                                            "    def b(self, raw):\n        if self.d.kind == 'allow':\n"
                                            "            forward(raw)\n",
    "an unknown callee that acts": "def f(p, raw):\n    act_on(p.decide(raw), raw)\n",
    "json.dump to a handle": "import json\n\n\ndef f(p, h, raw):\n    d = p.decide(raw)\n"
                             "    json.dump({'raw': raw, 'd': d.kind}, h)\n",
    "a writer object of another class": "def f(p, r, raw):\n    d = p.decide(raw)\n    Writer(r).keep(raw, d)\n",
    "an alias of decide": "def f(p, r, raw):\n    ask = p.decide\n    v = ask(raw)\n    r.append(raw, v)\n",
    "append(*pair)": "def f(p, r, raw):\n    pair = (raw, p.decide(raw))\n    r.append(*pair)\n",
    "a socket send": "def f(p, s, raw):\n    d = p.decide(raw)\n    s.sendall(raw)\n",
}


@pytest.mark.parametrize("gap", sorted(KNOWN_GAPS))
def test_a_known_gap_of_the_decision_flow_rule_is_still_a_gap(gap):
    assert _flows({"x.py": KNOWN_GAPS[gap]}) == [], f"the rule now sees {gap!r}: move it out of KNOWN_GAPS"


def _plant_flow(tree):
    (tree / "prismpath" / "alpha" / "helper.py").write_text("def keep(run, raw, verdict):\n    run.append(raw, verdict)\n")
    (tree / "prismpath" / "alpha" / "ask.py").write_text("def ask(policy, raw):\n    return policy.decide(raw)\n")
    (tree / "prismpath" / "alpha" / "one.py").write_text(
        "from prismpath.alpha import ask, helper\n\n\ndef hook(policy, run, h, raw):\n"
        "    d = ask.ask(policy, raw)\n    helper.keep(run, raw, d)\n    h.write(str(d))\n")
    config = json.loads((tree / "tools" / "arch_guard.config.json").read_text())
    config["layers"]["adapter"] += ["alpha/ask.py", "alpha/helper.py"]
    configure(tree, layers=config["layers"])


PLANTED_LINES = ["alpha/one.py :: hook :: appends a receipt #1", "alpha/one.py :: hook :: decides #1",
                 "alpha/one.py :: hook :: writes a file #1"]


def test_a_decision_is_followed_through_the_package_into_a_helper_and_out_of_a_function_that_returns_one(tree):
    _plant_flow(tree)
    code, summary, out = guard(tree)
    assert code == 1 and summary["baseline_new"]["decision_flow"] == PLANTED_LINES, out
    assert summary["baseline_new"]["decides_outside_onion"] == []          # the name match sees neither file
    adopt(tree)
    assert guard(tree)[0] == 0 and baseline_of(tree)["decision_flow"] == PLANTED_LINES


def test_a_decision_or_a_write_added_to_a_baselined_scope_is_new_and_one_taken_away_is_stale(tree):
    """Each site is its own numbered line, so a baselined scope does not hide what is planted in it later."""
    _plant_flow(tree)
    adopt(tree)
    one = tree / "prismpath" / "alpha" / "one.py"
    one.write_text(one.read_text() + "    e = policy.decide(raw)\n    if e.kind == 'allow':\n        h.write(raw)\n")
    code, summary, out = guard(tree)
    assert code == 1 and summary["baseline_new"]["decision_flow"] == [
        "alpha/one.py :: hook :: decides #2", "alpha/one.py :: hook :: writes a file #2"], out
    one.write_text("from prismpath.alpha import ask, helper\n\n\ndef hook(policy, run, h, raw):\n"
                   "    d = ask.ask(policy, raw)\n    helper.keep(run, raw, d)\n")
    code, summary, out = guard(tree)
    assert code == 1 and summary["baseline_stale"]["decision_flow"] == ["alpha/one.py :: hook :: writes a file #1"], out


def test_the_real_tree_has_the_decision_flows_its_baseline_names():
    """The sites on main the decision flow rule finds. `ask_floor` is not one, since the floor decision, its receipt
    and its spool now live behind the onion's home helpers. The three left decide readings they make up and decide no
    call: `allow_set` lists what a policy allows, `reading_allowed` decides each reading the walk of `needs_all`
    reaches, which finds what the sandbox profile of every allowed shell command must permit, and `counterexample`
    finds whether a policy is accepted when it loads. Each site is a numbered line."""
    assert baseline_of(ROOT)["decision_flow"] == [
        "agent/profile.py :: allow_set :: acts with no receipt #1",
        "agent/profile.py :: allow_set :: decides #1",
        "agent/profile.py :: reading_allowed :: acts with no receipt #1",
        "agent/profile.py :: reading_allowed :: decides #1",
        "agent/target.py :: counterexample :: acts with no receipt #1",
        "agent/target.py :: counterexample :: decides #1",
        "agent/target.py :: counterexample :: decides #2",
    ]


# ------------------------------------------------------------------------------------ kind names in generic code
KIND_TABLE = "ports/kinds.py"
KIND_TABLE_SOURCE = 'TARGET_KINDS = frozenset({"alpha", "beta"})\nROW = {"alpha": 1}\n'


def kind_tree(root: Path, machine_source: str, **config):
    """A tree with a kind table, one generic machine file in the rule's scope and one kind module outside it."""
    make_tree(root, {KIND_TABLE: ("ports", KIND_TABLE_SOURCE),
                     "onion/machine.py": ("onion", machine_source),
                     "alpha/kind.py": ("adapter", 'NAME = "alpha"\n\n\ndef decides(kind):\n    return kind == "alpha"\n')})
    configure(root, kind_name_table=KIND_TABLE, kind_name_scope=["onion/machine.py"], **config)
    return root


def test_a_kind_name_in_generic_code_is_a_numbered_line_per_site(tmp_path):
    kind_tree(tmp_path, 'def f(kind):\n    if kind == "alpha":\n        return ("alpha", "beta")\n    return None\n')
    code, summary, _ = guard(tmp_path)
    assert code == 1
    assert summary["baseline_new"]["kind_names"] == [
        'onion/machine.py :: "alpha" #1', 'onion/machine.py :: "alpha" #2', 'onion/machine.py :: "beta" #1']


def test_a_kind_module_outside_the_scope_may_name_its_kind(tmp_path):
    kind_tree(tmp_path, "def f(kind):\n    return kind\n")
    code, summary, out = guard(tmp_path)
    assert code == 0, out
    assert summary["baseline_new"]["kind_names"] == []


def test_a_docstring_and_a_module_constant_for_the_bare_word_are_not_kind_names(tmp_path):
    kind_tree(tmp_path, '"""alpha is a word here."""\nREQUEST_ALPHA = "alpha"\n\n\ndef f(request):\n    """beta"""\n'
                        '    return REQUEST_ALPHA in request\n')
    assert guard(tmp_path)[1]["baseline_new"]["kind_names"] == []


def test_a_word_that_is_not_a_kind_name_is_not_a_finding(tmp_path):
    kind_tree(tmp_path, 'def f(kind):\n    return kind == "gamma"\n')
    assert guard(tmp_path)[1]["baseline_new"]["kind_names"] == []


def test_the_kind_names_are_read_from_the_table_and_a_missing_table_fails(tmp_path):
    kind_tree(tmp_path, 'def f(kind):\n    return kind == "alpha"\n')
    (tmp_path / "prismpath" / "ports" / "kinds.py").write_text("ROW = 1\n")
    code, summary, _ = guard(tmp_path)
    assert code == 1 and any("TARGET_KINDS" in problem for problem in summary["layer_problems"])


def test_a_baselined_kind_name_passes_and_a_fixed_one_must_leave_the_baseline(tmp_path):
    kind_tree(tmp_path, 'def f(kind):\n    return kind == "alpha"\n')
    adopt(tmp_path)
    assert guard(tmp_path)[0] == 0 and baseline_of(tmp_path)["kind_names"] == ['onion/machine.py :: "alpha" #1']
    (tmp_path / "prismpath" / "onion" / "machine.py").write_text("def f(kind):\n    return kind.escalates\n")
    code, summary, _ = guard(tmp_path)
    assert code == 1 and summary["baseline_stale"]["kind_names"] == ['onion/machine.py :: "alpha" #1']
    assert guard(tmp_path, "--shrink-baseline")[0] == 0 and baseline_of(tmp_path)["kind_names"] == []


def test_a_kind_name_added_to_a_baselined_file_is_a_new_line(tmp_path):
    kind_tree(tmp_path, 'def f(kind):\n    return kind == "alpha"\n')
    adopt(tmp_path)
    (tmp_path / "prismpath" / "onion" / "machine.py").write_text('def f(kind):\n    return kind in ("alpha", "alpha", "beta")\n')
    assert guard(tmp_path)[1]["baseline_new"]["kind_names"] == ['onion/machine.py :: "alpha" #2', 'onion/machine.py :: "beta" #1']


def test_the_real_kind_names_are_the_table_the_guard_reads():
    config = json.loads((ROOT / "tools" / "arch_guard.config.json").read_text())
    names = arch_kind_names.target_kind_names(str(ROOT / config["package_dir"]), config["kind_name_table"])
    assert names == {"agent", "cfs", "gateway", "host", "mesh", "xdp"}


# ---------------------------------------------------------------------------------------- the ratchet
def test_a_baselined_fault_passes_and_a_fixed_one_must_leave_the_baseline(tree):
    (tree / "prismpath" / "kernel" / "core.py").write_text("from prismpath.onion import governor\n")
    assert guard(tree)[0] == 1
    adopt(tree)
    assert guard(tree)[0] == 0
    (tree / "prismpath" / "kernel" / "core.py").write_text("X = 1\n")           # fixed, the line is now stale
    code, summary, _ = guard(tree)
    assert code == 1 and summary["baseline_stale"]["import_direction"] == ["kernel/core.py -> onion/governor.py (kernel -> onion)"]
    assert guard(tree, "--shrink-baseline")[0] == 0
    assert baseline_of(tree)["import_direction"] == []


def test_a_line_added_to_the_baseline_fails(tree):
    adopt(tree)
    sections = baseline_of(tree)
    sections["import_direction"].append("kernel/core.py -> onion/governor.py (kernel -> onion)")
    arch_guard.write_baseline(str(tree / "tools" / "arch_baseline.json"), sections)
    code, summary, _ = guard(tree)
    assert code == 1 and summary["baseline_stale"]["import_direction"] == ["kernel/core.py -> onion/governor.py (kernel -> onion)"]


def test_shrink_only_deletes_and_never_adds(tree):
    (tree / "prismpath" / "kernel" / "core.py").write_text("from prismpath.onion import governor\n")
    before = (tree / "tools" / "arch_baseline.json").read_bytes()
    code, summary, _ = guard(tree, "--shrink-baseline")
    assert code == 1 and (tree / "tools" / "arch_baseline.json").read_bytes() == before     # the new fault stays a fault
    adopt(tree)
    (tree / "prismpath" / "kernel" / "core.py").write_text("X = 1\n")
    sections = baseline_of(tree)
    sections["private_use"].append("beta/two.py -> kernel/core.py :: _hidden #1")            # a planted line too
    arch_guard.write_baseline(str(tree / "tools" / "arch_baseline.json"), sections)
    assert guard(tree, "--shrink-baseline")[0] == 0
    assert baseline_of(tree) == {s: [] for s in arch_guard.BASELINE_SECTIONS}


def test_the_baseline_is_sorted_with_one_line_per_entry(tree):
    sections = {"import_direction": ["b -> c", "a -> b"], "private_use": ["z", "y"], "decides_outside_onion": []}
    path = tree / "tools" / "arch_baseline.json"
    arch_guard.write_baseline(str(path), sections)
    text = path.read_text().splitlines()
    assert json.loads(path.read_text())["import_direction"] == ["a -> b", "b -> c"]
    assert text[2:5] == ['  "import_direction": [', '    "a -> b",', '    "b -> c"']


def test_the_real_baseline_is_sorted_and_has_one_entry_per_line():
    path = ROOT / "tools" / "arch_baseline.json"
    data = json.loads(path.read_text())
    lines = path.read_text().splitlines()
    for section in arch_guard.BASELINE_SECTIONS:
        assert data[section] == sorted(set(data[section]))
        assert all(("    " + json.dumps(entry)).rstrip(",") in [line.rstrip(",") for line in lines] for entry in data[section])


# -------------------------------------------------------------------------------------- G8, frozen paths
def git(root, *args):
    return subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                          capture_output=True, text=True, check=True).stdout


@pytest.fixture()
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "tools").mkdir()
    (tmp_path / "prismpath" / "tests" / "fixtures").mkdir(parents=True)
    (tmp_path / "prismpath" / "p").mkdir()
    (tmp_path / "tools" / "frozen_paths.txt").write_text(
        "# frozen\nprismpath/tests/fixtures/\n:(glob)prismpath/**/*.core.json\n")
    (tmp_path / "prismpath" / "tests" / "fixtures" / "golden.json").write_text("{}\n")
    (tmp_path / "prismpath" / "p" / "x.core.json").write_text("{}\n")
    (tmp_path / "prismpath" / "p" / "free.py").write_text("A = 1\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "base")
    return tmp_path


def frozen(repo, branch):
    return arch_guard.frozen_findings(str(repo), str(repo / "tools" / "frozen_paths.txt"), branch=branch, base_ref="main")[0]


def test_a_frozen_path_edit_on_a_refactor_branch_fails(repo):
    git(repo, "checkout", "-q", "-b", "refactor-r9")
    (repo / "prismpath" / "tests" / "fixtures" / "golden.json").write_text('{"a": 1}\n')
    git(repo, "commit", "-q", "-am", "edit")
    assert [line.split()[0] for line in frozen(repo, "refactor-r9")] == ["M"]


def test_a_delete_and_a_rename_of_a_frozen_path_fail(repo):
    git(repo, "checkout", "-q", "-b", "refactor-r9")
    git(repo, "rm", "-q", "prismpath/p/x.core.json")
    git(repo, "mv", "prismpath/tests/fixtures/golden.json", "prismpath/p/moved.json")
    git(repo, "commit", "-q", "-m", "gone")
    # a rename out of a frozen path is a deletion of it as far as the frozen paths can see
    assert sorted(line.split()[0] for line in frozen(repo, "refactor-r9")) == ["D", "D"]


def test_an_added_frozen_file_and_a_free_edit_pass_on_a_refactor_branch(repo):
    git(repo, "checkout", "-q", "-b", "refactor-r9")
    (repo / "prismpath" / "tests" / "fixtures" / "new.json").write_text("{}\n")
    (repo / "prismpath" / "p" / "y.core.json").write_text("{}\n")
    (repo / "prismpath" / "p" / "free.py").write_text("A = 2\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "add")
    assert frozen(repo, "refactor-r9") == []


def test_a_frozen_edit_on_any_other_branch_is_not_held(repo):
    git(repo, "checkout", "-q", "-b", "feature-x")
    (repo / "prismpath" / "tests" / "fixtures" / "golden.json").write_text('{"a": 1}\n')
    git(repo, "commit", "-q", "-am", "edit")
    assert frozen(repo, "feature-x") == []


def test_the_frozen_check_fails_the_guard_run_on_a_refactor_branch(tree):
    git(tree, "init", "-q", "-b", "main")
    (tree / "prismpath" / "tests" / "fixtures").mkdir(parents=True)
    (tree / "prismpath" / "tests" / "fixtures" / "golden.json").write_text("{}\n")
    git(tree, "add", "-A")
    git(tree, "commit", "-q", "-m", "base")
    git(tree, "checkout", "-q", "-b", "refactor-r9")
    (tree / "prismpath" / "tests" / "fixtures" / "golden.json").write_text('{"a": 1}\n')
    git(tree, "commit", "-q", "-am", "edit")
    code, summary, _ = guard(tree, branch="refactor-r9")
    assert code == 1 and summary["frozen_paths_changed"] == ["M prismpath/tests/fixtures/golden.json"]
    assert guard(tree, branch="feature-y")[0] == 0


def test_the_real_frozen_list_names_what_the_plan_names():
    text = (ROOT / "tools" / "frozen_paths.txt").read_text().splitlines()
    specs = [line for line in text if line and not line.startswith("#")]
    for needed in ("prismpath/portable/conformance/", "prismpath/telemetry/conformance/", "prismpath/tests/fixtures/",
                   "prismpath/policies/", "prismpath-hw/TABLE_FORMAT.md"):
        assert needed in specs
    assert any(spec.endswith("*.core.json") for spec in specs) and any(spec.endswith("*.ppt") for spec in specs)
    listed = git(ROOT, "ls-files", "--", *specs).split()
    assert "prismpath/tests/fixtures/core_evidence/cases.jsonl" in listed


# ------------------------------------------------------------------------------------ model calls outside a guard
POSTS_TO_A_MODEL = 'import requests\n\n\ndef ask(text):\n    return requests.post("http://host/v1/chat/completions", json={"text": text})\n'
CALLS_THE_PORT = "def run(prompt, generate):\n    return generate(prompt)\n"
GUARDED = ("from prismpath.safety.guard import guarded_exchange\n\n\n"
           "def run(guard, prompt, generate):\n    return guarded_exchange(guard, prompt, generate)\n")


def model_tree(root: Path, source: str):
    make_tree(root, {"alpha/model.py": ("adapter", source)})
    return root


def test_a_post_to_a_chat_completions_endpoint_with_no_guard_is_a_numbered_line(tmp_path):
    model_tree(tmp_path, POSTS_TO_A_MODEL)
    code, summary, _ = guard(tmp_path)
    assert code == 1 and summary["baseline_new"]["model_calls"] == ["alpha/model.py :: ask #1"]


def test_a_call_of_a_model_ports_generate_with_no_guard_is_a_numbered_line(tmp_path):
    model_tree(tmp_path, CALLS_THE_PORT)
    assert guard(tmp_path)[1]["baseline_new"]["model_calls"] == ["alpha/model.py :: run #1"]


def test_a_model_call_in_a_function_that_calls_guarded_exchange_is_not_a_finding(tmp_path):
    model_tree(tmp_path, GUARDED + "\n\ndef adjudicate(guard, prompt, generate):\n"
                                   "    if guard is not None:\n        return guarded_exchange(guard, prompt, generate)\n"
                                   "    return generate(prompt)\n")
    code, summary, out = guard(tmp_path)
    assert code == 0, out
    assert summary["baseline_new"]["model_calls"] == []


def test_a_guard_in_another_function_does_not_route_a_model_call(tmp_path):
    model_tree(tmp_path, GUARDED + "\n\ndef bypass(prompt, generate):\n    return generate(prompt)\n")
    assert guard(tmp_path)[1]["baseline_new"]["model_calls"] == ["alpha/model.py :: bypass #1"]


def test_a_call_that_only_shares_the_name_generate_is_not_a_model_call(tmp_path):
    model_tree(tmp_path, "def keys(private):\n    return private.generate()\n")
    assert guard(tmp_path)[1]["baseline_new"]["model_calls"] == []


def test_a_baselined_model_call_passes_and_a_second_one_is_a_new_line(tmp_path):
    model_tree(tmp_path, CALLS_THE_PORT)
    adopt(tmp_path)
    assert guard(tmp_path)[0] == 0
    (tmp_path / "prismpath" / "alpha" / "model.py").write_text(CALLS_THE_PORT + "    return generate(prompt)\n")
    assert guard(tmp_path)[1]["baseline_new"]["model_calls"] == ["alpha/model.py :: run #2"]


# ------------------------------------------------------------------------------- the Rust crate's layers
RUST_CRATE = {
    "lib.rs": "pub mod low;\npub mod mid;\npub mod top;\npub fn root_item() {}\n",
    "low.rs": "use crate::root_item;\npub fn bottom() { root_item(); }\n",
    "mid/mod.rs": "pub mod part;\nuse crate::low::bottom;\npub fn middle() { bottom(); }\n",
    "mid/part.rs": "use super::middle;\nuse crate::{low, top::peak};\npub fn piece() { middle(); low::bottom(); }\n",
    "top.rs": "use crate::mid::part::piece;\npub fn peak() { piece(); }\n",
    "mid/lowpart.rs": "pub fn base() {}\n#[cfg(test)]\nmod tests {\n    use super::base;\n}\n",
}


def rust_tree(root: Path, replace=None, layers=None) -> Path:
    """A tiny crate under `root` with three layers, and a config that holds only its `rust_layers`. `mid::part` sits in
    the top layer and `mid::lowpart` in the bottom one, to show that one file of a directory can be higher or lower
    than the rest of it."""
    for name, source in {**RUST_CRATE, **(replace or {})}.items():
        path = root / "crate_under_test" / "src" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    table = layers or [{"name": "low", "why": "the bottom", "modules": ["low", "mid::lowpart"]},
                       {"name": "middle", "why": "the middle", "modules": ["mid"]},
                       {"name": "top", "why": "the top", "modules": ["top", "mid::part"]}]
    config = {"rust_layers": {"crate": "crate_under_test", "root_layer": "low", "layers": table}}
    (root / "tools").mkdir(exist_ok=True)
    path = root / "tools" / "arch_guard.config.json"
    path.write_text(json.dumps(config))
    return path


def rust_findings(root: Path):
    return arch_rust_layers.rust_layer_findings(str(root), json.loads((root / "tools" / "arch_guard.config.json").read_text()))


def test_a_rust_crate_that_only_imports_downward_passes(tmp_path):
    rust_tree(tmp_path)
    assert rust_findings(tmp_path) == ([], [])


def test_a_planted_upward_rust_import_fails(tmp_path):
    rust_tree(tmp_path, replace={"low.rs": "use crate::top::peak;\npub fn bottom() { peak(); }\n"})
    findings, problems = rust_findings(tmp_path)
    assert problems == []
    assert [(f["file"], f["line"], f["layer"], f["imports"], f["imported_layer"]) for f in findings] == [
        ("crate_under_test/src/low.rs", 1, "low", "top", "top")]


def test_an_upward_path_written_in_code_and_a_super_path_fail(tmp_path):
    rust_tree(tmp_path, replace={"low.rs": "pub fn bottom() { crate::top::peak(); }\n",
                                 "mid/mod.rs": "pub mod part;\npub fn middle() { self::part::piece(); }\n"})
    findings, _problems = rust_findings(tmp_path)
    assert sorted((f["file"], f["imports"]) for f in findings) == [("crate_under_test/src/low.rs", "top"),
                                                                  ("crate_under_test/src/mid/mod.rs", "mid::part")]


def test_a_use_tree_names_each_of_its_paths(tmp_path):
    rust_tree(tmp_path, replace={"low.rs": "use crate::{root_item, mid::{middle, part::piece}};\npub fn bottom() {}\n"})
    findings, _problems = rust_findings(tmp_path)
    assert sorted(f["imports"] for f in findings) == ["mid", "mid::part"]


def test_comments_strings_and_an_inline_test_module_are_not_imports(tmp_path):
    source = ('// use crate::top::peak;\n/* crate::top::peak */\npub fn bottom() { let _ = "crate::top::peak"; }\n'
              '#[cfg(test)]\nmod tests {\n    use super::*;\n    use super::bottom;\n}\n')
    rust_tree(tmp_path, replace={"low.rs": source})
    # the default `mid::lowpart` also holds a `use super::base` inside a `mod tests { }`, which is that file and not the
    # directory above it, so a check that read it as the directory would find the bottom layer importing the middle one
    assert rust_findings(tmp_path) == ([], [])


def test_a_rust_module_in_no_layer_and_a_layered_module_that_is_gone_fail(tmp_path):
    rust_tree(tmp_path, replace={"extra.rs": "pub fn extra() {}\n"})
    _findings, problems = rust_findings(tmp_path)
    assert problems == ["crate_under_test: the module extra is in no layer"]
    layers = [{"name": "low", "why": "x", "modules": ["low", "vanished"]}, {"name": "top", "why": "y", "modules": ["mid", "top", "extra"]}]
    rust_tree(tmp_path, layers=layers)
    _findings, problems = rust_findings(tmp_path)
    assert problems == ["crate_under_test: the layer low lists vanished, which is not a module of the crate"]


def test_the_guard_fails_on_a_rust_upward_import(tree):
    path = tree / "tools" / "arch_guard.config.json"
    original = json.loads(path.read_text())
    rust_tree(tree, replace={"low.rs": "use crate::top::peak;\npub fn bottom() { peak(); }\n"})
    path.write_text(json.dumps({**original, "rust_layers": json.loads(path.read_text())["rust_layers"]}))
    code, summary, out = guard(tree)
    assert code == 1 and any(" imports top (top)" in problem for problem in summary["layer_problems"]), out
