# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Context Cloud information point: whether a change reaches the owner's protected code, asked of Context Cloud.

A change reaches the protected code when it can alter what that code does through calls (spec-policy-distribution.md,
AF1); a value protected code is handed or reads is data flow, outside the reading. The information point reads the edit itself
(editreach.py): the functions its changed lines fall in are asked both ways, whether they reach the protected set
(`contextcloud reaches`) and whether the protected set reaches them (`reaches --reverse`), a function the edit adds is
asked whether the protected reach could run a function of its name (`reaches --reverse --added`), and every function
the added code may name, or whose attribute it stores, is asked both ways. `_judge` lists what else reads `unknown`. Any
question that cannot be put or answered reads `unknown`, with its reason from `UNKNOWN_REASONS` and the question that
caused it, in `stats["unknown_because"]` and `unknown_log` (which the hook puts on the decision's journal line).

PrismPath does not allow an edit on Context Cloud's general reading (the owner's decision of 2026-12-06). Each round of
review found edits that reading answers `no` and that do reach protected code, so a `no` to every question is kept as
evidence (`cc_certainty` `none`, `stats["context_cloud_said"]`) and `zone_reach` reads `unknown` with the reason
`general_none_not_trusted`. `zone_reach` reads `none` in one way today, named in `_file`: the source text is
identical (`identical_source`, which decodes the source as Python does and asks for the same text, since a program can
read its own line numbers and text). The second way, an edit confined to the test roots of a held test_roots statement
(`_held_test_roots`), is parked and gives nothing, so no contract statement allows an edit. A `no` rests on every
indexed file, since the walk reads facts of the whole project. It needs each `no` to carry the digest of every indexed file's path and sha256
that the information point's own index gives (`index_digest`), and every indexed file to be, on the disk, the version the index
holds, checked on every call and never cached.

The zone document may hold a contract, statements about the program the owner signs beside the protected names
(contracts.py). Context Cloud checks them on the index (`contextcloud contracts --json`), and each question is handed,
on standard input, only the statements that hold, are bound to the files on the disk and that the change does not
break (`_contracts_for`), so a statement that fails in any way leaves the question exactly as it is without one. The
point supplies `zone_contract` (`breaks`, `unknown` or `none`) beside `zone_reach`, and `contract_log` names each
statement's state, use and witness for the journal line.

The information point supplies `zone_reach` and, as fields of its own, `cc_certainty`, `cc_engine_agreement` and
`cc_engine_disagreement`: Context Cloud's answer before the policy's requirements are applied, how many other engines
agree with it, and how many disagree. `policy.cc_required_certainty` and `policy.cc_engine_agreement` narrow
`zone_reach` only (`ContextCloudZones._reading`). Context Cloud takes another engine's different target at a call site
of a `no` answer's reach as one more possible edge and walks on from it until nothing is added. A `no` that holds on
that widened graph says so (`disagreements_absorbed`), and its disagreement is recorded in `stats` but does not make
`zone_reach` `unknown` on its own. Every `no` says which version of those rules reached it (`widening_rules`), and the
point takes a `no` as Context Cloud's answer only from `MIN_WIDENING_RULES` or later, fresh or cached. Any other disagreement makes `zone_reach` `unknown`, whatever the answer. A
requirement of N engines holds a `no` to N as it holds the other answers, and an engine whose disagreement was absorbed
never counts as agreeing.

The information point is evidence and never authority. It reads `unknown` for every path, and says why, when the index or the
program that reads it could have been written by the agent (`_distrust`). This module imports no other prismpath
package. What it needs from the agent kind is handed to it: `host_path` (how a model's path names a host file) and
`unconfined` (whether no per call sandbox confines the agent). An information point built without them reads `unknown`.
The trust checks on the index and the program are described in the docstring of prismpath/agent/zones.py.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import stat
import sqlite3
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from prismpath.information import contracts as contract_rules
from prismpath.information import editreach, indexstatement
from prismpath.ports.information import Change, Evidence

CACHE_FILE = "zones-cache.json"
# the protected file sets read so far, by index, zone document and index version (`protected_files`); a decider lives for
# a whole run and builds a point per call, so the set is read once per version of the index and not once per call
_PROTECTED_FILES: Dict[Tuple[str, str, str], Tuple[FrozenSet[str], FrozenSet[str]]] = {}
_PROTECTED_FILES_KEPT = 8
# the dependency trees a lagging file is not looked for in (`lagging_files`), and how much of a file is read to test it
LAG_SKIPPED = frozenset(("__pycache__", "node_modules", "venv", "site-packages", "target"))
LAG_READ_LIMIT = 4 * 1024 * 1024
_UNBOUND = object()              # no text was bound for the path
DEFAULT_BUDGET_S = 0.1          # what one path may spend asking Context Cloud before it reads unknown
WORKERS = min(16, os.cpu_count() or 4)     # lookups run side by side: each one is a process start
ZONE_REACH = ("none", "protected", "unknown")
# Whether a change would break a contract statement that holds (contracts.py): `breaks`, `unknown` when the information point
# cannot read the change for it (no text, a file that does not parse, a path it cannot read, or the statements' state
# could not be read), else `none` (and `none` whenever the zone document holds no statement that holds).
ZONE_CONTRACT = ("none", "breaks", "unknown")
# What Context Cloud says of a file: its strongest answer over the file's functions, in Context Cloud's own words
# (`contextcloud reaches --json`, `certainty`: no, certain, likely or unknown; `no` is read as `none`).
CC_CERTAINTY = ("none", "likely", "certain", "unknown")
# How many engines OTHER than Context Cloud agree with that answer, as Context Cloud reports it: 0 to 63. Context Cloud
# itself is the one engine a requirement counts first, so a requirement of N (1 to 64) is met by N - 1 of these.
CC_ENGINE_AGREEMENT = tuple(range(64))
# How many engines OTHER than Context Cloud disagree with that answer: 0 to 63. Its restrictive value is 63, so a
# failed information point never reads as fewer disagreements than it might have.
CC_ENGINE_DISAGREEMENT = tuple(range(64))
MAX_ENGINES = 63
# The oldest version of Context Cloud's reach rules (`widening_rules` in `reaches --json`) whose `no` the information point
# believes, absorbed or plain, fresh or cached. A `no` below it reads `unknown`. Version 1 walked an engine's method
# target alone and no target of a `candidates` answer, version 2 missed an override bound by assignment, and version 3
# missed a method name bound in a way that leaves no trace in the index (a computed `setattr`, an import or an
# assignment expression in a class body, `locals()`), in the widening and in the reverse walk's own rule for an
# unknown call. Version 4 reads an engine's method target as `unknown`, and reads every unknown call of the protected
# reach that it cannot tie to outside code as one that may run any function. Version 5 also holds every function read
# as a value anywhere as implicitly run, and reads reflection or code run from a string as `unknown`, since either may
# bind a special method to a function of another name. Version 5 missed top level code an import runs, a call resolved
# for certain to one class that runs another class's method, outside code on its pure list that calls a plain method
# of what it is handed, and a function reached by a name in a text (B-0044). Version 6 walks the first two, keeps such
# code off the pure list, counts a call of outside code that is not pure whatever it is handed, reads a name a text
# spells as a value, and reads the builtins module and `sys.modules` under any name as dynamic code. Version 6 still
# rested on lists of words and named only some of the files a `no` rests on (the review of version 6). Version 7 reads
# node kinds, reflection and the pure list by allowlists, and every `no` rests on every indexed file, which it names
# with one digest over them (`index_digest`), which the information point checks against its index and every file against the disk.
# Version 7 missed a special name an import spells, a lambda or a generator expression held as data, a method call on a
# mutable value of an allowed outside module, a module an allowed module imports, `match` keywords in the reflection
# rule, startup files and a module that shadows the standard library (the review of version 7). Version 8 reads them.
MIN_WIDENING_RULES = 8
EDGE_KEYS = ("caller", "call", "file", "line", "col", "target")
REQUIRED_CERTAINTIES = ("likely", "certain")      # `policy.cc_required_certainty`, weakest first
RANK = {"unknown": 0, "likely": 1, "certain": 2}


class _Answer(NamedTuple):
    certainty: str                  # none, likely, certain or unknown
    agree: int
    disagree: int
    disagreements: Tuple[Dict[str, Any], ...]
    settled: bool = True            # Context Cloud answered; False for a timeout, an error or output it cannot read
    unknown_calls: int = 0          # a `no` answer's unknown calls in its reach, as Context Cloud counts them
    info: Mapping[str, Any] = {}    # Context Cloud's reason, the files a `no` rests on, the protected reach's calls


_UNKNOWN = _Answer("unknown", 0, MAX_ENGINES, (), False, 0, {"reason": "cc_failed"})
_TIMED_OUT = _Answer("unknown", 0, MAX_ENGINES, (), False, 0, {"reason": "timeout"})
FORWARD, REVERSE, ADDED = "forward", "reverse", "added"
# Why a path reads `unknown`: every `unknown` the information point gives carries one or more of these, with the question (name and
# direction) that caused it when one did, in `stats["unknown_because"]` and on the decision's journal line.
UNKNOWN_REASONS = (
    "untrusted_index",            # the index, or the program that reads it, could have been written by the agent
    "unknown_index_schema",       # an unknown schema version, or a table or column the index lacks (`indexstatement`)
    "bad_requirement",            # the policy's Context Cloud requirement is not a value the grammar allows
    "no_host_path",               # the information point was built without the function that names a host path
    "not_indexed",                # not a Python file the index holds, not on the disk, or outside the project
    "stale_file",                 # the file on the disk is not the version the index holds
    "no_edit_text",               # the text the change gives the file was not handed to the information point
    "unparsable",                 # the file does not parse before or after the change
    "index_unreadable",           # the index's tables could not be read
    "outside_function",           # a changed line of code lies outside every function
    "implicit_function",          # a changed function code runs without a call (a special method, a protocol name, a
                                  # generator or a decorated function)
    "changed_not_in_index",       # the index holds no function the change falls in
    "value_call",                 # the change adds a call through a value
    "computed_call",              # the change adds a call or access by a computed name or a special attribute
    "computed_store",             # the change stores into the program's own tables or a special attribute
    "module_store",               # the change stores into a module's or class's attribute, which any code may read
    "unresolved_attribute_call",  # an added call of an attribute no function of the index names, on a value it holds
    "decorated_reference",        # an added reference to a decorated function, whose wrapper the call graph does not see
    "function_value",             # the change hands on a function where the protected reach calls through values
    "stored_name_called",         # the change stores an attribute an unresolved call in the protected reach names
    "special_method",             # an added construct or call may run an implicitly run function, property or
                                  # descriptor that reaches it
    "cc_unknown",                 # Context Cloud's own answer was unknown
    "unknown_calls_in_reach",     # a forward `no` with an unresolved call in its reach
    "unnamed_call",               # the protected reach holds an unresolved call not tied to outside code
    "dynamic_code",               # the project reaches functions by reflection or runs code from a string
    "name_lookup",                # a call looks its function up by name on an object or module that may be of another
                                  # class or replaced, and a function of that name reaches it
    "engine_disagreement",        # another engine disagrees
    "engine_agreement",           # fewer engines agree than the policy asks
    "required_certainty",         # an answer weaker than the policy's required certainty
    "timeout",                    # Context Cloud did not answer within the budget
    "cc_failed",                  # Context Cloud failed, or said something the information point cannot read or that is too old
    "stale_closure",              # a file an answer rests on is not, on the disk, the version the index holds, or a
                                  # Python file of the project's packages is not in the index
    "unsupported_construct",      # the edit holds a node or a name of a kind the reader has no rule for
    "module_import",              # an import of project code, whose top level code may run for the first time
    "module_value",               # the change hands a project module to code that may look up any function of it
    "no_path",                    # the call writes, and names no path the information point could be asked about
    "outside_call",               # the change gives an argument to outside code not known to run only implicitly run
                                  # functions of what it is handed (`editreach.pure`)
    "general_none_not_trusted",   # Context Cloud's general reading said `no`, which does not allow an edit (the owner's
                                  # decision of 2026-12-06); only an identical source or a held test_roots statement does
    "source_identity_unreadable", # `identical_source` cannot compare: the source encoding is not UTF-8, does not
                                  # decode, or the edit changes its line
    "git_writes_unnamed_paths",   # a local git write or mutation can rewrite working tree files without naming paths
                                  # the zone information point can check
)
METACLASS_HOOKS = ("__call__", "__instancecheck__", "__subclasscheck__", "__prepare__", "__new__", "__class_getitem__",
                   "__mro_entries__")
_DOTTED = re.compile(r"[A-Za-z_][\w.]*")
ATTRIBUTE_HOOKS = ("__getattr__", "__getattribute__", "__setattr__", "__delattr__", "__get__", "__set__", "__delete__")
_CAPS = {"certain": 2, "likely": 1, "unknown": 0}
_ORDER = {"none": 0, "unknown": 1, "likely": 2, "certain": 3}


def _clean_edge(edge: Any) -> Optional[Dict[str, Any]]:
    """One disagreeing engine's edge as a plain dict, or None when malformed."""
    if not isinstance(edge, dict) or not set(EDGE_KEYS) <= set(edge):
        return None
    for key in ("caller", "call", "file", "target"):
        if not isinstance(edge[key], str):
            return None
    for key in ("line", "col"):
        val = edge[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            return None
    return {key: edge[key] for key in EDGE_KEYS}


def _clean_disagreement(item: Any) -> Optional[Dict[str, Any]]:
    """One disagreeing engine entry `{"engine", "edges"}`, or None when malformed."""
    if not isinstance(item, dict) or not isinstance(item.get("engine"), str) or not item["engine"]:
        return None
    raw_edges = item.get("edges")
    if not isinstance(raw_edges, list):
        return None
    edges: List[Dict[str, Any]] = []
    for raw in raw_edges:
        edge = _clean_edge(raw)
        if edge is None:
            return None
        edges.append(edge)
    return {"engine": item["engine"], "edges": edges}


def _merge_disagreements(items: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Combine disagreeing engine entries deterministically by engine name and unique sorted edges."""
    by_engine: Dict[str, List[Dict[str, Any]]] = {}
    seen: Dict[str, set] = {}
    for item in items:
        engine = item["engine"]
        bucket = by_engine.setdefault(engine, [])
        keys = seen.setdefault(engine, set())
        for edge in item.get("edges", ()):
            key = (edge["caller"], edge["call"], edge["file"], edge["line"], edge["col"], edge["target"])
            if key not in keys:
                keys.add(key)
                bucket.append({k: edge[k] for k in EDGE_KEYS})
    return [{"engine": engine, "edges": sorted(by_engine[engine],
            key=lambda e: (e["file"], e["line"], e["col"], e["caller"], e["call"], e["target"]))}
            for engine in sorted(by_engine)]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def clean_env(home: Path) -> Dict[str, str]:
    """The only environment the program runs in: no PYTHON* variable (a PYTHONPATH inside the project would let the
    agent put its own `contextcloud` package ahead of the installed one, and run in the hook outside the sandbox), a
    fixed system PATH, and the little a program needs."""
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "TMPDIR": tempfile.gettempdir()}


def program_argv(real: str) -> List[str]:
    """What runs the program at the real path `real`: its own Python interpreter with `-I` (no user site, no PYTHON*
    variable, no current directory on the path) when its shebang names one by an absolute path, else the program."""
    try:
        with open(real, "rb") as handle:
            first = handle.readline(512).decode("utf-8", "replace").strip()
    except OSError:
        return [real]
    words = first[2:].split() if first.startswith("#!") else []
    if words and os.path.isabs(words[0]) and os.path.basename(words[0]).startswith("python"):
        return [words[0], "-I", real]
    return [real]


def control_paths_of(doc: Mapping[str, Any]) -> Tuple[str, ...]:
    """The control paths a verified zone document makes: the index's directory, with a trailing slash, when it is
    strictly inside the project, else the index file and its -wal and -shm siblings."""
    index, project = Path(doc["index"]), Path(doc["project"])
    parent = index.parent
    if parent != project and project in parent.parents:
        return (str(parent) + "/",)
    return tuple(str(index) + suffix for suffix in ("", "-wal", "-shm"))


def contextcloud_executable(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """`$CONTEXTCLOUD`, else `contextcloud` on the PATH, else None (Context Cloud is absent)."""
    env = os.environ if env is None else env
    named = env.get("CONTEXTCLOUD")
    if named:
        return named if os.access(named, os.X_OK) else None
    return shutil.which("contextcloud", path=env.get("PATH"))


def agent_uid() -> int:
    """The user the agent runs as: the hook's own, since the hook and the agent are one user's processes."""
    return os.geteuid()


def _requirement_problem(required_certainty: Any, engine_agreement: Any) -> str:
    """'' when the two requirements are values the grammar allows, else why not."""
    if not isinstance(required_certainty, str) or required_certainty not in REQUIRED_CERTAINTIES:
        return f"the required certainty {required_certainty!r} is not one of {', '.join(REQUIRED_CERTAINTIES)}"
    if isinstance(engine_agreement, bool) or not isinstance(engine_agreement, int) or not 1 <= engine_agreement <= 64:
        return f"the required engine agreement {engine_agreement!r} is not a whole number from 1 to 64"
    return ""


# ------------------------------------------------------------------------------------------------ the adapter
def _last_names(symbol: str) -> List[str]:
    """The names code outside a class may reach `symbol` by: its last name, and for a private name (`__rank` of class
    `Loud`) the mangled name Python stores it under (`_Loud__rank`), as Context Cloud matches them."""
    parts = symbol.rsplit(".", 2)
    last = parts[-1]
    if len(parts) == 3 and last.startswith("__") and not last.endswith("__") and parts[-2].strip("_"):
        return [last, f"_{parts[-2].lstrip('_')}{last}"]
    return [last]


UTF8_NAMES = frozenset({"utf-8", "utf_8", "utf8", "u8", "utf", "cp65001", "utf-8-sig"})


def identical_source(old: bytes, new: bytes) -> str:
    """`identical` when the old and new source bytes decode, exactly as Python decodes source
    (`tokenize.detect_encoding`, which reads a PEP 263 coding cookie and a UTF-8 BOM), to the same text character for
    character, `different` when they decode to different texts, or why they cannot be compared. Nothing less than the
    same text will do: a program can read its own line numbers (a frame's `f_lineno`, a traceback, `co_firstlineno`)
    and its own text (`open(__file__)`, `inspect`, `linecache`, a parse with type comments), so a blank line or a
    comment can change what it does. A text that does not decode, a coding cookie that names any codec but UTF-8
    (whose bytes may read as a comment to one reader and as statements to Python), and an encoding line that the edit
    changes are not compared."""
    import io
    import tokenize
    try:
        old_codec, _ = tokenize.detect_encoding(io.BytesIO(old).readline)
        new_codec, _ = tokenize.detect_encoding(io.BytesIO(new).readline)
    except (SyntaxError, LookupError, UnicodeDecodeError):
        return "encoding_unreadable"
    if old_codec.lower() not in UTF8_NAMES or new_codec.lower() not in UTF8_NAMES:
        return "encoding_not_utf8"
    if _encoding_lines(old) != _encoding_lines(new):
        return "encoding_line_changed"
    try:
        old_text, new_text = old.decode(old_codec), new.decode(new_codec)
    except (UnicodeDecodeError, LookupError):
        return "encoding_unreadable"
    return "identical" if old_text == new_text else "different"


_COOKIE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")


def _encoding_lines(source: bytes) -> Tuple[Any, ...]:
    """What declares a source encoding: a UTF-8 BOM, and a PEP 263 coding cookie on either of the first two lines
    (the cookie as written, on the line it is on)."""
    head = source.split(b"\n", 2)[:2]
    cookies = tuple(m.group(1) if m else None for m in (_COOKIE.match(line) for line in head))
    return (source[:3] == b"\xef\xbb\xbf",) + cookies + (None,) * (2 - len(cookies))


def index_digest(pairs: Iterable[Tuple[str, str]]) -> str:
    """One digest over the indexed files: a `path<TAB>sha256` line per file, in path order (the digest the contract
    and certificate designs bind to, and Context Cloud's `index_digest`)."""
    return hashlib.sha256("".join(f"{f}\t{s}\n" for f, s in sorted(pairs)).encode("utf-8")).hexdigest()


def _covered(name: str, protected: Sequence[str]) -> bool:
    """`name` is a protected name, or lies inside a protected module or class."""
    return any(name == p or name.startswith(p + ".") for p in protected)


def _inside(files: Iterable[Any]) -> set:
    """The normalized relative paths of `files` that stay below the project."""
    inside = set()
    for file in files:
        if not isinstance(file, str) or not file or os.path.isabs(file):
            continue
        normal = os.path.normpath(file)
        if normal not in (".", "..") and not normal.startswith("../"):
            inside.add(normal)
    return inside


def could_define(path: str, rel: str, parts: frozenset, last_names: frozenset) -> bool:
    """Whether the Python file at `path` (`rel` below the project) could define a protected name: a part of its path,
    without `.py` and `__init__`, is a part of a protected name (it could be or lie inside a protected module), or its
    text holds the last part of a protected name as a word (a def, a class or an assignment of that name). A file too
    large or unreadable to test is taken to define one, so the test holds too much rather than too little."""
    pieces = rel[:-3].split(os.sep) if rel.endswith(".py") else rel.split(os.sep)
    if any(piece in parts for piece in pieces if piece != "__init__"):
        return True
    try:
        with open(path, "rb") as handle:
            text = handle.read(LAG_READ_LIMIT + 1)
    except OSError:
        return True
    if len(text) > LAG_READ_LIMIT:
        return True
    words = set(re.findall(rb"[A-Za-z_][A-Za-z0-9_]*", text))
    return any(name.encode("utf-8", "replace") in words for name in last_names)


def _covering(name: str, protected: Sequence[str]) -> frozenset:
    """The protected names that cover `name`."""
    return frozenset(p for p in protected if name == p or name.startswith(p + "."))


def _answer_info(data: Mapping[str, Any], direction: str, certainty: str) -> Optional[Dict[str, Any]]:
    """What a `reaches --json` answer says beside its certainty, checked: Context Cloud's reason, the files a `no` rests
    on with the sha256 each had when indexed, and for a reverse answer the protected reach's unknown calls by kind, its
    calls through values and the last names of its unknown calls. None when any of it is malformed, or when a `no` lacks
    what it must carry (`files`, `widening_rules` of at least `MIN_WIDENING_RULES`, and for a reverse `no` the
    counts), which an older Context Cloud does not give."""
    reason = data.get("reason")
    if reason is not None and not isinstance(reason, str):
        return None
    info: Dict[str, Any] = {"reason": reason}
    absorbed = data.get("disagreements_absorbed", False)
    rules = data.get("widening_rules", 0)
    if not isinstance(absorbed, bool) or isinstance(rules, bool) or not isinstance(rules, int):
        return None
    if certainty == "none":
        if rules < MIN_WIDENING_RULES:
            return None                 # a `no` reached by older rules, which may not cross check what the engines name
        info["rules"] = rules
        digest = data.get("index_digest")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return None                 # a `no` rests on every indexed file, and says so by one digest over them
        info["digest"] = digest
    if absorbed and certainty == "none":
        info["absorbed"] = rules        # the `no` holds on the graph widened at every disagreement in its reach
    files = data.get("files")
    if files is None:
        if certainty == "none":
            return None
        info["files"] = ()
    else:
        if not isinstance(files, list):
            return None
        pairs = []
        for item in files:
            if not isinstance(item, dict) or not isinstance(item.get("file"), str) \
                    or not isinstance(item.get("sha256"), str):
                return None
            pairs.append((item["file"], item["sha256"]))
        info["files"] = tuple(pairs)
    if direction in (REVERSE, ADDED):
        for key in ("unknown_named", "unknown_unnamed", "value_calls_in_reach"):
            value = data.get(key)
            if value is None and certainty != "none":
                value = 0
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return None
            info[key] = value
        names = data.get("unknown_call_names", [] if certainty != "none" else None)
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            return None
        info["unknown_call_names"] = tuple(names)
    return info


def _absorbed(answer: "_Answer") -> bool:
    """A `no` Context Cloud widened at every disagreement in its reach, by rules the information point believes."""
    rules = answer.info.get("absorbed") if isinstance(answer.info, Mapping) else None
    return answer.certainty == "none" and answer.disagree > 0 and not isinstance(rules, bool) \
        and isinstance(rules, int) and rules >= MIN_WIDENING_RULES


def _stored_info(raw: Any) -> Optional[Dict[str, Any]]:
    """An answer's `info` as the cache keeps it, checked; None when malformed."""
    if not isinstance(raw, dict) or set(raw) - {"reason", "files", "unknown_named", "unknown_unnamed",
                                                 "value_calls_in_reach", "unknown_call_names", "absorbed", "rules",
                                                 "digest", "contracts_used"}:
        return None
    if "absorbed" in raw and (isinstance(raw["absorbed"], bool) or not isinstance(raw["absorbed"], int)):
        return None                     # an entry from before the widening rules had a version is asked again
    if raw.get("reason") is not None and not isinstance(raw["reason"], str):
        return None
    files = raw.get("files")
    if not isinstance(files, list) or not all(isinstance(p, list) and len(p) == 2 and all(isinstance(x, str) for x in p)
                                              for p in files):
        return None
    out: Dict[str, Any] = {"reason": raw.get("reason"), "files": tuple((p[0], p[1]) for p in files)}
    if "digest" in raw:
        if not isinstance(raw["digest"], str):
            return None
        out["digest"] = raw["digest"]
    if raw.get("absorbed", 0) >= MIN_WIDENING_RULES:
        out["absorbed"] = raw["absorbed"]
    if "rules" in raw:
        if isinstance(raw["rules"], bool) or not isinstance(raw["rules"], int):
            return None
        out["rules"] = raw["rules"]
    for key in ("unknown_named", "unknown_unnamed", "value_calls_in_reach"):
        if key in raw:
            if isinstance(raw[key], bool) or not isinstance(raw[key], int) or raw[key] < 0:
                return None
            out[key] = raw[key]
    if "unknown_call_names" in raw:
        names = raw["unknown_call_names"]
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            return None
        out["unknown_call_names"] = tuple(names)
    if "contracts_used" in raw:
        used = raw["contracts_used"]
        if not isinstance(used, list) or not all(isinstance(n, str) for n in used):
            return None
        out["contracts_used"] = tuple(used)
    return out


_HEX64 = re.compile(r"[0-9a-f]{64}")


def _clean_states(raw: Any, contract: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """A `contextcloud contracts --json` answer for `contract`, checked: its `binding` and, for each statement in the
    contract's order, its name, its state (`holds`, `broken` or `unchecked`) and the witness or reason as one text
    (`what`). None when anything is malformed or does not answer the contract's statements in order."""
    if not contract or not isinstance(raw, dict) or not isinstance(raw.get("binding"), str) \
            or not _HEX64.fullmatch(raw["binding"]) or not isinstance(raw.get("statements"), list):
        return None
    wanted = [s["statement"] for s in contract["statements"]]
    items = raw["statements"]
    if len(items) != len(wanted):
        return None
    out = []
    for name, item in zip(wanted, items):
        if not isinstance(item, dict) or item.get("statement") != name or \
                item.get("state") not in ("holds", "broken", "unchecked"):
            return None
        witness, reason = item.get("witness"), item.get("reason")
        if witness is not None:
            if not isinstance(witness, dict) or not isinstance(witness.get("file"), str) \
                    or not isinstance(witness.get("what"), str) or any(
                        isinstance(witness.get(k), bool) or not isinstance(witness.get(k), int) for k in ("line", "col")):
                return None
            what: Optional[str] = f"{witness['file']}:{witness['line']}:{witness['col']} {witness['what']}"
        elif reason is not None:
            if not isinstance(reason, str):
                return None
            what = reason
        else:
            what = None
        if item["state"] == "broken" and witness is None:
            return None
        out.append({"statement": name, "state": item["state"], "what": what})
    return {"binding": raw["binding"], "statements": out}


def _contracts_used(data: Mapping[str, Any], contract: str) -> Optional[Tuple[str, ...]]:
    """The statements a `reaches --json` answer says its walk used (`contracts`), when the information point handed it `contract`;
    () when it handed none. None when a contract was handed and the answer does not name each statement's use, or
    names one it was not handed."""
    if not contract:
        return ()
    block = data.get("contracts")
    if not isinstance(block, dict) or not isinstance(block.get("statements"), list):
        return None
    handed = [s.get("statement") for s in json.loads(contract)["statements"]]
    used = []
    for item in block["statements"]:
        if not isinstance(item, dict) or not isinstance(item.get("used"), bool) \
                or item.get("statement") not in handed:
            return None
        if item["used"]:
            used.append(item["statement"])
    return tuple(sorted(set(used)))


class _Sources:
    """The indexed files' text, parsed, read from the disk only when it is the version the index holds (None when it
    is not, or cannot be read or parsed)."""

    def __init__(self, project: Path, shas: Mapping[str, str]):
        self.project, self.shas = project, shas
        self._trees: Dict[str, Any] = {}

    def tree(self, rel: str) -> Any:
        if rel not in self._trees:
            tree = None
            try:
                path = Path(os.path.realpath(self.project / rel))
                path.relative_to(self.project)
                data = path.read_bytes()
                if _sha256(data) == self.shas.get(rel):
                    tree = ast.parse(data.decode("utf-8"))
            except (OSError, ValueError, SyntaxError, RecursionError, UnicodeDecodeError):
                tree = None
            self._trees[rel] = tree
        return self._trees[rel]


def _node_of(tree: Any, dotted: Sequence[str]) -> Any:
    """The def or class at the dotted path below the module, looked for in each body and its compound statements."""
    node = tree
    for part in dotted:
        found = None
        stack = list(ast.iter_child_nodes(node))
        while stack:
            child = stack.pop(0)
            if isinstance(child, editreach.DEFS):
                if child.name == part:
                    found = child
                    break
                continue
            stack.extend(ast.iter_child_nodes(child))
        if found is None:
            return None
        node = found
    return node


def _plain_value(node: Any) -> bool:
    """A constant, or a display of constants: a class variable holding it is no descriptor."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_plain_value(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(k is not None and _plain_value(k) for k in node.keys) and all(_plain_value(v) for v in node.values)
    return False


def _class_values(sources: _Sources, file: str, module: str, cls: str, name: str) -> Optional[List[Any]]:
    """The values a class body assigns to `name` (None when the file cannot be read or the class is not found)."""
    tree = sources.tree(file)
    if tree is None or not module or not cls.startswith(module + "."):
        return None
    node = _node_of(tree, cls[len(module) + 1:].split("."))
    if not isinstance(node, ast.ClassDef):
        return None
    out = []
    for stmt in node.body:
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target] if isinstance(stmt, ast.AnnAssign) \
            else []
        if any(isinstance(t, ast.Name) and t.id == name for t in targets) and stmt.value is not None:
            out.append(stmt.value)
    return out


def _implicit_set(symbols, kinds, symbol_file, module_of, decorated, bases, edges, vf_read, vf_run, sources
                  ) -> Tuple[set, set]:
    """(every function code may run without a call that names it, the last names of the class variables that may hold
    a descriptor). The implicitly run functions are those Context Cloud's reverse walk starts at (Context Cloud
    contextcloud/implicit.py): every special method and method of a protocol name (`editreach.IMPLICIT_NAMES`), every
    decorated function and its decorator, every generator and coroutine, every function a class binds under a special
    name by assignment, and every method of a class with a base outside the index that is not a builtin type. A file
    that cannot be read as the index holds it counts every function of it."""
    functions = {n for n, k in symbols.items() if k != "class"}
    by_last: Dict[str, List[str]] = {}
    for n in functions:
        for last in _last_names(n):
            by_last.setdefault(last, []).append(n)

    def methods(cls: str) -> set:
        return {m for m in functions if m.startswith(cls + ".") and m.count(".") == cls.count(".") + 1}

    implicit = {n for n in functions if editreach.dunder(n.rsplit(".", 1)[-1])
                or n.rsplit(".", 1)[-1] in editreach.IMPLICIT_NAMES or n in decorated}
    for kind, subject, name, target in edges:
        if kind == "decorated_by" and subject in decorated and target in functions:
            implicit.add(target)
    implicit |= {n for n in vf_run if n in functions}
    for n in functions:
        file = symbol_file.get(n, "")
        if file in vf_read:
            continue
        module = module_of.get(file, "")
        tree = sources.tree(file)
        node = _node_of(tree, n[len(module) + 1:].split(".")) if tree is not None and module and \
            n.startswith(module + ".") else None
        if node is None or isinstance(node, ast.AsyncFunctionDef) or _yields(node):
            implicit.add(n)
    descriptors = set()
    for n, kind in kinds.items():
        if kind != "variable" or "." not in n:
            continue
        cls, last = n.rsplit(".", 1)
        if kinds.get(cls) != "class":
            continue
        file = symbol_file.get(n, "")
        values = _class_values(sources, file, module_of.get(file, ""), cls, last)
        if values is None or not all(_plain_value(v) for v in values):
            descriptors.add(last)
        if not editreach.dunder(last):
            continue
        if not values:
            implicit |= methods(cls)
            continue
        for value in values:
            for part in ast.walk(value):
                word = part.id if isinstance(part, ast.Name) else part.attr if isinstance(part, ast.Attribute) else ""
                implicit.update(by_last.get(word, ()))
            if not isinstance(value, (ast.Name, ast.Attribute)):
                implicit |= methods(cls)
    classes = {n for n, k in symbols.items() if k == "class"}
    below: Dict[str, set] = {}
    outside_based = set()
    for cls, targets in bases.items():
        for target in targets:
            if target in classes:
                below.setdefault(target, set()).add(cls)
            elif not (target or "").startswith("builtins."):
                outside_based.add(cls)
    todo = list(outside_based)
    while todo:
        cls = todo.pop()
        for sub in below.get(cls, ()):
            if sub not in outside_based:
                outside_based.add(sub)
                todo.append(sub)
    for cls in outside_based:
        implicit |= methods(cls)
    return implicit, descriptors


def _yields(fn: Any) -> bool:
    """A def's own body holds `yield` or `yield from`."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return False


class ContextCloudZones:
    """The information point that asks Context Cloud (`contextcloud reaches --json`, whose JSON output is described in the Context Cloud repository)."""

    name = "contextcloud"
    fields = {"zone_reach": ZONE_REACH, "zone_contract": ZONE_CONTRACT, "cc_certainty": CC_CERTAINTY,
              "cc_engine_agreement": CC_ENGINE_AGREEMENT, "cc_engine_disagreement": CC_ENGINE_DISAGREEMENT}
    restrictive = {"zone_reach": "unknown", "zone_contract": "unknown", "cc_certainty": "unknown",
                   "cc_engine_agreement": 0, "cc_engine_disagreement": MAX_ENGINES}
    # what each evidence field means and the classifier version it entered the reading at (prismpath.information.catalog);
    # zone_reach and zone_contract are declared with the classifier's fields (prismpath/reading/fields.py)
    meanings = {"cc_certainty": "Context Cloud's own answer about the change before the policy's requirements are applied",
                "cc_engine_agreement": "how many engines other than Context Cloud agree with its answer",
                "cc_engine_disagreement": "how many engines disagree with Context Cloud's answer"}
    entered = {"cc_certainty": 3, "cc_engine_agreement": 3, "cc_engine_disagreement": 3}
    # fields the agent's classifier already has; the catalog lists the others
    classifier_fields = ("zone_reach", "zone_contract")
    unknown_reasons = UNKNOWN_REASONS       # why a path reads `unknown` (`stats["unknown_because"]`, `unknown_log`)

    def __init__(self, doc: Dict[str, Any], home: Path, executable: str, budget_s: float = DEFAULT_BUDGET_S,
                 run=subprocess.run, host_write: bool = False, unconfined: Optional[Callable[[], bool]] = None,
                 host_path: Optional[Callable[[str, Any], str]] = None, required_certainty: Any = "likely",
                 engine_agreement: Any = 1):
        """`required_certainty` (`policy.cc_required_certainty`) is the weakest answer of Context Cloud that
        `zone_reach` reads `protected` for: `likely` (the default, and what the information point always did) reads a `certain`
        and a `likely` answer `protected`, `certain` only a `certain` one. `engine_agreement`
        (`policy.cc_engine_agreement`) is how many engines must agree before `zone_reach` reads `protected`: 1 (the
        default) asks nothing beyond Context Cloud's own answer, N asks for `cc_engine_agreement` (the engines other than
        Context Cloud that agree) to be at least N - 1. An answer that does not meet either reads `unknown` for
        `zone_reach`, never `none`. A requirement that is not one of the listed values (not `likely` or `certain`,
        not an int from 1 to 64) is recorded in `requirement_why` and makes every path read `unknown`; the index trust
        check still runs and is reported apart in `why`. Both requirements are read only after construction."""
        self._unconfined, self._host_path = unconfined, host_path
        self._required_certainty, self._engine_agreement = required_certainty, engine_agreement
        self.requirement_why = _requirement_problem(required_certainty, engine_agreement)
        self.doc, self.home, self.exe, self.budget_s, self._run = doc, Path(home), executable, budget_s, run
        self.protected: List[str] = list(doc["protected"])
        self.project = Path(doc["project"])
        self.index = Path(doc["index"])
        self.zones_sha = _sha256(json.dumps(doc, sort_keys=True).encode())
        self.contract: Optional[Dict[str, Any]] = doc.get("contracts") or None
        self._contract_text = ""        # the contract each question of the change is asked with ('' for none)
        self._contract_states: Optional[Tuple[str, Optional[List[Dict[str, Any]]]]] = None
        self.contract_log: List[Dict[str, Any]] = []    # each statement's state for the last change, for the journal
        self.contract_facts: Dict[str, str] = {}        # `zone_contract` of each path the last call asked about
        self._used: set = set()         # the statements an answer of the current path used
        self._pending_log: Optional[tuple] = None
        self._contract_fact = "none"
        self.stats: Dict[str, Any] = {}
        self._last_agreement: int = 0
        self._last_disagreement: int = MAX_ENGINES
        self._last_disagreements: List[Dict[str, Any]] = []
        self._last_forcing: int = MAX_ENGINES       # the disagreeing engines no widened `no` absorbed
        self._judged_forcing: Optional[int] = None
        self._edits: Dict[str, Optional[str]] = {}
        self.unknown_log: List[Dict[str, Any]] = []
        self.questions = 0              # questions put to Context Cloud since the edits were last bound
        self._symbol_cache: Optional[Tuple[str, Dict[str, str]]] = None
        self.host_write = host_write
        self.real_exe = os.path.realpath(executable)
        self.why = self._distrust()

    # --- the index is a control path, and must not be one the agent could have written
    @property
    def control_paths(self) -> Tuple[str, ...]:
        return control_paths_of(self.doc)

    def _below_project(self, path: Path) -> bool:
        return path != self.project and self.project in path.parents

    def _within_project(self, path: Path) -> bool:
        return path == self.project or self._below_project(path)

    def _confined(self) -> bool:
        """The per call sandbox holds the agent to the workspace here (see the docstring of prismpath/agent/zones.py).
        Only a probe that answers exactly False says so; no probe, a probe that raises, or any other answer is not."""
        if self.host_write or self._unconfined is None:
            return False
        try:
            return self._unconfined() is False
        except Exception:   # noqa: BLE001 - a probe that fails cannot say the sandbox holds
            return False

    @staticmethod
    def _not_the_agents(targets: Sequence[str]) -> str:
        """'' when the agent's user neither owns nor can write any of `targets`, else the first that it does."""
        uid = agent_uid()
        for target in targets:
            st = os.stat(target)
            if uid == 0 or st.st_uid == uid or os.access(target, os.W_OK):
                return target
        return ""

    def _distrust(self) -> str:
        """Why this index, or the program that reads it, cannot be trusted ('' when they can)."""
        try:
            index = str(self.index)
            if os.path.realpath(index) != index:
                return f"the index path {index} goes through a link"
            parent = self.index.parent
            files = [index + s for s in ("", "-wal", "-shm") if os.path.lexists(index + s)]
            for name in files:
                st = os.lstat(name)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    return f"{name} is not a plain file with one link, so another name could write it"
            by_sandbox = self._confined() and (not self._within_project(parent) or parent.parent == self.project)
            if not by_sandbox:
                mine = self._not_the_agents(files + [str(parent)])
                if mine:
                    return (f"the agent's user owns or can write {mine}, so the index could have been changed by the "
                            "agent; keep it in a direct subdirectory of the project, or outside it, on a host with the "
                            "sandbox and a profile that does not write the host, or give it to another user")
            return self._exe_distrust()
        except OSError as exc:
            return f"the index at {self.index} cannot be examined ({type(exc).__name__})"

    def _exe_distrust(self) -> str:
        """Why the program that answers cannot be trusted: it must be the one the zone document recorded, and it and
        its package directory must pass the test (nothing is run)."""
        recorded = self.doc.get("program")
        if not isinstance(recorded, dict) or not isinstance(recorded.get("path"), str) \
                or not isinstance(recorded.get("package"), str):
            return "the zone file does not record the Context Cloud program and its package; run `prismpath agent zones set`"
        real = self.real_exe
        if recorded["path"] != real:
            return f"the Context Cloud program is {real}, not the {recorded['path']} the zone file records; run `prismpath agent zones set`"
        for what, path in (("program", real), ("package", os.path.realpath(recorded["package"]))):
            if self._within_project(Path(path)):
                return f"the Context Cloud {what} {path} is inside the project, where the agent can change it"
        if self._confined():
            return ""
        mine = self._not_the_agents([real, os.path.dirname(real), os.path.realpath(recorded["package"]),
                                     os.path.dirname(os.path.realpath(recorded["package"]))])
        return (f"the agent's user owns or can write {mine}, part of the Context Cloud program") if mine else ""

    # --- the index (read only: which functions a file holds, and the version of it that was indexed)
    def _connect(self, immutable: bool = False):
        mode = "immutable=1" if immutable else "mode=ro"
        return sqlite3.connect(f"file:{self.index}?{mode}", uri=True, timeout=0.05)

    def _index_rows(self, rel: str) -> Optional[Tuple[str, str, List[str]]]:
        # A write protected index in a write protected directory cannot be opened as a WAL database (SQLite must
        # create its -shm file), so it is read as immutable: nothing can be writing it, and a -wal that holds newer
        # rows is left unread, which at worst reads a file as stale (`unknown`).
        for immutable in (False, True):
            try:
                db = self._connect(immutable)
                try:
                    row = db.execute("SELECT module, sha256 FROM files WHERE file = ? AND tier = 'saved'", (rel,)).fetchone()
                    if row is None:
                        return None
                    names = [r[0] for r in db.execute(
                        "SELECT symbol FROM symbols WHERE file = ? AND tier = 'saved' AND symbol_kind IN ('function', 'method')",
                        (rel,))]
                finally:
                    db.close()
            except sqlite3.Error:
                if immutable:
                    return None
                continue
            return row[0], row[1], sorted(set(names))
        return None

    def _index_signature(self) -> str:
        parts = []
        for suffix in ("", "-wal"):
            try:
                st = os.stat(str(self.index) + suffix)
                parts.append(f"{st.st_size}:{st.st_mtime_ns}")
            except OSError:
                parts.append("-")
        return "|".join(parts)

    def protected_files(self) -> Tuple[Optional[FrozenSet[str]], str]:
        """(the project relative paths of the files that define protected code, why they are not known). A file is in
        the set by the test `_file` makes before any lookup: its module, or a function or method the index says it
        defines, is covered by a protected name. The set is read once per version of the index (`_index_signature`)
        and of the zone document. It is (None, the reason) when the index or its program cannot be trusted (`why`) or
        the index cannot be read, so a caller holds nothing it cannot ground. A path the index names outside the
        project is left out, since nothing below the project can hold it."""
        tables, why = self._index_tables()
        return (tables[0], "") if tables is not None else (None, why)

    def lagging_files(self) -> Tuple[Optional[FrozenSet[str]], str]:
        """(the project relative paths of the Python files the index may not describe as they are now and that could
        define a protected name, why they are not known). The index names the files that define protected code as they
        were when it was built, so a file that came to define a protected name since would slip through
        `protected_files`. A file lags when the index does not hold it, or when its status changed (its ctime, which a
        program cannot set back) at or after the index was last written. A lagging file could define a protected name
        when a part of its path is a part of a protected name, or when its text holds the last part of one as a word
        (`could_define`), a cheap test that holds too much rather than too little. Directories whose names begin with a
        dot and the dependency trees (`LAG_SKIPPED`) are not walked. Read on every call, since the disk changes between
        calls."""
        tables, why = self._index_tables()
        if tables is None:
            return None, why
        indexed, index_time = tables[1], self._index_time()
        parts = frozenset(part for name in self.protected for part in name.split(".") if part)
        last_names = frozenset(name.rsplit(".", 1)[-1] for name in self.protected)
        found = set()
        for here, directories, files in os.walk(self.project):
            directories[:] = [name for name in directories if not name.startswith(".") and name not in LAG_SKIPPED]
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(here, name)
                rel = os.path.relpath(path, self.project)
                try:
                    status = os.lstat(path)
                except OSError:
                    continue
                if rel in indexed and status.st_ctime_ns < index_time:
                    continue
                if could_define(path, rel, parts, last_names):
                    found.add(rel)
        return frozenset(found), ""

    def _index_time(self) -> int:
        """When the index was last written: the latest modification time of the index and its -wal."""
        times = []
        for suffix in ("", "-wal"):
            try:
                times.append(os.stat(str(self.index) + suffix).st_mtime_ns)
            except OSError:
                continue
        return max(times) if times else 0

    def _index_tables(self) -> Tuple[Optional[Tuple[FrozenSet[str], FrozenSet[str]]], str]:
        """((the files that define protected code, every file the index holds), why they are not known), read once per
        version of the index and zone document."""
        if self.why:
            return None, self.why
        signature = self._index_signature()
        if signature.startswith("-"):
            return None, f"no Context Cloud index at {self.index}"
        key = (str(self.index), self.zones_sha, signature)
        if key in _PROTECTED_FILES:
            return _PROTECTED_FILES[key], ""
        try:
            tables = self._read_index_tables()
        except sqlite3.Error as exc:
            return None, f"the index at {self.index} cannot be read ({type(exc).__name__})"
        if len(_PROTECTED_FILES) >= _PROTECTED_FILES_KEPT:
            _PROTECTED_FILES.clear()
        _PROTECTED_FILES[key] = tables
        return tables, ""

    def _read_index_tables(self) -> Tuple[FrozenSet[str], FrozenSet[str]]:
        """The files `protected_files` names and every file the index holds, read from the index, each below the
        project. Raises sqlite3.Error when it cannot be read."""
        last_error: Optional[Exception] = None
        for immutable in (False, True):     # as `_index_rows`: a write protected index is read as immutable
            try:
                db = self._connect(immutable)
                try:
                    modules = list(db.execute("SELECT file, module FROM files WHERE tier = 'saved'"))
                    defined = list(db.execute("SELECT file, symbol FROM symbols WHERE tier = 'saved' AND symbol_kind IN"
                                              " ('function', 'method')"))
                finally:
                    db.close()
                break
            except sqlite3.Error as exc:
                last_error = exc
        else:
            raise last_error if last_error else sqlite3.Error("the index cannot be read")
        covered = {file for file, module in modules if isinstance(module, str) and _covered(module, self.protected)}
        covered |= {file for file, name in defined if isinstance(name, str) and _covered(name, self.protected)}
        return frozenset(_inside(covered)), frozenset(_inside(file for file, _module in modules))

    # --- the cache (a fact per file version, index version and zone file)
    def _cache_path(self) -> Path:
        return self.home / CACHE_FILE

    def _cache_table(self) -> Dict[str, Any]:
        """The whole cache file, read once for the questions of one change ({} when it cannot be read)."""
        try:
            table = json.loads(self._cache_path().read_text(encoding="utf-8"))
        except Exception:   # noqa: BLE001
            return {}
        return table if isinstance(table, dict) else {}

    def _cache_get(self, key: str, table: Optional[Mapping[str, Any]] = None) -> Optional[Dict[str, Any]]:
        try:
            value = (self._cache_table() if table is None else table).get(key)
        except Exception:   # noqa: BLE001
            return None
        if not isinstance(value, dict) or set(value) != {"certainty", "agreement", "disagreement", "disagreements",
                                                         "unknown_calls", "info"}:
            return None
        info = _stored_info(value["info"])
        unknown_calls = value["unknown_calls"]
        if info is None or isinstance(unknown_calls, bool) or not isinstance(unknown_calls, int) or unknown_calls < 0:
            return None
        if value["certainty"] not in ("none", "likely", "certain", "unknown"):
            return None
        if value["certainty"] == "none" and info.get("rules", 0) < MIN_WIDENING_RULES:
            return None                 # a `no` cached from older widening rules is asked again
        agree, disagree = value["agreement"], value["disagreement"]
        if isinstance(agree, bool) or not isinstance(agree, int) or agree not in CC_ENGINE_AGREEMENT:
            return None
        if isinstance(disagree, bool) or not isinstance(disagree, int) or disagree not in CC_ENGINE_DISAGREEMENT:
            return None
        raw_items = value["disagreements"]
        if not isinstance(raw_items, list):
            return None
        cleaned: List[Dict[str, Any]] = []
        for raw in raw_items:
            item = _clean_disagreement(raw)
            if item is None:
                return None
            cleaned.append(item)
        return {"certainty": value["certainty"], "agreement": agree, "disagreement": disagree, "disagreements": cleaned,
                "unknown_calls": unknown_calls, "info": info}

    def _cache_put(self, key: str, value: Any) -> None:
        try:
            try:
                table = json.loads(self._cache_path().read_text(encoding="utf-8"))
                table = table if isinstance(table, dict) else {}
            except Exception:   # noqa: BLE001
                table = {}
            table[key] = value
            if len(table) > 5000:
                table = {key: value}
            fd, tmp = tempfile.mkstemp(dir=self.home, prefix=CACHE_FILE + ".")
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(table, handle)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._cache_path())
        except OSError:
            pass            # a cache that cannot be written only costs the next call its lookup

    # --- one function, one direction
    def _function(self, name: str, timeout: float, direction: str = FORWARD) -> _Answer:
        """Context Cloud's answer for `name`: whether it reaches the protected set (forward), or whether the protected
        set reaches it (reverse). A forward `no` with an unknown call in its reach reads `unknown`. An answer that is
        not one Context Cloud gave (a timeout, an error, output it cannot read) is `_UNKNOWN`, which is not settled."""
        contract = self._contract_text
        command = [*program_argv(self.real_exe), "reaches", name, "--json", "--no-color", "--index", str(self.index),
                   "--protected", ",".join(self.protected)] + \
            (["--reverse"] if direction == REVERSE else ["--reverse", "--added"] if direction == ADDED else []) + \
            (["--contract", "-"] if contract else [])
        try:
            done = self._run(command, capture_output=True, text=True, timeout=max(timeout, 0.001), cwd=str(self.home),
                             env=clean_env(self.home), **({"input": contract} if contract else {}))
            if done.returncode != 0:
                return _UNKNOWN
            data = json.loads(done.stdout)
        except Exception:   # noqa: BLE001 - a timeout, a missing program and bad output all say nothing
            return _UNKNOWN
        if not isinstance(data, dict):
            return _UNKNOWN
        certainty_raw = data.get("certainty")
        if not isinstance(certainty_raw, str) or certainty_raw not in ("no", "certain", "likely", "unknown"):
            return _UNKNOWN
        if direction in (REVERSE, ADDED) and data.get("direction") != "reverse":
            return _UNKNOWN             # a Context Cloud that does not know --reverse answered the forward question
        if direction == ADDED and data.get("added") is not True:
            return _UNKNOWN
        certainty = "none" if certainty_raw == "no" else certainty_raw
        unknown_calls = data.get("unknown_calls_in_reach")
        if unknown_calls is None:
            unknown_calls = 0
        if isinstance(unknown_calls, bool) or not isinstance(unknown_calls, int) or unknown_calls < 0:
            return _UNKNOWN
        disagreements: List[Dict[str, Any]] = []
        agree_from_list = 0
        if "engines" in data:
            raw_engines = data["engines"]
            if not isinstance(raw_engines, list):
                return _UNKNOWN
            for entry in raw_engines:
                if not isinstance(entry, dict):
                    return _UNKNOWN
                verdict = entry.get("verdict")
                if verdict not in ("agree", "disagree", "no_answer") or not isinstance(entry.get("engine"), str) \
                        or not entry["engine"]:
                    return _UNKNOWN
                if verdict == "agree":
                    agree_from_list += 1
                elif verdict == "disagree":
                    cleaned = _clean_disagreement(entry)
                    if cleaned is None:
                        return _UNKNOWN
                    disagreements.append(cleaned)
        if "engines_agree" in data:
            agree = data["engines_agree"]
            if isinstance(agree, bool) or not isinstance(agree, int) or agree not in CC_ENGINE_AGREEMENT:
                return _UNKNOWN
        else:
            agree = min(agree_from_list, MAX_ENGINES) if "engines" in data else 0
        if "engines_disagree" in data:
            disagree = data["engines_disagree"]
            if isinstance(disagree, bool) or not isinstance(disagree, int) or disagree not in CC_ENGINE_DISAGREEMENT:
                return _UNKNOWN
            disagree = min(max(disagree, len(disagreements)), MAX_ENGINES)
        else:
            disagree = min(len(disagreements), MAX_ENGINES) if "engines" in data else 0
        info = _answer_info(data, direction, certainty)
        if info is None:
            return _UNKNOWN
        used = _contracts_used(data, contract)
        if used is None:
            return _UNKNOWN             # a contract was handed and the answer does not say how it was used
        if used:
            info = {**info, "contracts_used": used}
        if certainty == "none" and direction == FORWARD and unknown_calls > 0:
            certainty = "unknown"       # an unresolved call in a `no` answer's reach may run protected code
            info = {**info, "reason": "unknown_calls_in_reach"}
        return _Answer(certainty, agree, disagree, tuple(disagreements), True, unknown_calls, info)

    def _symbols(self) -> Dict[str, str]:
        """Every function, method and class of the index, {name: kind}."""
        return self._facts().symbols

    def _facts(self) -> SimpleNamespace:
        """What the index says that the edit reader's names are matched against, read once per version of the index:
        `symbols` (functions, methods and classes by name, with their kind), `by_last` (the same by last name),
        `modules`, `decorated` (functions with a decorator other than staticmethod and classmethod), `bases` (each
        class's base classes in the index), `holders` (the names a value can be held under as an attribute: an
        attribute stored anywhere, a variable of a module or class), `property_calls` (whether the index calls
        `property` or `cached_property` as a function, which makes a class variable a possible descriptor) and
        `implicit` (the functions code runs without a call that names them, `_implicit_set`). Raises
        sqlite3.Error when the tables cannot be read."""
        signature = self._index_signature()
        if self._symbol_cache is not None and self._symbol_cache[0] == signature:
            return self._symbol_cache[1]
        last_error: Optional[Exception] = None
        for immutable in (False, True):
            try:
                db = self._connect(immutable)
                try:
                    symbol_rows = list(db.execute("SELECT symbol, symbol_kind, file FROM symbols WHERE tier = 'saved'"))
                    kinds = {r[0]: r[1] for r in symbol_rows}
                    file_rows = list(db.execute("SELECT file, module FROM files WHERE tier = 'saved'"))
                    shas = {r[0]: r[1] for r in db.execute("SELECT file, sha256 FROM files WHERE tier = 'saved'")}
                    modules = {r[1] for r in file_rows}
                    edges = list(db.execute("SELECT kind, subject, name, target FROM edges WHERE tier = 'saved' AND kind IN"
                                            " ('decorated_by', 'inherits', 'writes_attribute', 'calls')"))
                    try:
                        vf_read = {r[0] for r in db.execute("SELECT file FROM vf_files WHERE tier = 'saved' AND parsed = 1")}
                        vf_run = {r[0] for r in db.execute("SELECT symbol FROM vf_functions WHERE tier = 'saved' AND"
                                                           " (generator = 1 OR is_async = 1)")}
                    except sqlite3.Error:       # an index without value flow's tables: each file is read from the disk
                        vf_read, vf_run = set(), set()
                finally:
                    db.close()
                break
            except sqlite3.Error as exc:
                last_error = exc
        else:
            raise last_error if last_error else sqlite3.Error("the index cannot be read")
        symbols = {n: k for n, k in kinds.items() if k in ("function", "method", "class")}
        by_last: Dict[str, List[str]] = {}
        for name in symbols:
            for last in _last_names(name):
                by_last.setdefault(last, []).append(name)
        decorated, bases, holders, property_calls = set(), {}, set(), False
        for kind, subject, name, target in edges:
            if kind == "decorated_by" and subject:
                last = (target or name or "").rsplit(".", 1)[-1]
                if last not in editreach.PLAIN_DECORATORS:
                    decorated.add(subject)
            elif kind == "inherits" and subject:
                bases.setdefault(subject, []).append(target or "")     # no target: a base the index cannot name
            elif kind == "writes_attribute" and name:
                holders.add(name.rsplit(".", 1)[-1])
            elif kind == "calls" and ((name or "").rsplit(".", 1)[-1] in ("property", "cached_property")
                                      or (target or "").rsplit(".", 1)[-1] in ("property", "cached_property")):
                property_calls = True
        variables = {n for n, k in kinds.items() if k == "variable"}
        class_vars = set()
        for name, kind in kinds.items():
            if kind == "variable" and "." in name and kinds.get(name.rsplit(".", 1)[0]) not in ("function", "method"):
                holders.add(name.rsplit(".", 1)[-1])
                if kinds.get(name.rsplit(".", 1)[0]) == "class":
                    class_vars.add(name.rsplit(".", 1)[-1])
        all_kinds: Dict[str, set] = {}
        symbol_file: Dict[str, str] = {}
        for name, kind, file in symbol_rows:
            all_kinds.setdefault(name, set()).add(kind)
            symbol_file.setdefault(name, file)
        module_of = {r[0]: r[1] for r in file_rows}
        sources = _Sources(self.project, shas)
        implicit, descriptors = _implicit_set(symbols, kinds, symbol_file, module_of, decorated, bases, edges,
                                              vf_read, vf_run, sources)
        roots = set()
        for file, module in file_rows:
            parts = file[:-3].split("/") if file.endswith(".py") else file.split("/")
            if parts and parts[-1] == "__init__":
                parts = parts[:-1]
            depth = len(module.split(".")) if module else 0
            if depth and parts[len(parts) - depth:] == module.split("."):
                roots.add("/".join(parts[:len(parts) - depth]))
        facts = SimpleNamespace(symbols=symbols, by_last=by_last, modules=modules, decorated=decorated, bases=bases,
                                holders=holders, property_calls=property_calls, class_vars=class_vars,
                                implicit=implicit, variables=variables, files={r[0] for r in file_rows},
                                roots=sorted(roots) or [""], all_kinds=all_kinds, module_files={m: f for f, m in
                                                                                                 file_rows},
                                shas=shas, sources=sources, descriptors=descriptors, module_of=module_of,
                                symbol_file=symbol_file)
        self._symbol_cache = (signature, facts)
        return facts

    def _cache_key(self, name: str, direction: str) -> str:
        return _sha256("|".join((self._index_signature(), self.zones_sha, direction, name)
                                + ((_sha256(self._contract_text.encode()),) if self._contract_text else ())).encode())

    def _ask(self, queries: Iterable[Tuple[str, str]], started: float, budget: float) -> Dict[Tuple[str, str], _Answer]:
        """Context Cloud's answer to each (name, direction), from the cache where the sandbox holds, the rest asked side
        by side within the budget. A settled answer is cached; one that did not come back is `_UNKNOWN`."""
        wanted = sorted(set(queries))
        answers: Dict[Tuple[str, str], _Answer] = {}
        confined = self._confined()          # elsewhere the agent can write the cache
        ask: List[Tuple[str, str]] = []
        table = self._cache_table() if confined else {}
        signature = self._index_signature()
        for query in wanted:
            key = _sha256("|".join((signature, self.zones_sha, query[1], query[0])
                                   + ((_sha256(self._contract_text.encode()),) if self._contract_text else ())).encode())
            cached = self._cache_get(key, table) if confined else None
            if cached is not None:
                answers[query] = _Answer(cached["certainty"], cached["agreement"], cached["disagreement"],
                                         tuple(cached["disagreements"]), True, cached["unknown_calls"], cached["info"])
                self._used |= set(cached["info"].get("contracts_used", ()))
            else:
                ask.append(query)
        self.stats["functions"] = self.stats.get("functions", 0) + len(ask)
        self.stats["cached"] = not ask
        if not ask:
            return answers
        deadline = started + (budget if os.path.isfile(self.real_exe) else 30.0)   # a missing program fails at once, never late
        pool = ThreadPoolExecutor(max_workers=min(WORKERS, len(ask)))
        try:
            futures = {pool.submit(self._function, name, max(deadline - time.monotonic(), 0.001), direction):
                       (name, direction) for name, direction in ask}
            done, pending = wait(list(futures), timeout=max(deadline - time.monotonic(), 0.0))
            for future in done:
                answers[futures[future]] = future.result()
            if pending:
                self.stats["timed_out"] = True
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        for query in ask:
            answer = answers.setdefault(query, _TIMED_OUT)
            self._used |= set(answer.info.get("contracts_used", ()))
            if answer.settled and confined:
                info = dict(answer.info)
                info["files"] = [list(pair) for pair in info.get("files", ())]
                if "unknown_call_names" in info:
                    info["unknown_call_names"] = list(info["unknown_call_names"])
                if "contracts_used" in info:
                    info["contracts_used"] = list(info["contracts_used"])
                self._cache_put(self._cache_key(*query), {
                    "certainty": answer.certainty, "agreement": answer.agree, "disagreement": answer.disagree,
                    "disagreements": [dict(item) for item in answer.disagreements],
                    "unknown_calls": answer.unknown_calls, "info": info})
        return answers

    def bind_edits(self, edits: Mapping[str, Optional[str]]) -> "ContextCloudZones":
        """The text each path of the next call will have, by the path as the call names it (None: the call writes the
        path and its text is not known). It replaces the last binding and starts a new `unknown_log`. A path with no
        text bound reads `unknown` unless its file defines protected code. The caller releases the binding when the
        call is decided (`release_edits`), so a later call that binds nothing reads `unknown`, not the old text."""
        self._edits = {str(raw): text for raw, text in dict(edits).items()}
        self.unknown_log = []
        self.contract_log = []
        self.contract_facts = {}
        self.questions = 0
        return self

    def release_edits(self) -> None:
        """Forget the bound text: the call it was bound for is decided."""
        self._edits = {}

    # --- contract statements (contracts.py)

    def _contracts_cached(self, key: str) -> Optional[Dict[str, Any]]:
        try:
            value = self._cache_table().get(key)
        except Exception:   # noqa: BLE001
            return None
        if not isinstance(value, dict) or set(value) != {"contracts"}:
            return None
        found = value["contracts"]
        wanted = [s["statement"] for s in self.contract["statements"]] if self.contract else []
        if not isinstance(found, dict) or set(found) != {"binding", "statements"} or not isinstance(
                found["binding"], str) or not _HEX64.fullmatch(found["binding"]) or not isinstance(
                    found["statements"], list) or len(found["statements"]) != len(wanted):
            return None
        for name, item in zip(wanted, found["statements"]):
            if not isinstance(item, dict) or set(item) != {"statement", "state", "what"} or item["statement"] != name \
                    or item["state"] not in ("holds", "broken", "unchecked") \
                    or (item["what"] is not None and not isinstance(item["what"], str)):
                return None
        return found

    def _ask_contracts(self, timeout: float) -> Optional[Dict[str, Any]]:
        """Context Cloud's check of every statement of the zone document's contract on the index
        (`contextcloud contracts --json`), or None when it did not answer or said something the information point cannot read."""
        command = [*program_argv(self.real_exe), "contracts", "--json", "--no-color", "--index", str(self.index),
                   "--contract", "-"]
        try:
            done = self._run(command, capture_output=True, text=True, timeout=max(timeout, 0.001), cwd=str(self.home),
                             env=clean_env(self.home), input=contract_rules.text(self.contract["statements"],
                                                                                 self.contract["format"]))
            if done.returncode != 0:
                return None
            return _clean_states(json.loads(done.stdout), self.contract)
        except Exception:   # noqa: BLE001 - a timeout, a missing program and bad output all say nothing
            return None

    def statement_states(self, facts: SimpleNamespace, started: float, budget: float) -> Optional[List[Dict[str, Any]]]:
        """Each statement of the zone document's contract with its state on this call: `holds` when Context Cloud
        says it holds on the index and the disk gives the digest it was checked on (`index_digest` of
        `contracts.disk_shas`), `unbound` when it holds and the digest differs, `broken` or `unchecked` as Context Cloud says, each with
        Context Cloud's witness or reason (`what`). Context Cloud's check is asked once per index version (cached
        where the sandbox holds); the binding is read on every call, never cached. [] with no contract; None when
        Context Cloud's check could not be had."""
        if not self.contract:
            return []
        signature = self._index_signature()
        if self._contract_states is None or self._contract_states[0] != signature:
            key = _sha256("|".join((signature, self.zones_sha, "contracts")).encode())
            confined = self._confined()
            found = self._contracts_cached(key) if confined else None
            if found is None:
                found = self._ask_contracts(started + budget - time.monotonic())
                if found is not None and confined:
                    self._cache_put(key, {"contracts": found})
            self._contract_states = (signature, found)
        found = self._contract_states[1]
        if found is None:
            return None
        whole = index_digest(facts.shas.items())          # the digest a `no` rests on, and the contract is bound to
        bound = found["binding"] == whole and index_digest(contract_rules.disk_shas(self.project, facts.shas)) == whole
        out = []
        for item in found["statements"]:
            state = item["state"]
            if state == "holds" and not bound:
                state = "unbound"
            out.append({"statement": item["statement"], "state": state, "what": item["what"]})
        return out

    def _roots(self, statement: Mapping[str, Any], facts: SimpleNamespace) -> "contract_rules.TestRoots":
        symbol_file = getattr(facts, "symbol_file", None)
        if symbol_file is None:
            symbol_file = {}
        return contract_rules.TestRoots(statement["globs"], facts.module_of, symbol_file)

    def _contract_edit(self, rel: str, old: Optional[bytes], edited: Any, usable: Mapping[str, Mapping[str, Any]],
                       facts: SimpleNamespace) -> Tuple[str, Dict[str, str]]:
        """(`zone_contract`, {statement: witness}) of the change to `rel` for the statements that hold and are bound
        (`usable`). An edit inside a held test_roots breaks neither statement (no_rebinding reads outside the roots).
        Any other edit breaks a statement when its new text adds a witness of it (contracts.py), and reads `unknown`
        when it is not a Python file, no text was handed, or a text does not parse."""
        if not usable:
            return "none", {}
        roots = self._roots(usable["test_roots"], facts) if "test_roots" in usable else None
        if roots is not None and rel.endswith(".py") and contract_rules.matches(rel, roots.globs):
            return "none", {}
        if not rel.endswith(".py") or not isinstance(edited, str):
            return "unknown", {}
        try:
            old_tree = ast.parse((old or b"").decode("utf-8"))
            new_tree = ast.parse(edited)
        except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError):
            return "unknown", {}
        module = facts.module_of.get(rel)
        if module is None:
            stem = rel[:-len(".py")]
            stem = stem[:-len("/__init__")] if stem.endswith("/__init__") else stem
            root = next((r for r in sorted(facts.roots, key=len, reverse=True) if not r or stem.startswith(r + "/")), "")
            module = (stem[len(root) + 1:] if root else stem).replace("/", ".")
        broken: Dict[str, str] = {}
        if roots is not None:
            found = contract_rules.added(contract_rules.test_roots_witnesses(old_tree, rel, module, roots),
                                         contract_rules.test_roots_witnesses(new_tree, rel, module, roots))
            if found:
                broken["test_roots"] = found[0]
        if "no_rebinding" in usable:
            found = contract_rules.added(contract_rules.no_rebinding_witnesses(old_tree),
                                         contract_rules.no_rebinding_witnesses(new_tree))
            if found:
                broken["no_rebinding"] = found[0]
        return ("breaks" if broken else "none"), broken

    def _contract_log(self, states: Optional[List[Dict[str, Any]]], usable: Mapping[str, Any],
                      broken: Mapping[str, str], why_not: Mapping[str, str]) -> None:
        """Merge one path's statements into `contract_log`: each statement's state, whether an answer used it,
        whether the change breaks it, and the witness or reason (`what`)."""
        statements = self.contract["statements"] if self.contract else []
        for i, statement in enumerate(statements):
            name = statement["statement"]
            state = "unknown" if states is None else states[i]["state"]
            what = None if states is None else states[i]["what"]
            if name in broken:
                what = broken[name]
            elif name in why_not:
                what = why_not[name]
            entry = {"statement": name, "state": state, "used": name in self._used and name in usable,
                     "breaks": name in broken, "what": what}
            same = next((e for e in self.contract_log if e["statement"] == name), None)
            if same is None:
                self.contract_log.append(entry)
            else:
                same["used"] = same["used"] or entry["used"]
                same["breaks"] = same["breaks"] or entry["breaks"]
                if entry["breaks"] and not same["what"]:
                    same["what"] = entry["what"]
                if same["state"] != entry["state"]:
                    same["state"] = "unknown" if "unknown" in (same["state"], entry["state"]) else same["state"]

    def contract_of(self, raw: str) -> str:
        """`zone_contract` of the path `raw` as the last call read it (`unknown` for a path it did not read)."""
        return self.contract_facts.get(str(raw), "unknown")

    # --- why a path reads unknown
    def _because(self, reason: str, name: Optional[str] = None, direction: Optional[str] = None) -> None:
        """Record one reason (`UNKNOWN_REASONS`) the path reads `unknown`, and the question that caused it."""
        if reason not in UNKNOWN_REASONS:
            raise ValueError(f"not a reason on the closed list: {reason}")
        entry = {"reason": reason, "name": name, "direction": direction}
        found = self.stats.setdefault("unknown_because", [])
        if entry not in found:
            found.append(entry)
        log = getattr(self, "unknown_log", None)
        if isinstance(log, list) and entry not in log:
            log.append(entry)

    def note_unknown(self, reason: str) -> None:
        """Record why the call reads `unknown` when the classifier reads it so without asking the information point (`no_path`,
        `git_writes_unnamed_paths`), or the information point failed (`cc_failed`)."""
        self._because(reason)

    # --- one path
    def reach(self, raw: str, config: Any, budget_s: Optional[float] = None) -> str:
        return self.reach_names(raw, config, budget_s)[0]

    @property
    def required_certainty(self) -> Any:
        return self._required_certainty

    @property
    def engine_agreement(self) -> Any:
        return self._engine_agreement

    def _reading(self, certainty: str) -> str:
        """`zone_reach` for Context Cloud's answer `certainty` (none, likely, certain or unknown) under the information point's
        requirements: an engine disagreement that no widened `no` absorbed forces `unknown` whatever the answer, `none`
        with the engine agreement asked stays `none`, an answer of the required rank or above that has the engine agreement asked reads
        `protected`, and every other answer reads `unknown`. A requirement of N engines is met by Context Cloud's own
        answer and N - 1 others (`1 + _engines() >= N`), so 1 asks nothing more, and for `none` the others must agree
        across every answer the change asked for. An information point with a bad requirement reads `unknown` for every answer."""
        if self.requirement_why:
            return "unknown"
        if self._last_forcing > 0:
            return "unknown"
        if certainty == "none" and getattr(self, "_named_way", False):
            return "none"               # one of the two ways an edit reads `none` (`_file`), which no engine answers
        if certainty == "none":
            if 1 + self._engines() < self._engine_agreement:
                return "unknown"
            # Context Cloud's general `none` is evidence, never an allow (the owner's decision of 2026-12-06)
            return "unknown" if getattr(self, "_general_none", False) else "none"
        if certainty not in ("likely", "certain") or RANK[certainty] < RANK[self._required_certainty]:
            return "unknown"
        return "protected" if 1 + self._engines() >= self._engine_agreement else "unknown"

    def _read(self, certainty: str) -> str:
        """`_reading`, recording why when a requirement turns the answer into `unknown`."""
        fact = self._reading(certainty)
        if fact == "unknown" and certainty != "unknown" and not self.requirement_why and self._last_forcing == 0 \
                and not getattr(self, "_named_way", False) \
                and not (certainty == "none" and getattr(self, "_general_none", False)
                         and 1 + self._engines() >= self._engine_agreement):
            if certainty in ("likely", "certain") and RANK[certainty] < RANK[self._required_certainty]:
                self._because("required_certainty")
            else:
                self._because("engine_agreement")
        return fact

    def _engines(self) -> int:
        """How many engines other than Context Cloud agree with the last answer."""
        return self._last_agreement

    def certainty_names(self, raw: str, config: Any, budget_s: Optional[float] = None) -> Tuple[str, bool, frozenset]:
        """Context Cloud's answer for the change to the path (`CC_CERTAINTY`), whether it is complete, and the protected
        names the path reaches. An answer is incomplete when some lookup timed out or errored and the answer is
        `likely`: the lookup that did not answer could have been `certain`, so `likely` is only a lower bound.
        When an engine disagrees, `cc_certainty` reads `unknown` for the decision while `cc_engine_agreement`,
        `cc_engine_disagreement` and `stats["engine_disagreements"]` keep what was seen. The one exception is a change
        whose every answer is `no` and whose disagreements are each in the reach of a `no` that Context Cloud
        absorbed, by walking the other engine's target as one more possible edge until nothing was added. Its
        disagreement is kept in `stats["engine_disagreements"]` and `stats["absorbed_disagreements"]` and the `none`
        stands. Beside a `likely` or `certain` answer every disagreement counts, absorbed or not.
        `unknown` and no names whenever the information point distrusts its index or program, has a bad requirement, has no
        `host_path`, or the path is not a Python file of the index; the restrictive value on every error. Every
        `unknown` says why in `stats["unknown_because"]` (`UNKNOWN_REASONS`).
        It also reads `zone_contract` for the path (`contract_of`) and merges its statements into `contract_log`. No
        contract statement makes an edit read `none` (`_held_test_roots` is parked)."""
        self._contract_text, self._used, self._pending_log = "", set(), None
        self._test_root_edit, self._test_root_globs = False, ()
        self._contract_fact = "unknown" if self.contract else "none"
        try:
            return self._certainty_names(raw, config, budget_s)
        finally:
            self.contract_facts[str(raw)] = self._contract_fact
            if self.contract:
                self._contract_log(*(self._pending_log or (None, {}, {}, {})))
            self._contract_text = ""

    def _contracts_for(self, rel: str, content: Optional[bytes], edited: Any, started: float, budget: float) -> bool:
        """Read the contract for the change to `rel`: the statements that hold and are bound and that the change does
        not break are the contract each question is asked with (`_contract_text`), and `zone_contract` is read. True
        when the change is confined to the test roots of a held test_roots it does not break (evidence only:
        `_held_test_roots` is parked)."""
        if not self.contract:
            return False
        try:
            facts = self._facts()
        except sqlite3.Error:
            return False
        states = self.statement_states(facts, started, budget)
        usable: Dict[str, Mapping[str, Any]] = {}
        why_not: Dict[str, str] = {}
        if states is None:
            self._pending_log = (None, {}, {}, {})
            return False
        for statement, item in zip(self.contract["statements"], states):
            name = statement["statement"]
            if item["state"] != "holds" or name in usable:
                continue
            if name not in contract_rules.STATEMENTS:
                why_not[name] = "the point has no edit side for this statement"
            elif name == "test_roots" and any(self._roots(statement, facts).covers(p) for p in self.protected):
                why_not[name] = "a protected name is in the test roots"
            else:
                usable[name] = statement
        fact, broken = self._contract_edit(rel, content, edited, usable, facts)
        self._contract_fact = fact
        asked = [usable[n] for n in sorted(usable) if n not in broken]
        self._contract_text = contract_rules.text(asked, self.contract["format"]) if asked else ""
        self._pending_log = (states, usable, broken, why_not)
        self._test_root_globs = tuple(usable["test_roots"]["globs"]) if "test_roots" in usable else ()
        return "test_roots" in usable and "test_roots" not in broken and rel.endswith(".py") and \
            contract_rules.matches(rel, usable["test_roots"]["globs"])

    def _certainty_names(self, raw: str, config: Any, budget_s: Optional[float] = None) -> Tuple[str, bool, frozenset]:
        self.names = frozenset()
        self._last_agreement = 0
        self._last_disagreement = MAX_ENGINES
        self._last_disagreements = []
        self._last_forcing = MAX_ENGINES
        self._judged_forcing = None
        self._general_none = False
        self._named_way = False
        self.stats = {"functions": 0, "cached": False, "seconds": 0.0}
        self.schema_why = indexstatement.schema_problem(str(self.index)) if not self.why else ""
        if self.requirement_why or self.why or self.schema_why or self._host_path is None:
            self._contract_fact = "unknown"             # an information point that cannot answer reads its restrictive values
            for reason, text in {"untrusted_index": self.why, "bad_requirement": self.requirement_why, "unknown_index_schema": self.schema_why}.items():
                if text:
                    self.stats[reason] = text
                    self._because(reason)
            if self._host_path is None:
                self._because("no_host_path")
            return "unknown", True, frozenset()
        started = time.monotonic()
        budget = self.budget_s if budget_s is None else budget_s
        try:
            real = Path(os.path.realpath(self._host_path(raw, config)))
            rel = real.relative_to(self.project).as_posix()
        except (ValueError, OSError):
            self._because("not_indexed")
            return "unknown", True, frozenset()
        edited = self._edits.get(str(raw), _UNBOUND)
        try:
            content = real.read_bytes() if real.suffix == ".py" and real.is_file() else None
        except OSError:
            content = None
        # the statements each question is handed, `zone_contract`, and whether the edit is confined to held test roots
        # (read by `_held_test_roots` in `_file`, the one place an edit reads `none`)
        self._test_root_edit = self._contracts_for(rel, content, edited, started, budget)
        if content is None:
            self._because("not_indexed")
            return "unknown", True, frozenset()
        try:
            certainty, complete, agreement, disagreement, disagreements = self._file(rel, content, edited, started,
                                                                                     budget)
            forcing = disagreement if self._judged_forcing is None else self._judged_forcing
            self._last_agreement = agreement
            self._last_disagreement = disagreement
            self._last_disagreements = disagreements
            self._last_forcing = forcing
            if disagreements:
                self.stats["engine_disagreements"] = [
                    {"engine": item["engine"], "edges": [dict(edge) for edge in item["edges"]]}
                    for item in disagreements
                ]
            if forcing > 0:
                certainty = "unknown"
                for item in disagreements:
                    self._because("engine_disagreement", item["engine"])
                if not disagreements and not [e for e in self.stats.get("unknown_because", ())
                                              if e.get("reason") != "general_none_not_trusted"]:
                    self._because("engine_disagreement")          # counted, with no engine named
            return certainty, complete, self.names
        finally:
            self.stats["seconds"] = round(time.monotonic() - started, 4)

    def reach_names(self, raw: str, config: Any, budget_s: Optional[float] = None) -> Tuple[str, frozenset]:
        """`reach`, and the protected names of the zone document the path reaches (spec-policy-distribution.md, AF1),
        for `zone_name`. A file that defines protected code names the names that cover it. A file found protected only
        by a lookup of its functions names none, since Context Cloud answers for the protected set as a whole. A path
        whose answer does not meet the information point's requirements reads `unknown` and names none."""
        certainty, _complete, names = self.certainty_names(raw, config, budget_s)
        fact = self._read(certainty)
        if fact != "protected":
            self.names = frozenset()
            return fact, frozenset()
        return fact, names

    def facts(self, change: Change, budget_s: float) -> Evidence:
        """The port's one question: `reach_names` of the change's path, as Evidence. The names are the protected
        names the path reaches; `why` is why the information point reads `unknown` when it distrusts its index or program.
        `cc_certainty` is Context Cloud's answer whatever the requirements, except that an incomplete `likely` or a
        definite answer with a disagreeing engine no widened `no` absorbed reads `unknown`; `cc_engine_agreement` is
        what `_engines` says, and `cc_engine_disagreement` is the maximum count of disagreeing engines over the file's answers."""
        bound = self._edits
        if change.edit is not None:
            self._edits = {**bound, str(change.raw_path): change.edit.new}
        try:
            certainty, complete, names = self.certainty_names(change.raw_path, change.config, budget_s)
            fact = self._read(certainty)
            if not complete:
                certainty = "unknown"
            if certainty not in CC_CERTAINTY or fact not in ZONE_REACH:
                raise ValueError("an answer outside the closed lists")
            agreement = self._engines()
            if isinstance(agreement, bool) or not isinstance(agreement, int) or agreement not in CC_ENGINE_AGREEMENT:
                raise ValueError("an agreement outside the closed list")
            disagreement = self._last_disagreement
            if isinstance(disagreement, bool) or not isinstance(disagreement, int) \
                    or disagreement not in CC_ENGINE_DISAGREEMENT:
                raise ValueError("a disagreement outside the closed list")
        except Exception as exc:   # noqa: BLE001 - an information point that fails says nothing, which is its restrictive value
            return Evidence(dict(self.restrictive), frozenset(), f"the point failed ({type(exc).__name__})",
                            {"unknown_because": [{"reason": "cc_failed", "name": None, "direction": None}]})
        finally:
            self._edits = bound
        why = self.requirement_why or self.why or self.schema_why or ("no function that names the host path was supplied" if self._host_path is None else "")
        contract = self.contract_facts.get(str(change.raw_path), "unknown")
        if contract not in ZONE_CONTRACT:
            contract = "unknown"
        return Evidence({"zone_reach": fact, "zone_contract": contract, "cc_certainty": certainty,
                         "cc_engine_agreement": agreement, "cc_engine_disagreement": disagreement},
                        names if fact == "protected" else frozenset(), why, dict(self.stats))

    def _file(self, rel: str, content: bytes, edited: Any, started: float, budget: float
              ) -> Tuple[str, bool, int, int, List[Dict[str, Any]]]:
        """(Context Cloud's answer for the change to one file, whether it is complete, agreement, disagreement,
        disagreeing engines). `certain` for a file that defines protected code. Otherwise the file on disk must be the
        version the index holds and `edited` its text after the change, and the answer is `_judge`'s."""
        rows = self._index_rows(rel)
        if rows is None:
            self._because("not_indexed")
            return "unknown", True, 0, MAX_ENGINES, []                # a file the index does not hold
        module, indexed_sha, names = rows
        if indexed_sha != _sha256(content):
            self._because("stale_file")
            return "unknown", True, 0, MAX_ENGINES, []                # the index holds another version of this file
        if _covered(module, self.protected) or any(_covered(n, self.protected) for n in names):
            self.names = _covering(module, self.protected).union(*(_covering(n, self.protected) for n in names))
            return "certain", True, 0, 0, []                          # the file defines protected code, no lookup needed
        if not isinstance(edited, str):
            self._because("no_edit_text")
            return "unknown", True, 0, MAX_ENGINES, []
        # The two ways an edit reads `none`, and the only two (the owner's decision of 2026-12-06):
        # 1. The source is identical: the old and new bytes decode, as Python decodes source, to the same text, so
        #    nothing a program can read of itself differs (`identical_source`). Any other difference, a blank line or
        #    a comment included, goes to the general reading.
        identity = identical_source(content, edited.encode("utf-8"))
        if identity == "identical":
            self._named_way = True      # no engine is asked and no requirement of engines applies
            return "none", True, 0, 0, []
        if identity != "different":
            self._because("source_identity_unreadable", identity)
            return "unknown", True, 0, MAX_ENGINES, []
        try:
            reading = editreach.read_edit(content.decode("utf-8"), edited, module, rel.endswith("__init__.py"))
        except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError):
            self._because("unparsable")
            return "unknown", True, 0, MAX_ENGINES, []
        # 2. The edit is confined to the test roots of a held test_roots statement (`_held_test_roots`).
        if self._held_test_roots(rel, reading):
            self._named_way = True
            return "none", True, 0, 0, []
        try:
            facts = self._facts()
        except sqlite3.Error:
            self._because("index_unreadable")
            return "unknown", True, 0, MAX_ENGINES, []
        answer = self._judge(reading, facts, started, budget)
        if answer[0] == "none":
            # Context Cloud's general reading said `no` to every question. It stays the evidence (`cc_certainty` and
            # `stats["context_cloud_said"]`), but it does not allow an edit: seven review rounds each found edits it
            # reads `no` that do reach protected code, so `zone_reach` reads `unknown` (`_reading`).
            self._general_none = True
            self.stats["context_cloud_said"] = "none"
            self._because("general_none_not_trusted", rel)
        return answer

    def _held_test_roots(self, rel: str, reading: "editreach.EditReading") -> bool:
        """The second way an edit could read `none`: confined to the test roots of a held `test_roots` statement. It is
        parked (the owner's decision of 2026-12-06) and returns nothing (False), so no contract statement allows an
        edit. A review of it found 34 edits under held test roots that changed what protected code returns, in nine
        findings resting on assumptions the check cannot make: that the index is the program (links, ignored, oversize
        and compiled files, files added later), that a module has one name (a `src` layout, a script's directory,
        `PYTHONPATH`, a package's `__path__`), that the allowlist reads no file (argparse, warnings, traceback, shlex,
        platform, logging, the standard streams), and how the program is started, which no code shows. The statement
        stays checked, signed, bound and kept by its edit side, and `_contracts_for` still records whether an edit is
        confined to held roots (`_test_root_edit`), which is evidence only."""
        return False

    # --- what the edit puts in question
    def _named(self, name: str, facts: SimpleNamespace) -> set:
        """Every function, method or class of the index a name the edit spells can be: the name itself when the index
        has it, else every one of its last name (a name is matched by its last name, which over approximates)."""
        if name in facts.symbols:
            return {name}
        return set(facts.by_last.get(name.rsplit(".", 1)[-1], ()))

    def _methods(self, classes: Iterable[str], facts: SimpleNamespace) -> set:
        """The methods of each class and of every base class of it the index holds: a class's construction or an
        instance of it runs them, inherited ones included."""
        out, seen = set(), set()
        todo = list(classes)
        while todo:
            cls = todo.pop()
            if cls in seen:
                continue
            seen.add(cls)
            out |= {m for m in facts.symbols if m.startswith(cls + ".") and facts.symbols[m] != "class"
                    and m.count(".") == cls.count(".") + 1}
            for base in facts.bases.get(cls, ()):
                todo.extend(self._named(base, facts) if base not in facts.symbols else [base])
        return out

    def _judge(self, reading: "editreach.EditReading", facts: SimpleNamespace, started: float, budget: float
               ) -> Tuple[str, bool, int, int, List[Dict[str, Any]]]:
        """The answer for an edit read by `editreach.read_edit`: the strongest over every question it puts, `unknown`
        when any question cannot be put or answered (each recorded with its reason). A `none` here is Context Cloud's
        general reading, which `_file` keeps as evidence and never lets allow an edit.

        Each changed function is asked both ways. A function the edit adds is asked whether the protected reach could
        run a function of its name (`reaches --reverse --added`), and every function of its last name is asked as an
        override, at most `likely`. Every function, method or class a reference in the added code may name (by its
        last name; a class with its methods and its bases' methods) is asked both ways, at most `likely`, and so is
        every function of the last name of an attribute the edit stores or deletes. A reference to a decorated function
        reads `unknown`. An attribute access asks every attribute hook (`__getattr__`, a descriptor's `__get__` and the
        like) and every decorated function of the attribute's name forward, and reads `unknown` when the name is a
        class variable the index's text does not show holds a constant (it may hold a descriptor). A construct, a
        call of outside code, a call of project code (whose own body may compare, format or iterate), a call of an
        attribute and a store each ask every implicitly run function of the index forward (`_implicit_set`, the
        special methods, protocol names, generators, functions bound under a special name, decorated functions and
        the methods of a class with a base outside the index), at most `unknown`, with `__init__` and `__new__` when
        a class may be built (`raise`, a class definition, outside code) and `__del__` when a value may be dropped. A
        call of a name an import or def binds stands for the function the index holds only when its module binds it
        once, by a def or class, and no store may rebind it (`_not_single`); else it is a value call, and handed on
        a function value. A call of outside code, given an argument or not, reads `unknown` (`outside_call`) unless the
        code is pure (`editreach.pure`). A call of a method of a value whose name no function of the index has reads
        `unknown` unless it is a method of a builtin type. A call on `self` is project code when its class or a base
        the index holds defines the method, else a method inherited from outside code, else `unknown`. An added call of an
        attribute no function of the index names reads `unknown` on `self`, a module or class of the project, or a name
        a value is held under. A function handed on as a value reads `unknown` when the protected reach calls through
        values, and a stored attribute that an unresolved call in the protected reach names reads `unknown`. A change
        outside every function, a changed special method or decorated function, an added call through a value or by a
        computed name, a store into the program's own tables or a module's attribute, and a changed function the index
        does not hold read `unknown`. So do a node or name the reader has no rule for (`unsupported_construct`), an
        added call that may be outside code (a builtin, a name imported from outside the project, a method of a value)
        when a special method may run, a named class when a metaclass hook may run, an attribute a value may be held
        under that is called or handed on, a project module handed on (`module_value`), a function level import of
        project code (`module_import`), a full name of a project module the index does not hold (`not_indexed`), and a
        text that spells a dotted name of the index (`computed_call`). A `none` stands only when every file each answer
        rests on is, on the disk, the version the index holds, and every Python file of the project's packages is one
        the index holds (`_unlisted`)."""
        symbols = facts.symbols
        if reading.outside:
            self._because("outside_function")
        for name in sorted(reading.implicit):
            self._because("implicit_function", name)
        for what in reading.value_calls:
            self._because("value_call", what)
        for what in reading.dynamic:
            self._because("computed_call", what)
        for what in reading.computed_stores:
            self._because("computed_store", what)
        for what in reading.module_stores:
            self._because("module_store", what)
        existing = reading.changed - reading.added
        for name in sorted(existing):
            if name not in symbols:
                self._because("changed_not_in_index", name)
        fact = "none"
        if any(_covered(n, self.protected) for n in reading.changed):
            fact = "certain"
        asked: Dict[Tuple[str, str], str] = {}

        def ask(name: str, direction: str, cap: str) -> None:
            key = (name, direction)
            if key not in asked or _CAPS[cap] > _CAPS[asked[key]]:
                asked[key] = cap

        for name in sorted(existing):
            if name in symbols:
                ask(name, FORWARD, "certain")
                ask(name, REVERSE, "certain")
        for name in sorted(reading.added):
            ask(name, ADDED, "likely")
            for other in sorted(facts.by_last.get(name.rsplit(".", 1)[-1], ())):
                if symbols.get(other) != "class":
                    ask(other, REVERSE, "likely")
        for what in reading.unsupported:
            self._because("unsupported_construct", what)
        # what the added code names: references and stored attributes
        named: set = set()
        for (kind, name) in reading.references:
            found = self._named(name, facts)
            named |= found
            if "." in name and name not in symbols and name not in facts.modules and name not in facts.variables \
                    and self._project_name(name, facts):
                self._because("not_indexed", name)            # project code the index does not hold
        for name in reading.stores:
            named |= self._named(name, facts)
        classes = [n for n in named if symbols.get(n) == "class"]
        named |= self._methods(classes, facts)
        for name in sorted(n for n in named if n in facts.decorated):
            self._because("decorated_reference", name)
        if any(_covered(n, self.protected) for n in named):
            fact = max(fact, "likely", key=lambda c: _ORDER[c])      # by name: the reference may be another of its name
        for name in sorted(n for n in named if not _covered(n, self.protected) and symbols.get(n) != "class"):
            ask(name, FORWARD, "likely")
            ask(name, REVERSE, "likely")
        # a function level import of project code may run its module's top level code
        for name in sorted(set(reading.imports)):
            if self._project_name(name, facts):
                self._because("module_import", name)
        # a text that spells a dotted name of the index may be looked up by outside code
        for text in reading.texts:
            for word in _DOTTED.findall(text):
                if "." in word and (word in facts.modules or word in symbols or word in facts.variables):
                    self._because("computed_call", word)
                    break
        # a name an import or def binds stands for the one function, method or class the index holds under it only when
        # its module binds it once, by a def or class, and no store elsewhere may rebind it; else it is a value
        calls_of = {name for (kind, name) in reading.references if kind == "call_name" and "." in name}
        calls_of |= {f"{receiver}.{name}" for (receiver, name) in reading.attribute_calls if receiver in facts.modules}
        for name in sorted(calls_of):
            why = self._project_name(name, facts) and self._not_single(name, facts)
            if why:
                self._because(*(("stale_closure", why[len("stale:"):]) if why.startswith("stale:") else
                                ("value_call", name)))
        # added calls of an attribute: a name a value is held under, or one no function of the index names
        for (receiver, name), _count in sorted(reading.attribute_calls.items()):
            if name in facts.holders:
                self._because("unresolved_attribute_call", f"{receiver}.{name}")
            elif not facts.by_last.get(name) and (receiver == "own" or receiver in facts.modules
                                                  or receiver in symbols):
                self._because("unresolved_attribute_call", f"{receiver}.{name}")
            elif receiver == "value" and not facts.by_last.get(name) and name not in editreach.BUILTIN_METHODS:
                # a value may hold a function under a name no store shows (a named tuple or data class field, a keyword)
                self._because("unresolved_attribute_call", f"{receiver}.{name}")
        # a call on `self`: project code when its class or a base the index holds defines the method, else a method
        # inherited from outside code (a builtin type's runs only implicitly run functions, as any outside code's base
        # may run any method of a class below it, which the implicitly run set holds), else an attribute of the instance
        own_project = set()
        for (cls, name) in sorted(reading.own_calls):
            chain, outside_base, builtin_base = self._class_chain(cls, facts)
            if any(f"{c}.{name}" in symbols for c in chain):
                own_project.add(name)
            elif not outside_base and not (builtin_base and name in editreach.BUILTIN_METHODS):
                self._because("unresolved_attribute_call", f"own.{name}")
        # a call that may be outside code, handed a value whose implicitly run functions it may run
        def project(receiver: str, name: str) -> bool:
            if receiver == "name":
                return name in symbols
            if receiver == "own":
                return name in own_project
            if receiver in facts.modules:
                return f"{receiver}.{name}" in symbols
            return receiver in symbols and bool(facts.by_last.get(name))
        outside_calls = sum(1 for (receiver, name) in reading.handed_calls if not project(receiver, name))
        # outside code that is not known to run only implicitly run functions, given an argument or not, may run anything
        for (receiver, name) in sorted(reading.arg_calls):
            if receiver in ("own", "value") or project(receiver, name):
                continue
            full = name if receiver == "name" else f"{receiver}.{name}"
            if self._project_name(full, facts) or (receiver != "name" and self._project_name(receiver, facts)):
                continue
            if not editreach.pure(full):
                self._because("outside_call", full)
        # constructs that run code without a call
        hooks = {n for n in facts.implicit if n.rsplit(".", 1)[-1] in ATTRIBUTE_HOOKS}
        for name in sorted(reading.attribute_access):
            for target in sorted(hooks | {n for n in facts.by_last.get(name, ()) if n in facts.decorated}):
                ask(target, FORWARD, "unknown")
            if name in facts.descriptors:
                self._because("special_method", name)                  # a class variable that may hold a descriptor
        building = outside_calls or "class definition" in reading.constructs or "Raise" in reading.constructs
        if reading.constructs or outside_calls or named or reading.attribute_calls or reading.drops:
            # a construct, outside code, or a call of project code that itself compares, formats, iterates or hands a
            # value on may run any implicitly run function
            for target in sorted(facts.implicit):
                last = target.rsplit(".", 1)[-1]
                if last in ("__init__", "__new__", "__init_subclass__") and not building:
                    continue
                if last == "__del__" and not (reading.drops or reading.constructs or outside_calls or named):
                    continue
                ask(target, FORWARD, "unknown")
        if classes:                       # a class named may be built or tested under a metaclass of the index
            for target in sorted(n for n in facts.implicit if n.rsplit(".", 1)[-1] in METACLASS_HOOKS):
                ask(target, FORWARD, "unknown")
        self.stats["outside_calls"] = outside_calls
        self.stats["questions"] = len(asked)
        self.questions = getattr(self, "questions", 0) + len(asked)
        answers = self._ask(asked, started, budget)
        capped: List[Tuple[str, _Answer]] = []
        for query, cap in sorted(asked.items()):
            answer = answers[query]
            certainty = answer.certainty
            if certainty in ("likely", "certain") and _CAPS[certainty] > _CAPS[cap]:
                certainty = cap
                if cap == "unknown":
                    self._because("special_method", *query)
            elif certainty == "unknown":
                reason = answer.info.get("reason") if isinstance(answer.info, Mapping) else None
                self._because(reason if reason in ("timeout", "cc_failed", "unknown_calls_in_reach", "unnamed_call",
                                                   "engine_disagreement", "special_method", "outside_call", "dynamic_code",
                                                   "function_value", "module_import", "name_lookup",
                                                   "unsupported_construct") else "cc_unknown",
                              *query)
            capped.append((certainty, answer))
        # what the protected reach calls through: a function handed on, or an attribute stored, may be what it runs
        profile = [a for (n, d), a in answers.items() if d in (REVERSE, ADDED) and a.settled
                   and "value_calls_in_reach" in a.info]
        value_calls = max((a.info["value_calls_in_reach"] for a in profile), default=None)
        call_names = set().union(*(set(a.info.get("unknown_call_names", ())) for a in profile)) if profile else set()
        handed = []
        for name in sorted(reading.escapes):
            if name.startswith(".") and name[1:] in facts.holders:
                self._because("function_value", name[1:])       # a value held under this name may be a function
            elif name.startswith("value:"):
                self._because("function_value", name[len("value:"):])
            elif name in facts.modules:
                self._because("module_value", name)
            elif name in facts.variables or (self._project_name(name, facts) and self._not_single(name, facts)):
                why = self._not_single(name, facts) if name not in facts.variables else ""
                self._because(*(("stale_closure", why[len("stale:"):]) if why.startswith("stale:") else
                                ("function_value", name)))
            elif name.startswith("."):
                if facts.by_last.get(name[1:]):
                    handed.append(name[1:])
            elif symbols.get(name) in ("function", "method") or (name not in symbols and facts.by_last.get(
                    name.rsplit(".", 1)[-1])):
                handed.append(name)
        if reading.handed_functions:
            handed.append("a lambda or nested function")
        if handed and (value_calls is None or value_calls > 0):
            for name in handed:
                self._because("function_value", name)
        if reading.stores and not profile:
            for name in sorted(reading.stores):
                self._because("stored_name_called", name)
        for name in sorted(n for n in reading.stores if n in call_names):
            self._because("stored_name_called", name)
        reverse_calls = {k: max((a.info.get(k, 0) for a in profile), default=0)
                         for k in ("unknown_named", "unknown_unnamed")}
        if profile:
            self.stats["reverse_unknown_calls"] = reverse_calls
        because = bool(self.stats.get("unknown_because"))
        incomplete = any(not a.settled for _, a in capped)
        open_ = incomplete or because or any(c == "unknown" for c, _ in capped)   # a `likely` is a lower bound
        valid = [a for _, a in capped if a.settled]
        disagreements = _merge_disagreements(item for a in valid for item in a.disagreements)
        disagreement = max((a.disagree for a in valid), default=0)
        # a `no` Context Cloud widened at every disagreement in its reach holds on the union of the engines' edges
        absorbed = [a for a in valid if a.certainty == "none" and a.disagree > 0 and _absorbed(a)]
        held = {id(a) for a in absorbed}
        self._judged_forcing = max((a.disagree for a in valid if id(a) not in held), default=0)
        if absorbed:
            self.stats["absorbed_disagreements"] = len(absorbed)
        best = max([fact] + [c for c, _ in capped], key=lambda c: _ORDER[c])
        if best in ("certain", "likely"):
            # an absorbed disagreement narrows only a reading of `none`: beside a protected answer it counts in full
            self._judged_forcing = disagreement
            reaching = [a for c, a in capped if c in ("certain", "likely")]
            agreement = 0 if open_ or not reaching else min(a.agree for a in reaching)
            complete = best == "certain" or not open_
            return best, complete, agreement, disagreement, disagreements
        if incomplete or best == "unknown" or because:
            return "unknown", True, 0, MAX_ENGINES if incomplete else disagreement, disagreements
        nones = [a for a in valid if a.certainty == "none"]
        startup = self._startup_file()
        if startup:
            self._because("unsupported_construct", startup)
            return "unknown", True, 0, disagreement, disagreements
        stale = self._unlisted(facts) or self._whole_index(nones, facts) or self._stale(nones)
        if stale:
            self._because("stale_closure", stale)
            return "unknown", True, 0, disagreement, disagreements
        return "none", True, min((a.agree for a in valid), default=0), disagreement, disagreements

    def _startup_file(self) -> str:
        """The first `.pth`, `sitecustomize.py` or `usercustomize.py` anywhere in the project, outside a virtual
        environment, a hidden directory or `__pycache__` ('' when none). The interpreter runs each at startup when its
        directory is a site directory, before any project code, and none is a file the index's digest names, so it is
        read from the disk on every call."""
        for here, dirs, names in os.walk(self.project):
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__" and
                             not os.path.exists(os.path.join(here, d, "pyvenv.cfg")))
            for name in sorted(names):
                if name.endswith(".pth") or name in ("sitecustomize.py", "usercustomize.py"):
                    return Path(here, name).relative_to(self.project).as_posix()
        return ""

    def _whole_index(self, answers: Sequence[_Answer], facts: SimpleNamespace) -> str:
        """'' when every `no` among `answers` rests on the index the information point holds (its `index_digest` is the digest of
        every indexed file's path and sha256) and every indexed file is, on the disk, the version the index holds;
        else what is not. A `no` rests on facts of the whole project, so a change to any file may change it. Read on
        every call, never from the cache."""
        whole = index_digest(facts.shas.items())
        if any(a.info.get("digest") != whole for a in answers):
            return "index_digest"
        return self._stale([_Answer("none", 0, 0, (), True, 0, {"files": tuple(sorted(facts.shas.items()))})])

    def _stale(self, answers: Iterable[_Answer]) -> str:
        """The first file one of `answers` rests on that is not, on the disk, the version the index holds ('' when
        each is). Read on every call, never from the cache: an approved edit or the owner's own changes a file that an
        answer cached earlier rests on."""
        seen: Dict[str, str] = {}
        for answer in answers:
            for rel, sha in answer.info.get("files", ()):
                if rel not in seen:
                    try:
                        path = Path(os.path.realpath(self.project / rel))
                        path.relative_to(self.project)
                        seen[rel] = _sha256(path.read_bytes())
                    except (OSError, ValueError):
                        seen[rel] = ""
                if seen[rel] != sha:
                    return rel
        return ""

    def _project_name(self, name: str, facts: SimpleNamespace) -> bool:
        """A full name is project code: its module, or a prefix of it, is a module of the index, or its first part is a
        package or module on the disk under one of the project's import roots."""
        parts = name.split(".")
        if any(".".join(parts[:i]) in facts.modules for i in range(len(parts), 0, -1)):
            return True
        for root in facts.roots:
            base = self.project / root
            if (base / parts[0]).is_dir() or (base / (parts[0] + ".py")).exists():
                return True
        # a directory of the project may be on the path (a script's, a test directory's): the last part of any module
        # of the index, or the stem of any file it holds
        if any(m.rsplit(".", 1)[-1] == parts[0] for m in facts.modules if m):
            return True
        return any(Path(f).stem == parts[0] or Path(f).parent.name == parts[0] for f in facts.files)

    def _class_chain(self, cls: str, facts: SimpleNamespace) -> Tuple[set, bool, bool]:
        """(the class and every base of it the index holds, whether one has a base outside the index that is not a
        builtin type or that the index cannot name, whether one has a builtin type as a base)."""
        chain, outside, builtin = set(), False, False
        todo = [cls]
        while todo:
            c = todo.pop()
            if c in chain:
                continue
            chain.add(c)
            for base in facts.bases.get(c, ()):
                if base in facts.symbols:
                    todo.append(base)
                elif base.startswith("builtins."):
                    builtin = True
                elif base and facts.by_last.get(base.rsplit(".", 1)[-1]) and "." not in base:
                    todo.extend(n for n in facts.by_last[base] if facts.symbols.get(n) == "class")
                else:
                    outside = True
        return chain, outside, builtin

    def _not_single(self, full: str, facts: SimpleNamespace) -> str:
        """'' when the project name `full` names one def or class its module binds once and nothing else (no other
        binding in the module or class body, no star import or table the module rebinds itself through, no store of
        that name anywhere, and the index holds it only as a function, method or class); else why not."""
        parts = full.split(".")
        module = next((".".join(parts[:i]) for i in range(len(parts), 0, -1) if ".".join(parts[:i]) in facts.modules),
                      None)
        if module is None:
            return "no module of the index"
        rest = parts[len(module.split(".")):]
        if not rest:
            return ""
        kinds = facts.all_kinds.get(full, set())
        if not kinds or not kinds <= {"function", "method", "class"}:
            return "the index holds it as " + (", ".join(sorted(kinds)) or "nothing")
        if rest[-1] in facts.holders:
            return "a value is stored under its name"
        file = facts.module_files.get(module, "")
        tree = facts.sources.tree(file)
        if tree is None:
            return "stale:" + file             # the module on the disk is not the version the index holds
        top = editreach.module_bindings(tree, module, file.endswith("__init__.py"))
        if top.star:
            return "its module has a star import or rebinds itself"
        if len(top.bindings.get(rest[0], [])) != 1 or not top.bindings[rest[0]][0].startswith("def:"):
            return "its module binds it more than once or not by a def"
        node = _node_of(tree, rest[:1])
        for part in rest[1:]:
            if not isinstance(node, ast.ClassDef):
                return "not a member of a class"
            defs, others, _header = editreach.level_bindings(ast.Module(body=node.body, type_ignores=[]), [])
            if defs[("", part)] != 1 or ("", part) in others:
                return "its class binds it more than once or not by a def"
            node = _node_of(ast.Module(body=node.body, type_ignores=[]), [part])
        return ""

    def _unlisted(self, facts: SimpleNamespace) -> str:
        """The first Python file of the project's packages (each package of the index, and each package or module at
        an import root) that the index does not hold, or that it holds and the disk does not ('' when none). Read on
        every call: a new file may define a function an answer took to exist nowhere, or shadow a module."""
        listed = set(facts.files)
        tops = {m.split(".")[0] for m in facts.modules if m}
        seen: set = set()
        for root in facts.roots:
            base = self.project / root
            prefix = f"{root}/" if root else ""
            try:
                entries = sorted(os.listdir(base))
            except OSError:
                continue
            for entry in entries:
                path = base / entry
                if entry.startswith(".") or path.is_symlink():
                    continue
                if entry.endswith(".py") and path.is_file():
                    seen.add(prefix + entry)
                elif path.is_dir() and (entry in tops or (path / "__init__.py").exists()):
                    for here, dirs, names in os.walk(path):
                        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__"
                                         and not os.path.islink(os.path.join(here, d)))
                        rel = Path(here).relative_to(self.project).as_posix()
                        seen.update(f"{rel}/{n}" for n in names if n.endswith(".py") and not n.startswith("."))
        for rel in sorted(seen - listed):
            return rel
        for rel in sorted(listed):
            under = any((rel.startswith(f"{root}/") if root else True) for root in facts.roots)
            if under and rel not in seen and not (self.project / rel).exists():
                return rel
        return ""

    def warm(self, files: Optional[Iterable[str]] = None, budget_s: float = 600.0) -> Dict[str, str]:
        """Every function of the index (or of `files`, relative paths) asked both ways and cached, so a hook later
        answers from the cache. Returns {file: fact}, the fact being what a change to every function of the file and
        nothing else would read."""
        db = sqlite3.connect(f"file:{self.index}?mode=ro", uri=True)
        try:
            if files is None:
                files = [r[0] for r in db.execute("SELECT file FROM files WHERE tier = 'saved' ORDER BY file")]
            files = list(files)
        finally:
            db.close()
        self.stats = {"functions": 0, "cached": False, "seconds": 0.0}
        started = time.monotonic()
        rows = {rel: self._index_rows(rel) for rel in files}
        names = sorted({n for row in rows.values() if row for n in row[2]})
        index_facts = self._facts()
        # the answers are warmed with the contract a change that breaks no statement is asked with
        self._contract_text = ""
        states = self.statement_states(index_facts, started, budget_s) if self.contract else []
        if states:
            usable = [st for st, item in zip(self.contract["statements"], states) if item["state"] == "holds"
                      and st["statement"] in contract_rules.STATEMENTS and not (
                          st["statement"] == "test_roots" and any(self._roots(st, index_facts).covers(p)
                                                                  for p in self.protected))]
            usable = sorted({st["statement"]: st for st in usable}.values(), key=lambda st: st["statement"])
            self._contract_text = contract_rules.text(usable, self.contract["format"]) if usable else ""
        self._ask([(n, d) for n in names for d in (FORWARD, REVERSE)], started, budget_s)
        facts: Dict[str, str] = {}
        for rel, row in rows.items():
            if row is None:
                facts[rel] = "unknown"
                continue
            module, _sha, functions = row
            if _covered(module, self.protected) or any(_covered(n, self.protected) for n in functions):
                facts[rel] = "protected"
                continue
            self.stats = {"functions": 0, "cached": False, "seconds": 0.0}
            reading = editreach.EditReading(changed=set(functions),
                                            implicit={n for n in functions if editreach.special(n)})
            self._judged_forcing = None
            certainty, _complete, agreement, disagreement, _items = self._judge(reading, index_facts, time.monotonic(),
                                                                                budget_s)
            self._last_agreement, self._last_disagreement = agreement, disagreement
            self._last_forcing = disagreement if self._judged_forcing is None else self._judged_forcing
            facts[rel] = self._reading(certainty)
        self._contract_text = ""
        return facts
