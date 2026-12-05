# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Context Cloud information point: whether a change reaches the owner's protected code, asked of Context Cloud.

A change reaches the protected code when it can alter what that code does (spec-policy-distribution.md, AF1). The point
reads the edit itself (editreach.py): the functions its changed lines fall in are asked both ways, whether they reach
the protected set (`contextcloud reaches`) and whether the protected set reaches them (`reaches --reverse`), and so is
every function a reference the edit adds can name. A forward `no` with an unresolved call in its reach
(`unknown_calls_in_reach`) is `unknown`, and so are a change outside every function, a changed special method or
decorated function (code runs them without a call the call graph sees), an added call through a value or by a computed
name, and a path whose edit was not handed to the point (`bind_edits`, or `Change.edit`).

The point supplies `zone_reach` and, as fields of its own, `cc_certainty`, `cc_engine_agreement` and
`cc_engine_disagreement`: Context Cloud's answer before the policy's requirements are applied, how many other engines
agree with it, and how many disagree. `policy.cc_required_certainty` and `policy.cc_engine_agreement` narrow
`zone_reach` only (`ContextCloudZones._reading`). Any engine that disagrees makes `zone_reach` `unknown`, whatever the
answer, and a requirement of N engines holds a `no` to N as it holds the other answers.

The point is evidence and never authority. It reads `unknown` for every path, and says why, when the index or the
program that reads it could have been written by the agent (`_distrust`). This module imports no other prismpath
package. What it needs from the agent kind is handed to it: `host_path` (how a model's path names a host file) and
`unconfined` (whether no per call sandbox confines the agent). A point built without them reads `unknown`.
The trust checks on the index and the program are described in the docstring of prismpath/agent/zones.py.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sqlite3
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from prismpath.information import editreach
from prismpath.ports.information import Change, Evidence

CACHE_FILE = "zones-cache.json"
_UNBOUND = object()              # no text was bound for the path
DEFAULT_BUDGET_S = 0.1          # what one path may spend asking Context Cloud before it reads unknown
WORKERS = min(16, os.cpu_count() or 4)     # lookups run side by side: each one is a process start
ZONE_REACH = ("none", "protected", "unknown")
# What Context Cloud says of a file: its strongest answer over the file's functions, in Context Cloud's own words
# (`contextcloud reaches --json`, `certainty`: no, certain, likely or unknown; `no` is read as `none`).
CC_CERTAINTY = ("none", "likely", "certain", "unknown")
# How many engines OTHER than Context Cloud agree with that answer, as Context Cloud reports it: 0 to 63. Context Cloud
# itself is the one engine a requirement counts first, so a requirement of N (1 to 64) is met by N - 1 of these.
CC_ENGINE_AGREEMENT = tuple(range(64))
# How many engines OTHER than Context Cloud disagree with that answer: 0 to 63. Its restrictive value is 63, so a
# failed point never reads as fewer disagreements than it might have.
CC_ENGINE_DISAGREEMENT = tuple(range(64))
MAX_ENGINES = 63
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


_UNKNOWN = _Answer("unknown", 0, MAX_ENGINES, (), False)
FORWARD, REVERSE = "forward", "reverse"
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
def _covered(name: str, protected: Sequence[str]) -> bool:
    """`name` is a protected name, or lies inside a protected module or class."""
    return any(name == p or name.startswith(p + ".") for p in protected)


def _covering(name: str, protected: Sequence[str]) -> frozenset:
    """The protected names that cover `name`."""
    return frozenset(p for p in protected if name == p or name.startswith(p + "."))


class ContextCloudZones:
    """The information point that asks Context Cloud (`contextcloud reaches --json`, whose JSON output is described in the Context Cloud repository)."""

    name = "contextcloud"
    fields = {"zone_reach": ZONE_REACH, "cc_certainty": CC_CERTAINTY,
              "cc_engine_agreement": CC_ENGINE_AGREEMENT, "cc_engine_disagreement": CC_ENGINE_DISAGREEMENT}
    restrictive = {"zone_reach": "unknown", "cc_certainty": "unknown",
                   "cc_engine_agreement": 0, "cc_engine_disagreement": MAX_ENGINES}
    classifier_fields = ("zone_reach",)     # fields the agent's classifier already has; the catalog lists the others

    def __init__(self, doc: Dict[str, Any], home: Path, executable: str, budget_s: float = DEFAULT_BUDGET_S,
                 run=subprocess.run, host_write: bool = False, unconfined: Optional[Callable[[], bool]] = None,
                 host_path: Optional[Callable[[str, Any], str]] = None, required_certainty: Any = "likely",
                 engine_agreement: Any = 1):
        """`required_certainty` (`policy.cc_required_certainty`) is the weakest answer of Context Cloud that
        `zone_reach` reads `protected` for: `likely` (the default, and what the point always did) reads a `certain`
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
        self.stats: Dict[str, Any] = {}
        self._last_agreement: int = 0
        self._last_disagreement: int = MAX_ENGINES
        self._last_disagreements: List[Dict[str, Any]] = []
        self._edits: Dict[str, Optional[str]] = {}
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

    # --- the cache (a fact per file version, index version and zone file)
    def _cache_path(self) -> Path:
        return self.home / CACHE_FILE

    def _cache_get(self, key: str) -> Optional[Dict[str, Any]]:
        try:
            value = json.loads(self._cache_path().read_text(encoding="utf-8")).get(key)
        except Exception:   # noqa: BLE001
            return None
        if not isinstance(value, dict) or set(value) != {"certainty", "agreement", "disagreement", "disagreements"}:
            return None
        if value["certainty"] not in ("none", "likely", "certain", "unknown"):
            return None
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
        return {"certainty": value["certainty"], "agreement": agree, "disagreement": disagree, "disagreements": cleaned}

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
        command = [*program_argv(self.real_exe), "reaches", name, "--json", "--no-color", "--index", str(self.index),
                   "--protected", ",".join(self.protected)] + (["--reverse"] if direction == REVERSE else [])
        try:
            done = self._run(command, capture_output=True, text=True, timeout=max(timeout, 0.001), cwd=str(self.home),
                             env=clean_env(self.home))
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
        if direction == REVERSE and data.get("direction") != "reverse":
            return _UNKNOWN             # a Context Cloud that does not know --reverse answered the forward question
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
        if certainty == "none" and direction == FORWARD and unknown_calls > 0:
            certainty = "unknown"       # an unresolved call in a `no` answer's reach may run protected code
        return _Answer(certainty, agree, disagree, tuple(disagreements), True, unknown_calls)

    def _symbols(self) -> Dict[str, str]:
        """Every function, method and class of the index, {name: kind}, read once per version of the index."""
        signature = self._index_signature()
        if self._symbol_cache is not None and self._symbol_cache[0] == signature:
            return self._symbol_cache[1]
        found: Dict[str, str] = {}
        for immutable in (False, True):
            try:
                db = self._connect(immutable)
                try:
                    found = {r[0]: r[1] for r in db.execute(
                        "SELECT symbol, symbol_kind FROM symbols WHERE tier = 'saved'"
                        " AND symbol_kind IN ('function', 'method', 'class')")}
                finally:
                    db.close()
                break
            except sqlite3.Error:
                if immutable:
                    raise
        self._symbol_cache = (signature, found)
        return found

    def _cache_key(self, name: str, direction: str) -> str:
        return _sha256("|".join((self._index_signature(), self.zones_sha, direction, name)).encode())

    def _ask(self, queries: Iterable[Tuple[str, str]], started: float, budget: float) -> Dict[Tuple[str, str], _Answer]:
        """Context Cloud's answer to each (name, direction), from the cache where the sandbox holds, the rest asked side
        by side within the budget. A settled answer is cached; one that did not come back is `_UNKNOWN`."""
        wanted = sorted(set(queries))
        answers: Dict[Tuple[str, str], _Answer] = {}
        confined = self._confined()          # elsewhere the agent can write the cache
        ask: List[Tuple[str, str]] = []
        for query in wanted:
            cached = self._cache_get(self._cache_key(*query)) if confined else None
            if cached is not None:
                answers[query] = _Answer(cached["certainty"], cached["agreement"], cached["disagreement"],
                                         tuple(cached["disagreements"]))
            else:
                ask.append(query)
        self.stats["functions"] = self.stats.get("functions", 0) + len(ask)
        self.stats["cached"] = not ask
        if not ask:
            return answers
        deadline = started + budget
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
            answer = answers.setdefault(query, _UNKNOWN)
            if answer.settled and confined:
                self._cache_put(self._cache_key(*query), {
                    "certainty": answer.certainty, "agreement": answer.agree, "disagreement": answer.disagree,
                    "disagreements": [dict(item) for item in answer.disagreements]})
        return answers

    def bind_edits(self, edits: Mapping[str, Optional[str]]) -> "ContextCloudZones":
        """The text each path of the next call will have, by the path as the call names it (None: the call writes the
        path and its text is not known). It replaces the last binding. A path with no text bound reads `unknown`
        unless its file defines protected code. The caller releases the binding when the call is decided
        (`release_edits`), so a later call that binds nothing reads `unknown`, not the old text."""
        self._edits = {str(raw): text for raw, text in dict(edits).items()}
        return self

    def release_edits(self) -> None:
        """Forget the bound text: the call it was bound for is decided."""
        self._edits = {}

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
        """`zone_reach` for Context Cloud's answer `certainty` (none, likely, certain or unknown) under the point's
        requirements: any engine disagreement forces `unknown` whatever the answer, `none` with the engine agreement
        asked stays `none`, an answer of the required rank or above that has the engine agreement asked reads
        `protected`, and every other answer reads `unknown`. A requirement of N engines is met by Context Cloud's own
        answer and N - 1 others (`1 + _engines() >= N`), so 1 asks nothing more, and for `none` the others must agree
        across every answer the change asked for. A point with a bad requirement reads `unknown` for every answer."""
        if self.requirement_why:
            return "unknown"
        if self._last_disagreement > 0:
            return "unknown"
        if certainty == "none":
            return "none" if 1 + self._engines() >= self._engine_agreement else "unknown"
        if certainty not in ("likely", "certain") or RANK[certainty] < RANK[self._required_certainty]:
            return "unknown"
        return "protected" if 1 + self._engines() >= self._engine_agreement else "unknown"

    def _engines(self) -> int:
        """How many engines other than Context Cloud agree with the last answer."""
        return self._last_agreement

    def certainty_names(self, raw: str, config: Any, budget_s: Optional[float] = None) -> Tuple[str, bool, frozenset]:
        """Context Cloud's answer for the change to the path (`CC_CERTAINTY`), whether it is complete, and the protected
        names the path reaches. An answer is incomplete when some lookup timed out or errored and the answer is
        `likely`: the lookup that did not answer could have been `certain`, so `likely` is only a lower bound.
        When any engine disagrees, whatever the answer, `cc_certainty` reads `unknown` for the decision while
        `cc_engine_agreement`, `cc_engine_disagreement` and `stats["engine_disagreements"]` keep what was seen.
        `unknown` and no names whenever the point distrusts its index or program, has a bad requirement, has no
        `host_path`, or the path is not a Python file of the index; the restrictive value on every error."""
        self.names = frozenset()
        self._last_agreement = 0
        self._last_disagreement = MAX_ENGINES
        self._last_disagreements = []
        if self.requirement_why or self.why or self._host_path is None:
            self.stats = {"functions": 0, "cached": False, "seconds": 0.0}
            if self.why:
                self.stats["untrusted_index"] = self.why
            if self.requirement_why:
                self.stats["bad_requirement"] = self.requirement_why
            return "unknown", True, frozenset()
        started = time.monotonic()
        budget = self.budget_s if budget_s is None else budget_s
        self.stats = {"functions": 0, "cached": False, "seconds": 0.0}
        try:
            real = Path(os.path.realpath(self._host_path(raw, config)))
            rel = real.relative_to(self.project).as_posix()
            if real.suffix != ".py" or not real.is_file():
                return "unknown", True, frozenset()
            content = real.read_bytes()
        except (ValueError, OSError):
            return "unknown", True, frozenset()
        try:
            edited = self._edits.get(str(raw), _UNBOUND)
            certainty, complete, agreement, disagreement, disagreements = self._file(rel, content, edited, started,
                                                                                     budget)
            self._last_agreement = agreement
            self._last_disagreement = disagreement
            self._last_disagreements = disagreements
            if disagreements:
                self.stats["engine_disagreements"] = [
                    {"engine": item["engine"], "edges": [dict(edge) for edge in item["edges"]]}
                    for item in disagreements
                ]
            if disagreement > 0:
                certainty = "unknown"
            return certainty, complete, self.names
        finally:
            self.stats["seconds"] = round(time.monotonic() - started, 4)

    def reach_names(self, raw: str, config: Any, budget_s: Optional[float] = None) -> Tuple[str, frozenset]:
        """`reach`, and the protected names of the zone document the path reaches (spec-policy-distribution.md, AF1),
        for `zone_name`. A file that defines protected code names the names that cover it. A file found protected only
        by a lookup of its functions names none, since Context Cloud answers for the protected set as a whole. A path
        whose answer does not meet the point's requirements reads `unknown` and names none."""
        certainty, _complete, names = self.certainty_names(raw, config, budget_s)
        fact = self._reading(certainty)
        if fact != "protected":
            self.names = frozenset()
            return fact, frozenset()
        return fact, names

    def facts(self, change: Change, budget_s: float) -> Evidence:
        """The port's one question: `reach_names` of the change's path, as Evidence. The names are the protected
        names the path reaches; `why` is why the point reads `unknown` when it distrusts its index or program.
        `cc_certainty` is Context Cloud's answer whatever the requirements, except that an incomplete `likely` or a
        definite answer with any disagreeing engine reads `unknown`; `cc_engine_agreement` is what `_engines` says,
        and `cc_engine_disagreement` is the maximum count of disagreeing engines over the file's answers."""
        bound = self._edits
        if change.edit is not None:
            self._edits = {**bound, str(change.raw_path): change.edit.new}
        try:
            certainty, complete, names = self.certainty_names(change.raw_path, change.config, budget_s)
            fact = self._reading(certainty)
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
        except Exception as exc:   # noqa: BLE001 - a point that fails says nothing, which is its restrictive value
            return Evidence(dict(self.restrictive), frozenset(), f"the point failed ({type(exc).__name__})", {})
        finally:
            self._edits = bound
        why = self.requirement_why or self.why or ("no function that names the host path was supplied" if self._host_path is None else "")
        return Evidence({"zone_reach": fact, "cc_certainty": certainty, "cc_engine_agreement": agreement,
                         "cc_engine_disagreement": disagreement},
                        names if fact == "protected" else frozenset(), why, dict(self.stats))

    def _file(self, rel: str, content: bytes, edited: Any, started: float, budget: float
              ) -> Tuple[str, bool, int, int, List[Dict[str, Any]]]:
        """(Context Cloud's answer for the change to one file, whether it is complete, agreement, disagreement,
        disagreeing engines). `certain` for a file that defines protected code. Otherwise the file on disk must be the
        version the index holds and `edited` its text after the change, and the answer is `_judge`'s."""
        rows = self._index_rows(rel)
        if rows is None:
            return "unknown", True, 0, MAX_ENGINES, []                # a file the index does not hold
        module, indexed_sha, names = rows
        if indexed_sha != _sha256(content):
            return "unknown", True, 0, MAX_ENGINES, []                # the index holds another version of this file
        if _covered(module, self.protected) or any(_covered(n, self.protected) for n in names):
            self.names = _covering(module, self.protected).union(*(_covering(n, self.protected) for n in names))
            return "certain", True, 0, 0, []                          # the file defines protected code, no lookup needed
        if not isinstance(edited, str):
            self.stats["unknown_because"] = ["the text the change gives the file was not handed to the point"]
            return "unknown", True, 0, MAX_ENGINES, []
        try:
            reading = editreach.read_edit(content.decode("utf-8"), edited, module)
        except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError):
            self.stats["unknown_because"] = ["the file does not parse before or after the change"]
            return "unknown", True, 0, MAX_ENGINES, []
        return self._judge(reading, started, budget)

    def _candidates(self, reading: "editreach.EditReading", symbols: Mapping[str, str]) -> Tuple[set, set]:
        """(names an added reference may run and that are protected, names it may run that are not): every function,
        method or class of the index whose last name is the reference's, or the one its import spells, and a class's
        methods."""
        by_last: Dict[str, List[str]] = {}
        for name in symbols:
            by_last.setdefault(name.rsplit(".", 1)[-1], []).append(name)
        named: set = set()
        for _kind, name in reading.references:
            if name in symbols:
                named.add(name)
            else:
                named.update(by_last.get(name.rsplit(".", 1)[-1], ()))
        methods = {m for cls in named if symbols.get(cls) == "class" for m in symbols if m.startswith(cls + ".")}
        named |= methods
        protected = {n for n in named if _covered(n, self.protected)}
        return protected, {n for n in named - protected if symbols.get(n) != "class"}

    def _judge(self, reading: "editreach.EditReading", started: float, budget: float
               ) -> Tuple[str, bool, int, int, List[Dict[str, Any]]]:
        """The answer for an edit read by `editreach.read_edit`: the strongest over every question it puts. Each
        changed function is asked both ways; a function the edit adds is asked as an override of every function of its
        name, at most `likely`; every function an added reference may run, both ways, at most `likely` unless the
        reference names it alone; and every special method when the edit adds an operator or a call into outside code,
        at most `unknown`. A change outside every function, a changed special method or decorated function, an added
        call through a value or by a computed name, and a changed function the index does not hold read `unknown`."""
        symbols = self._symbols()
        because: List[str] = []
        if reading.outside:
            because.append("a changed line lies outside every function")
        if reading.implicit:
            because.append("a changed function is a special method or decorated, which code can run without a call")
        if reading.value_calls:
            because.append("the change adds a call through a value")
        if reading.dynamic:
            because.append("the change adds a call by a computed name")
        existing = reading.changed - reading.added
        if any(name not in symbols for name in existing):
            because.append("the index holds no function the change falls in")
        fact = "unknown" if because else "none"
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
            for other in sorted(s for s in symbols if s.rsplit(".", 1)[-1] == name.rsplit(".", 1)[-1]
                                and symbols[s] != "class"):
                ask(other, REVERSE, "likely")
        protected_refs, refs = self._candidates(reading, symbols)
        if protected_refs:
            fact = max(fact, "likely", key=lambda c: _ORDER[c])      # by name: the reference may be another of its name
        for name in sorted(refs):
            ask(name, FORWARD, "likely")
            ask(name, REVERSE, "likely")
        if reading.implicit_ops:
            for name in sorted(s for s in symbols if editreach.special(s) and symbols[s] != "class"):
                ask(name, FORWARD, "unknown")
                ask(name, REVERSE, "unknown")
        answers = self._ask(asked, started, budget)
        capped: List[Tuple[str, _Answer]] = []
        for query, cap in sorted(asked.items()):
            answer = answers[query]
            certainty = answer.certainty
            if certainty in ("likely", "certain") and _CAPS[certainty] > _CAPS[cap]:
                certainty = cap
            capped.append((certainty, answer))
        if because:
            self.stats["unknown_because"] = because
        reverse_calls = [a.unknown_calls for (n, d), a in answers.items() if d == REVERSE and a.certainty == "none"]
        if reverse_calls:
            self.stats["reverse_unknown_calls"] = max(reverse_calls)
        incomplete = any(not a.settled for _, a in capped)
        open_ = incomplete or fact == "unknown" or any(c == "unknown" for c, _ in capped)   # a `likely` is a lower bound
        valid = [a for _, a in capped if a.settled]
        disagreements = _merge_disagreements(item for a in valid for item in a.disagreements)
        disagreement = max((a.disagree for a in valid), default=0)
        best = max([fact] + [c for c, _ in capped], key=lambda c: _ORDER[c])
        if best in ("certain", "likely"):
            reaching = [a for c, a in capped if c in ("certain", "likely")]
            agreement = 0 if open_ or not reaching else min(a.agree for a in reaching)
            complete = best == "certain" or not open_
            return best, complete, agreement, disagreement, disagreements
        if incomplete or best == "unknown":
            return "unknown", True, 0, MAX_ENGINES if incomplete else disagreement, disagreements
        return "none", True, min((a.agree for a in valid), default=0), disagreement, disagreements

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
            certainty, _complete, agreement, disagreement, _items = self._judge(reading, time.monotonic(), budget_s)
            self._last_agreement, self._last_disagreement = agreement, disagreement
            facts[rel] = self._reading(certainty)
        return facts
