# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A policy manifest an agent home runs under: the terms of the release beside its image (SPEC.md section 10).

`prismpath agent init --policy NAME.policy.md` records a manifest. The manifest and every file it names are copied into
`<home>/manifest/`, the copy is signed with the home's authority key at the version `policy.seq` (the home's owner is
the authority of a home that holds its key, as `init` already attests the image it records), and the copy is checked
as `prismpath policy manifest check` checks a manifest before its image is recorded. Every load of the home (the
hook, `agent run`, the floor, `agent zones`) verifies the copy again (`recorded`): the signature under the home's
authority key, the image it names is the recorded one, each side file it names is the one its hash says, and the
release has not ended. A copy that does not verify refuses every call, as an attestation that does not verify does.

What the terms are (`Terms`), and who holds each.

  points                 `policy.points`: the information points the image is built with. They must be exactly the
                         information points whose evidence fields the image declares (`implied_information_points`), so the policy every reader
                         builds from the image alone (`policy`) is the one the manifest names
  cc_required_certainty  the Context Cloud information point's requirements, which every caller of `zones.information_point` builds
  cc_engine_agreement    the information point with, the hook's point and the action floor's alike
  cc_protected           names protected beside the zone file's; the set in force is the union of every signed list
  zones, egress_hosts    the side files: the zone file's protected names join the union, and the host list is what
                         `agent run` allows beside the model API (`--allow-host` then adds hosts the policy does not cover)
  max_processes          the process limit of the `agent run` sandbox
  local_model            the one local model server of `agent run`

Every other value key (`timeout_s`, `shell_many`, `toolchain_dirs`, `ro_mounts`, `allowed_remotes`, `grant_classes`,
`cc_index`, `cc_freshness_s`) is held by no reader of an agent home yet, and `init` refuses it, as the sealing tool
does, so a signed key never reads as enforced and is not.

A release a home follows carries its terms in its artifacts: the information points in `policy.core` itself (`implied_information_points`), the
protected names in `agent.zones`, the hosts in `egress.hosts`. The Context Cloud requirements have no artifact yet, so
the sealing tool carries them only at the values every agent PEP runs (`likely` and 1), and a release can therefore
never loosen them. A home that follows a stream runs `DEFAULT` with the information points its image implies.

A requirement stricter than the default moves `zone_reach` from `protected` to `unknown`, which narrows only a policy
that decides `unknown` no more permissively than `protected` (`zone_dominance`); `init` refuses one that does not.
`loosened` names what one set of terms allows that another does not; `init` refuses a non empty list unless the owner
names each key with `--accept-loosening`, and records the accepted keys in the signed manifest floor.
"""
from __future__ import annotations

import os
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

MANIFEST_DIR = "manifest"
SUFFIX = ".policy.md"
DEFAULT_CERTAINTY, DEFAULT_AGREEMENT = "likely", 1
# The value keys a home that holds its key holds, and the side files it reads.
HELD_VALUES = ("points", "cc_required_certainty", "cc_engine_agreement", "cc_protected", "max_processes", "local_model")
HELD_FILES = ("egress_hosts", "zones")


class ManifestHomeError(Exception):
    """A manifest that cannot be recorded or does not verify on load; the message says why."""


@dataclass(frozen=True)
class Terms:
    """The terms an agent home runs under beside its image. The defaults are what a home with no manifest runs."""
    information_points: Tuple[str, ...] = ()
    required_certainty: str = DEFAULT_CERTAINTY
    engine_agreement: int = DEFAULT_AGREEMENT
    protected: Tuple[str, ...] = ()               # cc_protected and the manifest's zone file's names, sorted
    hosts: Optional[Tuple[str, ...]] = None        # the manifest's egress hosts, None when it names none
    max_processes: Optional[int] = None
    local_model: Optional[str] = None
    manifest_sha256: str = ""                      # "" for a home with no manifest
    path: Optional[str] = field(default=None, compare=False)   # the recorded copy, for `agent zones set`


DEFAULT = Terms()


# ---------------------------------------------------------------------------------------------- the image's points
def implied_information_points(image: bytes) -> Tuple[str, ...]:
    """The information points whose evidence fields `image` declares, sorted. A field that is neither the classifier's
    nor an information point's names no information point here; the image's own checks refuse it."""
    from prismpath.reading import fields as agent_fields
    from prismpath.kernel import canon2
    declared = canon2.loads(_bare(image))["fields"]
    known = agent_fields.by_name()
    unknown = [name for name in declared if name not in known]
    if not unknown:
        return ()                                   # every starter: nothing of the catalog is imported
    from prismpath.information import catalog
    evidence = catalog.evidence_fields()
    return tuple(sorted({evidence[name].information_point for name in unknown if name in evidence}))


def governed(image: bytes, information_points: Tuple[str, ...]):
    """`agent.policy.Policy(image, points)`, refused (ValueError) when a bound evidence field's weaker value is
    decided more permissively than a stronger value (`target.dominance`), so a reader that builds a release's policy
    from its image alone holds the check the compiler and the sealing tool hold."""
    from prismpath.agent import target
    from prismpath.agent.policy import Policy
    from prismpath.information import catalog
    loaded = Policy(image, information_points)
    if information_points:
        bound = {name: one for name, one in catalog.evidence_fields().items()
                 if name in loaded.doc["fields"] and one.information_point in information_points}
        found = target.dominance(loaded, bound)
        if found:
            raise ValueError(f"the policy's rules over {found[0][0]} fail closed only as allows: {found[0][1]}")
    return loaded


def policy(image: bytes):
    """The policy an agent home decides with: the image built with the information points it implies (`implied_information_points`), which is
    `agent.policy.Policy(image)` for every image that declares no evidence field."""
    information_points = implied_information_points(image)
    if not information_points:
        from prismpath.agent.policy import Policy
        return Policy(image)
    return governed(image, information_points)


def zone_dominance(image: bytes, information_points: Tuple[str, ...] = ()) -> List[str]:
    """Why a stricter Context Cloud requirement would widen this policy, or []: a requirement only moves `zone_reach`
    from `protected` to `unknown`, so `unknown` must be decided no more permissively than `protected` at every reading
    (refuse < escalate < allow). Searched as the dominance check searches (`target.counterexample`), with the reference
    decision confirming what it finds; a policy the search cannot read is refused, the cautious answer."""
    from prismpath.agent import target
    from prismpath.agent.policy import Policy
    loaded = Policy(image, information_points)
    if "zone_reach" not in loaded.doc["fields"]:
        return []
    found = target.counterexample(loaded, "zone_reach", "unknown", "protected",
                                   lambda at_unknown, at_protected: target.ORDER[at_unknown] > target.ORDER[at_protected])
    if found is NotImplemented:
        return ["zone_reach is read by a rule the search does not read, so the requirement's effect cannot be told"]
    if found is None:
        return []
    return [f"zone_reach read as 'unknown' is decided more permissively than read as 'protected' (for example a "
            f"{found.get('tool')} call), so a requirement that reads a protected answer as unknown would let it through"]


# ---------------------------------------------------------------------------------------------- terms of a manifest
def _zone_names(data: bytes) -> Tuple[str, ...]:
    from prismpath.distribution import kinds
    return tuple(kinds.read_zones(data)["protected"])


def _hosts(data: bytes) -> Tuple[str, ...]:
    from prismpath.agent import dist_kind
    return tuple(dist_kind.read_hosts(data))


def terms_of(manifest, files: Dict[str, bytes], image: bytes) -> Terms:
    """The terms a verified manifest gives (`files` the side files it names, by key), or ManifestHomeError naming the
    first key no reader of an agent home holds."""
    problems = refusals(manifest, files, image, held=HELD_VALUES)
    if problems:
        raise ManifestHomeError(problems[0])
    protected = set(manifest.get("cc_protected", ()))
    if "zones" in files:
        protected |= set(_zone_names(files["zones"]))
    return Terms(information_points=tuple(sorted(manifest.get("points", ()))),
                 required_certainty=manifest.get("cc_required_certainty", DEFAULT_CERTAINTY),
                 engine_agreement=manifest.get("cc_engine_agreement", DEFAULT_AGREEMENT),
                 protected=tuple(sorted(protected)),
                 hosts=_hosts(files["egress_hosts"]) if "egress_hosts" in files else None,
                 max_processes=manifest.get("max_processes"), local_model=manifest.get("local_model"),
                 manifest_sha256=manifest.sha256)


def refusals(manifest, files: Dict[str, bytes], image: bytes, *, held: Tuple[str, ...]) -> List[str]:
    """Why a manifest's terms cannot be held, given the value keys `held` a reader holds, in key order: a key held by
    no reader, `policy.points` other than the information points the image implies, and a Context Cloud requirement stricter than
    the default on a policy it would widen (`zone_dominance`)."""
    from prismpath.kernel import policy_manifest
    found: List[str] = []
    for key in sorted(manifest.files):
        if key not in HELD_FILES:
            found.append(f"policy.{key}: no reader of an agent home holds this yet, so it is not recorded")
    for key in policy_manifest.VALUE_KEYS:
        if key in manifest.values and key not in held:
            found.append(f"policy.{key}: no reader of an agent home holds this yet, so it is not recorded")
    implied = implied_information_points(image)
    named = tuple(sorted(manifest.get("points", ())))
    if named != implied:
        found.append(f"policy.points names {', '.join(named) or 'no point'} and the rules read the fields of "
                     f"{', '.join(implied) or 'no point'}; a manifest names exactly the points its rules read, so the "
                     f"policy built from the image alone is the one it names")
    if (manifest.get("cc_required_certainty", DEFAULT_CERTAINTY), manifest.get("cc_engine_agreement", DEFAULT_AGREEMENT)) \
            != (DEFAULT_CERTAINTY, DEFAULT_AGREEMENT):
        widen = zone_dominance(image, implied)
        if widen:
            found.append(f"policy.cc_required_certainty and policy.cc_engine_agreement stricter than likely and 1 move "
                         f"zone_reach from protected to unknown, and this policy decides unknown more permissively: "
                         f"{widen[0]}")
    return found


RANK = {"likely": 0, "certain": 1}
LOOSENING_KEYS = ("unverified", "cc_required_certainty", "cc_engine_agreement", "cc_protected",
                  "egress_hosts", "max_processes", "local_model", "points")


def loosened(old: Terms, new: Terms) -> List[str]:
    """What `new` allows that `old` does not, by key: a weaker required certainty or fewer engines (a protected answer
    that read `unknown` reads `protected` again, which widens a policy that decides `protected` more permissively), a
    protected name dropped, a host added, a higher process limit or none where there was one, a local model route that
    is new or another, other information points. An empty list when `new` allows nothing more. `init` refuses a non empty list
    unless the owner names every key with `--accept-loosening`."""
    found = []
    if RANK.get(new.required_certainty, 1) < RANK.get(old.required_certainty, 1):
        found.append("cc_required_certainty")
    if new.engine_agreement < old.engine_agreement:
        found.append("cc_engine_agreement")
    if set(old.protected) - set(new.protected):
        found.append("cc_protected")
    if set(new.hosts or ()) - set(old.hosts or ()):
        found.append("egress_hosts")
    if old.max_processes is not None and (new.max_processes is None or new.max_processes > old.max_processes):
        found.append("max_processes")             # a higher limit, or none, which is the launcher's 512
    if new.local_model is not None and new.local_model != old.local_model:
        found.append("local_model")
    if set(new.information_points) != set(old.information_points):
        found.append("points")
    return found


# ---------------------------------------------------------------------------------------------- recorded in a home
def _authority(home: Path) -> Tuple[str, str]:
    from prismpath.onion import home as onion_home
    priv, pub = onion_home.key_paths(home, "authority")
    if not priv.is_file() or not pub.is_file():
        raise ManifestHomeError(f"no authority key in {home}; run `prismpath agent init`")
    return str(priv), str(pub)


def forget(home: Path) -> None:
    """Remove the recorded manifest: `init` recorded a policy that is not a manifest's."""
    path = Path(home) / MANIFEST_DIR
    if path.exists():
        shutil.rmtree(path)


def recorded_path(home: Path) -> Optional[Path]:
    """The recorded copy of the home's manifest, None when the home recorded none."""
    directory = Path(home) / MANIFEST_DIR
    if not directory.is_dir():
        return None
    found = sorted(p for p in directory.iterdir() if p.name.endswith(SUFFIX))
    if len(found) != 1:
        raise ManifestHomeError(f"{directory} holds {len(found)} manifests, and a home records one; run "
                                f"`prismpath agent init --policy` again")
    return found[0]


FLOOR_FILE = "manifest.floor.json"
FLOOR_FORMAT = "prismpath.manifest-floor/1"
FLOOR_DOMAIN = b"prismpath.manifest-floor/1\x00"
FLOOR_KEYS = frozenset({"format", "streams", "generation", "current", "sig"})


@dataclass(frozen=True)
class Floor:
    """The home's witness of its manifests, signed with its authority key (`FLOOR_FILE`): the highest seq recorded for
    each stream, a generation every write raises, the `manifest_sha256` in force ("" once the home moved on to a
    policy that is no manifest's), and any loosening keys the owner accepted when recording it. A home that holds one
    has held a manifest."""
    streams: Dict[str, int]
    generation: int
    current: str
    accepted_loosening: Tuple[str, ...] = ()


def read_floor(home: Path) -> Optional[Floor]:
    """The home's floor, verified under its authority key; None when the home never held a manifest (no file).
    ManifestHomeError when the file is there and does not read or does not verify."""
    from prismpath.hotswap import policy_pack
    from prismpath.kernel import canon2
    path = Path(home) / FLOOR_FILE
    if not path.exists():
        return None
    try:
        doc = canon2.loads(path.read_bytes().rstrip(b"\n"))
        body = {k: v for k, v in doc.items() if k != "sig"}
        if doc.get("format") != FLOOR_FORMAT or not (FLOOR_KEYS <= set(doc) <= FLOOR_KEYS | {"accepted_loosening"}):
            raise ValueError("not a manifest floor")
        authority, _key_id = policy_pack.load_public(_authority(home)[1])
        authority.verify(bytes.fromhex(doc["sig"]), FLOOR_DOMAIN + canon2.dumps(body))
        streams, generation, current = doc["streams"], doc["generation"], doc["current"]
        accepted = doc.get("accepted_loosening", [])
        if not (isinstance(streams, dict) and all(isinstance(k, str) and type(v) is int for k, v in streams.items())
                and type(generation) is int and isinstance(current, str)
                and isinstance(accepted, list) and all(isinstance(k, str) and k in LOOSENING_KEYS for k in accepted)
                and len(accepted) == len(set(accepted))
                and ("accepted_loosening" not in doc or len(accepted) > 0)):
            raise ValueError("a member of the wrong form")
    except ManifestHomeError:
        raise
    except Exception as error:   # noqa: BLE001 - a floor that does not read or verify is never no floor
        raise ManifestHomeError(f"the home's manifest floor {path} does not verify ({type(error).__name__}), so "
                                f"nothing the home holds can be told current; record a policy with `prismpath agent "
                                f"init --policy FILE --reset-floor`, which discards the floor") from None
    return Floor(dict(streams), generation, current, tuple(accepted))


def floor(home: Path) -> Dict[str, int]:
    """{stream: the highest seq the home recorded}; {} when it never held a manifest."""
    held = read_floor(home)
    return {} if held is None else dict(held.streams)


def next_generation(held: Optional[Floor], attested_generation: int = 1) -> int:
    """The generation the next write of the attestation and the floor carries: one more than the floor's, or than the
    attestation's when there is no floor that verifies (a floor reset), and 2 for a home's first floor, so generation 1
    always means a home that never held a manifest."""
    return max(held.generation if held is not None else 1, attested_generation) + 1


def floor_inputs(terms: Optional[Terms], staging: Optional[Path], loosened: List[str], held: Optional[Floor],
                 named: str) -> Tuple[Optional[str], Optional[int], Tuple[str, ...]]:
    """(stream, seq, accepted loosening keys) of the floor an `init` writes: the stream and seq of the manifest copy
    still in `staging` (None for a policy that is no manifest's), and the loosening keys the owner accepted now, else
    those the floor in force already held when it still names the same manifest."""
    from prismpath.kernel import policy_manifest
    stream = seq = None
    if staging is not None:
        path = Path(staging) / Path(terms.path).name
        manifest = policy_manifest.parse(path.read_text(encoding="utf-8"), str(path))
        stream, seq = manifest.stream, manifest.seq
    accepted = tuple(loosened) if loosened else (held.accepted_loosening if held is not None and held.current == named
                                                 else ())
    return stream, seq, accepted


def floor_document(home: Path, current: str, generation: int, stream: Optional[str] = None, seq: Optional[int] = None,
                  held: Optional[Floor] = None, accepted_loosening: Tuple[str, ...] = ()) -> Tuple[Floor, bytes]:
    """The floor `write_floor` would write and its bytes, which are the same every time for the same inputs (Ed25519
    signs deterministically), so a witness can be told the floor's digest before the floor is on disk."""
    from prismpath.kernel import canon2
    from prismpath.onion import keys as onion_keys
    streams = dict(held.streams) if held is not None else {}
    if stream is not None and seq is not None and streams.get(stream, 0) < seq:
        streams[stream] = seq
    accepted = tuple(dict.fromkeys(accepted_loosening))
    if any(key not in LOOSENING_KEYS for key in accepted):
        raise ManifestHomeError("unknown loosening key in manifest floor")
    body: Dict[str, object] = {"current": current, "format": FLOOR_FORMAT, "generation": generation, "streams": streams}
    if accepted:
        body["accepted_loosening"] = list(accepted)
    signer = onion_keys.load_signer(_authority(home)[0])
    doc = {**body, "sig": signer.sign(FLOOR_DOMAIN + canon2.dumps(body)).hex()}
    return Floor(streams, generation, current, accepted), canon2.dumps(doc) + b"\n"


def write_floor(home: Path, current: str, generation: int, stream: Optional[str] = None, seq: Optional[int] = None,
                held: Optional[Floor] = None, accepted_loosening: Tuple[str, ...] = ()) -> Floor:
    """Write the floor, signed with the home's authority key: `current` in force at `generation` (the attestation
    written just before carries the same), the stream's seq raised to `seq` (it never falls), and any
    `accepted_loosening` keys the owner acknowledged for this write. `held` is the floor it replaces, read before any
    write; none after a reset."""
    floor_written, data = floor_document(home, current, generation, stream, seq, held, accepted_loosening)
    _atomic(Path(home) / FLOOR_FILE, data)
    return floor_written


RESET_NOTICE = "manifest.reset.json"   # what `init --reset-floor` discarded, shown by `agent status` until removed


def write_reset_notice(home: Path, problem: Optional[str]) -> None:
    """Keep a notice of a floor reset in the home, for `agent status` to show: when, and what was discarded. `problem`
    is why the floor did not verify, and None when this write is no reset, which leaves no notice."""
    import json
    if problem is None:
        return
    floor_path = Path(home) / FLOOR_FILE
    saved = ""
    if floor_path.exists():
        saved = f"{FLOOR_FILE}.discarded.{int(time.time())}"
        shutil.copy2(floor_path, Path(home) / saved)
    notice = {"reset_at": int(time.time()), "problem": problem, "discarded_floor_kept_as": saved,
              "said": "the manifest floor did not verify and was discarded by `prismpath agent init --policy FILE "
                      "--reset-floor`; the home no longer knows which manifests it recorded before"}
    tmp = Path(home) / (RESET_NOTICE + ".tmp")
    tmp.write_text(json.dumps(notice, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, Path(home) / RESET_NOTICE)


def held_manifest(home: Path) -> bool:
    """Whether the home holds, or has held and not left on purpose, a policy manifest: a copy is there, its attestation
    names one, or its floor says one is in force or does not verify."""
    from prismpath.onion import home as onion_home
    if (Path(home) / MANIFEST_DIR).exists():
        return True
    try:
        held = read_floor(home)
    except ManifestHomeError:
        return True
    if held is not None and held.current:
        return True
    try:
        named, generation = onion_home.attested_state(home)
        return bool(named) or (generation != 1 and held is None)
    except Exception:  # noqa: BLE001 - an attestation that does not read names nothing that can be told
        return held is not None


def _atomic(path: Path, data: bytes) -> None:
    """Write `data` to `path` through a temporary file beside it and one rename, mode 0600."""
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def install(home: Path, staging: Path) -> Path:
    """Put the staged copy in `staging` in place of the home's manifest directory. The attestation already names the
    staged copy (the caller writes it first), so a crash between the two renames leaves a home whose attestation names
    a manifest it does not hold, which refuses every call until `init --policy` runs again; never one that runs under
    other terms. Returns the directory."""
    final, old = Path(home) / MANIFEST_DIR, Path(home) / (MANIFEST_DIR + ".old")
    if old.exists():
        shutil.rmtree(old)
    if final.exists():
        os.replace(final, old)
    os.replace(staging, final)
    shutil.rmtree(old, ignore_errors=True)
    return final


def attest(home: Path, image: bytes, manifest_sha256: str, generation: int) -> None:
    """Write the home's attestation of `image` again, naming `manifest_sha256` ("" for none) at the floor `generation`,
    through one rename."""
    from prismpath.onion import home as onion_home
    _atomic(Path(home) / onion_home.ATTESTATION_FILE, onion_home.attestation(
        home, _bare(image), manifest_sha256=manifest_sha256, generation=generation))


def recorded(home: Path, image: bytes, now: Optional[int] = None) -> Terms:
    """The terms of a home that holds its authority key: `DEFAULT` when its attestation names no manifest, it holds no
    copy, and its image implies no information point; else the recorded copy verified again: it is the manifest the attestation
    names (`onion.home.attested_manifest`), its signature holds under the home's authority key, its seq is not below
    the home's floor for its stream, the image it names is `image`, every side file is its hash and the release is in
    force at `now`. ManifestHomeError otherwise: a copy that is missing, half written, put back from before or not
    named by the attestation never reads as the default terms. An image that reads an evidence field with no manifest
    is refused too, since only a manifest may bind its information point (Q9)."""
    from prismpath.onion import home as onion_home
    witness = read_floor(home)                     # ManifestHomeError when it is there and does not verify
    if witness is not None and not (Path(home) / onion_home.ATTESTATION_FILE).is_file():
        raise ManifestHomeError("the home has held a policy manifest and holds no attestation of its policy; run "
                                "`prismpath agent init --policy NAME.policy.md` again")
    try:
        attested, generation = onion_home.attested_state(home)
    except (onion_home.AgentError, OSError) as error:
        raise ManifestHomeError(f"the home's attestation does not verify ({error})") from None
    if witness is None and (attested or generation != 1):
        raise ManifestHomeError("the home's attestation goes with a manifest floor and the home holds no signed floor; "
                                "run `prismpath agent init --policy NAME.policy.md` again")
    if witness is not None and generation != witness.generation:
        raise ManifestHomeError(f"the home's attestation is of generation {generation} and its signed floor of "
                                f"{witness.generation}, so one of them is from another time; run `prismpath agent init "
                                f"--policy NAME.policy.md` again")
    if witness is not None and attested != witness.current:
        raise ManifestHomeError("the home's attestation is not the one its signed floor says is in force (an "
                                "attestation from before, or one half written); run `prismpath agent init --policy "
                                "NAME.policy.md` again")
    from prismpath.agent import home_witness
    home_witness.check_cached(home, generation, witness is not None)
    path = recorded_path(home)
    if path is None:
        if attested:
            raise ManifestHomeError("the home's attestation names a policy manifest and the home holds no copy of it; "
                                    "run `prismpath agent init --policy NAME.policy.md` again")
        if implied_information_points(image):
            raise ManifestHomeError("the recorded policy reads an evidence field and the home recorded no manifest that "
                                    "names its point; record it with `prismpath agent init --policy NAME.policy.md`")
        return DEFAULT
    if not attested:
        raise ManifestHomeError("the home holds a policy manifest its attestation does not name; run `prismpath agent "
                                "init --policy NAME.policy.md` again")
    from prismpath.hotswap import flow_authority
    from prismpath.kernel import policy_manifest
    _priv, pub = _authority(home)
    ok, reasons, signed = flow_authority.verify_flow(str(path), [pub])
    if not ok:
        raise ManifestHomeError(f"the recorded manifest's signature does not hold ({', '.join(reasons)})")
    try:
        manifest = policy_manifest.parse(path.read_text(encoding="utf-8"), path.name)
    except (OSError, UnicodeDecodeError, policy_manifest.ManifestError) as error:
        raise ManifestHomeError(f"the recorded manifest does not read ({type(error).__name__})") from None
    if signed.get("flow_sha256") != manifest.sha256:
        raise ManifestHomeError("the recorded manifest is not the text its signature covers")
    if manifest.sha256 != attested:
        raise ManifestHomeError("the recorded manifest is not the one the home's attestation names (a copy from before, "
                                "or one half written); run `prismpath agent init --policy NAME.policy.md` again")
    if witness.streams.get(manifest.stream, 0) != manifest.seq:
        raise ManifestHomeError(f"the recorded manifest is seq {manifest.seq} of {manifest.stream}, and the home's signed "
                                f"floor records seq {witness.streams.get(manifest.stream, 0)} for it, so it is a copy from "
                                f"before or one half written")
    if manifest.image_sha256 != _sha256(_bare(image)):
        raise ManifestHomeError("the recorded manifest names another image than the recorded policy; run "
                                "`prismpath agent init --policy` again")
    end = policy_manifest.expiry(manifest, signed_time(signed))
    now = int(time.time()) if now is None else now
    if end is None or now >= end or (manifest.not_before is not None and now < manifest.not_before):
        raise ManifestHomeError("the recorded manifest is not in force now (its release ended or has not begun); "
                                "sign a new release and run `prismpath agent init --policy` again")
    files = {}
    for key, ref in manifest.files.items():
        data = read_beside(path.parent, ref.path)
        if data is None or _sha256(data) != ref.sha256:
            raise ManifestHomeError(f"the recorded manifest's {ref.path} is not the file its hash says")
        files[key] = data
    try:
        terms = terms_of(manifest, files, image)
    except Exception as error:   # noqa: BLE001 - a side file that does not read is a manifest that does not verify
        raise ManifestHomeError(f"the recorded manifest's terms do not read ({error})") from None
    return Terms(**{**terms.__dict__, "path": str(path)})


def signed_time(signed) -> Optional[int]:
    """Unix seconds of a verified flow manifest's `created`, or None when it is not a time."""
    from datetime import datetime, timezone
    try:
        moment = datetime.fromisoformat(str((signed or {}).get("created")))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return int(moment.timestamp())


def read_beside(directory: Path, name: str, limit: int = 16 * 1024 * 1024) -> Optional[bytes]:
    """The bytes of the regular file `name` under `directory`, None when it is not there, resolves outside the
    directory, is a link at its last part or is larger than `limit`."""
    import stat
    root = os.path.realpath(directory)
    full = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, full]) != root:
        return None
    try:
        descriptor = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > limit:
            return None
        return handle.read(limit + 1)


def check_home(home: Path, image: bytes) -> Terms:
    """The check the hook runs on every call, for a decider that loaded its policy once (the MCP proxy, the egress gate
    of `agent run`): the home's keys and attestation (`onion.home.load_checked`), the recorded policy is still `image`,
    and its terms (`terms`). ManifestHomeError or AgentError otherwise, which the decider answers with a refusal."""
    from prismpath.onion import home as onion_home
    policy = onion_home.load_checked(home)
    if policy.image != _bare(image):
        raise ManifestHomeError("the home recorded another policy since this run began, and one run is decided by one "
                                "policy")
    return terms(home, policy.image)


def unverified_terms(home: Path) -> Optional[Terms]:
    """The terms the recorded copy states, read without verifying it, for `init` to say what a new policy loosens
    against a manifest that no longer verifies; None when the copy does not read at all."""
    from prismpath.kernel import policy_manifest
    from prismpath.onion import home as onion_home
    try:
        path = recorded_path(home)
        if path is None:
            return None
        manifest = policy_manifest.parse(path.read_text(encoding="utf-8"), path.name)
        files = {key: read_beside(path.parent, ref.path) for key, ref in manifest.files.items()}
        image = (Path(home) / onion_home.POLICY_FILE).read_bytes()
        return terms_of(manifest, {k: v for k, v in files.items() if v is not None}, image)
    except Exception:   # noqa: BLE001 - a copy that does not read states nothing that can be compared
        return None


def terms(home: Path, image: bytes) -> Terms:
    """The terms the home decides `image` under: a home that follows a stream runs `DEFAULT` with the information points its image
    implies (its release carries the rest in its artifacts), a home that holds its key its recorded manifest's."""
    from prismpath.onion import home as onion_home
    if onion_home.is_distributed(home):
        return Terms(information_points=implied_information_points(image))
    return recorded(home, image)


def _bare(image: bytes) -> bytes:
    """An image's canonical bytes without the final line feed a file of it may hold, as `Policy` reads it."""
    return image[:-1] if image.endswith(b"\n") else image


def _sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------------------------- `agent zones set`
def write_zones(home: Path, image: bytes, names: List[str], before_write=None) -> Path:
    """`agent zones set` in a home that recorded a manifest: verify the recorded copy (`recorded`), then build a new
    copy beside it with the protected names as its zone file (an `agent.zones` body, `kinds.ZONES_FORMAT`) and their
    path and hash in its text, keep the release's end (a copy that counted `valid_days` from its signing writes that
    end as `policy.expires`, so signing again does not start a new window), sign it with the home's authority key at its
    own `policy.seq`, write the attestation naming it, and put it in place (`install`). Returns the copy's path.

    A home that names a witness reports the new generation and its floor before anything of the home is written, and
    nothing is written when the witness does not take it. `before_write` is called then, after the witness has, for
    the caller's own write that must not happen first (the zone file's signing)."""
    import tempfile
    from prismpath import canon
    from prismpath.distribution import kinds
    from prismpath.hotswap import flow_authority
    from prismpath.kernel import policy_manifest
    recorded(home, image)                                    # never sign again a copy that does not verify
    path = recorded_path(home)
    assert path is not None
    priv, pub = _authority(home)
    text = path.read_text(encoding="utf-8")
    manifest = policy_manifest.parse(text, path.name)
    signed = flow_authority.read_manifest(str(path))
    end = policy_manifest.expiry(manifest, signed_time(signed))
    body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT,
                               "protected": sorted(set(names))})
    kinds.read_zones(body)
    zone_path = manifest.files["zones"].path if "zones" in manifest.files else "zones.dist.json"
    lines = text.split("\n")
    keys = {"zones": f"policy.zones: {zone_path}", "zones_sha256": f"policy.zones_sha256: {_sha256(body)}"}
    if "valid_days" in manifest.lines:
        lines[manifest.lines["valid_days"] - 1] = f"policy.expires: {end}"
    for key, line in keys.items():
        at = manifest.lines.get(key)
        if at:
            lines[at - 1] = line
        else:
            lines.insert(lines.index("---", 1), line)
    new_text = "\n".join(lines)
    new = policy_manifest.parse(new_text, path.name)          # still a manifest
    if policy_manifest.expiry(new, None) != end:
        raise ManifestHomeError("the new copy would not keep the release's end")
    staging = Path(tempfile.mkdtemp(prefix=MANIFEST_DIR + ".", dir=home))
    try:
        os.chmod(staging, 0o700)
        for item in path.parent.iterdir():
            if item.name.endswith((".manifest.json", ".manifest.sig")):
                continue
            target = staging / item.name
            shutil.copytree(item, target) if item.is_dir() else shutil.copy2(item, target)
        (staging / zone_path).parent.mkdir(parents=True, exist_ok=True)
        (staging / zone_path).write_bytes(body)
        (staging / path.name).write_text(new_text, encoding="utf-8")
        flow_authority.sign_flow(str(staging / path.name), manifest.seq, priv, pub)
        held = read_floor(home)
        generation = next_generation(held)
        accepted = held.accepted_loosening if held is not None else ()
        _planned, floor_bytes = floor_document(home, new.sha256, generation, new.stream, new.seq, held, accepted)
        from prismpath.agent import home_witness
        from prismpath.ledgers import home_generation
        try:
            home_witness.report(home, generation, home_generation.floor_sha256(floor_bytes))
        except home_witness.HomeWitnessError as error:
            raise ManifestHomeError(str(error)) from None
        if before_write is not None:
            before_write()
        attest(home, image, new.sha256, generation)
        final = install(home, staging)
        write_floor(home, new.sha256, generation, new.stream, new.seq, held,
                    accepted_loosening=accepted)   # the copy from before is refused
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    return final / path.name
