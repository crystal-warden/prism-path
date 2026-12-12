#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The word scan of the product export: no exported path or content may hold a word that belongs to
another product, to the owner's machines or to the research repository's private working notes.

The Context Cloud product once shipped another product's code and a personal path hidden inside gzip
fixtures, because nothing read inside them. This scan reads every exported file's path and bytes. Text is
scanned as text. A gzip, zip or tar file (found by its magic bytes, whatever its name) is opened and each
member scanned the same way, nested to a fixed depth. A binary file is scanned through its printable
strings. A compressed file that cannot be read, or that unpacks past the size limit, is a finding and not a
skip, so a damaged or bomb shaped file cannot hide a word.

A hit that is legitimate (a test of the scan itself, a documented Context Cloud integration) is listed in
`tools/export_word_scan_allowlist.txt` as `path | word | reason`. The path is the exported file, whatever
member of it held the word. Every line must still match a hit, so a line left behind after the word was
removed fails the export instead of silently widening what is allowed.

The words are matched by pattern, never by the private value: a machine's address is caught by the shape
of an address in a private range, and the names of the owner's machines are caught by the host name.
"""
import bz2
import gzip
import io
import lzma
import re
import tarfile
import zipfile
from pathlib import Path

ALLOWLIST_PATH = "tools/export_word_scan_allowlist.txt"

# One label per forbidden word. The label is what an allowlist line names and what a finding reports.
FORBIDDEN_WORDS = {
    "journeyman": re.compile(r"journeyman", re.IGNORECASE),
    "learner": re.compile(r"learner", re.IGNORECASE),
    "lesson": re.compile(r"lesson", re.IGNORECASE),
    "qdesk": re.compile(r"qdesk", re.IGNORECASE),
    # Context Cloud's public package name is allowed everywhere. Its private working names are not.
    "contextcloud-internal": re.compile(r"cc-(?:gate|baseline|final|freethread|overlay)[a-z0-9_-]*|north-star",
                                        re.IGNORECASE),
    "home-path": re.compile(r"/home/[A-Za-z0-9_.-]+"),
    "users-path": re.compile(r"/Users/[A-Za-z0-9_.-]+"),
    "cwprojects": re.compile(r"cwprojects", re.IGNORECASE),
    "cwadmin": re.compile(r"cwadmin", re.IGNORECASE),
    # The owner's machines: the host names, and any address in the private ranges they live in. The shape
    # is matched, so the private values are never written here.
    "host-name": re.compile(r"\b(?:gx10|protectli|home-main|mac-mini)\b", re.IGNORECASE),
    "private-address": re.compile(
        r"\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))"
        r"\.\d{1,3}\.\d{1,3}\b"),
    "backlog-id": re.compile(r"\bB-\d{4}\b"),
    # PrismPath speaks of the owner of a deployment's zones and policy, so that role is not a leak. What is a
    # leak is the maintainer's own rulings and answers, which no adopter has any use for.
    "the-owner": re.compile(
        r"\bthe owner(?:'s)? (?:decision|ruling|decided|chose|ruled|answered|approved|go)\b|\bowner decision\b",
        re.IGNORECASE),
}

NESTING_LIMIT = 4                       # an archive inside an archive inside an archive and so on
SIZE_LIMIT = 256 * 1024 * 1024          # bytes one archive may unpack to before it counts as a bomb
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{4,}")
BINARY_PROBE = 8192


class UnreadableArchive(Exception):
    """A file that announced itself as compressed but could not be read within the limits."""


def _read_limited(stream):
    data = stream.read(SIZE_LIMIT + 1)
    if len(data) > SIZE_LIMIT:
        raise UnreadableArchive("unpacks past the size limit")
    return data


def _members(data):
    """(member name, bytes) for each member when data is a gzip, bz2, xz, zip or tar file, else None."""
    try:
        if data[:2] == b"\x1f\x8b":
            return [("", _read_limited(gzip.GzipFile(fileobj=io.BytesIO(data))))]
        if data[:3] == b"BZh":
            return [("", _read_limited(bz2.BZ2File(io.BytesIO(data))))]
        if data[:6] == b"\xfd7zXZ\x00":
            return [("", _read_limited(lzma.LZMAFile(io.BytesIO(data))))]
        if data[:4] == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if sum(info.file_size for info in archive.infolist()) > SIZE_LIMIT:
                    raise UnreadableArchive("unpacks past the size limit")
                return [(info.filename, archive.read(info)) for info in archive.infolist() if not info.is_dir()]
        if data[257:262] == b"ustar":
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                found = [(member.name, member) for member in archive.getmembers() if member.isfile()]
                if sum(member.size for _, member in found) > SIZE_LIMIT:
                    raise UnreadableArchive("unpacks past the size limit")
                return [(name, archive.extractfile(member).read()) for name, member in found]
    except UnreadableArchive:
        raise
    except Exception as error:
        raise UnreadableArchive(f"cannot be read ({type(error).__name__})") from error
    return None


def _as_text(data):
    """The text to match in data: the whole file when it is text, its printable strings when it is binary."""
    if b"\x00" not in data[:BINARY_PROBE]:
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            pass
    return "\n".join(run.decode("ascii") for run in PRINTABLE_RUN.findall(data))


def words_in(text):
    """The labels of every forbidden word in text."""
    return {label for label, pattern in FORBIDDEN_WORDS.items() if pattern.search(text)}


def scan_bytes(data, depth=0):
    """{label: where} for one file's bytes, where naming the archive member the word was inside, if any."""
    found = {}
    try:
        members = _members(data)
    except UnreadableArchive as error:
        return {"unreadable-archive": str(error)}
    if members is None:
        return {label: "" for label in words_in(_as_text(data))}
    if depth >= NESTING_LIMIT:
        return {"unreadable-archive": "nested too deeply"}
    for name, member_data in members:
        for label in words_in(name):
            found.setdefault(label, name)
        for label, where in scan_bytes(member_data, depth + 1).items():
            found.setdefault(label, "/".join(part for part in (name, where) if part))
    return found


def scan_tree(contents):
    """{(path, label): where} for every forbidden word in the exported {path: bytes}, paths included."""
    hits = {}
    for path, data in contents.items():
        for label in words_in(path):
            hits[(path, label)] = "the path"
        for label, where in scan_bytes(data).items():
            hits.setdefault((path, label), where)
    return hits


def parse_allowlist(text):
    """{(path, label): reason} from `path | word | reason` lines. A malformed line or a missing reason is an error."""
    allowed = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("|", 2)]
        if len(parts) != 3 or not all(parts):
            raise ValueError(f"allowlist line {number} is not `path | word | reason`: {line!r}")
        label = parts[1]
        if label not in FORBIDDEN_WORDS:
            raise ValueError(f"allowlist line {number} names {label!r}, which is not a scanned word")
        if (parts[0], label) in allowed:
            raise ValueError(f"allowlist line {number} repeats {parts[0]} | {label}")
        allowed[(parts[0], label)] = parts[2]
    return allowed


def findings(contents, allowlist_text):
    """Every problem with the export, as readable lines: hits not allowed and allowlist lines that match nothing."""
    allowed = parse_allowlist(allowlist_text)
    hits = scan_tree(contents)
    problems = [f"{path}: holds '{label}'" + (f" ({where})" if where else "")
                for (path, label), where in sorted(hits.items()) if (path, label) not in allowed]
    problems += [f"{ALLOWLIST_PATH}: stale line `{path} | {label}` matches nothing"
                 for (path, label) in sorted(allowed) if (path, label) not in hits]
    return problems


def check(contents, root):
    """The findings for the exported contents against the allowlist file in the source repository."""
    return findings(contents, (Path(root) / ALLOWLIST_PATH).read_text())
