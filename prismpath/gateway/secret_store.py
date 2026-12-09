# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The secrets a gateway attaches for an agent, held in the gateway's own home and never in a workspace
(spec-policy-distribution.md, section 13.3).

    <home>/secrets.json   {"format": "prismpath.gateway-secrets/1", "secrets": {"admin_token": "Bearer ..."}}

The file is a regular file, not a link, owned by the user the gateway runs as, with no permission for its group or
anyone else (mode 0600 or narrower), in a home directory that user owns and no one else can write. Each name is a
secret name of the binding and each value one printable ASCII header value. The store is read when the gateway
starts and when it is told to read it again (`load`, SIGHUP to `prismpath gateway`), never per request. A store
that does not read holds nothing, and `failure` says why: a request whose route class needs a secret is then
refused. A value is read out only to attach it to a request the gateway allowed (`value`).
"""
from __future__ import annotations

import json
import os
import re
import stat
import threading
from pathlib import Path
from typing import Dict, Optional

FILE = "secrets.json"
FORMAT = "prismpath.gateway-secrets/1"
MAX_BYTES = 256 * 1024
MAX_VALUE = 8192

_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_VALUE = re.compile(r"[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?")


class SecretStore:
    """The secrets of one gateway home."""

    def __init__(self, home):
        self.home = Path(home)
        self.path = self.home / FILE
        self._values: Dict[str, str] = {}
        self.failure: Optional[str] = None
        self._lock = threading.Lock()
        self.load()

    def load(self) -> Optional[str]:
        """Read the store again. None when it read, else why it did not, and then it holds nothing."""
        try:
            values = self._read()
            failure = None
        except (OSError, ValueError) as error:
            values, failure = {}, f"the secret store {self.path} cannot be read ({error})"
        with self._lock:
            self._values, self.failure = values, failure
        return failure

    def _read(self) -> Dict[str, str]:
        uid = os.geteuid()
        home = os.lstat(self.home)
        if not stat.S_ISDIR(home.st_mode) or home.st_uid != uid or home.st_mode & 0o022:
            raise ValueError("the gateway home is not a directory the gateway's user owns and only it can write")
        fd = os.open(str(self.path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("it is not a regular file")
            if info.st_uid != uid:
                raise ValueError("it is not owned by the user the gateway runs as")
            if info.st_mode & 0o077:
                raise ValueError(f"its mode is {stat.S_IMODE(info.st_mode):o}, and it must be 600 or narrower")
            if info.st_size > MAX_BYTES:
                raise ValueError(f"it is over {MAX_BYTES} bytes")
            with os.fdopen(os.dup(fd), "rb") as handle:
                raw = handle.read(MAX_BYTES + 1)
        finally:
            os.close(fd)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("it is not JSON") from None
        if not isinstance(doc, dict) or set(doc) != {"format", "secrets"} or doc["format"] != FORMAT \
                or not isinstance(doc["secrets"], dict):
            raise ValueError(f'it is not {{"format": "{FORMAT}", "secrets": {{NAME: VALUE}}}}')
        out: Dict[str, str] = {}
        for name, value in doc["secrets"].items():
            if not _NAME.fullmatch(name):
                raise ValueError(f"{name!r} is not a secret name")
            if not isinstance(value, str) or len(value) > MAX_VALUE or not _VALUE.fullmatch(value):
                raise ValueError(f"the value of {name} is not one printable ASCII header value")
            out[name] = value
        return out

    def has(self, name: str) -> bool:
        with self._lock:
            return name in self._values

    def value(self, name: str) -> str:
        """The value of a secret, for attaching it to an allowed request. KeyError when the store does not hold it."""
        with self._lock:
            return self._values[name]


def write(home, secrets: Dict[str, str]) -> Path:
    """Write a store of these secrets into `home`, mode 0600, replacing any there. For an operator and for tests."""
    path = Path(home) / FILE
    data = json.dumps({"format": FORMAT, "secrets": dict(secrets)}, sort_keys=True).encode("utf-8")
    tmp = path.with_name(FILE + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return path
