# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A unix socket upstream the gateway can check is reachable only by the gateway.

    prismpath gateway --upstream unix:/home/service/run/service.sock

A TCP upstream cannot be checked this way, since any process that can reach the address meets the service directly.
A socket is reached through the file system, so the file system says who can open it. `refusal_reason` answers why a
socket is not private to the gateway's user, or None when it is. The gateway asks at startup and again before every
request it forwards, because a socket and its directories can change while it runs.

The socket must be a socket and not a link, since a link can be pointed at a service the gateway does not own. The
gateway's own user must own it. Neither it nor any directory above it, to the root, may be writable by a group or by
others, because whoever can write the directory can replace the socket with another. A directory above the socket
must also belong to the gateway's user or to root, since its owner can rename entries inside it whatever its mode.
Finally the socket gives no group or other access, or its parent directory gives no group or other search, so nobody
else can open the socket.

A directory that others can write is accepted when it is sticky (as /tmp is), because a sticky directory lets only the
owner of an entry rename or delete it, and the checks above make that owner the gateway's user or root. Links in the
directories above the socket are followed and the directories they lead to are the ones checked. The check and the
connection are two steps, so a swap between them is not seen until the next request.
"""
from __future__ import annotations

import http.client
import os
import socket
import stat
from typing import Optional

SCHEME_PREFIX = "unix:"
GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH
GROUP_OR_OTHER_SEARCH = stat.S_IXGRP | stat.S_IXOTH
GROUP_OR_OTHER_ACCESS = stat.S_IRWXG | stat.S_IRWXO


def is_unix_upstream(upstream: str) -> bool:
    return upstream.startswith(SCHEME_PREFIX)


def socket_path(upstream: str) -> str:
    """The socket's path in `unix:/path`. Only an absolute path with no `..` names a socket the check can follow."""
    path = upstream[len(SCHEME_PREFIX):]
    if not os.path.isabs(path) or ".." in path.split("/") or "\0" in path:
        raise ValueError("a unix upstream is unix:/ABSOLUTE/PATH with no .. in it")
    return path


def gateway_uid() -> int:
    return os.geteuid()


def refusal_reason(path: str, uid: int) -> Optional[str]:
    """Why the socket at `path` is not reachable only by the user `uid`, or None when it is."""
    try:
        status = os.lstat(path)
    except OSError as exc:
        return f"the socket {path} cannot be examined ({exc.strerror})"
    if stat.S_ISLNK(status.st_mode):
        return f"the socket {path} is a link"
    if not stat.S_ISSOCK(status.st_mode):
        return f"{path} is not a socket"
    if status.st_uid != uid:
        return f"the socket {path} is owned by user {status.st_uid} and not by the gateway's user {uid}"
    if status.st_mode & GROUP_OR_OTHER_WRITE:
        return f"the socket {path} can be written by a group or others"
    parent = os.path.realpath(os.path.dirname(path))
    parent_status = os.lstat(parent)
    if status.st_mode & GROUP_OR_OTHER_ACCESS and parent_status.st_mode & GROUP_OR_OTHER_SEARCH:
        return (f"the socket {path} gives a group or others access and its directory {parent} lets them search it, "
                f"so another user can open it")
    return unsafe_directory(parent, uid)


def unsafe_directory(directory: str, uid: int) -> Optional[str]:
    """Why `directory` or one above it lets another user replace what is inside it, or None."""
    while True:
        try:
            status = os.lstat(directory)
        except OSError as exc:
            return f"the directory {directory} cannot be examined ({exc.strerror})"
        if not stat.S_ISDIR(status.st_mode):
            return f"{directory} is not a directory"
        if status.st_uid not in (uid, 0):
            return f"the directory {directory} is owned by user {status.st_uid}, who could replace the socket"
        if status.st_mode & GROUP_OR_OTHER_WRITE and not status.st_mode & stat.S_ISVTX:
            return f"the directory {directory} can be written by a group or others, who could replace the socket"
        above = os.path.dirname(directory)
        if above == directory:
            return None
        directory = above


class UnixConnection(http.client.HTTPConnection):
    """An HTTP connection to the unix socket at `path`."""

    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.socket_file = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_file)
        except BaseException:
            sock.close()
            raise
        self.sock = sock
