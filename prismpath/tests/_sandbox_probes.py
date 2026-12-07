# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Module-level probes for the sandbox behavioral test — they must be importable by dotted path so
they can cross into the bwrap subprocess (a lambda/closure cannot)."""


def ok(node, instruction, state):
    return {"v": 1, "text": "ok"}


def hog_memory(node, instruction, state):
    block = bytearray(900 * 1024 * 1024)   # 900 MB — exceeds a modest mem_mb envelope
    return {"len": len(block)}


def sleep_long(node, instruction, state):
    import time
    time.sleep(30)
    return {"text": "slept"}


def open_socket(node, instruction, state):
    import socket
    probe_socket = socket.socket()
    probe_socket.settimeout(3)
    probe_socket.connect(("1.1.1.1", 80))         # unreachable inside an unshared net namespace
    probe_socket.close()
    return {"text": "connected"}


def write_file(node, instruction, state):
    """Write `state['target']` — used to prove filesystem containment: blocked on the read-only root,
    ephemeral under /tmp's tmpfs, persistent only inside an explicit rw scratch bind."""
    with open(state["target"], "w") as target_file:
        target_file.write("sandbox-was-here")
    return {"text": "wrote", "path": state["target"]}


def read_proc_environs(node, instruction, state):
    """Read `/proc/1/environ` via `tr` and every readable `/proc/*/environ` inside the sandbox."""
    import os
    import subprocess

    proc1 = subprocess.run(["/usr/bin/bash", "-c", 'tr "\\0" "\\n" < /proc/1/environ'],
                           capture_output=True, text=True, check=True)
    all_proc = {}
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open(f"/proc/{entry}/environ", "rb") as handle:
                    all_proc[entry] = handle.read().decode("utf-8", "replace")
            except OSError:
                pass
    return {"proc1": proc1.stdout, "all_proc": all_proc, "env": dict(os.environ)}
