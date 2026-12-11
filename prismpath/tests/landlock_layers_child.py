# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Test support: the child entry point of a Landlock run with a layer of the confinement off.

It is run as `landlock_layers_child.py --landlock-child JOB` by `landlock_layers_support`, in place of the production
`sandbox_exec.py` child, which refuses any job that turns a layer off. It lives under the tests so the package has no
child that honours such a job."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))     # run under `python -I`, which puts nothing on sys.path

from prismpath.agent import landlock      # noqa: E402

SHELL = "/usr/bin/bash"


def main(job_text: str) -> None:
    job = json.loads(job_text)
    errfd = int(job["errfd"])
    try:
        os.set_inheritable(errfd, False)
        os.closerange(3, errfd)
        os.closerange(errfd + 1, 1 << 16)
        os.chdir(job["cwd"])
        rules = [landlock.Rule(path, int(access)) for path, access in job["rules"]]
        layers = {name: bool(on) for name, on in job["layers"].items()}
        if job["cgroup_procs"]:         # joined before the confinement, as the production child does
            with open(job["cgroup_procs"], "w", encoding="utf-8") as procs:
                procs.write("0")
        landlock._enforce_layers(rules, job["abi"], job["nproc"], layers)
        os.execve(SHELL, [SHELL, "-c", job["command"]], job["env"])
    except BaseException as exc:    # noqa: BLE001
        try:
            os.write(errfd, f"{type(exc).__name__}: {exc}".encode("utf-8", "replace")[:500])
        finally:
            os._exit(127)


if __name__ == "__main__" and len(sys.argv) == 3 and sys.argv[1] == "--landlock-child":
    main(sys.argv[2])
