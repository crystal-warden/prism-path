# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""`python -m prismpath.mission_control [--read-only]` — the loopback command center.

The console binds loopback. MC_HOST naming any other address is refused unless MC_ALLOW_NON_LOOPBACK=1
is set as well, which prints a warning; even then the session guard serves only a loopback `Host`.
The launch writes this session's token to a file only its user can read, prints a URL that carries the
token (opening it gives the browser the session cookie) and removes the file when the console stops.
"""
import argparse
import os
import signal
import sys

try:
    import uvicorn

    from . import core
    from . import session as session_module
    from .app import create_app
except ImportError as exc:
    from prismpath import extras
    missing = extras.from_exception(exc)
    if missing is None:
        raise
    sys.exit(f"prismpath mission_control: {missing.install}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m prismpath.mission_control",
                                     description="The PrismPath Mission Control console, on loopback.")
    parser.add_argument("--read-only", action="store_true",
                        help="mount no route that controls a sprint or writes a file (also MC_READ_ONLY=1)")
    args = parser.parse_args(argv)
    from prismpath import kinds_builtin
    kinds_builtin.load()                                 # every built in target kind, for the views that read a home
    settings = core.SETTINGS
    if args.read_only:
        settings.read_only = True
    warning = session_module.check_bind_host(settings.host)
    if warning:
        print(warning, file=sys.stderr, flush=True)
    session = session_module.Session.mint()
    application = create_app(read_only=settings.read_only, session=session)
    core.follow_active_sprint(core.STATE)                # the event stream keeps following from here
    token_path = session.write_token_file(settings.state_dir, settings.port)
    for line in session_module.startup_lines(settings, session, token_path, core.audit.LOG):
        print(line, flush=True)
    def remove_token_file():
        try:
            if session_module.read_token_file(settings.state_dir, settings.port) == session.token:
                os.remove(token_path)
        except OSError:
            pass

    # uvicorn re-raises the signal that stopped it once it has shut down, under the handler that was
    # installed before it started, so the token file is removed from that handler as well as on return.
    def stop_on_signal(signum, _frame):
        remove_token_file()
        signal.signal(signum, signal.SIG_DFL)
        signal.raise_signal(signum)

    for stopping in (signal.SIGINT, signal.SIGTERM):
        signal.signal(stopping, stop_on_signal)
    try:
        uvicorn.run(application, host=settings.host, port=settings.port, log_level="warning")
    finally:
        remove_token_file()


if __name__ == "__main__":
    main()
