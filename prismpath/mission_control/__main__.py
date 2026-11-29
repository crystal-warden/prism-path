# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""`python -m prismpath.mission_control [--read-only]` — the loopback command center.

The console binds loopback. MC_HOST naming any other address is refused unless MC_ALLOW_NON_LOOPBACK=1
is set as well, which prints a warning; even then the session guard serves only a loopback `Host`.
The launch writes this session's token to a file only its user can read. It prints a one time code in a
URL fragment and also writes an owner only HTML file that redirects to it, whose path it prints to open
(a URL passed to a browser as an argument is readable by every account). It prints a line when the code
is used and a warning when it is presented again, and removes both files when the console stops.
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
    launch_file = session_module.write_launch_file(settings.state_dir, settings.port, session.code)

    def remove_launch_file():
        try:
            os.remove(launch_file)
        except OSError:
            pass

    def say(kind, **data):
        if kind == "exchanged":
            print(f"launch code used: session {data['tab']} opened. If you did not just open the console, stop it.",
                  flush=True)
            remove_launch_file()
        else:
            print("WARNING: the launch code was presented a second time, so someone else held it. Every tab "
                  "session was dropped. Stop the console and start it again.", file=sys.stderr, flush=True)
    session.add_observer(say)
    for line in session_module.startup_lines(settings, session, token_path, core.audit.LOG, launch_file):
        print(line, flush=True)

    def remove_token_file():
        remove_launch_file()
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
