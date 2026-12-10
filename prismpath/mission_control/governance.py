# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The decision on every console action that changes something, made by the decision core before the action is taken.

Scope follows the resource. A console action that changes a sprint, a waiting run, a flow document or a routing lock
reaches a resource PrismPath governs, so the core decides it as the gateway decides a request: the action is read into
a reading, the console's policy decides the reading through the onion's governor (`prismpath.onion.governor`), and
the receipt of that decision is appended to the console's run before anything else happens. `governed` then records
the intent with the receipt it names, runs the effect and records the result (`audit.audited`). A read only view
changes nothing and is not decided.

The policy is the starter image shipped beside this module, `console_policy/console.core.json`, compiled from
`console_policy/console.rules.md`. The console has no home of keys and no stream to follow, so the image is the one
the installed package carries and its integrity is the package's. It allows each action in `GOVERNED_ACTIONS` from
the interface that offers it and refuses everything else with `route:no-matching-edge`, the core's cause for a
reading no rule routes. An action this module does not list is outside the policy's reading domain and is refused
with `policy:out-of-domain`.

Fail closed. A policy that does not load, a run that does not open, a decision that fails, a receipt that is not
durable, a refusal and an escalation all answer 403 and the effect never runs. An escalation is answered as a refusal
because the operator asking is the person an escalation would ask, and the console has no second person to hold the
action for. Each refusal is one audit event under the action's name with `.refused` appended.

The receipts are a run of their own (`prismpath.ledgers.run_store`) in `console_runs` beside the console's audit log,
one run for each console process and policy image. The run is not sealed, since the console holds no instance key of
its own. The audit log's intent names each receipt by its run, its index and the sha256 of its reading.
"""
import hashlib
import os
import threading
import time
import uuid
from contextlib import contextmanager

from fastapi import HTTPException

from . import audit
from .evidence import REFUSAL_SUFFIX       # the trail counts an event under this suffix as a refusal, apart

#: every console action that changes something, with the one interface that offers it. This is the authority for the
#: list. The policy source names the same pairs, and `test_the_console_policy_allows_exactly_the_governed_actions`
#: holds the two together.
GOVERNED_ACTIONS = {
    "sprint.start": "operating", "sprint.select": "operating", "sprint.auto": "operating",
    "sprint.stop": "operating", "sprint.pause": "operating", "sprint.resume": "operating",
    "queue.decide": "operating", "queue.event": "operating", "quality.lock": "operating",
    "file.edit": "authoring", "author.scaffold": "authoring",
}
READING_VERSION = 1
RUNS_DIRECTORY = "console_runs"
POLICY_DIRECTORY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "console_policy")
POLICY_SOURCE_PATH = os.path.join(POLICY_DIRECTORY, "console.rules.md")
POLICY_IMAGE_PATH = os.path.join(POLICY_DIRECTORY, "console.core.json")
#: the part of a run's session id that names this console process; the run adds the policy image's digest
PROCESS_SESSION = f"console-{time.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
#: the loaded policy, or None until the first action loads it. Reach it as `governance.POLICY`, so a test or an
#: embedder that sets another policy is seen by every action.
POLICY = None
_APPEND_LOCK = threading.Lock()     # the console's routes run on a thread pool and share one run


class ConsoleActionRefused(HTTPException):
    """The decision core did not allow a console action, or could not decide it, so the effect did not run."""

    def __init__(self, detail: str, outcome):
        super().__init__(status_code=403, detail=detail)
        self.outcome = outcome


def reading_domain():
    """The values each field of a console reading takes: the governed actions and the console's interfaces."""
    from prismpath.kernel.domain import ReadingDomain
    return ReadingDomain(name="console", categories={"action": tuple(GOVERNED_ACTIONS), "interface": audit.INTERFACES})


def load_policy(path: str = POLICY_IMAGE_PATH):
    """The policy of the compiled image at `path`, checked by the core against the console's reading domain."""
    from prismpath.kernel.decision import Policy
    with open(path, "rb") as image_file:
        return Policy(image_file.read(), reading_domain())


def current_policy():
    """The policy every action is decided with, loaded on first use. Raises when it does not load."""
    global POLICY
    if POLICY is None:
        POLICY = load_policy(POLICY_IMAGE_PATH)
    return POLICY


def runs_root() -> str:
    """Where the console's receipts are kept, beside the audit log the intents are written to."""
    return os.path.join(os.path.dirname(os.path.abspath(audit.LOG.path)), RUNS_DIRECTORY)


def run_session(policy) -> str:
    """The run of this console process under `policy`. One run is decided by one policy image."""
    return f"{PROCESS_SESSION}-{hashlib.sha256(policy.image).hexdigest()[:12]}"


def interface_of(actor: str) -> str:
    """The interface an actor `console/<interface>/<fingerprint>` names, or an empty string when it names none."""
    parts = actor.split("/")
    return parts[1] if len(parts) == 3 and parts[0] == "console" else ""


def decide(action: str, actor: str):
    """The governor's outcome on `action` asked by `actor`, with its receipt written when one was decided, and the
    session of the run the receipt went to (None when no policy loaded)."""
    from prismpath.ledgers.run_store import RunStore
    from prismpath.onion.governor import Governor, refused
    try:
        policy = current_policy()
    except Exception as error:   # noqa: BLE001 - a console with no policy to decide with does nothing
        return refused(f"the console's policy could not be loaded ({type(error).__name__}: {error})", error), None
    reading = {"console_reading_version": READING_VERSION, "action": action, "interface": interface_of(actor)}
    session = run_session(policy)

    def journal():
        return RunStore(runs_root()).open(session, policy.image)
    return Governor(policy, journal, lock=_APPEND_LOCK).decide(reading, subject="console action"), session


def refusal_detail(outcome) -> str:
    """What the operator is told when the action did not run."""
    if outcome.failure:
        return f"refused: PrismPath could not decide this console action because {outcome.failure}, so it was not done"
    if outcome.kind == "escalate":
        return (f"refused: the console's policy holds this action for a person ({outcome.cause}), and the console has "
                f"no one else to ask, so it was not done")
    return f"refused: the console's policy does not allow this action ({outcome.cause}), so it was not done"


def receipt_of(outcome, session: str) -> dict:
    """The receipt an allowed action's intent names: its run, its index in that run's journal and the digest of the
    reading it decided."""
    return {"run": session, "index": outcome.receipt, "reading_sha256": hashlib.sha256(outcome.reading).hexdigest()}


@contextmanager
def governed(action: str, data, actor: str):
    """Decide `action` and write its receipt, then record its intent, run the block and record its result. The block
    is never entered unless the core allowed the action and its receipt is durable. A refusal is recorded as one audit
    event and raised as `ConsoleActionRefused`."""
    outcome, session = decide(action, actor)
    if outcome.kind != "allow" or outcome.receipt is None:
        audit.record(action + REFUSAL_SUFFIX, {"request": data, "decision": outcome.kind, "cause": outcome.cause,
                                               "run": session, "receipt": outcome.receipt,
                                               "failure": outcome.failure}, actor)
        raise ConsoleActionRefused(refusal_detail(outcome), outcome)
    intent = dict(data, receipt=receipt_of(outcome, session))
    with audit.audited(action, intent, actor) as result:
        yield result
