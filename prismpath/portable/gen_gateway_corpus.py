# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze the gateway corpus: what the gateway reads and decides, as bytes in and a result out, so Python and Rust
replay one file (`prismpath/gateway/`, spec-policy-distribution.md section 13).

    python prismpath/portable/gen_gateway_corpus.py   ->  conformance/gateway.json

Every key comes from a fixed seed and every clock is a fixed number, so the Ed25519 and ECDSA signatures, the
certificates, the envelopes and the file are the same on every run. ECDSA signs deterministically (RFC 6979), and each
certificate has a fixed serial number. The sections, each a list of cases that hold what the Python reference gave:

  grants       the grant header of a request, read by a verifier of a home that holds its own authority key or one that
               follows a stream, to a state and the record the journal line keeps
  identity     SPIFFE IDs, identity maps and bundles, and the workload a client certificate header reads as
  agents       enrollments and bindings, the signature of a request read against them, and the broker's record
  kind         the gateway kind's readers, comparators and checks (`gateway.routes`, the identity artifacts, `policy.core`)
  target       the checks `prismpath policy compile --target gateway` makes of an image
  sessions     a scripted client and a scripted service through a gateway: each request, what the service saw, what the
               client got, and the run's journal bytes
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO))

from prismpath.portable.gateway_corpus_agents import agent_cases  # noqa: E402
from prismpath.portable.gateway_corpus_common import FORMAT, NOW  # noqa: E402
from prismpath.portable.gateway_corpus_grants import grant_cases  # noqa: E402
from prismpath.portable.gateway_corpus_identity import identity_cases  # noqa: E402
from prismpath.portable.gateway_corpus_kind import kind_cases  # noqa: E402
from prismpath.portable.gateway_corpus_sessions import session_cases  # noqa: E402

OUT = HERE / "conformance" / "gateway.json"


def main() -> None:
    corpus = {"format": FORMAT, "note": __doc__.split("\n\n")[0], "now": NOW,
              "python": ".".join(str(part) for part in sys.version_info[:3]),   # ipaddress spells some addresses by release
              "grants": grant_cases(), "identity": identity_cases(),
              "agents": agent_cases(), "sessions": session_cases()}
    corpus["kind"] = kind_cases(corpus["identity"], corpus["agents"])
    OUT.write_text(json.dumps(corpus, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    counts = {name: ({part: len(items) for part, items in section.items() if isinstance(items, list)} if isinstance(section, dict) else len(section))
              for name, section in corpus.items() if isinstance(section, (dict, list))}
    print(f"{OUT}: {counts}")


if __name__ == "__main__":
    main()
