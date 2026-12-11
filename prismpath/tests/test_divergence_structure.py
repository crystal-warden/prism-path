# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The rows of DIVERGENCES.md that say Rust has less than Python, or holds a thing another way, where the
difference is in what the crate offers and not in an answer a corpus can record. Each test holds the Python side
by running it and the Rust side by reading the crate's source, so a change that closes or widens the difference
fails here and the row is revised with it."""
import re
from pathlib import Path

from prismpath.tests._repo import REPO_ROOT, repo_file

CRATE = "prismpath-hotswap-rs/src"


def _source(*parts: str) -> str:
    return repo_file(CRATE, *parts).read_text(encoding="utf-8")


def _crate_sources() -> str:
    root = repo_file(CRATE)
    return "\n".join(path.read_text(encoding="utf-8") for path in sorted(Path(root).rglob("*.rs")))


def test_the_rust_host_has_no_anchor_attestations_but_has_the_merkle_root_and_proofs():
    from prismpath.hotswap.policy_host import PolicyHost
    assert hasattr(PolicyHost, "anchor_attestations")
    assert not re.search(r"\bfn anchor_attestations\b", _crate_sources())
    assert re.search(r"\bpub fn merkle_root\b", _source("host.rs"))
    assert re.search(r"\bpub fn verify_leaf\b", _source("merkle.rs"))


def test_the_rust_crate_has_no_ots_witness_service_or_run_wide_intoto_function():
    from prismpath.ledgers import ledger_ots, witness_service
    assert callable(ledger_ots.anchor) and callable(ledger_ots.upgrade) and callable(witness_service.ask_head)
    crate = _crate_sources()
    for name in ("anchor", "upgrade", "ask_head", "rfc3161_request"):
        assert not re.search(rf"\bpub fn {name}\b", crate), name


def test_the_guard_folds_a_lone_surrogate_in_python_and_the_rust_guard_takes_str_only():
    from prismpath.safety import guard
    assert len(guard.normalize("a\ud800b")) == 3
    signature = re.search(r"pub fn normalize\(([^)]*)\)", repo_file("prismpath-rs/src/guard/normalize.rs").read_text(encoding="utf-8"))
    assert signature and signature.group(1).strip() == "text: &str"


def test_the_context_cloud_adapter_is_built_only_where_the_sandbox_exists():
    from prismpath.agent import zones
    assert not re.search(r"sys\.platform\s*[=!]=\s*[\"']linux", Path(zones.__file__).read_text(encoding="utf-8"))
    rust = _source("agent", "zones.rs")
    assert '#[cfg(target_os = "linux")]' in rust
    assert re.search(r"(?s)#\[cfg\(not\(target_os = \"linux\"\)\)\]|#\[cfg\(not\(unix\)\)\]|else\s*\{[^}]*None", rust)


def test_the_rust_adapter_keeps_no_process_wide_table_of_protected_files():
    adapter = _source("agent", "contextcloud", "mod.rs")
    assert not re.search(r"\b(static\s+\w+\s*:\s*\w*(Mutex|OnceLock|LazyLock|RwLock)|thread_local!|lazy_static!)", adapter)
    from prismpath.information import contextcloud
    assert isinstance(contextcloud._PROTECTED_FILES, dict)


def test_the_rust_adapter_looks_for_the_program_on_a_default_path_and_writes_no_profile_cache():
    rust = _source("agent", "zones.rs")
    assert '"/bin:/usr/bin"' in rust
    assert re.search(r"fn profile_writes_host\(image: &\[u8\]\) -> bool", rust), "the profile is compiled from the image alone"
    assert '"profiles"' not in rust
    import inspect
    from prismpath.agent import zones
    assert list(inspect.signature(zones.profile_writes_host).parameters) == ["home", "policy_image"]
