# prismpath-preflight

Will your events survive the Facet codec? One command, one report. The adoption gate for the Facet
wire: take a sample of real events and a policy flow, and report how each field fares under
quantization before anything is deployed.

**What it mirrors.** `prismpath/telemetry/preflight.py`, the Python reference tool, with the same
contract. This binary runs on the exact crates the Vector codec is built from
(`prismpath-telemetry-rs`, `prismpath-rs`), so what it reports is what the codec will do, by
construction.

**One documented difference, on purpose** (the other Rust differences are in `DIVERGENCES.md` at the repository root). The Rust value model coerces a non numeric string on a
numeric field to 0 where the Python reference errors; this tool surfaces that as its own finding.
Running both tools on one sample is a free differential test of the whole stack.

**Privacy audit.** `--privacy` adds the measured audit the Python tool writes: each field's reconstruction bound and, for a policy with more than one outcome at a node, how many joint input cells produce each route.

**The canary verifier.** `prismpath-canary-verify` is the Rust twin of `prismpath/telemetry/canary_verify.py`. It replays every raw event through the policy and compares the route with the route the decoded Facet leg carried, by position, by count and by distribution, with an optional strict mode on an event identity.

**What enforces it.** `tests/e2e.rs` runs the binary end to end including the string coercion
finding. `tests/test_corpus.rs` and `tests/test_canary_corpus.rs` replay the `preflight` and `canary` parts of `prismpath/telemetry/conformance/telemetry_tools.json`, so the exit status, the Markdown and the JSON are the Python tool's on every case. CI runs `cargo test` and `cargo clippy` with warnings as errors on every push.

**Where it fits.** Step 0 of the Vector integration (`integrations/README.md`, "will YOUR events
survive the codec"). Formerly published as `facet-preflight` (yanked): the `facet-*` prefix belongs
to the facet reflection ecosystem on crates.io, which is unrelated to the Facet wire.
