# Rust lockfiles and minimum versions

The repository holds one Cargo workspace and three standalone crates, and a lockfile is committed
wherever a build has to be reproducible. The rule is one lockfile per build root, and no lockfile
anywhere else.

## The policy

| build root | what it builds | lockfile |
|---|---|---|
| `Cargo.toml` at the repository root | the workspace members `prismpath-rs`, `prismpath-telemetry-rs`, `prismpath-hotswap-rs` and `prismpath-preflight`, which the CI jobs and the cross language tests build together, and the preflight binary | `Cargo.lock`, committed |
| `prismpath-reflect-bindings` | a test harness that is its own workspace, since it pulls a release candidate of `facet` the members must not inherit | `prismpath-reflect-bindings/Cargo.lock`, committed |
| `integrations/vector/facet-sink` | a binary that is its own workspace | `integrations/vector/facet-sink/Cargo.lock`, committed |
| `prismpath-ebpf/collector` | the collector, a binary that is its own workspace because it sits with the kernel target the export holds back, resolved to the same releases as the root lockfile | `prismpath-ebpf/collector/Cargo.lock`, committed |

A workspace member never carries a lockfile of its own, because Cargo ignores it and reads the root
one, so a second copy only drifts. Rust guidance for libraries is that a lockfile does not bind the
people who depend on the crate, and that holds here: `prismpath-rs` and `prismpath-telemetry-rs` are
libraries, their consumers resolve their own versions, and the root `Cargo.lock` exists for this
repository's own CI and for the preflight binary, not as a statement to downstream users.

## Minimum supported Rust version

The four published crates declare `rust-version = "1.97"`, the toolchain the project is built and tested
with. The project has no users to keep on an older compiler, so the floor follows the toolchain in use
rather than the oldest release the sources happen to build on. The `msrv` job in
`.github/workflows/ci.yml` builds them at the declared version with `--locked` and fails if a manifest
declares anything else, so raising the floor means changing the manifests and the job together.
CI builds every job with the same toolchain, 1.97.1, through `RUSTUP_TOOLCHAIN` in `.github/workflows/ci.yml`,
so a lint a newer clippy adds shows only when the floor is raised on purpose.
The three standalone crates declare no `rust-version` and are built only with the stable toolchain.

## Changing a lockfile

Update a lockfile on purpose, in a commit that says so (`cargo update -p <crate>`), and rebuild the
`msrv` job's crates afterwards, since a dependency release can raise the floor the lockfile implies.
