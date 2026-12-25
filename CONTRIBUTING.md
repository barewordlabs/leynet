# Contributing to LeyNet

Thank you for your interest in contributing to LeyNet.

LeyNet is a specification-driven, platform-neutral peer transport and virtual
network stack. Wire and architectural specifications live in:

- [`specs/leynet-v1.md`](specs/leynet-v1.md) — Wire formats, cryptography,
  addressing, flow control, rendezvous, and HA daemon invariants.
- [`specs/architecture-and-boundaries.md`](specs/architecture-and-boundaries.md)
  — Crate boundaries, feature isolation, and platform-neutral runtime seams.

When a change alters protocol behavior or crate boundaries, update the relevant
specification and tests in the same pull request so code and specs never drift.

## Prerequisites

- **Rust `1.97+`** (pinned via [`rust-toolchain.toml`](rust-toolchain.toml) with
  `rustfmt` and `clippy`)
- **Node.js `22+`** (for `infra/cloudflare` switch parity tests)
- **Python `3.11+`** for checks and packaging
- **C++ compiler and Make** for the bundled Raft build tools on Unix
- **PostgreSQL server tools** for the full Unix gate (`initdb`, `pg_ctl`,
  `psql` and either `pg_config` on PATH or `PG_BINDIR` set to their directory)
- **Optional:** `promtool` for the alert rules, `cargo-audit` for advisories and
  `cargo-fuzz` with the nightly toolchain named in
  `.github/workflows/ci.yml`

## Local Verification

Run the complete verification gate before opening a pull request:

```sh
./infra/scripts/check-boundaries.sh
```

This enforces:

1. `cargo fmt --check`
2. Crate `LICENSE` parity against root `LICENSE`
3. `leynet-core` and `leynet-wasm` sans-I/O purity (`cargo tree` verification)
4. `!tun` isolation in `leynet-daemon`, `leynet-ffi`, and `leynet-wasm`
5. Core, host and daemon feature combinations plus the all-feature workspace
6. `cargo clippy --workspace --all-features --all-targets -- -D warnings`
7. `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --all-features`
8. Unit, integration, differential, FFI, and doc tests
9. Live PostgreSQL daemon tests
10. Synthetic probe syntax and Cloudflare switch unit tests

The daemon tests exercise exclusive SAC publication, interrupted writes,
restart, snapshot catch-up, failover and loss of quorum. Run the standalone
and Raft cases with `cargo test --locked -p leynet-daemon --features raft --bins --tests`.
CI and release workflows verify the four publishable registry crates
(`leynet-core`, `leynet-host`, `leynet-ffi`, `leynet-wasm`) separately and
build the daemon with both HA features because its SAC dependency is pinned
directly to Git.

Run `./infra/scripts/test-postgres.sh` as a non-root Unix user to run only
the database tests. It starts a disposable cluster on a private Unix socket
with TCP disabled, installs the production schema and access policies, and
removes the cluster on exit. No existing database or credentials are needed.
Plain `cargo test` leaves those cases ignored. Linux CI runs the full gate.

## Architectural Guidelines

- **Application-agnostic design:** Keep app namespaces (`app_domain`), scopes
  (`AppScope(u8)`), rendezvous purposes (`u8`), subnets (`AddressPlan`), ports
  (`PortPlan`), and meeting-point hostnames caller-supplied rather than
  hardcoded.
- **Sans-I/O `leynet-core` and `leynet-wasm`:** Never introduce async runtimes,
  TLS stacks, TUN drivers, databases, or OS-specific FFI crates into
  `leynet-core` or `leynet-wasm`.
- **Fail closed:** Reject malformed frames, weak/noncanonical keys, unknown
  fields, and oversized records strictly before allocating buffers.
- **No panics in library paths:** Avoid `unwrap`, `expect`, and panic control
  flow outside tests and compile-time invariants.
- **Zeroize secrets:** Wrap private keys, derived secrets, PAKE outputs, and
  ephemeral grants in `Zeroizing` and never log or expose them in errors or
  snapshots.
- **Switch parity:** Any change to `LNR1` switch behavior must keep Rust
  `leynet-host::meeting::Switch` and `infra/cloudflare/src/switch.mjs`
  byte-for-byte consistent, verified by `differential_switch`.

## Pull Requests

- Keep pull requests focused and include regression tests for bug fixes.
- Ensure `./infra/scripts/check-boundaries.sh` passes cleanly.
- Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
- Never commit secrets, real keys, certificates, or local paths.

By submitting a contribution to LeyNet, you agree that your contribution will
be licensed under the [MIT License](LICENSE).

## Reporting Bugs & Security Issues

- For bugs and feature requests, use the GitHub issue templates.
- For security vulnerabilities, follow the private reporting instructions in
  [`SECURITY.md`](SECURITY.md).


## Test

Write tests with the change. The full gate runs everything below except the
consumer programs, packages and fuzzing.

| To test | Run |
|---|---|
| The protocol | `cargo test --locked -p leynet-core --all-features` |
| The application API | `cargo test --locked -p leynet-host --features simulation --test application` |
| The programs | `cargo test --locked -p leynet-daemon --all-features` |
| C and Swift | `python3 infra/scripts/check-consumers.py` |
| Kotlin, after a debug build of `leynet-ffi` | `python3 infra/scripts/check-kotlin.py` |
| Python and Node.js bindings + live interop | `python3 infra/scripts/check-scripting.py` |
| WebAssembly (`wasm32-unknown-unknown`) + TypeScript SDK | `python3 infra/scripts/check-wasm.py` |
| A rolling restart | `python3 infra/scripts/check-rollout.py` |
| Speed and replay | [Measure it yourself](specs/qualification.md#measure-it-yourself) |

A change to a wire or stored format also needs the rules in
[compatibility](specs/compatibility.md) and new vectors in `wire_v1.rs`.

### Simulated networks

`leynet_core::simulation::Network` delays, drops, repeats and partitions
messages in virtual time. Equal seeds give equal schedules. Handshakes still
use real randomness, so compare what arrives, never encrypted bytes.

```rust
use leynet_core::simulation::{Link, Network};
use std::time::Duration;

#[test]
fn partition_discards_in_flight_frames() -> leynet_core::Result<()> {
    let mut wire = Network::new(2, 16, 42)?;
    let delay = Duration::from_millis(50);
    wire.link(0, 1, Link { delay, ..Link::default() })?;
    wire.send(0, 1, "first")?;
    wire.partition(&[0], &[1])?;
    wire.advance(delay)?;
    assert!(wire.pop().is_none());
    wire.reset_links();
    wire.send(0, 1, "second")?;
    assert_eq!(wire.pop().unwrap().payload, "second");
    assert_eq!(wire.stats().dropped, 1);
    Ok(())
}
```

`simulation::minimize` shortens a failing sequence of events. The host's
`simulation::Lab` runs real host workers and the application API on the same
kind of network. A failing Raft schedule prints its seed. Replay it with
`LEYNET_REPLAY_SEED`.

### Fuzzing

```sh
cargo +nightly-2026-09-21 fuzz run --fuzz-dir fuzz decoders -- -max_total_time=300
```

The targets are `decoders`, `mesh`, `channel`, `named`, `saved` and `portmap`. Run `mesh` with
`-s none`, because the crates it covers contain no unsafe code and the
sanitizer slows its handshakes a lot. A crash is saved under `fuzz/artifacts`.
Turn it into an ordinary test with the fix.

## Dependencies

Run `cargo audit` when you change the lockfile. CI fails on any advisory. The
Raft backend pins a fork without the old `protobuf` and `fxhash` crates, and the
gate keeps them out. `leynetd` pins SAC to a Git commit, so `leynet-daemon` is
not published as a crate.

Release archives contain the license texts of every dependency. Packaging stops
if one is missing.

## Release

A release needs someone with access to the `release` environment on GitHub and
to the crates on crates.io.

1. Move the changelog entries under a heading with the new version and date,
   and set the same version in `Cargo.toml`. Merge that.
2. Tag the commit `v` plus the version and push the tag. The release workflow
   builds every package, signs and notarizes the macOS programs, verifies and
   attests all of it and creates a draft release.
3. Install the archives from the draft on a clean machine of each system. Then
   publish the draft.
4. Publishing the draft automatically triggers `.github/workflows/publish.yml`,
   which updates `barewordlabs/homebrew-tap` (`Formula/leynet.rb`),
   `barewordlabs/scoop-bucket` (`bucket/leynet.json`), and publishes the four
   crates in dependency order (`leynet-core`, `leynet-host`, `leynet-ffi`,
   `leynet-wasm`) to crates.io when the corresponding secrets are configured in
   the `release` environment:
   - `HOMEBREW_TAP_TOKEN` (write access to `barewordlabs/homebrew-tap`, also
     used as fallback for `barewordlabs/scoop-bucket`)
   - `SCOOP_BUCKET_TOKEN` (optional separate token for `barewordlabs/scoop-bucket`)
   - `CARGO_REGISTRY_TOKEN` (crates.io publish token)
   Each target skips cleanly with a notice if its secret is unset, so any
   target can still be published manually.
5. Publish the npm packages from the release, `leynet-node-VERSION.tar.gz`
   (`@barewordlabs/leynet`) and `leynet-wasm-VERSION.tar.gz`
   (`@barewordlabs/leynet-wasm`), with `npm publish ./FILE`. npm reads a path
   without the leading `./` as a GitHub repository. Optionally publish the
   Python wheels (`leynet-*.whl`) to PyPI.

macOS signing needs the secrets `APPLE_CERTIFICATE_P12`,
`APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_NOTARY_KEY_P8`,
`APPLE_NOTARY_KEY_ID` and `APPLE_NOTARY_ISSUER` in that environment. The
workflow stops without them. Windows programs are not signed yet.

To build a package locally, follow the commands at the top of
`infra/scripts/package.py` and check it with `infra/scripts/check-package.py`.
On macOS with OrbStack, `infra/scripts/check-linux-cluster.py ARCHIVE` runs a
Linux archive as a three-machine cluster in disposable machines.
