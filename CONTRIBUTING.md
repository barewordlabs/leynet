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
- **Python `3.10+`** for monitoring checks and release notices
- **C++ compiler and Make** for the bundled Raft build tools on Unix
- **PostgreSQL server tools** for the full Unix gate (`initdb`, `pg_ctl`,
  `psql` and either `pg_config` on PATH or `PG_BINDIR` set to their directory)
- **Optional:** `promtool` (to validate `infra/monitoring/alerts.test.yml`)

## Local Verification

Run the complete verification gate before opening a pull request:

```sh
./infra/scripts/check-boundaries.sh
```

This enforces:

1. `cargo fmt --check`
2. Crate `LICENSE` parity against root `LICENSE`
3. `leynet-core` sans-I/O purity (`cargo tree` verification)
4. `!tun` isolation in `leynet-daemon` and `leynet-ffi`
5. Core, host and daemon feature combinations plus the all-feature workspace
6. `cargo clippy --workspace --all-features --all-targets -- -D warnings`
7. `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --all-features`
8. Unit, integration, differential, FFI, and doc tests
9. Live PostgreSQL daemon tests
10. Synthetic probe syntax and Cloudflare switch unit tests

The daemon tests exercise exclusive SAC publication, interrupted writes,
restart, snapshot catch-up, failover and loss of quorum. Run the standalone
and Raft cases with `cargo test --locked -p leynet-daemon --features raft --bins --tests`.
The release workflow verifies the three registry crates separately and
builds the daemon with both HA features because its SAC dependency is pinned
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
- **Sans-I/O `leynet-core`:** Never introduce async runtimes, TLS stacks, TUN
  drivers, databases, or OS-specific FFI crates into `leynet-core`.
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


## Release dependencies

The experimental Raft backend pins the Prost-only `hydra-raft` fork of
raft-rs. Keep the legacy `protobuf` and `fxhash` crates out of the dependency
graph. Run `cargo audit` on the locked graph when updating it. Test journal
recovery and snapshot compatibility before changing codecs.

For Linux and macOS releases, build both daemon binaries with all features
and run `infra/scripts/package.sh <target>` in the same checkout. The script
collects license texts from Cargo's locked runtime dependencies for that
target. The two objc2 framework packages omit their shared license files,
so we select their Apache-2.0 option and provide the text in
`infra/licenses/Apache-2.0.txt`. Missing notices stop packaging. Check an
archive with `python3 infra/scripts/notices.py <target> <archive>` and
`python3 infra/scripts/check-package.py <target> <archive>`. The second
check compares the platform templates, SQL and monitoring files against
the checkout and verifies the file arguments in the packaged guide.
