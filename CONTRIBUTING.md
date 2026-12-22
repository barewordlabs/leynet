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

## Compatibility and deterministic simulation

The [qualification guide](specs/qualification.md) explains the concurrent
throughput and latency example, JVM and native client checks and how to
record deployment evidence. Run `python3 infra/scripts/check-kotlin.py`
after building the current debug FFI library. Use a 64-bit JDK 17 or 21.
The script verifies each compiler and runtime jar against a pinned digest.
It builds the LeyNet JAR separately so the consumer can only reach public
APIs. For transport changes run the [performance and replay checks](specs/qualification.md).
The checker exercises independent processes, a restart, trace corruption,
diagnostic privacy and interactive latency under bulk load. Use a fixed
runner for performance comparisons and retain the sample count.

Run `cargo test --locked -p leynet-host --features simulation --test application`
for the managed application API, including the real host worker on a
paused clock. The [guide](specs/application-api.md) explains its virtual
UDP adapter. The documents example exercises the same API over live
meeting sockets. The file transfer example accepts a regular source file
and an unused destination in a private directory. Compare the result
with `cmp`. Run it again to check that both receipts acknowledge the
already complete file.

The compatibility script builds current C and Swift applications in
addition to the original packet fixtures. On macOS the two processes
exchange an invitation over an inherited pipe. Swift uploads a random
file to C, C sends it back under another binding, and Python compares
both results to the original. Run
`python3 infra/scripts/check-compatibility.py --consumers-only`
to exercise those clients without running a relay rollout.

From a full checkout on Linux or macOS with Python, OpenSSL, Git and tar,
run `python3 infra/scripts/check-compatibility.py` for the mixed-version
upgrade. It builds a temporary snapshot of the pinned v1 baseline and
the current relay, exercises real loopback connections and removes the
temporary state. No external service or deployment is required.

```sh
cargo test --locked -p leynet-core --all-features --lib --test wire_v1
cargo test --locked -p leynet-host --test topology
cargo test --locked -p leynet-daemon --features raft --bin leynetd --test services
```

Use `leynet_core::simulation::Network<T>` with the `simulation` feature
for new scenarios. Construct it with a node count, queue capacity and seed.
Configure directional `Link` delay, millisecond jitter, loss and duplication
per thousand sends. Call `send`, advance the virtual clock and drain `pop`
until empty. Equal deadlines preserve insertion order. A full queue reports
capacity failure. `partition` discards crossing traffic, `disconnect` clears
a generation's queued events and `reset_links` restores reliable links.
Record the seed and operation sequence when reproducing a failure.
Use `simulation::minimize(&events, reproduces)` on ordered deliveries or
scenario commands. Rebuild initial state in the predicate on every call.
The result preserves the failure and the relative order of retained events.
The scheduler controls timing and delivery decisions. Mesh handshakes
still use production entropy. Assert observable delivery and state, never
identical encrypted packets.

For example, this test delays a frame, cuts the link before it arrives,
then checks delivery after the partition heals. Use a development
dependency on `leynet-core` with the `simulation` feature.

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

The topology suite drives real mesh instances through NAT, relay loss,
delayed duplicates, suspend and address changes. The Raft simulation
uses the production journal and RawNode with deterministic election
deadlines. It partitions a leader with an uncommitted suffix, elects the
majority, heals with duplicates and checks the reopened SAC files.
It also interrupts snapshot publication, reopens the failed disk, installs
learners and transfers leadership in both directions at three to six voters.
The 2,048 seeded schedules exercise asymmetric loss, delay, duplication
and quorum reads. To replay through a schedule including the preceding election and heartbeat phases, run
`LEYNET_REPLAY_SEED=731 cargo test --locked -p leynet-daemon --features raft --bin leynetd resize_transfer_and_replay_seeded_links`.

The compatibility script compiles historical C consumers and on macOS
also builds the Swift wrapper. Use `--consumers-only` to skip Raft and
`LEYNET_ROUND_TRIPS=4096` to sample more encrypted 1 KiB UDP exchanges.
The reported percentiles include host scheduling and the callbacks.

For the packaged systemd workflow on macOS with OrbStack installed, run
`python3 infra/scripts/check-linux-cluster.py ARCHIVE --seconds 300` with
a native Linux archive. This creates three disposable, isolated Debian
machines, installs Python and OpenSSL if needed, exercises handoffs,
failover, encrypted export and fenced recovery, verifies real TLS WebSocket
traffic on every new leader,
then deletes only the machines it created. Use a longer duration for soak
testing. The three machines share one physical host.

The separate CLI suite exercises real sockets, process exits and wall
clock fencing. See [compatibility](specs/compatibility.md) before changing
a format.
