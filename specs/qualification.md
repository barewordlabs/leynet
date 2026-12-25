# Qualification

This page says what LeyNet's own checks cover, how to measure it on your
systems and what nobody has shown yet. A passing check speaks only for the
build and machine that ran it.

## What is checked

| Check | What it shows | Runs |
|---|---|---|
| `infra/scripts/check-boundaries.sh` | Crate boundaries, every feature combination, lints, documentation, all Rust tests, live PostgreSQL and the Cloudflare switch | Every change, Linux |
| Workspace tests | The same Rust tests, with macOS and Windows | Every change |
| `stored_v1` tests | Networks, topics, commands and stores that version 1 saved still open and finish their work | Every change |
| `infra/scripts/check-consumers.py` | C and Swift programs built only from the public header: pairing, channels, files between separate processes, topics, recovery and handoff. `--pkcs11` adds a software token | Every change, Linux and macOS |
| `infra/scripts/check-kotlin.py` | The Kotlin client on a desktop JVM, with the same workflows | Every change, Linux |
| `infra/scripts/check-rollout.py` | A three-node relay keeps a leader while each node restarts. `--previous` starts from an older program | Every change, Linux |
| `infra/scripts/check-nat.py` | Two devices behind separate routers pair through one meeting point, get a direct path when the routers or IPv6 allow it, stay connected through the relay when they do not and transfer a file intact | Every change, Linux |
| `infra/scripts/check-package.py` | Release archives have the expected files, processor, notices and digest. The packaged client pairs two devices over the machine's own network address and sends a file | Every change on three systems |
| `infra/scripts/package-ios.py` | A separate app uses the packaged Swift library in Simulator and finishes queued work after a restart | Every change, macOS |
| `infra/scripts/package-android.py` | Builds the 64-bit Android AAR (16 KiB pages), Maven POM, ProGuard rules, notices and ABI checks | Every change, Linux |
| `fuzz/` | Decoders, a hostile member, channels under loss and damaged saved files | One minute for every change, two hours nightly |
| `infra/scripts/check-qualification.py` | Verified throughput and latency, separate processes, forced relay, deterministic replay and private diagnostics | 15 seconds for every change, five hours nightly |
| `infra/scripts/check-linux-cluster.py` | A packaged three-machine cluster under systemd: failover, backup, recovery and handoff | By hand, with OrbStack |

The hostile member in the fuzz target holds valid keys and can send any content.
It must not crash another device, change anyone else's list of devices or cut
off the owner from an honest member.

## Reproduce the recovery checks

Run these tests from the repository root with the managed Cargo toolchain.

```sh
cargo test --locked -p leynet-daemon --test client
cargo test --locked -p leynet-host --features simulation --test application -- \
  replay_application_receipts replay_durable_rpc health_explains members_meet_after backup_cannot
```

The CLI suite stops both endpoints during a 400 MB transfer. It changes
the inbox, checks the refusal, restores the original directory, compares the
completed bytes and discards a second interrupted transfer. A separate
three-device test holds one destination offline while another finishes.

The host tests cut power around a publication commit, reapply a durable
command after restart and compare replayed outcomes. The directory test
refuses a save after a new enrollment. The relay test restarts two members
after stopping both the primary switch and the owner.

For a separate CLI failover check, start a second `leynet-meet` process and
pass its address with `--backup-relay` to `leynet create` and `leynet join`. Pair
two members through a LAN owner. Wait for each member's `status --json` to show both other
devices and `health.offline.restart` equal to `saved`. Stop all clients.
Leave the owner down. Restart one member with `up --inbox` and run `send`
on the other with the recipient ID. Compare the files byte for byte.

## What is not shown

- No outside security review has taken place.
- Nothing tests a firewall that blocks the owner of a local network. The client
  notices it on macOS and explains it. On other systems only the second device
  can tell.
- Router behaviour is tested in a lab with two kinds of router, not across a
  range of home, office and mobile networks. IPv6 is tested without a firewall.
- The longest scheduled load is five hours. There is no evidence for weeks.
- The Android library builds from a script that has not run on a device.
- iOS checks use Simulator. Background limits, hardware keys and switching
  between real networks need a device.
- Hardware keys are tested with a software token.
- The Raft store is experimental and its machines share one host in tests.

## Measure it yourself

Build with optimization. A debug build measures the compiler.

```sh
cargo build --locked --release -p leynet-host --features psk-gateway,simulation --examples
python3 infra/scripts/check-qualification.py --bin-dir target/release/examples \
  --seconds 360 --min-mib 1 --p99-ms 500
```

This pairs two local devices, sends 64 KiB messages through four concurrent
writers while it measures an interactive echo, and compares every byte. The
last line reports MiB/s and latency percentiles. Choose the minimum rate and
the highest p99 that your application accepts. Six minutes include one renewal
of the session keys.

Run at least three times on a quiet machine and report every run. Record the
commit, build options, system, load and whether the path was relayed. With
fewer than 100 echoes the p99 is simply the slowest one.

To compare two builds, move the same amount of data with each. `throughput`
sends 256 MiB in 64 KiB messages and 1,000 echoes over a direct path, checks
every byte and refuses to measure a relayed one. Alternate the builds at least
five times, and measure CPU time, instructions and memory from outside, for
example with `/usr/bin/time -l` on macOS.

```sh
target/release/examples/throughput 256 65536 1000
LEYNET_COUNT_ALLOCS=1 target/release/examples/throughput 64 65536 500
```

The second line counts memory allocations, which slows the run down.

For a large number of devices, `roster` opens real members on one machine and
checks lists, delivery and removal. Its arguments are the number of members, 3
to 256, and how many seconds to hold them.

```sh
target/release/examples/roster 80 360
```

### Between two machines

`field` runs one side on each machine and compares what both saw. Provision a
pair with an external meeting point first, and give each process its own store.
The identity is 32 raw bytes on standard input, so it appears in no argument or
log. Start the receiver first. The last argument is the number of seconds, up
to seven days.

```sh
target/release/examples/field receive org.example.field /private/receiver 172800 <&3
```

```sh
target/release/examples/field send org.example.field /private/sender 172800 <&3
```

Compare the byte counts, reconnects and path in both reports, and sample memory
and open files from outside. Any interruption fails the run. Set
`LEYNET_FIELD_RELAY_ONLY=1` on both sides to measure the relay.

### Behind real routers

The NAT lab needs Docker and static Linux programs.

```sh
cargo build --release --locked -p leynet-daemon --bins --target x86_64-unknown-linux-musl
python3 infra/scripts/check-nat.py target/x86_64-unknown-linux-musl/release
```

For your own networks, run `leynet up` on both devices and read the `PATH`
column of `leynet status`.

### On an iPhone

`check-ios.py` can export the test app for a device. It never signs, installs
or launches anything there.

```sh
python3 infra/scripts/check-ios.py dist/LeyNet-iOS --device-app dist/Smoke.app
```

Sign and install it with your own profile, then run it with the argument
`stage` and again with `resume`. Both runs must confirm their byte counts.

## Investigate a problem

Feed diagnostics to the doctor. It prints states, counters and advice, and no
names, addresses or keys.

```sh
python3 infra/scripts/leynet-doctor.py --json < snapshot.json
python3 infra/scripts/leynet-doctor.py --json --channel 7 < timeline.json
```

The first reads `snapshot()`, the second `diagnostics()`. Use a channel's
`observation_id` with `--channel`.

To reproduce a network fault, record a schedule on the virtual network and
replay it. The replay covers order, timing and size, not contents or keys.

```sh
target/release/examples/trace capture > schedule.json
target/release/examples/trace replay < schedule.json
```

Tests in `crates/leynet-host/tests/application.rs` use the same virtual network
with real host workers. They partition links, lose storage replies and cancel
writes at each step. Run them with

```sh
cargo test --locked -p leynet-host --features simulation --test application
```

## Before you depend on it

| Question | Evidence to keep |
|---|---|
| Does it work on your phones? | Sleep during a transfer, change networks and resume. Keep paths, battery use and receipts |
| Do your users get direct paths? | The share of pairs that stay relayed, by network type |
| Does it hold for weeks? | Memory, open files, reconnects and byte comparisons over time |
| Does your hardware key work? | Model, firmware and policy. Pair, restart, renew and remove, and check the token's own log |
| Has someone else looked? | The reviewer, commit, findings and what became of them |
