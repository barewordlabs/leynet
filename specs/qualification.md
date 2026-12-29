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
| `infra/scripts/check-package.py` | Release archives have the expected files, processor, notices and digest. On matching machines the CLI pairs two devices and sends a file, and the SDK runs its Python guide against the bundled library. Other architectures report NOT RUN for execution | Every change on three systems |
| `infra/scripts/package-ios.py` | A separate app uses the packaged Swift library in Simulator and finishes queued work after a restart | Every change, macOS |
| `infra/scripts/package-android.py` | Builds the 64-bit Android AAR (16 KiB pages), Maven POM, ProGuard rules, notices and ABI checks | Every change, Linux |
| `infra/scripts/check-android.py` | Installs a test app built from the AAR, pairs two peers, checks profile locking, live delivery, cold recovery and file transfer | Android 35 emulator in CI and the release job, or local SDK |
| `fuzz/` | Decoders, a hostile member, channels under loss and damaged saved files | One minute for every change, two hours nightly |
| `infra/scripts/check-qualification.py` | Verified throughput and latency, separate processes, forced relay, deterministic replay and private diagnostics | 15 seconds for every change, five hours nightly |
| `infra/scripts/check-linux-cluster.py` | A packaged three-machine cluster under systemd: failover, backup, recovery and handoff | By hand, with OrbStack |

The hostile member in the fuzz target holds valid keys and can send any content.
It must not crash another device, change anyone else's list of devices or cut
off the owner from an honest member.

## Qualify one candidate

Keep the commit, any local changes, tool versions, archive checksums, platform
and duration with each result. Match the archive digests before combining
reports. A successful local run covers the specific inputs and environment.
Rerun the corresponding checks on a new build before relying on them.

| Question | How to answer it |
| --- | --- |
| Do repeated installs work on the intended processor? | Run the native package check below on each advertised target. CI runs three clean first-use attempts on Linux x64 (musl and glibc), Windows x64 and Apple Silicon. |
| Does interrupted replication preserve every file? | [Interrupt both clients during the initial copy](sync-recovery.md). Linux CI covers 512 files and the nightly job covers 100,000. |
| Do consumers agree on the same archive? | Run the [desktop SDK matrix](sdk-matrix.md). CI retains per-language results for the glibc, Windows and macOS SDKs, including skipped rows. |
| Do physical devices recover after a process exit? | Run the [mobile device checks](mobile-lab.md) on selected phones, keeping virtual results separate. |
| Do independent sites meet the latency and delivery targets? | Run the [WAN check](wan-lab.md) for each intended route with budgets chosen in advance. |
| Has the implementation received independent review? | Record reviewer, date, source identity, scope and exclusions. Keep findings, resolutions and retest evidence together. An automated run supplies no outside sign-off. |

### Repeated first use on native runners

Run from the matching checkout with Python 3.11 or newer. Keep the archive
and its adjacent digest intact. For example, on Windows x64 run the following
command from a shell such as Git Bash.

```sh
python infra/scripts/check-native.py x86_64-pc-windows-msvc \
  dist/leynet-0.1.0-x86_64-pc-windows-msvc.zip \
  --sdk dist/leynet-sdk-0.1.0-x86_64-pc-windows-msvc.zip \
  --repeat 10 --report native-windows.json
```

Use the corresponding target and archive names on Linux or macOS. Omit
`--sdk` for tools-only builds. The check rejects mismatched CPU types and
known process translation, including Intel Python running under Rosetta.
For SDK-only builds omit the tools archive. The release workflow adds
`--release` to require every archive for the target. Windows also requires each named
transport, diagnostics, completion and changed-source case in
[required_tests.py](../infra/scripts/required_tests.py), plus a separate
PowerShell invocation. Missing, ignored or duplicate cases and mismatched
test totals fail the job. The native report lists each completed Windows
test in the job summary. Bash and PowerShell are required on the Windows runner.
The native platform check cannot detect a fully emulated machine presenting its own guest kernel.
Record the host CPU and virtualization mode independently. Each attempt uses
new state and checks the transferred file. A failure in any attempt fails the
run. Only a completed run writes a new report. The SDK row covers the Python
guide. Use the matrix for broader consumer coverage.

For ordinary archive inspection, `check-package.py` permits a foreign
architecture and reports skipped execution. Adding `--first-use-repeat N`
requires a tools package that matches the running process.

## Test an unpacked desktop SDK

Verify the archive with `python3 infra/scripts/check-package.py ARCHIVE` before
unpacking it. On a matching Mac or Linux host point all consumers at the
same extracted directory. These commands compile and execute clients from
that directory without rebuilding the library or using checkout bindings.

```sh
python3 infra/scripts/check-consumers.py --sdk "$SDK" --extended-topics
python3 infra/scripts/check-kotlin.py --sdk "$SDK"
python3 infra/scripts/check-scripting.py --sdk "$SDK"
```

The first check needs a C compiler and, on macOS, Swift. Add `--pkcs11` for
the software token fixture with p11-kit and OpenSSL headers or
`--secure-enclave` on a physical Mac. Kotlin needs Java 17 or 21. Scripting
needs Node 22 or newer with its headers, TypeScript and Python 3.10 or newer.
The archive verifier itself uses Python 3.11 or newer.

On Unix with Chrome and the Playwright module available to Node, run
`node infra/scripts/check-dashboard.mjs /path/to/leynet`. It opens a disposable
profile in Chrome, pauses its daemon, verifies that the stale view recovers,
restarts on the same port, checks that the previous invitation and controls
disappear and uses the fresh address to create and cancel an invitation.

For managed browser membership, build with `python3 infra/scripts/check-wasm.py`
first. Keep the resulting TypeScript output in `crates/leynet-wasm/dist`.
With Chrome and Playwright installed, use the matching binaries below.
The disposable page and WebSocket proxy share a loopback origin. The browser
joins once, exchanges a message with a second native member and loses its open
channel when revoked. A deployed proxy needs separate qualification.

```sh
LEYNET_WASM_PATH=target/wasm32-unknown-unknown/release/leynet_wasm.wasm \
LEYNET_NATIVE_APP_BIN=target/debug/examples/wasm_application \
LEYNET_MEET_BIN=target/debug/leynet-meet \
node --test infra/scripts/check-browser-members.mjs
```

On a Linux machine with Docker, use this isolated test to open a TAP device,
read a real UDP datagram through TUN and check kernel interface cleanup
and reopen. It requires the x86-64 musl Rust target and musl tools. The test
refuses to run with any interface other than loopback present initially.

```sh
packet=$(cargo test --locked --no-run --message-format=json -p leynet-host \
  --features tun --target x86_64-unknown-linux-musl --test linux_packet_device | \
  jq -r 'select(.target.name == "linux_packet_device" and .executable != null).executable')
test -x "$packet" && docker run --rm --network none --device=/dev/net/tun \
  --cap-add NET_ADMIN -v "$packet:/test:ro" alpine /test --ignored --exact native_device_lifecycle
```

## Reproduce the recovery checks

Run these tests from the repository root with the managed Cargo toolchain.

```sh
cargo test --locked -p leynet-daemon --test client
cargo test --locked -p leynet-host --features simulation --test application -- \
  replay_application_receipts replay_durable_rpc health_explains members_meet_after backup_cannot
```

The CLI suite stops both endpoints during a 400 MB transfer. It changes
the inbox, checks the refusal, restores the original directory, compares the
completed bytes and discards a second interrupted transfer. On Windows it
reads the length from an open handle because directory listings can lag
behind writes. Another test interrupts an offer, makes the source unavailable,
checks that both sides retain progress, then changes bytes without changing
the length or timestamp. It checks withdrawal with the recipient both online
and offline. A separate
three-device test holds one destination offline while another finishes.

The host tests cut power around a publication commit, reapply a durable
command after restart and compare replayed outcomes. The directory test
refuses a save after a new enrollment. The relay test restarts two members
after stopping both the primary switch and the owner.

The CLI test `saved_members_exchange_files_after_owner_and_primary_stop`
runs a cold restart with the owner and primary offline. To do it by hand, start a second `leynet-meet` process and
pass its address with `--backup-relay` to `leynet create` and `leynet join`. Pair
two members through a LAN owner. Wait for each member's `status --json` to show both other
devices and `health.offline.restart` equal to `saved`. Stop all clients.
Leave the owner down. Restart one member with `up --inbox` and run `send`
on the other with the recipient ID. Compare the files byte for byte.

### Device and key checks

Run `python3 infra/scripts/check-android.py /path/to/leynet-0.1.0.aar` with
the Android SDK, build tools 35.0.0, emulator and API 35 default system
image for your host architecture installed. Use `--sdk PATH` to choose an SDK.
The script creates a temporary virtual device and a disposable test APK.
CI and release call the same Android workflow. It checks the staged Maven
digests before and after testing the AAR on 4 KiB and 16 KiB page sizes.
Release uploads that directory only after the live and restart phases
succeed on both images. See the [mobile runbook](mobile-lab.md) for image
selection, physical Android and signed iPhone testing.

For offline checks, set `LEYNET_KOTLIN_OFFLINE` to a directory containing
the jar files and JNA AAR pinned in `infra/scripts/kotlin.py`. Use the original
Maven filenames. Missing files and checksum mismatches fail the check before
installation. Use `--page-size 16384` and the matching system image to qualify
16 KiB pages. [Mobile device qualification](mobile-lab.md)

On a Mac with a Secure Enclave, run
`python3 infra/scripts/check-consumers.py --secure-enclave`. The Swift
consumer wraps a software identity using a temporary hardware key, closes
and reopens it and checks the reported protection mode. The queued transfer
test separately checks recovery across processes.

## What is not shown

- No outside security review has taken place.
- Nothing tests a firewall that blocks the owner of a local network. The client
  notices it on macOS and explains it. On other systems only the second device
  can tell.
- Router behaviour is tested in a lab with two kinds of router, not across a
  range of home, office and mobile networks. IPv6 is tested without a firewall.
- The longest scheduled load is five hours. There is no evidence for weeks.
- Default Android and iOS checks use an emulator and Simulator. Background limits,
  hardware keys on phones and switching between real networks need physical devices.
- PKCS #11 checks use a software token. Secure Enclave wrapping does not
  demonstrate a non-exportable X25519 key or a hardware token's full lifecycle.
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
LEYNET_COUNT_ALLOCS=1 target/release/examples/throughput 256 65536 1000
```

Both runs verify the same message and echo counts. The first reports allocation
fields as null. The second counts allocations and requested bytes separately
for bulk delivery and echoes. The counts include application-owned receive
buffers and runtime work, excluding setup and the latency sample vector.
Use the first run for timing. For non-divisible sizes, the last full message
is included in the reported bytes and throughput.

The qualification script also checks 16 MiB and 256 echoes in both modes.
It repeats that test with eight warm-up messages and echoes (`warm`), forces
a 2 MiB relay run (`relay`) and sends 1 MiB through a virtual network
(`shaped`). The last two include 128 measured echoes. Pass the mode as
the fourth argument to `throughput`. Only `shaped` uses virtual time. Each
direction has 20 ms delay, up to 5 ms jitter, 1% loss, 0.2% duplication,
2 MB/s and a 128,000-byte queue. The check requires observed packet loss.
Its simulated latency and rate do not predict a real WAN. The p99 limit
applies to uninstrumented runs. Allocation budgets differ because a relay
forwards owned frames and the simulator also records its decisions.

Because each receive returns an owned buffer, the direct bulk allocation budget is
at least one payload volume and less than two. This catches another full
copy per message. The core's separate zero-allocation requirements still
apply to framing, ACK processing, routing and packet encryption. The soak
test reports latency percentiles rounded up to microseconds through 1 ms,
then to whole milliseconds.

For a large number of devices, `roster` opens real members on one machine and
checks lists, delivery and removal. Its arguments are the number of members, 3
to 256, and how many seconds to hold them. The harness chooses disposable
managed profile keys with distinct IPv4 and MAC addresses because it grants
packet access to every member. It verifies both enrolled identities against
the selected keys and does not retry failed enrollments. Services-only
applications do not require unique packet addresses.

```sh
target/release/examples/roster 80 360
```

For active peers, use `roster active MEMBERS PAIRS MESSAGES BYTES`. Each
disjoint pair pipelines four ordered messages, checks both pair and sequence
and compares the remaining bytes. The owner revokes one member and replaces
it. The surviving channels and replacement must deliver another four
messages per pair. A removed sender can report `delivery_uncertain` if its
receipt times out. The surviving peer must reject sends and close receives.
The JSON gives direct path counts at each phase boundary. Paths can change
during the run, so compare like routes when investigating rates.

```sh
target/release/examples/roster active 64 32 16 65536
LEYNET_COUNT_ALLOCS=1 target/release/examples/roster active 64 32 16 65536
```

The qualification script runs both passes with four members by default.
Use `--active-members 256` to match nightly. These runs use real sockets on
one host. They do not measure independently routed or all-to-all workloads.

### Compare process costs on macOS

Use two optimized copies built with the same feature set and toolchain.
Keep both executable paths stable for the whole run. The comparison rejects
byte-identical executables. To measure run-to-run variation explicitly, use
the same executable twice with `--noise`. The resulting JSON labels this
control as `same-build-noise`.

```sh
python3 infra/scripts/check-performance.py "$BEFORE/throughput" "$AFTER/throughput" \
  --mode direct --pairs 7 --max-rss-growth 0 > direct.json
```

This checks delivery, route and allocation budgets, alternating execution
order across pairs. It measures retired instructions, user, system and total CPU,
peak resident bytes and elapsed time in ordinary passes. Separate runs count
allocation calls and bytes. The optional limit applies to the median of
paired peak memory changes in bytes. Repeat `--max-growth` for additional
cost budgets in the units of the report. For example,
`--max-growth cpu_seconds=0.05 --max-growth bulk_allocations=0` allows
50 ms of extra CPU time and no increase in the median paired allocation
count. The report lists every exceeded limit before exiting with failure.
Inspect the full sample range and
load before interpreting small differences. Repeat for `warm`, `relay` and
`shaped` when those paths change. Shaped rates use virtual time.

### Between two machines

For two independently routed sites use the [WAN runbook](wan-lab.md).
The separate-process check below also works on a single computer.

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

Export the unsigned test app for a device. This export step leaves the
device untouched.

```sh
python3 infra/scripts/check-ios.py dist/LeyNet-iOS --device-app dist/Smoke.app
```

With an authorized development profile, sign the exported app externally.
Follow the [physical device runbook](mobile-lab.md) for `--signed-app` and
`--device-udid`. That mode installs, runs both phases, checks the results
and removes the disposable app. No mode obtains signing credentials.

## Investigate a problem

Feed diagnostics to the doctor. It prints states, counters and advice, and no
names, addresses or keys.

```sh
python3 infra/scripts/leynet-doctor.py --json < snapshot.json
python3 infra/scripts/leynet-doctor.py --json --channel 7 < timeline.json
```

The first reads `snapshot()`, the second `diagnostics()`. Use a channel's
`observation_id` with `--channel`.

The CLI's `leynet status --json` also includes application health. Its
`running` field describes the transport worker. A ready owner with no
peers can have an idle worker until the first invitation. Use
`leynet doctor --json` to check the local daemon.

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
