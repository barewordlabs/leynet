# Qualifying a LeyNet deployment

Use the same build, features, operating system and network policy for each
comparison. Record the source revision and local changes, executable path,
Rust version, host load, and whether the traffic went through a relay.
Keep raw invitations, cards and user data out of reports.

## Local checks

From the repository root, run the following with the pinned toolchain.
The [prerequisites](../CONTRIBUTING.md#prerequisites) include a local
PostgreSQL installation. The mixed-version test needs the historical
commit named in the script.

```sh
./infra/scripts/check-boundaries.sh
python3 infra/scripts/check-compatibility.py --consumers-only
python3 infra/scripts/check-kotlin.py
cargo build --locked -p leynet-host --features simulation --example documents --example qualification --example file_transfer --example trace --example field
./target/debug/examples/documents
python3 infra/scripts/check-qualification.py --seconds 30 --min-mib 0.10 --p99-ms 1500
```

The C compatibility consumer uses the historical public header for the
mixed-binary exchanges. The current C and Swift consumers also exercise
managed peers and, on macOS, a file transfer between separate processes.
The Swift and JVM consumers stage a publication, send it and reopen
it to check duplicate suppression. Rust tests interrupt a receipt commit
after transport acknowledgment and require explicit reconciliation.
The live `roster` example additionally checks 34 actual members, one
maximum-size message and revocation. The 66-member encrypted core
test checks publication sizes and recovery after a dropped renewal.
The JVM check needs a 64-bit JDK 17 or 21 and the current debug
`leynet_ffi` dynamic library. The preceding consumer check builds it.
The script uses checksum-pinned compiler and JNA jars from the local
Gradle cache or Maven Central. The Rust feature gate does not run JVM or
Swift clients.

The qualification binary creates a fresh loopback pair, takes the first
65,536 bytes of an input file and uses four concurrent reliable writes
per batch. It checks the entire payload on the receiving host and
verifies an interactive echo during each batch. Empty inputs and a
40-second batch timeout fail the workload. The JSON report includes
verified application bytes per second in MiB/s, mean, p50, p95, p99 and maximum echo
latency, retransmits, revision and final window. A debug build includes
the costs of the runtime, verification and local scheduling. The file
is sampled once. Use the file example to verify complete artifacts.

For longer runs set the first argument to elapsed seconds, up to 604800.
Run the executable directly. Sample resident memory, open files, CPU
and progress on the same machine over time. Retain the final JSON and
exit status. Investigate sustained resource growth, retransmit spikes
or stalled progress. Define acceptable throughput, recovery and tail
latency for the target application before comparing results.

### Interpreting the gate

The CI smoke budgets of 0.10 MiB/s and 1,500 ms p99 catch major
regressions in an unoptimized shared runner. Record tighter budgets for
a fixed target machine and a representative link before release. The
checker rejects incorrect byte counts, unexpected revisions, non-monotonic
latency percentiles and out-of-budget performance. Latency uses fixed
one-millisecond bins capped at 40 seconds. Inspect the sample count.
With fewer than 100 echoes the nearest-rank p99 can equal the maximum.
Report separate runs and contention rather than selecting the fastest.

### Follow a channel through recovery

Feed the JSON from `network.diagnostics()` to the doctor. Use the
channel's `observation_id` in place of 7. Without the option the report
includes all channels. The selected view retains network-wide events.

```sh
python3 infra/scripts/leynet-doctor.py --json --channel 7 < timeline.json
```

Events describe what the runtime observed. For example, a gap that
triggers fast repair may also reflect reordering. The initial route is
a point-in-time selection. Compare a fresh peer snapshot for the current
path. Sequence numbers start over for each new network.

### Schedule capture and replay

```sh
./target/debug/examples/trace capture > schedule.json
./target/debug/examples/trace replay < schedule.json
```

The first command executes a real pair of host tasks on a partitioned,
then shaped, virtual network. Use `lab.trace()?` to serialize the same
fixture from a test. `Trace::replay` verifies the scheduler's delivery
order, times, endpoints, sizes and counters. Packet contents, cryptographic
entropy and application task scheduling are outside the replay. The
recorder stops at 65,536 events and export fails on overflow. The CLI
limits input to 8 MiB. Treat timing and topology as sensitive. The checker
runs replay twice and requires a changed expected count to fail.

### Two-process and field checks

The checker also provisions a disposable local pair, closes it and
reopens its profiles in separate processes. It checks automatic routing
and then repeats with LAN hints and STUN disabled, requiring both peers to
report relay use. The sender transfers numbered
64 KiB messages and concurrent echo requests. The receiver checks all
bytes and acknowledges the final count. The sender verifies the count and
returns it on the echo channel. The receiver checks that confirmation
before closing the bulk channel. The sender then closes echo. Both
processes must report the same confirmed count. A missing acknowledgment,
incorrect byte, extra payload or stalled batch fails the run.

For separate access networks, provision a dedicated pair using an external
meeting point in advance. Give each test process exclusive access to its
own application store. Each side needs exactly one persisted peer. Feed
the corresponding raw 32-byte identity over a private inherited pipe
shown as file descriptor 3. Keep credentials out of arguments and logs.
Run the receiver first, then start the sender within the open deadline.

```sh
./target/debug/examples/field receive org.example.field /private/receiver 172800 <&3
./target/debug/examples/field send org.example.field /private/sender 172800 <&3
```

The duration is in seconds, up to seven days. The receiver permits an
extra 120 seconds for startup and completion. Compare both JSON reports,
including verified byte counts, relay use, retransmissions and reconnects.
Set `LEYNET_FIELD_RELAY_ONLY=1` on both field processes to require
a relay. Unset it for automatic routing and inspect the final path
before recording a direct result. Sample CPU,
resident memory and handles externally. This harness reports interruptions
as failures and never replays an uncertain batch. It does not establish
WAN or endurance results by running on loopback.

## Failure cases

`cargo test --locked -p leynet-host --features simulation --test application`
runs real host tasks on virtual links as well as live loopback cases.
The asymmetric link case uses seed 3021, a one-second partition,
115 ms outbound and 65 ms return delay, 20 ms jitter, 2.5% loss,
1.5% duplication and distinct directional bandwidths. The ordered
receiver compares every payload before replaying the schedule.
For a simulation failure, capture the seed, link changes and elapsed
clock steps. Replay with the same topology. Check receiver bytes,
ordering, absence of duplicate reliable delivery, expiry, admission,
typed errors for interrupted writes and stale-path rejection. The lab
uses virtual elapsed time for datagram expiry. Actual devices use UTC.
Test clock skew when relying on datagram TTLs.

## Deployment evidence

| Environment | Exercise | Evidence to keep |
|---|---|---|
| Supported desktop targets | Build and run native applications against the shipped libraries, including prior-version peers | OS and architecture, library versions, error codes, file receipts |
| Physical mobile devices | Sleep during transfer, rotate networks, revoke an adapter, resume and reissue a call | Path changes, lease expiry, battery usage, receipt or explicit uncertainty |
| Separate access networks | Direct UDP, constrained NAT, a forced relay, return to direct connectivity | Path selection, recovery time, loss, latency distribution, throughput and resource use |
| Long-running installations | Multi-day load with concurrent topics, slow readers, membership changes and file retries | Successful byte comparisons, bounded queues, memory and handle trend, timely cancellation |
| Release review | Independent review of protocol changes, admission, native lifetime rules and recovery behavior | Reviewer, revision, findings and disposition |

Passing the local checks establishes functional behavior for the tested
build and environment. Each deployment claim needs its own evidence.

## Scale, key providers and release builds

Run the two scale checks separately. The first restores a 4,096-contact
profile, checks individual status against the complete snapshot and rejects
input above the 65,023-peer address budget. The live example opens 34 managed members with real
loopback sockets in on-demand mode. It waits for all directories, checks
that an uninvolved member connects only to the owner, sends a 64 KiB document
from the first member to the last, removes the recipient and verifies the
existing channel can no longer send. It needs enough open files and
switch capacity for 35 hosts. The example raises single-source budgets
only on its private loopback switch. These checks measure different limits.

```sh
cargo test --locked -p leynet-host --test host_network full_profile_round_trips
cargo test --locked -p leynet-host --features simulation --test application slots::
cargo test --locked -p leynet-core --all-features --lib paged_directory
cargo build --locked --release -p leynet-host --features simulation --example roster --example qualification --example field --example trace
target/release/examples/roster
target/release/examples/roster 80 360
python3 infra/scripts/check-qualification.py --bin-dir target/release/examples --seconds 360 --min-mib 0.10 --p99-ms 1500
```

The 66-member core test authenticates reciprocal Noise sessions and
reorders, repeats and loses pages. It then assembles a 2,048-record
snapshot on one of the established encrypted links. The optional roster
arguments select 3 to 256 members and a hold interval in seconds. During
the interval the same pair exchanges numbered 64 KiB messages every
second. The example checks all directory sizes again before revocation. The six-minute workload spans a normal
rekey interval. Compare at least three equal-duration release runs with
the same payload, relay policy and build options. Record scheduler load
and sample RSS and open descriptors. Neither check qualifies a particular
WAN or a multi-day uptime target.

For the [hardware interface](../crates/leynet-ffi/README.md#hardware-identities),
install development headers for p11-kit and OpenSSL 3 or newer, plus
pkg-config. Run `python3 infra/scripts/check-compatibility.py --pkcs11` and
`python3 infra/scripts/check-kotlin.py`. The C test emulates token operations
and checks refusal of a software mechanism, an extractable key and a
failed temporary-object cleanup. Swift and Kotlin exercise platform
software providers. No test queries a user's keychain or hardware token.

Before qualifying a device model, record the firmware, module, token policy
and session concurrency limit. Use a disposable root and two profile slots.
Verify pairing, bidirectional delivery, reboot, rekey, lock and removal,
and rejection of an incorrect slot after restart. Check the token audit
trail for key generation and derive operations, verify all derived session
objects are gone, and measure device latency during reconnects. Keep
identifying values out of the report. Repeat the field workload on
each supported network and physical device.

## Application integration

Run `cargo test --locked -p leynet-host --test application --features simulation integrated_`
for the paired carrier fallback, sparse discovery, account recovery,
profile restart, command replay and topic epoch cases. Run
`cargo test --locked -p leynet-daemon --features raft --test services ordered_topic_survives_leader_loss`
on Unix for a real three-voter process test. It enrolls a peer, moves the
offline owner profile and publishes through the automatic writer. The test
fails the local confirmation write after the leader has committed the row,
stops the leader and restarts the writer from disk. The successor must return
the original position on exact retry. Changing the bytes must fail. Retiring
the key and sending on a new key must produce position two.

The native fixtures exercise the current C ABI, Swift and Kotlin clients
with real pairing and a local switch. Swift and Kotlin both check that
an unacknowledged row blocks a membership change, advance the drained
topic, stage and retire profile jobs, and compare received file contents.
Run
`python3 infra/scripts/check-compatibility.py --consumers-only` before
`python3 infra/scripts/check-kotlin.py` so both consume the same library.
Keep timing-sensitive results separate from correctness checks on a
contended machine.

## Membership, storage and pressure

Run `cargo test --locked -p leynet-host --features simulation --lib --test application lifecycle_`.
The tests exercise these invariants.

- Compact 2,048 legacy generations into one stream, restore it, continue
  writing, retire the key and reject an older epoch.
- Keep a live topic serving after an invalid change. Revoke a disconnected
  reader and restore the original pins without fabricating an ACK.
- Transfer an administrator role, reject import by a different member,
  refuse the retired owner and deliver a document after the successor restarts.
- Partition a reader, exhaust storage, lose a checkpoint acknowledgement,
  reopen the committed epoch and reconnect under a paused clock.
- Keep recently active routes measured under pressure and return cancelled
  write tickets while preserving interactive capacity.

With the simulation feature, `Lab::run_until` drives an application future
and the virtual wire to a bounded deadline. `StorageFaults::wrap` decorates
the actual store. Set a capacity limit or arm `interrupt(skip, WriteFault::AfterCommit)`
to lose one response after a chosen number of writes. Use `BeforeCommit` for
a write that never reached storage. Trace replay verifies the wire schedule.
The test code supplies the membership and storage decisions.

The C compatibility fixture runs 132 complete publish, read, ACK and
advance cycles with distinct writer keys, beyond the 128 live job budget.
It checks that an unknown roster leaves the service usable, one writer
checkpoint remains and the unresolved inventory is empty. The last reader
can withdraw and the sequencer can still inspect the log. The same
fixture then attempts a forbidden handoff and a permitted handoff,
changes a third device's owner pin and resolves its account on the new
authority. Add `--extended-topics` to the compatibility command for
2,048 iterations. The runner reads the successor's durable profile to
confirm the final generation and the single remaining counter.

## Continuity and paired writer cost

Run `cargo test --locked -p leynet-host --features simulation --lib --test application continuity_`.
The cancellation barrier stops a writer after RPC acceptance and before
append. The crash case commits the append and interrupts confirmation.
After advance the two cases must return different, authoritative results.
A paused-clock scenario cancels a writer at RPC acceptance, partitions
its link, evicts another reader, loses the epoch commit reply, reopens
the log and resolves the prior write before publishing once. It replays
the recorded wire decisions. The inline migration case checks capacity
before publication and retains a shared object until its last reference
is released. The handoff scenario interrupts both sides of the profile replacement,
reopens the member, inspects the pinned recipient, verifies reclamation
and corrupts an object to check restore rejection.

`python3 infra/scripts/check-compatibility.py --consumers-only` also builds
`fixtures/isolation.c` against the current public ABI. Two writers alternate
on one topic. Each publishes the same byte and both acknowledge every row.
After one warm-up pair, report the median of 12 publishes per writer.
Repeat with twelve distinct 32 KiB queued publications on the second writer
and then on both writers. Compare within the same run. Check that each
manifest stays under 4 KiB. Timings are diagnostic only. The manifest
excludes separately retained job bytes, so this is a rewrite cost test,
not a claim about total disk usage.

The C lifecycle test fills all 256 retained rows, checks that a refused
append leaves no reservation and continues after draining and advancing.
It stages an old-owner job before following the successor. Native consumers
exercise policy replacement, typed snapshots and recovery decisions.

## Recovery and resource invariants

Run `cargo test --locked -p leynet-host --features simulation --lib --test application integration_`
and the continuity cases above. The receipt test round-trips every depth
from zero to 32, checks every available age and the first missing age,
denies withdrawn readers and rejects a discontinuous history. The live
client resolves a committed write after eight epochs. The cancellation
matrix covers retained and expired evidence. Missing proof leaves the
original reservation in place.

The saturation case fills all 128 slots, revokes a recipient, restarts
and tests manual retention, an active lease, automatic reclamation and
owner handoff. Fault injection interrupts archival on each side of commit.
Restore must reject a pending recipient in a compact terminal receipt.
The policy case changes generation under load, rejects stale signals and
verifies that an existing channel remains usable while new opens are denied.

Run `python3 infra/scripts/check-compatibility.py --consumers-only --pkcs11`
and `python3 infra/scripts/check-kotlin.py` against the resulting library.
The public C fixture checks saturation and independent shutdown cursors.
Swift and Kotlin consume typed job, transfer, writer and resource reports
and observe the same lifecycle on two cursors. Kotlin also cancels a
collector before attaching two new flows. The PKCS #11 fixture uses a
software token double. These host tests do not measure device energy use.

### Admission and recovery across bindings

Run `cargo test --locked -p leynet-host --features simulation --lib --test application experience_`
for listener saturation and reuse, topic pause and withdrawal, permanent
refusal, all eight power and thermal combinations, discovery freshness,
maintenance shutdown and delivery to a partially available group. A second
pass must finish the paused destination without reopening the acknowledged
one. Transfer paths require separate authorization.

The consumer checks above also exercise extended C creation with invalid
lengths and paired callback lifetime, Swift and Kotlin profile commits,
channel refusal, per-peer readiness, queued delivery, telemetry export and
cancellation of a long idle event read. These are local host checks using
the compiled bindings. They do not exercise a phone's background scheduler.

On macOS the consumer check verifies the loader's actual library selection
for the archived and current peers. The historical binary has an absolute
install name and needs a process-specific library path. The current SDK
must work directly via its embedded runtime search path. Each client uses
the same loader settings for profile migration and packet exchange.

The C inventory fixture pairs two endpoints, stages eight 8 KiB jobs and
checks 51 reads against a complete reference snapshot. It reports the
median and 95th percentile for the public call including JSON encoding.
Construction, the first read, string comparison and disposal are outside
the timed region. Compare like builds on the same host. This measures
repeated inventory reads, independently of network throughput.

### iOS Simulator

Follow the [package instructions](../crates/leynet-ffi/README.md#build-an-ios-swift-package).
To recheck an existing package, run
`python3 infra/scripts/check-ios.py "$HOME/Documents/Developer/leynet/LeyNet-iOS"`.
The checker verifies the manifest, links a separate SwiftPM consumer for
both arm64 targets, checks the executable platform identifiers,
creates a disposable iPhone simulator and runs two independent processes.
The first pairs two endpoints, compares a full 64 KiB message and queues
a second one while suspended. The second reopens both stores, changes
power and lifecycle state, releases a policy pause inside the first
recovery callback and requires delivery well before the one-day timer.
It compares the entire payload, reads the receipt, checks that another
pass has no work and archives the receipt. Each invocation uses a fresh
directory and removes only its own simulator. These are simulator
processes using loopback. Background execution by iOS, device key storage,
app entitlements and handoff between real interfaces need device checks.

The device build of `fixtures/Mobile.swift` uses its application support
directory. To export the test bundle for a physical iPhone, run the
checker with a new output path.

```sh
python3 infra/scripts/check-ios.py "$HOME/Documents/Developer/leynet/LeyNet-iOS" \
  --device-app "$HOME/Documents/Developer/leynet/Smoke.app"
```

The checker generates a unique app identifier and exports the bundle after
the simulator checks. It never signs with development credentials,
provisions, installs or launches a physical app. With separate authorization,
use a matching development profile to sign and install it on a test phone.
Run the same bundle first with the argument `stage`, then with `resume`.
Check the two byte confirmations and the Secure Enclave wrapping check.
Remove the test app and verify it is absent. The wrapping check uses a
transient P-256 key to unwrap a disposable software identity. It does
not demonstrate hardware X25519 agreement or key persistence.

### Recovery and key-provider checks

Run the application suite with the simulation feature. The `integrated_`
cases include a mask change during a pending handshake, cancellation
followed by a non-waiting retry, key reuse during a recovery pass and
three independent deliveries from two profile commits. The key-provider
test also changes a slot between independent resolutions and expects
authentication failure. The shared-runtime Rust test and the Kotlin
consumer each close and reopen the same owner twelve times without
sleeping or retrying a failed bind.

The compatibility command compiles `fixtures/fanout.c` against the public
SDK. Each of five passes sends a distinct 8 KiB message to three peers.
The fixture checks every received byte and each peer's acknowledgment.
The runner requires exactly two commits per pass. Wall-clock time covers
opening, recording intent, sending, settlement and sender close. Setup,
staging and retirement are outside the measured interval. Run the same
fixture against a previous SDK only when it implements the watch API.
The constrained variant rejects a nine-peer live group, then delivers
to all nine across two batches. Each of two passes must commit four
times. Both variants check wake-up on staging and termination on shutdown.
The Rust pacing test checks that an interrupted 16 KiB/s peer does not
erase the other peer's acknowledgment. Swift and Kotlin also require
cancellation of an idle one-day wait.

For hardware validation, connect an approved provider and use its
authenticated session pool with existing profile mappings. Run the
key-store check before opening the network. After restarting the device,
reopen an existing profile and exchange a document with its paired peer.
Record the provider, device model and outcomes without including salts,
cards or credentials. Keep the software-token checks separate from
physical-device results. The fixture rejects truncated attributes,
session-only keys and aliases across distinct profile salts.
