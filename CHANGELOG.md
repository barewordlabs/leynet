# Changelog

All notable changes to LeyNet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

### Fixed

- The C guide waits for a receiver's application receipt before disconnecting.
  The SDK matrix runs the packaged example and checks that every consumer ran.
- Linux Python wheels account for the bundled library's glibc requirements.
  Node release packaging rejects binaries that need a newer glibc than advertised.

- Android and Kotlin consumers use JNA 5.17.0 for 16 KiB Android compatibility.
- Both meeting-pass options expand a quoted home directory after completion.
  An explicit `config set --offline-hours` can repair an out-of-range value
  in an otherwise valid profile.
- Idle roster links allocate large connection state on demand. A channel
  can reuse eight outgoing payload buffers and releases them after an idle interval.
- Package, router and cross-language verification bound the wait for a
  response from a stalled child. Forced-relay examples disable automatic
  STUN discovery even for named meeting points.

- Doctor reports a stalled local service after five seconds and still returns
  the other diagnostic checks in one report.
- Bash completes attached option values such as `--port-map=tr` even when
  the shell treats `=` as part of the word. It completes nested paths containing
  literal `=`, `:` and spaces in both options and positional arguments.
- The dashboard marks stale snapshots when the service stalls, resumes polling,
  and retires controls and pending invitation codes when the service restarts.
- The Windows package check retries cleanup when the system briefly keeps
  a finished program open.
- Android uses advisory file locks for persistent profiles and incoming
  transfers on platforms where the standard Rust file locks are unavailable.
- Doctor checks for a LeyNet registration on both meeting points and reports
  when a pass is required but access has not been verified. Missing or
  expired passes fail the check. Invalid settings produce a JSON error report.
- A resumed send withdraws a previously offered file if its contents changed,
  including across a sender restart.
- Android releases test the staged AAR in the emulator before upload.
- Shell completions now follow the CLI parser, including meeting passes and guest restrictions.
- The installation guides use the local checkout while 0.1.0 is in development.
- The throughput report includes allocated bytes for echo traffic and distinguishes
  unmeasured allocations from zero allocations.

### Changed since earlier commits
- Ordered channels reuse completed message storage and avoid an extra
  allocation when queueing a message without a deadline.
- All wire protocols and core, host, and `leynetd` stored formats are now
  version 1 (while the CLI transfer journal `transfers.json` is version 4,
  reading v1 through v3, and folder sync `.leynet-sync.json` is version 2, reading v1),
  without support for the formats of earlier commits. Devices and `leynetd`
  stores from those commits must be set up again. Their files are refused and
  left as they are.
- `require_negotiation` is gone from the Rust, C and daemon configuration. Peers
  always agree on versions during the handshake.
- The C interface has one call for each job, with options structures, and
  every network function starts with `leynet_network_`. The Swift and Kotlin
  clients follow.
- Managed networks ask their meeting point's host name for their public address
  on UDP 3478 when `stun` is not set. Set it to an empty string to prevent this.
- Update your meeting points, `leynet-meet` or the Cloudflare Worker, before you update
  any device. Devices now ask a meeting point with a host name for `/v1/meet/<door>`,
  which older ones refuse.
- Meeting points now send messages of 8 bytes straight back, which tells browsers
  what has arrived. They also ask a device with such a message whether it is still
  there.

### Added
- **Meeting points for your own customers:** `leynet-meet`, `leynetd` relays and the
  Cloudflare Worker can ask for a pass. The operator signs passes with
  `leynet-meet new-pass` or `meeting::PassIssuer`, and the meeting point needs no list of
  customers. One of two devices needs a pass. Apps set `HostConfig::meeting_pass`, the C
  configuration field `meeting_pass` or `meetingPass` in the browser package, and `leynet`
  has `--meeting-pass`.
- **An allowance for relayed data:** A meeting point can limit how much it forwards for each
  customer (`--relay-allowance`, `--relay-allowance-per-second`). Connections slow down to
  that and do not end.
- **More connections on Cloudflare:** `LEYNET_INSTANCES` spreads devices over up to 256
  Durable Objects, and `LEYNET_LIMITS` changes the limits of the Worker.
- **SOCKS5 egress isolation (`--proxy-egress lan|internet|any`):** Default `lan`
  policy blocks loopback, link-local/cloud metadata (`169.254.0.0/16`),
  IPv4-mapped/IPv4-compatible/SIIT IPv6 bypasses, 6to4, Teredo, local NAT64 and
  NAT64 to addresses that are not public (via a fail-closed IPv6 allowlist), and
  (under `internet`) RFC 1918 / CGNAT / ULA ranges, resolving DNS once and dialing
  only validated IPs to prevent DNS rebinding.
- **High-scale folder sync (`leynet up --sync`):** Modular delta-sync engine
  supporting up to `100,000` files per folder (up to `1 TiB` per file, 32 nested
  directories), summary-based change queries, local content-hash move/copy
  deduplication, atomic `O_NOFOLLOW` writes, unconditional SHA-256 verification
  before destructive replacements or deletions (preserving local edits even when
  size and modification time match), and `.conflict-*` preservation.
- **Content-bound, fail-closed file transfers:** Queued sends bind to their
  original SHA-256 digest (for both small and large files, plus `TransferJob`
  binding), cancellations flush durably, damaged committed records in
  `transfers.json` quarantine fail-closed without modifying the journal or
  delivering cancelled files (surfaced in `leynet doctor` and CLI commands), and
  device-key and LeyNet-home exclusions match folder sync across recursive send,
  direct send, resume, and receive.
- **Direct-path & hot-path efficiency:** Zero-allocation `leynet-core` hot
  paths (`Noise_KK` seal/receive, `LNC1` framing/ACK/SACK, `O(1)` unicast
  routing, `O(active)` peer ticks), best-effort UDP socket buffer tuning
  (`socket2`), lock-free direct UDP sends, and bounded payload/frame recycling.
- **C ABI versioning & cross-SDK parity:** `size_t size` struct-size versioning
  on `LeyNetKeyStore` and `LeyNetExtensions`; native Python `asyncio` SDK
  (`leynet.aio` / `AsyncNetwork`) and low-level packet `Host` across Python,
  Kotlin (with Gradle build files), and modularized 6-file Node.js C11 addon.
- **The browser package talks to native applications:** `client.peer(id)` in
  `@barewordlabs/leynet-wasm` exchanges messages, files, streaming calls and
  updates with the application API of `leynet-host` and its C, Swift, Kotlin,
  Python and Node.js clients, in both directions. Interrupted files continue
  where they stopped. The native application has to issue the pairing code. The
  guide in `crates/leynet-wasm/README.md` lists what works with whom.
- Interactive, zero-dependency, CSP- and CSRF-hardened local mesh dashboard and
  control plane on `leynet up --http` (`http://localhost:<port>/`,
  `/_leynet/api/overview`, `/_leynet/api/{invite,invite/approve,invite/cancel,revoke,rename,transfers/cancel}`)
  displaying live peers, paths, latencies, services, transfers, and guest
  grants, with loopback-only constant-time token + Origin/Sec-Fetch-Site
  enforcement for browser-driven scoped/TTL guest invites, approvals, renames,
  revocations, and transfer cancellations. `leynet up` prints an address with a
  key, and only who opens that can change anything.
- Live bounded LAN gateway probe (`leynet_host::host::portmap::probe_gateway`)
  in `leynet doctor [--json]` (verifying PCP/NAT-PMP/UPnP reachability and
  immediately releasing its test lease), plus dedicated `portmap` libFuzzer
  coverage (`fuzz/fuzz_targets/portmap.rs`, nightly CI matrix).
- Custom `KeyStore` (`check_key_store` / `checkKeyStore`) and `Extensions`
  (`load`, `commit`, `allow`, `load_directory`, `commit_directory`) thread-safe
  refcounted callbacks in **both** the Python `ctypes` bindings and the Node.js
  C11 Node-API addon (`Network.open`, TSFN bridge + async handle free), plus
  Windows MSVC build support in `crates/leynet-ffi/node/build.py`.
- Live cross-stack Rust `leynet-host::Host` ↔ TypeScript/WebAssembly
  `leynet-wasm` wire interoperability test (`crates/leynet-host/examples/wasm_interop.rs`,
  `infra/scripts/check-wasm.py`) verifying end-to-end SPAKE2, Noise KK `LNM1`,
  and multi-fragment `LNC1` delivery over live `leynet-meet`.
- Distributable, deterministic release packagers wired into
  `.github/workflows/release.yml` (with SHA-256 verification and SLSA
  attestation): `infra/scripts/package-wasm.py`, zero-dependency PEP 427 binary
  wheel builder (`infra/scripts/package-python-wheel.py`), relocatable Node.js
  npm tarball builder (`infra/scripts/package-node.py`, `build.py --relocatable`)
  that joins macOS and Linux into one installable package,
  Homebrew formula generator (`infra/scripts/homebrew-formula.py`), Scoop
  manifest generator (`infra/scripts/scoop-manifest.py`), and external
  audit scope guide (`docs/AUDIT-SCOPE.md`).
- Full `leynet.h` FFI parity across both Python (`ctypes` + PEP 561 `py.typed`)
  and Node.js/TypeScript (`NAPI_VERSION 8` async worker pool): multicast
  `Group`, durable `Topic`/`Subscriber`, enrollment `review()`/`Approval`,
  trustee delegation & owner succession, `RecoveryWatch`/`resume_safe`/recovery
  staging, `TransferControl`, durable reducers (`submit`/`begin`/`commit`),
  custom `Transport` carriers, runtime policy/multipath controls, and raw
  packet `inject`/`read`.
- High-level application layer in `leynet-wasm` TypeScript/ESM SDK: multiplexed
  streaming RPC (`RpcClient`/`RpcServer` with credit windowing, cancellation,
  and `FAIL` propagation) and streaming file transfer (`sendFile`/`receiveFile`
  over `ReadableStream` / `WritableStream` with verified prefix resume and
  incremental WASM SHA-256). These work only between its own clients:
  `DatagramChannel` (updates that expire or replace each other), glare-safe
  `WebRTCSignaling`, and SHA-256 verified resumable `sendBlob`/`receiveBlob`.
- Owner-authoritative mesh-wide guest grant distribution (`leynet.grants.v1.<owner_id>`
  cached to `owner-grants.json` on members) so `--only` scopes and TTL expiry
  enforce across every member peer-to-peer as well as on the owner.
- `leynet config show [--json]` and `leynet config set` (`--port-map`, `--stun`,
  `--no-stun`, `--offline-hours`, `--backup-relay`, `--no-backup-relay`),
  upgraded `leynet doctor [--json]` reporting port-mapping, grant status, and
  installed service health, plus case-only rename and case-collision
  preservation in `leynet up --sync` for case-insensitive filesystems (macOS
  APFS / Windows NTFS).
- Scoped, time-limited guest invitations in `leynet` (`leynet invite --ttl 4h --only ssh`,
  `leynet grants [--json]`) with per-capability enforcement across files, shared
  services, SOCKS5 proxy, pipes, and folder sync, plus automatic cryptographic
  revocation when a guest's TTL expires.
- Local service discovery (`leynet services [--json]`, per-peer grant-filtered)
  and friendly local HTTP/WebSocket host proxy (`leynet up --http [ADDR:]PORT`
  routing `http://<service>.<device>.localhost:<port>/` with a live directory
  landing page at `http://localhost:<port>/`).
- Zero-dependency native scripting bindings on top of `leynet-ffi`: Python
  `ctypes` package (`crates/leynet-ffi/python/`) and Node.js/TypeScript C
  Node-API addon (`crates/leynet-ffi/node/`) with live Python ↔ Node.js
  cross-language verification (`infra/scripts/check-scripting.py`), bundled in
  desktop SDK archives.
- Optional bounded LAN gateway port mapping in `leynet-host` (`HostConfig::port_mapping`,
  `Builder::port_mapping`, `FfiHostConfig.port_mapping`, `leynet --port-map`)
  implementing RFC 6887 PCP, RFC 6886 NAT-PMP, and SSRF-hardened UPnP-IGD with
  automatic lease renewal and release on shutdown.
- `leynet-wasm` browser/WebAssembly crate (`wasm32-unknown-unknown`, importing
  only `env.leynet_random`, ~259 KiB gzipped) and zero-dependency TypeScript/ESM
  SDK (`crates/leynet-wasm/ts/`) driving SPAKE2 pairing, bilateral `/v1/meet`
  WebSocket relays (interop-tested against both `leynet-meet` and Cloudflare
  Workers `switch.mjs`), reliable ordered `LNC1` channels, and pluggable
  `WebRTC` `RTCDataChannel` direct carriers (`infra/scripts/check-wasm.py`).
- Live bidirectional, conflict-safe encrypted folder synchronization in `leynet`
  (`leynet up --sync NAME=DIR`) with version-vector reconciliation, atomic
  `O_NOFOLLOW` writes, `.conflict-*` preservation on concurrent edits, and
  `--allow` access isolation.
- Composable cross-machine authenticated pipes (`leynet pipe <device>` /
  `leynet pipe --listen`) surviving path changes via offset-resumable streams,
  plus zero-root RFC 1928 SOCKS5 proxy sharing and forwarding
  (`leynet up --share-proxy`, `leynet up --socks [ADDR:]PORT=DEVICE`).
- Platform-neutral `leynet_core::Instant` (`leynet_core::clock`) enabling
  trap-free sans-I/O protocol timers on `wasm32-unknown-unknown` while remaining
  a direct alias for `std::time::Instant` on native targets.
- `leynet_status_name`, `leynet_network_owner` / `owner()`, and
  `LEYNET_QR_UNICODE` / `qrUnicode` across C, Swift and Kotlin, plus full
  `configJSON` / `extensions` / `networkIo` / `requiring` parity on Swift's
  `LeyNetNetworkHandle(wrappedIdentity:wrappingKey:...)` initializer.
- `LeyNetNetworkIo` and `leynet_network_migrate` across C, Swift
  (`LeyNetNetworkIo`, `migrate(networkIo:)`) and Kotlin (`NetworkIo`,
  `migrate(networkIo)`) for interface-scoped VPN and mobile network migrations.
- Structured `leynet_core::Error` helpers (`code()`, `is_retryable()`,
  `needs_reconciliation()`, `hint()`) for programmatic recovery and diagnostics.
- `leynet` CLI recursive folder transfers (symlink-safe, strictly contained
  within the canonical inbox, bounded depth and file count), multi-profile
  support (`--profile` / `LEYNET_PROFILE` and `leynet profiles`), encrypted-at-rest
  identity keys (`--protect`, `identity.enc` `LNK2`, hidden terminal passphrase
  prompts, `leynet key protect|rotate|status`), user background service
  management (`leynet service print|install|uninstall|status` for launchd,
  systemd and Windows Task Scheduler) and shell completions
  (`leynet completions bash|zsh|fish|powershell`).
- `leynet_last_error()` redacted per-thread diagnostics across C, Swift
  (race-free per-error `LeyNetError.detail` with backwards-compatible
  `catch LeyNetError.<case>` matching) and Kotlin (`LeyNetException.detail`),
  plus idempotent graceful `leynet_network_shutdown` / `shutdown()` in C, Swift
  and Kotlin.
- `leynet create --lan` auto-detects the private IPv4 address and defaults to
  port 48774, `leynet invite --qr` / `--link` renders a terminal QR code and
  `leynet://pair/` deep link (accepted by `leynet join`), `leynet leave`
  cleanly removes local network state, `leynet doctor` inspects live health
  through a running `leynet up`, and `leynet` delegates commands through a
  running `leynet up` on Windows as well as Unix with ACL verification.
- `PairCode::qr_unicode` in `leynet-host` for compact terminal QR rendering,
  and Android AAR build verification in CI.
- Incoming transfer IDs, local cleanup, inbox checks, an aggregate pending
  limit and concurrent sends to independent devices. CLI transfer lists
  upgrade from v1 to v2 on their next change.
- Optional backup data relay for devices that cannot use the primary, saved with
  `--backup-relay` or `leynet relay`. Multi-member RPC servers and caller IDs in
  native clients, recovery-specific notices and application scenario replay.
- `leynet`, a command that pairs devices, sends files, shares TCP services and
  forwards ports. Forwarded connections survive network changes.
- Members keep working while the owner is away, for a time the owner chooses.
  They also restart and reach each other through the meeting point.
- `leynet-meet` and `leynetd` relays tell devices their public address, so that
  two devices behind ordinary routers connect directly.
- `queue` and `flush` move many messages without a round trip for each, in
  Rust, C, Swift and Kotlin.
- `leynet transfers`, `resume` and `cancel`. Files continue after either side
  restarts, and `leynet up` continues them by itself.
- `LeyNet::health` explains a network in words and fields, also in C, Swift,
  Kotlin and `leynet status`. It says whether a restart would work without the
  owner and reports a failed save.
- Listeners authorize any number of devices, or the whole network with
  `allow_members`, and use a channel only while a device has one open.
  `LeyNet::serve` does the same for services.
- Direct paths over IPv6.
- Durable command services in C, Swift and Kotlin, and `Request::begin`.
- Apps can read and require how well a device's key is protected.
- Files written by version 1 are kept as tests that later versions must open.
- `LeyNet::owner` and the directory state in snapshots.
- Packages for Linux, macOS and Windows with notices and a bill of materials, an
  optimized Swift package for iOS and an Android library.
- Fuzz targets, a NAT lab, nightly load tests and a release workflow.
- The LeyNet application API: durable pairing with a one-time code, reliable
  and replaceable channels, services, groups, ordered topics, resumable files,
  recovery after restarts, device accounts, ownership transfer, discovery and
  hardware keys.
- `leynetd`, an owner or relay with a local store, PostgreSQL leases or an
  experimental Raft store, and `leynet-meet`, a stateless meeting point. The
  same meeting point runs on Cloudflare Workers.
- Python `NetworkIo` and the Node.js `networkIo` option supply sockets and DNS
  for one network interface, as in Swift and Kotlin, and `migrate` replaces them
  after an interface change.
- Kotlin `inject` and `readPacket` exchange raw packets, and `version` and
  `validateContactCard` match the other clients.
- `leynet-core` can seal and open packets in buffers that the caller keeps
  (`send_channel_frame_into`, `receive_into`, `receive_frame_step`).
- `leynet_core::channel::named` contains the state machine of named channels,
  and `leynet_core::channel::SendWindow` the limit for unconfirmed data. Native
  and browser applications run the same code.
- `examples/throughput.rs` moves a fixed amount of data to compare two builds.
- `leynet.aio` is an `asyncio` client for Python, and `leynet.Host` gives access
  to raw packets and channels.
- The browser client sends and receives files of any size as a stream. A slow
  receiver makes the sender wait instead of filling its memory.
- `leynet up --proxy-egress lan|internet|any` limits what a shared proxy reaches.

### Fixed
- `leynet-ffi` maps `Error::CodeExpired` to `LEYNET_EXPIRED` and
  `Error::CodeUnavailable` to `LEYNET_UNAVAILABLE` instead of
  `LEYNET_CONFIGURATION`.
- Kotlin `Network` now wires `wrapped` to `LeyNetOptions.wrapped` so
  platform-wrapped keys satisfy `KeyProtection.WRAPPED`.
- Swift SDK split into focused modules with its own bounded worker threads
  (replacing unbounded global GCD dispatch) and default `allow: nil` on
  `listen(_:allow:)`; Kotlin SDK split into matching modules.
- `LeyNet::builder()` now preserves `.relay_fallback(...)` and
  `.network_io(...)` regardless of call order relative to `.config(...)`.
- Desktop SDK archives (`infra/scripts/package.py`) now bundle
  `include/leynet_pkcs11.h` and a relocatable `lib/pkgconfig/leynet.pc` file,
  verified by `infra/scripts/check-package.py`.
- Modularized `leynet-core::channel`, `leynet-host::messages`,
  `leynet-host::host::worker`, `leynet-ffi` (`host`, `tests`), and the Swift
  and Kotlin SDKs into focused submodules.
- Synchronized deployment profile budget tables, architecture binaries/artifacts
  and v1 format references in `specs/application-api.md` and
  `specs/architecture-and-boundaries.md`.
- After a connection breaks, an immediate retry opens a new channel. It could
  reach the one that was closing and fail a second time.
- Sending several files through a running `leynet up` no longer reports a file as
  failed because the running client had started it.
- Cancelling a file frees its space on the receiver. Abandoned incoming files go
  away after 30 days, and one device cannot reserve the whole allowance.
- Two members can send each other files and keep publications and commands for
  each other. Before, stored work was refused unless they had paired directly.
- The owner of a local network reaches its own meeting point even if a firewall
  blocks or delays its public address. `leynet` says when other devices may be
  blocked, retries a slow meeting point and names what to check.
- Forged handshakes can no longer keep two devices from renewing their session.
- Devices on slow connections open a direct path and keep it. When an answer took
  more than about a quarter of a second, their handshakes could replace each
  other for minutes and leave them on the relay.
- Slow DNS or a slow router no longer holds up packets from other devices, which
  could end a direct path.
- `leynet invite` and the dashboard check `--only` and `--ttl` before they show a
  code, and save them before the guest joins. A guest could end up without limits
  if saving them failed or the invitation was interrupted.
- Limits reach the other devices whatever their size. They were silently dropped
  above 64 KiB.
- The dashboard can invite the first device of a new network.
- In the browser client, `nextMessage()` returns every message in order instead of
  dropping those that arrive between two calls. RPC waits for room instead of
  failing on large messages, calls that could not be sent no longer count against
  the limit, and removing a contact or closing the client ends waiting calls.
- Calls that wait in the Node.js client no longer hold up other calls. More than
  three of them stopped everything else, including `send()`.
- Messages and files no longer wait a round trip for each chunk, and channels
  adapt to the path instead of a fixed window.
- Direct paths open within about three seconds after both devices are
  connected. Reordered directory pages could delay them by up to 20 seconds.
- An owner whose store is full refuses the change and keeps running.
- `leynetd status` works for a full network.
- Planned handover between owners no longer leaves a gap of several seconds.
- Folder sync no longer takes a file for deleted when it arrives during a scan.
  An unmounted drive no longer deletes the folder's files on other devices, and
  a private file stays private when a newer version replaces it.
- Folder sync finishes large files on slow connections and then goes on with the
  others. A folder with many files uses much less traffic while nothing changes,
  and one above the file limit keeps syncing.
- A partial file that a crash damaged is discarded, so sending the file again
  works. Large files on slow disks no longer time out before they start.
- LeyNet closes the port that it opened on the router when the network stops.
- A device that changes networks reaches its peers through the meeting point
  within a few seconds, also if they were connected at that moment. The meeting
  point asks the old connection whether anybody is still there, where it used to
  wait until that had timed out.
- An invitation code keeps working when the inviting device loses its connection
  to the meeting point for a moment.
- Two lost probes far apart no longer make LeyNet treat a path as too small for
  normal packets.
- An ordered topic opens again after a full disk or a power cut stopped it in
  the middle of a write.
- Cancelling a stream of a channel no longer blocks the messages after it.
- Closing a Kotlin `Network` or `Call` stops a call that is still waiting. It
  could hang until an invitation expired.
- Python `Peer` objects can be used in sets and as dictionary keys.
- `leynet service install` on Windows accepts folders that contain a space and
  end in a backslash.
- A service that finishes its answer no longer hears that the call was cancelled
  when the caller leaves right after reading it.
- A service that has no room for more calls tells every caller at once. Under a
  flood some callers waited until their own time limit.
- Large networks find the device for a packet at once, whatever their size.
- Sending and receiving over a direct path need far fewer memory allocations.
- A direct path is no longer held to 64 MiB/s, or 8 MiB/s on a phone. Channels
  follow what the path carries, about three times as fast on one computer. The
  limits in the background, on a low battery and under heat stay as they were.
  An app with its own `Scheduler` was held to 32 MiB/s without asking for it.
- File transfers are about twice as fast on fast paths and need half the
  processor time. Folder sync checks files several times faster on ARM.
- Folder sync takes files of up to 1 TiB. It skipped every file above 64 MiB.
  An interrupted file continues where it stopped, also after a restart, and
  small files no longer wait for large ones.
- Folder sync takes 100,000 files per folder instead of 1,024, in folders up to
  32 levels deep. Devices tell each other only what changed, also after a
  restart, and the list on the disk grows by what changed instead of being
  written again for every file.
- Folder sync gets many small files at once, copies a file that is already on
  the device under another name instead of sending it, and keeps the time of
  each file. A quiet folder needs less processor time.
- A file that arrives for an unmounted drive no longer makes folder sync take
  the drive's other files for deleted. A folder restored from a backup no longer
  ends up different on two devices without a word.
- Folder sync says why it leaves out a file, also when the name does not work on
  every system, and names a file that cannot be read or saved.
- A call to a service no longer waits until its time limit when the other device
  lost it, for example by restarting. It reports `DeliveryUncertain` after about
  two seconds.
- A shared proxy no longer reaches services that only listen on the sharing
  device itself, or cloud metadata, unless `--proxy-egress any` allows it.
- `leynet relay` works while `leynet up` runs. `leynet config set --backup-relay`
  refuses the network's own meeting point on every device. A member accepted it
  and then could not start any more.
- `leynet pipe` also works while `leynet up` runs, on either device. It ends by
  itself when the receiving command runs in a terminal, where it waited for
  Ctrl-D. Neither device takes a pipe for complete that broke off, or whose
  last bytes could not be written.
- `leynet up --sync notes=~/Notes` means the home folder in every shell. In zsh,
  fish and on Windows it made a folder with the name `~` and synced that one.
- A Node.js app with `keyStore`, `extensions` or `networkIo` no longer freezes for
  good when it calls something like `snapshot()` while LeyNet needs one of its
  callbacks. `leynet_thread_serve` offers the same to other runtimes with one
  such thread.
- The Gradle build in the Kotlin package works, with any Java from 17 on.
- In `leynet.aio`, groups, topics, subscriptions and durable commands work, under
  the names and with the arguments of the synchronous client.
- The npm package for browsers offers its WebAssembly file to applications, as
  `@barewordlabs/leynet-wasm/leynet_wasm.wasm`.
- In the browser client, a lost packet no longer costs up to 1,024 later messages
  that the sender believed delivered. A message that was refused with an error
  never arrives after all, and a device that wakes up with much left to send
  goes on instead of failing.
- A channel no longer stays closed when a device starts again while the
  connection stands still for about five seconds. Both ends ignored each other's
  answers until opening the channel timed out.
- An application hears the goodbye of a device that leaves right after it, and
  counts the receipts that arrive together with it. Before, it kept waiting on
  the channel and reported delivered messages as `DeliveryUncertain`.
- An idle channel no longer ends when its path changes at an unlucky moment. It
  opens again, as after any other change.
- Large transfers over a meeting point no longer break off when the network stands
  still for a moment. What had piled up then arrived all at once, and the meeting
  point ended the connection because of its limit. Native applications and
  browsers now keep track of what it has read.
- The browser package sends less than a meeting point accepts from one
  connection. Before, a file of more than 4 MiB on a fast connection made the
  meeting point end the connection. Set `relayBytesPerSecond` if yours has another
  limit.
- In the browser client, a call that timed out or was cancelled before it could be
  sent never reaches the service. It could still run there after an outage.
- A browser that goes on with a very large download answers the sender at once. It
  read what it already had first, and a native sender gave up after two minutes.
  If that part came as a stream, the finished file began with zeros.
- A browser client in a hidden page, where timers run late, stays connected and
  goes on sending.
- `WebRTCSignaling` accepts a browser's `RTCPeerConnection` in TypeScript too, and
  its example in the guide opens the channel that it needs. Copied as it was, the
  example ended in a timeout.
- A device that comes back after a change of network hears the others again at
  once. If one of them had tried to reach it in the meantime, that one's messages
  could stay unreadable for up to four and a half minutes.
- Renewing the keys of a direct path no longer interrupts it. Every four and a half
  minutes data took the relay for a moment, a host with `direct_only` stopped for
  good, and a service behind a gateway looked unavailable.
- Large networks and devices on slow connections get the list of devices whole. If
  its parts took longer than four seconds to arrive, a new device never got it.
- An owner that returns finds its members again within seconds, even at a crowded
  meeting point. Members open connections of their own only for devices that they
  cannot reach directly, a few at a time, and give them up for the owner. A dozen
  devices behind one address could keep it out for good.
- Everybody hears at once that a device leaves. Some still showed it as connected
  for up to 30 seconds, and its last messages could get lost, so that `receive()`
  waited forever.
- A message that is longer than the receiver allows ends its channel. On a raw
  channel its end arrived as a complete message.
- A channel keeps to the window of its peer when the first acknowledgement gets
  lost. It could send too much and end.
- One device that stops reading can no longer fill the memory of a Cloudflare
  meeting point, which serves everybody else as well.
- A Cloudflare meeting point that wakes up does not take connections for alive that
  it has closed. Two devices could miss each other for up to 42 seconds.
- A browser client whose connection dies without a word connects again after 15
  seconds. It could stay offline for many minutes.
- In the browser package, a WebRTC path that stops working without closing gives
  way to the meeting point within seconds. The peer went offline, although the
  meeting point was there.
- `WebRTCSignaling` leaves an application's own data channels alone.
- Pairing in the browser fails on both sides if the approval takes too long. The
  inviting side saved the contact, although the other device got an error. An
  invitation ends at once when either device leaves, not after 26 seconds.
- Stopping a host frees its port and its network interface before the call returns.
- With an application's own `DatagramCarrier`, one device that cannot be reached no
  longer keeps the others from connecting.
- With port mapping, a device behind two routers announces an address that others
  can reach.
- On Windows, one refused or oversized packet no longer stops receiving for 200 ms.
- The time that a computer sleeps counts for a saved list of devices after
  `resume()` as well. A removed device could stay accepted for too long.
- Closing an `RpcClient` in the browser ends its calls for the service as well, and a
  new one on the same channel gets no replies that belong to the old one. Calls
  fail at once when their `RpcServer` closes.
- In the browser package, a filter or listener of the application that throws costs
  nobody else a message, waiting without a time limit works, a stream that is only
  read in part is closed, receipts arrive in any order, and `connectPeer()` can be
  called again when the browser refused the WebSocket.
- A Node.js worker thread or program that ends while a network with `keyStore`,
  `extensions` or `networkIo` is open no longer aborts the process. These objects
  can be instances of a class, whose functions are called as methods.
- In Node.js, `close()` on a network, a channel, a group, a call or a recovery watch
  ends the calls that still wait on it. Their promises stayed pending, and a waiting
  `accept()` kept the program running for three minutes. `shutdown()`,
  `cancelInvite()` and `close()` work however many calls are waiting, and
  `topic.lag()` no longer freezes the program while `advance()` runs.
- Closing a channel or a group in Python or Kotlin ends the calls that still wait on
  it. `close()` itself waited until a device that was away came back. C has
  `leynet_messages_cancel` and `leynet_group_cancel` for this, and Swift `cancel()`.
- A Python program that ends while a network with its own callbacks is open really
  ends. Up to Python 3.13 it hung.
- In `leynet.aio`, cancelling `accept()` or `review()` withdraws the invitation. The
  wait went on unseen and let in the next device.
- In Swift and Kotlin, calls that wait for another device no longer hold up other
  calls. With 64 of them, not even `shutdown()` got through.
- In Swift, `delegated` refuses a threshold of 0, which approved a device without
  any vote, and stops when its task is cancelled.
- In Kotlin on a desktop, folder and channel names with accents work whatever the
  computer's own encoding is.
- The C header says which functions take a timeout of 0 as no limit. It gave that as
  the general rule, although most of them return at once.
- The limits of guests hold on every device. Each command of the owner tells the
  others who belongs to the network and what its guests may do, not only
  `leynet up`, and a device refuses everyone that the owner has not named. A guest
  could use everything on devices that had not heard of its limits. A device that
  has not heard from the owner yet lets only the owner in, and says what to do.
- When the time of a guest is up, its open connections, proxy connections, pipes
  and incoming files end, also on other devices while the owner is away. They
  stayed open.
- Only the command or page that made an invitation can withdraw it. A second
  `leynet invite`, even one with a wrong option, cancelled the one that was
  waiting, and its guest could end up with the limits of another one.
- The page of `leynet up --http` takes orders only from a browser that has opened the
  address with the key. Every program and user on the computer could invite and
  remove devices with it.
- A program at either end of a forwarded port, the shared proxy or a `.localhost`
  address gets an error when its connection breaks off. Half a download looked
  like a whole one.
- Up to 72 connections with one device work at once, and further ones are refused
  at once. Above about 30, new ones hung for half a minute.
- `leynet up` accepts several `--socks` ports for the same device. Only the first
  one worked.
- The shared proxy also blocks the addresses in public and private ranges where
  Alibaba Cloud, Azure, AWS and Google Cloud give out metadata.
- A standby `leynetd` relay takes over with the certificate that is on the disk at
  that moment. It used the one from its own start, which could have expired.
- `leynet service install` starts a program that is still there after an upgrade with
  Homebrew, and restarts a running systemd service with its new options. On
  Windows the service no longer ends after three days, and paths can contain any
  characters.
- zsh completes the options of `leynet up` and `leynet create`.
- While a device creates an invitation or waits for the approval to join, everything
  else on its network goes on. `snapshot()` and `status()` hung for up to half a
  minute, `suspend()` waited for the approval, and with a built-in meeting point
  `invite()` could fail right after another device had left.
- `review()` and `accept()` only take the device of the invitation that was active
  when they started, and fail with `Cancelled` once that is withdrawn.
- After a change of networks, `suspend()` or `resume()`, messages that have not left
  the device take the next path, and the first call to a service connects again by
  itself. They failed with `DeliveryUncertain`, and the channel ended.
- `send()` no longer waits forever when its channel ends while it waits for room.
- A large message gets its turn beside a busy channel. It could wait for as long as
  smaller ones kept coming. A channel whose other end is gone no longer takes the
  room of the others.
- Durable transfers survive changes of the network and go on where the file stopped,
  and a paused network uses up no attempts. The sender gave up at the first change,
  and the receiver kept waiting.
- A service that a member offers goes on after `suspend()` and `resume()`.
- Taking away a device's access to services ends its open channels and calls at once.
- An owner can still remove devices after 4,096 others have left. Each attempt failed
  and stopped the network. When 4,096 devices are blocked, `revoke()` fails without
  stopping it.
- A faulty device no longer ends an ordered topic or a recovery pass for the others.
- Storage that was just closed can be opened again at once, also while the application
  starts another program. Now and then it was still taken for busy.
- An owner whose handover was interrupted while it was saved does not start again
  until its store has been reopened.
- A cancelled call also ends on the other device if too many messages wait here.
- A call ends at its time limit on both devices, also if the application keeps it
  without reading the reply. The service waited for as long as that device was
  there.
- A guest without the right `sync:NAME` can no longer change files in that folder. When
  the right ends, the other devices stop taking files from the guest within about a
  second.
- Folder sync leaves out LeyNet's own folder and every other LeyNet home, and never sends
  or takes a file that can be the key of a device. Syncing a home folder could send the
  private key, and a guest could stop the folder and the next `leynet up` with such a file.
- A folder that cannot be synced no longer keeps the rest of `leynet up` from running. It
  says why, and the folder starts once that is solved.
- A folder with 100,000 files can be renamed or replaced. Files were deleted on the other
  devices when there was no room for their new names.
- Folder sync keeps both versions of a file after its list was lost or came back from a
  backup. Edits could disappear, and new files with an old name were deleted.
- Folders on another drive inside a synced folder are left out, and `leynet up` says so.
  Unplugging such a drive deleted its files on all other devices. This also concerns
  Btrfs subvolumes and Docker volumes.
- Files and folders that move, or whose names change their case, are renamed on the other
  devices, not sent or copied again. Large files were missing there meanwhile, and a
  folder could stay empty.
- A file can take the name of a folder, and the reverse. If both changed at the same time,
  the file gets a conflict name on every device.
- On a Mac, files with accents in their names sync on exFAT, FAT and HFS+ drives.
- A file that does not fit on the disk is no longer downloaded again and again. It arrives
  once there is room.
- Conflict copies and partial downloads of a private file are private, too.
- Two conflict copies from the same second are no longer mixed up, which could delete one
  of them.
- A device that only uses services can join whatever virtual address its ID leads to. In
  a network with many devices joining failed by chance, and both sides got a misleading
  message.
- Received files can be saved on drives without hard links, such as those with exFAT. All
  of a file arrived, but saving it failed, and the sender tried again without end.
- Devices know each other by the names that the owner gave them. Between two members,
  `leynet send phone` and `2222=laptop/ssh` said that there is no such device. New names
  arrive within seconds, and the owner can name itself with `leynet rename owner NAME`.
- A name that two devices share is an error everywhere, and a name never stands in for an
  ID.
- Right after `leynet create`, `leynet status`, `leynet doctor` and the dashboard no longer
  say that the device is in no network. They say how to add the first device.
- `leynet service print` says that a protected key needs `LEYNET_KEY_PASSPHRASE`, as
  `leynet service install` does.
- The buttons of an invitation on the dashboard say whether they copy the code or the
  link.
- An answer through a forwarded port, the proxy or the dashboard's addresses arrives
  completely if the service closes while the program is still sending. It used to break
  off in the middle.
- The shared proxy reaches a host if at least one of its addresses is allowed. From
  networks without IPv4 it also reaches hosts that only have IPv4.
- `leynet send` takes folders with up to 50,000 files and leaves out hidden ones, and says
  how many. One `.DS_Store` or more than 256 files stopped the whole folder.
- `leynet cancel` and `leynet resume` accept the name of a folder that was sent.
- Synced scripts stay executable and private files private. They arrived as ordinary files
  that everybody on the computer could read.
- `leynet up` says once that hidden files are not synced. They were left out without a
  word.
- A guest can no longer fill the memory and the disk of other devices with endless
  histories of synced files.
- A synced file never replaces one that appeared under its name a moment before.
- Every connection opens about 50 ms faster. Forwarded ports, the proxy, calls and each
  file of `leynet send` waited for a timer.
- A new connection waits up to two seconds for the place of one that is just ending. Tools
  with many short connections were refused below the limit. A few devices can also no
  longer take all places together.
- A client of a service, or a channel, can be opened again right after the last one was
  dropped. That failed now and then with `state`.
- A device that was declined, or that nobody approved in time, hears that. It was told that
  its code did not match. There are now 20 seconds for the approval instead of 12.
- A removed device and a guest whose time is over say so in `leynet status`. They looked as
  if the owner was only away.
- Two devices in a network cannot get the same name any more.
- `leynetd invite` also prints the whole invitation that people enter on a device.
- The dashboard offers no web address for services such as `ssh`, its buttons say for which
  device they are, and it lists at most 100 transfers.
- `Peer::status()` has no `address` and no `mac` for a device that only uses services,
  because another one can have the same.
- A file and a folder, or two folders, whose names differ only in case end up the same on
  every device. On a Mac or Windows their files stayed missing for good. If one device
  cannot have both names, one of them ends everywhere: a file gets a conflict name, and
  two folders become one.
- `leynet send` says when the other device's disk has no room for a file, and tries again
  later. It blamed the network and filled the disk again and again, so that nothing else
  fitted there.
- Files sent with `leynet send` keep the time of their last change and stay executable.
  Only their owner can read them, as before.
- One symlink, one name that does not work everywhere or a ninth folder level no longer
  stops a whole folder. `leynet send` leaves out what it cannot send, also empty folders,
  and says what and why. It also names a file that is missing or cannot be read.
- Many small files arrive more than a hundred times as fast. 3,000 of them took five
  minutes and now need a few seconds.
- Offers that are refused or never sent no longer leave folders in the inbox.
- Folder sync no longer reports "No such file or directory" for files that arrive a moment
  later.
- Folder sync no longer leaves hidden partial copies behind when a file has ended or arrived
  in another way. They took up space for a week.
- A conflict copy that gets its first name back is no longer lost while another device is
  still making the same copy.
- `leynet status`, its `--json` form and the dashboard show synced folders with their
  number of files, conflicts, what is not synced and why, and what stops them.
- An exFAT drive on a Mac no longer keeps synced files and folders with names such as "é"
  that were deleted elsewhere, and empty folders there give way to a file.
- The connections of a guest end on its own computer too when its time is over. Programs
  there waited for up to a minute and a half.
- If a part of `leynet up` ever ends because of an error, the program fails with an error
  too, so that a service starts it again. It ended as if somebody had stopped it.
- The dashboard keeps the keyboard focus when it refreshes, every four seconds.
- `--proxy-egress internet` no longer reaches devices in the same network that have a
  public IPv6 address.
- `FileStorage` says why it refuses a folder that others can open. That is now an I/O error
  and no longer `denied`.
- `leynet create` says what to do after a `leynet join` that failed.
