# Changelog

All notable changes to LeyNet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-24

Initial public release of LeyNet v1.

### Changed since earlier commits
- All wire and stored formats are now version 1, without support for the
  formats of earlier commits. Devices and `leynetd` stores from those commits
  must be set up again. Their files are refused and left as they are.
- `require_negotiation` is gone from the Rust, C and daemon configuration. Peers
  always agree on versions during the handshake.
- The C interface has one call for each job, with options structures, and
  every network function starts with `leynet_network_`. The Swift and Kotlin
  clients follow.
- Managed networks ask their meeting point's host name for their public address
  on UDP 3478 when `stun` is not set. Set it to an empty string to prevent this.
- Update your meeting points, `leynet-meet` or the Cloudflare Worker, before you
  use the browser package. They now send messages of 8 bytes straight back, which
  tells browsers what has arrived. With an older one, browsers need a few seconds
  longer to connect, and large uploads can still break off as described below.

### Added
- **SOCKS5 egress isolation (`--proxy-egress lan|internet|any`):** Default `lan`
  policy blocks loopback, link-local/cloud metadata (`169.254.0.0/16`),
  IPv4-mapped/IPv4-compatible/SIIT IPv6 bypasses, NAT64/6to4/Teredo (via a
  fail-closed IPv6 allowlist), and (under `internet`) RFC 1918 / CGNAT / ULA
  ranges, resolving DNS once and dialing the validated IP to prevent DNS
  rebinding.
- **High-scale folder sync (`leynet up --sync`):** Modular delta-sync engine
  supporting up to `100,000` files per folder (up to `1 TiB` per file, 32 nested
  directories), summary-based change queries, local content-hash move/copy
  deduplication, atomic `O_NOFOLLOW` writes, and `.conflict-*` preservation.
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
  revocations, and transfer cancellations.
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
- Swift SDK split into focused modules with a dedicated bounded worker queue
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
- A device that changes networks reaches its peers through the meeting point at
  once, not only after the old connection there has timed out.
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
