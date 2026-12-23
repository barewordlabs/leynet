# Changelog

All notable changes to LeyNet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

The first release, 0.1.0, will contain what is listed here.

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

### Added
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

### Fixed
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
- Messages and files no longer wait a round trip for each chunk, and channels
  adapt to the path instead of a fixed window.
- Direct paths open within about three seconds after both devices are
  connected. Reordered directory pages could delay them by up to 20 seconds.
- An owner whose store is full refuses the change and keeps running.
- `leynetd status` works for a full network.
- Planned handover between owners no longer leaves a gap of several seconds.
