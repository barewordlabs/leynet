# Changelog

All notable changes to LeyNet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- File senders keep the receipt route open for bounded acknowledgment
  processing before immediate shutdown. The Swift and C fixture checks
  five independent round trips with fresh destinations.
- SwiftPM packaging for arm64 iOS devices and simulators with a
  two-process recovery check against the packaged library.
- Event-driven recovery across Rust, C, Swift and Kotlin. Pending
  publications support up to 128 recipients independently of the live
  channel budget. Per-batch deadlines preserve successful receipts
  when another destination stalls and settlement commits.
- Native peer references, reusable listeners, scoped recovery loops, transfer
  reopening by key and a shared key-store check. PKCS #11 key objects must
  be private, persistent and have complete attribute values.
- Managed shutdown and owner retirement await the embedded listener's exit
  before releasing storage for immediate reuse.
- Recovery coalesces writes across up to eight recipients and detects job
  replacement. Admission changes stop pending opens and wake listeners.
- Relocatable macOS dynamic library and a consumer check that verifies which
  library each generation of the C client actually loads.
- Per-peer readiness, channel masks and live pacing caps. Listeners rearm
  after failed opens. Topic supervision waits through policy pauses and
  reports permanent refusal. Pressure overlays validate the base policy.
- Opt-in recovery passes with per-job results, explicit transfer reopening
  and cached inventory metadata. Swift and Kotlin support bounded idle
  read cancellation, profile and admission adapters, application scans,
  telemetry cursors and recovery through the C ABI.
- Recovery inventory and managed profile v10 with bounded terminal receipts,
  automatic reclamation under pressure and optional writer routes.
- Independent native event cursors, attributed resource reports and platform
  controls for metering, pacing, priority and channel admission.
- Ordered topics distinguish confirmed capacity refusal from ambiguous
  delivery and retain up to 32 epochs of writer receipts for continuing
  members. Recovery reports available actions and supports explicit discard.
- Managed profile v9 stores large publication records separately. Back up
  the complete directory. Upgrade readers before enabling writes.
- Disconnected members can follow a verified successor with dormant jobs.
  Old destinations are never redirected. Native clients gain typed network
  snapshots, live path preferences and asynchronous recovery operations.
- Managed profile v8 compacts completed writers, fences retired owners and
  tracks work blocked by revocation. Ordered topics support explicit reader
  withdrawal and in-place validated membership changes.
- Adjustable path history, bounded write admission, pressure reports and
  typed native recovery guidance. Virtual scenarios can inject write faults
  on either side of a durable commit.
- Mesh v4 streamed snapshots beyond 1,024 contacts and authenticated path
  probes. UDP, host workers, embedded switches and native async entry points
  share a process reactor.
- Rust trustee review, encrypted software identity recovery and ordered
  broadcast with durable per-writer receipts and subscriber cursors.
- Mesh v3 incremental publication, per-member acknowledgments,
  snapshot repair and optional on-demand connections. Meeting legs now share async workers.
- Live carrier changes, multipath policy, selective loss repair and
  per-peer pacing feedback. Correlate channel statistics with a bounded
  diagnostic timeline and inspect it with the doctor.
- Group delivery receipts, persistent publication jobs and owner-approved
  device replacement across Rust, C, Swift and Kotlin. Owner storage
  uses format 4 while identity blocks are active.
- Mesh v2 paged directory updates with a 1,024-entry peer budget and
  atomic replacement across loss and reordering.
- Static X25519 key handles for managed profiles, Noise and meeting rooms,
  native callbacks and an optional PKCS #11 adapter. External storage
  format 3 pins all public cards. Software storage without blocks uses v1/v2.
- Bounded pacing bursts, single-pass channel decoding, compact outbound
  queues and indexed peer status queries.
- Channel v4 streaming credit, reserved completion slots, paced frames,
  delivery-rate feedback, rearming listeners and service recovery.
- Asynchronous enrollment review, durable pending records, sequential
  command receipts, transfer journals and deployment profiles.
- Native cancellation, Swift async streams, Kotlin flows, local SDK
  packaging, live diagnostics, schedule replay and field qualification.
- Caller-driven datagram carriers shared by applications and the simulator.
- Channel v3 with pipelined reliable messages, sequenced datagrams, expiry,
  replacement, shared pacing and priority scheduling.
- Explicit listeners, discovery hints, enrollment approval, invitation QR
  and links, lifecycle events, socket migration and typed delivery uncertainty.
- Multiplexed streaming services, transfer controls, Kotlin/JVM bindings,
  expanded Swift and C APIs and a local qualification workload.
- Negotiated LNC2 routing, independent stream opens and resumable file
  transfers with publication receipts in Rust, C and Swift. The v1
  codec remains available for legacy peers and raw channels.
- Application-owned networks with durable pairing, named reliable channels,
  ordered streams, request/reply, diagnostics and C and Swift consumers.
- Adaptive retransmission timing, one-sided path recovery, directional
  bandwidth and queue limits in simulation.
- Adaptive send windows and bounded queues for named channels. Roster
  removals and lease expiry withdraw learned channel grants.
- Deterministic virtual UDP for the production host worker. Channel handles
  now own their registrations and duplicate live opens are rejected.
- `HostConfig::require_negotiation` and the corresponding owner service setting.
  Add this field or use `..HostConfig::default()` in Rust struct literals.
- Encrypted per-session protocol agreement with an optional strict policy, frozen v1 fixtures and rolling
  upgrade checks against the previous relay and control client.
- Versioned profile, SAC and Raft records and a PostgreSQL upgrade script.
  Back up before upgrading and follow the [migration guide](specs/compatibility.md).
- Raft learner provisioning, promotion, member removal, transfer, encrypted
  backup and recovery, private status and replication metrics.
- Seeded virtual network tests, trace reduction and replay for mesh and Raft.
- Rolling membership activation, background backup writes and service
  account storage paths for systemd and launchd.
- Cross-version C packet exchange, Swift profile migration, WSS load
  measurements and a three-machine Linux package test.
- **`leynet-core`**: Platform-neutral, sans-I/O LeyNet v1 protocol crate
  implementing `Noise_KK_25519_ChaChaPoly_SHA256` peer transport (`LNM1`),
  configurable `AddressPlan` and `PortPlan`, reliable ordered application
  channels with `path_revision` fencing (`LNC1`), SPAKE2 short-code rendezvous
  (`LNJ1`), `/v1/meet` switch framing (`LNR1`), bounded
  byte-stream record carrier (`LNF1`), single-shot ephemeral PSK RPC (`LNS1`),
  and STUN discovery helpers.
- **`leynet-host`**: Embeddable, platform-neutral peer runtime (`Host`,
  `Profiles`, `ChannelHandle`, pluggable `LocalIpProvider`, `PacketDevice`,
  `ServiceTransport`), optional `tun` / `psk-gateway` / `resident` features,
  in-process Rust `/v1/meet` `Switch` & `Server`, and runnable examples
  (`basic_mesh`, `reliable_channel`, `managed_group`).
- **`leynet-daemon`**: SAC-backed owner/relay service (`leynetd`,
  zero-downtime `SIGHUP` TLS certificate reload on Unix, Prometheus
  `# HELP`/`# TYPE` `/metrics`, cross-platform control channel) and standalone
  `/v1/meet` WebSocket switch binary (`leynet-meet`).
- **`leynet-ffi`**: C99/C11 ABI (`include/leynet.h`, `staticlib`/`cdylib`) and
  Swift Package (`crates/leynet-ffi/swift`) wrapping `leynet-host` without
  pulling `tun` or `resident`.
- **`infra/`**: Cloudflare Workers + SQLite Durable Object `/v1/meet` switch
  with Rust differential parity tests, PostgreSQL RLS schema, hardened
  `systemd` and `launchd` service units, Prometheus alert rules + test suite,
  cross-platform synthetic WSS probe (`probe.py`), boundary verification script
  (`check-boundaries.sh`), and release archiver (`package.sh`).
- Standalone SAC storage is the daemon default. Existing PostgreSQL
  deployments must enable the `postgres` feature. The experimental `raft`
  feature supports three or five voters and persists state on each host.
- Live PostgreSQL tests for relay failover, stale owner fencing and interrupted
  owner migration in the Unix verification gate and Linux CI.
- **`specs/`**: LeyNet v1 protocol and architecture specifications
  (`specs/leynet-v1.md`, `specs/architecture-and-boundaries.md`).

### Fixed
- Keep negotiated traffic on a compatible path during direct-link upgrades.
  Pace aggregate relay frames against the switch's wire-byte allowance.
- A full response queue could discard successful completion after eight
  unread chunks. Older negotiated sessions now apply shared backpressure.
