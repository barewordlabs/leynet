# LeyNet Architecture, Crate Boundaries & Platform Portability

> Workspace layout, crate boundaries, and platform portability seams for LeyNet.

---

## 1. Workspace Layout

```text
leynet/
├── .github/                           # CI workflow, issue forms, PR template
├── Cargo.toml                         # Workspace root (resolver = "2", edition = "2024")
├── AGENTS.md
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
├── SECURITY.md
├── rust-toolchain.toml
├── specs/
│   ├── leynet-v1.md                   # Wire & daemon protocol spec
│   └── architecture-and-boundaries.md # This document
├── crates/
│   ├── leynet-core/                   # Pure sans-I/O protocol crate
│   ├── leynet-host/                   # Embeddable platform-neutral peer runtime & switch
│   ├── leynet-daemon/                 # HA owner/relay daemon (`leynetd`) & `leynet-meet`
│   └── leynet-ffi/                    # Reusable C ABI (`include/leynet.h`) & Swift Package
└── infra/
    ├── cloudflare/                    # Cloudflare Worker + Durable Object `/v1/meet` switch
    ├── postgres/                      # `schema.sql`, `access.sql`
    ├── systemd/                       # `leynet@.service`, example configs
    ├── launchd/                       # macOS unattended owner plist example
    ├── monitoring/                    # `alerts.yml`, `alerts.test.yml`, `probe.py`
    └── scripts/                       # Boundary checks, PostgreSQL tests and packaging
```

---

## 2. Crate Dependency Graph & Feature Isolation

```text
leynet-daemon ──▶ leynet-host ──▶ leynet-core
leynet-ffi    ──▶ leynet-host
```

Both `leynet-daemon` and `leynet-ffi` also depend directly on `leynet-core`.
Cargo can unify features when building multiple workspace members together.
All core features remain sans-I/O. The boundary script checks the daemon and
FFI dependency trees separately so the host's optional `tun` adapter cannot
enter either dependency graph unnoticed.

### 2.1 `leynet-core`

- **Allowed internal deps:** `[]` (zero).
- **Default features:** `[]` (includes `config`, `identity`, `mesh`, `join`,
  `rendezvous`, `stun`, `stream_carrier`).
- **Opt-in features:**
  - `channel` provides reliable ordered `LNC1` channels through
    `channel::{AppScope, ChannelProfile, ChannelSession}` and
    `mesh::Mesh::{grant_app_scope, revoke_app_scope, send_channel_frame}`.
  - `psk-rpc` provides single-shot ephemeral `Noise_NNpsk0` `LNS1` RPC through
    `psk_rpc::{Key, Responder, exchange}`.
  - `serde` enables serialization of types including `Contact`, `Access`,
    `AddressPlan`, `PortPlan`, `Status` and `DirectCheck`. With `channel` it
    also enables serialization of `AppScope`.
- **Allowed external deps:** `snow` (pure Rust `use-chacha20poly1305`,
  `use-sha2`, `use-curve25519`, `use-getrandom`), `x25519-dalek`, `curve25519-dalek` (security floor), `hkdf`,
  `hmac`, `sha2`, `spake2`, `zeroize`, `getrandom`, `hex`, `thiserror`,
  optional `serde`.
- **Forbidden deps:** `tokio`, `futures-util`,
  `rustls`, `tokio-rustls`, `aws-lc-sys`, `ring`, `openssl`, `tungstenite`,
  `tokio-tungstenite`, `tun`, `if-addrs`, `tokio-postgres`, `clap`, `reqwest`,
  `objc2`, `esp-idf-svc`.

### 2.2 `leynet-host`

- **Allowed internal deps:** `["leynet-core"]` (enables `leynet-core/serde` and
  `leynet-core/channel`).
- **Default features** are empty. The public API includes `Host`, `Profiles`,
  `Fence`, `ChannelHandle`, `meeting::{Switch, Server, Wire, Limits, Traffic}`,
  managed groups and `LNJ1` invitations. `Host` manages its worker internally.
- **Opt-in features**
  - `tun` adds the `TunPacketDevice` implementation of `PacketDevice` on
    macOS, Linux and Windows.
  - `psk-gateway` enables `leynet-core/psk-rpc` and bounded forwarding of
    `LNS1` requests and replies to a configured UDP target or in-process
    `ServiceTransport`.
  - `resident` enables `Host::resident` and `Profiles::{resident, take_owner}`
    for leased unattended owners.

### 2.3 `leynet-daemon`

- The daemon enables `channel`, `serde` and `psk-rpc` on `leynet-core`, and
  `resident` and `psk-gateway` on `leynet-host`. It must never enable `tun`.
  Configuring a gateway at runtime is optional.
- **Binaries:**
  - `leynetd` runs an `owner` or `relay` service (with
    zero-downtime `SIGHUP` TLS certificate reload on Unix and Prometheus
    `# HELP`/`# TYPE` metrics).
  - `leynet-meet` — standalone self-hosted `/v1/meet` WebSocket switch (with
    optional native TLS termination, configurable limits, and graceful drain).

Storage lives entirely in the `leynetd` binary. The supervisor uses
`Store` for initialization, activation, load, acquire, renew, save and
release. All backends preserve the owner vault format and the private
control interface.

| Cargo configuration | Service state | Authority |
|---|---|---|
| Default | SAC `NativeStore` with one `LiveMap` record | Local writer lock and persisted epoch |
| `postgres` | PostgreSQL row | Conditional SQL lease and revision updates |
| `raft` | SAC per voter with committed state, hard state and log tail | Fixed-voter Raft with quorum reads and replicated writes |

The optional features add capabilities. The config selects one of the
compiled backends. The default dependency graph excludes both the PostgreSQL
client and Raft. No storage backend changes the public mesh wire formats.

### 2.4 `leynet-ffi`

- The FFI crate enables `channel` and `serde` on `leynet-core` and requests
  no host features by default. Its optional `psk-gateway` feature forwards
  to `leynet-host/psk-gateway`. It must never request `tun` or `resident`.
- **Artifacts:** C99/C11 header (`include/leynet.h`), library
  targets (`rlib`, `staticlib`, `cdylib`), and Swift Package (`swift/Package.swift`).

---

## 3. Platform-Neutral Runtime Seams

Desktop CI targets Linux, macOS and Windows. Mobile and embedded integrations
below describe design targets. ESP32 support is unverified and requires a
Rust `std` environment with allocation, a working `getrandom` backend and
caller-provided packet I/O. Bare-metal `no_std` targets are unsupported.

| Concern | Seam in `leynet-host` / `leynet-core` | Platform Implementations |
|---|---|---|
| LAN IPv4 hints | `LocalIpProvider: Send + Sync` | `HostConfig::local_ip_provider` defaults to `RouteTableIpProvider`. Applications can supply their own provider. |
| Virtual L2/L3 packet I/O | `PacketDevice: Send` | Supply a device at startup or use `attach_ip` and `inject` with a platform tunnel provider. |
| In-process services | `ServiceTransport: Send` with `psk-gateway` | `in_process_service_channel` connects a transport to a `LocalServiceEndpoint` without a Unix socket. |
| WebSocket switch | `leynet_host::meeting::Wire` | Uses `rustls` and `tungstenite`. Integrations with their own I/O can use `leynet_core::rendezvous` framing. |
| Profile locking | `lock_profiles(directory, moving)` | Local sessions use a shared file lock. Offline owner migration requires an exclusive lock. |
| Host settings | `HostConfig` | Configure `address_plan`, `port_plan`, `app_domain`, `stun`, `local_discovery`, `local_ip_provider`, `max_psk_body` and `max_psk_inflight`. Pass meeting endpoints separately. |

---

## 4. Rust host API

The calls below follow [`Host`](../crates/leynet-host/src/host/mod.rs).
Fallible calls use `leynet_host::Result<T>`. The table shows the success
value. A `persist` callback has type `FnOnce(&Profiles) -> Result<()>`.
It receives the proposed profiles and should report success only after
durable storage succeeds.

### 4.1 Profiles and lifecycle

Construct a host with `Host::new(key, contacts)`, supply settings with
`Host::with_config(key, contacts, config)`, or load saved profiles with
`Host::restore(key, profiles, config)`. Use `snapshot()` to read a `Snapshot`.

- On an idle host, `select_profile(name, create, persist)` creates a new
  profile when `create` is true and selects an existing one when false.
  Use `leave_profile(persist)` to leave a managed profile.
- `trust_contact(contact, persist)`, `set_member(id, name, access, persist)`
  and `forget_peer(id, persist)` update the roster and return a snapshot.
- Start with `start(options)` or `start_switched(options, endpoint, role)`.
  The switched role is `Option<ManagedRole>`. The corresponding
  `start_with_device` and `start_switched_with_device` methods take an extra
  `Box<dyn PacketDevice>` as their final argument. Call `stop()` to shut down.

### 4.2 Managed networks and invitations

| Host method | Success value |
|---|---|
| `create_managed_network(name, meeting, default_access, purpose, policy, persist)` | `(Snapshot, String)` with the first invitation code |
| `issue_member_invite(access, purpose, policy)` | `(Snapshot, String)` with a new code |
| `poll_member_invite(persist)` | `(Snapshot, bool)` with completion true after persistence and confirmation |
| `join_managed_network(meeting, code, purpose, profile_name_prefix, persist)` | `Snapshot` for the new member profile |

The owner chooses an `Access`, a `u8` purpose and a `SelectorPolicy`.
Use `cancel_invite()` to withdraw an outstanding invitation.

The [lower-level API](../crates/leynet-host/src/invite.rs) takes the
invitation parameters individually. `Invitation::start(endpoint, app_domain,
purpose, policy, identity, ttl)` returns an invitation and code.
`Invitation::poll()` yields `Option<Pairing>`. The offerer calls
`Pairing::confirm()` after persisting the pairing or establishing the session.
On the joiner, the free function `leynet_host::claim_invite(endpoint,
app_domain, code, purpose, local_public_key)` returns a verified `Pairing`.
Its public fields are `peer` and `app_secret`.

### 4.3 Packets, channels and services

- Send and receive packets with `inject(layer, bytes)` and `read()`.
  `attach_ip(sink)` installs a nonblocking IP callback. Report a LAN hint
  with `nearby(peer, address)`.
- For `LNC1`, use `grant_app_scope(peer, scope)` and
  `revoke_app_scope(peer, scope)`. `open_channel(peer, scope)` returns a
  `ChannelHandle`. Its `path_revision()` identifies the channel's path.
- With `psk-gateway`, set `Options::gateway` at startup or share a loopback
  target with `share_service_udp(Some((peer, port)))`. For in-process
  handling use `attach_local_service(peer, grant)` or
  `attach_service_transport(peer, grant, transport)`. Remove the shared
  service with `detach_shared_service()`.
- The same feature provides `peer_service_grant(peer)` and
  `exchange_psk(peer, key, body, expected_revision)`. Use `path_revision(peer)`
  to bind an exchange to the expected path.

---

## 5. Verification

`infra/scripts/check-boundaries.sh` enforces:

1. **`leynet-core` graph purity:** `cargo tree -p leynet-core --all-features`
   excludes the forbidden runtime, TLS, TUN, database and platform adapters.
2. **Feature & crate isolation:** `leynet-daemon` and `leynet-ffi` never pull
   `tun`; `leynet-core` and `leynet-host` compile cleanly across the documented
   feature matrix.
3. **Protocol & differential parity tests:**
   - Unit and integration tests for Noise KK replay/rekeying, `AddressPlan`
     validation/isolation, `LNC1` flow-control/SACK/`path_revision` reset,
     `LNJ1` PAKE reflection/substitution rejection, `LNF1` pre-allocation
     bounds, and `LNS1` single-use sessions.
   - Live multi-peer topology & managed direct-UDP upgrade tests.
   - Differential conformance tests executing identical `LNR1` multi-app
     reservation, selector-policy, matching, and limit scenarios against both
     Rust `leynet-host::meeting::Switch` and `infra/cloudflare/src/switch.mjs`
     (Node test runner).
4. **Daemon tests** exercise the default local writer, failed publication,
   service restart and, with `raft`, quorum loss, snapshot catch-up and
   leader replacement over authenticated TCP. The Unix script checks the
   default and individual HA feature builds as well as the combined build.
5. **Live PostgreSQL tests** run via [`test-postgres.sh`](../infra/scripts/test-postgres.sh)
   on Unix, including the Linux CI job. They exercise relay takeover after
   lease expiry, stale owner fencing and interrupted `move-owner` recovery
   with the deployed schema and restricted service logins. Plain Cargo test
   runs leave these tests ignored until the script provisions the database.

## Single-peer managed hosts

A host using `HostConfig.network = Some(Arc<dyn NetworkIo>)` delegates all
managed network operations to that generation, including reservation,
invitation claims and retries, WebSocket reconnects, route checks, STUN
resolution, LAN hints and the UDP data socket. The embedding platform must
scope DNS and bind sockets before connect or send. It must permanently
invalidate the generation on interface change, stop its host and discard
callbacks from that generation. No system resolver, unbound socket or
implicit local server substitutes for a failed scoped operation. TLS still
verifies the original hostname. The switch address syntax is unchanged.

`HostConfig.policy` defaults to `HostPolicy::Standard`. Restricted hosts
use an isolated managed profile with one `Access::Packets` contact and no
gateway, packet device, LAN server or forwarding role. Start a new host
from the protected profiles and identity for each change of authority.

* `Setup { scope }` permits a single enrollment into an empty profile and
  only the specified application scope. Its packet contact grants no live
  IP access. An owner must request `Access::Packets` for the invitation.
* `Verifying { peer, direct_only, scope }` pins the complete public key and
  permits IP plus the specified scope for a caller-bounded check.
* `Packets { peer, direct_only }` pins the complete public key and permits
  only IP. All three modes deny Ethernet and general services. The embedder
  enforces IP flow restrictions and authorization deadlines.

Open a scoped handle after authentication. Revocation closes the restricted
grant for this worker. Drop outstanding inboxes and handles on revocation,
session loss or shutdown. A meeting reset after pairing ends a temporary
worker. The permanent packet host can reconnect without acquiring new grants.
