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
│   ├── application-api.md             # Pairing, storage and delivery contract
│   ├── compatibility.md               # Version rules and stored formats
│   ├── qualification.md               # What is tested and how to measure
│   └── architecture-and-boundaries.md # This document
├── crates/
│   ├── leynet-core/                   # Pure sans-I/O protocol crate
│   ├── leynet-host/                   # Embeddable platform-neutral peer runtime & switch
│   ├── leynet-daemon/                 # `leynet`, `leynetd` & `leynet-meet`
│   ├── leynet-ffi/                    # Reusable C ABI (`include/leynet.h`), Swift & Kotlin SDKs
│   └── leynet-wasm/                   # Pure `wasm32-unknown-unknown` core & TypeScript/ESM SDK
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
leynet-wasm   ──────────────────▶ leynet-core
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
    `channel::named` is the whole state machine of the named channels in the
    application API: the binding, the `LNE1` exchange, reliable messages and
    updates. `leynet-host` and `leynet-wasm` both run it, and add packet I/O,
    queues for the application and policy.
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
  - `leynet` — personal device CLI for pairing (including scoped, time-limited
    `--ttl`/`--only` guest grants and `grants`), recursive file/folder
    transfers, live bidirectional folder sync (`--sync`), cross-machine pipes
    (`pipe`), service discovery (`services`), friendly `.localhost` HTTP host
    proxying (`--http`), TCP service sharing/forwarding, zero-root RFC 1928
    SOCKS5 proxying (`--share-proxy`, `--socks`), optional LAN gateway port
    mapping (`--port-map`), multi-profile management, encrypted keys, user
    background services and shell completions.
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
| `raft` | SAC per voter with committed state, hard state and log tail | Raft with quorum reads, committed learner promotion, removal and leader transfer |

The optional features add capabilities. The config selects one of the
compiled backends. The default dependency graph excludes both the PostgreSQL
client and Raft. No storage backend changes the public mesh wire formats.

### 2.4 `leynet-ffi`

- The FFI crate enables `channel` and `serde` on `leynet-core` and requests
  no host features by default. Its optional `psk-gateway` feature forwards
  to `leynet-host/psk-gateway`. It must never request `tun` or `resident`.
- **Artifacts:** C99/C11 header (`include/leynet.h`), PKCS #11 adapter header
  (`include/leynet_pkcs11.h`), library targets (`rlib`, `staticlib`, `cdylib`),
  modular Swift Package (`swift/Package.swift`), modular Kotlin/JVM & Android
  bindings (`kotlin/`), zero-dependency Python `ctypes` package (`python/`),
  and zero-dependency Node.js/TypeScript Node-API binding (`node/`).

### 2.5 `leynet-wasm`

- Depends only on `leynet-core` (`channel`, `serde`), `getrandom`, `hex`,
  `serde`, `serde_json`, and `zeroize`. Strictly sans-I/O; never pulls
  `leynet-host`, `tokio`, `rustls`, or `tun`.
- **Artifacts:** Compact `wasm32-unknown-unknown` binary importing only
  `env.leynet_random` (`crypto.getRandomValues`) and a zero-dependency strict
  TypeScript/ESM SDK (`ts/`) supporting `/v1/meet` WebSockets and pluggable
  `WebRTC` `RTCDataChannel` carriers. Verified by `infra/scripts/check-wasm.py`,
  also against a native application that uses only `leynet_host::LeyNet`.
- Named channels hold their scope only while they are open. A scope that the
  application did not grant itself admits no raw `LNC1` channel.
- A data channel can stay open although its path is dead, in both directions or in
  one. While datagrams leave, each end sends 5 bytes every second, `LNA1` and a
  zero, and the other end answers with `LNA1` and a one. When nothing at all
  arrives for 1.5 s, no answer for 5 s, or for a second only datagrams over the
  meeting point, datagrams take the meeting point as well. After 5 s of silence,
  or 20 s without an answer, they take only the meeting point, until answers
  arrive again. These messages choose nothing but the path. WebRTC protects them
  between its two ends, and whoever can change them there can also drop the
  datagrams.

---

## 3. Platform-Neutral Runtime Seams

Desktop CI targets Linux, macOS and Windows. Mobile and embedded integrations
below describe design targets. ESP32 support is unverified and requires a
Rust `std` environment with allocation, a working `getrandom` backend and
caller-provided packet I/O. Bare-metal `no_std` targets are unsupported.

| Concern | Seam in `leynet-host` / `leynet-core` | Platform Implementations |
|---|---|---|
| Own addresses | `LocalIpProvider: Send + Sync` | `HostConfig::local_ip_provider` defaults to `RouteTableIpProvider`. A custom provider returns a LAN IPv4 address and, for direct IPv6 paths, a global IPv6 address. |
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
purpose, policy, identity, ttl, pass)` returns an invitation and code. The
pass is for a meeting point that asks for one, and `None` otherwise.
`Invitation::poll()` yields `Option<Pairing>`. The offerer calls
`Pairing::confirm()` after persisting the pairing or establishing the session.
On the joiner, the free function `leynet_host::claim_invite(endpoint,
app_domain, code, purpose, local_public_key)` returns a verified `Pairing`.
Its public fields are `peer` and `app_secret`.

### 4.3 Packets, channels and services

The [application API](application-api.md) owns a managed `Host`, storage
and an optional loopback switch. C, Swift and Kotlin/JVM use those Rust handles.
A `meeting::Server` on a public address also listens on a loopback port. The
process that hosts it connects there, so a firewall on the public address
cannot cut a device off from its own meeting point. `Server::reachable` checks
the public address. The host worker owns the authenticated mesh and keys registrations by
peer, scope and optional LNE1 route. A raw registration reserves its
scope. Routed registrations share an implicit scope grant until the last
one closes. The core owns the routed exchange and LNC1 session. The
host owns bounded queues and file I/O. A path revision fences the transport. An independent
registration identity fences handle replacement even on the same path.
Dropping a handle removes only its own registration and implicit grant.
Explicit grants remain until revoked or the peer leaves the directory. Duplicate live opens return `State`.
The raw inbox API requires its matching close.

The application message task owns one LNC1 session, drains at most 16
events per wake and processes bounded write and delivery queues. Both
retransmission and incoming ACK handling use the core session state
machine. Named channels enable `ChannelSession::with_congestion_control`.
This bounds new transmissions by local congestion state as well as
remote frame credit. The host runtime shares a paced byte budget among
all named channels to the same peer. A permit remains outstanding through
cumulative acknowledgment or local datagram submission. The core validates
LND1 bounds. The host enforces delivery policy and expiration. The RPC
router and file transfer protocol use dedicated bindings on the same pump.
A network generation also fences socket replacement across suspend or
migration, where a fresh worker could reuse an old path revision.
Raw callers can retain their own pacing policy.
External carriers and the simulation lab use the same public
`DatagramCarrier` and `LeyNet::drive` path in the host worker. Only
the simulator substitutes a paused clock for expiry and delivery.
The pump reserves one paced fragment at a time on a shared per-peer clock.
Control traffic bypasses the data clock. The pump continues reading while
waiting and records actual transmission time in the core for RTT estimation.
The message scheduler ages pending writes, bounds admitted bytes using
delivery rate and RTT, and reduces admission on loss. Deployment profiles
bound live pumps, outstanding calls and queue capacity. A receiver can
coalesce acknowledgments within a single bounded drain before message
completion. The daemon
and FFI builds have no runtime dependency on the simulator.

The scheduler bounds admission before waiting for an outgoing slot.
Interactive sends have reserved waiting capacity. The managed worker
and nested multipath carriers share the same bounded history algorithm.
Only data sends refresh recency. Path eviction never evicts a durable
receipt or roster grant. Pressure snapshots aggregate these counters
without exposing peer identifiers.

The owner polls the host for a verified pairing, then releases its lock
while the app reviews it. The host rechecks the network and invitation
generations before persistence. A pending record survives restart until
the application observes a negotiated peer and commits confirmation.
Transfer and publication journals may use independent directories or the
profile recovery book. A profile slot holds an exclusive lease across
network clones. Job mutations share the same serialized profile commit
as membership changes. Revocation blocks affected slots and invalidates
service eligibility before background topic cleanup. A serving request
locks its topic and then rechecks the profile. Membership updates release
the profile before locking any log.

Recovery inventory is a local administrative view. It projects the same
profile jobs, leases and writer fences used during admission. Compaction
keeps displaced records until the replacement manifest commits. Eviction
can drop compact receipts but cannot release a pending reservation or
reset a writer sequence. A topic checkpoint retains prior receipts only
across continuous membership with unchanged pins. Evidence is queried
by the authenticated writer on the current service.

Aggregate pressure is suitable for diagnostics without peer IDs. Detailed
resources attribute limits to the relevant peer or topic. A report drops
the profile lock before sampling flow and topic locks. The platform feeds
conditions into the managed host and scheduler. SDK policy closures run
outside these locks. Each native event subscription owns a broadcast
receiver and can outlive its network handle through the shutdown event.

On planned ownership transfer the old store commits a terminal record.
The successor validates the administrator-provided record against the
selected member identity and its pinned owner. Only the selected role,
roster, account bindings and directory policy move. The host retains
its own key slot. Each remaining device verifies the new owner separately.

The lower-level `Host` exposes these operations directly.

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
   service restart and, with `raft`, quorum loss, snapshot
   catch-up, voter replacement, leadership transfer and recovery over
   authenticated TCP. A separate virtual network test checks that a
   partitioned leader's uncommitted suffix disappears on convergence.
   The Unix script checks the
   default and individual HA feature builds as well as the combined build.
5. **Live PostgreSQL tests** run via [`test-postgres.sh`](../infra/scripts/test-postgres.sh)
   on Unix, including the Linux CI job. They exercise relay takeover after
   lease expiry, stale owner fencing and
   interrupted `move-owner` recovery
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
The client considers up to eight addresses from the scoped resolver.
It tries the alternate address family second when available, with a
seven-second shared connect budget. Each candidate needs a local route
probe through the same provider. A denied TCP connection stops attempts.
The client never retries a failed TLS handshake on a different address.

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

## Protocol and storage evolution

The [compatibility contract](compatibility.md) separates the public
protocol revisions from the storage and crate versions. The core
`compat` module owns the magic values and revision selection.
Mesh binds selection to authenticated directional sessions. Host passes
the stopped-host policy to each mesh it creates, including managed meshes.
`leynet-host` re-exports it. The core `simulation` feature supplies a sans-I/O scheduler.
The host feature of the same name adds the virtual port and paused Tokio
clock used by `simulation::Lab`. Both features are off by default.

The Raft actor owns the durable journal and serializes membership changes.
Before membership activation every original voter must advertise support
and catch up. A bounded worker writes a captured committed image outside
the actor. A timed-out export retains the worker permit until I/O finishes.
The network adapter resolves destinations against committed membership.
An immutable bootstrap list binds the original transport domain. Operator
commands travel over the private control endpoint. Monitoring reads a local
snapshot without exposing voter addresses on the HTTP endpoint. The
[operations guide](../infra/README.md) covers upgrades, replacement and
disaster recovery.

### Device keys and roster publication

The core accepts `identity::KeyHandle` in `Mesh::new`. A software
`Identity` converts into a handle. For an external slot the Snow resolver
uses the public card bytes as a selector and delegates static agreement
to `StaticKey`. Snow still owns ephemeral keys, ciphers, transcript and
handshake state. The same slot computes the shared secret for bilateral
meeting rooms. Core imports no token or OS library. The host resolves
profile salts through `KeyStore` and the application store pins public
cards. Native lifetime management lives in `leynet-ffi`.

Meeting legs, managed UDP, host packet workers, the embedded switch,
reservation lifetimes and native async calls share one process-wide Tokio
reactor. It uses two to eight async workers and at most 48 blocking workers. A semaphore bounds concurrent blocking DNS and
network-bound connects to 16, including canceled calls until they return.
Each leg retains its own bounded send queue, policy fence and backoff.
A full host event queue can drop datagrams. Reset notifications wait
asynchronously for space. An authenticated independent UDP path can
survive a meeting leg reset. Explicit resets still fence the route.
Blocking adapters, including synchronous reservation polling, use the
blocking pool. Rust callers retain their application runtime and its clock.
The core still sees explicit datagrams and instants. Custom packet devices
must remain nonblocking. The optional Windows TUN adapter keeps a
dedicated blocking read thread for the device. The simulation lab has its own 1,024-node bound
because it materializes a full topology.

Optional on-demand operation defers handshakes for newly learned member
pairs. The owner link remains active. The owner may notify the other
member of interest in a handshake. Both relay requests are still necessary
before forwarding. The directory
governs dormant and active peers equally. A snapshot has no side effects.

The mesh authenticates each directory page and applies only a complete
publication. Validation uses
sets for virtual address uniqueness. Point status requests use the peer
map directly. The message pump transfers validated frame ownership into
the session and drains up to four already-due data frames before yielding.
Each write retains its own rate reservation and path check.

### Shared application paths

The managed worker owns probing and data path selection. A carrier
receives only encrypted datagrams. The core enforces directory leases,
negotiation and channel authorization for every ingress and egress.
Switch framing and Cloudflare behavior are unchanged. Membership
projections are computed in the core from the owner's persisted edges.

The application recovery book adapts the profile store to the existing
transfer and fanout journals. Command and publication writers reserve one
sequence before dispatch. Confirmation replaces the reservation with a
high-water mark scoped to both public cards and the logical stream. A
topic change validates the roster and publishes its replacement under the
same lock that fences existing writers. The broadcast reducer is shared by application
and daemon hosts. The daemon supplies a fenced Storage implementation
that seals checkpoints with the resident profile. Raft remains isolated
in the daemon. Native bindings reuse these same application handles.

### Profile storage extensions

`Storage::payloads` opts into immutable publication objects. Implement
`PayloadStore` on the same exclusive writer and return the same object
namespace on every open. The host serializes these calls on blocking
threads while holding the profile lock. Do not re-enter the network,
wait for another operation on that profile or send traffic from a callback.
Keep inline storage by returning the default `None`.

* `put(id, bytes)` must durably publish exact bytes before returning and
  allow an identical repeated put. Never overwrite conflicting bytes.
* `get(id)` must check the 256 KiB limit before allocating and return a
  zeroizing buffer. The host verifies the content digest before parsing.
* The profile replacement is the commit point. After an ambiguous failure
  preserve both generations and reopen authoritative storage. No cleanup
  is safe based only on the failed caller's in-memory state.
* `retain(live)` can remove unreferenced objects only in this profile's
  namespace. It must be idempotent. Failed cleanup is retried on another
  successful save. It cannot invalidate the successful profile commit.

### Transport extensions

`PathPolicy` and `DatagramCarrier` can run on worker threads under a mesh
lock. Keep callbacks bounded, nonblocking and free of host re-entry. A
carrier owns a complete ciphertext on success. Only `Capacity`, `NoRoute`
and `Unavailable` permit another path to try the datagram. Ambiguous
acceptance must return `DeliveryUncertain`. Hooks may still be referenced
by workers after an application releases a network handle.

Rust, C, Swift and Kotlin can replace a managed policy with a copied
`PathPreferences` value. Validation precedes installation. Updates are
serialized with the worker, discard prior managed measurements and survive
suspend and resume on that network. Concurrent replacements use the last
successful installation. A native policy closure runs once on the caller's
side with a snapshot. It can suspend or fail without blocking a network
worker. Serialize updates in the application when snapshot order matters.

### Admission and recovery ownership

The application runtime owns a shared lifecycle notification, global and
per-peer masks and live flow limits. A notification carries no authority.
Waiters subscribe before inspecting current state and recheck after wake.
An in-progress open checks the effective masks and builder hook again
before reporting a bound channel. The runtime signals permit release
separately from lifecycle changes, so an idle listener can sleep while
the network remains paused. The C listener owns the Rust listener across
timeouts. Swift and Kotlin use the same handle across cancellation polls.
Native extensions retain the application's storage and admission contexts
through the last worker. They cannot re-enter LeyNet. Platform discovery
captures the generation before leaving the host and validates the result
on return. Telemetry sinks consume copied observations outside host locks.

Recovery uses the same profile slots, pin checks and delivery code as
manual operations. A pass holds a reference to the immutable metadata
it read and compares that reference under the acquired job lease. A
replacement with identical name and destinations still requires fresh
authorization. Up to eight concurrent opens share the existing group
delivery journal, with one write before fanout and one after. Receipts
remain individual. A bounded pass owns no detached retry task. Each
immutable job record caches its retry decision and decoded metadata in
memory. Changing the record invalidates both caches. Neither is serialized.
The application supplies file paths and decides how to resolve uncertain
delivery. Ordinary startup performs no automatic sends of queued work.
