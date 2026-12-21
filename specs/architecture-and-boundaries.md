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
    └── scripts/                       # `package.sh` and `check-boundaries.sh`
```

---

## 2. Crate Dependency Graph & Feature Isolation

```text
leynet-daemon  ──▶  leynet-host  ──▶  leynet-core
leynet-ffi     ──▶  leynet-host  ──▶  leynet-core
```

Separating `leynet-core`, `leynet-host`, and `leynet-daemon` into distinct
crates makes Cargo feature-unification leaks impossible by construction: an
embedded or mobile consumer depending on `leynet-core` cannot accidentally pull
`tokio`, `rustls`, `tun`, or `tokio-postgres` even when compiled inside a large
workspace alongside desktop binaries.

### 2.1 `leynet-core`

- **Allowed internal deps:** `[]` (zero).
- **Default features:** `[]` (includes `config`, `identity`, `mesh`, `join`,
  `rendezvous`, `stun`, `stream_carrier`).
- **Opt-in features:**
  - `channel` — reliable ordered `LNC1` channels (`AppScope`, `ChannelProfile`,
    `ChannelSession`, `Mesh::{grant_app_scope, send_channel_frame, ...}`).
  - `psk-rpc` — single-shot ephemeral `Noise_NNpsk0` `LNS1` RPC (`psk_rpc::{Key, Responder, exchange}`).
  - `serde` — `Serialize`/`Deserialize` derives for `Contact`, `Access`,
    `AddressPlan`, `PortPlan`, `AppScope`, `Status`, `DirectCheck`.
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
- **Default features:** `[]` (includes `Host`, `Profiles`, `Worker`, `Fence`,
  `ChannelHandle`, `meeting::{Switch, Server, Wire, Limits, Traffic}`, STUN
  direct-path worker, managed groups, and `LNJ1` short-code invitations).
- **Opt-in features:**
  - `tun` — OS virtual interface adapter (`PacketDevice` backed by `tun` crate
    on macOS, Linux, and Windows).
  - `psk-gateway` — enables `leynet-core/psk-rpc` and bounded forwarding of
    `LNS1` requests/replies to a caller-configured local UDP target or
    in-process `ServiceTransport`.
  - `resident` — enables `Host::resident` and `Profiles::{resident, take_owner}`
    for leased unattended owners (never activated in desktop/mobile client roots).

### 2.3 `leynet-daemon`

- **Allowed internal deps:** `["leynet-core", "leynet-host"]` (activates
  `leynet-host/resident` and optionally `leynet-host/psk-gateway`; MUST NEVER
  activate `leynet-host/tun`).
- **Binaries:**
  - `leynetd` — PostgreSQL-leased HA `owner` and `relay` service (with
    zero-downtime `SIGHUP` TLS certificate reload on Unix and Prometheus
    `# HELP`/`# TYPE` metrics).
  - `leynet-meet` — standalone self-hosted `/v1/meet` WebSocket switch (with
    optional native TLS termination, configurable limits, and graceful drain).

### 2.4 `leynet-ffi`

- **Allowed internal deps:** `["leynet-core", "leynet-host"]` (default features
  only — MUST NEVER activate `leynet-host/tun` or `leynet-host/resident`;
  optional `psk-gateway` feature).
- **Artifacts:** C99/C11 header (`include/leynet.h`), static/dynamic library
  targets (`staticlib`, `cdylib`), and Swift Package (`swift/Package.swift`).

---

## 3. Platform-Neutral Runtime Seams

Desktop CI targets Linux, macOS and Windows. Mobile and embedded integrations
below describe design targets. ESP32 support is unverified and requires a
Rust `std` environment with allocation, a working `getrandom` backend and
caller-provided packet I/O. Bare-metal `no_std` targets are unsupported.

| Concern | Seam in `leynet-host` / `leynet-core` | Platform Implementations |
|---|---|---|
| Local LAN IPv4 hint discovery | `trait LocalIpProvider: Send + Sync` | Default UDP-route probe on desktop/Linux/Windows; caller-injected Wi-Fi interface provider on iOS/Android/ESP32 (no hardcoded `"en0"` in `leynet-host`). |
| Virtual L2/L3 packet I/O | `trait PacketDevice: Send` + nonblocking `attach_ip` callback | Opt-in `tun` feature on macOS/Linux/Windows; `attach_ip` + `inject` for iOS `NEPacketTunnelProvider` and Android `VpnService`; in-memory channel for tests. |
| In-process service responder | `trait ServiceTransport: Send` (framed `LNS1` datagram pair via Rust `mpsc` or socket) | Works identically on Unix, Windows, iOS NetworkExtension, and Android without requiring `UnixDatagram`. |
| WebSocket switch dialer | Default `rustls`/`tungstenite` in `leynet-host`; sans-I/O `LNR1` framing in `leynet-core` | Desktop/mobile/server use `leynet-host`; embedded integrations can use `leynet-core::rendezvous` with board TLS (`mbedTLS`). |
| Profile file locking | `std::fs::File::try_lock` / `try_lock_shared` (Rust 1.89+ stdlib) | Cross-platform across macOS, Linux, and Windows. |
| Configuration & defaults | `HostConfig { address_plan, port_plan, app_domain, default_stun, ... }` | Every consuming app supplies its own subnet, ports, domain hash, and meeting-point/STUN defaults. |

---

## 4. Clean `Host` Control Surface

`leynet-host` exposes **strongly typed Rust methods** on `Host` (with optional
serde DTOs for IPC/RPC and FFI callers):

- **Profile & trust management:** `select_profile`, `create_profile`,
  `leave_profile`, `trust_contact`, `set_member`, `forget_peer`, `snapshot`.
- **Lifecycle:** `start(options)`, `stop()`, `start_switched(options, meeting, role)`.
- **Managed groups & short-code rendezvous:**
  - `create_managed_network(name, meeting, default_access, persist)`
  - `issue_invite(InviteSpec { purpose, selector_policy, meeting, ephemeral_identity, ... })`
  - `poll_invite(persist)` → `Option<InviteClaim { peer_pk, app_secret, confirm_handle }>`
  - `cancel_invite()`
  - `claim_invite(meeting, code, purpose)` → `ClaimedPairing`
- **Virtual packets & LAN sightings:** `inject`, `read`, `attach_ip`, `nearby`.
- **Reliable channels (`LNC1`):** `grant_app_scope`, `revoke_app_scope`,
  `open_channel(peer, scope)` → `ChannelHandle`.
- **Optional PSK service gateway (`psk-gateway` feature):** `set_service_gateway`,
  `attach_local_service`, `exchange_psk(peer, key, body, expected_revision)`,
  `peer_service_grant(peer)`.

Applications that want a domain-specific command protocol, custom telemetry, or
user-facing onboarding and recovery workflows implement that layer in their own
adapter crate on top of these typed methods.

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
   - PostgreSQL lease failover, stale-epoch fencing, and atomic `move-owner`
     tests for `leynet-daemon`.
