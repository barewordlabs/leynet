# LeyNet

[![CI](https://github.com/barewordlabs/leynet/actions/workflows/ci.yml/badge.svg)](https://github.com/barewordlabs/leynet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.97+](https://img.shields.io/badge/rust-1.97%2B-orange.svg)](rust-toolchain.toml)
[![Spec: LeyNet v1](https://img.shields.io/badge/spec-LeyNet%20v1-informational.svg)](specs/leynet-v1.md)

**Embeddable, platform-neutral encrypted peer mesh and transport stack.**

LeyNet connects desktop, mobile, server, and embedded peers with explicit
bilateral trust—no central account service, no public bootstrap directory, no
implicit LAN trust, and no OS route hijacking. Every application configures its
own virtual subnet (`AddressPlan`), port range (`PortPlan`), domain namespace
(`app_domain`), and channel scopes (`AppScope`), allowing multiple applications
to coexist on the same host and share a rendezvous switch without
colliding.

---

## Architecture

```text
                    ┌───────────────────────────────────┐
                    │   Consuming Application / SDK     │
                    └──────┬────────────────────┬───────┘
                           │                    │
                 ┌─────────▼─────────┐  ┌───────▼───────────┐
                 │   leynet-daemon   │  │    leynet-ffi     │
                 │ leynetd / -meet   │  │ C99 ABI + Swift   │
                 └─────────┬─────────┘  └───────┬───────────┘
                           │ (resident, !tun)   │ (!tun, !resident)
                           └─────────┬──────────┘
                                     ▼
                    ┌───────────────────────────────────┐
                    │            leynet-host            │
                    │  Tokio runtime · Profiles · STUN  │
                    │  Pluggable PacketDevice / IP /    │
                    │  ServiceTransport · LNR1 Switch   │
                    └────────────────┬──────────────────┘
                                     │
                                     ▼
                    ┌───────────────────────────────────┐
                    │            leynet-core            │
                    │     Pure sans-I/O protocol core   │
                    │  Noise_KK · LNM1 · LNC1 · LNJ1 ·  │
                    │    LNR1 · LNF1 · LNS1 · STUN      │
                    └───────────────────────────────────┘
```

### Wire Protocols (LeyNet v1)

| Wire ID | Protocol | Cryptography / Mechanism | Role |
|---|---|---|---|
| `LNM1` | Peer Mesh | `Noise_KK_25519_ChaChaPoly_SHA256` | Mutually authenticated UDP/stream tunnel, virtual IPv4/IPv6/Ethernet, 1-hop relay, reciprocal NAT introductions |
| `LNC1` | Reliable Channels | Multiplexed inside `LNM1`, SACK + `path_revision` fencing | Ordered, flow-controlled application streams that fail closed across path resets |
| `LNJ1` | Short-Code Join | `SPAKE2` (Ed25519) + `HKDF-SHA256` confirmation | Out-of-band 8-digit pairing codes with key confirmation and reflection resistance |
| `LNR1` | Meeting Switch | Binary `/v1/meet` WebSocket framing | Multi-app isolated (`app_domain`) opaque rendezvous & fallback relay (Rust + Cloudflare Durable Object parity) |
| `LNF1` | Stream Carrier | Bounded 16-bit length-prefixed framing | Carries `LNM1` / `LNJ1` over BLE, USB, TCP, or other ordered byte streams |
| `LNS1` | Single-Shot PSK RPC | Ephemeral `Noise_NNpsk0` | One-shot authenticated request/reply over ephemeral peer grants |

---

## Workspace Crates

| Crate | Purpose | Opt-in Features | Target Platforms |
|---|---|---|---|
| [`leynet-core`](crates/leynet-core) | Pure sans-I/O protocol engine (`AddressPlan`, `PortPlan`, `Mesh`, `ChannelSession`, `join`, `rendezvous`, `stream_carrier`, `stun`, `psk_rpc`). Requires `std` and platform entropy. No async runtime, TLS, TUN or DB. | `channel`, `psk-rpc`, `serde` | Linux, macOS, Windows |
| [`leynet-host`](crates/leynet-host) | Embeddable peer runtime (`Host`, `Profiles`, `ChannelHandle`, pluggable `LocalIpProvider` / `PacketDevice` / `ServiceTransport`) + Rust `/v1/meet` `Switch` & `Server`. | `tun`, `psk-gateway`, `resident` | Linux, macOS, Windows, iOS, Android |
| [`leynet-daemon`](crates/leynet-daemon) | SAC-backed owner/relay daemon (`leynetd`, never pulls `tun`, zero-downtime `SIGHUP` TLS reload, Prometheus `/metrics`) and standalone switch (`leynet-meet`). | `postgres`, `raft` | Linux, macOS, Windows |
| [`leynet-ffi`](crates/leynet-ffi) | Reusable C99/C11 ABI (`include/leynet.h`, `staticlib` + `cdylib`) and Swift Package (`crates/leynet-ffi/swift`) wrapping `leynet-host`. | `psk-gateway` | macOS, iOS, Linux, Windows, Android |

---

Desktop CI targets Linux, macOS and Windows. Mobile entries describe intended
integrations. Mobile and embedded builds, including ESP32, are unverified.

## Quickstart

Use a local checkout with the pinned Rust toolchain. The commands below run
from the workspace root. The crate examples use path dependencies while the
initial release is under review.

### 1. Embeddable Peer Host (`leynet-host`)

For an application next to the `leynet` checkout, add this to `Cargo.toml`.

```toml
[dependencies]
leynet-host = { path = "../leynet/crates/leynet-host" }
```

This demo starts and stops an ephemeral peer. In an application, generate a
key on first use, store the 32 bytes in the platform's secure key store, and
load the same key on subsequent starts. A missing or inaccessible existing
key should surface an error so users can recover their identity.

```rust
use leynet_host::identity::Identity;
use leynet_host::config::{AddressPlan, PortPlan, app_domain_from_namespace};
use leynet_host::{Host, HostConfig, Options};

fn main() -> leynet_host::Result<()> {
    let cfg = HostConfig {
        address_plan: AddressPlan::default(),
        port_plan: PortPlan::default(),
        app_domain: app_domain_from_namespace("example.org/my-app/v1"),
        ..Default::default()
    };
    let key = Identity::generate()?.storage_key();
    let mut host = Host::with_config(*key, vec![], cfg)?;
    host.start(Options { port: 0, ..Options::default() })?;
    host.stop();
    Ok(())
}
```

Run the included end-to-end examples:

```sh
cargo build --locked -p leynet-host --features psk-gateway --examples
./target/debug/examples/basic_mesh
./target/debug/examples/reliable_channel
./target/debug/examples/managed_group
```

### 2. Sans-I/O Embedded Core (`leynet-core`)

Use `leynet-core` for custom packet I/O without Tokio, TLS or TUN. The target
must provide Rust `std`, heap allocation and secure entropy via `getrandom`.
Bare-metal `no_std` targets are unsupported.

```toml
[dependencies]
leynet-core = { path = "../leynet/crates/leynet-core", default-features = false, features = ["channel"] }
```

### 3. C / Swift FFI (`leynet-ffi`)

Build `libleynet_ffi` and link against [`crates/leynet-ffi/include/leynet.h`](crates/leynet-ffi/include/leynet.h)
or consume the Swift wrapper in [`crates/leynet-ffi/swift`](crates/leynet-ffi/swift):

```sh
cargo build -p leynet-ffi --release
```

### 4. Self-Hosted or Serverless `/v1/meet` Switch

For local testing, start the switch on loopback.

```sh
cargo build --locked -p leynet-daemon --bin leynet-meet
./target/debug/leynet-meet --listen 127.0.0.1:8443
```

For a public listener, configure a matching PEM certificate chain and key.
DNS clients connect on port 443. Forward that port to the TLS listener.

```sh
./target/debug/leynet-meet --listen 0.0.0.0:8443 \
  --tls-cert /etc/leynet/relay/fullchain.pem --tls-key /etc/leynet/relay/private.pem
```

- **Cloudflare Workers + SQLite Durable Object:** see [`infra/cloudflare/README.md`](infra/cloudflare/README.md)

### 5. Unattended owner or relay

`leynetd` uses a local SAC file by default. One machine can serve a network
without running a database. For automatic failover, build with
`--features postgres` for PostgreSQL leases or `--features raft` for an
experimental three- or five-voter cluster with local SAC persistence.

```sh
cargo build --locked -p leynet-daemon --bin leynetd
```

See [Operating LeyNet](infra/README.md) for initialization, key handling,
service templates and recovery limits.

---

## Infrastructure & Operations

- **[`infra/cloudflare/`](infra/cloudflare/)** — Zero-ops Cloudflare Workers +
  SQLite Durable Object `/v1/meet` switch verified differentially byte-for-byte
  against Rust `leynet_host::meeting::Switch`.
- **[`infra/postgres/`](infra/postgres/)** — Row-level-security schema
  (`leynet.instances`) with monotonic lease epochs and wrapping-key sealing.
- **[`infra/systemd/`](infra/systemd/) & [`infra/launchd/`](infra/launchd/)** —
  Hardened Linux and macOS service definitions and config templates.
- **[`infra/monitoring/`](infra/monitoring/)** — Prometheus alert rules
  (`alerts.yml`, `alerts.test.yml`) and cross-platform synthetic WSS probe
  (`probe.py`).
- **[`infra/scripts/`](infra/scripts/)** — Release archive packager
  (`package.sh`) and full boundary/purity verification script
  (`check-boundaries.sh`).

---

## Security Model & Non-Goals

- Every peer identity is a pinned 32-byte X25519 static public key. Noncanonical
  and low-order public keys are rejected before allocating session state.
- `/v1/meet` switches forward opaque binary frames without inspecting Noise
  payloads, peer rosters, or join secrets, and isolate applications by 8-byte
  `app_domain` hash sent inside the first WebSocket frame (never in HTTP URLs or
  headers). The switch sees source addresses, room labels and public framing
  metadata. See [what the switch retains](infra/cloudflare/README.md#what-the-switch-sees-and-retains).
- Reliable `LNC1` channels carry monotonic `path_revision` fencing so transport
  resets surface explicitly without silently replaying in-flight mutations.
- **Non-goals:** LeyNet does not provide IP-layer or traffic-analysis anonymity
  (outer `LNM1` headers carry 8-byte peer IDs), multi-hop mesh routing, or OS
  DNS/default-route takeover.

To report a security issue privately, see [`SECURITY.md`](SECURITY.md).

---

## Verification

The full Unix verification gate includes live PostgreSQL daemon tests.
Install the [prerequisites](CONTRIBUTING.md#prerequisites), then run

```sh
./infra/scripts/check-boundaries.sh
```

---

## Documentation & Community

- [LeyNet v1 Wire & Runtime Specification](specs/leynet-v1.md)
- [Architecture, Crate Boundaries & Platform Portability](specs/architecture-and-boundaries.md)
- [Operating LeyNet (`leynetd` & `leynet-meet`)](infra/README.md)
- [Cloudflare Meeting-Point Switch](infra/cloudflare/README.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md)

## License

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Bareword Labs.
