<div align="center">

# LeyNet

**Pair once. Connect directly. Keep every byte yours.**

An embeddable encrypted peer-to-peer mesh, transport stack, and CLI — from a pure sans-I/O Rust core to native mobile, desktop, scripting, and WebAssembly SDKs.

[![CI](https://github.com/barewordlabs/leynet/actions/workflows/ci.yml/badge.svg)](https://github.com/barewordlabs/leynet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.97+](https://img.shields.io/badge/rust-1.97%2B-orange.svg)](rust-toolchain.toml)
[![Protocol v1](https://img.shields.io/badge/protocol-v1-brightgreen.svg)](specs/leynet-v1.md)

[Install](#install) · [Quick start](#quick-start) · [What you can do](#what-you-can-do) · [Use it in an app](#use-it-in-an-app) · [Architecture](#architecture) · [Meeting points](#run-a-meeting-point) · [Security](#security-posture) · [Status](#status-and-limits)

</div>

---

Two devices pair once with an eight-digit code. After that they authenticate
each other with Noise KK, find direct paths across NATs when their networks
allow it, and fall back to an encrypted relay when they do not. There are no
user accounts, no control server with decryption keys, and no implicit trust.

Use LeyNet as a standalone terminal tool (`leynet`) for file transfers,
conflict-safe folder sync, cross-machine pipes, TCP/HTTP service sharing, and
zero-root SOCKS5 proxying — or embed the same protocol stack directly into a
Rust, Swift, Kotlin, C, Python, Node.js, or WebAssembly/TypeScript application.

> **Security review status:** LeyNet `0.1.0` has not yet had an independent
> third-party security review. See [status and limits](#status-and-limits) and
> the [security audit scope](docs/AUDIT-SCOPE.md) before depending on it.

## Why LeyNet

Most peer-to-peer networking tools trade away either embeddability (requiring
root TUN drivers and vendor control planes) or protocol rigor (bolting pairing,
retries, and relays onto ad-hoc glue). LeyNet is built around four load-bearing
invariants:

- **No accounts, no trusted intermediaries.** Identities are local X25519 keys.
  Pairing uses one-time SPAKE2 (`LNJ1`) over an untrusted rendezvous switch
  (`LNR1`); all session traffic uses `Noise_KK_25519_ChaChaPoly_SHA256`
  (`LNM1`). A meeting point sees outer headers and timing, never payloads.
- **Explicit delivery semantics.** Reliable ordered channels (`LNC1`),
  fire-and-forget latest-only streams, streaming RPC, resumable SHA-256
  verified files, multicast groups, and ordered topics each return only when
  their stated guarantee has been met. Ambiguous outcomes stay uncertain and
  require explicit reconciliation rather than silent retries.
- **Strict sans-I/O core and closed dependency graph.**
  [`leynet-core`](crates/leynet-core) and [`leynet-wasm`](crates/leynet-wasm)
  pull zero async runtimes, TLS stacks, TUN drivers, or OS FFI crates.
  `leynet-daemon` and `leynet-ffi` never pull `tun`. Every boundary is
  machine-checked on every change.
- **Observable by design.** `network.health()`, `leynet status`, and
  `leynet doctor --json` report live paths, owner-offline grace windows,
  storage durability, and actionable notices — without leaking private keys,
  join codes, tokens, or payloads.

## What you can do

| Area | Surface |
|---|---|
| **Pairing & identity** | One-time 8-digit SPAKE2 codes, terminal QR (`--qr`), `leynet://pair/` deep links, passphrase-encrypted keys at rest (`LNK2` PBKDF2 + XChaCha20-Poly1305), multiple isolated profiles, and PKCS #11 / platform-wrapped hardware key slots |
| **Direct paths & failover** | Automatic upgrade from relay to direct UDP over IPv4/IPv6 using STUN and optional bounded LAN port mapping (PCP, NAT-PMP, SSRF-hardened UPnP-IGD); transparent backup data relay failover (`--backup-relay`) |
| **Files & folder sync** | Resumable, SHA-256 verified file and recursive folder transfers (`leynet send`, `transfers`, `resume`, `cancel`) plus live bidirectional conflict-safe folder sync (`leynet up --sync NAME=DIR`) |
| **Services, pipes & proxy** | Encrypted TCP port sharing & forwarding (`--share`, `--forward`), cross-machine resumable pipes (`leynet pipe`), zero-root RFC 1928 SOCKS5 proxying (`--share-proxy`, `--socks`), service discovery (`leynet services`), and a `.localhost` HTTP proxy + CSP/CSRF-hardened local mesh dashboard (`leynet up --http`) |
| **Guest access & governance** | Scoped, time-limited guest invitations (`--ttl 4h --only ssh\|files\|proxy\|pipe\|sync:<name>`) distributed mesh-wide from the owner with automatic expiry revocation (`leynet grants`), trustee-delegated enrollment, device accounts, and planned ownership transfer |
| **Application & browser SDKs** | Rust ([`leynet-host`](crates/leynet-host), [`leynet-core`](crates/leynet-core)), C99/C11 + PKCS #11, Swift/iOS, Kotlin/Android, zero-dependency Python `ctypes`, zero-dependency Node.js Node-API + TypeScript, and pure `wasm32-unknown-unknown` + WebRTC `RTCDataChannel` SDK |
| **Unattended infrastructure** | Stateless `/v1/meet` WebSocket + STUN switch (`leynet-meet`), Cloudflare Workers + SQLite Durable Object switch (differential-tested byte-for-byte against Rust), and HA owner/relay daemon (`leynetd`) with local SAC, PostgreSQL RLS, or optional Raft storage |

## Install

### CLI & daemons (`leynet`, `leynetd`, `leynet-meet`)

```sh
# macOS & Linux (Homebrew — prebuilt binaries + shell completions)
brew install barewordlabs/tap/leynet

# Windows (Scoop)
scoop bucket add barewordlabs https://github.com/barewordlabs/scoop-bucket
scoop install leynet
```

Prebuilt archives for macOS (Apple Silicon and Intel, signed and notarized),
Linux (static musl x86-64 and ARM64), and Windows (x86-64) — along with `.sha256`
digests, SLSA build attestations, and SDK packages — are published on
[GitHub Releases](https://github.com/barewordlabs/leynet/releases).

### Rust crates (crates.io)

Add the embeddable application runtime to a Rust project:

```sh
cargo add leynet-host
```

Or pick the exact layer you need in `Cargo.toml`:

```toml
[dependencies]
leynet-host = "0.1"   # application runtime, profiles, and /v1/meet switch
# leynet-core = "0.1" # pure sans-I/O protocol core (custom transports)
# leynet-ffi  = "0.1" # C99/C11 ABI + Swift, Kotlin, Python, and Node.js bindings
# leynet-wasm = "0.1" # wasm32-unknown-unknown protocol core
```

For Swift/iOS, Kotlin/Android, Python, Node.js (`@barewordlabs/leynet`), and
WebAssembly (`@barewordlabs/leynet-wasm`), see the
[bindings guide](crates/leynet-ffi/README.md) and
[WebAssembly SDK guide](crates/leynet-wasm/README.md).

<details>
<summary><b>Build CLI & daemons from source</b></summary>

Requires Rust **1.97+** (pinned in [`rust-toolchain.toml`](rust-toolchain.toml)):

```sh
cargo install --locked --git https://github.com/barewordlabs/leynet leynet-daemon
```

Or from a local checkout (executables land in `target/release`):

```sh
cargo build --release --locked -p leynet-daemon --bins
```

</details>

## Quick start

### Pair two devices on your local network

On the first device, create a network and print a one-time invitation code
(`--lan` auto-detects the private IPv4 address on port `48774`, or accepts an
explicit `IP[:PORT]`; pass `--qr` or `--link` for QR / deep-link output):

```sh
leynet create --lan
leynet invite --name laptop
```

If your firewall prompts, allow `leynet` to accept incoming connections. To
connect across the internet instead of a LAN, use a
[meeting point](#run-a-meeting-point).

On the second device, join with the code or `leynet://pair/` link:

```sh
leynet join
```

### Share files, folders, services, pipes, and a proxy

Stay connected on the first device to receive files, sync a folder, share SSH,
expose a zero-root SOCKS5 proxy, and serve the local mesh dashboard:

```sh
leynet up \
  --inbox ~/Downloads \
  --sync notes=~/Notes \
  --share ssh=127.0.0.1:22 \
  --share-proxy \
  --http 8080
```

From the second device, send files or folders, pipe streams across NATs, sync
the same folder, or reach shared services and proxies:

```sh
leynet send owner photo.jpg
leynet send owner photos/
leynet pipe owner --name backup < dump.sql.zst
leynet up --sync notes=~/Notes --forward 2222=owner/ssh --socks 1080=owner
```

Devices call each other what the owner calls them, so `leynet send laptop photo.jpg`
works between any two. `leynet rename` changes a name for everybody, and
`leynet rename owner desk` names the owner itself.

On the receiving end of a pipe, run `leynet pipe --listen --name backup > dump.sql.zst`.
Other `leynet` commands delegate transparently through a running `leynet up` on
Linux, macOS, and Windows.

A synced folder has the same files on every device that syncs it. Whatever somebody
changes or deletes on one device changes or goes on the others too, so sync does not
replace a backup. If a file changes on two devices before they hear of each other, the
later version keeps the name and the other one stays next to it as
`name.conflict-<device>-<time>`. Keep what you need, and delete or rename the second
file. `leynet status` and the dashboard list these conflicts, and what is not synced and
why. Folders without files are not synced.

On macOS, LeyNet can enable persistent APFS directory statistics on large
sync folders you own. This helps it notice edits without keeping every file
open. Set `LEYNET_SYNC_APFS_STATS=0` before starting `leynet up` to prevent
that change. See [macOS sync watching and resource limits](specs/sync-recovery.md).

<details>
<summary><b>Day-to-day CLI capabilities (grants, dashboard, profiles, encrypted keys, services)</b></summary>

- **Scoped, time-limited guest invitations:** pass `--ttl 4h` and/or
  `--only ssh` (or `files`, `proxy`, `pipe`, `sync:<name>`) on `leynet invite`.
  The owner tells every member who belongs to the network and what its guests may
  do. A member that has not heard from the owner yet lets only the owner in. When
  the time is up, the guest is cryptographically revoked and its open connections
  end. Run `leynet grants [--json]` to inspect active grants.
- **Local service discovery, `.localhost` proxy & mesh dashboard:** run
  `leynet services [--json]` to list shared services across online devices, or
  pass `--http [ADDR:]PORT` on `leynet up` to route
  `http://<service>.<device>.localhost:<port>/` alongside a zero-dependency,
  loopback-only interactive dashboard for viewing peers, paths, latencies,
  transfers, and grants, and for issuing/approving invites, renaming or revoking
  devices, and cancelling transfers. Open the address that `leynet up` prints. It
  contains a key, since every program on the computer can reach the page. Without
  the key, `http://localhost:<port>/` only shows the state. If a refresh stalls for
  six seconds, the page labels its last snapshot and retries when auto-refresh
  is on. After a restart, open the new address to manage the device. If an
  action times out, refresh to check the result before trying it again.
- **Resumable file recovery:** inspect queued and incoming transfers with
  `leynet transfers`, continue outgoing transfers with `leynet resume ID`, or
  discard either side with `leynet cancel ID` (incoming IDs start with `in-`).
  A running `leynet up` resumes outgoing transfers automatically. Defaults cap
  receives at 10 GiB per file and 40 GiB pending (`--max-file-mib`,
  `--max-pending-mib`). See [transfer details](specs/application-api.md#client-file-recovery).
- **Runtime configuration & diagnostics:** inspect or update port mapping,
  STUN, offline window, and backup relay settings with `leynet config show [--json]`
  and `leynet config set`. Run `leynet status` for live paths and
  `leynet doctor [--json]` for structured health, live gateway port-map probes,
  grants, and service checks. If a running `leynet up` does not answer a local
  status request within five seconds, Doctor reports a failed `daemon` check
  and continues the independent checks. The deadline applies only to the
  local status request. Doctor tries a temporary registration on the
  primary and backup meeting points without sending your pass. A pass-required
  response fails the check if the owner lacks a current pass or the address
  cannot receive one safely. Members may rely on the other device's pass.
  Doctor reports a policy note when access depends on either device's pass. Only an actual invitation tests whether the server accepts the pass.
  In JSON, `ok` summarizes the local checks. `registration_verified` is true
  only when every probed server accepted the temporary registration, false
  if any did not, and null if no registration was attempted. Invalid profile
  settings return a failed check and a nonzero exit code.
  A `registration_closed` result means the WebSocket opened and closed
  without confirmation. A pending invitation can use the last offer slot
  for your address. Check the server's offer limit and retry when the
  invitation ends.
- **Multiple profiles & encrypted keys at rest:** pass `--profile work` (or
  `LEYNET_PROFILE=work`) for isolated networks under `~/.leynet/profiles/`
  (`leynet profiles` lists them). A profile with unreadable settings shows
  `unknown` for its role. Use `leynet profiles --json` for its `settings_error`
  and repair guidance. Pass `--protect` on `create`/`join` or run
  `leynet key protect` / `leynet key rotate` to encrypt the device key in
  `identity.enc` (`LNK2`, hidden terminal passphrase prompt; unattended runs
  can use `LEYNET_KEY_PASSPHRASE`).
- **Background service & shell completions:** configure a macOS LaunchAgent,
  Linux `systemd` user unit, or Windows logon task with `leynet service print`
  or `leynet service install`. `leynet service status` says how to read its
  messages, among them the address of the dashboard. Generate completions with
  `leynet completions bash|zsh|fish|powershell`.

</details>

## Use it in an app

Every application runs inside its own isolated 8-byte `app_domain` derived from
a caller-supplied namespace. Add `leynet-host` from crates.io (`cargo add leynet-host`),
then give a host an identity, a namespace, a meeting point, and persistent storage:

```rust
let network = LeyNet::builder()
    .identity(identity)
    .namespace("com.example.workspace")
    .meeting("meet.example.com")
    .storage(FileStorage::open(directory)?)
    .build()
    .await?;

let peer = network.pair(code).await?;
let channel = peer.channel("documents").reliable().ordered().open().await?;
channel.send(document).await?;
```

On the owner side, issue a code, accept the peer, and listen for channels
(`allow_members()` admits every enrolled device; idle listeners hold no open
channels):

```rust
let code = network.invite().await?;
let peer = network.accept().await?;
let mut incoming = network.listen("documents").allow([peer.id()]);
let document = incoming.accept().await?.receive().await?;
```

Run both sides locally in one process:

```sh
cargo run --locked -p leynet-host --example documents
```

Pick the primitive whose return condition matches your contract:

| Need | API | Guaranteed when it returns |
|---|---|---|
| Reliable message | `channel.send` | The peer received and acknowledged it |
| High-throughput batch | `channel.queue` + await last receipt | Same guarantee without a round trip per message |
| Live state / cursor | `peer.channel("cursor").unreliable().latest_only()` | Sent; newer values supersede older ones |
| Streaming request/reply | `peer.service_client("history")` | Replies stream with flow control and cancellation |
| Large payload / file | `peer.send_file("archive", path)` | Verified (SHA-256) and durably saved; retries resume |
| Restart-surviving work | [Recovery](specs/application-api.md#find-and-reconcile-outstanding-work) | Durable job committed before dispatch |

The [application guide](specs/application-api.md) covers interactive approval,
multicast groups, ordered topics, mobile interface migration (`NetworkIo`),
hardware keys, and recovery.

<details>
<summary><b>Swift, Kotlin, Python, Node.js, WebAssembly, and C quickstarts</b></summary>

Full guides: [C / Swift / Kotlin / Python / Node.js](crates/leynet-ffi/README.md) ·
[Python](crates/leynet-ffi/python/README.md) ·
[Node.js / TypeScript](crates/leynet-ffi/node/README.md) ·
[WebAssembly / WebRTC](crates/leynet-wasm/README.md)

**Swift (macOS / iOS)**

```swift
let network = try LeyNetNetworkHandle(
    secret32: key, namespace: "com.example.workspace", directory: path,
    meeting: "meet.example.com")
let peer = try await network.pairPeer(code)
let channel = try await peer.channel("documents")
try await channel.send(document)
```

**Kotlin (JVM / Android)**

```kotlin
val network = Network(key, "com.example.workspace", directory = path,
    meeting = "meet.example.com")
val peer = network.pairPeer(code)
peer.channel("documents").use { it.sendAsync(document) }
```

**Python (`ctypes`, zero external dependencies)**

```python
from leynet import Access, Network

with Network(key, "com.example.workspace", directory=path, meeting="meet.example.com") as net:
    peer_id = net.pair(code)
    with net.peer(peer_id).channel("documents") as ch:
        ch.send(document)
```

**Node.js / TypeScript (`@barewordlabs/leynet`, zero npm dependencies)**

```ts
import { Network } from "@barewordlabs/leynet";

const net = new Network({ secret32: key, namespace: "com.example.workspace", directory: path, meeting: "meet.example.com" });
const peerId = await net.pair(code);
const ch = await net.peer(peerId).channel("documents");
await ch.send(document);
```

**WebAssembly / TypeScript (`@barewordlabs/leynet-wasm`, zero npm dependencies)**

This Node.js example opens a channel to the owner. Choose another authorized
member from `client.status().peers` to reach that member after the directory
arrives. In a web page, set `meetingEndpoint` to the
[origin-allowlisting proxy](crates/leynet-wasm/README.md#security-notes).

```ts
import { readFile } from "node:fs/promises";
import { LeyNetWebClient, loadLeyNetWasm } from "@barewordlabs/leynet-wasm";

const file = new URL(import.meta.resolve("@barewordlabs/leynet-wasm/leynet_wasm.wasm"));
const wasm = await loadLeyNetWasm(await readFile(file)); // in a browser: loadLeyNetWasm(fetch(url))
const client = LeyNetWebClient.create({ wasm, appNamespace: "com.example.workspace", meetingEndpoint: "meet.example.com" });
const { peerId } = await client.joinManagedNetwork(code); // invitation from the native owner
const channel = await client.peer(peerId).channel("documents");
await channel.send(document);
```

</details>

## How it behaves

- **One device owns the network.** It approves enrollments and publishes signed
  roster versions. Removing a device takes effect immediately for every member
  that can reach the owner.
- **Members keep working while the owner is away.** Members retain the last
  confirmed roster for a configurable offline window (one day by default) and
  reconnect through the meeting point. The tradeoff is explicit: a revoked
  device that cannot reach the owner retains access to other members that also
  cannot reach the owner for up to that window. Set the window to zero when
  immediate revocation outweighs offline availability.
- **Native paths upgrade on their own.** Traffic starts over the encrypted relay, then
  promotes to a direct UDP path when STUN / hole-punching succeeds (typically
  within a few seconds). Open channels stay live across path switches and
  backup-relay failover.
- **Switches cannot read or forge traffic.** A `/v1/meet` switch matches
  registration rooms and forwards opaque `LNM1` / `LNJ1` ciphertext. It holds
  no decryption keys and cannot impersonate a peer.

## Architecture

LeyNet is structured as five crates with a closed, one-way dependency graph
enforced on every change by [`infra/scripts/check-boundaries.sh`](infra/scripts/check-boundaries.sh):

```text
┌──────────────────────────────────────────────────────────────────────┐
│ Surfaces       leynet CLI · leynetd · leynet-meet · SDK bindings     │
├──────────────────────────────────────────────────────────────────────┤
│ Integration    leynet-daemon (SAC/PG/Raft) · leynet-ffi (C/Swift/    │
│                Kotlin/Python/Node) · leynet-wasm (wasm32 + TS/WebRTC)│
├──────────────────────────────────────────────────────────────────────┤
│ Runtime        leynet-host — LeyNet app layer, Host packet layer,    │
│                STUN/portmap, profiles, /v1/meet WebSocket Switch     │
├──────────────────────────────────────────────────────────────────────┤
│ Protocol Core  leynet-core — pure sans-I/O Noise KK (LNM1), SPAKE2   │
│                (LNJ1), channels (LNC1), rendezvous (LNR1), PSK RPC   │
└──────────────────────────────────────────────────────────────────────┘
```

```text
leynet-daemon ──▶ leynet-host ──▶ leynet-core   ✓
leynet-ffi    ──▶ leynet-host ──▶ leynet-core   ✓
leynet-wasm   ──────────────────▶ leynet-core   ✓
leynet-core / leynet-wasm ──▶ async/TLS/TUN/OS  ✗ forbidden
leynet-daemon / leynet-ffi ──▶ tun              ✗ forbidden
```

<details>
<summary><b>Workspace layout</b> (crates and infrastructure)</summary>

| Component | Path | Role |
|---|---|---|
| `leynet-core` | [`crates/leynet-core`](crates/leynet-core) | Pure sans-I/O protocol core (`LNM1`, `LNC1`, `LNJ1`, `LNR1`, `LNF1`, `LNS1`, STUN) |
| `leynet-host` | [`crates/leynet-host`](crates/leynet-host) | Embeddable Tokio runtime (`LeyNet` app layer, `Host` packet layer, profiles, optional `tun`, `/v1/meet` switch) |
| `leynet-ffi` | [`crates/leynet-ffi`](crates/leynet-ffi) | C99/C11 ABI (`include/leynet.h`, `leynet_pkcs11.h`) plus Swift, Kotlin, Python, and Node.js SDKs |
| `leynet-wasm` | [`crates/leynet-wasm`](crates/leynet-wasm) | Compact `wasm32-unknown-unknown` core module (`env.leynet_random` only) and zero-dependency TypeScript/WebRTC SDK |
| `leynet-daemon` | [`crates/leynet-daemon`](crates/leynet-daemon) | `leynet` CLI, `leynetd` HA owner/relay daemon (SAC, PostgreSQL, optional Raft), and `leynet-meet` switch |
| Cloudflare switch | [`infra/cloudflare`](infra/cloudflare) | Serverless Workers + SQLite Durable Object `/v1/meet` switch, differential-tested against Rust `Switch` |
| Operations & scripts | [`infra/`](infra/README.md) | `systemd` / `launchd` units, PostgreSQL RLS schema, Prometheus alerts, synthetic probe, and release packagers |

</details>

## Run a meeting point

Devices on different networks need one reachable meeting point. It holds no
accounts and persists no traffic; a small VM is enough:

```sh
leynet-meet --listen 0.0.0.0:443 --stun-listen 0.0.0.0:3478 \
  --tls-cert fullchain.pem --tls-key private.pem
```

Open TCP `443` for `/v1/meet` WebSockets and UDP `3478` for STUN address
discovery, then create the network with its hostname:

```sh
leynet create --meeting meet.example.com
```

You can also deploy the wire-identical switch on
[Cloudflare Workers](infra/cloudflare/README.md). It can
[serve only your own customers](infra/README.md#only-serve-your-own-customers) and limit how
much it forwards for each of them. Because Workers cannot answer
UDP, configure an explicit STUN server with `--stun HOST:PORT` on `leynet create`
and `leynet join`. Add a secondary relay with `--backup-relay` (or
`leynet relay`) on every device for automatic data failover.

For the `leynet` command, keep `leynet up` running on the owner's device, for
example with `leynet service install`. For unattended owners of your own
applications' networks, with failover and Prometheus metrics, run
[`leynetd`](infra/README.md).

## Security posture

- **Memory safety & fail-closed parsing:** `leynet-core` and `leynet-host`
  contain zero `unsafe` code, and production library paths avoid panicking
  `unwrap`/`expect`. Untrusted keys, wire frames, lengths, and stored records
  are validated before allocating buffers.
- **Secret handling:** Private keys, join codes, derived secrets, and
  passphrases are wrapped in `Zeroizing` and excluded from logs, diagnostics,
  and redacted FFI error messages (`leynet_last_error()`).
- **Explicit non-goals:** LeyNet does not provide IP-layer or traffic-analysis
  anonymity, multi-hop mesh routing, or system-wide DNS/default-route takeover.
  Outer `LNM1` headers carry 8-byte peer IDs, and UDP endpoints and packet
  timing are visible to network observers.
- **Auditing & disclosure:** See [docs/AUDIT-SCOPE.md](docs/AUDIT-SCOPE.md) for
  the full threat model, cryptographic inventory, and unsafe-code map, and
  [SECURITY.md](SECURITY.md) for private vulnerability reporting and release
  SLSA attestation / SHA-256 verification.

## Development

Run the full verification gate before opening a pull request:

```sh
./infra/scripts/check-boundaries.sh
```

The live terminal tests use Bash and Python 3 on Unix. The boundary script
runs the Fish, PowerShell (`pwsh`) and Zsh tests when installed and lists
missing interpreters. Use `LEYNET_REQUIRE_SHELLS=1` to require all three,
as the Linux CI job does. For a focused run with all shells installed, use
`cargo test --locked -p leynet-daemon --test shell_values -- --include-ignored`.

| Check | Command |
|---|---|
| Boundaries, clippy (`-D warnings`), rustdoc, Rust tests, PG tests, Cloudflare switch | `./infra/scripts/check-boundaries.sh` |
| WebAssembly build, import audit, TS strict check & live Rust interop | `python3 infra/scripts/check-wasm.py` |
| Python `ctypes` + Node.js Node-API suites & live cross-language interop | `python3 infra/scripts/check-scripting.py` |
| C, Swift & PKCS #11 native consumers | `python3 infra/scripts/check-consumers.py` |
| Kotlin JVM client against `leynet-ffi` | `python3 infra/scripts/check-kotlin.py` |
| Dependency advisories (workspace + fuzz lockfiles) | `cargo audit --deny warnings && cargo audit --deny warnings --file fuzz/Cargo.lock` |

See [CONTRIBUTING.md](CONTRIBUTING.md) for prerequisites, simulated networks,
fuzzing (`decoders`, `mesh`, `channel`, `named`, `saved`, `portmap`), and release
procedures.

## Status and limits

**LeyNet `0.1.0`.** All wire protocols and network stores use version 1; the
CLI upgrades older transfer lists on their next mutation. Review
[compatibility](specs/compatibility.md) before downgrading.

| Dimension | Current limit |
|---|---|
| Devices per network | `65,023` (or ~`1,300` with `leynetd`'s experimental Raft backend) |
| Single message size | `64 KiB` (use file transfer or streaming RPC for larger payloads) |
| Folder sync | `100,000` files per folder, each up to `1 TiB`, in up to `32` folders inside each other. Hidden files, LeyNet's own folder and folders on another drive are never synced. `leynet up` says what it leaves out and why. Files stay executable or private where the disk can store that; permissions of folders are not carried. If names differ only in case and one device's disk ignores case, one of them gets a conflict name, or two folders become one, on every device |
| Simultaneous open channels | `8` to `256` by [deployment profile](specs/application-api.md#deployment-profiles) (any number of devices may be authorized) |
| Symmetric NATs | Pairs behind endpoint-dependent port-mapping routers stay on the relay unless both have direct IPv6 |
| Browser package | Exchanges messages, files, calls and updates with [native applications and other browser clients](crates/leynet-wasm/README.md#who-it-can-talk-to). Managed enrollment reaches members authorized by the native owner through the meeting point. Bilateral pairing reaches the paired device. Web pages need an origin-allowlisting proxy. CLI commands use separate protocols. |

Loopback throughput measured on one busy laptop under simulated RTT with zero
loss (the 2 ms row is CPU-bound and varied by ~50%; run
[your own qualification check](specs/qualification.md#measure-it-yourself)
before sizing):

| Simulated RTT | One ordered channel | One verified file |
|---|---|---|
| `2 ms` | `86 MiB/s` | `37 MiB/s` |
| `20 ms` | `21 MiB/s` | `28 MiB/s` |
| `100 ms` | `4.6 MiB/s` | `6.4 MiB/s` |

On a direct path without added delay, two devices on one computer exchanged
140 MiB/s over one channel and 70 MiB/s as a verified file (Linux, ARM64,
`examples/throughput`, median of repeated runs). Folder sync brought 50,000
small files to the second device in under 20 s. One new file then follows within a
second, and a moved folder is moved there too, not sent again.

CI covers Linux, macOS, Windows, iOS Simulator, WebAssembly, Python, Node.js,
and Android AAR assembly. Android AAR builds have not been verified on physical
hardware yet.

## Documentation

| Document | Contents |
|---|---|
| [Application guide](specs/application-api.md) | Embedding LeyNet: channels, RPC, files, groups, topics, hardware keys, recovery |
| [Protocol specification](specs/leynet-v1.md) | Normative wire formats (`LNM1`/`LNC1`/`LNJ1`/`LNR1`/`LNF1`/`LNS1`) and cryptography |
| [Architecture & boundaries](specs/architecture-and-boundaries.md) | Crate dependency rules, feature isolation, and platform seams |
| [Bindings guide](crates/leynet-ffi/README.md) | C ABI, PKCS #11, Swift/iOS, Kotlin/Android, Python, and Node.js SDKs |
| [WebAssembly SDK](crates/leynet-wasm/README.md) | `wasm32-unknown-unknown` core, TypeScript ESM client, and WebRTC DataChannel carrier |
| [Operating guide](infra/README.md) | Running `leynet-meet` and `leynetd` (SAC, PostgreSQL, Raft, systemd, launchd, monitoring) |
| [Cloudflare switch](infra/cloudflare/README.md) | Serverless `/v1/meet` Workers + Durable Object deployment |
| [Compatibility](specs/compatibility.md) | Wire/storage versioning and downgrade rules |
| [Qualification](specs/qualification.md) | Verification matrix and how to benchmark locally |
| [Security audit scope](docs/AUDIT-SCOPE.md) | Threat model, cryptographic inventory, and unsafe-code map |
| [Security policy](SECURITY.md) | Private vulnerability reporting and artifact verification |
| [Changelog](CHANGELOG.md) | Release history and format changes |
| [Contributing](CONTRIBUTING.md) | Build prerequisites, testing, fuzzing, and release checklist |

## License

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Bareword Labs.
Release archives bundle dependency license notices (`THIRD_PARTY_NOTICES.txt`)
and a CycloneDX SBOM (`sbom.cdx.json`).
