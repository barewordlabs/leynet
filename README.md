# LeyNet

[![CI](https://github.com/barewordlabs/leynet/actions/workflows/ci.yml/badge.svg)](https://github.com/barewordlabs/leynet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.97+](https://img.shields.io/badge/rust-1.97%2B-orange.svg)](rust-toolchain.toml)

**Private connections between your own devices, as a library or a command.**

Two devices pair once with a short code. After that they find each other,
connect directly when their networks allow it and fall back to an encrypted
relay when they do not. There are no accounts, and no server can read your
traffic. Build it into a Rust, Swift, Kotlin, C, Python, Node.js or
WebAssembly/TypeScript program, or use the `leynet` command.

LeyNet has not had its first release or an outside security review. See
[status and limits](#status-and-limits) before you depend on it.

## Try it

Build the command from a checkout. The programs land in `target/release`.

```sh
cargo build --release --locked -p leynet-daemon --bins
```

On the first device, create a network and show a one-time code. `--lan`
auto-detects this device's private IPv4 address on port 48774, or takes an
explicit `IP[:PORT]`. Both devices must be on the same local network. To
connect over the internet, use a [meeting point](#run-a-meeting-point) instead.

```sh
leynet create --lan
leynet invite --name laptop
```

Pass `--qr` on `leynet invite` to render a terminal QR code or `--link` to
print a `leynet://pair/` link. `leynet join` accepts both raw codes and links.

If the first device's firewall asks, allow `leynet` to accept incoming
connections. Without that, only programs on the same device can reach it.

On the second device, enter that code.

```sh
leynet join
```

Then stay connected on the first device. This receives files, syncs a folder,
shares SSH and offers an authenticated SOCKS5 proxy.

```sh
leynet up --inbox ~/Downloads --sync notes=~/Notes --share ssh=127.0.0.1:22 --share-proxy
```

From the second device, send a file or folder, sync the same folder, pipe
streams directly, or reach shared services and proxies.

```sh
leynet send owner photo.jpg
leynet send owner photos/
leynet pipe owner --name backup < dump.sql.zst
leynet up --sync notes=~/Notes --forward 2222=owner/ssh --socks 1080=owner
```

On the receiving end of a pipe, run `leynet pipe --listen --name backup > dump.sql.zst`.

`leynet status` lists every device, whether its path is direct and anything
that needs attention. If a file is interrupted, `leynet transfers` lists it and
`leynet resume` continues it, also after a restart. `leynet doctor` checks the
setup, and `leynet leave` removes local network state when you are done. Other
commands work through a running `leynet up` on Linux, macOS and Windows.

For day-to-day setups, `leynet` also includes:

- **Live bidirectional folder sync:** pass `--sync NAME=DIR` on `leynet up`
  on two or more devices for conflict-safe encrypted folder sync (concurrent
  edits are preserved as `*.conflict-*` copies with SHA-256 verification and
  no symlinks followed).
- **Composable cross-machine pipes & zero-root SOCKS5 proxy:** stream raw
  stdin/stdout across NATs with `leynet pipe`, or tunnel any TCP client
  (`curl --proxy socks5h://127.0.0.1:1080`) with `--share-proxy` and `--socks`
  without TUN drivers or root privileges.
- **Scoped, time-limited guest invitations:** pass `--ttl 4h` and/or
  `--only ssh` (or `files`, `proxy`, `pipe`, `sync:<name>`) on `leynet invite`
  to grant least-privilege temporary access that is distributed to other
  members from the authenticated owner and automatically revokes the guest on
  expiry (`leynet grants` lists active grants).
- **Local service discovery, HTTP host proxy & live mesh dashboard:** run
  `leynet services` to discover every shared service across online devices, or
  pass `--http 8080` on `leynet up` to reach any shared web service at
  `http://<service>.<device>.localhost:8080/` alongside a zero-dependency,
  CSP- and CSRF-hardened interactive mesh dashboard at `http://localhost:8080/`
  for viewing peers, paths, latencies, services, transfers, and grants, and for
  issuing/approving scoped guest invites, renaming or revoking devices, and
  cancelling transfers directly on localhost.
- **Optional LAN gateway port mapping & runtime config:** pass `--port-map` on
  `leynet create` or `leynet join` (or `Builder::port_mapping(true)` in Rust),
  or inspect and update settings anytime with `leynet config show [--json]` and
  `leynet config set --port-map true|false --stun ... --offline-hours ...`.
  Run `leynet doctor [--json]` for structured health, live gateway port-map
  probe, grant, and background-service diagnostics.
- **Multiple profiles:** pass `--profile work` (or `LEYNET_PROFILE=work`) to
  keep separate networks under `~/.leynet/profiles/`, and run `leynet profiles`
  to see every profile's role, key protection and live status.
- **Encrypted keys at rest:** pass `--protect` on `leynet create` or
  `leynet join` (or run `leynet key protect` on an existing setup) to encrypt
  the device key into `identity.enc` with a passphrase (PBKDF2-HMAC-SHA256 +
  XChaCha20-Poly1305). Interactive prompts hide terminal echo, `leynet key rotate`
  changes the passphrase without changing the device identity, and unattended
  runs can use `LEYNET_KEY_PASSPHRASE`.
- **Background service:** run `leynet service print` or `leynet service install`
  (with your `leynet up` flags) to configure a macOS LaunchAgent, Linux systemd
  user unit or Windows logon task.
- **Shell completions:** run `leynet completions bash|zsh|fish|powershell`.

### Resume or discard a file

Use `leynet transfers` on either device. Run `leynet resume ID` on the sender
to continue one file. A running `leynet up` retries outgoing transfers
automatically. Different recipients can make progress at the same time.

Use `leynet cancel ID` locally on either side. An incoming ID starts with
`in-`. Stop a running receive before discarding it. Cancelling on the sender also
frees the space on the receiver if it is connected. Completed files stay. A
changed `--inbox` blocks old offers. Restore the original folder to resume, or
cancel both entries and send a new copy.

The receiver accepts up to 10 GiB per file and 40 GiB of unfinished offers
by default. Set `--max-file-mib` and `--max-pending-mib` on `leynet up` to
choose different limits. See the [transfer details](specs/application-api.md#client-file-recovery).

## Use it in an app

An app has its own private network. Give it an identity, a namespace and
somewhere to store the roster.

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

The owner issues the code and accepts the document.

```rust
let code = network.invite().await?;
let peer = network.accept().await?;
let mut incoming = network.listen("documents").allow([peer.id()]);
let document = incoming.accept().await?.receive().await?;
```

`allow_members()` accepts every device in the network. Waiting devices cost
nothing: a channel is used only while a device has one open.

Run both sides in one process with
`cargo run --locked -p leynet-host --example documents`.

Pick the call that matches what you need to know when it returns.

| You have | Use | When it returns |
|---|---|---|
| A message that must arrive | `channel.send` | The other device has it |
| Many messages | `channel.queue`, then await the last receipt | The same, without a round trip for each |
| A live cursor or position | `peer.channel("cursor").unreliable().latest_only()` | It was sent. Newer updates replace older ones |
| A question | `peer.service_client("history")` | Replies stream back and can be cancelled |
| A file | `peer.send_file("archive", path)` | The other device verified and saved it. Retries resume |
| Work that must survive a restart | [Recovery](specs/application-api.md#find-and-reconcile-outstanding-work) | The job is stored |

The [application guide](specs/application-api.md) covers approval, groups,
ordered topics, mobile lifecycle, hardware keys and recovery. For Swift,
Kotlin and C, start with the [bindings guide](crates/leynet-ffi/README.md).

## How it behaves

**One device owns the network.** It approves members and publishes the list of
who belongs. Removing a device takes effect at once for every member that can
reach the owner.

**Members keep working without the owner.** They hold the last list for a time
that the owner chooses, one day by default, and connect to each other through
the meeting point. The tradeoff is that a removed device which cannot reach
the owner keeps access to other members that cannot reach it either, for up to
that long. Set the window to zero if removal matters more than availability.
If the owner hosts the meeting point, members need an existing direct path
or a [backup relay](specs/application-api.md#use-a-backup-relay) once it leaves.

**Paths improve on their own.** Traffic starts on the relay, then moves to a
direct path when one works, usually within a few seconds. Open channels carry
on.

**It can explain itself.** `network.health()` says in words and in fields what
works now, how long it would work without the owner, whether a restart would
work and what needs a decision.

**A meeting point introduces devices and relays for them.** It sees addresses,
timing and sizes. It cannot read content, impersonate a device or join a
network.

## Run a meeting point

Devices on different networks need one meeting point that all of them can
reach. It holds no accounts and stores no traffic. A small server is enough.

```sh
leynet-meet --listen 0.0.0.0:443 --stun-listen 0.0.0.0:3478 \
  --tls-cert fullchain.pem --tls-key private.pem
```

Devices connect to its host name on TCP 443. The UDP port tells each device
its public address, which is what lets two devices behind home routers connect
directly. Open both ports. Then create the network with its name.

```sh
leynet create --meeting meet.example.com
```

You can also deploy the same service to
[Cloudflare Workers](infra/cloudflare/README.md). Workers cannot answer on
UDP, so give those devices any STUN server with `--stun HOST:PORT` on both
`leynet create` and `leynet join`.

A second meeting point can take over while the first is down. Name it with
`--backup-relay` when you create or join, or later with `leynet relay`, on every
device. New devices still need the first one.

For an owner that never sleeps, and for failover between machines, run
[`leynetd`](infra/README.md).

## Status and limits

Version 0.1.0 is not released yet. The wire and network stores use version 1.
The CLI also reads version 1 transfer lists and upgrades them on the next
change. See [compatibility](specs/compatibility.md) before downgrading.

| | Limit |
|---|---|
| Devices in a network | 65,023, or about 1,300 when `leynetd` uses its experimental Raft store |
| Message size | 64 KiB. Use a file for more |
| Devices talking at once | 8 to 128 channels by [deployment profile](specs/application-api.md#deployment-profiles). Any number may be allowed to |
| Routers that change ports per destination | Pairs behind them stay on the relay, unless both have IPv6 |

Measured on one busy laptop with a simulated round trip and no loss. The first
row depends mostly on the processor and varied by half in either direction. Run
[your own](specs/qualification.md#measure-it-yourself) before you size anything.

| Round trip | One ordered channel | One file |
|---|---|---|
| 2 ms | 86 MiB/s | 37 MiB/s |
| 20 ms | 21 MiB/s | 28 MiB/s |
| 100 ms | 4.6 MiB/s | 6.4 MiB/s |

Continuous integration covers Linux, macOS, Windows and the iOS Simulator.
Android builds are scripted but have not run on a device. LeyNet does not hide
who talks to whom, route across several devices or change the system's DNS and
default route. The [security policy](SECURITY.md) has the details and the
address for private reports.

## What is in here

| Crate | What it is |
|---|---|
| [`leynet-host`](crates/leynet-host) | The library for apps. `LeyNet` is the application layer. `Host` below it moves raw packets for VPNs and daemons |
| [`leynet-ffi`](crates/leynet-ffi) | C, Swift, Kotlin, Python and Node.js/TypeScript on top of `leynet-host` |
| [`leynet-wasm`](crates/leynet-wasm) | Zero-dependency `wasm32-unknown-unknown` core module and TypeScript/ESM SDK for browsers, Node.js, Deno and Bun (`/v1/meet` WebSocket + WebRTC carrier) |
| [`leynet-daemon`](crates/leynet-daemon) | The programs `leynet`, `leynetd` and `leynet-meet` |
| [`leynet-core`](crates/leynet-core) | The protocol without any I/O, for custom transports |

| Read | For |
|---|---|
| [Application guide](specs/application-api.md) | Building an app |
| [Operating guide](infra/README.md) | Running `leynetd` and `leynet-meet` |
| [Protocol specification](specs/leynet-v1.md) | Exact formats and cryptography |
| [Architecture](specs/architecture-and-boundaries.md) | Crate boundaries and extension points |
| [Compatibility](specs/compatibility.md) | How versions work together |
| [Qualification](specs/qualification.md) | What is tested, and measuring it yourself |
| [Contributing](CONTRIBUTING.md) | Building, testing and releasing |

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Bareword Labs.
