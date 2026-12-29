# leynet-host

Embeddable, platform-neutral peer runtime for [LeyNet v1](https://github.com/barewordlabs/leynet).

`leynet-host` wraps `leynet-core` with a Tokio-based peer worker (`Host`),
locked multi-profile storage (`Profiles`), STUN direct-path discovery, managed
group invitations (`LNJ1`), pluggable platform seams (`LocalIpProvider`,
`PacketDevice`, `ServiceTransport`), and an in-process `/v1/meet`
WebSocket `Switch` and `Server`.

The crate has two layers. `LeyNet` is the application layer: persistent
pairing, named channels, services, files and recovery. New code should start
there, with the [application guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md).
`Host` is the packet layer below it. It moves IP, Ethernet and raw channel
frames for VPNs and daemons and leaves storage and retries to the caller.

Use `LeyNet::pressure` for aggregate queue, recovery and path usage.
`LeyNet::account_peer` selects a confirmed device. `Broadcast::advance`
changes a drained roster while preserving service on validation failure.
The guide covers [planned ownership transfer](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#transfer-workspace-ownership)
and [recovery actions](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#find-and-reconcile-outstanding-work).

Use `Peer::open_stream` for independently ordered streams and
`Peer::send_file` with `Peer::receive_file` to transfer and resume files
with a verified publication receipt. Use `MessageChannel::queue` to move many
messages without a round trip for each. Use `Builder::profile` to bound resource use,
`LeyNet::accept_with` for an asynchronous approval prompt, and
`TransferJob` to resume a durable job. Use `LeyNet::listen` to accept from a set of enrolled IDs and
`LeyNet::subscribe` for typed lifecycle changes.
The [file transfer example](https://github.com/barewordlabs/leynet/blob/main/crates/leynet-host/examples/file_transfer.rs)
runs two real peers locally.

Use `Builder::interests` to limit directory visibility and
`Builder::on_demand` to defer member connections. An authenticated
owner hint wakes a recipient so both endpoints can establish their own
session. For multiple subscribers, `LeyNet::open_group` returns one
ordered publisher with a delivery receipt per recipient. Use `GroupJob`
to resume a publication after reconnecting. The journal retains uncertain
outcomes for explicit reconciliation. For a shared order across writers,
use `LeyNet::broadcast` and `Peer::broadcast_client`. The
[application guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md) covers durable cursors,
trustee approval, recovery and authenticated carrier measurements.

Inspect `LeyNet::diagnostics` for the current runtime's bounded timeline.
Match the channel's `observation_id` to its route and recovery events.
Use `Builder::transport` with a nonblocking `DatagramCarrier` to keep
managed pairing and add a channel path. `LeyNet::set_transport` replaces
it at runtime. `LeyNet::recovery().unresolved().await?` lists outstanding
profile jobs. For independently pinned carriers, `Multipath` ranks available links, and
`LeyNet::replace_carrier` can swap transports while channels remain open.

## Install

From a Rust application next to your LeyNet checkout, run

```sh
cargo add leynet-host --path ../leynet/crates/leynet-host
```

## Feature Flags

- `simulation` enables a development-only virtual network with real host
  workers, a paused Tokio clock and reproducible link decisions.

- `tun` — Optional OS virtual interface adapter (`TunPacketDevice`) for Linux,
  macOS, and Windows.
- `psk-gateway` — Bounded `LNS1` request/reply forwarding over local UDP or
  in-process `ServiceTransport`.
- `resident` — Leased unattended owner APIs (`Host::resident`, `Profiles::resident`).

## Updating a host

`Profiles::decode` accepts format 1 and refuses anything else. Validate with the root key and mesh configuration before
starting a host. Keep a
protected backup before an upgrade.
The host re-exports `compat` for applications that agree on their own versions
over an authenticated channel. See the
[compatibility contract](https://github.com/barewordlabs/leynet/blob/main/specs/compatibility.md).

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
