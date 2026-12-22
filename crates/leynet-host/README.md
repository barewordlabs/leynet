# leynet-host

Embeddable, platform-neutral peer runtime for [LeyNet v1](https://github.com/barewordlabs/leynet).

`leynet-host` wraps `leynet-core` with a Tokio-based peer worker (`Host`),
locked multi-profile storage (`Profiles`), STUN direct-path discovery, managed
group invitations (`LNJ1`), pluggable platform seams (`LocalIpProvider`,
`PacketDevice`, `ServiceTransport`), and an in-process `/v1/meet`
WebSocket `Switch` and `Server`.

Start with `LeyNet::builder()` for persistent pairing, named reliable channels
and request/reply services. The [application guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md)
describes the receiving side, restart behavior and resource limits.
Use `LeyNet::pressure` for aggregate queue, recovery and path usage.
`LeyNet::account_peer` selects a confirmed device. `Broadcast::advance`
changes a drained roster while preserving service on validation failure.
The guide covers [planned ownership transfer](../../specs/application-api.md#transfer-workspace-ownership)
and [recovery actions](../../specs/application-api.md#find-and-reconcile-outstanding-work).

Use `Peer::open_stream` for independently ordered streams and
`Peer::send_file` with `Peer::receive_file` to transfer and resume files
with a verified publication receipt. Both require Channel revision 2 or later.
Revision 3 adds best-effort updates, pipelined writes and streaming service
calls. Revision 4 adds independent flow control and reserved completion
space for each call. Use `Builder::profile` to bound resource use,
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
[application guide](../../specs/application-api.md) covers durable cursors,
trustee approval, recovery and authenticated carrier measurements.

Inspect `LeyNet::diagnostics` for the current runtime's bounded timeline.
Match the channel's `observation_id` to its route and recovery events.
Use `Builder::transport` with a nonblocking `DatagramCarrier` to keep
managed pairing and add a channel path. `LeyNet::set_transport` replaces
it at runtime. `LeyNet::recovery().unresolved().await?` lists outstanding
profile jobs. For independently pinned carriers, `Multipath` ranks available links, and
`LeyNet::replace_carrier` can swap transports while channels remain open.

## Feature Flags

- `simulation` enables a development-only virtual network with real host
  workers, a paused Tokio clock and reproducible link decisions.

- `tun` — Optional OS virtual interface adapter (`TunPacketDevice`) for Linux,
  macOS, and Windows.
- `psk-gateway` — Bounded `LNS1` request/reply forwarding over local UDP or
  in-process `ServiceTransport`.
- `resident` — Leased unattended owner APIs (`Host::resident`, `Profiles::resident`).

## Updating a host

`Profiles::decode` accepts original contact arrays, legacy profile objects
and format 1. Validate with the root key and mesh configuration before
starting a host. A successful `Profiles::encode` emits format 1. Keep a
protected backup if an older client still needs to open the store.
For a network of upgraded peers, call `host.require_negotiation(true)?`
while stopped to require authenticated agreement before data flows.
See the selected revisions in peer status. The default also permits
legacy v1 peers without an offer. The host re-exports `compat` for applications negotiating wire revisions
on their own authenticated channel. See the
[compatibility contract](https://github.com/barewordlabs/leynet/blob/main/specs/compatibility.md).

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
