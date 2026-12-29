# leynet-daemon

The programs of [LeyNet](https://github.com/barewordlabs/leynet):

- **`leynet`** connects your own devices from a terminal. It pairs them, sends
  files, shares TCP services and forwards ports.
- **`leynetd`** — Standalone or highly available `owner` and `relay`
  daemon with monotonic lease fencing, zero-downtime `SIGHUP` TLS certificate
  reload (Unix, and on every takeover), Prometheus `/metrics`, and private
  control channel. Never pulls `tun`.
- **`leynet-meet`** — Standalone self-hosted `/v1/meet`
  WebSocket switch with native TLS termination, configurable rate/connection
  limits, and graceful `SIGTERM` drain. With `--stun-listen` it also tells
  devices their public address, so that they can connect directly.

Default builds use an exclusive local SAC live store. The optional `postgres`
feature adds the `database` configuration. The optional `raft`
feature adds Raft consensus with learner promotion, leadership transfer,
encrypted exports, authenticated voter connections and a durable SAC journal
per member. The Prost-only Raft dependency bundles `protoc`.
Both features can be built together. Only one backend runs per service.

```sh
cargo build --locked -p leynet-daemon --bins
cargo build --locked -p leynet-daemon --bins --features postgres,raft
```

SAC is pinned to a Git commit. The daemon ships as binaries and builds from
this workspace. The core, host and FFI crates remain independent of SAC.

See [infra/README.md](https://github.com/barewordlabs/leynet/blob/main/infra/README.md)
for deployment guides, PostgreSQL RLS schema, `systemd` / `launchd` units, and
Prometheus alerts.

## PowerShell path completion

For a relative filename beginning with `-`, start the path with `./` when
completing it in PowerShell. This spelling reaches LeyNet's native completer
even after `--`. For example, type `leynet send owner -- ./-n` and press Tab
to complete `./-notes.txt`.

## Ordered topic service

An owner can host several ordered topics for its fixed service-enabled
roster. Provision the roster before starting topic mode. Use the offline
`move-owner` command with a dedicated owner profile, the original meeting
point and the matching application namespace. Keep the meeting service
independent of the voters. Set these fields in the owner service object.

```json
{
  "role": "owner",
  "key_file": "/private/owner.key",
  "app_namespace": "com.example.workspace",
  "topics": ["changes", "events"]
}
```

Use either `topics` or the original `"broadcast": "changes"` setting for one
topic. Existing single-topic stores also open with `"topics": ["changes"]`.
Topic names must be unique and contain 1 to 96 printable ASCII characters,
excluding spaces. Hosts reserve up to 96 topic listeners per member and 256
topic-member pairs in total.

Use the normal standalone, PostgreSQL or Raft deployment procedure. For
Raft, provision identical owner keys and the same topic names and application
namespace on every voter. Seed from the same offline, unstarted SAC image.
The leased leader restores all topics before serving the original owner identity.
After the first topic checkpoint, the roster, application namespace and topic
name set are fixed for that image. The ordering of names in the list can change.

Clients use `owner.broadcast_client("changes").await?` or open `"events"`
independently. Every topic has its own positions, writer receipts and reader
acknowledgements. After a leadership change, reconnect to the same topic
and retry the same pending writer key and payload. Every append and
acknowledgement updates the encrypted resident image through the existing
epoch and revision check. Ambiguous storage failure withdraws the grant.
Local client jobs remain on their originating devices.

The encoded roster and topic metadata share a 12 MiB budget, or 256 KiB with
Raft. Each topic receives an equal share of the space remaining after the
roster and topic index. Its checkpoint and unread rows occupy that share.
All participants must acknowledge a row on its topic before it is reclaimed.
Use `status` to see each topic's `position` and `max_lag` under `topics`.
Single-topic owners also report the original top-level fields. Topic mode
refuses roster mutations and invitations.

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
