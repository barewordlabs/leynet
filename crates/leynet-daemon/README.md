# leynet-daemon

Operational binaries for [LeyNet v1](https://github.com/barewordlabs/leynet):

- **`leynetd`** — Standalone or highly available `owner` and `relay`
  daemon with monotonic lease fencing, zero-downtime `SIGHUP` TLS certificate
  reload (Unix), Prometheus `/metrics`, and private control channel. Never
  pulls `tun`.
- **`leynet-meet`** — Standalone self-hosted `/v1/meet`
  WebSocket switch with native TLS termination, configurable rate/connection
  limits, and graceful `SIGTERM` drain.

Default builds use an exclusive local SAC live store. The optional `postgres`
feature accepts the existing `database` configuration. The optional `raft`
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

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).

## Ordered topic service

An owner with a fixed service-enabled roster can host one ordered topic.
Provision the roster before starting topic mode. Use the existing offline
`move-owner` command with a dedicated owner profile, the original meeting
point and the matching application namespace. Keep the meeting service
independent of the voters. Set these fields in the owner service object.

```json
{
  "role": "owner",
  "key_file": "/private/owner.key",
  "app_namespace": "com.example.workspace",
  "require_negotiation": true,
  "broadcast": "changes"
}
```

Use the normal standalone, PostgreSQL or Raft deployment procedure. For
Raft, provision identical owner keys and topic configuration on every
upgraded voter. Seed from the same offline, unstarted SAC image. Only
the leased leader serves the original owner identity. The first topic
commit upgrades the sealed payload. Removing the topic configuration
or changing its roster, name or namespace prevents serving that image.

Clients use `owner.broadcast_client("changes").await?`. After a leadership
change, reconnect and retry the same pending writer key and payload.
Every append and acknowledgement updates the encrypted resident image
through the existing epoch and revision check. Ambiguous storage failure
withdraws the grant. A new leader must restore committed state before
serving requests. Local client jobs remain on their originating devices.

The resident reserves its 256 KiB budget for the encoded roster, topic
metadata and unread rows combined. Use `status` to monitor `position` and
`max_lag`. All participants must acknowledge before a row is reclaimed.
Use an application-hosted log for larger retention or coordinated
membership changes. Topic mode refuses roster mutations and invitations.
