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
feature adds fixed-membership consensus, authenticated voter connections and
a durable SAC journal per voter. The Prost-only Raft dependency bundles `protoc`.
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
