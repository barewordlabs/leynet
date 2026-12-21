# leynet-daemon

Operational binaries for [LeyNet v1](https://github.com/barewordlabs/leynet):

- **`leynetd`** — PostgreSQL-leased high-availability `owner` and `relay`
  daemon with monotonic lease fencing, zero-downtime `SIGHUP` TLS certificate
  reload (Unix), Prometheus `/metrics`, and private control channel. Never
  pulls `tun`.
- **`leynet-meet`** — Standalone self-hosted `/v1/meet`
  WebSocket switch with native TLS termination, configurable rate/connection
  limits, and graceful `SIGTERM` drain.

See [infra/README.md](https://github.com/barewordlabs/leynet/blob/main/infra/README.md)
for deployment guides, PostgreSQL RLS schema, `systemd` / `launchd` units, and
Prometheus alerts.

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
