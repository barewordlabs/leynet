# Changelog

All notable changes to LeyNet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **`leynet-core`**: Platform-neutral, sans-I/O LeyNet v1 protocol crate
  implementing `Noise_KK_25519_ChaChaPoly_SHA256` peer transport (`LNM1`),
  configurable `AddressPlan` and `PortPlan`, reliable ordered application
  channels with `path_revision` fencing (`LNC1`), SPAKE2 short-code rendezvous
  (`LNJ1`), `/v1/meet` switch framing (`LNR1`), bounded
  byte-stream record carrier (`LNF1`), single-shot ephemeral PSK RPC (`LNS1`),
  and STUN discovery helpers.
- **`leynet-host`**: Embeddable, platform-neutral peer runtime (`Host`,
  `Profiles`, `ChannelHandle`, pluggable `LocalIpProvider`, `PacketDevice`,
  `ServiceTransport`), optional `tun` / `psk-gateway` / `resident` features,
  in-process Rust `/v1/meet` `Switch` & `Server`, and runnable examples
  (`basic_mesh`, `reliable_channel`, `managed_group`).
- **`leynet-daemon`**: SAC-backed owner/relay service (`leynetd`,
  zero-downtime `SIGHUP` TLS certificate reload on Unix, Prometheus
  `# HELP`/`# TYPE` `/metrics`, cross-platform control channel) and standalone
  `/v1/meet` WebSocket switch binary (`leynet-meet`).
- **`leynet-ffi`**: C99/C11 ABI (`include/leynet.h`, `staticlib`/`cdylib`) and
  Swift Package (`crates/leynet-ffi/swift`) wrapping `leynet-host` without
  pulling `tun` or `resident`.
- **`infra/`**: Cloudflare Workers + SQLite Durable Object `/v1/meet` switch
  with Rust differential parity tests, PostgreSQL RLS schema, hardened
  `systemd` and `launchd` service units, Prometheus alert rules + test suite,
  cross-platform synthetic WSS probe (`probe.py`), boundary verification script
  (`check-boundaries.sh`), and release archiver (`package.sh`).
- Standalone SAC storage is the daemon default. Existing PostgreSQL
  deployments must enable the `postgres` feature. The experimental `raft`
  feature supports three or five voters and persists state on each host.
- Live PostgreSQL tests for relay failover, stale owner fencing and interrupted
  owner migration in the Unix verification gate and Linux CI.
- **`specs/`**: LeyNet v1 protocol and architecture specifications
  (`specs/leynet-v1.md`, `specs/architecture-and-boundaries.md`).
