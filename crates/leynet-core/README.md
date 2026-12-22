# leynet-core

Pure sans-I/O protocol core for [LeyNet v1](https://github.com/barewordlabs/leynet).

`leynet-core` implements `Noise_KK_25519_ChaChaPoly_SHA256` peer transport
(`LNM1`), configurable virtual addressing (`AddressPlan`, `PortPlan`), reliable
ordered application channels with `path_revision` fencing (`LNC1`, `LNC2`), SPAKE2
short-code rendezvous (`LNJ1`), `/v1/meet` switch framing (`LNR1`), bounded
stream record framing (`LNF1`), single-shot ephemeral PSK RPC (`LNS1`), and
STUN binding helpers.

Mesh v4 adds authenticated padded probes on direct carrier links and
streams paged rosters beyond 1,024 peers. A full snapshot needs a
complete, validated generation before it can refresh the directory lease.
Mesh v3 adds incremental directory updates, acknowledgment and connection
interest hints. For on-demand member sessions call `Mesh::set_on_demand`
and `Mesh::request_peer` before the next tick. Use `Mesh::reset_meeting_leg`
when just the coordination transport disconnects. An explicit
`Mesh::reset_peer_path` always advances the route revision.

The core uses Rust `std`, heap allocation and a platform entropy source via
`getrandom`. Callers supply packet I/O. It requires no async runtime, TLS, TUN
or database. Desktop CI targets Linux, macOS and Windows. Mobile and ESP32-S3
support is unverified. Bare-metal `no_std` targets are unsupported.

## Feature Flags

- `channel` — Reliable ordered `LNC1` application channels (`AppScope`,
  `ChannelSession`), optional congestion control with adaptive timers and fast selective repair,
  and `channel::routed::Exchange` for negotiated `LNC2` routing.
- `psk-rpc` — Single-shot ephemeral `Noise_NNpsk0` RPC (`LNS1`).
- `serde` — `Serialize` / `Deserialize` derives for configuration and contact types.
- `simulation` adds a seeded virtual-time transport for tests. It supports
  directional delay, jitter, loss, duplication and network partitions.

## Protocol versions

Mesh exchanges authenticated offers within each encrypted session.
Call `Mesh::require_negotiation(true)` to require peer agreement. Legacy
peers remain supported by default. Separate application protocols can
exchange `compat::Offer` on their own authenticated control channel. See the
[compatibility contract](https://github.com/barewordlabs/leynet/blob/main/specs/compatibility.md)
for version selection and the
[simulation guide](https://github.com/barewordlabs/leynet/blob/main/CONTRIBUTING.md#compatibility-and-deterministic-simulation)
for a runnable example.

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
