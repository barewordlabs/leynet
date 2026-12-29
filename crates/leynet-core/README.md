# leynet-core

Pure sans-I/O protocol core for [LeyNet v1](https://github.com/barewordlabs/leynet).

`leynet-core` implements `Noise_KK_25519_ChaChaPoly_SHA256` peer transport
(`LNM1`), configurable virtual addressing (`AddressPlan`, `PortPlan`), reliable
ordered application channels with `path_revision` fencing (`LNC1`), SPAKE2
short-code rendezvous (`LNJ1`), `/v1/meet` switch framing (`LNR1`), bounded
stream record framing (`LNF1`), single-shot ephemeral PSK RPC (`LNS1`), and
STUN binding helpers.

A managed owner publishes its list of peers in pages and then as changes.
Members confirm each version and keep the last one for a window that the owner
sets. For on-demand member sessions call `Mesh::set_on_demand` and
`Mesh::request_peer` before the next tick. Use `Mesh::reset_meeting_leg` when
only the coordination transport disconnects. `Mesh::reset_peer_path` always
advances the route revision.

The core uses Rust `std`, heap allocation and a platform entropy source via
`getrandom`. Callers supply packet I/O. It requires no async runtime, TLS, TUN
or database. CI covers Linux, macOS and Windows. Bare-metal `no_std` targets are
unsupported.

## Install

From a Rust application next to your LeyNet checkout, run

```sh
cargo add leynet-core --path ../leynet/crates/leynet-core
```

## Feature Flags

- `channel` — Reliable ordered `LNC1` application channels (`AppScope`,
  `ChannelSession`), optional congestion control with adaptive timers and fast selective repair,
  and `channel::named::Channel`, the named channels (`LNE1`) of native and browser applications.
- `psk-rpc` — Single-shot ephemeral `Noise_NNpsk0` RPC (`LNS1`).
- `serde` — `Serialize` / `Deserialize` derives for configuration and contact types.
- `simulation` adds a seeded virtual-time transport for tests. It supports
  directional delay, jitter, loss, duplication and network partitions.

## Protocol versions

Both handshake frames carry an encrypted offer, so there is no session without
agreement. Applications can exchange `compat::Offer` over their own
authenticated channel. See the
[compatibility contract](https://github.com/barewordlabs/leynet/blob/main/specs/compatibility.md)
and the [testing guide](https://github.com/barewordlabs/leynet/blob/main/CONTRIBUTING.md#test).

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
