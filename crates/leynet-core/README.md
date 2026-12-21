# leynet-core

Pure sans-I/O protocol core for [LeyNet v1](https://github.com/barewordlabs/leynet).

`leynet-core` implements `Noise_KK_25519_ChaChaPoly_SHA256` peer transport
(`LNM1`), configurable virtual addressing (`AddressPlan`, `PortPlan`), reliable
ordered application channels with `path_revision` fencing (`LNC1`), SPAKE2
short-code rendezvous (`LNJ1`), `/v1/meet` switch framing (`LNR1`), bounded
stream record framing (`LNF1`), single-shot ephemeral PSK RPC (`LNS1`), and
STUN binding helpers.

The core uses Rust `std`, heap allocation and a platform entropy source via
`getrandom`. Callers supply packet I/O. It requires no async runtime, TLS, TUN
or database. Desktop CI targets Linux, macOS and Windows. Mobile and ESP32-S3
support is unverified. Bare-metal `no_std` targets are unsupported.

## Feature Flags

- `channel` — Reliable ordered `LNC1` application channels (`AppScope`, `ChannelSession`).
- `psk-rpc` — Single-shot ephemeral `Noise_NNpsk0` RPC (`LNS1`).
- `serde` — `Serialize` / `Deserialize` derives for configuration and contact types.

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
