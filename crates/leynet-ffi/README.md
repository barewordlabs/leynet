# leynet-ffi

C99/C11 ABI (`include/leynet.h`) and Swift Package
(`swift/Package.swift`) wrapping [`leynet-host`](https://github.com/barewordlabs/leynet/tree/main/crates/leynet-host)
for macOS, iOS (`NEPacketTunnelProvider`), Android (`VpnService`), Linux, and
Windows.

Builds as `rlib`, `staticlib`, and `cdylib` without activating `tun` or
`resident`.

## Feature Flags

- `psk-gateway` — Enables optional `leynet-host/psk-gateway` support.

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
