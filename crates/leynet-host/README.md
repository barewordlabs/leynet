# leynet-host

Embeddable, platform-neutral peer runtime for [LeyNet v1](https://github.com/barewordlabs/leynet).

`leynet-host` wraps `leynet-core` with a Tokio-based peer worker (`Host`),
locked multi-profile storage (`Profiles`), STUN direct-path discovery, managed
group invitations (`LNJ1`), pluggable platform seams (`LocalIpProvider`,
`PacketDevice`, `ServiceTransport`), and an in-process `/v1/meet`
WebSocket `Switch` and `Server`.

## Feature Flags

- `tun` — Optional OS virtual interface adapter (`TunPacketDevice`) for Linux,
  macOS, and Windows.
- `psk-gateway` — Bounded `LNS1` request/reply forwarding over local UDP or
  in-process `ServiceTransport`.
- `resident` — Leased unattended owner APIs (`Host::resident`, `Profiles::resident`).

## License

MIT — see [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).
