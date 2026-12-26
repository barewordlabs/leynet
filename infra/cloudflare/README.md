# LeyNet Cloudflare Meeting-Point Switch (`LNR1`)

The Worker forwards encrypted application traffic through a Durable Object
(`LeyNetMeetingSwitch`). Each 8-byte `app_domain` has separate matching pools.

Workers cannot answer on UDP, so this meeting point does not tell devices their
public address. Without that, devices behind different routers stay on the
relay. Set a STUN server that you trust on every device, with `HostConfig::stun`,
the `stun` configuration field or `leynet create --stun` and `leynet join
--stun`. That server sees the address of each device that asks.

## What the switch sees and retains

- It reads registration fields, public selectors and frame headers, including
  outer peer IDs. It has no application decryption keys or secret code digits.
- The WebSocket attachment contains the source IPv4 address or IPv6 /64 for
  admission control. While waiting it also contains the app domain and room
  label or public selector. A match clears the selector on both legs. A data pair
  keeps its label, so that a device that comes back over another network can end
  its old pair.
  [Attachments survive hibernation until the connection closes](https://developers.cloudflare.com/durable-objects/best-practices/websockets/#websocketserializeattachment).
- In-memory rate limits can outlive a connection. Inactive buckets become
  eligible for removal after 60 seconds without attempts. A later admission
  sweeps them. The Worker does not write a room or IP history to SQLite.
- Application logs contain event categories and aggregate context. Invocation
  logs and traces are disabled in the supplied configuration. Review separate
  provider and reverse proxy logging before deploying.

## Architecture Notes

- Clients upgrade strictly at `GET /v1/meet`
  with no `Origin` header and no query string or `app_domain` in HTTP metadata.
  The 48-byte `LNR1` frame (carrying `app_domain` and `room`) is sent only as
  the first WebSocket binary message after HTTP `101 Switching Protocols`.
- **Scaling across regions or large fleets:** Because `app_domain` is not
  exposed in HTTP headers, one Worker hostname routes to a single Durable Object
  instance (`primary`) so per-source IP quotas and global connection ceilings
  apply uniformly. Deploy distinct regional or per-product Worker hostnames when
  higher aggregate fan-out is needed.
- **Slow receivers:** A Worker cannot make a sender wait. What a device does not
  read waits in memory, and an instance has 128 MB for everybody. So the switch
  drops packets for a device that falls more than about 5 MiB behind, or less
  when many do, and logs `slow_receiver` once for its connection. Channels send
  dropped packets again and slow down. The switch learns this from
  [`WebSocket.bufferedAmount`](https://github.com/cloudflare/workerd/pull/8479),
  which the runtime has since November 2026.

## Verification & Deployment

```sh
# Pure JS state-machine unit tests (matches Rust Switch differentially)
node --test test/switch.test.mjs

# Differential Rust <-> Cloudflare parity suite (from workspace root)
cargo test -p leynet-host --test differential_switch

# From infra/cloudflare, install locked tooling before local preview
npm ci
npm run dev

# Deploy only to your own configured Cloudflare account
LEYNET_DOMAINS=meet.example.org npm run deploy
```
