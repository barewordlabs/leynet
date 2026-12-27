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
  admission control. With passes it also contains the holder and the end of the pass, but
  not the pass itself. While waiting it also contains the app domain and room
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

## Settings

Set these in the environment of `npm run deploy` or `npm run dev`. They become text
variables of the Worker. If one of them is wrong, the Worker answers `503` to everybody and
logs `switch.misconfigured` with the reason, so that a mistake never opens it.

| Variable | Meaning |
|---|---|
| `LEYNET_DOMAINS` | The host names, separated by commas |
| `LEYNET_PASS_KEYS` | Public keys, separated by commas. With at least one, the Worker only connects devices if one of them has a [pass](../README.md#only-serve-your-own-customers) |
| `LEYNET_BLOCKED_HOLDERS` | Whose passes to refuse, separated by commas |
| `LEYNET_LIMITS` | A JSON object with any of `connections`, `handshakes`, `perSource`, `attemptsPerMinute`, `offersPerSource`, `bytesPerSecond`, `perPass`, `relayAllowance` and `relayAllowancePerSecond` |
| `LEYNET_INSTANCES` | How many Durable Objects share the work, from 1 (the default) to 256 |

For example, with a pass for each customer, an allowance of 16 MiB and 16 KiB per second,
and room for 4 × 4,096 connections:

```sh
LEYNET_DOMAINS=meet.example.org LEYNET_PASS_KEYS=PUBLIC_KEY LEYNET_INSTANCES=4 \
LEYNET_LIMITS='{"connections":4096,"relayAllowance":16777216,"relayAllowancePerSecond":16384}' \
npm run deploy
```

- All limits count for each instance. The connections of a customer can be on several, so
  with more of them everybody has more in all.
- A change of `LEYNET_INSTANCES` moves devices to other instances. Two devices that are
  connected stay connected, and others can need up to a minute to find each other.
- `connections` can be 32,768 at most, which is what a Durable Object accepts. It also has
  only 128 MB of memory, so rather use more instances than so many.
- An allowance that is used up stays with the connections when the object hibernates. If
  all of them end before that, the customer starts again with a full one.

## Architecture Notes

- Clients upgrade at `GET /v1/meet` or `GET /v1/meet/<door>`
  with no `Origin` header and no query string or `app_domain` in HTTP metadata.
  The `LNR1` frame (carrying `app_domain`, `room` and a pass) is sent only as
  the first WebSocket binary message after HTTP `101 Switching Protocols`.
- **Several instances:** The door is one byte of the room label, or of `app_domain` and
  purpose for a short code. Both devices of a pair compute the same one, and so they reach
  the same Durable Object. It tells whoever sees the address no more than that two
  connections may belong together. A device that knows no doors reaches the first instance
  (`primary`), so raise `LEYNET_INSTANCES` only once all devices use LeyNet 0.1.0 or later.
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
