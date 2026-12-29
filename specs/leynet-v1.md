# LeyNet v1 Protocol Specification

> Wire formats, cryptography, addressing, rendezvous, and daemon invariants for
> `leynet-core`, `leynet-host`, `leynet-daemon`, and `infra/cloudflare`.

---

## 1. Design Principles & Non-Goals

LeyNet provides mutually authenticated peer-to-peer connectivity across
desktop, mobile, server, and embedded platforms with:

- **Explicit bilateral trust:** No central account service, public directory,
  implicit LAN trust, or mandatory hosted infrastructure. Every peer identity
  is a pinned 32-byte X25519 public key.
- **Composable transport:** Direct UDP, explicit one-hop peer relay, reciprocal
  NAT introductions, optional managed owner rosters, WebSocket
  rendezvous/relay (`/v1/meet`), and bounded byte-stream record framing
  (`LNF1`) share one `Noise_KK` peer protocol (`LNM1`).
- **Application-neutral primitives:** Virtual IPv4/IPv6/Ethernet framing,
  reliable ordered application channels (`LNC1` with open `AppScope(u8)`),
  short-code SPAKE2 rendezvous (`LNJ1`), and optional single-shot PSK RPC
  (`LNS1`) are completely agnostic to consuming applications.
- **Configurable addressing and ports:** Subnets, ULA prefixes, MAC prefixes,
  exclusions, and UDP/WebSocket ports are explicit configuration (`AddressPlan`
  and `PortPlan`), allowing multiple applications using LeyNet to coexist on
  the same host without collision.
- **Fail-closed fencing:** Monotonic `path_revision` numbers fence application
  channels and observations across path resets; monotonic + wall-clock `Fence`
  leases fence unattended HA owners and relays.

### Explicit Non-Goals

- **IP/traffic-analysis anonymity:** Outer `LNM1` headers carry 8-byte stable
  source/destination peer IDs, and UDP endpoints and packet timing are visible
  to network observers.
- **Multi-hop mesh routing:** Relays forward strictly one hop between two
  mutually consenting directly connected peers.
- **Automatic privilege escalation or OS route hijacking:** LeyNet never alters
  DNS, installs default routes, or creates exit nodes.

---

### Version and extension policy

Everything here is version 1, the only version. The
[compatibility contract](compatibility.md) covers how peers agree and how a
later version may be added. Reserved bits must be zero.

## 2. Identity, Contact Cards, and Multi-Profile Derivation

### 2.1 Keys and Peer IDs

- Each identity uses a static X25519 key. The software implementation draws
  32 random bytes with `getrandom` and rejects all-zero secrets. A
  [key store](application-api.md#non-exportable-identities) can instead
  provide the public key and the static agreement operation.
- The peer's canonical public key is the 32-byte X25519 public key derived from
  the secret.
- Reject noncanonical remote public keys (`pk >= 2^255 - 19` in little-endian
  representation) and low-order keys (`!shared_secret.was_contributory()`)
  before allocating any session state.
- The 8-byte short peer identifier (`Id`) is `SHA-256(public_key)[0..8]`,
  rendered in text as 16 lowercase hexadecimal characters. `Id` selects an
  already pinned 32-byte key and is never sufficient for trust by itself.

### 2.2 Contact Cards

- Wire format: `lyn1-` followed by exactly 64 lowercase hexadecimal characters
  encoding the raw 32-byte X25519 public key (`lyn1-<64hex>`).
- Optional QR/exchange hint format: `lyn1-<64hex>@<private-ipv4>:<port>`.
  Scanning populates candidate UI fields for operator review and never
  implicitly approves a key.
- Readers may display the 64 hex characters grouped in 8-character blocks for
  visual verification. Strip whitespace before validation; never strip
  punctuation, mutate digits, or transmit grouped strings on the wire.

### 2.3 Local Profiles

The store carries `format_version: 1`. A reader rejects any other version and
an invalid selection before exposing anything.

- A local `Profiles` store holds up to `MAX_NETWORKS = 8` independent profiles,
  each with up to `mesh::LIMIT = 65023` peers and a shared 24 MiB
  serialized profile limit. A `leynetd` owner stores up to 12 MiB, or 256 KiB
  with Raft, which copies the whole record in one message.
- Only one profile runs per `Host` at a time. Switching profiles or modifying
  manual trust requires a stopped host.
- Profile `0` (`Personal` by default, or the sole profile of a dedicated
  resident owner) uses the root 32-byte secret directly unless explicitly
  salted.
- External slots use the profile salt as an opaque lookup key for an independent
  device key. The software backend derives an independent 32-byte secret with a fresh
  random 16-byte salt:
  ```text
  profile_secret = HKDF-SHA256(
      salt = profile_salt[16],
      ikm  = root_secret[32],
      info = b"leynet/v1/profile"
  )
  ```
- Profile names are `1..=32` ASCII characters (`[A-Za-z0-9 _-]`, trimmed,
  case-insensitively unique) and carry zero cryptographic authority.

---

## 3. Configurable Addressing and Ports

All virtual addressing, packet validation, candidate filtering, and default
socket bindings are driven by validated configuration structs passed into
`Mesh`, `Host`, and platform adapters.

### 3.1 `AddressPlan`

```rust
pub struct AddressPlan {
    /// RFC 1918 /16 prefix: 10.X.0.0/16, 172.(16..=31).0.0/16, or 192.168.0.0/16.
    pub ipv4_prefix: [u8; 2],
    /// RFC 4193 ULA /64 prefix (first byte must have fc00::/7 set; 0xfd recommended).
    pub ipv6_prefix: [u8; 8],
    /// Locally administered unicast MAC prefix (mac_prefix[0] & 0x03 == 0x02).
    pub mac_prefix: [u8; 2],
    /// Additional caller-specified IPv4 CIDRs forbidden as direct/LAN candidates.
    pub excluded_ipv4: Vec<Ipv4Cidr>,
}
```

#### Defaults

| Field | Default Value | Rationale |
|---|---|---|
| `ipv4_prefix` | `[10, 244]` (`10.244.0.0/16`) | Uncommon RFC 1918 `/16`; avoids `10.0.0.0/16` and common corporate LANs. |
| `ipv6_prefix` | `fd4c:4559:0001:0000::/64` | ULA with ASCII `"LEY"` (`4c 45 59`) + subnet `0001`. |
| `mac_prefix` | `[0x02, 0x4c]` (`02:4c:...`) | Locally administered unicast (`0x02`) + `'L'`. |
| `excluded_ipv4` | `[]` | Optional caller-supplied local/reserved ranges excluded from peer candidates. |

#### Deterministic Derivation from `Id = [A, B, C, D, E, F, G, H]`

- **IPv4:** `ipv4_prefix[0] . ipv4_prefix[1] . A . (1 + B % 254)` (subnet `/16`,
  directed broadcast `ipv4_prefix[0].ipv4_prefix[1].255.255`).
- **IPv6:** `ipv6_prefix[0..8] || Id[0..8]` (subnet `/64`).
- **MAC:** `mac_prefix[0] : mac_prefix[1] : A : B : C : D`.

#### Validation Invariants

- Reject `AddressPlan` if `ipv4_prefix` is not within `10.0.0.0/8`,
  `172.16.0.0/12`, or `192.168.0.0/16`.
- Reject if `ipv6_prefix[0] & 0xfe != 0xfc` (must be ULA `fc00::/7`).
- Reject if `mac_prefix[0] & 0x03 != 0x02` (must be locally administered,
  unicast).
- Only devices that can send packets (`Full` or `Packets`) have an IPv4 and a MAC
  address. Reject a peer with packet access whose derived address belongs to
  `self.id` or to another peer with packet access. There is no dynamic IP leasing
  registry, so such a peer needs a new identity. Peers that only use services have
  no such address and are never rejected for one: with 65,024 possible IPv4
  addresses, two of 256 devices share one in about 39 % of networks.
- All peers participating in L2/L3 packet exchange on the same network MUST
  agree on the same `AddressPlan` (enforced naturally by source/destination
  address verification on ingress).

### 3.2 `PortPlan`

```rust
pub struct PortPlan {
    /// Default UDP port for direct peer traffic and LAN discovery (default 48772).
    pub mesh_udp: u16,
    /// Default TCP/WebSocket port for local `/v1/meet` listeners (default 48774).
    pub switch_ws: u16,
}
```

- `mesh_udp` and `switch_ws` MUST be non-zero in `PortPlan` (a runtime `Options`
  struct may still specify `port: 0` for an ephemeral OS-assigned local UDP
  bind).

---

## 4. Peer Datagram Protocol (`LNM1`)

### 4.1 Wire Envelope

Maximum record size: `DATAGRAM = 1,690` bytes. All multi-byte integers are
big-endian (network byte order). Fixed 37-byte outer header:

| Offset | Length | Field | Description |
|---|---|---|---|
| `0..4` | 4 B | `magic` | ASCII `LNM1` (`0x4c 0x4e 0x4d 0x31`) |
| `4..12` | 8 B | `from_id` | Sender `Id` |
| `12..20` | 8 B | `to_id` | Recipient `Id` |
| `20..28` | 8 B | `token` | Random per-session token |
| `28..36` | 8 B | `sequence` | Unsigned 64-bit packet sequence (`0` for handshake) |
| `36` | 1 B | `kind` | `0` = initiate, `1` = respond, `2` = transport |
| `37..` | 16..1653 B | `body` | Noise handshake (48 B) or AEAD ciphertext + 16 B tag |

Minimum valid `LNM1` record length is `37 + 16 = 53` bytes.

### 4.2 Noise KK Handshake & Session Lifecycle

- Each direction independently initiates `Noise_KK_25519_ChaChaPoly_SHA256`
  using the local static private key and pinned remote static public key.
  Independent directional handshakes eliminate simultaneous-open races and
  establish symmetric NAT mappings.
- **Prologue:**
  - Ordinary link: the 37-byte initiating header (`kind = 0, sequence = 0`).
  - Managed direct UDP upgrade link: the 37-byte initiating header concatenated
    with ASCII `b"leynet/v1/managed-udp"`.
- **Handshake frames** (`kind = 0` and `kind = 1`) are 118 bytes: the outer
  header, a 65-byte Noise message and a 16-byte tag. The Noise payload is the
  sender's 17-byte [version offer](compatibility.md#agreement-between-peers),
  so no session exists without agreement.
- **Tag:** HMAC-SHA-256 over the header and Noise message, truncated to 16
  bytes. Both peers derive its key once with HKDF-SHA-256 from their static
  X25519 agreement, salted with `leynet/v1/hello`. Check it before any other
  work, so that forged frames cost one MAC and cannot use up a rate limit.
- **Stamp:** the header's `sequence` of an initiation is the sender's Unix time
  in microseconds, or one more than its last stamp if that is larger. The
  answer repeats the token and stamp. An initiation with a stamp at or below
  the highest seen is a replay or a peer whose clock went back. Rate-limit it
  separately, and never let it replace an unconfirmed attempt younger than 2 s.
- Transport encryption uses the initiator's sending cipher (`StatelessTransportState`),
  passing the complete 37-byte outer header as AEAD associated data and
  `sequence` as the nonce (`u64::MAX` is rejected).
- **Timers & Replay Protection:**
  - Session lifetime: `300 s`; proactive rekey starts at `270 s`.
  - Handshake attempt timeout: `3 s`. When an initiation from the peer arrives
    first, retry an unanswered attempt after `250 ms`, since the peer may not
    have been there to receive it. Authenticated initiations from one peer are
    at least `200 ms` apart.
  - A newly negotiated receive session (`offered`) becomes active (`inbound`)
    only upon decrypting its first valid transport record (`kind = 2`). Keep
    the attempt that it replaced usable until then, since a peer that retried
    early may use either answer.
  - Sliding replay window: `128` records (`u128` bitmask), updated strictly
    after AEAD verification.
  - Heartbeat interval: `10 s` on ordinary links (`30 s` liveness timeout),
    `2 s` on managed direct UDP links (`6 s` liveness timeout).
  - A direct session that is not confirmed gets `5 s` before another handshake.
    The time starts again when the peer replaces its own session.
  - A renewal interrupts nothing. The new receive session takes over what the
    peer last announced, its service grant included, until its next heartbeat.
    The new sending session takes over the proof of a direct path. Drop that
    proof only if the first packet of the peer's new session is a heartbeat that
    echoes neither the current nor the previous sending session. Such a peer has
    restarted.

### 4.3 Access Model & App Scopes

Each `Contact` carries a base `Access` mode enforced independently by both
endpoints on ingress and egress:

| Wire Tag | Variant | IP / Ethernet Packets | Single-Shot `LNS1` Services | `LNC1` App Channels |
|---|---|---|---|---|
| `0` | `Access::Full` | Allowed | Allowed | Not implied — requires explicit `AppScope` |
| `1` | `Access::Services` | Denied | Allowed | Not implied — requires explicit `AppScope` |
| `2` | `Access::Packets` | Allowed | Denied | Not implied — requires explicit `AppScope` |

- `LNC1` application channels are **never** implied by `Access::Full`,
  `Access::Services`, or `Access::Packets`. Both peers MUST explicitly grant
  the matching `AppScope(u8)` for that peer ID.

### 4.4 Inner Transport Tags

Every decrypted `LNM1` transport payload starts with a 1-byte tag:

| Tag | Name | Payload |
|---|---|---|
| `0` | `HEARTBEAT` | `[0]` (no service), `[1]` (service gateway available), or `[2, grant_key[16]]` (service gateway with ephemeral 16-byte grant). On managed direct links, optionally suffixed by 16-byte `PathEcho = inbound_token[8] \|\| highest_seq_be[8]`. |
| `1` | `IP` | Single IPv4 or IPv6 packet (`<= 1,280` B MTU). Source IP must equal `from.ipv4/6(plan)`; unicast dest must equal `self.ipv4/6(plan)` (multicast/broadcast permitted). |
| `2` | `ETHERNET` | Single untagged Ethernet frame (`14..=1,518` B). Source MAC must equal `from.mac(plan)`; unicast dest MAC must equal `self.mac(plan)`. ARP sender MAC/IPv4 and inner IPv4/IPv6 headers are validated against `plan`. VLAN EtherTypes `0x8100`/`0x88a8` are rejected. |
| `3` | `RELAY` | Complete end-to-end `LNM1` record destined for another directly approved peer (`from` must match inner `from_id`). Forwarded only when reciprocal relay requests exist in both directions within `30 s`. |
| `4` | `FORWARD` | Complete end-to-end `LNM1` record delivered from a configured `via` relay. Receiver verifies configured relay and independently authenticates the inner `LNM1` record. |
| `5` | `SERVICE_REQ` | Opaque `LNS1` (or service-layer) request datagram (`<= 1,200` B). Requires `Access::service()`. |
| `6` | `SERVICE_RES` | Opaque `LNS1` (or service-layer) reply datagram (`<= 1,200` B). Requires `Access::service()`. |
| `7` | `MEET` | Reciprocal introduction request: 8-byte target peer `Id`. Sent only to a configured helper with `relay = true`. |
| `8` | `ENDPOINT` | Reciprocal introduction response: 8-byte target peer `Id` followed by UTF-8 literal `SocketAddr`. Issued only when both peers requested each other within `10 s`. Authorizes only a direct Noise handshake; never routes app data. |
| `9` | `DIRECTORY` | One page of the owner's directory: generation (8 B), total records (u16), page index from zero (u16), offline window in seconds (u32), recipient access (1 B), then up to 31 records of access (1 B) and public key (32 B) in peer ID order. |
| `10` | `PATHS` | Managed direct UDP candidate advertisement: `path_epoch (8B) \|\| local_ipv4 (4B) \|\| local_port_be (2B) \|\| public_ipv4 (4B) \|\| public_port_be (2B) \|\| ipv6 (16B) \|\| ipv6_port_be (2B)`. An absent address is zero. Sent only over the authenticated coordination link. |
| `11` | `CHANNEL` | One scope byte (1..=255) followed by an LNC1 frame (up to 1,226 B) or an LNE1 envelope (up to 1,262 B). Requires explicit `AppScope(scope_tag)` grant and authorized directory state. |
| `14` | `DIRECTORY_DELTA` | Previous generation (8 B), new generation (8 B), then up to 31 changes of one operation byte and a public key. |
| `15` | `APPLIED` | The 8-byte generation that the authenticated sender has fully applied. |
| `16` | `INTEREST` | From the owner, the 8-byte ID of an authorized contact that wants to connect. |
| `17` | `PROBE` | 16 random bytes, then zero padding to the requested encrypted packet size (96 through 1,690 bytes). |
| `18` | `SAMPLE` | The 16 bytes of a probe, sent back on an authenticated route. |
| `19` | `BYE` | Empty. The sender is leaving. End its session at once instead of waiting for a timeout. A node says goodbye to a peer that relays for it after all the others, since that peer then forgets it. |

Tags 12 and 13 are unassigned.

Probes require standard policy and a live link. Unmanaged
links require a pinned direct endpoint. Managed probes require current
directory authorization. An application carrier may inject only encrypted
channel frames and probes on an established primary session.
It cannot create a link, grant a scope or renew a directory lease. A carrier sample measures the outbound link and the available
return route together. The echo establishes receipt of the outbound size.

An owner with an interest graph sends each recipient only online
neighbors on its explicit symmetric edges, after the usual permission
intersection. After a paged view is acknowledged the owner can send
a delta restricted to those same edges. Replacing the graph discards all
acknowledged bases and starts new snapshots. Relay requests also require
a current edge. A graph admits up to 65,023 IDs and
520,184 edges within the profile byte budget.

#### Directory

The owner sends each connected member the contacts it may reach, without the
member itself. Each record carries the access that both sides share. Pairs
without any, one with Services and one with Packets, are left out. A directory
of up to 65,022 records is split into pages of 31, and an empty one is still
one page. Never truncate it.

Only the pinned owner can publish, on a path it authenticated. Generations are
stamps like those of a handshake, so within one owner session a newer directory
always has a larger one. Refuse a page whose generation is not newer than the
last complete one in the same session. Check the count, index, access and
length before allocating. Hold one incomplete directory at a time, for 4 s after
its last new page, or 24 s above 1,023 records, so that a slow connection can
finish it. Pages may arrive in any order. Replace the previous
directory only when every page has arrived and every key, access and derived
address is valid. Then send its generation as `APPLIED`.

The owner publishes every 4 s and once more after 1 s if a connected member has
not confirmed and the roster has at most 1,023 members. It sends at most
32 snapshot pages for each member and 2,048 directory frames in total per
tick. Membership changes cancel what is still queued. For 30 s after it starts,
an owner of up to 1,023 members lists all of them, and it keeps listing a
member for 30 s after losing it, so that others keep their direct paths.

A member whose own access has not changed can receive a delta from its
confirmed generation. If a member might have applied a newer generation,
the owner can send a separate delta from each possible base to the same new
generation. It retains up to ten bases published in the preceding 24 s. An
`APPLIED` for a sent generation rules out older bases. When the number of
connected members times the number of retained bases exceeds 24,576, and
no retained change withdraws access, the owner tries the newest candidate
and one rotating older candidate per member. A revocation tries all
retained alternatives, starting with the newest candidate for each member.
A member with an expired candidate and remaining usable bases enters paced
snapshot recovery while it continues receiving deltas. An ACK for a retained
base clears the need to schedule recovery. The owner rotates through
recipients, admitting up to one eighth of connected members rounded up and
up to 256 pages per publication.
A larger first snapshot can use the whole recovery turn. An unencodable
base, member grant change, or lack of usable bases requires a full
directory without waiting for that rotation. Operations 0, 1 and 2 add or
update a contact with full, services or packets access, and 3 removes one.
A delta without changes renews the directory. Accept a delta only while
the directory is valid, when the previous generation matches and the new one
is larger. Refuse repeated keys,
the owner, the member itself, unknown removals and access outside the
member's own. Validate access and addresses against the final set of
changes before applying any. A refused delta changes nothing.

#### Working without the owner

A directory is valid for 24 s after its last renewal, or for the owner's
offline window if that is longer. The window is between zero and 30 days.
Without the owner a member keeps its contacts, its direct paths and its
channel grants until then. It also opens a meeting room for up to 64 contacts
that it has no live direct path to.
The room's label is derived from the static agreement of the two members and
the application domain, as for a paired channel, and the pair's own Noise link
authenticates everything in it. When the directory expires, only the owner
remains reachable. Time that the system spent asleep counts.

A meeting point accepts a limited number of connections, and an owner that
returns needs one for each member. So a member opens at most four rooms at a
time. 5 s after the last one it registers for its owner again over a second
connection, and gives up the first one only for that. When any connection is
refused, the member leaves half of its rooms, those with open channels last, and
opens no more for about 15 s. That time doubles, up to 4 minutes, when the next
try is refused as well. While there is too little room, one where nobody comes
for 12 s makes way for another. Once the owner is back, empty rooms end at once
and the others after 5 s, or all at once after a refusal.

A removed member that reaches the owner loses its access immediately, as does
every member that receives the new directory. Members that cannot reach the
owner may still accept it until the window ends. A contact that only loses its
service access keeps its session, but its scope grants go and its
`path_revision` moves, which ends every open channel.

#### Saved directory

A member may store its directory to restart without the owner. The record is
the window in seconds (u32), the member's own access (1 B) and the contacts as
in a page. Store the time of the last renewal beside it and refuse the record
once the window has passed since then or if that time is in the future.
Whoever can replace this file chooses which contacts the member accepts until
the owner returns, so protect it like the profile.

#### Interest

On the first one-way relay handshake the owner can send `INTEREST` to the
destination if their access intersects. Nothing is forwarded until both ask
for the relay. Accept the hint only from the owner, with a valid directory and
for a contact routed through that owner. It lets that contact's own handshake
begin. It cannot grant access or authenticate anyone.

### 4.5 Path Selection, Managed Direct Upgrade, and `path_revision`

- **Manual routes:** A `Contact` may specify at most one of `endpoint`, `via`,
  or `meet`. `automatic: true` requires `via` and maintains two independent
  Noise links (relayed primary + direct shortcut); direct is selected when live
  without replaying in-flight operations.
- **Managed direct UDP upgrade:**
  - Candidate validation rejects ports `< 1024`, `0.0.0.0/8`, `>= 224.0.0.0`,
    loopback, link-local, RFC 5737 documentation, RFC 6598 CGNAT (`100.64.0.0/10`),
    RFC 2544 benchmark (`198.18.0.0/15`), `192.0.0.0/24`, the active
    `AddressPlan` IPv4 `/16`, and every CIDR in `AddressPlan::excluded_ipv4`.
  - A private candidate is tried only when both peers share the same local
    `/24` and do not observe differing public IPv4 addresses; otherwise the
    public candidate is tried.
  - An IPv6 candidate must be global unicast (`2000::/3`), outside `2001::/23`,
    `2001:db8::/32`, `2002::/16` and `3fff::/20`, with a port from 1024. Use it
    only if this node offers IPv6 as well.
  - Send the same handshake frame to the IPv4 and the IPv6 candidate. The first
    answer decides the path. The receiver treats the second copy as a replay.
  - Only Noise handshakes may be sent to an unconfirmed candidate. An outgoing
    managed direct session becomes live **only** when a return heartbeat echoes
    its `(token, seq)` with monotonically increasing `seq < outbound.high`.
  - Retires after 3 missed 2-second heartbeats (`6 s`); traffic falls back
    seamlessly to the authenticated relay leg without replaying mutations.
- **`path_revision`:**
  - Each peer entry maintains a monotonic `u64` `path_revision`, incremented on
    explicit resets and outbound refreshes. A meeting leg reset also fences
    the route unless a standard managed peer has an independent live
    direct path and the directory remains authorized.
  - A peer's effective `path_revision` is the revision of its first hop
    (`via.unwrap_or(peer_id)`).
  - Normal Noise transport rekeying on an uninterrupted path leaves
    `path_revision` unchanged. After an authenticated inbound session
    replacement, renew the return direction. If a renewal is in progress
    already, do so only once that one has gone unanswered. Suppress a reciprocal
    renewal within `9 s` after completing a locally initiated renewal, or two slow
    peers renew each other forever.
    Keep the old outbound session until the replacement handshake succeeds.

---

## 5. Reliable Ordered Application Channels (`LNC1`)

Opt-in feature `channel` in `leynet-core` (pure sans-I/O).

### 5.1 Open `AppScope` and `ChannelProfile`

```rust
/// Opaque non-zero application channel scope (`1..=255`; `0` is reserved/invalid).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppScope(u8);

pub struct ChannelProfile {
    pub max_message_bytes: usize,
    pub initial_credit: u16,
    pub max_outbound_queue: usize,
    pub retransmit_interval: Duration,
    pub max_retransmits: u8,
}
```

- `leynet-core` defines no application-specific `AppScope` variants. Consuming
  applications define their own `AppScope` constants and `ChannelProfile`
  parameters (e.g., `16 KiB` / 12-frame credit for constrained microcontrollers,
  `64 KiB` for RPCs, `1 MiB` for chunk replication).

### 5.2 Wire Framing

Maximum frame payload: `MAX_FRAME_PAYLOAD = 1,200` bytes. Fixed 26-byte
big-endian header (`MAX_ENCODED_FRAME = 1,226` bytes, fitting inside one `LNM1`
record):

| Offset | Length | Field | Description |
|---|---|---|---|
| `0..4` | 4 B | `magic` | ASCII `LNC1` (`0x4c 0x4e 0x43 0x31`) |
| `4` | 1 B | `version` | `1` |
| `5` | 1 B | `kind` | `1 = Open`, `2 = Data`, `3 = Ack`, `4 = Cancel`, `5 = Close`, `6 = Error` |
| `6..8` | 2 B | `flags` | `0x0001 = FIN_MESSAGE`, `0x0002 = IS_MUTATION` |
| `8..12` | 4 B | `channel_id` | Non-zero logical channel ID |
| `12..16` | 4 B | `stream_id` | Non-zero logical message stream ID (`0` for channel control frames) |
| `16..20` | 4 B | `seq` | 1-based monotonic frame sequence (`0` for control frames) |
| `20..24` | 4 B | `ack_seq` | Cumulative contiguous received sequence |
| `24..26` | 2 B | `credit` | Receiver-advertised remaining window credit (frames) |
| `26..` | `0..=1200` B | `payload` | Kind-specific payload |

#### Control Payloads

- **`Open` (23 B):** `channel_nonce (16B) || scope_tag (1B) || max_message_bytes_be (4B) || initial_credit_be (2B)`.
  Retransmitted `Open` with the exact same `channel_nonce` is idempotent; a
  different `channel_nonce` on an already-opened session MUST fail with
  `Error::State`. Effective send cap is `min(local.max_message_bytes, peer_max)`.
  `initial_credit` is the credit that is free at that moment.
- **`Ack` (8 to 128 B):** selective-acknowledgement (SACK) bitmap of 1 to 16
  big-endian 64-bit words, without the zero words at its end. The lowest bit of
  the first word represents `ack_seq + 2`, and each following bit and word the
  next frames. Reject acknowledgments beyond the highest transmitted sequence,
  including set bits beyond that limit.
  A sender may transmit frames up to `ack_seq + credit`. The first ACK that
  arrives sets this limit, even if an earlier one got lost and data is already
  on its way, and so does every ACK before any data. Later ones only extend it.
  Until then the sender's own initial credit applies. A receiver may count
  messages that its application has not read yet against `credit`. When it then
  offers more again, the peer may have nothing left that would be acknowledged,
  so it repeats this ACK until data arrives. The browser client sends it up to
  12 times, again after 250 ms and then with pauses that double up to 5 s.
  With congestion control enabled, a new ACK reporting three or more
  later frames may trigger one immediate repair of the missing
  `ack_seq + 1` frame. It consumes one retry. Suppress RTT sampling
  for that frame and reduce the congestion window once per recovery
  window. Timeout backoff still applies on actual timeout.
- **`Close` (0 B)** ends the matching channel. Named channels may reply once with their own Close. A pump already closing consumes
  the reply without echoing it. On final handle teardown a pump can wait
  up to two seconds for the matching response to keep the relay available
  for preceding frames. The response is optional for compatibility and
  never resolves an unacknowledged write.
- **`Error` (`>= 2` B):** `error_code_be (2B) || UTF-8 detail`. It ends the
  session. Code 1 says that a message is longer than the receiver allows, and
  code 2 that more messages are unfinished than it allows.

### 5.3 Memory Bounds & `path_revision` Reset Fencing

- Limit concurrent partially assembled inbound streams to
  `MAX_CONCURRENT_STREAMS = 16`, total buffered inbound bytes strictly bounded
  by profile caps, and out-of-window frames (`seq >= expected + initial_credit`)
  rejected with `Error::Capacity`.
- A fragment that is next in order but breaks one of these limits ends the
  session, as does one that makes its message too long. The next acknowledgement
  would cover it, and the rest of the message would then pass for a whole one.
- Each `ChannelSession` is bound to `(peer_id, scope, path_revision, channel_nonce)`.
- Whenever `path_revision` changes, `on_path_revision` immediately transitions
  the session to `Reset`, discards all queued/in-flight/reassembly buffers, and
  emits `ChannelResetInfo { old_revision, new_revision, inflight_streams }` so
  callers treat any in-flight `is_mutation == true` stream as outcome-unknown
  without replaying it.

---

### Named application channels

The [application API](application-api.md) requires an agreed Channel version. The binding is a byte sequence in this order.

| Field | Encoding |
|---|---|
| Binding version | ASCII `LNB1` |
| Purpose | 0 for messages, 1 for named services, 2 for independent streams, 3 for files, 4 for datagrams, 5 for sequenced updates, 6 for latest-only updates, 7 for streaming RPC |
| Stream number | Only for purpose 2, a nonzero big-endian u32 |
| Name | 1 through 128 bytes, each in 0x21 through 0x7e |

The first SHA-256 byte of the binding selects the scope, mapping zero to
one. Both peers compare the complete binding before delivering messages.
Named applications use the LNE1 envelope. A raw consumer uses bare LNC1 and owns
its whole scope. The two cannot share a scope.

#### LNE1 envelope

Every envelope has a 36-byte header followed by one of the bodies below.

| Offsets | Encoding |
|---|---|
| 0..4 | ASCII `LNE1` |
| 4..20 | First 16 bytes of SHA-256 of the complete binding, without zero remapping |
| 20..28 | Source open identifier, a fresh nonzero random big-endian u64 |
| 28..36 | Destination open identifier, a big-endian u64 |
| 36.. | Empty hello, single byte 0x01 confirmation, single byte 0x02 unknown, a complete LNC1 frame, or an LND1 body |

A zero destination is valid only for an initial empty hello. Reply with
an empty hello addressed to its source. A matching addressed hello learns
the source and sends a confirmation. A matching confirmation can finish
the exchange. A duplicate confirmation needs no reply. Retry unanswered
hellos every 250 ms. Continue probing until the inner binding completes
in case the responder released its previous registration during the exchange.
A pair is settled when a confirmation or an inner frame from it arrives. Before
that, a hello or confirmation that is addressed to this open and comes from
another source replaces the pair, since the earlier answer may have been late.
Only deliver inner frames matching both identifiers
and the route. A new unaddressed source on a route with a settled pair gets a
fresh challenge. Its response must echo that challenge before the old pair
can be retired. Unconfirmed candidates expire after five seconds. The
identifiers distinguish opens within the authenticated mesh session.
Only explicit local registrations create receive queues. An unknown route
is discarded without reserving a slot. If an LNC1 frame arrives for a route
without a matching local open, answer with 0x02 and both identifiers swapped,
but only if this peer may open the route. Never answer any other body this way. A streaming RPC channel ends when it receives
0x02 with both of its identifiers, and other channels ignore it. A node that listens on a name may note
the first frame of an authorized peer, one for each peer and name, and use it
when it opens a channel within 2 s.

The peer with lexicographically smaller ID initiates OPEN with a fresh
nonzero channel ID and the normal LNC1 nonce. Each endpoint's first message
is the binding on stream 0xffffffff. It carries no mutation flag. Both the
peer binding and acknowledgement of the local binding are required before
releasing the channel to the application. Subsequent reliable messages use streams
1 through 16, carry the mutation flag and share an ordered sequence.
The receiver advertises a window of 64, 256 or 1,024 frames, depending on its
deployment profile. The sender paces with CUBIC inside that window.
Messages that the application has not read yet still count against the window
after a new pair or on a new path. Until the peer's binding has arrived, offer at
least the one frame that it needs.
The maximum reliable message is 65,536 bytes. A write completes only when the cumulative ACK covers its final fragment. Selective ACKs
suppress retransmissions. Receivers must reserve delivery space before
selectively acknowledging a final fragment beyond a gap. A receiver
may coalesce intermediate fragment ACKs within one receive batch. Flush
the latest ACK at batch end and acknowledge a completed message immediately.
A path revision change always discards the old session. Pending user writes
are never silently transferred to another session.

#### Datagrams

Purposes 4, 5 and 6 first complete the same reliable binding exchange.
User records then use `LND1` inside the established LNE1 envelope.

| Offset | Field |
|---|---|
| 0..4 | ASCII `LND1` |
| 4..12 | Nonzero big-endian u64 sequence, starting at 1 per direction per open |
| 12..20 | Big-endian u64 UTC expiration in milliseconds since Unix epoch, zero disables expiry |
| 20.. | 0 through 1,200 bytes, one complete datagram |

Never acknowledge or retry an LND1 body. An expired body is discarded.
Purposes 5 and 6 drop any sequence at or below the highest accepted one.
Purpose 6 retains only the latest unread update. Sequence counters reset
only when a new open is established. Priority is a local scheduling choice.

#### Service records

Purpose 7 uses reliable stream 1. Each message starts with a one-byte
operation and a nonzero big-endian u64 request ID. The client assigns an
ID once per call. Operation 1 carries the request, 2 carries a response
chunk, 3 ends the response, 4 fails the request and 5 requests cancellation.
Only operations 1 and 2 have a body of 0 through 65,527 bytes. Responses
to different IDs can interleave. Clients discard late responses for retired
IDs. A route change terminates outstanding calls. A fresh service session starts a new ID space. No application request
is replayed automatically. This protocol is independent of the LNS1 gateway.

Each new call starts with 16 response chunks, including empty
chunks. Op 6 is a nine-byte client-to-server CREDIT record with no body.
Each grants eight additional chunks after eight have been consumed and
the client seeks more. The sender blocks at zero. Reject grants that
would exceed 16 available credits. END, FAIL and CANCEL consume no
credit. Reserve one extra queue slot for a terminal response. Ignore late
credits and cancellation for retired calls. While its calls hear nothing, a
client sends CANCEL for the reserved call ID `2^64 - 1` after 2 s, and then
after twice as long each time, up to 30 s. A device that lost the channel, for
example by restarting, answers that it is unknown. The client then reports its
calls as uncertain instead of waiting until they expire.

A client also sends CANCEL when the time limit of a call is up, even if the
application never reads the reply. The server does not know that limit and would
hold back the rest of the reply.

##### Optional sequential command service

On a service explicitly dedicated to durable commands, request bodies
contain ASCII `LOP1`, a nonzero big-endian u64 sequence, then at most
65,515 command bytes. The success response is a single 76-byte chunk
containing `LOK1`, the same sequence, SHA-256 of the command and SHA-256
of the new state in that order, followed by END. Persist the state and
receipt together before replying. Repeating the last sequence and digest
returns the prior receipt. Reject gaps, conflicts and earlier sequences.
This application convention uses regular request and response bodies.

#### Discovery hints

An optional link-local announcement consists of ASCII `LNBH`, the
eight-byte application domain and a UTF-8 JSON object with `name`,
`card` and `meeting` strings. Cap the entire IPv4 UDP payload at 1,024
bytes. Hints do not grant access. Transmit invitation credentials
separately. The optional `leynet://pair/` URI suffix is the lowercase
hex encoding of the complete UTF-8 `lyn1/<endpoint>/<digits>` invitation.

#### File transfer records

Purpose 3 uses stream 1. Each row is one ordered message. Integers are
big-endian u64, digests are 32 raw SHA-256 bytes. Receivers reject a
declared length greater than their local limit before staging.

| Direction | Message |
|---|---|
| Sender to receiver | `LFT1`, byte count, complete digest |
| Receiver to sender | `LFO1`, verified local length to check, at most the offered length |
| Sender to receiver | `LFP1`, digest of the first offset bytes |
| Receiver to sender | `LFA1` only after prefix agreement |
| Sender to receiver | Remaining bytes in messages of exactly min(65,536, remaining) bytes |
| Sender to receiver | `LFE1`, complete digest |
| Receiver to sender | `LFR1`, verified digest after publication |

Answer an offer with `LFO1` before reading the retained prefix. Native senders
wait 120 s for it. For `LFA1` they wait one more second for each 16 MiB of that
prefix.

The receiver verifies the accumulated digest including the retained
prefix. No path, platform metadata or remote overwrite instruction is
transmitted. An empty or already complete file skips the data rows.

After a change of the path the sender may repeat the same `LFT1` on the channel.
A receiver that gets it in place of a later record starts over with `LFO1`. The
sender ignores `LFO1` and `LFA1` for an earlier offer, and an `LFR1` with the
digest of the file always completes the transfer. A receiver that gets something
else than an offer first closes the channel.

Retry is a new transfer exchange with the same content and local target.
After validating `LFR1`, the sender keeps the channel available for receipt
retransmission until the receiver closes or a two-second grace period
expires. The receiver initiates close after transport acknowledgment of
its receipt. Close and timeout alone never establish publication.

## 6. SPAKE2 Short-Code Rendezvous (`LNJ1`)

One-use 8-digit PAKE exchange binding two static X25519 public keys and
deriving a 16-byte shared session secret without disclosing the code or static
private keys.

- **Code structure:** 8 ASCII decimal digits (`[0-9]{8}`):
  - Bytes `0..2`: 2-digit public room selector (at most 100 slots per
    `(app_domain, purpose)` on a meeting point).
  - Bytes `2..8`: 6 uniformly random secret digits (never transmitted in
    plaintext, never logged, zeroized on drop).
- **Roles:** `Role::Offerer` (starts SPAKE2 side A with identity
  `b"leynet/v1/join/offerer"`) and `Role::Joiner` (starts SPAKE2 side B with
  identity `b"leynet/v1/join/joiner"`), using `Ed25519Group`.
- **Hello frame (66 B):** `purpose (1B) || static_x25519_pk (32B) || spake2_msg (33B)`.
  Both sides verify matching `purpose`, non-zero peer key, and `peer_pk != own_pk`.
- **Key derivation:**
  ```text
  keys[80] = HKDF-SHA256(
      salt = b"leynet/v1/join",
      ikm  = spake2_shared_secret,
      info = b"confirm+secret" || offerer_hello[66] || joiner_hello[66]
  )
  offerer_mac_key = keys[0..32]
  joiner_mac_key  = keys[32..64]
  app_secret      = keys[64..80]
  ```
- **Confirmation proof (32 B):** `HMAC-SHA256(role_mac_key, offerer_hello || joiner_hello)`.
- **4-step wire transcript (over TCP or `LNR1` WebSocket switch):**
  1. Joiner → Offerer: `b"LNJ1"` (4 B)
  2. Offerer → Joiner: `offerer_hello` (66 B)
  3. Joiner → Offerer: `joiner_hello || joiner_proof` (98 B)
  4. Offerer verifies `joiner_proof` first; only on success sends
     `offerer_proof` (32 B). If it does not want this joiner, or nobody decided in
     time, it SHOULD send `HMAC-SHA256(offerer_mac_key, offerer_hello ||
     joiner_hello || b"declined")` instead. Then the joiner knows that its code was
     right. An offerer sends one of the two at most, and after a wrong proof
     neither.
- **Budgets:** Max 3 attempts per issued code, `180 s` total offer lifetime,
  `9 s` per exchange step. The offerer's user has `20 s` to decide, and the joiner
  waits `24 s` for the last message. An offerer that loses its connection while it
  waits registers the same selector again. That costs no attempt.

---

## 7. Multi-App WebSocket Switch (`LNR1`)

Both peers dial outbound to `/v1/meet`. The switch matches registrations
and sees transport metadata. It does not decrypt application payloads or
receive member rosters or secret code digits.

### 7.1 Transport & Upgrade Rules

- **Endpoint validation:**
  - Hostname (DNS labels, contains `.`, not an IP literal) → `wss://<host>:443/v1/meet`
    with system/WebPKI root and hostname verification.
  - Explicit `SocketAddr` → `ws://<ip>:<port>/v1/meet` **only** if loopback,
    RFC 1918 private IPv4, or IPv4 link-local (`169.254.0.0/16`). Public IP
    literals are rejected.
- **HTTP upgrade enforcement:**
  - Method MUST be `GET`.
  - Raw path+query MUST be exact `/v1/meet` or `/v1/meet/<door>` (reject trailing
    `?`, extra query parameters, or alternate paths with `404`).
- **Door:** two lowercase hex digits for one byte that both sides of a room can
  compute: `room[0]` of a data channel, or `app_domain[0] + purpose` (modulo 256) of
  a rendezvous. A client adds it for a meeting point with a host name. A switch that
  runs as several instances picks one by it, so that both sides reach the same one.
  Any other switch accepts and ignores it. A switch MUST NOT take the door for the
  room.
  - Requests containing an `Origin` header MUST be rejected (`404`) to prevent
    cross-site browser WebSocket upgrades.
  - Non-loopback plaintext HTTP requests MUST be rejected (`404`).

### 7.2 Registration Frame (`LNR1`, 48 Bytes, or 140 with a Pass)

First binary WebSocket message after upgrade. A pass (section 7.6) can follow
directly in the same message. A switch that asks for none ignores what it says.

| Offset | Length | Field | Description |
|---|---|---|---|
| `0..4` | 4 B | `magic` | ASCII `LNR1` (`0x4c 0x4e 0x52 0x31`) |
| `4` | 1 B | `version` | `1` |
| `5` | 1 B | `kind` | `0 = Data`, `1 = Rendezvous` |
| `6` | 1 B | `role` | `0 = Joiner`, `1 = Offerer/Host`, `2 = Reserve` (`Rendezvous` only) |
| `7` | 1 B | `purpose` | Opaque `u8` (`0` required when `kind = Data`; `0..=255` app-defined when `kind = Rendezvous`) |
| `8..16` | 8 B | `app_domain` | `[0; 8]` for dedicated/default deployment, or `SHA-256(app_namespace)[0..8]` for isolated multi-app pools on a shared switch |
| `16..48` | 32 B | `room` | Kind-specific room / selector payload |

#### Mode 0: Data Channel (`kind = 0`)

- `purpose` MUST be `0`; `role` MUST be `0` or `1` (`2` rejected).
- `room` is derived bilaterally without talking to the switch:
  ```text
  room[32] = HKDF-SHA256(
      salt = b"leynet/v1/meeting-channel",
      ikm  = x25519_dh(own_secret, peer_public),
      info = app_domain[8] || min(pk_a, pk_b)[32] || max(pk_a, pk_b)[32]
  )
  ```
- Peer with numerically lower `Id` registers as `role = 1`; peer with higher
  `Id` registers as `role = 0`.
- Switch room key is `(kind = 0, app_domain[8], room[32])`.
- Switch replies `[1]` (accepted), then `[2]` (matched) to both legs.
- Once matched, only valid `LNM1`-framed binary messages (`53..=1,690` B,
  `magic == b"LNM1"`, `from_id != to_id`, `kind <= 2`) are forwarded verbatim.
  Any invalid frame closes the pair.
- **Echo:** Once matched, a binary message of exactly 8 bytes goes back to its
  sender unchanged, in order with everything that the switch reads from that leg.
  The other leg does not get it. It does not extend the idle deadline. If it
  cannot be sent, that alone does not end the pair: the leg may be closing, and
  what it sent before still goes on.
- **Question:** On a matched leg the switch can send a binary message of exactly 8
  bytes, ASCII `LNQ1` and four zeros, to ask whether the device is still there. The
  client MUST send the same message back at once, before anything that waits. The
  switch never sends it back. It counts like an echo.

#### Mode 1: Short-Code Rendezvous (`kind = 1`)

- Switch room key is `(kind = 1, purpose, app_domain[8], selector[2])`, giving
  every `(app_domain, purpose)` its own isolated 100-slot (`00..99`) pool.
- **Fixed registration (`role = 0` Joiner or `role = 1` Offerer):**
  - `room[0..2]` MUST be ASCII digits `'0'..='9'`; `room[2..32]` MUST be all
    zero bytes.
  - Switch replies `[1]` (registered), then `[2]` (matched).
- **Dynamic slot reservation (`role = 2` Reserve):**
  - `room[0..2]` = preferred starting ASCII digits `'0'..='9'`.
  - `room[2]` = `min_d0` (`0x00` for default `'0'`, or ASCII `'0'..='9'`).
  - `room[3]` = `max_d0` (`0x00` for default `'9'`, or ASCII `'0'..='9'`; must
    satisfy `min_d0 <= max_d0`).
  - `room[4]` = `parity` (`0` = any second digit, `1` = odd `1,3,5,7,9`,
    `2` = even `0,2,4,6,8`).
  - `room[5..32]` MUST be all zero bytes.
  - Switch selects an unused `(d0, d1)` satisfying the caller's selector policy
    inside `(app_domain, purpose)`, holds it as `role = 1` until matched or
    closed, and replies `[1, d0, d1]`. On pool exhaustion it replies
    `[0, 0, 0]` and closes.
- **Exchange forwarding:** Once matched, switch forwards strictly four binary
  messages in order with exact lengths `[4, 66, 98, 32]` (Joiner → Offerer →
  Joiner → Offerer, checking `b"LNJ1"` on the 4-byte message), then closes
  cleanly. It closes both legs at once when the side that is not next leaves or
  sends a binary message.

### 7.3 Bounded Limits & Deadlines (Rust & Cloudflare Parity)

| Parameter | Value |
|---|---|
| Opening & TLS handshake deadline | `5 s` |
| Unmatched `Data` leg deadline | `42 s` |
| Unmatched `Rendezvous` offer/reserve deadline | `182 s` |
| Matched `Rendezvous` 4-step exchange deadline | `26 s` |
| Paired `Data` idle deadline | `60 s` |
| WebSocket ping interval / pong timeout | `5 s` / `15 s` |
| Per-send write deadline | `4 s` |
| Answer to a question | `3 s` |
| Source admission bucketing | IPv4 `/32`, IPv6 `/64` |
| Default limits (`Limits::default()`) | `1024` connections, `128` handshakes, `128` per source, `480/min` attempts, `100` offers/source, `4 MiB/s` per leg, `64` per pass, no relay allowance |

- A same-side registration for an occupied `Data` room replaces the one that
  waits, and the switch closes the older leg. Only the pair can derive the
  label, and a device that changed networks cannot close its old leg itself.
  A same-side registration for an occupied `Rendezvous` room is refused.
- The device may also have been half of a matched pair. Its peer still uses the
  other half and does not know that nothing arrives any more. So with every
  registration for a `Data` room, the switch sends the question to each matched leg
  with the same label on the same side. If such a leg sends no binary message
  within `3 s`, the switch closes its pair, which brings the peer back as well. The
  new registration waits or matches like any other meanwhile. A device that runs
  twice, for example in two tabs of a browser, thus keeps its first connection, and
  the second one waits until that ends.
- A switch MUST limit what waits in memory for a leg that does not read. The Rust
  switch stops reading from the other leg and ends the pair at the write deadline.
  A Worker cannot stop reading, so it drops frames, and channels send them again.
  All queues together hold at most `48 MiB`, also those of legs that are closing,
  and one of them an eighth of what the others leave. A message counts with its
  length and 256 bytes.
- The switch counts every message of a leg when it reads it, with its length but at
  least 256 bytes. WebSocket pings and pongs can count as well. It closes the pair
  when a leg goes over its bytes per second within a window of one second.
- A steady pace does not ensure that a client stays below. What it sends while the
  network stands still can arrive at once. So a client SHOULD also limit the sum of
  what the switch may not have read yet and what it has read within the last second.
  The answer to a WebSocket ping proves that the switch has read everything before
  the ping. Browsers cannot send pings and use an echo. A switch may be older than
  the echo and close the pair, so a client MUST then be able to go on without it.
- A connection can die without a word. So a client that hears nothing for `10 s`
  SHOULD send a ping, or ask for an echo, and close the connection after 5 more
  silent seconds. When its local address changes, it SHOULD ping at once and close
  every connection that does not answer within about 3 s. Other data proves nothing
  then, because it can be older.
- Switch application logs MUST omit room labels, app domains, peer IDs, source
  addresses, join codes and payloads. No historical room or address database is kept.
- Source buckets (IPv4 /32 or IPv6 /64) are needed for admission. An inactive
  bucket is eligible for eviction after 60 seconds without a new attempt, on
  a subsequent sweep. Cloudflare WebSocket attachments preserve the source
  bucket and room key across hibernation. The key contains the app domain and
  room label or public selector. Matching clears a selector on both legs. A data
  pair keeps its label, so that a device that comes back can end the old pair.
  The attachment expires with the socket.

---

### 7.4 Address lookup

A meeting point can answer STUN Binding requests (RFC 8489) over IPv4 UDP, on
port 3478 by default. A managed device asks from the socket that carries its
peer traffic, every 6 s until it has an answer and every 18 s after. It sends
the address to its peers as the public candidate in `PATHS`, never to the
meeting point. With port mapping, the address that the router opens takes its
place, if peers would accept it and STUN did not see another IP. The default server is port 3478 of the meeting point's host
name. A meeting point with an IP address serves one local network and is not
asked.

The answer is 32 bytes and holds only `XOR-MAPPED-ADDRESS`. Ignore a request
with a required attribute, a false length or any other message type. Answer at
most 128 requests from one address in 10 s, and at most 16,384 addresses.

### 7.5 Backup relay

Two enrolled devices may share a second switch for `KIND_DATA` rooms. The room
label and roles are the same on both. A device registers on the primary first.
It registers on the backup as well when the primary fails, or when nobody has
matched there for 6 s, and then keeps both registrations. It uses the first one
that matches and prefers the primary if both have. When the primary registration
runs out without a match it drops both and starts over. A device that can reach
the primary is therefore always found there first. Rendezvous rooms use only the
primary. A switch that is named by host must not have a socket address as its
backup, because that would give up TLS.

### 7.6 Passes

A meeting point can be open to everybody, or only serve holders of a pass. Then its
operator signs the passes, and it needs no list of its customers. A pass is a bearer
credential. Send it only to a meeting point, never to a peer, and keep it out of logs. A
client MUST NOT send it without TLS, except to its own computer.

`LNP1`, 92 bytes, big endian. As text it is lowercase hex.

| Offset | Length | Field | Description |
|---|---|---|---|
| `0..4` | 4 B | `magic` | ASCII `LNP1` |
| `4..20` | 16 B | `holder` | Whom the operator gave it to. Opaque for everybody else |
| `20..28` | 8 B | `until` | Unix time in seconds. It is valid before that moment |
| `28..92` | 64 B | `signature` | Ed25519 (RFC 8032) over the ASCII bytes `leynet/v1/meeting-pass`, a zero byte and bytes `0..28` |

A switch with at least one public key of an operator follows these rules:

- A pass that is damaged, signed by nobody it knows, over, or whose holder is blocked
  is refused. So is one more connection of a holder that has `per_pass` already.
- Whoever offers a code (`role = 1` or `2` in `Rendezvous`) needs a pass. Whoever
  enters it needs none.
- One of the two sides of a data channel needs a pass. The other can come first and
  wait. At most a quarter of all connections can wait without one.
- A pair ends when the last pass that it was made with is over.
- **Refusal:** the switch sends `[3, reason]` and closes. Reason `1`: this needs a pass,
  and nobody has shown one. Reason `2`: the pass is refused. If both sides of a data
  channel come without one, both get reason `1`.

### 7.7 Relay allowance

A meeting point has to forward what two devices send until they have a direct path, and
for some there is none. An operator can limit how much that is without ending it:

- An account can hold `relay_allowance` bytes, at least 256 KiB, and is full at first. It
  gets back `relay_allowance_per_second`, at least 1 KiB. Without an allowance there is no
  such limit. Two idle devices need less than 200 bytes per second.
- The account belongs to the holder of the sender's pass, else to the holder of its
  peer's pass, else to the sender's address (IPv4, or IPv6 `/64`). All connections of a
  holder share it.
- Each forwarded message takes its length, but at least 256 bytes. If the account has
  less, the switch drops the message, like a router whose queue is full. Channels send
  it again and slow down.
- Messages of up to 256 bytes can overdraw the account by a quarter of the allowance.
  These are heartbeats, confirmations and what paths need, so that two devices do not
  lose each other because of a large transfer.
- An echo costs as much as a message of that length. The switch answers it even if the
  account is empty, and then counts it as dropped.
- What is dropped counts, too. That count falls by `relay_allowance_per_second`. Once it
  is more than the allowance and 1 MiB, the switch closes the connection, because its
  device does not slow down.

Backups and other bulk data that must not take this way belong on a direct-only
connection (see the end of section 11).

---

## 8. Optional Single-Shot PSK RPC (`LNS1`)

Opt-in feature `psk-rpc` in `leynet-core`. Provides bounded, replay-proof
single-operation encrypted exchanges with zero 0-RTT data for constrained
devices or transient capability grants.

- **Key derivation:**
  ```text
  psk[32] = HKDF-SHA256(
      salt = b"leynet/v1/psk-rpc",
      ikm  = secret[16],
      info = context_label // caller-supplied non-empty domain label (default b"default")
  )
  ```
- **Cipher & handshake:** Fresh `Noise_NNpsk0_25519_ChaChaPoly_SHA256` per
  operation with prologue `b"LNS1" || exchange_id[8]`.
- **Framing:** 13-byte header `b"LNS1" || exchange_id[8] || kind` (`MAX = 1,200` B):
  - `kind = 0`: Client handshake message (48 B Noise payload, no early data).
  - `kind = 1`: Server handshake reply (48 B Noise payload).
  - `kind = 2`: Encrypted request payload (`<= max_body`, caller-configured
    `<= 1,171` B).
  - `kind = 3`: Encrypted response payload (`<= 1,171` B).
- **Responder bounds:** At most `4` pending handshakes, each bound to
  `(remote_socket_addr, exchange_id)` with `12 s` expiry and single-use
  consumption on `kind = 2`.
- **Retry prohibition:** Failed or timed-out exchanges are never retried
  automatically; an unconfirmed reply is ambiguous and must be reconciled by
  higher-level state inspection.

---

## 9. Bounded Stream Record Carrier (`LNF1`)

Carries complete `LNM1` records across stream transports (UART, Wi-Fi Aware
TCP bridges, BLE L2CAP, or local pipes) without requiring UDP, IP routing, or a
meeting point.

- **Wire format:** 6-byte header `b"LNF1" || payload_len_be_u16` followed by
  `payload_len` bytes (`1 <= payload_len <= 1,690`).
- **Pre-allocation enforcement:** `payload_len == 0` or `payload_len > 1,690`
  MUST fail with `Error::Packet` strictly **before** allocating payload memory.
- **Queue bounds:** At most `32` records and `64 KiB` queued per direction;
  `30 s` default idle deadline.
- **Session reset:** Any disconnect or `(session_id, board_generation)` change
  discards all partial header/payload decode state and queued frames.
- **Generic stream arbitration:** `LinkArbiter<S: Copy + Eq>` enforces
  exclusive single-stream ownership across multiplexed services (returning
  `Error::Capacity` on contention and immediately invalidating active leases on
  `on_generation_reset`).

---

## 10. Unattended Daemon (`leynetd`)

`leynet-daemon` runs one role (`owner` or `relay`) per process and one active
replica per authority. The default authority is a local SAC file. The
`postgres` and `raft` features add mutually exclusive HA configurations.
A service MUST reject missing support for its configured backend.

### 10.1 Storage and authority

#### Standalone SAC

A local writer exclusively holds a live SAC store. The `leynet-v1` map
entry carries record format 1 and binds the service cluster and role to the enabled flag, epoch,
revision and sealed bytes. Acquiring the service publishes an incremented
epoch. Renewal checks the file identity and local fence. Saves require a
live grant, matching epoch and expected revision. The daemon acknowledges
a change only after durable publication and read-back. A failed publication
invalidates that writer. Opening a damaged store must fail closed.
Local locks coordinate one file on one machine. A copy is an independent
authority and must never run concurrently with the original.

#### Raft membership and persistence

Three or five trusted voters bootstrap from a single offline seed. The
ordered TCP endpoint list gives each voter a one-based bootstrap ID. Each durable
SAC record additionally holds the seed, membership, bound voter ID,
current term and vote, committed index and term, and uncommitted log tail.
A voter persists these changes before releasing protocol responses. On
restart the committed state forms the snapshot and the suffix restores
the remaining log. Followers can install a committed snapshot when behind.

The leader must have applied a current-term entry, waited seven seconds
from leadership, and passed a quorum ReadIndex barrier to acquire service.
The Raft term is the live fencing epoch. Each renewal uses a fresh barrier
with a two-second timeout. A new leader waits out the prior five-second
grant. Clocks must advance reliably, including across suspend. Membership
writes use the expected revision and complete only when the proposed
sealed state is committed and locally durable. A minority cannot grant
service or acknowledge updates.

Each membership change is a single committed Raft ConfChange. Additions
start as learners. The replicated address book tracks the highest issued
ID, one optional learner, and three through six voters. Membership, term,
vote, log, applied index and application state publish together. Snapshots
after a change include the address book and must agree with the Raft
configuration. Applying removal of the local ID stops that node. Fence retired
machines even if they were offline and missed removal. A learner receives
an authenticated, ID-specific committed image with no inherited vote or
uncommitted suffix. A disaster backup can initialize a new group only after
external fencing, explicit revision confirmation and group-key rotation.

Voters use one bounded protobuf message per `Noise_NNpsk0_25519_ChaChaPoly_SHA256`
TCP session with a dedicated group key. The handshake binds the seed,
ordered endpoints, role and cluster. The authenticated length limit is
1 MiB and each encrypted chunk carries at most 60 KiB of plaintext.
Members added after bootstrap include their listening SocketAddr as
protobuf string field 50001 on Append, Heartbeat and Snapshot. A lagging
replica may use this authenticated hint for the immediate response to a
newer, unknown member ID only. Existing routes take precedence. The hint
never authorizes voting or changes the address book.
Every seed includes the initial address book.
The protocol assumes trusted voters and stable local disks. It provides
no Byzantine fault tolerance or rollback defense
after replacing durable voter files.

#### PostgreSQL database schema (`leynet.instances`)

- Schema `leynet`, table `leynet.instances`:
  `(format_version smallint DEFAULT 1, cluster text, role text CHECK (role IN ('owner', 'relay')), enabled boolean, epoch bigint, expires timestamptz, revision bigint, sealed bytea, PRIMARY KEY (cluster, role))`.
- Row-Level Security (RLS) enabled; dedicated unprivileged `owner` and `relay`
  logins lack superuser, `BYPASSRLS`, and table ownership, and receive strictly
  scoped column grants (`SELECT, INSERT, UPDATE(epoch, expires)` for both;
  `UPDATE(revision, sealed, enabled)` for `owner` only).
- Requires synchronous PostgreSQL replication, fenced promotion, and host
  clocks synchronized within 1 second.

### 10.2 Lease & Fencing Contract (`Fence`)

- PostgreSQL grants last eight seconds. All backends renew once per second.
- Local `Fence` duration: `5 s`, recording `LeaseStart(Instant::now(), SystemTime::now())`
  before the SQL request or Raft quorum check for each HA acquisition and renewal.
- `Fence::valid()` checks both monotonic elapsed time and wall-clock elapsed
  time; expiry or explicit revocation permanently invalidates all clones.
- Every active `Worker` and `Switch` checks `fence.valid()` at point of use.
- **Encrypted roster custody:** Owner profile key (`32 B`), migration
  fingerprint (`32 B`), and serialized dedicated `Profiles` are sealed with
  `XChaCha20-Poly1305`, a fresh 24-byte nonce, an external 32-byte per-cluster
  wrapping key file (`0400`/`0600`, no symlinks/hardlinks), and AAD binding
  `(format_version, revision_be, cluster)`.
- **Atomic commits:** Every membership mutation persists at the expected
  `(epoch, revision)` before returning confirmation. An ambiguous storage
  error revokes `Fence` immediately so a new leader reloads authoritative
  state.
- **Offline owner migration (`move-owner`):** Acquires an exclusive lock on the
  source profile directory, exports only the chosen derived profile key +
  roster (preserving root secret and sibling profiles), stages an inactive
  encrypted record, verifies it, removes the local profile atomically, and only
  then enables the stored service. For Raft this precedes seed distribution.

### 10.3 Administration & Observability

- On Unix, offline `check` validates the full control socket pathname against
  the platform's address limit. On all platforms, `serve` must acquire the
  runtime lock and bind the control and health listeners before starting
  leadership selection. A failure during this setup must leave the stored
  epoch unchanged and must never announce an active service.
- Admin commands travel over a mode-`0600` Unix domain socket in the service
  account's `0700` `run_dir` on Unix, or a token-authenticated loopback endpoint
  on Windows. The Windows service generates a fresh 32-byte token on startup,
  stores the endpoint in a private delete-on-close file and checks both the
  directory and endpoint ACLs. Control clients use the same account.
- Loopback HTTP `/livez`, `/readyz`, and `/metrics` expose operational health
  and counters only — never join codes, room labels, addresses, peer
  identities, or application payloads.

---

## 11. Error Taxonomy

`leynet-core` exposes one typed, application-neutral `Error` enum:

- `CodeUnavailable`, `CodeExpired`, `WrongCode`, `Declined`, `Meeting`
- `PassMissing`, `PassRefused`
- `Configuration`, `Entropy`, `Authentication`, `Packet`
- `Unavailable`, `ServiceHandshake`, `ServiceReply`, `ServiceUnavailable`
- `NoRoute`, `Capacity`, `Denied`, `State`, `Interface`, `Io` *(when `std::io` enabled)*

### Optional local managed-pair restrictions

Restricted peers retain the v1 encodings. The only accepted member roster
is a single byte `02` (Packets) with no additional keys. A broader or changed
grant withdraws the member lease. Control traffic for authentication,
roster renewal, NAT traversal and heartbeats remains available independently
of IP permission. No service request, Ethernet frame or nested forwarding
record is accepted. Only explicitly authorized LNC1 scopes are available.

Direct-only IP requires the live authenticated UDP shortcut. A candidate or
WebSocket registration cannot activate it. The host excludes relayed IP at
selection, queue admission, WebSocket send and authenticated receive.
After direct loss a direct-only worker requires replacement for further IP.
`Host::direct_ready` reports current eligibility. `Host::carrier_bytes`
reports cumulative IP payload octets since worker start, by UDP or switched
carrier and direction. Transmission counts successful socket writes, excluding
queue admission. Reception counts authenticated policy-accepted IP frames
before local sink processing. Neither counter proves remote application
delivery. Subtract snapshots of the same worker to classify a transfer.
