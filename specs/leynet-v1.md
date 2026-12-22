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

## 2. Identity, Contact Cards, and Multi-Profile Derivation

### 2.1 Keys and Peer IDs

- Each identity is rooted in a locally generated 32-byte cryptographically random
  X25519 static secret (`getrandom`). Reject all-zero secrets.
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

- A local `Profiles` store holds up to `MAX_NETWORKS = 8` independent profiles,
  each with up to `PEER_LIMIT = 32` peers (`STORE_BYTES = 256 KiB` ceiling).
- Only one profile runs per `Host` at a time. Switching profiles or modifying
  manual trust requires a stopped host.
- Profile `0` (`Personal` by default, or the sole profile of a dedicated
  resident owner) uses the root 32-byte secret directly unless explicitly
  salted.
- Every additional profile derives an independent 32-byte secret with a fresh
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
- Reject adding any peer whose derived IPv4 or MAC collides with `self.id` or
  any existing peer under the active `AddressPlan`. There is no dynamic IP
  leasing registry; a collision requires generating a new identity.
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
- Both handshake messages (`kind = 0` and `kind = 1`) carry empty Noise
  payloads (48 bytes on the wire).
- Transport encryption uses the initiator's sending cipher (`StatelessTransportState`),
  passing the complete 37-byte outer header as AEAD associated data and
  `sequence` as the nonce (`u64::MAX` is rejected).
- **Timers & Replay Protection:**
  - Session lifetime: `300 s`; proactive rekey starts at `270 s`.
  - Handshake attempt timeout: `3 s`. Inbound initiation rate limit: `200 ms`
    per peer link.
  - A newly negotiated receive session (`offered`) becomes active (`inbound`)
    only upon decrypting its first valid transport record (`kind = 2`).
  - Sliding replay window: `128` records (`u128` bitmask), updated strictly
    after AEAD verification.
  - Heartbeat interval: `10 s` on ordinary links (`30 s` liveness timeout),
    `2 s` on managed direct UDP links (`6 s` liveness timeout).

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
| `9` | `DIRECTORY` | Managed owner roster update: `recipient_access (1B)` followed by `0..=31` entries of `(intersected_access (1B), member_public_key (32B))`. Disjoint `(Services, Packets)` pairs are omitted. Owner publishes every `4 s`; member lease expires after `24 s` or owner link drop. |
| `10` | `PATHS` | Managed direct UDP candidate advertisement: `path_epoch (8B) \|\| local_ipv4 (4B) \|\| local_port_be (2B) \|\| public_ipv4 (4B) \|\| public_port_be (2B)`. Sent only over the authenticated coordination link. |
| `11` | `CHANNEL` | Reliable ordered `LNC1` channel frame: `scope_tag (1B, 1..=255) \|\| encoded LNC1 frame (<= 1,226 B)`. Requires explicit `AppScope(scope_tag)` grant and authorized directory state. |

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
  - Only Noise handshakes may be sent to an unconfirmed candidate. An outgoing
    managed direct session becomes live **only** when a return heartbeat echoes
    its `(token, seq)` with monotonically increasing `seq < outbound.high`.
  - Retires after 3 missed 2-second heartbeats (`6 s`); traffic falls back
    seamlessly to the authenticated relay leg without replaying mutations.
- **`path_revision`:**
  - Each peer entry maintains a monotonic `u64` `path_revision`, incremented on
    any switch/transport reset or explicit outbound refresh.
  - A peer's effective `path_revision` is the revision of its first hop
    (`via.unwrap_or(peer_id)`).
  - Normal Noise transport rekeying on an uninterrupted path does **not**
    advance `path_revision`.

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
- **`Ack` (8 B):** 64-bit big-endian selective-acknowledgement (SACK) bitmap
  covering `expected_recv_seq + 1 ..= expected_recv_seq + 64`.
- **`Error` (`>= 2` B):** `error_code_be (2B) || UTF-8 detail`.

### 5.3 Memory Bounds & `path_revision` Reset Fencing

- Limit concurrent partially assembled inbound streams to
  `MAX_CONCURRENT_STREAMS = 16`, total buffered inbound bytes strictly bounded
  by profile caps, and out-of-window frames (`seq >= expected + initial_credit`)
  rejected with `Error::Capacity`.
- Each `ChannelSession` is bound to `(peer_id, scope, path_revision, channel_nonce)`.
- Whenever `path_revision` changes, `on_path_revision` immediately transitions
  the session to `Reset`, discards all queued/in-flight/reassembly buffers, and
  emits `ChannelResetInfo { old_revision, new_revision, inflight_streams }` so
  callers treat any in-flight `is_mutation == true` stream as outcome-unknown
  without replaying it.

---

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
     `offerer_proof` (32 B).
- **Budgets:** Max 3 attempts per issued code, `180 s` total offer lifetime,
  `9..15 s` per exchange step.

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
  - Raw path+query MUST be exact `/v1/meet` (reject trailing `?`, extra query
    parameters, or alternate paths with `404`).
  - Requests containing an `Origin` header MUST be rejected (`404`) to prevent
    cross-site browser WebSocket upgrades.
  - Non-loopback plaintext HTTP requests MUST be rejected (`404`).

### 7.2 Registration Frame (`LNR1`, 48 Bytes Fixed)

First binary WebSocket message after upgrade:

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
  cleanly.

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
| Source admission bucketing | IPv4 `/32`, IPv6 `/64` |
| Default limits (`Limits::default()`) | `1024` connections, `128` handshakes, `128` per source, `480/min` attempts, `100` offers/source, `4 MiB/s` per leg |

- Duplicate same-side registrations for an occupied room are refused.
- Switch application logs MUST omit room labels, app domains, peer IDs, source
  addresses, join codes and payloads. No historical room or address database is kept.
- Source buckets (IPv4 /32 or IPv6 /64) are needed for admission. An inactive
  bucket is eligible for eviction after 60 seconds without a new attempt, on
  a subsequent sweep. Cloudflare WebSocket attachments preserve the source
  bucket and pending room key across hibernation. The key contains the app
  domain and room label or public selector. Matching clears it on both legs.
  The attachment expires with the socket.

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
entry binds the service cluster and role to the enabled flag, epoch,
revision and sealed bytes. Acquiring the service publishes an incremented
epoch. Renewal checks the file identity and local fence. Saves require a
live grant, matching epoch and expected revision. The daemon acknowledges
a change only after durable publication and read-back. A failed publication
invalidates that writer. Opening a damaged store must fail closed.
Local locks coordinate one file on one machine. A copy is an independent
authority and must never run concurrently with the original.

#### Fixed-membership Raft

Three or five trusted voters bootstrap from a single offline seed. The
ordered TCP endpoint list gives each voter a one-based ID. Each durable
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

Voters use one bounded protobuf message per `Noise_NNpsk0_25519_ChaChaPoly_SHA256`
TCP session with a dedicated group key. The handshake binds the seed,
ordered endpoints, role and cluster. The authenticated length limit is
1 MiB and each encrypted chunk carries at most 60 KiB of plaintext.
The protocol assumes trusted voters and stable local disks. It provides
no Byzantine fault tolerance, online membership changes or rollback defense
after replacing durable voter files.

#### PostgreSQL database schema (`leynet.instances`)

- Schema `leynet`, table `leynet.instances`:
  `(cluster text, role text CHECK (role IN ('owner', 'relay')), enabled boolean, epoch bigint, expires timestamptz, revision bigint, sealed bytea, PRIMARY KEY (cluster, role))`.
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

- `CodeUnavailable`, `CodeExpired`, `WrongCode`, `Meeting`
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
