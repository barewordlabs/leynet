# Compatibility

LeyNet has not been released. The wire uses version 1. The CLI transfer list
uses version 4 (`transfers.json`, reading v1 through v3) and the folder sync state
file uses version 2 (`.leynet-sync.json`, reading v1). Formats can still change
until 0.1.0 is published. After that the rules below apply.
The byte layouts are in the [protocol specification](leynet-v1.md).

Programs and saved networks from commits before this contract used other
formats. They cannot connect to this version, and it refuses to open their
files without changing them. Pair those devices again.

## Choosing compatible endpoints

| Endpoints at wire v1 | What to use | What survives an outage |
|---|---|---|
| CLI to CLI | CLI invitations and CLI services for files, folders, pipes and forwarding | Members with saved directories can reconnect through their configured backup within the owner-offline window. The owner must return for enrollment and changes to grants. |
| Native application to native application | The same application namespace, named channel kind and service formats in Rust, C, Swift, Kotlin, Python or Node.js | Reopen the same durable profile with its original identity. Check receipts before repeating work. |
| Browser to native application | Join a native owner's managed network through an origin-aware WebSocket proxy. Use named channels, files and RPC with the owner and other members that the authenticated roster authorizes. | A running browser can use bilateral meeting rooms during the owner's offline window. On reload, reuse the original identity and owner pin to reacquire the directory. |
| Browser to browser | Named channels through the meeting point, with an optional WebRTC path | An established web client can fall back to the relay when its direct channel closes. |

CLI file offers and folder sync have their own service protocols. A matching
wire version alone does not make an application client a CLI peer. See the
[browser transport guide](../crates/leynet-wasm/README.md#who-it-can-talk-to)
and [application API](application-api.md) for endpoint examples.

## Rules

- Never change the length, byte order or meaning of a published format.
  Reserved bits stay zero, and a retired number is not used again.
- A receiver rejects an unknown version, frame kind or flag. It does not guess.
- A new layout needs a new version with its own decoder and tests. Ship the
  reader at least one release before anything writes it.
- The previous reader stays for at least one further release. The changelog
  announces its removal and the last version that has it. A security problem
  can shorten this.
- The crate version, the C ABI, the wire and each stored format change
  independently.

## Agreement between peers

Both handshake frames of every session carry an encrypted 17-byte offer. There
is no session without agreement, so a peer never has to infer what the other
side supports. A peer that shares no version of a required family reports the
other as `incompatible`.

| Offset | Content |
|---|---|
| 0..4 | ASCII `LNV1` |
| 4 | Families this side requires. Bits 6 and 7 are zero |
| 5..17 | Six big-endian u16 masks for Mesh, Channel, Join, Rendezvous, Carrier and RPC. Bit 0 means version 1. Zero leaves the family out |

For each family both sides select the highest version they share. If either
requires a family without a shared version, the handshake fails. An agreement
never grants access to anything. Built-in peers offer Mesh 1, which they
require, and Channel 1 when it is compiled in.

An application can use the same descriptor for its own agreement over a channel
that is already authenticated. The descriptor does not identify its sender.

```rust
use leynet_host::compat::{Offer, Protocol};

fn agree(remote: &[u8]) -> leynet_host::Result<bool> {
    let local = Offer::default()
        .with(Protocol::Mesh, true)?
        .with(Protocol::Channel, false)?;
    // Send local.encode() on the same authenticated channel.
    let agreed = local.negotiate(remote)?;
    Ok(agreed.version(Protocol::Channel) == Some(1))
}
```

## C interface

Structures that an app fills in start with their size. The library refuses a
size it does not know, so an app built with a newer header fails when it opens
a network instead of losing an option. Existing functions keep their
signature within a major version. Decide behavior from `LeyNetStatus` codes;
the redacted prose returned by `leynet_last_error()` is diagnostic and may
change wording between releases.

## Stored data

Every record names its version, and a reader refuses any other. A record it
cannot read is left as it is. Back up the store and its separate key before an
upgrade, and treat profile JSON as opaque in C and Swift.

| Data | Format |
|---|---|
| CLI | `settings.json` v1 (with an optional backup relay), `transfers.json` v4 (a header line, then one line of JSON for each change; carries optional `sha256` content binding on queued sends, persists offers and pending withdrawals, durably flushes cancellations, reads v1 through v3 and upgrades atomically on the next successful mutation, drops only an uncommitted incomplete trailing line without a newline, and fails closed without modifying the file if committed history is damaged; old clients refuse v4), `.leynet-home`, an empty file that marks the folder of a device's key for both folder sync and file transfers, and optional passphrase-encrypted `identity.enc` (`LNK2`, big-endian u32 PBKDF2-HMAC-SHA256 iterations in `100_000..=5_000_000`, 16-byte salt, 24-byte nonce and 48-byte XChaCha20-Poly1305 ciphertext with the 48-byte header as AAD) |
| Folder sync | `.leynet-sync.json` v2 (header line + append-only JSONL updates with file content digests, vector clocks, and optional OS file stamps; reads v1 and upgrades on rewrite) |
| Guest limits | `grants.json` with the owner's own list and optionally its `name`, and `owner-grants.json` with the latest one that a member got from its owner. Each has `format_version` 1 |
| App network | `network.json`, `format_version` 1. Holds the roster, pending and revoked devices, device accounts, discovery interests and recovery work. Hardware keys add one public card for each profile, in order |
| Directory copy | `LNH1`, 8-byte owner ID, u64 time of the owner's last confirmation in Unix milliseconds, the [directory records](leynet-v1.md#saved-directory) and a SHA-256 digest. Losing it only means that the device cannot restart while the owner is away |
| Large recovery messages | `network.payload.<sha256>`. `LNP1`, then the bytes that the name is the digest of |
| Durable jobs | `job.json`, `operations.json` and `publication.json`, each version 1 |
| Host profiles | JSON object with `format_version` 1, the selected index and the networks |
| Ordered topic | [`LNO1` checkpoint, or `LNW1` journal](#ordered-topic-store) |
| Recovery key envelope | `LNK1`, 24-byte nonce and 48 bytes of XChaCha20-Poly1305 output. The namespace is associated data. Keep its 32-byte key elsewhere |
| `leynetd` owner | Sealed payload with the owner key, move fingerprint, u32 topic length, topic and profile |
| `leynetd` SAC, PostgreSQL, Raft and backups | `format_version` 1 in each record |

`Profiles::decode` checks bounds and structure. `Profiles::validate` and
`Host::restore` also check identities and the address plan.

## Application service formats

These run on authenticated service calls and need the ordinary service grant.
Integers are big-endian.

`leynet.trust.v1` takes `LNT1`, a one-byte access code (0 full, 1 services,
2 packets), the 32-byte candidate key, 32 random bytes and optionally the
8-byte ID being replaced. The reply is one decision byte, where 1 approves, and
the SHA-256 digest of the exact request. Count distinct authenticated reviewers
for that request only.

`leynet.grants.v1.<owner ID>` tells the members of a network who else belongs to
it. A request is a JSON object with `have`, the SHA-256 digest of the caller's list
in hex. The reply is empty if that list is current. Otherwise it is a JSON object,
in parts of up to 60 KiB, with `format_version` 1, `members`, the sorted IDs of all
enrolled devices, optionally `names`, what the owner calls each of them in the same
order, optionally `owner_name`, what it calls itself, and `grants`, each with a
`peer_id` and optionally `allowed_services` and `expires_at` in Unix seconds. The
digest covers the exact bytes of the list.

A name has 1 to 64 bytes of UTF-8 without space around it, control characters or
invisible ones (U+00AD, U+061C, U+180E, U+200B, U+200E, U+200F, U+2028 to U+202E,
U+2060 to U+206F and U+FEFF). A list with any other name, or with another number of
names, is refused. Names are for people. Rights belong to IDs.

Ignore fields of the list that you do not know, and refuse a list with an unknown
field in `grants`, because it may restrict that guest. A device that is not on the
list itself has been removed. Before the owner removes a device that is connected, it
sends it such a list, and waits up to four seconds until the device asks with its
digest.

`leynet.broadcast.v1.<topic>` serves epoch zero of a topic, and
`leynet.broadcast.v2.<epoch>.<topic>` later epochs. A request is a one-byte
operation, a u64 argument and a body.

| Operation | Argument | Body | Successful reply |
|---|---|---|---|
| 1 append | The author's next sequence, from 1 | Payload, up to 60 KiB | u64 position |
| 2 read | 0 | None | One publication, or nothing |
| 3 acknowledge | Position, from 1 | None | Nothing |
| 4 previous receipt | 0 | None | u64 sequence, u64 position, 32-byte payload digest |
| 5 older receipt | Current epoch minus the wanted epoch, minus one, from 1 | None | As for 4 |

A reply starts with 0 for success, 1 refused, 2 full or 3 uncertain. A
publication is u64 position, 8-byte author, u64 author sequence, u32 length and
the payload. Operations 4 and 5 only return the caller's own receipt. A missing
receipt is status 3. A zero sequence comes with a zero position and digest.
Only a complete status 2 reply to the exact append lets the author reuse its
sequence.

## Ordered topic store

A checkpoint holds these fields in order.

1. `LNO1` and a 32-byte scope digest. The scope covers the u16 length and
   name of the service, then for each member in ID order the compact JSON array
   of namespace, sequencer card and member card.
2. The highest assigned position, u64.
3. A u16 count of withdrawn readers and their IDs. Withdrawn readers no longer
   hold back old rows. Their earlier receipts stay valid.
4. A one-byte count of earlier epochs, at most 32, newest first. Each has a
   nonzero u16 count of records with an 8-byte ID, u64 sequence, u64 position
   and 32-byte digest. Every epoch's IDs are a subset of the next newer one.
5. For every member in ID order, its ID, u64 acknowledged position, u64 latest
   sequence, u64 position of that sequence and 32-byte payload digest.
6. The retained publications without gaps.
7. SHA-256 of everything before it.

A store that can append uses `LNW1`, a u32 checkpoint length, the checkpoint
and then a record for each change. A record is a u32 request length, the 8-byte
caller, the append or acknowledge request and SHA-256 over the previous digest
and this record. The chain starts at the checkpoint's digest. Opening replays
the records through the ordinary checks, and a damaged one stops it. An
incomplete last record was never acknowledged, so it is dropped and the file
starts over with a fresh checkpoint. The writer starts a fresh checkpoint before the file passes 8 MiB.

The digests find damage. They cannot detect that someone put back an older
valid file, so protect the store.

## How this is checked

`crates/leynet-core/tests/wire_v1.rs` freezes the version 1 bytes. The
`stored_v1` tests in `leynet-host` and `leynet-daemon` open files that version
1 wrote, connect both saved devices and finish a stored publication, topic and
command. Never regenerate those files after a release. A new version adds its
own folder and keeps the old one. Fuzzing
checks that whatever a decoder accepts encodes back to the same bytes. The Rust
and Cloudflare meeting points run the same test vectors.
`infra/scripts/check-rollout.py --previous OLD_LEYNETD` restarts a three-node
relay from an older program to the current one. From the first release on, CI
must run it against the last published version.
