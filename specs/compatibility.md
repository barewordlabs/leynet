# Compatibility

LeyNet has not been released. The wire uses version 1. The CLI transfer list has a
second version. Formats can still change until 0.1.0 is published. After that the rules below apply.
The byte layouts are in the [protocol specification](leynet-v1.md).

Programs and saved networks from commits before this contract used other
formats. They cannot connect to this version, and it refuses to open their
files without changing them. Pair those devices again.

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
| CLI | `settings.json` v1 (with an optional backup relay), `transfers.json` v2 (reads v1 and upgrades atomically on the next successful mutation; adds incoming digests, discarded offers and optional relative `folder` paths; old clients refuse v2), and optional passphrase-encrypted `identity.enc` (`LNK2`, big-endian u32 PBKDF2-HMAC-SHA256 iterations in `100_000..=5_000_000`, 16-byte salt, 24-byte nonce and 48-byte XChaCha20-Poly1305 ciphertext with the 48-byte header as AAD) |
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
