# Compatibility and upgrades

Wire revisions, the Rust crate version, the C ABI, and storage versions evolve
independently. A crate update alone never authorizes sending a different
packet format. The normative byte layouts are in [LeyNet v1](leynet-v1.md).

## Peer agreement

Mesh sends a separate encrypted OFFER record alongside the first heartbeat
on each established sending session and retries periodically. Each Noise
receive session remembers one authenticated offer. An identical retry is
harmless. Invalid or changed offers block application traffic on that
session until rekey. The mesh requires a common Mesh revision (v1 through v4) and offers Channel v1 through v4 when
compiled. An agreed peer without Channel support cannot use LNC1.

Mesh v4 adds authenticated carrier probes and raises the paged roster
limit to 65,022 visible records plus the owner. A sender requires v4 before
exceeding 1,023 visible records. Older receivers get no truncated refresh.
Shrink the roster and check the saved profile size before rollback.
The standalone host and owner migration input allow 24 MiB for the
full profile file. The selected profile must still fit the sealed
daemon store's separate 256 KiB bound.

Mesh v3 adds incremental updates and acknowledgments to Mesh v2. A mixed
group uses the highest common revision per link. A v3 owner falls back to
complete snapshots on v2 links. A downgraded or restarted sender needs no
saved incremental state. Channel v4 continues to work at all Mesh revisions.

Mesh v2 adds paged owner publications to the existing LNM1 envelope.
Upgrade members and the owner before admitting a 33rd mutually visible
member. A v1 member cannot renew an oversized directory. The owner
keeps its admission record, so reduce visibility or upgrade that member
to restore service. Roll back only after checking each saved profile
against the old reader's 32-contact bound.

By default a silent peer can still use legacy v1. For networks that require
agreement, call `Host::require_negotiation(true)` while stopped, set
`require_negotiation` to true in C or Swift host configuration JSON, or call
`Mesh::require_negotiation(true)` before the first tick. Apply the policy at
both ends. Strict peers wait for the remote offer before exchanging data.
Each direction and each managed direct path negotiates independently.
Check peer status `negotiated` for the selection on the current path.
Missing offers in compatibility mode cannot establish peer capability.

Keep every v1 length, byte order, meaning, permission and reserved value
stable. Receivers reject unsupported versions, unknown frame kinds and
unassigned flag bits. Only DATA may set the two LNC1 message flags.
Do not reuse a retired discriminator. Incompatible wire layouts require
a new revision and a separately tested decoder. Do not append data to a
fixed-size v1 frame. Keep both rendezvous implementations in agreement.

Applications with an authenticated control channel can exchange a fixed
17-byte descriptor before opening application traffic. Bind the exact
offers to the intended peers and session using that channel. Do not
send descriptors on the v1 meeting socket. The descriptor has no identity
or authentication of its own. Never retry an invalid or missing required
offer by silently dropping requirements.

| Offset | Encoding |
|---|---|
| 0..4 | ASCII `LNV1` |
| 4 | Required family bit mask. Bits 6 and 7 must be zero. |
| 5..17 | Six big-endian u16 masks in order Mesh, Channel, Join, Rendezvous, Carrier, RPC. Bit 0 means v1. |

Each family occupies the same zero-based slot in the required mask and
revision array. Zero revisions omits the family. Select the highest common
revision independently for each family. Reject a missing intersection if
either party requires that family. Ignore unsupported optional revisions.
An application must require all the families its operation needs. A family
selection never grants access to a channel, interface or peer.

```rust
use leynet_host::compat::{Offer, Protocol};

fn agree(authenticated_remote: &[u8]) -> leynet_host::Result<bool> {
    let local = Offer::default()
        .with(Protocol::Mesh, true)?
        .with(Protocol::Channel, false)?;
    // Send local.encode() on the same authenticated channel.
    let agreed = local.negotiate(authenticated_remote)?;
    Ok(agreed.version(Protocol::Channel) == Some(1))
}
```

The built-in peer offer uses Mesh mask 0x000f and, when compiled,
Channel mask 0x000f. Both peers
select the highest shared revision. An explicit application
`Offer::with` still opts into v1.

| Selected revision | Named applications | Reliable credit |
|---|---|---|
| 1 | Bare LNC1, message and service bindings only | 8 frames |
| 2 | LNC2 routes, passive opens, independent streams and files | 8 frames |
| 3 | LNC2 plus datagrams, multiplexed RPC and pipelining | 64 frames |
| 4 | Revision 3 plus mandatory per-call streaming credit | 64 frames |

Raw LNC1 remains available under all four. The [routed codec](leynet-v1.md#lnc2-envelope)
rejects new forms before agreement. An unsupported named mode fails with
`Denied`. Peers never substitute a different delivery mode. Other protocol
families retain their v1 layouts. Cargo features control whether the
channel and RPC codecs are compiled. A future revision must add its own
encoder, decoder, tests for cross-version failure and a documented rollout
before advertising support. Introduce readers before writers. Keep the
previous released reader through at least the next release line. Announce
retirement, migration steps and the last supporting version in the
changelog. Security emergencies can require an earlier explicit refusal.

## Persistent data

| Data | Legacy reader input | Current writer and upgrade |
|---|---|---|
| Managed application | network.json v1 | While enrollment confirmation is outstanding, v2 adds a nonempty list of pending roster IDs. For software keys with no revocations, reconciling or removing the last one returns the writer to v1. Older readers reject unresolved v2 records. |
| External key store | Separate from software v1/v2 | Managed application v3 pins one public card per profile in profile order, including the root, with optional pending IDs. Missing, duplicate or changed identities fail closed. Keep the same device slots and namespace. |
| Application operations | No earlier format | Dedicated v1 job.json and operations.json per job or command stream. Unknown versions fail closed. Keep the same scope, paths and keys on restart. |
| Device profiles | Contact array or object without a version | JSON object with `format_version: 1`, selected index and networks. Decode in memory and persist with the next successful save. |
| Revoked identities | Managed application v4 | A nonempty list of blocked IDs accompanies owner profiles, optional pending IDs and hardware cards when applicable. Old readers reject v4. The encoding continues to reflect any retained writer or membership state. |
| Device bindings | Managed application v5 | Device ID, logical account and delegation bit per binding. Only pinned owner contacts may be bound. |
| Recovery book | Managed application v6 | Up to 128 named jobs, each with an operation type and hex record. Writers bind scope, service, sequence, digest and pending bit. |
| Directory interests | Managed application v7 | Canonical ascending pairs of IDs. An empty array isolates members. Absence selects the ordinary directory. |
| Lifecycle | Managed application v8 | A nonempty lifecycle holds scoped writer checkpoints, retired public cards, blocked job keys and an optional pair of old and successor public cards. Earlier confirmed jobs compact in memory on restore and persist on the next save. Pending reservations retain their digests. Upgrade readers before writing. |
| Publication objects | Managed application v9 | A publication entry can contain `@` and a 64-character lowercase SHA-256 digest instead of inline hex. Deploy updated readers before writing v9. |
| Recovery inventory | Managed application v10 | Extended lifecycle with an archive, a non-default archive limit or writer routes. Can also reference publication objects. |
| Ordered broadcast | LNB1 through LNB4 | FileStorage wraps the checkpoint in LNW1. With withdrawn readers LNB2 inserts a big-endian u16 count and sorted 8-byte reader IDs after the high-water position. Original pins and ACKs remain. Earlier readers reject LNB2. LNB3 retains the immediately preceding receipts. LNB4 carries multiple epochs. Without receipts or withdrawals a new epoch writes LNB1. |
| Software root recovery | LNK1 | 4-byte magic, 24-byte random nonce and 48 bytes of XChaCha20-Poly1305 ciphertext and tag. The namespace is associated data. Store the separate 32-byte recovery key outside the envelope. |
| Group publication | publication.json v1 | One journal per directory, up to 256 KiB. Stores namespace, sender card, topic, recipient cards, delivery states and hex-encoded message. Unknown versions fail closed. Keep uncertain entries for explicit reconciliation. |
| Resident owner | Sealed v1 owner payload | Normal owners retain legacy profile bytes. Optional topic mode adds LNO2 inside the envelope and requires upgraded voters. |
| SAC | Original `leynet-v1` record | Record and optional journal have independent `format_version: 1` markers. Upgrade on the next publication or use offline `migrate`. |
| PostgreSQL | Original instances table | Apply `migrate-001.sql` as table owner before upgrading. New deployments use `schema.sql`. |
| Raft | Bootstrap peers, packed voter IDs and original application snapshots | Preserve the bootstrap snapshot format until all voters support and commit activation. Later snapshots carry format 1, membership and the state at one committed index. |
| Backup | No unversioned imports | The encrypted export contains format 1, cluster, role, committed state and a journal without pending entries. |

Reject unsupported versions. Apply migrations once, in order, and preserve
the original data until a new durable publication succeeds. Check identity,
contacts and permissions after restoration. Never overwrite a running voter
with a saved image. See the [operator procedures](../infra/README.md).

`Profiles::decode` verifies structural bounds and the selected index before
exposing accessors. `Profiles::validate` and `Host::restore` check the
identity and application-specific mesh configuration. Keep a stopped,
protected copy of the store and its separate key before upgrading. C and Swift
callers must treat profile JSON as an opaque persistence value. Older strict
readers cannot consume a newly written versioned file. For rollback, use a
compatible reader or reconcile the backup with all intervening revocations.

### Rolling Raft upgrade

Keep the complete original voter set available during activation. Upgrade
one follower at a time, verify catch-up and then upgrade the original
leader. A mixed cluster still serves traffic. Its leader refuses every
membership edit before proposing a change. Wait for `membership_enabled`
on every voter and compare applied indices before replacing voters. A new
seed starts enabled. A committed activation survives restart and snapshot
installation. Downgrading one voter after migrating its store is unsupported.
If a legacy voter is lost before activation, restore quorum and the missing
voter using the original deployment's recovery procedures.

## Conformance

Keep the frozen v1 bytes in `crates/leynet-core/tests/wire_v1.rs`.
Linux CI builds the last pre-migration commit and the current tree and
tests a rolling three-node upgrade, both control clients, both WebSocket
probes, SAC migration and a live election. It verifies that
an old voter survives a refused add and that an upgraded cluster accepts
changes. The historical C header drives encrypted packets between old and
current libraries in both directions. macOS also restores historical
profiles through the current Swift wrapper. Retain that baseline until the
first supported release is available. Extend the test matrix when adding
a supported wire revision. A passing same-version round trip alone cannot
establish backwards compatibility.


## Application service formats

The Rust application layer uses two reserved service names over existing
authenticated RPC. Both retain normal service grants, route version checks
and request limits. All new integer fields are unsigned and big-endian.

- `leynet.trust.v1` takes `LNT1`, a one-byte access code (0 full, 1 services,
  2 packets), the 32-byte candidate card key, 32 fresh random bytes and
  optionally the 8-byte identity being replaced. The response consists of
  one decision byte (1 approves) and the SHA-256 digest of the exact
  challenge. Count distinct authenticated reviewers only for that challenge.
- `leynet.broadcast.v1.<topic>` takes a one-byte operation and a u64.
  Operation 1 appends the remaining bytes with a positive author sequence.
  Operation 2 reads with argument zero. Operation 3 acknowledges a positive
  global position. Read and acknowledge take no trailing bytes. A reply
  starts with status 0 for success, 1 for refusal, 2 for capacity or 3 for
  uncertain commit. Success carries the assigned u64 position for append,
  zero or one publication for read, and no additional bytes for acknowledge.
  A publication contains u64 position, 8-byte author ID, u64 author sequence,
  u32 length and the exact payload. Its maximum body is 60 KiB.

The epoch service `leynet.broadcast.v2.<epoch>.<topic>` also accepts
operation 4 with argument zero and no body. Operation 5 uses a positive
u64 argument equal to current epoch minus requested epoch minus one,
with no body. Its response is identical to operation 4. Only an authenticated current
reader can request its own predecessor receipt. Success contains status
zero, u64 sequence, u64 position and 32 bytes of payload digest. Missing
evidence returns status 3. A zero sequence requires zero position and
digest. Only the exact, complete status-2 append reply authorizes clearing
a refused reservation. Failure after mutation fences the store and cannot
produce that reply.

An LNB1 store holds the four magic bytes, a 32-byte scope digest, the
highest assigned position, one 64-byte cursor per pinned ID in sorted
order, the retained publications, and SHA-256 over all preceding bytes.
Each cursor contains the 8-byte ID, u64 acknowledgement, u64 latest
author sequence, u64 corresponding position and the latest payload
digest. The scope digest covers the u16 service-name length and name
followed by each sorted ID and its compact JSON array of namespace,
sequencer card and participant card. Readers obtain membership from
the caller and require an exact match. LNB2 adds the withdrawn ID list
after the high-water position and before the original cursors. These IDs
must be unique and belong to the pinned roster. Only the remaining
readers determine retention. With no readers, all rows can be compacted.
Withdrawal does not modify an acknowledgement or an author's receipt. Restore checks bounds,
sequence consistency and contiguity. This local checksum assumes trusted
storage and cannot detect replay of an older valid store.

LNB3 uses the same layout as LNB2 but allows zero withdrawals. Immediately
after the withdrawn IDs it inserts a nonzero big-endian u16 count and
sorted records of 8-byte ID, u64 sequence, u64 position and 32-byte digest.
Only non-withdrawn writers continuing with identical pins at advance get a
record. Withdrawal in the new epoch denies access immediately. LNB4 inserts a
one-byte table count (2–32) after withdrawn IDs followed by that many
LNB3 tables in newest-first order. Each older table must be a nonempty
subset of the previous table by ID. The table count cannot exceed the
epoch. Advance filters every retained generation against continuing pins
and trims to the selected depth. Earlier readers reject newer checkpoints.

The network writer selects the highest version needed by its nonempty
fields. Interests require at least v7 even when empty. The v8 lifecycle
uses a stream index keyed by lowercase SHA-256 of the compact JSON array
of operation name, three-element scope and logical stream name. The scope
contains namespace and both public cards. Topic names omit the epoch prefix.
Each checkpoint stores the highest epoch, last confirmed sequence and
optional active key. A blocked writer retired without confirmation uses
the maximum u64 sequence to fence the generation. A nonempty successor
pair makes the profile terminal. Earlier fields retain their validation
rules, including hardware pins and revocation checks.

Managed v9 keeps the v8 fields and requires at least one referenced
publication. FileStorage resolves each digest within the locked directory
as `network.payload.<hex>`. The file starts with `LNP1` followed by
the exact job bytes. SHA-256 covers the bytes after the four-byte header.
Reject unavailable, oversized, truncated or mismatched records on restore.
A legacy inline record migrates on the next successful save to a capable
store. Logical limits count the expanded jobs even when deduplicated.

Managed v10 extends lifecycle with a FIFO of compact terminal publication
and transfer receipts, a receipt limit (default 128) and optional writer
routes containing operation, logical name and peer. Archived keys are
unique and cannot overlap live job or writer keys. A zero limit disables
automatic archival. Old checkpoints with only a stream hash retain their
counter. An updated checkpoint can add the route on a subsequent write.
Upgrade all readers before enabling v10 or LNB4 writes.

File journals use `LNW1 || u32 checkpoint_len || (LNB1 through LNB4 checkpoint)` followed
by zero or more records. Each contains the big-endian u32 request length,
8-byte caller ID, raw append or acknowledge command and a 32-byte SHA-256
digest over the previous digest and the current length, ID and command.
The initial digest is the checkpoint checksum. Replay runs the same
authorization, sequence and capacity checks as live mutations. An invalid
or incomplete record stops restore. Before an append would exceed 8 MiB
the writer replaces the whole file with a fresh checkpoint. Acknowledging
a row releases logical capacity immediately. Physical payload bytes may
remain until compaction. Epoch zero retains the original service name.
Further epochs use `leynet.broadcast.v2.<decimal_epoch>.<topic>` and the
same message encoding, with new scope, positions and sequences.

In a sealed resident with a topic, the 64-byte identity and move header
is followed by `LNO2 || u32 log_len || LNB1 log || legacy profile`. The
entire image is covered by the existing cluster and revision binding.
Cluster replicas never receive the application writer's local recovery book.
