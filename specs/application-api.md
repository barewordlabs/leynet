# Building a LeyNet application

Use `leynet_host::LeyNet` for applications that want a managed network and
named channels, services and transfers. The lower-level `Host` and `ChannelSession` APIs remain
available when the application owns its packet transport or frame scheduler.
The [documents example](../crates/leynet-host/examples/documents.rs) runs
both parties on a Tokio current-thread runtime.

## Pair once

Start the owner with its own identity and storage. Choose a meeting point
you operate with `.meeting("meet.example.org")` on both builders for remote
use. Omitting it on the owner starts an ephemeral **loopback-only** switch.
Keep the owner running for managed membership and directory leases.

```rust
let code = owner.invite().await?;
// Transfer code.expose() to the intended recipient over a private channel.
let peer = owner.accept().await?;
let channel = owner.listen("documents").allow([peer.id()]).accept().await?;
let document = channel.receive().await?;
```

Run the recipient concurrently. A received string becomes a `PairCode`
through `PairCode::parse(text)?`. Never log the invitation. It contains the
meeting endpoint and the one-use eight-digit secret. Pin a known endpoint
when accepting invitations from outside your deployment.

```rust
let network = LeyNet::builder()
    .identity(identity)
    .namespace("com.example.workspace")
    .storage(storage)
    .build()
    .await?;

let peer = network.pair(code).await?;
let channel = peer
    .channel("documents")
    .reliable()
    .ordered()
    .open()
    .await?;

channel.send(document).await?;
```

The owner saves the contact before sending the final SPAKE2 proof. The
recipient saves its managed profile before starting the worker. Each side
reports success only after observing the authenticated
connection and saving confirmation. These commits are independent. A
lost connection or rejected card can leave one side pending. A pending
entry is an approved roster member and can have its granted access.

On `DeliveryUncertain`, or after a restart, inspect
`network.pending_enrollments()?`. Retry confirmation with
`network.reconcile(id, Duration::from_secs(15)).await?` when the peer is
reachable. This never reuses the invitation. On the owner, use
`forget(id)` to revoke an unwanted entry. A failed local write can also
leave a pending entry. Inspect it before requesting a new code.

Use `cancel_invite()` to withdraw an unused code. Additional owner invites
add members to the same network. A member delegates the current roster and
access policy to the owner. Use `set_member(id, name, access)` on the owner
to persist a name or permission change and `forget(id)` to remove a member.
A learned peer loses its application grants when removed from the roster,
including on directory expiry. A fresh enrollment needs a new channel open.

### Discovery and approval

Pairing remains explicit. The owner can hand off a secret using
`code.deep_link()` or render `code.qr_svg()?` in a trusted view. The
recipient can parse the link with `PairCode::from_link(&link)?`. Register
the `leynet://pair/` scheme in the embedding app if needed. Links contain
the entire invitation in hex. Keep them out of logs, analytics and URL
history. Limit the lifetime of displayed codes and SVGs.

With a shared reachable meeting point, an owner may explicitly call
`owner.announce("Desktop", destination).await?` for one IPv4 LAN beacon.
The receiver first binds `let scan = network.nearby(bind)?;` and then calls
`network.discover(scan, Duration::from_secs(2)).await?`. Choose a private
address and port for your deployment. A beacon makes the name, domain
selector, full public card and meeting endpoint visible to nearby hosts.
No invitation or roster entry travels in a beacon. Anyone can forge a hint.
Compare the full card with the owner's `owner.device("Desktop")?.card` over
a trusted channel before calling `network.pair_verified(code, &device).await?`.
The recipient checks the endpoint and authenticated owner card before
persisting. A mismatch can leave a unilateral enrollment on the owner.

Use `Builder::policy` to inspect the candidate public key and access in
`Policy::approve`. The owner checks this before saving or confirming.
The joiner also checks its policy before saving. Return false to deny.
Keep that synchronous policy check short. The joiner runs it under its
host lock. For a user prompt, use the owner's async decision outside the
lock. Display the authenticated public identity and requested access.

```rust
let peer = owner.accept_with(|candidate| async move {
    ui.confirm(candidate.public_key, candidate.access).await
}).await?;
```

Alternatively, await `owner.review()`, read `pending.enrollment()`, and
call `pending.approve().await?` or drop the handle to decline. Decide
within 20 seconds, of which `pending.remaining()` tells the rest. A joiner that is
declined or gets no answer fails with `Error::Declined`, and one with a wrong code
with `Error::WrongCode`. Cancelling, replacing an invitation, or changing
the network generation invalidates its pending approval. For a timeout,
withdraw the invitation and issue a fresh code after checking the roster.
`review()` and `accept()` belong to the invitation that is active when they
start. They fail with `Cancelled` once it is withdrawn, also if another one
follows. While `invite()` waits for the meeting point, or `pair()` for the
owner's decision, everything else on the network goes on. Only one of them can
run at a time. A network that was suspended meanwhile still becomes a member and
starts with `resume()`.

## Resume and observe

Choose `MemoryStorage::default()` for disposable sessions or
`FileStorage::open(directory)?` for durable profiles. The application supplies
the same software identity or external key store each time. The directory
must be private and is exclusively locked. Never share a profile directory
between running instances. File storage publishes a versioned `network.json`
by syncing a temporary file, replacing the record, and syncing the directory
on Unix. The file contains contact and group metadata, the public root card,
namespace, local switch ownership and the versioned profile. Protect it
against disclosure and modification. The private root key stays outside
this file. A custom `Storage` must provide the same single-writer and atomic
commit semantics.

Back up and restore the **whole directory** with the writer stopped.
Version 1 profiles can reference immutable publication records of at least 4 KiB
in private files named `network.payload.<digest>`. Copying only
`network.json` can lose queued work. Restore verifies all references before
starting the network. Arbitrary custom stores keep inline records unless
they implement [PayloadStore](architecture-and-boundaries.md#profile-storage-extensions).

Build with the same root, namespace and storage to resume. A restored local
owner rebinds its recorded loopback port. Managed shutdown waits for
the embedded meeting listener to close before releasing the profile.
A standalone `meeting::Server` also offers `shutdown().await` for
immediate rebinding. Use `network.snapshot()?.peers`
and `network.peer(id)?` to get existing members. Do not reuse the invitation.
`Peer::status()` reports the selected path, its revision, the agreed
protocol versions and readiness. A mesh path can be connecting, negotiating,
incompatible, awaiting a directory lease or online. Scope authorization and
base packet permissions are checked separately.

Subscribe with `network.subscribe()` before starting work. Each subscriber
receives typed pairing, member, lifecycle and channel state events. A
channel event includes a route hash and peer ID. Treat these as identifying
metadata. If a reader lags the 256-event ring, refresh the snapshot and
channel statistics. Events are transient and carry no message bodies.

Call `network.suspend().await?` before sleep, then `network.resume().await?`.
Use `network.rebind().await?` after an interface change or
`network.migrate(io).await?` (`leynet_network_migrate` in C,
`migrate(networkIo:)` in Swift, `migrate(network_io)` in Python and
`migrate(networkIo)` in Kotlin and Node.js) for a new platform network
generation. LeyNet asks an app's `valid` at most every 50 ms from C, Swift,
Kotlin, Python and Node.js, and never again after it said no. A
restart cancels outstanding invitations, retains the application store and
reopens managed sockets. Failed migration leaves the network suspended.
A local loopback station cannot migrate to an external adapter. Message channels
reacquire their route and send what has not left the device yet. A channel ends if
a message may have arrived without an acknowledgement. Service listeners reopen
their routes. A call that has not left is sent once more on a new channel. One that
has can fail with `DeliveryUncertain`, and the client never replays it.
A suspended peer may miss a lease renewal, so handle roster expiry and
denial. A pending write may already have reached the peer.

### Diagnose a connection

Pipe one serialized `network.snapshot()?` or `channel.stats()?` into
`python3 infra/scripts/leynet-doctor.py`. The same command accepts C
snapshot or statistics JSON. Use `--json` to return counters and suggested
actions to a support UI. The tool reads up to 1 MiB from standard input
and emits only known states, counters, booleans and fixed guidance.
Treat the original snapshot as private. It contains device and network
metadata. A snapshot describes a single moment. Compare successive
reports to distinguish cumulative retry counts from ongoing loss.

Use `--watch --json` for live newline-delimited snapshots or channel
counters. `--peer 1` explains the first peer by position, including relay
selection and observed latency. `--capture report.jsonl` creates a new
file with redacted reports and counter changes. Feed one source per
stream. Positions can change after membership updates. Simulation
[trace replay](qualification.md) is a separate format.

### Explain a paused connection

Use `peer.connectivity()?` for messages or `peer.connectivity_for(ChannelKind::Rpc)?`
for a service request. Rendering status sends no traffic. The result
includes a stable state and reason, a suggested action, current path
revision, relay use, latency when known and the number of available channel
slots. Use state and reason for localization. Avoid parsing the action text.

| State | Suggested behavior |
|---|---|
| Connected | Let the user send. A relay is a working path. |
| Recovering | Show progress. Opening a channel can activate an on-demand peer. |
| Paused | Wait for resume or a change to the applicable channel masks. |
| Busy | Reuse or close a channel. |
| ActionRequired | Inspect enrollment, service access or protocol compatibility. |

The report reserves no slots and cannot predict a name-specific policy
decision. The open still validates the grant, name, policy and capacity.
Keep a listener across calls. Use `listener.validate()?` to check the name
and roster before starting a service. `accept()` reports an admission error promptly.
`accept_when_ready()` waits through transient capacity and lifecycle changes.
Both keep the list of allowed devices after a refusal.
`Broadcast::run` waits for a temporary RPC pause to clear and reports a
permanent builder policy denial. Eviction ends that member's supervision. An
error of one member's device only pauses that member for 250 ms.

## Deployment profiles

Choose `Builder::profile(DeploymentProfile::Mobile)` before building. The
default is Desktop. Read back `network.resource_budget()`.

| Profile | Pumps per host / peer | Messages per queue | Calls per service | Outstanding per peer | Pacing cap | Sustained rate |
|---|---|---|---|---|---|---|
| Constrained | 8 / 4 | 2 | 2 | 64 KiB | 1 MiB/s | 1 MiB/s |
| Mobile | 32 / 8 | 8 | 8 | 512 KiB | 128 MiB/s | 8 MiB/s |
| Desktop | 128 / 32 | 16 | 32 | 2 MiB | 1 GiB/s | 64 MiB/s |
| Server | 256 / 96 | 16 | 32 | 4 MiB | 1 GiB/s | 128 MiB/s |

Each channel measures its path and follows it. The pacing cap only bounds a
wrong estimate. In the background, on a low battery or under heat, a device
sends at [a part of the sustained rate](#platform-signals) instead.

Counts include pending opens. Outstanding bytes are an admission budget
with a 4,800-byte short-message reserve. Pacing bounds scheduled writes,
with a short burst allowance. ACKs and control records have separate
costs. Each call can buffer up to 16 response chunks and a terminal
record. Budget separately for file buffers, reassembly, native handles
and the runtime. These limits do not bound total process memory.
Devices with different profiles work together. A network holds up to 65,023
devices in its /16 address plan. The owner publishes the list
[in pages](leynet-v1.md#directory), and profiles must fit in 24 MiB.

For applications that contact a subset of a large roster, add
`.on_demand()` to the builder or call `network.set_on_demand(true)?`
before joining. The owner link stays active. A new member-to-member
session waits for an explicit `network.peer(id)?` lookup, a connection hint from the authenticated
owner or an authenticated incoming handshake. A snapshot lists the roster without triggering
connections. Disabling the option wakes dormant entries. Existing
sessions continue until normal teardown. Configure the option again
when rebuilding the network. Use eager mode for applications that need
every peer's online status before selecting a destination.

Size the deployment separately. A member keeps a coordination leg to
the owner. A local owner in the same switch uses two connections per
member from one source. The default switch permits 128 per source and
1,024 total. Reserve headroom for invitations, reconnects and the rooms that
members open for each other while the owner is away. These give way to an owner
that returns, so a crowded meeting point connects fewer of them. For larger
deployments configure a dedicated meeting point with appropriate
`Limits`. Outbound meeting legs share a bounded Tokio runtime.
An unchanged large roster needs one renewal and one ACK
per connected member every four seconds. For lost updates or ACKs, the
owner keeps up to ten possible delta bases for 24 seconds. If there are
more than 24,576 potential frames, a publication with no retained
revocation sends the newest candidate and one rotating alternative per
recipient. Revocations try every retained candidate. The owner attempts at
most 2,048 directory frames per tick. Full snapshots cover first delivery,
a changed recipient grant or interest graph, and bases that require more
than 31 changes. If an unconfirmed base ages out, the owner keeps sending
deltas from remaining bases and rotates full recovery through a limited
cohort. Each publication reserves up to 256 pages and one eighth of
connected recipients rounded up, with room for one larger directory to make
progress. A member with no remaining base needs a full snapshot. A dense
roster can still need quadratic total records when many members need
snapshots at once.
An alternative delta for a base the recipient no longer holds may count as
a receive error. Only the delta that matches can renew or change its directory.
The recipient checks and applies changes against its existing contact and
address indexes. Other peers keep their connections.
File size, descriptor budgets, the number of open channels and virtual
address collisions can bind before the mesh limit. The address plan rejects
IPv4 and MAC collisions. Use a different key for a conflicting contact.

## When the owner is away

Only the owner approves and removes devices. Members keep the last list it
published for an offline window that the owner sets, one day by default and at
most 30 days.

```rust
let network = LeyNet::builder()
    .identity(identity)
    .namespace("com.example.workspace")
    .storage(storage)
    .meeting("meet.example.com")
    .offline_window(Duration::from_secs(8 * 3600))
    .build()
    .await?;
```

During the window members keep their direct paths and meet each other through
the meeting point, also after a restart if the store implements
`save_directory`, as `FileStorage` does. Up to 64 members get such a room at
once. `network.snapshot()?.directory` says whether the list is `Current`,
`Offline` with the seconds left, or `Missing`. `network.owner()?` returns the
owner of a network that this device joined.

Choose the window by what you can accept after removing a device. Members that
can reach the owner refuse the removed device immediately. Members that cannot
may accept it until the window ends. With a window of zero, members only work
while the owner does.

Work that is stored for another device belongs to both identities. It works
between any two members, not only between devices that paired with each other,
as long as the owner's list contains both.

If you set no `.meeting(...)`, the owner hosts the meeting point on its own
loopback address, which only suits tests and one computer. When the owner
hosts it on a local network, members can keep established direct paths or
connect through a configured backup during the offline window.

## Use a backup relay

For two independent meeting points, configure every device on each open.

```rust
let network = LeyNet::builder()
    .identity(identity)
    .namespace("com.example.workspace")
    .storage(storage)
    .meeting("meet.example.com")
    .relay_fallback("backup.example.com")
    .build()
    .await?;
```

`relay_fallback` and `network_io` apply regardless of whether `config` is
called before or after them.
The primary handles invitations and every connection for which both devices can
reach it. A device adds the backup only when the primary fails or nobody has
come for six seconds, and it keeps waiting on both. Two devices therefore meet
on the backup only if at least one of them cannot use the primary. They stay on
it until that connection ends. While a device waits for one that is away it
holds a connection to each service, and both can observe connection metadata.
A host name requires TLS and cannot fall
back to a plaintext socket address. Both paths use the same network provider.
A switch change follows ordinary session reset and uncertain delivery rules.
Reopening uses the saved membership and the current offline window. The
backup cannot approve devices or extend that window.

## Show a pass to the meeting point

A meeting point can ask for a [pass](../infra/README.md#only-serve-your-own-customers) from
its operator. The app that owns the network shows it on each open:

```rust
let network = LeyNet::builder()
    .identity(identity)
    .namespace("com.example.workspace")
    .storage(storage)
    .meeting("meet.example.com")
    .meeting_pass(license.meeting_pass.parse()?)
    .build()
    .await?;
```

`HostConfig::meeting_pass` does the same. One of two devices needs a pass, and whoever
invites others. So the devices that join need none as long as they talk to the owner. If two
members should reach each other while it is away, give one of them a pass, too. A pass goes
to the meeting point and to the backup relay, and never to another device. It is only sent
over TLS, or inside the same computer. Keep it out of logs, as whoever has it can use it.

Without a valid pass, `invite` fails with `Error::PassMissing` or `Error::PassRefused`.
A running network reports the notice `MeetingRefused` in `health()` and the reason in
`snapshot()?.meeting_refusal`, and asks again about once a minute. Direct connections go on.
To use a new pass, open the network again with it.

A meeting point can also limit how much it forwards. Then relayed connections slow down.
Send backups and other bulk data over a direct connection.

## Explain a network to people

`network.health().await?` reports how the network is doing without contacting
anyone. Show its `summary` and `notices`, which have a title and what to do.
Decide by `state` and the notice codes, because the words can change.

`SyncedFolder` only comes from the `leynet` program.
`FileWaiting` means the app must supply an authorized path. Use
`recovery().reopen_transfer` and run the job. `WorkWaiting` describes saved
work that can resume. Call `resume_safe` or run `maintain` to drive eligible
publications. Neither reads files implicitly. `ConfirmDelivery` requires a
receipt or reconciliation before you repeat an uncertain effect.

| `state` | Meaning |
|---|---|
| `Ready` | This device can reach whoever is online |
| `WorkingOffline` | The owner is away. Members work until `offline.remaining_seconds` runs out |
| `WaitingForOwner` | A member that has to reach the owner once |
| `Paused` | The app suspended the network |
| `NotJoined` | No network yet |

An owner without other devices is `Ready` and gets the notice `NoDevices`.

`offline.restart` says whether a member could restart now without the owner.
`Saved` means the unexpired copy matches the current roster and grants.
`Pending` includes a membership change since the last save. `Failing` means
the last write failed and is being retried,
and `Unsupported` that the app's `Storage` does not implement `save_directory`
and `keeps_directory`. `key_protection` reports [who can get at the
key](#require-a-protected-key).

## Direct paths

Devices start on the relay and move to a direct path when one works. On one
local network they use local addresses. Elsewhere each device needs to know
its public address, and by default it asks the meeting point's host name on
UDP 3478. `leynet-meet --stun-listen` and the `stun_listen` setting of a
`leynetd` relay answer there. Set `HostConfig::stun` to `host:port` to use
another STUN server, or to an empty string to use local addresses only.

Two ordinary home routers allow a direct path. When a router picks a new port
for each destination, as some mobile and office networks do, the pair stays on
the relay unless both devices have IPv6. A device offers its global IPv6
address beside the IPv4 one, both are tried together and the first that
answers is used. An app with its own `LocalIpProvider` or `NetworkIo` has to
implement `local_ipv6` for this. `Peer::status()?.relayed` tells you which path is in use.

## Delivery contract

`peer.channel(name).open().await?` defaults to reliable ordered delivery.
Both endpoints can open concurrently. Alternatively, wait passively with
`network.listen(name).allow(trusted_ids).accept().await?`. Allow as many
devices as you like, or every present and future one with `allow_members()`.
Only a device that opens the name uses a channel, and each has at most one at
a time. `channel.peer()` says who it is. Call `accept` again for the next one.
`accept` fails at once if no allowed device could open a channel now, with
`Denied`, `Capacity` or `NoRoute`. `accept_when_ready` waits through full
budgets and pauses. Use one listener per name. A second one fails with
`State`. Dropping the listener stops accepting. The application policy checks
the name and channel kind for each device.

Use the same case-sensitive name on both sides, with 1 to 128
printable non-space ASCII bytes. The lower peer ID initiates LNC1. The host
retries OPEN, validates the name in both directions, reassembles messages,
processes selective acknowledgements, and retransmits missing frames. The
host uses the existing path selection, including managed relay and direct
UDP upgrades. Moving to a direct path does not reset an open channel.

The relay connection paces the combined encrypted traffic of all channels.
It charges the greater of 256 bytes and the wire length for each message,
limits accumulated burst credit to four milliseconds, and reserves one
eighth of the switch allowance for timing variation and control traffic.
After a moment in which the network stood still, the switch reads at once what
was sent meanwhile. The connection therefore pings the switch now and then, and
waits when the bytes without an answer and those of the last second would go
over the allowance together.
For a dedicated switch set `HostConfig::relay_bytes_per_second` to the
configured switch allowance. The default is 4 MiB/s. Direct UDP does
not use this relay allowance. On reliable delivery the pump reserves reader
capacity and queues the final ACK before exposing the message. Await sends
and application receipts before shutdown. `shutdown().await` gives connected
relay legs up to two seconds together to drain queued records to their
sockets. A disconnect or timeout still leaves remote delivery uncertain.
When shutdown returns, the profile writer lock is released even if stale
peer and channel handles still exist. Those handles cannot operate on
the reopened network. Suspending retains ownership of the store.

A host admits 256 channel inboxes total and 96 per peer, including raw
inboxes, services, file transfers and independent streams. Distinct names
never collide. Opening a name that is already open for the same peer and
purpose returns `Error::State`, after up to one second in which an earlier
channel can finish ending. A raw inbox owns its whole scope. See the [wire binding](leynet-v1.md#named-application-channels).

* `send` uses stream 1. `send_on` and `receive_message` preserve stream IDs
  1 through 16. All streams on a channel share one ordered sequence.
* Reliable success means the peer transport cumulatively acknowledged all
  fragments. Send a separate application receipt for durable effects.
  `send_with_deadline(data, tokio::time::Instant::now() + budget)` reports
  `Error::Expired` before admission. After submission a timeout or reset
  returns `Error::DeliveryUncertain`. Check the application receipt before
  retrying any mutation. Dropping the future cannot undo a submitted write.
  `Error::State` means that the channel ended before anything of the message left.
* Reliable messages hold 0 through 65,536 bytes. `send` waits for the peer,
  so a loop of sends moves one message per round trip. To move many, call
  `queue`, which returns when the channel has room, and await only the last
  receipt. Receipts complete in order.

  ```rust
  let mut last = None;
  for row in rows {
      last = Some(channel.queue(row).await?);
  }
  if let Some(receipt) = last {
      receipt.delivered().await?;
  }
  ```

* Each channel paces itself to its path with CUBIC and stays inside the
  receiver's window of 64, 256 or 1,024 frames, by deployment profile.
  Channels to the same peer also share a budget for outstanding bytes. Data
  waits its turn on one pacing clock, while control frames and
  acknowledgements continue. Waiting work gains one priority unit per 10 ms.
  The first message in line keeps its place until it has room. Only short
  interactive messages, 4,800 bytes together, go before it. Others go only before
  background work, up to an eighth of the window or 16 KiB. A channel whose other
  end is away takes nothing from the window.
  A full receiver still acknowledges what it holds, so drain both directions.
  Check `peer_window_bytes`, `delivered_bytes_per_second`, `queue_capacity`
  and `pacing_queue` in the statistics.

* The active open deadline is 30 seconds. A submitted write has its own
  30-second deadline. Data timers start at 250 ms. Newly acknowledged
  original transmissions update the smoothed round-trip estimate and
  variation. Timeouts double the interval up to three seconds. The
  minimum interval is 100 ms. Up to 40 retries are allowed per frame.
  A stalled receiver eventually causes the channel to fail. A path reset reopens
  the session unless a message may have arrived without an acknowledgement. Such a
  write fails without automatic replay.
* `stats()` exposes readiness, path revision, byte
  and message counts, retries and pressure counters.
  It also reports the congestion window, queued writes, unread messages,
  estimated round-trip time in microseconds and retry timeout in milliseconds.
  Check `ChannelState::DeliveryUncertain` if a pending send fails. Data
  from a previous path or a removed peer is rejected at receive time.
  `channel.close().await` returns once the name is free. Dropping a handle signals
  cancellation, and the next one with that name waits up to one second for its end. On normal close the channel
  task gives the peer's relay leg up to two seconds to flush the last
  acknowledgement and close frame. A task holding the
  last network handle can also wait up to two seconds for a matching
  close response before releasing its inbox. Drop does not wait for this work. A cancelled send that already entered the transport may
  still complete. Before leaving the runtime, await `network.shutdown()`
  to stop the shared host and release storage.
* `peer.request(name, data, timeout)` and `peer.serve_once(name, handler)`
  perform a single request and reply on a service-specific named channel.
  An open timeout before submission returns `Expired`. A lost reply after
  submission returns `DeliveryUncertain`.
  This API is separate from the optional LNS1 UDP gateway.
* `network.inject` and `network.read` use the same peer worker for packets.
  The default invite grants services. Use `invite_with_access(Access::Full)`
  or `Access::Packets` when virtual packet access is intended.

### Replaceable updates

Use the same delivery mode on both ends. For example, the receiving side
can replace `open()` with `accept()`.

```rust
let cursor = peer.channel("cursor")
    .unreliable().sequenced().latest_only()
    .priority(Priority::Interactive)
    .expires_after(Duration::from_millis(300))
    .open().await?;
cursor.send(position).await?;
```

Datagrams carry 0 through 1,200 bytes on stream 1. Success
means local transport submission. No retries or peer acknowledgements
follow. Plain datagrams may arrive out of order. Sequenced delivery
discards older sequence numbers. Latest-only also replaces unread updates
and returns `Error::Superseded` for obsolete queued sends. Receivers count
discarded updates in `stats()?.dropped`. Expiry is optional, from 1 ms
through one day. It needs reasonably synchronized UTC clocks. Both arrival
and dequeue check expiry. Use the reliable path for mutations.

### Stream service responses

Serve any number of devices with one loop. `request.peer()` says who asks.

```rust
let mut history = network.serve("history").allow_members();
loop {
    let request = history.accept().await?;
    let answer = lookup(request.peer().id(), &request.body);
    tokio::spawn(request.respond(answer));
}
```

To serve one device, use `peer.listen_service`. Start the
listener and client concurrently on opposite peers. A service name has one
serving side for each pair of devices. If both sides offer the same service,
include the server's ID in the name.

```rust
let mut server = peer.listen_service("history").await?;
let mut request = server.accept().await?;
request.chunk(b"page one").await?;
request.chunk(b"page two").await?;
request.finish().await?;
```

```rust
let client = peer.service_client("history").await?;
let mut pages = client.call(b"recent", Duration::from_secs(10)).await?;
while let Some(page) = pages.next().await? {
    display(page);
}
```

Clone the client for concurrent calls. Desktop admits up to 32 active
calls with 65,527 bytes per request or chunk. Each call has
16 initial response credits. Reading more replenishes eight at a time.
A stalled reader blocks only that handler when its credits run out, at most until
the time limit of the call.
Completion and failure have a reserved slot. Run producers and consumers
concurrently for longer streams.

Dropping a response stream requests cancellation. Handlers can await
`request.cancelled()`. Dropping an unfinished request reports failure.
Cancellation is best effort. A handler may already have applied an effect.

### Durable sequential commands

Dedicate one service per ordered command stream. Call
`client.commit(sequence, command, timeout).await?` with a nonzero u64
starting at one and up to 65,515 bytes. Keep a durable copy of the
pending sequence and bytes until the receipt arrives. Handle one
operation at a time on the server.

```rust
let request = server.accept().await?;
let receipt = request.apply(checkpoint_dir, |previous, command| {
    let mut state = previous.to_vec();
    state.extend_from_slice(command);
    Ok(state)
}).await?;
```

When the next state is computed elsewhere, split this into two steps.
`request.begin(dir)` returns the stored state and the new command, and
`commit(next_state)` stores the result and then replies. Dropping it in between
applies nothing. Swift, Kotlin and C have the same service, as `apply` or
`leynet_call_begin` and `leynet_call_commit`.

The reducer must be pure. A private single-writer directory holds
`operations.json` with the latest state (up to 64 KiB), command digest,
state digest, sequence, namespace, cards and service. Protect this file
as application data. A duplicate of the most recent command returns its
receipt without rerunning the reducer. Older, conflicting or skipped
sequences fail. An interrupted reply can follow a successful commit.
Retry the same bytes and sequence before advancing. External effects
such as payments or writes to another database need their own transaction
or idempotency mechanism.

## Keep interactive work responsive

Both endpoints can use the same name and nonzero 32-bit number to open
an independent stream. Each open gets its own ordering, congestion window,
receive queue and retry budget. There is no ordering across these streams.
The existing `send_on` labels continue to share their parent channel's
ordering and congestion state. Choose the independent API when a slow
reader on one stream must allow another to make progress.

```rust
let edits = peer.open_stream("documents", 1).await?;
let presence = peer.open_stream("documents", 2).await?;
presence.send(b"active").await?;
```

A peer can re-establish an idle stream after a one-sided reset.
Frames queued by the preceding open cannot be received as new messages.
An interrupted send can still have taken effect. Use application-level
receipts and idempotent operations when recovering from uncertainty.

## Transfer a file

For files larger than one message, run these operations concurrently at
opposite endpoints. Only local applications choose filesystem paths.

```rust
let sent = peer.send_file("archive", source).await?;
```

```rust
let received = peer.receive_file("archive", destination, 512 * 1024 * 1024).await?;
```

Use a regular source that stays unchanged. Choose a destination in a private
directory controlled exclusively by the application. The receiver checks the
byte limit before creating a file. It stages the content in a hidden
`.leynet-*.part` file and publishes by hard link after verifying the size
and SHA-256 digest and syncing the file. On a drive without hard links, such as
one with exFAT, it looks for the name and then renames the file. Directory sync is
performed on Unix. A conflicting destination is never replaced. The sender waits for a publication receipt. After
checking the digest it allows up to two seconds for the receiver to close
so an application that immediately shuts down can still acknowledge a
retransmitted receipt. This wait ends early on channel termination.

After interruption, retry both operations with the same peer, contents and
destination. The receiver verifies the existing prefix before appending.
A complete identical destination returns a receipt without retransmitting
the contents. Each receipt contains `bytes`, `resumed_from` and `sha256`.
If only the path changed, the receiver goes on when the sender offers the same
file again.
The transfer reads in 64 KiB chunks and uses bounded channel queues. It
reads the source once to compute the offer and again to verify and send.
The transfer stops after 120 seconds waiting for an incoming record, in
addition to the channel deadlines. It waits one second more for each 16 MiB
that the other device reads before it can answer. A missing receipt leaves publication
uncertain. Interrupted transfers retain their partial files. Account for
them in local disk quotas and remove abandoned partials only when idle.
An inconsistent prefix fails that attempt and empties the partial file, so
the next attempt starts over.

Use `TransferControl::default()` once per attempt. Pass a reference to
`send_file_with(name, source, &control)` or
`receive_file_with(name, destination, limit, &control)`. Subscribe with
`control.progress()` to track bytes, total, resumed offset and publication.
`pause()` and `resume()` act at chunk boundaries. Remote timeouts still
apply. `cancel()` stops the local operation and is terminal. If publication
has already started, verify the destination before retrying.

Both APIs are also available in C, Swift and Kotlin/JVM. Run the
[loopback file example](../crates/leynet-host/examples/file_transfer.rs)
with `cargo run --locked -p leynet-host --example file_transfer -- SOURCE DESTINATION`.
The example generates new peer identities each run. Use persistent
enrollment for resumption between processes.

### Durable background transfers

Use a separate private job directory on each end. Reopen it with the
same arguments after a process restart. Supply `None` for a sender,
or `Some(limit)` for a receiver.

```rust
let job = TransferJob::open(peer, "archive", source, None, job_dir).await?;
let control = TransferControl::default();
let task = job.spawn(control.clone(), 3);
let receipt = task.await??;
```

`job.json` binds the operation to the namespace, local and remote cards,
role, service, path hash, byte limit and first offered digest. The app
supplies the path each time. The trusted card must be in the stored roster.
`run` resumes outstanding work or returns a historical receipt.
`receipt()` reads the recorded result without contacting a peer. If just
one side saved its receipt, call `reconcile` on both sides to verify the
published file again. Use 1 through 10 total attempts. Unavailability, no route,
uncertain delivery, a changed path and a damaged partial file trigger bounded
backoff. A suspended network uses up no attempts. Cancellation
leaves the job resumable with a fresh control. The embedding app schedules
startup and decides when a device may run background work.

## Extend the host

| Need | Public interface |
|---|---|
| Delegate static agreement to a device | `Builder::key_store` with `KeyStore` and `identity::StaticKey` |
| Load a root using the validated namespace | `Builder::identity_provider` with `IdentityProvider`, in place of `identity` |
| Persist an enrollment | `Builder::storage` with `Storage` |
| Approve a device or named open | `Builder::policy` with `Policy` |
| Supply platform discovery | `DiscoveryProvider::scan` with the app domain and scan budget |
| Scope DNS, UDP, TCP and interface selection | `Builder::network_io` with `Arc<dyn NetworkIo>` (C and Swift `LeyNetNetworkIo`, Kotlin and Python `NetworkIo`, Node.js `networkIo`) |
| Classify protocol/runtime errors programmatically | `leynet_core::Error::{code, is_retryable, needs_reconciliation, hint}` |
| Tune write weights and pacing | `Builder::scheduler` with `Scheduler` |
| Drive a pre-authorized mesh without OS sockets | `Builder::carrier`, `DatagramCarrier::try_send` and `LeyNet::drive` |
| Frame an external ordered byte stream | `leynet_core::stream_carrier` with a caller-driven transport |

Custom scanners must bound their own work. The host validates up to 1,024
returned hints. The managed socket adapter expects system sockets.

### Require a protected key

How a key is supplied decides who can get at it. `health()` reports the level,
and `Builder::require_key_protection` refuses to start with less.

| Level | Meaning |
|---|---|
| `Software` | The app supplies the key with `identity` |
| `Wrapped` | The app supplies it with `wrapped_identity`. A platform key encrypts it at rest, and it is in memory while the network runs |
| `Delegated` | A `KeyStore` does every operation. LeyNet never holds the key |
| `Hardware` | As above, and the store's `protection` states that the key cannot leave the hardware |

LeyNet cannot verify the last level. Return `Hardware` only after checking the
key's attributes, as the PKCS #11 adapter does.

## Non-exportable identities

Choose exactly one identity source. `identity` and `identity_provider`
supply software keys. For a non-exportable device implement `KeyStore`
and return an `Arc<dyn identity::StaticKey>` from `slot`.

```rust
use leynet_host::{FileStorage, KeyStore, LeyNet, Result};

async fn open(device: impl KeyStore + 'static) -> Result<LeyNet> {
    LeyNet::builder()
        .namespace("com.example.workspace")
        .key_store(device)
        .storage(FileStorage::open("workspace")?)
        .build().await
}
```

Scope the store to this application. Resolve `None` to the device root,
and each distinct 16-byte salt to its own persistent X25519 slot. Never
reuse the root as a profile key. Persist newly provisioned slot mappings
before reporting success. A failed enrollment can leave a provisional
slot. Reconcile it with the durable store before retirement. Protect
the slot mapping and the profile directory against tampering.

Before starting the network, call `leynet_host::check_key_store(&device, &salts)?`
on a blocking worker. Supply up to seven distinct, already provisioned
profile salts or an empty slice for a root-only check. Two independent
resolution passes check the root and every selected slot for consistent
agreement, distinct identity and stable mapping. A provider may create a
slot when given an unknown salt. Use existing mappings only. Success does
not prove hardware provenance or persistence after a device restart.

A slot supplies its public key and performs raw X25519 agreement.
LeyNet checks a fresh challenge against that public key and pins all
profile cards in `network.json` (`format_version` 1). Reopening with a changed
card fails. Agreement is used for Noise KK static operations and bilateral
meeting rooms. Session keys, ephemeral keys and shared secrets still
exist in host memory. The private static key stays with the provider.
The provider controls device isolation and user authentication. Use
bounded, thread-safe operations without reentering LeyNet. Device loss
requires explicit recovery or re-enrollment. There is no software fallback.
See the [native adapter](../crates/leynet-ffi/README.md#hardware-identities)
for PKCS #11 requirements.

### Add a transport to a paired network

Keep the ordinary builder and pass an application-owned carrier before
building. No custom connection loop or second enrollment is needed.

```rust
let network = LeyNet::builder()
    .identity(identity)
    .namespace("com.example.workspace")
    .storage(storage)
    .transport(links)
    .build()
    .await?;
let peer = network.pair(code).await?;
peer.channel("documents").open().await?.send(document).await?;
```

Use an `Arc<dyn DatagramCarrier>` or an `Arc<Multipath>`. Each link enqueues
one complete ciphertext in `try_send` and pops a queued inbound ciphertext in
`try_receive`. Both callbacks must return immediately without re-entering the
network. Route by `mesh::packet_destination`. The synthetic IPv6 address from
`mesh::carrier_address` has port zero and must never go to an OS socket.
Treat the packet header as untrusted until the mesh authenticates it.
Use `network.set_transport(Some(links))?` to swap a carrier and
`network.set_transport(None)?` to detach it. Keep the managed meeting
connection available for enrollment, leases, session establishment and control.
Packet injection, discovery and gateway traffic continue to use managed routes.

For managed channel data, `Builder::path_policy` scores the primary route
(index 0), application carrier (1) and direct UDP path (2).
Lower costs win. Return `None` to exclude a route from data selection.
Control messages still use the managed network. Use `traffic_cost` for
priority-specific costs such as a radio wakeup for background sync.
The worker compares authenticated round trips, penalizes loss and adds
a switching margin of 1,000 score units for interactive work or 5,000
otherwise. It probes up to 16 destinations per tick. The default history
holds 256 destinations and expires after 60 idle seconds. Implement
`PathPolicy::history_capacity` to vary the limit with memory pressure
(16 to 4,096). Each send refreshes recency and applies the limit. New
destinations replace the least recently used measurements. Eviction leaves
trust, channels and application data intact. Probes cannot keep an idle
destination resident. A custom route must prove a packet of
sufficient size and stay below 250 per mille estimated loss. A refusal
before acceptance permits immediate fallback. An ambiguous result does
not. Each nested Multipath has its own link indices and policy.

### Use a caller-owned carrier

Choose a managed network for enrollment or supply a roster of verified
direct contacts and transport together. In the latter mode, the caller
owns trust storage. Call `network.replace_carrier(new_port).await?` to
swap links while retaining the same logical addresses, Noise sessions,
channels and flow state. While suspended, replacement takes effect on
resume. Use distinct logical socket addresses for the remote
endpoints. The worker uses these as routing labels and opens no sockets.

```rust
let network = LeyNet::builder()
    .identity(identity)
    .namespace("com.example.workspace")
    .carrier(verified_contacts, carrier)
    .build().await?;
let peer = network.peer(remote_id)?;
```

Implement `DatagramCarrier::try_send` by enqueuing each complete encrypted
packet and destination in a bounded queue. Return `Error::Capacity` on
overflow. Never block or re-enter the worker from this callback. In a
separate task, call `network.drive(Some((source, datagram)))?` once per
received packet, and `network.drive(None)?` every 200 ms even while idle.
Drive both endpoints while opening and using channels. For a byte stream,
frame each packet with `encode_stream_record` and decode it before calling
`drive`. See the external carrier [test](../crates/leynet-host/tests/application.rs).

External mode rejects managed storage, meeting configuration, pairing,
discovery, STUN, indirect contacts and socket adapters. To change the
pinned roster, update the caller's trust store and rebuild the network.
Rebinding keeps the carrier. Discard stale queued packets on link changes.

## Client file recovery

A file offer reserves its declared size against the pending budget until it
finishes or is cancelled. One device can reserve half of the budget at most,
apart from a single larger file, so that it leaves room for others. Lowering a
limit blocks new reservations. Existing offers in the same canonical inbox can
resume without reserving twice. Cancelling on the sender tells the receiver,
which removes the partial at once. If the receiver cannot be reached, the
sender records the withdrawal for `leynet up` to retry. An unreachable
receiver can also drop a stale partial 30 days after the last offer.

The sender records a large file offer before it goes on the wire. A later
`leynet resume` checks that the source still matches the queued digest, even
when its size and timestamp match. If the source changed after the offer,
LeyNet stops that send, releases its recovery job and withdraws the old
offer. Send the new contents as a new transfer. If the file changed before
any offer, use `leynet cancel ID` to discard the queued entry. If the file
cannot be read, for example because its volume is offline, the sender keeps
the job and the receiver keeps its partial file. Restore access and resume,
or cancel the transfer explicitly.

The original send hashes the file when it plans the transfer. Resuming
from the queue checks the digest once before retrying, even if the peer
is offline. Connection retries check the file type, length and modification
time. Before sending data, the host hashes the file it actually opened and
checks it against the recorded digest. A resumed transfer also checks the
digest of the prefix already held by the receiver.

The CLI dispatches sends to up to eight recipients at once, respecting the host
budget. A command and a running `leynet up` share the list, and only one of them
sends a file. Files of up to 32 KiB travel with their contents, several in one
message of up to 60 KiB. Files of up to 4 MiB are sent up to four at a time, larger
ones one after the other. Files can therefore arrive in another order than they were
named. Sending a folder walks regular files recursively (up to 32 folders inside each
other, paths of up to 800 bytes, and 50,000 files). It leaves out hidden files,
symlinks, names that do not work on every system and folders without files, and says
how many and why. Something that was named itself and cannot be sent is an error. Each
offer carries the time of the last change, whether the owner can run the file, and an
optional validated relative `folder`. The receiver creates that folder strictly inside
the canonical inbox, and only once the sender begins. Received files are readable only
by their owner.

A file is refused with the reason if the disk of the inbox has no room for it beside
what was promised to others. The sender tries again every minute. If the disk fills up
all the same, the partial is removed.

The receiver records the sender, offer, destination and digest before writing
the partial. Use `leynet transfers` to find its incoming ID. An idle
`leynet cancel in-…` removes only the identified partial and forgets the
reservation. A v1 offer without a recorded digest needs manual inspection
for old partials. The receiver remembers completed and discarded offers
for seven days, or until the bounded list needs space. Old offers cannot
redirect a transfer after you change inboxes. Discarding on the receiver does
not stop the sender, so cancel the sender's entry too if it is still retrying.

## Reproducible testing

Use `simulation::Scenario` to repeat application operations and compare
their outcomes. A trace holds workload steps, virtual time and results.
Each run uses fresh disposable identities and temporary publication stores.

```rust
use leynet_host::simulation::{Action::*, Scenario};

let scenario = Scenario {
    nodes: 2,
    seed: 71,
    actions: vec![
        Interrupt { after_commit: true },
        Stage { job: 1, from: 0, to: 1, bytes: 4097 },
        Restart,
        Inspect(1),
        Deliver { job: 1, budget_ms: 20_000 },
        Restart,
        Inspect(1),
    ],
};
let trace = scenario.run().await?;
trace.replay().await?;
```

Run on a paused current-thread Tokio runtime with the `simulation` feature.
Serialize the returned `ScenarioTrace` with Serde. Replay checks each
application outcome and validates received synthetic bytes. `Restart`
recreates every host with its original identity and fresh paths. Publication
files survive. `Permit` changes session-local channel admission. Use
`Suspend`, `Resume`, `Rebind`, `Partition`, `Heal` and `Advance` for faults.
`Command` runs a durable counter service. Repeat a sequence after a restart to
check both the saved state digest and whether the reducer ran again.
The runner accepts 2–16 devices, 1,024 actions and ten minutes of combined
virtual waits. Managed enrollment and ownership changes use the separate
real-network integration tests. For packet scheduling use the lower-level lab.


Enable the host's `simulation` feature for tests and run on a paused Tokio
current-thread clock. `simulation::Lab::new(identities, seed)` constructs an
explicitly pre-approved mesh using virtual UDP ports. Use `lab.peer(i,j)` for
the same application channel API. Spawn application futures, change links,
partition and heal, or call `lab.reset(i)` to discard traffic and invalidate
both ends of each path to that node. Use `lab.rebind(i)` for a one-sided
loss of transport state. The other peers must recover over the wire.
Use `lab.bandwidth(from, to, bytes_per_second, queue_bytes)` for a
directional link with serialization delay and drop on queue overflow.
`lab.stats()?.queue_drops` reports the resulting loss. Healing removes
both bandwidth limits and link impairments. Drive timers and packet delivery with
`lab.advance(duration).await`. See the [integration tests](../crates/leynet-host/tests/application.rs).
The simulator controls network decisions and time. It preserves production
protocol entropy. Enrollment, TLS, filesystem durability and native socket
behavior are exercised separately with live tests.

## Group delivery

Use one ordered channel per recipient. Each subscriber accepts the normal
named channel from its publisher. Opening validates a nonempty, distinct
roster and requires all the selected channels to open. Concurrent sends to
one group serialize, with delivery to recipients in parallel.

```rust
let group = network.open_group("documents", [alice.id(), bob.id()]).await?;
let receipt = group.send(&document).await?;
for (id, outcome) in receipt.recipients {
    match outcome {
        Delivery::Acknowledged => mark_delivered(id),
        Delivery::Pending => schedule_later(id),
        Delivery::Uncertain => request_confirmation(id),
        Delivery::Revoked => remove_recipient(id),
    }
}
```

An acknowledgment covers transport delivery. A business transaction needs
its own application receipt. Membership is fixed for a handle. Reopen to
change recipients. An unavailable recipient can delay the group result.
Choose ordered broadcast below when writers must agree on one order.

### Ordered broadcast

A trusted sequencer serializes a fixed set of publishers and subscribers.
Each publication enters one log in a single storage commit. Every member
observes the same history and can read at its own pace. Run one supervisor on the sequencer. Keep its task and observe the result.

```rust
let ids = [alice.id(), bob.id()];
let log = network.broadcast("edits", ids, FileStorage::open_broadcast(dir)?).await?;
let serving = log.clone();
let task = tokio::spawn(async move { serving.run().await });
```

Each device connects to the sequencer using its saved peer.

```rust
let stream = sequencer.broadcast_client("edits").await?;
let position = stream.send("edits-writer", document).await?;
while let Some(row) = stream.next().await? {
    save_once(row.position, row.author, &row.payload).await?;
    stream.acknowledge(row.position).await?;
}
```

Use one stable writer key per device and topic. `send` reserves a
sequence and digest in the network profile. Keep the bytes until confirmed.
If you manage the sequence yourself, start at one with `publish(1, bytes)`
and use that API for the lifetime of the writer. Retry the latest identical write after an
uncertain reply, including after compaction. Conflicts, gaps and skipped
acknowledgements fail. A lost acknowledgement can cause redelivery.
Deduplicate application effects by topic, epoch and position. An empty read
means caught up. Poll again when ready.

Use one private directory per topic and keep its exclusive lock. The
binary journal holds readable payloads, pins the namespace, full
cards and topic, and checks its digest and cursor invariants on restart.
FileStorage syncs a short incremental record on mutation and periodically
replaces the checkpoint. Other stores can provide atomic replacement only.
After an ambiguous storage error, close and reopen against the same
authoritative store. Never roll back or fork that store. Loss of the
standalone sequencer pauses progress until it recovers. A
[resident topic](../crates/leynet-daemon/README.md#ordered-topic-service)
can use Raft for automatic leader replacement. A disconnected member holds back
compaction. At 256 retained messages or 4 MiB, publishers encounter
backpressure until acknowledgements release space. Each body can be up
to 60 KiB. Names are 1 to 96 printable non-space ASCII bytes.
Use `log.lag()?` to inspect the high-water position and each reader's backlog.
For an application-hosted membership change, settle outstanding writes and
drain the readers. Call `let next = log.advance(new_ids).await?;` while
`log.run()` is serving. A rejected roster or capacity preflight leaves the
old service available. Success fences the old handles, ends the old listeners
and returns the new handle. Start `next.run()` and distribute its epoch.
The consuming `next_epoch` convenience remains available. A lost response
during a storage write requires reopening the authoritative checkpoint.

For a permanently lost reader, the sequencer can call
`log.evict(lost_id).await?`. This permanently relinquishes that reader's
unread history for the epoch. The original ACK stays intact. The remaining
readers still have to acknowledge each position. Revoking a member also
withdraws it from open application topics. On restart, pass the original
epoch roster to `broadcast_at`, including withdrawn IDs. A saved public
pin lets the log validate a removed contact without granting it access.
Advance to a new roster before readmitting a withdrawn reader. Clients use
`broadcast_client_at`. Each epoch starts positions and writer sequences at one. Epochs above zero limit names to 80 bytes. The service
reserves `leynet.broadcast.v1.` and `leynet.broadcast.v2.` for authenticated RPC.

### Resolve a write after an epoch change

An exact capacity refusal from the sequencer clears the reservation and
preserves the confirmed counter. Drain the readers and try again. A local
capacity error, cancellation or lost response can leave a reservation.
Consult `recovery.unresolved().await?` before changing the payload.

Within the same epoch, retry the original bytes and key. If the epoch has
advanced, a pending write blocks both new and reused keys with
`Error::Superseded`. The inventory reports the original epoch.
Connect to the current epoch on the **same sequencer**.

```rust
let next = peer.broadcast_client_at("changes", current_epoch).await?;
match next.reconcile_epoch("edits-writer", old_epoch).await? {
    Some(position) => record_commit(old_epoch, position).await?,
    None => offer_to_publish_again().await?,
}
```

Both successful results seal the old generation. The operation never
republishes by itself. Only continuing members with unchanged pins can
recover a prior receipt. The sequencer retains up to eight preceding
epochs by default. Choose a depth from 1 to 32 on each advance with
`log.advance_with_history(ids, depth).await?`. Reducing the depth discards
older evidence. Raising it later cannot recover discarded history. Keep
`reconcile_previous(key)` for the immediate successor. Withdrawal or
a changed identity breaks continuity even if a reader rejoins.
Missing or conflicting evidence and older services give
no permission to replay. Check the receiving application independently.
Use `recovery.abandon(key).await?` only after explicitly deciding to
discard local recovery state. It cannot recall accepted work. Abandoning
a writer seals its whole generation, including a command stream with no
automatic next epoch. Start a distinct service for a new command stream.

### Find and reconcile outstanding work

```rust
let recovery = network.recovery();
let job = recovery.stage("revision-42", "documents", ids, &document).await?;
let receipt = job.deliver(&group).await?.receipt();
if receipt.complete() {
    recovery.retire("revision-42").await?;
}
let open = recovery.unresolved().await?;
```

Use `recovery.inventory().await?` for a recovery screen. The smaller
`unresolved()` result omits terminal jobs and completed writer checkpoints.
Inventory includes enrollment, pending, uncertain, blocked, complete and
archived records. Each item includes an action, busy state, available
operations and typed details. A file record describes the peer, name,
direction through the optional receive limit, digest and progress when
available. Ask the caller for the original file path. A publication lists
each recipient and its delivery state. Commands and topic writes identify
the peer, service or topic, sequence, digest and applicable epoch. Supply
the original bytes for retries.
`writers` includes retained sequence fences, even after releasing a key.
`leased_keys` includes active handles without a committed item yet.
Keep this administrative data local. Names, keys, digests and peer IDs
can identify private work.

After closing a job, `recovery.archive(key).await?` replaces its terminal
record with a compact receipt. When admission hits the job or logical
byte limit, the same transaction archives eligible idle completions.
Owner retirement uses this rule too. Leased, blocked and unresolved
work requires explicit handling. A failed publication requires reopening
storage if the commit is uncertain. Archived keys remain reserved until
retired or evicted. Use globally unique operation keys across restarts.
The default FIFO holds 128 receipts. After enrollment,
`recovery.set_archive_limit(n).await?` sets the persisted bound from 0
through 128. Lowering it immediately removes the oldest excess receipts.
Zero clears receipts and selects manual retirement. Export needed evidence
before reducing retention or retiring an owner. Archived receipts stay
with that profile and do not transfer to the new owner.

A pinned `.carrier()` network has an in-memory recovery book for the
lifetime of the network. Use an external journal when work must survive
a restart in that mode.

The profile tracks pending enrollments separately from up to 128 live
jobs, including outstanding writer reservations. Each unresolved item has
a typed `retry` decision and an operation-specific `action`. Check
`can_retire` and `can_abandon` before displaying destructive actions.
These are snapshots. Neither operation can remove a job held by a live
handle. Enrollment has its own reconciliation procedure. Use short opaque identifiers with ASCII letters, digits, periods,
underscores or hyphens. Keep the directory private. Staged messages are
stored in readable form. A profile commit atomically replaces the manifest.
Large records stay in place across unrelated writes. Large or independent queues can keep using dedicated directories.
Those external stores are outside the profile inventory.

| Operation | Recovery action |
|---|---|
| Enrollment | Call `network.reconcile(id, timeout)` to verify the authenticated path. |
| Group | Reopen `recovery.publication(key)`. Confirm uncertain recipients individually before `job.reconcile`. Delivery skips them until resolved. |
| File | Reopen `recovery.transfer(key, peer_id, name, path, receive_limit)` with the original arguments. Use `run` to resume or `reconcile` for a lost final handshake. |
| Command | Use `client.submit(key, bytes, timeout)` with a remote `Request::apply` reducer. Repeat the same bytes for a pending key. |
| Broadcast | Reconnect and call `stream.send(key, bytes)` with identical bytes. |

Startup never submits a mutation. A completed writer retains its sequence.
After an uncertain local commit, reopen authoritative storage and inspect
unresolved entries before deciding whether a new command is appropriate.
A successful new submission advances the sequence even for identical bytes.
Confirmation replaces the reservation with one checkpoint per logical
stream, scoped to both public cards, namespace, operation and service or
topic. A higher epoch supersedes the previous one. At most 65,536 stream
checkpoints fit in the table, subject to the profile byte limit.
`recovery.retire(key)` frees a completed writer key while preserving the
sequence fence. A new key continues that counter in the same epoch.
Completed file and publication jobs also support retirement. A blocked
operation returns `Retry::Never`. Retiring it abandons local work without
claiming delivery and permanently fences a blocked writer's generation.
Pending work with an authorized destination cannot be retired.

### Run a bounded recovery pass

Run the [complete queued document example](../crates/leynet-host/examples/recovery.rs)
with `cargo run --locked -p leynet-host --example recovery`.

Pairing and normal sends require no recovery worker. When the application
wants to release queued work, drop the staging handles first. The receiver
should be accepting the original channel name.

```rust
let book = network.recovery();
for result in book.resume_safe(std::time::Duration::from_secs(5)).await? {
    // Keep job keys private. The action is a fixed, human-readable message.
    println!("{:?} — {}", result.outcome, result.action);
}
```

A pass confirms online enrollments and attempts pending
publications under the original card pins. A bounded channel open can
activate an on-demand route or wait for authentication after resume.
It checks the message gate before requesting a route.
It checks the current lease, original record and recipients before sending.
Replacing a queued record with another under the same key requires a
fresh pass. The host opens up to eight destinations concurrently, marks
those destinations uncertain in a single durable update before sending
and settles the resulting individual receipts together. A crash between
those updates can leave several recipients requiring verification. An error while
opening one destination does not affect the others. It skips
acknowledged destinations, blocked jobs and jobs with uncertain delivery.
It never submits commands or topic writes, opens files, retires work
or clears writer reservations. Use `book.reopen_transfer(key, path).await?`
to supply the original path explicitly. The stored transfer plan still
checks the path, direction and identities.

| Outcome | Application action |
|---|---|
| Completed | Read the receipt before archiving or retiring. |
| Deferred | Wait for capacity, connectivity or a listener and run another pass. |
| Busy | Let the current handle finish. |
| Review | Inspect the current inventory and reconcile any uncertainty first. |

Give a pass a positive budget up to five minutes. Each group divides its
remaining time among batches of at most eight. Handshakes have half the
batch budget. Writes have individual outcomes and a common deadline that
reserves 10% of the batch, up to 250 ms, for settlement. If one slow
destination times out after submission, its state is uncertain. Peers
that acknowledged in time keep their acknowledgments when settlement
commits. An interrupted settlement can still leave the entire batch
uncertain. A storage commit can finish after timeout or cancellation.
Re-read receipts before further action.

### React to queued work

Run `book.maintain(interval, budget)` in the application's task scope to
opt in. The first pass runs immediately. The interval (one second to one
day) is the fallback delay after a pass. Releasing a staged pending job,
opening a message gate, pairing, updating membership, resuming or changing
interface generation can trigger an earlier pass. A signal during a pass
stays pending. Idle workers never poll the inventory between signals and
timer expirations. Reading receipts and settling an automatic batch do
not signal another pass. External changes such as a remote listener
starting still need the fallback timer. Drop the future to stop. Shutdown
ends the loop. Startup never starts a worker.

For a custom loop, subscribe with `let mut changes = book.watch();`
**before** reading inventory or running a pass. Wait on `changes.changed()`
alongside your fallback timer. A return value of `false` ends the loop.
Signals coalesce and carry no keys or payloads. Rescan the inventory to
decide what needs attention. The cursor itself keeps no network alive.

### Stage a publication offline

A publication can target up to `GroupJob::MAX_RECIPIENTS` (128) saved
contacts on any deployment profile, subject to storage capacity. A live
`open_group` still needs one free channel per recipient. On constrained
devices use a recovery pass or open smaller subsets for manual delivery.

Use a dedicated private directory per job. A job pins the namespace,
sender card, topic and full recipient cards. The recipients must already
be saved contacts. The file contains the message in readable form. Protect
the directory as application data and remove completed jobs according to
your retention policy.

```rust
let job = GroupJob::stage(&network, "documents", [alice.id(), bob.id()],
    &document, FileStorage::open_publication(&directory)?).await?;
drop(job);

// Later, even after a restart, deliver to whichever subset is online.
let job = GroupJob::restore(FileStorage::open_publication(&directory)?).await?;
let group = network.open_group("documents", [alice.id()]).await?;
let job = job.deliver(&group).await?;
let receipt = job.receipt();
```

Before submission the journal marks the selected pending entries uncertain.
Cancellation, an interrupted write or a crash can therefore require reconciliation.
Reopen the journal after a failed transition. Only pending entries are sent.
After independently checking the receiver, call
`job.reconcile(id, received).await?`. A negative answer returns that recipient
to pending. The caller schedules delivery and controls retry timing.

Swift and Kotlin expose `openGroup`, `stagePublication`, `deliver`, `receipt`
and `reconcile`. C uses the `leynet_group_*` and `leynet_publication_*`
families. Pass a null group to `leynet_publication_deliver` to inspect a
journal without sending. Inspect every recipient even when the call succeeds.

## Replace or revoke a device

Issue an invitation matching the previous grant. Inspect the candidate with
`owner.review().await?` and verify the new public card with the device owner.
Call `pending.replace(old_id).await?` to replace a confirmed contact while
retaining its display name. The owner commits the new pending grant and the
old ID block together before confirming enrollment. If confirmation fails,
check `pending_enrollments()` and reconcile before issuing another code.
The application may veto this transition through `Policy::approve_replacement`.
This is an owner decision and does not prove possession of the previous key.

Use `revoke(id)` for persistent removal, or `forget(id)` to remove only the
current grant. The owner stores up to 4,096 blocked IDs. At that limit `revoke`
returns `Capacity` and changes nothing, while `forget` still works. The profile
also keeps the cards of up to 4,096 devices that left. When that list is full, it
drops one that no stored job needs, and a topic with that device can no longer be
reopened. Inspect `revoked()`
and use `allow_reenrollment(id)` to permit another invitation. This does
not restore access by itself. Other members learn changes through directory
updates and lose stale grants on lease expiry. This cannot erase past data
or prevent a person from generating a new identity.

Removing a device also drops its directory edges. Replacement moves those
edges to the replacement device. Profile-backed group receipts mark unsent
recipients as `Delivery::Revoked` and preserve earlier uncertain outcomes for
reconciliation. Unfinished transfers and pending writers remain pinned to the
old device. The profile records their blocked state before returning. Losing
service access also withdraws the reader and disables its trustee vote.
Independent job directories retain their own records.

### Devices and selective discovery

The owner can bind multiple independently authenticated devices to one
local account using `owner.bind_device("editor", peer.id(), false).await?`.
Use `owner.devices("editor")?` to list confirmed devices or
`owner.account_peer("editor")?` to prefer an online service-capable device
with stable ID tie breaking. Keep that peer for subsequent retries. Replacing a
device carries its binding and delegation to the replacement in the same
profile commit. Revocation removes only that device. Always verify account
ownership before binding or changing a delegate.

Set the last argument to true for a trusted enrollment delegate with
service access. The owner can use `pending.delegated(2, Some(lost)).await?`
to collect two independent approvals. Delegates use `review_trust` as
below. The owner counts at most one vote per bound account, excludes
the account being recovered and rechecks eligibility before commit.
Delegation covers enrollment and replacement. The pinned owner remains
the directory authority. Loss of that authority still requires recovery
of its key and profile or an already provisioned replicated resident.

For a sparse directory start the owner with
`Builder::interests(Interests::default())`. No members see each other until
the owner creates edges. Build a new `Interests`, call
`graph.connect(alice.id(), bob.id())?` for each permitted pair and
`owner.set_interests(graph).await?`. This replaces the graph, refreshes
views and clears prior relay requests. Views contain online neighbors
with intersecting permissions. The owner is always reachable. Persisted
graphs restore automatically. A conflicting builder graph fails closed.
Re-evaluate edges when keys change. Use revocation for removing a device
from the network. Previously distributed views expire on lease timeout.

### Transfer workspace ownership

For a planned change of administrator, enroll the successor with full
access. Verify its contact card independently. Close topic handles and job
leases and finish invitations. Resolve pending jobs and retire blocked jobs on
the old owner. The handoff archives idle terminal jobs automatically
when receipt retention is enabled. With a zero archive limit, retire
those jobs first. Successors and following members can retain dormant jobs.
Use persistent file storage for the old and new authorities. A custom
store must opt in through `supports_succession()` and support exclusive
reopening. Test backups and access to both stores before retirement.

1. Save the current owner's ID and the successor's full
   `successor.contact_card()?`. On the original device call
   `owner.retire_owner(successor_id).await?`. This permanently fences that
   profile and stops the host. Discard the old handles. After
   `DeliveryUncertain` the network does not start again until its store is
   reopened.
2. Transfer the **retired profile directory** over an authenticated, private
   administrator channel. The record contains sensitive roster information.
   The administrator is responsible for its authenticity and freshness.
   Never import a peer-supplied file or restore an older copy of the owner.
3. On the enrolled successor call
   `successor.assume_ownership(FileStorage::open(retired_dir)?).await?`.
   The import checks the namespace, meeting point, old pin and successor
   card. It installs the remaining contacts, grants, bindings, revocations
   and directory edges under the successor's existing identity. The previous
   owner is blocked. A loopback meeting must be available on the same address.
4. Each remaining member explicitly approves the change with
   `member.follow_owner(previous_id, &verified_card).await?`.
   Reopen channels against the new owner. If a write or restart fails,
   reopen the destination profile to check its role before repeating import.

A member can return after the transfer and still have offline work addressed
to the original owner. Following the new pin atomically changes pending
group recipients on the old pin to `Revoked`. Uncertain deliveries still
require a receipt. A negative receipt for the departed owner ends in
`Revoked`. Blocked transfers and writers can be retired. To send to the
successor, explicitly stage a new job after checking earlier delivery.
Open job handles must be dropped before changing owners.

The old private key stays on its device. Jobs, command counters and ordered
histories are scoped to the original identity. Archive them separately and
begin a new stream with the new authority. This flow requires the old
administrator's participation. For an unavailable authority use a provisioned
resident cluster or recover its original identity and profile.

### Trustee review and recovery

To delegate a decision, configure distinct, previously confirmed devices
with service access. The owner still enforces enrollment policy and owns
the membership store. On the owner, run the following in place of ordinary
acceptance while the new device pairs.

```rust
let trustees = Trustees::new([alice.id(), bob.id(), carol.id()], 2)?;
let pending = network.review().await?;
let replacement = pending.authorize(&trustees, Some(lost_id)).await?;
```

Pass `None` for a new grant. Each selected device handles a request
from its pinned owner with
`owner.review_trust(|request| async move { check_recovery(request).await }).await?`.
Supply an independent approval rule, such as matching the full new public
key, grant and old ID to a previously authorized replacement. A device
can do this unattended with a provisioned policy. Never blindly approve
a pairing request. Review runs once per invocation on the reserved
`leynet.trust.v1` service. Each vote binds a fresh challenge. The owner
rechecks the winning voters before committing. The candidate and replaced
device cannot vote. The original deadline still applies. At most 16 devices
vote. A replacement persists the block on the old identity.

For a software root, call `Recovery::protect(&identity, namespace)?`
before moving the identity into the builder. Keep the random recovery key
separate from the encrypted envelope. On recovery supply
`.identity_provider(Recovery::open(key, envelope)?)` in place of
`.identity(identity)`, with the same namespace and current profile store.
The envelope contains only the root. Restoring an older profile can undo
revocations. Protect and back up the current profile separately.
Hardware keys stay in their slots. Use trustee-approved replacement for
a lost member slot. If the owner loses its only root and has no backup
or provider recovery mechanism, voters cannot recreate that key.

## Traffic intent and diagnostics

For time-sensitive updates use `peer.channel("voice").realtime().open()`
on the sending side and `.realtime().accept()` on the receiver. This
selects sequenced datagrams, a 150 ms lifetime, interactive priority
and a two-message queue. Observe the datagram payload limit and keep
endpoint clocks aligned. `.background()` retains reliable ordering and
uses a two-message queue with background admission. Both share the
peer's congestion budget. Set a per-peer pacing cap with
`network.set_rate_limit(bytes_per_second)?`. Zero restores the configured
maximum. The minimum positive cap is 16 KiB/s.

`Problem::explain(operation, opaque_resource, &error)` reports a cause,
retry rule and action. Diagnostics retain up to 32 recent problems.
A retry rule of `SameRequest` means to reuse the reserved sequence
and bytes. `VerifyReceipt` requires independent evidence before replay.

### Adapt to network and energy changes

```rust
network.set_path_preferences(PathPreferences {
    metered: 2,       // application carrier
    low_power: true,
    history: 64,
    ..Default::default()
})?;
```

The masks use primary 1, application carrier 2 and direct UDP 4. Allow
at least one path. A carrier-only choice needs an attached, authenticated
carrier. Costs are additive microseconds in that order. A metered link
adds 100 ms under the default scorer and another 250 ms for background
traffic. Builder prohibitions still apply. The effective history limit
is the smaller of the builder limit and the requested 16 to 4,096 entries.
`pressure()` reports effective preferences, applied conditions and path use.

Reapply the policy after an interface change to clear managed samples.
Use `rebind` for a socket change and update individual multipath links
when their interface changes. Low power samples up to four destinations
per pass, at least eight seconds apart per destination, and suppresses
nested carrier probes on the managed worker. Normal mode samples up to
16 destinations with a one-second minimum interval. Repeated carrier
refusal backs off from 250 ms to eight seconds. An accepted send clears it.
These settings are runtime-only and do not change trust or enrollment.

Background admission leaves up to 16 KiB of the active window available
for other work when a whole message still fits. Interactive messages can
use up to 4,800 additional bytes per peer. One such burst can advance
past the message admission clock. The same clock accounts for the debt,
and individual frames remain paced. ACKs and channel setup bypass
the data pacing queue. On the managed relay the 64-slot FIFO admits
background packets up to occupancy 40, ordinary packets through 48,
interactive data through 56 and channel protocol frames through 60.
Mesh control can use the last four slots. Drain markers keep FIFO order.
All traffic shares the switch rate budget. These scheduling bounds do
not guarantee a particular latency.

## Path selection and diagnostics

`Multipath::new(links)?` accepts one to eight caller-owned datagram carriers.
For pinned `.carrier()` mode supply the same logical source addresses to `drive` for all links.
Keep calling `drive(None)` on idle ticks. On pinned
standard external paths, the host automatically sends padded probes.
Inspect `measurements(id)?` for RTT, timeouts, loss estimate and largest
verified datagram per outbound path. Replies can use another return
path. A miss can reflect congestion. Two missed size probes lower
the ceiling and later probes can restore it. The monitor tracks up
to 256 recent destinations by default, expires idle entries after 60 seconds
and issues at most 32 probes per tick, at most one per second per path.
Use `update(index, PathQuality { ... })` for hard MTU bounds, initial
delay, loss floors and metering, including on older links. The default ranks eligible paths by
delay, loss and cost. A `PathPolicy` may exclude or rescore them. A full
queue, unavailable carrier or absent route permits immediate fallback only
when the link accepted no bytes. Ambiguous acceptance stops fallback.
The host does not fragment an oversized datagram across carriers.

### Platform signals

The application supplies current platform signals. Start with
`NetworkConditions::default()` or modify `network.pressure()?.conditions`.
Call `network.set_conditions(conditions)?` on a standard managed network.
Increase `generation` on an interface change to discard path measurements
and reset live flow estimates. Older generations are refused. Use `rebind`
separately if sockets need replacing. Signals are session-local.

Metered bits combine with explicit path preferences. Background or low
battery caps path history at 64 and pacing at half the profile's sustained
rate, or one quarter when both apply. Thermal pressure selects 32 and one
eighth. The manual cap and scheduler can lower pacing further. Clearing
the signals restores the application's base choices. Idle and lossy
destinations are sampled less often. The three weights select background,
normal and interactive service from 1 to 16. Zero inherits the scheduler.
The channel mask gates new opens in addition to builder policy. Bits
0 through 7 represent messages, service, stream, file, datagram, sequenced,
latest and RPC respectively. A pause can interrupt an in-progress handshake. A channel whose handshake
already completed keeps its permissions. Waiting listeners wake on a gate
change or on release of a channel permit. A cancelled wait leaves its
listener usable for either admission mode.

Use `peer.set_limits(PeerLimits { channel_kinds, bytes_per_second })?`
to narrow those permissions for one peer. The effective mask is the
intersection. A rate of zero inherits the network ceiling. Other values
must be at least 16,384 bytes per second and apply to existing and future
flows. The scheduler and path feedback can reduce the rate further.
`PeerLimits::default()` clears the override. Limits are session-local
and cleared on service withdrawal. Read `pressure()?.base_preferences`
when editing user choices and `pressure()?.preferences` when showing
effective behavior. Invalid base choices are rejected even while a thermal
or power overlay would hide them.

Use `network.resources().await?` for attributed usage, limits and next
actions. Check job leases, peer queues and byte windows, topic rows and payload bytes,
per-reader lag, writer fences, archive and profile use. The report samples
subsystems independently. It does not reserve capacity. Logical profile
bytes include referenced job data. Actual store or journal overhead can
cause an earlier refusal. Keep this detailed report private.

Use `network.pressure()?` to see channel use, queued writes, in-flight
bytes, job limits, blocked jobs, writer stream count and path history usage
without peer identifiers. A peer's waiting limit equals channels per peer
times messages per queue. One quarter is reserved for interactive traffic.
On `Capacity`, wait for outstanding sends to complete before retrying.
Dropping a waiting future returns its ticket. The oldest eligible writes
continue to age into the highest priority. Each `Multipath` instance exposes
its independent `path_usage()?` counters.

Reliable congestion-controlled channels use selective ACK evidence from
three distinct later frames to repair a missing frame once before timeout.
Pacing is shared per peer and responds to delay, delivered bandwidth and loss.
`Scheduler::adjust` can tune the suggested limits within the resource budget.
Keep callbacks short and synchronous. Avoid re-entering the host.

`network.diagnostics()?` retains the last 128 observations with monotonic
sequence numbers, elapsed milliseconds and suggested actions. Match
`channel.stats()?.observation_id` to an observation's `channel` within one
runtime. A missing channel indicates a network event. Check
`fast_retransmitted_frames` alongside total retransmissions, pacing rate,
queue depth and delivery rate. The timeline records route selection during
setup, recovery and lifecycle events without addresses, peer IDs, topic
names or message data. Swift exposes `diagnosticsJSON()`, Kotlin exposes
`diagnostics()` and C exposes `leynet_network_diagnostics`.
