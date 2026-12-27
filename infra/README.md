# Operating LeyNet

A meeting point introduces devices to each other and relays for them. An owner
decides who belongs to a network. Any device can be the owner, including one
that runs the `leynet` command or an app. This guide covers the unattended
programs: `leynet-meet`, a stateless meeting point, and `leynetd`, an owner or
relay with durable state and failover.

A `/v1/meet` switch matches outbound connections and forwards opaque `LNM1` /
`LNJ1` traffic without decrypting application payloads. Source buckets, registration
fields and public frame headers are visible to the switch.
Multiple applications can safely share one switch using distinct 8-byte
`app_domain` namespaces (`SHA-256(namespace)[..8]`).

A resident group owner decides who belongs and which connections it forwards.
They are separate services: run the owner only on machines trusted by the group.
For a zero-ops serverless meeting point backed by Cloudflare Workers + SQLite
Durable Objects, see the [Cloudflare guide on GitHub](https://github.com/barewordlabs/leynet/blob/main/infra/cloudflare/README.md).

## Add an independent data relay

Run a second meeting point and set `relay_fallback` in the owner configuration
and the clients. With the `leynet` command, use `--backup-relay` on
`leynet create` and `leynet join`, or change it later with
`leynet relay backup.example.com`. Every device needs the same one. Enrollment
still uses the primary. The backup carries enrolled sessions, including member
rooms during the offline window, while a device cannot use the primary. See
[relay selection](../specs/application-api.md#use-a-backup-relay).

## Run a meeting point

```sh
leynet-meet --listen 0.0.0.0:443 --stun-listen 0.0.0.0:3478 \
  --tls-cert fullchain.pem --tls-key private.pem
```

Devices connect to its DNS name on TCP 443 and ask UDP 3478 for their public
address. Open both. Without the UDP port, devices behind different routers stay
on the relay. A proxy or load balancer that ends TLS must pass UDP to the same
machine. A `leynetd` relay does the same with the `stun_listen` field, which
the relay template sets.

`leynet-meet` keeps nothing on disk and can be restarted at any time. Use a
`leynetd` relay when you need failover, metrics and a health check.

## Only serve your own customers

Anybody who knows its address can use a meeting point. If you run one for the customers
of an app, let it ask for a pass. You sign the passes yourself, for example together with
a license, and the meeting point needs no list of your customers.

1. Create a key. Keep the file secret and away from the meeting point. Whoever has it can
   issue passes.

   ```sh
   leynet-meet new-pass-key pass.key
   ```

2. Give the public key that this prints to the meeting point. Repeat `--pass-key` for up to
   eight keys, so that you can replace one without a break.

   ```sh
   leynet-meet --listen 0.0.0.0:443 --stun-listen 0.0.0.0:3478 \
     --tls-cert fullchain.pem --tls-key private.pem --pass-key PUBLIC_KEY
   ```

3. Sign a pass for each customer. A program can do the same with
   `leynet_host::meeting::PassIssuer`, or in any language with Ed25519 and
   [section 7.6 of the specification](../specs/leynet-v1.md#76-passes).

   ```sh
   leynet-meet new-pass --key pass.key --for "license 4711" --days 400
   ```

4. Give it to the device that owns the network: `leynet create --meeting HOST
   --meeting-pass FILE`, `leynet config set --meeting-pass FILE`, `meeting_pass_file` for
   `leynetd`, or [your app](../specs/application-api.md#show-a-pass-to-the-meeting-point).
   The devices that it invites need none, because one pass is enough for two devices. Only
   two devices that both have none cannot meet, for example two members while the owner is
   away.

Whoever has a pass can use it, so 64 connections at a time can share one
(`--max-per-pass`). To end one early, start the meeting point with `--block-holder` and the
holder that `new-pass` shows for the same name. Connections end when their pass does.

### Limit what it forwards

Two devices without a direct path send everything through the meeting point. To limit what
that costs you, give each customer an allowance:

```sh
leynet-meet … --pass-key PUBLIC_KEY \
  --relay-allowance 16777216 --relay-allowance-per-second 16384
```

A customer can have 16 MiB forwarded at once here and gets back 16 KiB in each second, for
all devices together. After that the meeting point drops what is too much, and connections
slow down to that pace by themselves. They do not end, because heartbeats still get
through. Without passes, each address has an allowance of its own. The smallest one is 256
KiB with 1 KiB per second.

A `leynetd` relay has the same settings in its `service` object: `pass_keys`,
`blocked_holders`, and in `limits` the fields `per_pass`, `relay_allowance` and
`relay_allowance_per_second`. Its metrics count refused connections in
`leynet_relay_unpassed_total` and dropped messages in `leynet_relay_dropped_total`.

## Prepare the service

Run the commands below from the extracted archive root. Each archive
contains the service definition and owner template for its platform.
If working from a checkout, use the source directories given in each section.
Run service commands as the corresponding service account. Install
`leynetd` at `/usr/local/libexec/leynetd`.
Keep `LICENSE` and `THIRD_PARTY_NOTICES.txt` with distributed binaries.

Run `check` offline. On Unix it checks that the full `run_dir/control.sock`
path fits the platform's socket address. Choose a shorter private directory
if necessary. `check` does not reserve ports. On startup, `serve` must bind
both the control endpoint and the loopback health listener before competing
for leadership. Give each instance its own run directory and health address.

### Choose one storage backend

The default build runs a standalone service. Build with `--features postgres`
or `--features raft` to accept the corresponding configuration. Release jobs
build both features. Selection is per config, for either role.

| Config fields | Authority | Startup |
|---|---|---|
| Neither `database` nor `raft` | One local SAC file | One service per state file |
| `database` only | PostgreSQL lease and row | Initialize once, share the row |
| `raft` and optional `state_file` | Replicated SAC state | Seed once, then start three or five voters |

An owner stores up to 12 MiB, enough for a full network of 65,023 devices. With
Raft the limit is 256 KiB, about 1,300 devices, because every change copies the
whole record to each voter. A change that does not fit is refused, and the
owner keeps running.

Unknown or mixed backends fail configuration validation. Changing backend fields does
not migrate an existing cluster. Never initialize independent owners for an
existing network.

### Standalone SAC

Use the shipped templates. `state_file` is an absolute file path. Omit it
to use the config path with its extension replaced by `.sac`. Use a private
persistent local directory, separate from the disposable `run_dir`. Create
the parent with mode `0700` before initialization and protect the file with
mode `0600`. On Windows use local NTFS and restrict the directory ACL to the
service account. Allow creation of sibling locks and temporary files.

Run `init` once, then `check` and `serve`. `init` creates the network for an
owner and needs `--name` and `--meeting`. The writable SAC handle excludes
a second writer. Use `status` for a running node. Run `check` offline.
A standalone relay stores only service metadata. For a stateless switch
use `leynet-meet`. Restart a failed daemon against the same file. If SAC
reports uncertain or damaged state, preserve the file for recovery.
Back up a stopped owner's file and its wrapping key separately. Restoring
a stale backup can restore revoked memberships. Reconcile the roster before
reconnecting clients. Do not use shared network filesystems for election.

### Embedded Raft (optional, experimental)

Build with `cargo build --locked -p leynet-daemon --bin leynetd --features raft`.
The build bundles `protoc`. The Raft library is `hydra-raft`, a third-party fork
of TiKV's `raft`. The [audit guide](https://github.com/barewordlabs/leynet/blob/main/docs/AUDIT-SCOPE.md#3-dependencies-that-need-extra-review)
explains what differs and what to review.

Add this top-level field to each standalone template, using your own private TCP
addresses.

```json
{
  "raft": {
    "id": 1,
    "peers": ["10.0.0.1:9403", "10.0.0.2:9403", "10.0.0.3:9403"],
    "key_file": "/etc/leynet/owner/raft.key"
  }
}
```

1. Use three or five trusted hosts, one voter per host. Every config uses the
   same ordered address list and the same cluster, role and service settings.
   Each voter binds its own address, identified by its one-based `id`.
   Restrict this port to voters. Generate a separate random 32-byte
   `raft.key` using the exclusive creation procedure below. Provision it to
   every voter, along with the same owner wrapping key for an owner cluster.
   Every holder of this group key can speak for any voter.
2. Run `init` **once** on one host, or finish an offline `move-owner`.
   Before any voter runs `serve`, distribute identical private copies of the
   closed SAC file to the other voters at their local `state_file` paths.
   Each initialization generates a unique seed. Independent initializations
   cannot form a cluster.
3. Run `check` on each host, then start all services. The first start binds
   each copy permanently to its voter ID. A majority must communicate before
   a leader can serve. Each election includes a seven-second handoff delay.
   Route clients only to the node returning HTTP 200 from `/readyz`.
4. Restart an existing member with its own current file. A lagging voter
   catches up through log replication or a snapshot. Never clone a running
   voter, reset a voter from the original seed or reuse a retired ID.
   Keep the original ordered `peers` list on all hosts, including replacements.
   It identifies the deployment. Committed membership determines routing.

#### Upgrade a cluster

Set `cfg` to the local config path on each host, for example
`cfg=/etc/leynet/owner/config.json`. Run commands as the service user.
Set `state` to the directory containing this instance's SAC file. Use
`state=/var/lib/leynet-owner` or `state=/var/lib/leynet-relay` for the
shipped systemd unit. These private directories are writable under
`ProtectSystem=strict`. On macOS use `state=/usr/local/var/lib/leynet-owner`.
Export runs on the leader. Copy the completed image off that host promptly.
The unit creates its runtime directory on start and removes it on stop.
For an offline `check` create the matching private runtime directory again
or let the unit's pre-start check do it.

1. Read the changelog. It says when a version cannot run beside the previous
   one or changes a stored format. Back up the stopped state and credentials
   separately.
2. Confirm a healthy majority. Upgrade followers one at a time: stop the
   process, install the program, run `leynetd --config "$cfg" check` and start
   it. Wait until it has caught up before you continue.
3. Transfer leadership to an upgraded voter, then upgrade the last one. Expect
   the handoff delay. Verify one ready leader and matching indexes.
4. Do not change voters until every one runs the new version.

#### Observe and transfer leadership

```sh
leynetd --config "$cfg" raft status
leynetd --config "$cfg" raft transfer --id 2
```

Status is a local observation on any running member. Inspect `leader`, `term`,
`commit`, `applied`, `last_index`, `next_id` and `members`. On the leader
check each member's `active` and `matched` values. Transfer is a request.
Verify the target actually becomes ready before maintenance. Other commands
below require the current active leader unless designated offline. A timeout
has an ambiguous outcome. Inspect committed membership before retrying.

Scrape `leynet_raft_term`, `leynet_raft_has_leader`,
`leynet_raft_commit_index` and `leynet_raft_applied_index` on each member.
The leader also exposes `leynet_raft_replication_lag` in entries and
`leynet_raft_recent_active` per member ID. Recent activity is a sampling
signal. The packaged `LeyNetRaftMemberBehind` alert fires after two
minutes of continuous lag or inactivity. Check the member's listener,
disk and applied index before scheduling another membership change.
Route clients by readiness, never by the largest term alone.

#### Replace a lost voter or resize

Keep a live quorum. Fence the failed machine and its network identity.
This example replaces voter 2 with a new machine using the next unused ID 4.
If retiring the leader, transfer leadership first. Use a private directory
owned by the service account with mode 0700 for every export. Output paths
are absolute, refer to the leader and must not already exist.

```sh
leynetd --config "$cfg" raft add --id 4 --address 10.0.0.4:9403
leynetd --config "$cfg" raft export --learner 4 --output "$state/learner4.bin"
```

Copy the encrypted learner image once to the new host over a private
channel. Use the same bootstrap list, group key, owner wrapping key where
applicable, service and cluster. Set `raft.id` to 4 and use an unused local
state path. On that host, offline, run the following and start the service.

```sh
leynetd --config "$cfg" raft-install --input "$state/learner4.bin"
leynetd --config "$cfg" check
```

Wait for the learner to be active and matched through the leader's last
index. Promote it, wait for the new commit to replicate, then remove the
retired member on the leader. Verify the new roster after each command.

```sh
leynetd --config "$cfg" raft promote --id 4
leynetd --config "$cfg" raft status
leynetd --config "$cfg" raft remove --id 2
```

Only one learner and one membership change may be pending. Abort an
unpromoted addition with `raft remove --id 4`. Never reinstall a previously
started ID. Use a new ID even at the same address. Three and five voters
are the intended steady states. Four and six allow one-at-a-time transitions.
To expand from three to five, repeat add, install, catch up and promote
twice. To shrink remove one nonleader at a time, verifying catch-up between
changes. Keep a majority of both the old and new voters online. Stop and
decommission removed services. Removal does not revoke knowledge of the
shared group key. If that key is exposed, fence the old deployment and
recover into a new group with fresh credentials.

#### Back up and recover after quorum loss

```sh
leynetd --config "$cfg" raft export --output "$state/field.bin"
```

Exports take an immutable copy of the committed state after a quorum
barrier. One worker writes it separately from the consensus loop.
A second simultaneous export returns busy. A timeout leaves the outcome
uncertain. Use a fresh destination and wait for successful completion
before archiving an image. Never trust an incomplete file by its name.
Record the returned revision, term and index. Store the authenticated
encrypted backup separately from the group key and owner wrapping key.
It contains committed state only. Backups exclude pending writes and cannot
be used to join an existing cluster. If quorum survives, replace the lost
voter using a learner instead. If quorum is lost, preserve all disks and
first try restarting existing members with their original files.

For irreversible quorum loss, **permanently isolate every old member**
and withdraw client routes before confirming fencing. Select the most recent
verified backup. Use the same cluster, role and owner wrapping key, a new
random group key, a new three- or five-host bootstrap list and an unused
state path. On one offline bootstrap host, substitute the recorded revision.
Set `previous_key` to the private absolute path of the previous group key.
Place a protected copy of the backup in the new state directory first.

```sh
leynetd --config "$cfg" raft-recover --input "$state/field.bin" --previous-key-file "$previous_key" --revision 42 --confirm-fenced
leynetd --config "$cfg" check
```

Distribute this single new seed as in the original installation. Start the
new quorum in isolation. Check the owner identity and reconcile all roster
changes and revocations since the backup before restoring connectivity.
The confirmation is an operator assertion. A disconnected backup cannot
prove that the old authority is dead or that no newer revision exists.

### PostgreSQL (optional)

Use the schema and access scripts below.
Build with `--features postgres`. Replace `state_file` in the template with
a top-level `database` object. For example, an owner can use

```json
{
  "database": {
    "host": "postgres.example.org",
    "port": 5432,
    "user": "leynet_owner",
    "name": "leynet",
    "password_file": "/etc/leynet/owner/postgres.password"
  }
}
```


Create a database and dedicated LOGIN roles `leynet_owner` and `leynet_relay`.
Neither service role may own the database or table, be a superuser, or have
`BYPASSRLS`. Connect as the schema administrator to that database. Run once
from the archive root or `infra/postgres/` in a checkout, substituting the
role and cluster names from your configuration.

```sh
psql -X -v ON_ERROR_STOP=1 -f schema.sql
psql -X -v ON_ERROR_STOP=1 -v owner_user=leynet_owner -v owner_cluster=field \
  -v relay_user=leynet_relay -v relay_cluster=meet-us -f access.sql
```

Edit `database.host`, `port`, `user`, `name` and `cluster` in each config.
TCP requires TLS with a matching hostname. Set `database.ca_file` to the
PEM trust roots for a private CA. A local PostgreSQL socket directory can
instead be supplied as `host` without `ca_file`.

### Credentials and endpoint

Provision these files **before** running `init`. Put each secret in a regular
file owned by the service account with mode `0600`, one hard link and no
symlinks. Use a private directory with mode `0700`. Keep secrets outside the
checkout and release archive.

- For PostgreSQL put the respective database password in `database.password_file` using
  your secret manager. The daemon accepts one trailing newline.
- For a **new** owner cluster, create `service.key_file` once from 32 random
  binary bytes. As the owner account, in the private credentials directory,
  run the command below. Exclusive creation protects an existing key.
  Back it up separately from service state and provision the same key on every
  standby. Replacing it prevents recovery of the stored owner.
- For the relay install the certificate chain in `service.tls.certificate`
  and the matching unencrypted PEM key in `service.tls.private_key`.
  Point the meeting hostname at the relay and route TCP 443 to its TLS
  listener (8443 in the template). Test with the probe below. After a renewal,
  send `SIGHUP` to the active relay. A standby reads the files again when it
  takes over.

```sh
python3 -c 'import os, secrets; os.umask(0o077); open("wrapping.key", "xb").write(secrets.token_bytes(32))'
```

Set `app_namespace`, `invite_purpose`, `address_plan` and `port_plan` in
the owner service block as needed. Replace the example meeting hostname.
Initialize each cluster and role once. Standbys use the existing state.

### Windows control directory

Create a dedicated local `run_dir` under a trusted parent for each service.
It must be separate from the persistent state directory. Only the service
account, Local System and built-in Administrators may own it or receive
access. Use simple allow entries inherited by files and subdirectories.
The daemon checks the directory and the opened endpoint file, and rejects
reparse points, missing ACLs and broader grants.

For example, run these PowerShell commands as the service account with a
new directory under a pre-provisioned private parent. Set the same absolute
path as `run_dir` in the config.

```powershell
$dir = New-Item -ItemType Directory -Path 'C:\LeyNet\owner\run'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls.exe $dir.FullName /inheritance:r /grant:r "*${sid}:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict the control directory' }
```

Run `check` offline before `serve`. A running service owns `control.json`
and Windows removes it when the handle closes. When upgrading an older
installation, move any stale `control.json` out of the directory while the
service is stopped. Treat it as confidential.

### Linux with systemd

Create separate `leynet-owner` and `leynet-relay` accounts and groups.
Use the Linux archive root or `infra/systemd/` in a checkout.
Install `leynet@.service` in `/etc/systemd/system/`. Copy
`owner.json` and `relay.json` to the appropriate
`/etc/leynet/<role>/config.json`. Credentials live in those same directories.
The unit manages private state and runtime directories and runs `check`
before serving. Create the persistent directories before the first manual
initialization. SAC uses a private `.sac-native` directory under `HOME` for
native file leases. The unit sets `HOME` to the role's persistent state
directory so that `ProtectHome` can stay enabled. Use the same service
account and `HOME` for every offline operation including check,
installation and recovery. Copy only closed SAC files between machines.
The example below starts two independent standalone services.

```sh
sudo systemctl daemon-reload
sudo install -d -m 0700 -o leynet-relay -g leynet-relay /var/lib/leynet-relay
sudo install -d -m 0700 -o leynet-owner -g leynet-owner /var/lib/leynet-owner
sudo -u leynet-relay env HOME=/var/lib/leynet-relay /usr/local/libexec/leynetd --config /etc/leynet/relay/config.json init
sudo systemctl enable --now leynet@relay
sudo -u leynet-owner env HOME=/var/lib/leynet-owner /usr/local/libexec/leynetd --config /etc/leynet/owner/config.json init --name "Field lab" --meeting meet.example.org
sudo systemctl enable --now leynet@owner
```

### macOS owner with launchd

Create the `_leynetowner` service account and group. Use the macOS archive
root or `infra/launchd/` in a checkout. Copy `owner.json`
to `/usr/local/etc/leynet/owner.json`. Set up the credentials in
`/usr/local/etc/leynet/owner/`, the state directory
`/usr/local/var/lib/leynet-owner/`, and the control socket directory
`/usr/local/var/leynet/owner/`, all owned by `_leynetowner` with mode `0700`.
Install `dev.bareword.leynet.owner.plist` in `/Library/LaunchDaemons/` as
`root:wheel` with mode `0644`. This template runs only the owner. Provision a
meeting switch separately.

```sh
sudo -u _leynetowner env HOME=/usr/local/var/lib/leynet-owner /usr/local/libexec/leynetd --config /usr/local/etc/leynet/owner.json init --name "Field lab" --meeting meet.example.org
sudo -u _leynetowner env HOME=/usr/local/var/lib/leynet-owner /usr/local/libexec/leynetd --config /usr/local/etc/leynet/owner.json check
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.bareword.leynet.owner.plist
```

## Settings for the owner

These fields of an owner's `service` object change how members behave.

| Field | Meaning |
|---|---|
| `offline_window_seconds` | How long members keep working without this owner. The default is one day. A removed device that cannot reach the owner may still be accepted by members that cannot reach it either, for up to this long. Zero ends the network with the owner |
| `stun` | Where this owner asks for its public address. The default is the meeting point on UDP 3478. An empty string uses local addresses only |
| `meeting_pass_file` | A file with a [pass](#only-serve-your-own-customers), if the meeting point asks for one |
| `app_namespace` | The namespace of the application whose devices may join |

## Membership & Synthetic Monitoring

- Manage membership via the private control socket on the active owner as its service user. On Linux use
  `leynetd --config /etc/leynet/owner/config.json status|invite|cancel|member|remove`.
  On macOS use `--config /usr/local/etc/leynet/owner.json`. Of what `invite` prints,
  enter `invitation` on the new device.
- Scrape `/metrics` on the loopback health port with `job="leynet"` and evaluate
  `alerts.yml`. Set distinct `cluster` and `role` labels. Set `ha="true"` on
  HA targets so redundancy alerts still fire when discovery drops to one
  target. Single standalone deployments need no HA label. Run `promtool test rules alerts.test.yml` to test the rules.
- For the alert tests and probe, use the archive root or `infra/monitoring/`
  in a checkout. Replace the example hostname to probe your switch without
  enrolling a device.

```sh
python3 -I probe.py meet.example.org
```

For a controlled load check against your staging relay use
`python3 -I probe.py meet.example.org --pairs 4 --rounds 128 --timeout 60`.
Each independent pair registers two TLS WebSockets and verifies every
1,690-byte frame in both directions. The report includes duplex latency
percentiles and aggregate payload Mbit/s over the whole run, including
setup and Python client work. This measures the end-to-end path. Use a
separate load generator and record its CPU utilization before sizing
a deployment. The default single round retains the monitoring JSON format.
