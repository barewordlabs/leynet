# Operating LeyNet

A `/v1/meet` switch matches outbound connections and forwards opaque `LNM1` /
`LNJ1` traffic without decrypting application payloads. Source buckets, registration
fields and public frame headers are visible to the switch.
Multiple applications can safely share one switch using distinct 8-byte
`app_domain` namespaces (`SHA-256(namespace)[..8]`).

A resident group owner decides who belongs and which connections it forwards.
They are separate services: run the owner only on machines trusted by the group.
For a zero-ops serverless meeting point backed by Cloudflare Workers + SQLite
Durable Objects, see the [Cloudflare guide on GitHub](https://github.com/barewordlabs/leynet/blob/main/infra/cloudflare/README.md).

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

Unknown or mixed backends fail configuration validation. Existing PostgreSQL
configs still work with the PostgreSQL feature. Changing backend fields does
not migrate an existing cluster. Never initialize independent owners for an
existing network.

### Standalone SAC

Use the shipped templates. `state_file` is an absolute file path. Omit it
to use the config path with its extension replaced by `.sac`. Use a private
persistent local directory, separate from the disposable `run_dir`. Create
the parent with mode `0700` before initialization and protect the file with
mode `0600`. On Windows use local NTFS and restrict the directory ACL to the
service account. Allow creation of sibling locks and temporary files.

Run `init` once, then `check` and `serve`. The writable SAC handle excludes
a second writer. Use `status` for a running node. Run `check` offline.
A standalone relay stores only service metadata. For a stateless switch
use `leynet-meet`. Restart a failed daemon against the same file. If SAC
reports uncertain or damaged state, preserve the file for recovery.
Back up a stopped owner's file and its wrapping key separately. Restoring
a stale backup can restore revoked memberships. Reconcile the roster before
reconnecting clients. Do not use shared network filesystems for election.

### Embedded Raft (optional, experimental)

Build with `cargo build --locked -p leynet-daemon --bin leynetd --features raft`.
The build bundles `protoc`. Add this top-level
field to each standalone template, using your own private TCP addresses.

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
4. Restart with the same ID and durable local file. A lagging voter can
   catch up via log entries or a snapshot. Never clone a running voter,
   reset a voter from the original seed, roll back its term or vote, or
   reorder the peers. Membership changes and lost-disk voter replacement
   are unsupported. Preserve all voter files if quorum is lost.

### PostgreSQL (optional)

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
  listener (8443 in the template). Test with the probe below.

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
initialization. The example below starts two independent standalone services.

```sh
sudo systemctl daemon-reload
sudo install -d -m 0700 -o leynet-relay -g leynet-relay /var/lib/leynet-relay
sudo install -d -m 0700 -o leynet-owner -g leynet-owner /var/lib/leynet-owner
sudo -u leynet-relay /usr/local/libexec/leynetd --config /etc/leynet/relay/config.json init
sudo systemctl enable --now leynet@relay
sudo -u leynet-owner /usr/local/libexec/leynetd --config /etc/leynet/owner/config.json init --name "Field lab" --meeting meet.example.org
sudo systemctl enable --now leynet@owner
```

### macOS owner with launchd

Create the `_leynetowner` service account and group. Use the macOS archive
root or `infra/launchd/` in a checkout. Copy `owner.json`
to `/usr/local/etc/leynet/owner.json`. Set up the credentials in
`/usr/local/etc/leynet/owner/`, the state directory
`/usr/local/var/lib/leynet-owner/`, and the control socket directory
`/usr/local/var/leynet/owner/`, all owned by `_leynetowner` with mode `0700`.
Install `dev.leynet.owner.plist` in `/Library/LaunchDaemons/` as
`root:wheel` with mode `0644`. This template runs only the owner. Provision a
meeting switch separately.

```sh
sudo -u _leynetowner /usr/local/libexec/leynetd --config /usr/local/etc/leynet/owner.json init --name "Field lab" --meeting meet.example.org
sudo -u _leynetowner /usr/local/libexec/leynetd --config /usr/local/etc/leynet/owner.json check
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.leynet.owner.plist
```

## Membership & Synthetic Monitoring

- Manage membership via the private control socket on the active owner as its service user. On Linux use
  `leynetd --config /etc/leynet/owner/config.json status|invite|cancel|member|remove`.
  On macOS use `--config /usr/local/etc/leynet/owner.json`.
- Scrape `/metrics` on the loopback health port with `job="leynet"` and evaluate
  `alerts.yml`. Run `promtool test rules alerts.test.yml` to test the rules.
- For the alert tests and probe, use the archive root or `infra/monitoring/`
  in a checkout. Replace the example hostname to probe your switch without
  enrolling a device.

```sh
python3 -I probe.py meet.example.org
```
