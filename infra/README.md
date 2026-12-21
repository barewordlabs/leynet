# Operating LeyNet

A `/v1/meet` switch matches outbound connections and forwards opaque `LNM1` /
`LNJ1` traffic without decrypting application payloads. Source buckets, registration
fields and public frame headers are visible to the switch.
Multiple applications can safely share one switch using distinct 8-byte
`app_domain` namespaces (`SHA-256(namespace)[..8]`).

A resident group owner decides who belongs and which connections it forwards.
They are separate services: run the owner only on machines trusted by the group.
For a zero-ops serverless meeting point backed by Cloudflare Workers + SQLite
Durable Objects, see [cloudflare/README.md](cloudflare/README.md).

## Prepare the service

Paths below are relative to `infra/` in a checkout. In a release archive the
files are at the archive root. Use the included service definition and owner
template for that platform. Run the commands with the corresponding service
account and permissions. Install `leynetd` at `/usr/local/libexec/leynetd`.

### PostgreSQL

Create a database and dedicated LOGIN roles `leynet_owner` and `leynet_relay`.
Neither service role may own the database or table, be a superuser, or have
`BYPASSRLS`. Connect as the schema administrator to that database. Run once,
substituting the role and cluster names from your configuration.

```sh
psql -X -v ON_ERROR_STOP=1 -f postgres/schema.sql
psql -X -v ON_ERROR_STOP=1 -v owner_user=leynet_owner -v owner_cluster=field \
  -v relay_user=leynet_relay -v relay_cluster=meet-us -f postgres/access.sql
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

- Put the respective database password in `database.password_file` using
  your secret manager. The daemon accepts one trailing newline.
- For a **new** owner cluster, create `service.key_file` once from 32 random
  binary bytes. As the owner account, in the private credentials directory,
  run the command below. Exclusive creation protects an existing key.
  Back it up separately from PostgreSQL and provision the same key on every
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

### Linux with systemd

Create separate `leynet-owner` and `leynet-relay` accounts and groups.
Install `systemd/leynet@.service` in `/etc/systemd/system/`. Copy
`systemd/owner.json` and `systemd/relay.json` to the appropriate
`/etc/leynet/<role>/config.json`. Credentials live in those same directories.
The unit creates each private runtime directory and runs `check` before serving.

```sh
sudo systemctl daemon-reload
sudo -u leynet-relay /usr/local/libexec/leynetd --config /etc/leynet/relay/config.json init
sudo systemctl enable --now leynet@relay
sudo -u leynet-owner /usr/local/libexec/leynetd --config /etc/leynet/owner/config.json init --name "Field lab" --meeting meet.example.org
sudo systemctl enable --now leynet@owner
```

### macOS owner with launchd

Create the `_leynetowner` service account and group. Copy `launchd/owner.json`
to `/usr/local/etc/leynet/owner.json`. Set up the credentials in
`/usr/local/etc/leynet/owner/` and the control socket directory
`/usr/local/var/leynet/owner/`, both owned by `_leynetowner` with mode `0700`.
Install `launchd/dev.leynet.owner.plist` in `/Library/LaunchDaemons/` as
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
  `monitoring/alerts.yml` (verified via `monitoring/alerts.test.yml`).
- Probe any public switch without enrolling a device:

```sh
python3 -I monitoring/probe.py meet.example.org
```
