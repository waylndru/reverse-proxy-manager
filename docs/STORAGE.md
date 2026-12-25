# Storage and backups

Reverse Proxy Manager separates desired state, the currently applied
configuration of the web server, configuration backups, certificate material and
installer backups. Saving an object in the UI changes desired state only. The
web server is changed only by **Apply**, in the menu or on the **Changes** page.

## Paths and ownership

| Path | Purpose |
| --- | --- |
| `/opt/reverse-proxy-manager/data/reverse_proxy_manager.db` | Desired configuration, settings, accounts, sessions and security events |
| `/etc/haproxy/haproxy.cfg` | Currently applied configuration of HAProxy |
| `/etc/reverse-proxy-manager/` | The same for [nginx and Caddy, and for UDP beside HAProxy](SERVERS.md#files-and-services) |
| `/opt/reverse-proxy-manager/data/backups/` | Live-config snapshot made immediately before each successful Apply operation |
| `/opt/reverse-proxy-manager/data/certs/` | Managed certificate and combined PEM files |
| `/opt/reverse-proxy-manager/data/certs/crt-lists/` | Generated immutable certificate lists, only used by HAProxy |
| `/opt/reverse-proxy-manager/data/applied/` | State that produced the currently applied configuration |
| `/opt/reverse-proxy-manager/data/metrics.db` | History of figures and the journal of events |
| `/opt/reverse-proxy-manager/data/pending.json` | Change waiting for confirmation, if any |
| `/opt/reverse-proxy-manager/data/applying.json` | Exists only while a configuration is being installed |
| `/opt/reverse-proxy-manager/data/portal/` | Key that signs the passes of the sign-in page |
| `/opt/reverse-proxy-manager/data/tls/` | Self-signed certificate of the Web UI |
| `/var/backups/reverse-proxy-manager/` | Full pre-update/pre-maintenance backups made by the installer or administrator |

The Web service is unprivileged. Writes to the live configuration and service
control go through the root-owned allowlist helper.

## After a crash or a power failure

The manager marks on the disk that it is installing a configuration or changing
the web server. If it finds such a mark when it starts, the work was cut off,
and it brings back the configuration that worked before. The prepared edits stay
on the **Changes** page. A rollback that fails, for example because the disk is
full, is repeated until it succeeds, or until you press **Keep it**.

A damaged `metrics.db` is renamed to `metrics.db.damaged` and a new one begins.
A damaged, emptied or missing main database is not replaced: the manager does
not start, the sites keep working, and
`journalctl -u reverse-proxy-manager` says where to find a copy.

## Certificate directories

Every uploaded, self-signed or Let's Encrypt certificate is stored in its own
directory under `data/certs/` (`<domain-slug>-<16-hex-suffix>/` for files
created by the manager, a random 32-hex key directory for Let's Encrypt
issuance). Two certificates for the same domain therefore never share
`fullchain.pem`, `privkey.pem` or `combined.pem`, and deleting one certificate
cannot remove files still referenced by another.

The certificates of this manager are listed in
`/etc/letsencrypt/reverse-proxy-manager/lineages/`, where only root can write.
Other certificates of Certbot on the same machine are never copied or deleted.
The Certbot deploy hook reuses that
key after renewal, so the files exchanged for an existing certificate stay in
the same directory. Every issued certificate has a lineage of its own, so
requesting a second certificate for a domain does not stop the renewal of the
first. Certificates issued before storage keys were introduced remain in
`data/certs/<domain>/` and are renewed there.

## Configuration backup retention

**Settings, Web server, Earlier configurations to keep** controls how many
configuration backups are retained. The default is `50`; accepted values are `5`
through `500`. Lowering the limit prunes the oldest excess snapshots
immediately. Apply also enforces the selected limit after creating its new
backup.

Backup names contain the web server and a UTC timestamp with microseconds:

```text
haproxy_YYYYMMDD_HHMMSS_microseconds.cfg
nginx_YYYYMMDD_HHMMSS_microseconds.conf
caddy_YYYYMMDD_HHMMSS_microseconds.json
```

The limit counts the backups of all three servers together.

Ordering and pruning use this filename timestamp, not filesystem modification
time. This matters when a backup has been copied or restored while preserving an
old `mtime`. The **Changes** page offers the twelve newest under **Earlier
configurations**; the API lists all of them at `/api/backups` and their count
and size at `/api/settings`.

## Restore points

Every backup is a restore point and consists of three parts sharing one
timestamp, here for HAProxy:

```text
/opt/reverse-proxy-manager/data/backups/haproxy_YYYYMMDD_HHMMSS_microseconds.cfg
/opt/reverse-proxy-manager/data/backups/haproxy_YYYYMMDD_HHMMSS_microseconds.state.json
/opt/reverse-proxy-manager/data/backups/haproxy_YYYYMMDD_HHMMSS_microseconds.certs/
```

- The first file (`.cfg`, `.conf` or `.json`) is the live configuration as it
  was before the Apply.
- `.state.json` is the state **that produced this configuration**, not the edits
  being applied. It is recorded in `data/applied/` when a configuration is
  applied and moved to the backup when that configuration is replaced. It covers
  the tables (`frontends`, `backends`, `servers`, `routing_rules`,
  `passthrough_routes`, `certificates`, `certificate_sets`,
  `certificate_set_certificates`, `frontend_certificates`, `dns_providers`,
  `global_config`). Accounts, sessions and security events are not included and
  are never rolled back.
- `.certs/` holds the combined PEM files referenced by the certificate rows of
  the snapshot.

The state includes the chosen web server, so a restore point brings back the
server it was made with.

Restoring a restore point writes the certificate files back to their managed
paths, replaces the configuration tables in a single transaction, regenerates
the configuration from the restored rows and applies it through the privileged
helper. The next Apply therefore keeps the restored state instead of overwriting
it. If the web server rejects the result, the database and certificate files are
rolled back. A certificate renewed after the backup was made is kept: an older
copy never replaces a newer valid one.

Some backups have no usable state: those created by older releases (their
snapshots described the wrong configuration) and those of a live file that was
changed outside the manager. A restore of such a backup is refused with `409`
unless the caller explicitly confirms a temporary config-only restore
(`allow_config_only=true`). That mode installs the exact config file, does not
change the database, and the next Apply overwrites it.

## Copies on another machine

**Settings, Copies** sends an encrypted copy to WebDAV (Nextcloud and most NAS)
or SFTP every night and deletes the oldest above the chosen number. For SFTP,
add the key shown there to `authorized_keys` of the receiving account. The same
page downloads a copy at once.

A copy holds the database, certificates with their private keys, the applied
state and the signing key of the sign-in page. It has no history of figures, no
journal of events, no request log, no earlier configurations and no SFTP key: a
new server gets a key of its own, so add that one to `authorized_keys`.

**Write the passphrase down somewhere else.** It is stored on this server so the
nightly copy can run, and without it a copy cannot be opened.

To move to a new server, install the manager there and run:

```bash
sudo reverse-proxy-managerctl copy restore reverse-proxy-manager-20260101-030000.tar.gz.enc
```

Then sign in and apply the configuration. If the old server ran nginx or Caddy,
install it first under **Settings, Web server**. Certbot's own files are not included:
certificates work at once, but request Let’s Encrypt certificates again so that
they are renewed on the new server.

The file is a plain OpenSSL container, so it opens without the manager too:

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -in COPY.tar.gz.enc | tar xz
```

## Immutable certificate lists

Only HAProxy uses such lists. nginx and Caddy have the certificates of a set in
their configuration itself. With HAProxy a named certificate set produces:

```text
/opt/reverse-proxy-manager/data/certs/crt-lists/set-<set-id>-<sha256-prefix>.txt
```

The hash is derived from the ordered list contents. The default certificate is
first; remaining certificates have deterministic order. The file is created
atomically and is never rewritten with different content.

After Apply, restore or a retention change, garbage collection scans:

1. the candidate configuration involved in the operation;
2. `/etc/haproxy/haproxy.cfg`;
3. every retained file in `data/backups/`.

A generated `crt-list` is deleted only when none of those configurations
references it. Therefore a retained configuration backup also retains its
matching certificate-list version. Certificate PEM files themselves are not
configuration backups and remain governed by certificate deletion safeguards.

Backups created by older releases may reference the earlier mutable
`frontend-<id>.txt` format. Those referenced files are preserved, but a
historical backup made before immutable lists were introduced cannot recover
older list contents that had already been overwritten at that time.

## Installer and maintenance backups

`/var/backups/reverse-proxy-manager/` is intentionally separate from Apply
backups. The installer creates a timestamped full backup before updating the
installed application and preserves `data/`. These maintenance backups are not
affected by the UI configuration-backup limit and are not automatically pruned.
Review and archive or remove them according to the host's operational policy.

Useful inspection commands:

```bash
sudo du -sh /opt/reverse-proxy-manager/data/backups
sudo find /opt/reverse-proxy-manager/data/backups -maxdepth 1 -type f -printf '%f\n' | sort
sudo du -sh /opt/reverse-proxy-manager/data/certs/crt-lists
sudo grep -RhoE 'crt-list[[:space:]]+[^[:space:]]+' \
  /etc/haproxy/haproxy.cfg /opt/reverse-proxy-manager/data/backups
sudo du -sh /var/backups/reverse-proxy-manager
sudo find /var/backups/reverse-proxy-manager -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort
```

Do not edit or delete individual generated list files while HAProxy or a
retained backup references them. Use the manager's retention setting and
normal Apply/restore lifecycle so garbage collection can make the decision.
