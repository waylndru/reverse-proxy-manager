# Logging and diagnostics

Reverse Proxy Manager uses several log destinations because the Web application,
HAProxy and Certbot are separate processes. There is no single combined log
file.

## Quick triage

These commands cover most incidents:

```bash
# Web application startup, exceptions and API access
sudo journalctl -u haproxy-manager -n 200 --no-pager

# Follow Web application logs
sudo journalctl -u haproxy-manager -f

# HAProxy process startup, reload and configuration errors
sudo journalctl -u haproxy -n 200 --no-pager

# Follow proxied HTTP/TCP traffic
sudo tail -F /var/log/haproxy.log

# Authentication and account-security events
sudo haproxy-managerctl audit list --limit 100

# Certificate issuance and renewal details
sudo tail -n 200 /var/log/letsencrypt/letsencrypt.log
```

## Log map

| Component | Primary destination | Contains |
| --- | --- | --- |
| Reverse Proxy Manager / Uvicorn | systemd journal, unit `haproxy-manager` | Startup, shutdown, Python exceptions, API method/path/status, ACME mini-server output |
| HAProxy service lifecycle | systemd journal, unit `haproxy` | Start/reload failures, parser errors, service crashes |
| HAProxy traffic | `/var/log/haproxy.log` when rsyslog HAProxy routing is installed | HTTP/TCP connections, frontend/backend/server selection, timings, status and termination flags |
| Authentication audit | SQLite `security_events`; read with `haproxy-managerctl audit list` | Login, logout, password, profile, unlock and session-revocation events |
| Certbot | `/var/log/letsencrypt/letsencrypt.log` and journal unit `certbot` | ACME orders, challenges, renewal and certificate errors |
| Installer | Interactive terminal; failures may also be visible in the invoking shell or automation log | Package installation, backup path, service health check |

## Reverse Proxy Manager journal

The systemd unit sends stdout and stderr to journald. Uvicorn's normal access
log records the client address, HTTP method, path and response status.

Useful views:

```bash
sudo systemctl status haproxy-manager --no-pager
sudo journalctl -u haproxy-manager -f
sudo journalctl -u haproxy-manager -n 200 --no-pager
sudo journalctl -u haproxy-manager --since today --no-pager
sudo journalctl -u haproxy-manager --since "30 minutes ago" --no-pager
sudo journalctl -u haproxy-manager -p warning --since today --no-pager
sudo journalctl -u haproxy-manager -o short-iso-precise --since today
```

Common filters:

```bash
sudo journalctl -u haproxy-manager --since today --no-pager |
  grep -E 'POST /api/config/(apply|apply-and-reload)'

sudo journalctl -u haproxy-manager --since today --no-pager |
  grep -E ' 4[0-9]{2} | 5[0-9]{2} '
```

The access log confirms that an API endpoint was called and records its status.
It does not currently form a full configuration-change audit trail: it does
not store the before/after object diff or the authenticated username for every
frontend/backend edit. Authentication actions have the separate durable audit
described below.

After a failed start:

```bash
sudo systemctl status haproxy-manager --no-pager -l
sudo journalctl -u haproxy-manager -b -n 200 --no-pager
sudo systemctl cat haproxy-manager
sudo cat /etc/default/haproxy-manager
```

Do not publish `/etc/default/haproxy-manager` without reviewing it for
environment-specific values.

## Authentication security-event log

Security events are stored in:

```text
/opt/haproxy-manager/data/haproxy_manager.db
```

Use the CLI instead of opening the live SQLite database:

```bash
sudo haproxy-managerctl audit list
sudo haproxy-managerctl audit list --username admin --limit 200
sudo haproxy-managerctl audit list --event login_failed --verbose
sudo haproxy-managerctl audit list --json | jq .
```

Events include their UTC timestamp, event type, username, source IP and
event-specific details. `--verbose` additionally includes the recorded
User-Agent.

The security-event log never contains plaintext passwords, session tokens or
CSRF tokens. Treat IP addresses and User-Agent strings as potentially
sensitive personal data when exporting logs.

For the event catalogue and lock behavior, see
[Authentication and account recovery](AUTHENTICATION.md).

## HAProxy service and traffic logs

Reverse Proxy Manager generates:

```text
global
    log /dev/log local0
    log /dev/log local1 notice

defaults
    log global
```

Managed HTTP frontends use `option httplog`; TCP and TLS passthrough listeners
use `option tcplog`.

On Debian and Ubuntu, the HAProxy package normally installs rsyslog routing in
`/etc/rsyslog.d/49-haproxy.conf`, which writes traffic to:

```text
/var/log/haproxy.log
```

Follow traffic:

```bash
sudo tail -F /var/log/haproxy.log
sudo grep 'front-80' /var/log/haproxy.log | tail -n 100
sudo grep '<NOSRV>' /var/log/haproxy.log | tail -n 100
```

Inspect process lifecycle and reload failures separately:

```bash
sudo systemctl status haproxy --no-pager
sudo journalctl -u haproxy -f
sudo journalctl -u haproxy -b -n 200 --no-pager
```

Validate the live configuration without applying or reloading it:

```bash
sudo haproxy -c -f /etc/haproxy/haproxy.cfg
```

If `/var/log/haproxy.log` is absent or empty:

```bash
sudo grep -nE '^[[:space:]]*log ' /etc/haproxy/haproxy.cfg
sudo cat /etc/rsyslog.d/49-haproxy.conf
sudo systemctl status rsyslog --no-pager
sudo journalctl -u rsyslog -n 100 --no-pager
sudo ls -l /var/lib/haproxy/dev/log
```

Package defaults commonly rotate `/var/log/haproxy.log` daily, retain seven
rotations and compress older files. Verify the actual host policy:

```bash
sudo cat /etc/logrotate.d/haproxy
sudo ls -lh /var/log/haproxy.log*
```

## Certbot and ACME

Certbot's detailed log is:

```text
/var/log/letsencrypt/letsencrypt.log
```

Useful commands:

```bash
sudo tail -F /var/log/letsencrypt/letsencrypt.log
sudo journalctl -u certbot -n 200 --no-pager
sudo systemctl status certbot.timer --no-pager
sudo systemctl list-timers certbot.timer
sudo certbot certificates
```

Reverse Proxy Manager's local HTTP-01 mini-server runs inside the
`haproxy-manager` service on localhost port `8402`; its errors therefore appear
in the manager journal. Requests that reach HAProxy first appear in
`/var/log/haproxy.log`.

For an external HTTP-01 passthrough target, HAProxy logs only its own forwarding
connection. The remote ACME server has its own certificate-client and Web
server logs.

## Configuration, database and backups are not logs

These paths are frequently useful during diagnosis but should not be confused
with append-only logs:

| Path | Purpose |
| --- | --- |
| `/etc/haproxy/haproxy.cfg` | Currently applied HAProxy configuration |
| `/opt/haproxy-manager/data/haproxy_manager.db` | Desired configuration, users, sessions and security events |
| `/opt/haproxy-manager/data/backups/` | Automatic live-config backups made before apply |
| `/opt/haproxy-manager/data/certs/` | Manager-prepared certificate material |
| `/opt/haproxy-manager/data/certs/crt-lists/` | Immutable generated certificate-list versions referenced by live/backup configs |
| `/etc/letsencrypt/` | Certbot accounts, renewal definitions and certificates |
| `/var/www/acme/.well-known/acme-challenge/` | Local HTTP-01 challenge webroot |

Frontend/backend edits change desired state in SQLite. They do not change the
live file or reload HAProxy until Apply is selected.

Retention and restore behavior are documented in
[Storage and backups](STORAGE.md).

## Journal retention

Journald retention is controlled by the host's
`/etc/systemd/journald.conf` and available disk space. Inspect current usage
and effective configuration:

```bash
journalctl --disk-usage
sudo systemd-analyze cat-config systemd/journald.conf
```

Do not assume journal history is permanent. Export incident data before the
host's retention window removes it:

```bash
sudo journalctl -u haproxy-manager \
  --since "2026-07-30 10:00:00" \
  --until "2026-07-30 11:00:00" \
  -o short-iso-precise > haproxy-manager-incident.log
```

Review exported files before sharing them: access logs may contain IP
addresses, domain names, URL paths and User-Agent strings.

## Update diagnostics

An update preserves `/opt/haproxy-manager/data/`, creates a pre-update backup
under `/var/backups/haproxy-manager/`, and preserves existing entries in
`/etc/default/haproxy-manager` while replacing only `PORT` and `HPM_TLS`.

If anything fails after the backup was made, or the new version does not answer
within 30 seconds, the installer prints the service log, puts the previous
files, Python environment, database and settings back and starts them. Before
that point the running version is not touched.

The installer prints the exact pre-update backup directory. To find recent
backups later:

```bash
sudo find /var/backups/haproxy-manager \
  -maxdepth 1 \
  -type d \
  -name 'pre-update-*' \
  -printf '%TY-%Tm-%Td %TH:%TM  %p\n' |
  sort -r |
  head
```

If an update fails, inspect the invoking terminal first and then:

```bash
sudo systemctl status haproxy-manager --no-pager -l
sudo journalctl -u haproxy-manager -n 200 --no-pager
```

Each pre-update directory contains:

- `project.tar.gz`: the program and `data/`, without the Python environment;
- `haproxy_manager.db`: a consistent copy of the database;
- `environment`: the former `/etc/default/haproxy-manager`.

To return to such a version later, unpack it and install it like any other
source, then put its database back:

```bash
BACKUP=/var/backups/haproxy-manager/pre-update-…   # the directory to return to
sudo mkdir /root/hpm-previous
sudo tar -xzf "$BACKUP/project.tar.gz" -C /root/hpm-previous --exclude=./data
sudo bash /root/hpm-previous/install.sh --non-interactive --yes
sudo systemctl stop haproxy-manager
sudo install -o haproxy-manager -g haproxy-manager -m 0600 \
  "$BACKUP/haproxy_manager.db" /opt/haproxy-manager/data/haproxy_manager.db
sudo systemctl start haproxy-manager
```

Backups are never deleted automatically. Remove directories you no longer need.

## Minimal incident bundle

The following read-only commands provide a useful first diagnostic snapshot:

```bash
sudo systemctl status haproxy-manager haproxy rsyslog --no-pager
sudo journalctl -u haproxy-manager -b -n 300 --no-pager
sudo journalctl -u haproxy -b -n 300 --no-pager
sudo tail -n 300 /var/log/haproxy.log
sudo tail -n 300 /var/log/letsencrypt/letsencrypt.log
sudo haproxy-managerctl audit list --limit 200 --json
sudo haproxy -c -f /etc/haproxy/haproxy.cfg
```

Before posting such a bundle publicly, remove public IP addresses, internal
hostnames, domains, certificate account data and other environment-specific
identifiers.
