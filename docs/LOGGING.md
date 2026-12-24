# Logging and diagnostics

Reverse Proxy Manager uses several log destinations because the Web application,
the web server and Certbot are separate processes. There is no single combined
log file.

## Quick triage

These commands cover most incidents:

```bash
# Web application startup, exceptions and API access
sudo journalctl -u reverse-proxy-manager -n 200 --no-pager

# Follow Web application logs
sudo journalctl -u reverse-proxy-manager -f

# Startup, reload and configuration errors of the web server in use
sudo journalctl -u haproxy -n 200 --no-pager
sudo journalctl -u reverse-proxy-nginx -n 200 --no-pager
sudo journalctl -u reverse-proxy-caddy -n 200 --no-pager

# Follow proxied HTTP/TCP traffic of HAProxy
# (for nginx and Caddy open the Requests page)
sudo tail -F /var/log/haproxy.log

# Authentication and account-security events
sudo reverse-proxy-managerctl audit list --limit 100

# Certificate issuance and renewal details
sudo tail -n 200 /var/log/letsencrypt/letsencrypt.log
```

## Log map

| Component | Primary destination | Contains |
| --- | --- | --- |
| Reverse Proxy Manager / Uvicorn | systemd journal, unit `reverse-proxy-manager` | Startup, shutdown, Python exceptions, API method/path/status, ACME mini-server output |
| HAProxy service lifecycle | systemd journal, unit `haproxy` | Start/reload failures, parser errors, service crashes |
| HAProxy traffic | `/var/log/haproxy.log` when rsyslog HAProxy routing is installed | HTTP/TCP connections, frontend/backend/server selection, timings, status and termination flags |
| nginx or Caddy | systemd journal, unit `reverse-proxy-nginx` or `reverse-proxy-caddy` | Start/reload failures, warnings and errors; no requests |
| nginx for UDP beside HAProxy | systemd journal, unit `reverse-proxy-udp` | The same |
| Remote Desktop by name | systemd journal, unit `reverse-proxy-rdp` | Errors of the program that reads the requested name |
| Requests of any server | **Requests** page, memory of the manager only | The last 5000 requests and connections |
| Authentication audit | SQLite `security_events`; read with `reverse-proxy-managerctl audit list` | Login, logout, password, profile, unlock and session-revocation events |
| Certbot | `/var/log/letsencrypt/letsencrypt.log` and journal unit `certbot` | ACME orders, challenges, renewal and certificate errors |
| Installer | Interactive terminal; failures may also be visible in the invoking shell or automation log | Package installation, backup path, service health check |

## Reverse Proxy Manager journal

The systemd unit sends stdout and stderr to journald. Uvicorn's normal access
log records the client address, HTTP method, path and response status.

Useful views:

```bash
sudo systemctl status reverse-proxy-manager --no-pager
sudo journalctl -u reverse-proxy-manager -f
sudo journalctl -u reverse-proxy-manager -n 200 --no-pager
sudo journalctl -u reverse-proxy-manager --since today --no-pager
sudo journalctl -u reverse-proxy-manager --since "30 minutes ago" --no-pager
sudo journalctl -u reverse-proxy-manager -p warning --since today --no-pager
sudo journalctl -u reverse-proxy-manager -o short-iso-precise --since today
```

Common filters:

```bash
sudo journalctl -u reverse-proxy-manager --since today --no-pager |
  grep -E 'POST /api/(changes|config)/apply'

sudo journalctl -u reverse-proxy-manager --since today --no-pager |
  grep -E ' 4[0-9]{2} | 5[0-9]{2} '
```

The access log confirms that an API endpoint was called and records its status.
It does not currently form a full configuration-change audit trail: it does not
store the before/after object diff or the authenticated username for every
frontend/backend edit. The **Journal** on the **Changes** page lists when a
configuration was applied or rolled back. Authentication actions have the
separate durable audit described below.

After a failed start:

```bash
sudo systemctl status reverse-proxy-manager --no-pager -l
sudo journalctl -u reverse-proxy-manager -b -n 200 --no-pager
sudo systemctl cat reverse-proxy-manager
sudo cat /etc/default/reverse-proxy-manager
```

Do not publish `/etc/default/reverse-proxy-manager` without reviewing it for
environment-specific values.

## Authentication security-event log

Security events are stored in:

```text
/opt/reverse-proxy-manager/data/reverse_proxy_manager.db
```

Use the CLI instead of opening the live SQLite database:

```bash
sudo reverse-proxy-managerctl audit list
sudo reverse-proxy-managerctl audit list --username admin --limit 200
sudo reverse-proxy-managerctl audit list --event login_failed --verbose
sudo reverse-proxy-managerctl audit list --json | jq .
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

This section applies while HAProxy is the web server in use. Reverse Proxy
Manager generates:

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

## nginx and Caddy logs

nginx and Caddy write warnings and errors to the journal of their own services:

```bash
sudo systemctl status reverse-proxy-nginx --no-pager
sudo journalctl -u reverse-proxy-nginx -b -n 200 --no-pager
sudo systemctl status reverse-proxy-caddy --no-pager
sudo journalctl -u reverse-proxy-caddy -b -n 200 --no-pager
```

They send their access log only to the manager, which shows it on the
**Requests** page and keeps it in memory. There is no request log on disk.

Validate the live configuration without applying or reloading it:

```bash
sudo nginx -t -c /etc/reverse-proxy-manager/nginx/active.conf
sudo -u reverse-proxy-caddy /usr/local/lib/reverse-proxy-manager/caddy \
  validate --config /etc/reverse-proxy-manager/caddy/active.json
```

What the files in `/etc/reverse-proxy-manager/` are for is described in
[Files and services](SERVERS.md#files-and-services).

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
`reverse-proxy-manager` service on localhost port `8402`; its errors therefore
appear in the manager journal. The web server sees these requests first, so they
are also on the **Requests** page and, with HAProxy, in `/var/log/haproxy.log`.

For an external HTTP-01 passthrough target, the web server logs only its own
forwarding connection. The remote ACME server has its own certificate-client and
Web server logs.

## Configuration, database and backups are not logs

These paths are frequently useful during diagnosis but should not be confused
with append-only logs:

| Path | Purpose |
| --- | --- |
| `/etc/haproxy/haproxy.cfg` | Currently applied configuration of HAProxy |
| `/etc/reverse-proxy-manager/` | The same for nginx and Caddy, and for UDP beside HAProxy |
| `/opt/reverse-proxy-manager/data/reverse_proxy_manager.db` | Desired configuration, users, sessions and security events |
| `/opt/reverse-proxy-manager/data/backups/` | Automatic live-config backups made before apply |
| `/opt/reverse-proxy-manager/data/certs/` | Manager-prepared certificate material |
| `/opt/reverse-proxy-manager/data/certs/crt-lists/` | Immutable generated certificate lists, only used by HAProxy |
| `/etc/letsencrypt/` | Certbot accounts, renewal definitions and certificates |
| `/var/www/acme/.well-known/acme-challenge/` | Local HTTP-01 challenge webroot |

Frontend/backend edits change desired state in SQLite. They do not change the
live file or reload the web server until Apply is selected.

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
sudo journalctl -u reverse-proxy-manager \
  --since "2026-07-30 10:00:00" \
  --until "2026-07-30 11:00:00" \
  -o short-iso-precise > reverse-proxy-manager-incident.log
```

Review exported files before sharing them: access logs may contain IP
addresses, domain names, URL paths and User-Agent strings.

## Update diagnostics

An update preserves `/opt/reverse-proxy-manager/data/`, creates a pre-update
backup under `/var/backups/reverse-proxy-manager/`, and preserves existing
entries in `/etc/default/reverse-proxy-manager` while replacing only `PORT` and
`RPM_TLS`.

If anything fails after the backup was made, or the new version does not answer
within 30 seconds, the installer prints the service log, puts the previous
files, Python environment, database and settings back and starts them. Before
that point the running version is not touched.

The installer prints the exact pre-update backup directory. To find recent
backups later:

```bash
sudo find /var/backups/reverse-proxy-manager \
  -maxdepth 1 \
  -type d \
  -name 'pre-update-*' \
  -printf '%TY-%Tm-%Td %TH:%TM  %p\n' |
  sort -r |
  head
```

If an update fails, inspect the invoking terminal first and then:

```bash
sudo systemctl status reverse-proxy-manager --no-pager -l
sudo journalctl -u reverse-proxy-manager -n 200 --no-pager
```

Each pre-update directory contains:

- `project.tar.gz`: the program and `data/`, without the Python environment;
- `reverse_proxy_manager.db`: a consistent copy of the database;
- `environment`: the former `/etc/default/reverse-proxy-manager`.

To return to such a version later, unpack it and install it like any other
source, then put its database back:

```bash
BACKUP=/var/backups/reverse-proxy-manager/pre-update-…   # the directory to return to
sudo mkdir /root/rpm-previous
sudo tar -xzf "$BACKUP/project.tar.gz" -C /root/rpm-previous --exclude=./data
sudo bash /root/rpm-previous/install.sh --non-interactive --yes
sudo systemctl stop reverse-proxy-manager
sudo install -o reverse-proxy-manager -g reverse-proxy-manager -m 0600 \
  "$BACKUP/reverse_proxy_manager.db" /opt/reverse-proxy-manager/data/reverse_proxy_manager.db
sudo systemctl start reverse-proxy-manager
```

Backups are never deleted automatically. Remove directories you no longer need.

## Minimal incident bundle

The following read-only commands provide a useful first diagnostic snapshot:

```bash
sudo reverse-proxy-managerctl server status
sudo systemctl status reverse-proxy-manager --no-pager
sudo journalctl -u reverse-proxy-manager -b -n 300 --no-pager
sudo tail -n 300 /var/log/letsencrypt/letsencrypt.log
sudo reverse-proxy-managerctl audit list --limit 200 --json
```

`server status` marks the web server in use. Add its part:

```bash
# HAProxy
sudo systemctl status haproxy reverse-proxy-udp rsyslog --no-pager
sudo journalctl -u haproxy -u reverse-proxy-udp -b -n 300 --no-pager
sudo tail -n 300 /var/log/haproxy.log
sudo haproxy -c -f /etc/haproxy/haproxy.cfg

# nginx
sudo systemctl status reverse-proxy-nginx --no-pager
sudo journalctl -u reverse-proxy-nginx -b -n 300 --no-pager

# Caddy
sudo systemctl status reverse-proxy-caddy --no-pager
sudo journalctl -u reverse-proxy-caddy -b -n 300 --no-pager

# Remote desktops by name, with any server
sudo journalctl -u reverse-proxy-rdp -b -n 300 --no-pager
```

Before posting such a bundle publicly, remove public IP addresses, internal
hostnames, domains, certificate account data and other environment-specific
identifiers.
