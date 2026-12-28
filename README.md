# Reverse Proxy Manager

A control room for HAProxy, nginx or Caddy, drawn as a transit map. Every
service is a line, every host name a stop, and the trains are real requests. It
publishes a service in one form, turns scanners away, signs people in once for
all services, and puts the previous configuration back by itself when a change
breaks a site.

![Map: entry points, addresses, services and servers](docs/images/overview.png)

Set your services up once and run them on the web server you like. Changing it
later is a change like any other: reviewed, checked on every site, undone by
itself if something breaks.

The interface is in English and Russian, has light and dark themes and works on
a phone.

## What it does

### Shows what is going on

- **Live map.** Entry points, host names, services and servers. A train runs
  for every request; a line that stops answering is named in the headline.
- **Look back.** Drag the bar under the map, or press play, to see any moment of
  the last day: what was busy and what did not work.
- **Honest state.** Every site is opened the way a visitor does it once a
  minute. An open port with an application that only returns errors is not
  "working", and a service that became slower than usual is reported.
- **History.** Requests, errors, traffic and response time for up to 30 days,
  and daily availability of every service.
- **Requests.** A live access log with filters, top clients, pages and errors.
  It is kept in memory only and never stores query strings.
- **Needs attention.** Finds rules that can never match, host names without a
  certificate, expiring certificates, services nobody checks, and more.
- **Status page** on its own address for the people who use your services.

![A service: its addresses, servers and history](docs/images/service.png)

### Protects

- **Scanners are turned away** at the entrance after a few suspicious requests.
  Block or let in any address with one click.
- **One sign-in for all services.** People sign in once and open what you
  allowed them.
- **Per service**: allowed networks, password at the door, request rate limit,
  maintenance page, security headers, compression.
- **Second factor** for the manager itself, with recovery codes.

![Protection: who is turned away and why](docs/images/protection.png)

### Changes things safely

- **Review.** Every edit waits on the **Changes** page, in words and as a diff
  of the configuration file.
- **Site check with automatic undo.** All published sites are requested before
  and after applying. If one that worked stops answering, the previous
  configuration returns at once.
- **Confirm or revert.** Optionally the change is also undone unless you confirm
  it in time, in case it cut off your own access.
- **Restore points.** Any earlier configuration comes back with one click.
- **Encrypted copies** every night to WebDAV or SFTP, restored with one command.

![Reviewing changes before applying them](docs/images/changes.png)

### Manages HAProxy, nginx and Caddy

![Choosing, updating and changing the web server](docs/images/server.png)

- **One setup, three servers.** Install, update and change the web server from
  the browser. TCP, UDP, HTTP/3, SNI routing and TLS passthrough work on all of
  them. See [what differs](docs/SERVERS.md).
- **Publish a service**: enter where it runs and its public address, or let the
  manager **find applications in your network** and pick one.
- **Containers.** Applications in Docker are offered by themselves, are followed
  when their address changes, and can [publish themselves](docs/CONTAINERS.md)
  with a label in the Compose file.
- **Moving in.** An nginx, Caddy or HAProxy that is here already is found and read
  with all its included files. Its sites come over with one click, from a
  container (Nginx Proxy Manager too) or from the system.
  [How it works](docs/MOVING.md)
- **Several servers in one manager.** Connect another server with a one-time code
  and work with all of them in one place. Each keeps running by itself.
  [How it works](docs/NODES.md)
- **Servers**: load balancing, health checks, sticky visitors, draining and
  stopping a server at once.
- **Entry points**: HTTP, TCP and UDP, HTTP/3, ordered rules by host, path, host
  with path, or SNI, and TLS passthrough for selected names on a shared port.
- **Remote desktops by name**: any number of Windows computers behind one port
  3389. `pc.example.com` and `server.example.com` open different machines,
  signing in (NLA) and certificates stay untouched.
  [How it works](docs/SERVERS.md#remote-desktops-by-name)
- **Certificates**: Let’s Encrypt over HTTP-01 or DNS-01 (Cloudflare, Hostinger), wildcards,
  uploads, sets for one port, automatic renewal.
- **Route check**: enter an address and see which rule, service and server get
  the request, and what the web server answers.
- **DNS records**: a newly published name gets its record at Cloudflare or Hostinger by
  itself. [How it works](docs/CERTIFICATES.md#dns-records)
- **AI assistants**: Claude and other programs that speak MCP look after the
  server with you. Ask from your phone why a site does not open, or have a new
  one published. You decide per key whether they may only look, prepare changes,
  or apply them on trial. [How to connect](docs/ASSISTANTS.md)
- **Telegram bot**: messages about trouble, and buttons to keep or undo a
  change, close a service for maintenance or see who is blocked.
- **Import** of an existing `haproxy.cfg`. What has no field is kept in extra
  directives or reported.

<details><summary>More screenshots</summary>

![The map at a past moment](docs/images/look-back.png)
![Dark theme](docs/images/overview-dark.png)
![Services](docs/images/services.png)
![Opening a port for a VPN, a game or DNS](docs/images/port.png)
![Remote desktops behind one port](docs/images/rdp.png)
![Requests](docs/images/requests.png)
![People and what they may open](docs/images/people.png)
![Route check](docs/images/route.png)
![Keys and permissions of AI assistants](docs/images/assistants.png)
![Page with the services open to a visitor](docs/images/visitor.png)
![Status page](docs/images/status.png)

</details>

## Installation

### One-line install

Ubuntu 24.04, Debian 12 and Debian 13 are tested on every change. Any other
Debian-based system with `systemd` and Python 3.10 or newer should work. HAProxy
must be 2.6 or newer; on Ubuntu 22.04, which ships 2.4, start with another
server or a [newer package](https://haproxy.debian.net).

Run:

```bash
curl -fsSL https://raw.githubusercontent.com/waylndru/reverse-proxy-manager/main/bootstrap.sh | sudo bash
```

The installer asks for the Web UI port (default `8888`), shows the selected
settings and asks for confirmation. On a new installation it also creates the
owner account using hidden password input. It installs the application into
`/opt/reverse-proxy-manager`, starts the service, checks `/healthz`, and prints
the URL to open.

For unattended installation:

```bash
curl -fsSL https://raw.githubusercontent.com/waylndru/reverse-proxy-manager/main/bootstrap.sh \
  | sudo bash -s -- --non-interactive --yes --port 8888
```

To start with nginx or Caddy instead of HAProxy, add `--server nginx` or
`--server caddy`.

An unattended installation never generates or prints an administrator
password. Web access remains locked until the owner is created on the server:

```bash
sudo reverse-proxy-managerctl user create
```

Or install from a clone:

```bash
git clone https://github.com/waylndru/reverse-proxy-manager.git
sudo bash reverse-proxy-manager/install.sh
```

If you prefer to inspect the downloaded code before running it:

```bash
curl -fsSLO https://raw.githubusercontent.com/waylndru/reverse-proxy-manager/main/bootstrap.sh
less bootstrap.sh
sudo bash bootstrap.sh
```

The installer will:
1. Download the latest release to a temporary directory
2. Install the system packages that are missing, among them the web server,
   `python3-venv`, `openssl` and `certbot`
3. Create the unprivileged `reverse-proxy-manager` service account
4. Create a Python environment with pinned dependencies
5. Install a root-owned helper that accepts a fixed list of operations
6. Create a hardened systemd service with auto-start
7. Set up the certbot deploy hook for auto-renewal
8. Create the initial owner account or leave unattended installations locked
9. Start the manager and verify its status endpoint

### Updating

The manager looks for a new release twice a day, shows it in the menu and tells
you in Telegram or through the webhook, once per version. It only asks GitHub for
the number of the newest release, sends nothing about your server and installs
nothing by itself. **Settings, Updates** has the command and the switch.

Run the same one-line command again, or `git pull` and `install.sh` in a clone
kept outside `/opt/reverse-proxy-manager`. The port, HTTPS mode, accounts,
services, certificates and history stay as they are.

- The web server keeps running and keeps its configuration, so published sites
  are not interrupted. Only the manager stops for a few seconds, and with it the
  sign-in and status pages it serves. With nginx and Caddy, services behind a
  sign-in or a password do not open during those seconds either.
- The previous version, its database and settings are saved under
  `/var/backups/reverse-proxy-manager/` first. If the new version does not
  start, the installer puts them back by itself.
- Packages that are already installed are not upgraded; that stays with `apt`.
- An installation that still uses plain HTTP keeps doing so in unattended
  updates; pass `--tls` to switch.

Afterwards open **Changes**. When a new version generates a better
configuration, the difference is shown there and waits for **Apply**.

To install a certain release, branch or commit, name it in `RPM_REF`:

```bash
curl -fsSL https://raw.githubusercontent.com/waylndru/reverse-proxy-manager/main/bootstrap.sh \
  | sudo RPM_REF=v4.12.0 bash
```

Going back to an older release this way is not supported, because its database
may be older too. Use the pre-update backup instead, as described in
[Update diagnostics](docs/LOGGING.md#update-diagnostics).

### Running

```bash
# Development
./run.sh

# Production (systemd)
systemctl start reverse-proxy-manager
systemctl status reverse-proxy-manager
journalctl -u reverse-proxy-manager -f
```

Web UI: `https://<server-ip>:8888` (self-signed certificate by default, see
[HTTPS](docs/AUTHENTICATION.md#https))

The development launcher binds to `127.0.0.1` by default and refuses to run as
root. Set `HOST` and `PORT` explicitly when needed.

## First steps

1. Open `https://<server-ip>:8888` and sign in.
2. If a web server works on this machine already, its sites are waiting on the
   map: [take them over](docs/MOVING.md). A `haproxy.cfg` from somewhere else goes
   into **Settings, Moving in**.
3. Edit or publish services. The web server does not know about edits yet.
4. Open **Changes**, review them and press **Apply**.

Live requests and exact rates appear after the first apply, because it adds a
local copy of the access log to the configuration, and with HAProxy a read-only
statistics socket.

## Documentation

- [Several servers in one manager](docs/NODES.md)
- [HAProxy, nginx and Caddy: changing, updating, differences](docs/SERVERS.md)
- [Containers of Docker: following and publishing them](docs/CONTAINERS.md)
- [Moving in from another nginx, Caddy or HAProxy](docs/MOVING.md)
- [Protection, sign-in page and status page](docs/ACCESS.md)
- [AI assistants: connecting Claude, permissions, safety](docs/ASSISTANTS.md)
- [Monitoring, notifications and data kept](docs/MONITORING.md)
- [Authentication and account recovery](docs/AUTHENTICATION.md)
- [Certificates, HTTP-01 and DNS-01](docs/CERTIFICATES.md)
- [Storage, backup retention and restore](docs/STORAGE.md)
- [Logging and diagnostics](docs/LOGGING.md)
- [Command-line reference](docs/CLI.md)

## Mixed TLS passthrough

Passing a host name through (**Entry points**, open an encrypted entry point,
**Pass a host name through**) is for applications that must own and renew their
own certificates, while sharing a public TLS listener with applications
terminated by the web server. Typical targets include Exchange/IIS, a NAS,
another reverse proxy, or a Kubernetes ingress.

For each route choose an existing HTTP frontend with SSL enabled, enter one or
more SNI domains, and configure the target address/port. The manager generates:

```
public :443 TCP/SNI dispatcher
  ├─ selected domains → target :443 without TLS decryption
  └─ all other domains → internal TLS termination → existing HTTP rules
```

Browsers like to reuse a connection for another name covered by the same
certificate. A request for a passed-through name that arrives this way is
answered with `421 Misdirected Request`, and the browser opens a connection of
its own.

With HAProxy and nginx the internal listener uses `127.0.0.1` and a
deterministic private port. It is generated automatically and is not a
user-managed frontend. Caddy does the same inside one listener.

When **Let it issue Let’s Encrypt certificates itself** is enabled, requests
matching both the route domain and `/.well-known/acme-challenge/` are sent to
the configured HTTP target before the manager's own ACME backend. Other requests
and other domains are unaffected.

Safety checks reject duplicate/overlapping exact and wildcard SNI domains,
wildcard HTTP-01 routes, loopback targets, missing port-80 listeners, reserved
proxy-name collisions, and deletion of a frontend still used by Passthrough.

Nothing reaches the web server until the changes are applied on the **Changes**
page.

## SSL / Let's Encrypt (without downtime)

The system uses **webroot** method — the web server stays running during
certificate issuance:

```
Certbot --webroot → writes challenge to /var/www/acme/
                                  ↓
Let's Encrypt → HTTP request → web server (port 80)
                                  ↓ /.well-known/acme-challenge/
                    mini HTTP server (127.0.0.1:8402)
                          serves /var/www/acme/
```

**Prerequisites for Let's Encrypt:**
- An HTTP frontend on port 80 must exist and be active
- Config must be applied before requesting a certificate
- Domain must resolve to this server's IP

**Auto-renewal:** certbot's systemd timer runs twice daily. After renewal, a
deploy hook:
1. Rebuilds the combined PEM (cert + key)
2. Reloads the web server in use

## SNI routing example (mail servers)

For multiple mail servers behind one IP on port 443:

1. Create backends: `bk_mail1` (server: 10.0.0.1:993), `bk_mail2` (server:
   10.0.0.2:993)
2. Create a TCP frontend on port 443
3. Add routing rules:
   - Type: **SNI**, Match: `mail1.example.com` -> Backend: `bk_mail1`
   - Type: **SNI**, Match: `mail2.example.com` -> Backend: `bk_mail2`
4. Apply the changes

Generated for HAProxy, shortened:
```
frontend ft_mail
    bind *:443
    mode tcp
    option tcplog
    tcp-request inspect-delay 5s
    tcp-request content accept if { req_ssl_hello_type 1 }
    acl sni_bk_mail1 req.ssl_sni -i mail1.example.com
    use_backend bk_mail1 if sni_bk_mail1
    acl sni_bk_mail2 req.ssl_sni -i mail2.example.com
    use_backend bk_mail2 if sni_bk_mail2
```

## Security model

Found a vulnerability? Report it privately: [SECURITY.md](SECURITY.md).

- Every administrative page and `/api/` endpoint requires an authenticated
  owner session. Only login state, login, static assets and `/healthz` are
  available without a session; `/mcp` asks AI assistants for an access key instead.
- Passwords are stored with Argon2id. Session cookies are `HttpOnly`,
  `SameSite=Strict`, have idle and absolute expirations, and are backed by
  hashed random server-side tokens.
- State-changing requests require a per-session CSRF token. Responses also use
  restrictive cache, frame, content-type, referrer and permissions policies.
- The FastAPI/uvicorn process runs as the dedicated, unprivileged
  `reverse-proxy-manager` user.
- Application code and the privileged helper are owned by root and are not
  writable by the service account.
- Changes to the configuration, service control, packages and Certbot run
  through `/usr/local/sbin/reverse-proxy-manager-privileged`.
- The helper accepts a fixed command set and bounded stdin, writes atomically
  and rolls back when reload fails. Before HAProxy parses a configuration, the
  helper refuses everything that could run code or cross the privilege boundary
  (Lua, `program`, external checks, extra stats sockets, other users, files the
  service account can write). `haproxy -c` itself runs without root. For nginx
  only known directives pass, and Caddy runs as an account of its own that sees
  nothing but the certificates it serves.
- Certificate private keys and combined PEM files use mode `0600`.
- systemd isolates temporary files, home directories, devices, kernel controls
  and read-only system paths.

The Web UI is served over HTTPS unless `RPM_TLS=false`. Restrict port `8888` to
a trusted management network or VPN in any case.

## Administrator account and recovery

The first release uses one `owner` account while keeping the user, role and
session schema ready for future multi-user support.

Passwords must be 10-128 characters, contain no whitespace, and include
uppercase, lowercase, numeric and special characters. Passwords are never
accepted as command-line arguments.

Change the password and sign out other devices in **Settings, Account**. If the
password is lost, use the server console:

```bash
sudo reverse-proxy-managerctl user reset-password admin
```

The command asks whether active sessions should be revoked. Non-ambiguous
variants are:

```bash
sudo reverse-proxy-managerctl user reset-password admin --revoke-sessions
sudo reverse-proxy-managerctl user reset-password admin --keep-sessions
```

Available root-only CLI commands:

```bash
# Create the initial owner interactively
sudo reverse-proxy-managerctl user create

# List users, roles and active/disabled state
sudo reverse-proxy-managerctl user list

# Clear the login blocks of all client addresses without changing the password
sudo reverse-proxy-managerctl user unlock admin

# List active server-side sessions for a user
sudo reverse-proxy-managerctl sessions list admin

# Revoke every active session for a user
sudo reverse-proxy-managerctl sessions revoke admin
```

Failed login attempts are counted per client address in sets of five: attempts
5, 10, 15 and 20 block that address for 5, 10, 30 and 60 minutes. Other
addresses are unaffected, so nobody can lock the owner out. See
[login throttling](docs/AUTHENTICATION.md#login-throttling).

## How it is built

Python, FastAPI and SQLite on the server; Preact with htm in the browser, served
as plain ES modules without a build step. Nothing is loaded from other sites,
and there is no telemetry. The server itself contacts others for:

- certificates from Let's Encrypt;
- DNS records at Cloudflare or Hostinger if you add an account, and `1.1.1.1` to learn the
  public address of the server unless you enter it;
- new versions of the web servers, at haproxy.org, nginx.org, github.com,
  Launchpad, haproxy.debian.net and the package sources of the system;
- the notifications, the Telegram bot and the copies you set up.

An AI assistant you give a key to receives what it asks for, see
[AI assistants](docs/ASSISTANTS.md).

| Path | Contents |
| --- | --- |
| `app/topology.py` | What is switched on and how it fits together, shared by all servers |
| `app/engines/haproxy.py`, `app/protection.py` | Generate `haproxy.cfg`; sign-in, passwords, networks and limits |
| `app/engines/` | The three servers: nginx and Caddy configuration, statistics, health checks, updates |
| `app/storage.py` | Where files are kept, backups of the configuration |
| `app/changes.py`, `app/sitecheck.py`, `app/restore.py` | Review, apply, check sites, undo |
| `app/metrics.py`, `app/accesslog.py`, `app/journal.py` | Live figures, requests, history and events |
| `app/trace.py`, `app/insights.py`, `app/notify.py` | Route check, findings, notifications |
| `app/guard.py`, `app/runtime.py` | Finding scanners, blocking clients, stopping servers at once |
| `app/portal.py`, `app/passes.py`, `app/totp.py` | Sign-in page, status page, second factor |
| `app/watch.py`, `app/discovery.py` | Opening sites like a visitor, finding applications |
| `app/bot.py`, `app/offsite.py` | Telegram bot, encrypted copies |
| `app/config_parser.py` | Import of an existing configuration |
| `app/nodes.py`, `app/link.py` | Several servers in one manager, and the protected way between them |
| `app/release.py` | Telling that a newer version of the manager is out |
| `app/moving/` | Reading other web servers and moving their sites here |
| `app/routes/` | HTTP API, one module per area |
| `scripts/reverse-proxy-manager-privileged` | Root-owned helper with a fixed list of commands |
| `static/js/pages/` | One file per page of the interface |
| `data/` | Database, certificates, backups and history; never part of the repository |

Every page uses the JSON API under `/api/`; the list of endpoints is in
`app/routes/`.

## Tests

```bash
pip install -r requirements-dev.lock
python -m unittest discover -s tests
node tests/check_static_js.mjs
```

CI also takes clean Ubuntu and Debian systems, installs an older release with
the one-line command, updates it, breaks an update on purpose and checks that
nothing was lost (`tests/install.sh`). There the sites then move from HAProxy to
nginx, to Caddy and back through the API (`tests/servers.py`), and about 240
requests of every kind must get the same answers from all three (`tests/engines.py`).

## Ports used

| Port | Service |
|------|---------|
| 8888 | Web UI (configurable) |
| 8402 | ACME challenge server (localhost only) |
| 8403/udp | Copy of the access log for the live view (localhost only) |
| 8405 | Sign-in and status pages, published by the web server (localhost only) |
| 8406 | Finds out which computer an RDP visitor wants (localhost only) |
| 8404 | HAProxy stats page (configurable in Settings) |
| 19000 + route ID | One passed-through target, nginx only (localhost only) |
| 20000 + frontend ID, 21000 + rule ID | Ways from there to the computers (localhost only) |
| 18000 + frontend ID | TLS termination when Passthrough is active, HAProxy and nginx (localhost only) |

## License

Copyright (C) 2026 waylndru

[GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`).

Use it for anything, at work too, and change it as you like. If you pass it on,
or let others use your changed version over a network, give them its source code
under the same license. The sign-in pages, the status page and Settings of the
manager link to the source for this purpose: in a changed version, point
`SOURCE` in `app/portal.py` and `static/js/core.js` to your own code.

Services published through the manager are not affected. Versions up to 4.6.0
were released under the MIT license and stay under it.

Bundled fonts and libraries keep their own licenses:
[static/vendor](static/vendor/README.md).
