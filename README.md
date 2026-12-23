# HAProxy Manager

Web-based configurator for HAProxy with full lifecycle management — no manual config editing required.

## Features

- **Frontend management** — HTTP and TCP modes, bind to any address/port
- **Backend management** — server groups with balancing (roundrobin, leastconn, source, etc.), health checks, sticky sessions
- **Safe cloning** — duplicate frontends/backends as disabled drafts with unique names
- **Explicit frontend state** — enable or disable a frontend in the manager, then apply manually when ready
- **Guarded bulk deletion** — preview dependencies, review exact names, then type an expiring confirmation phrase
- **Bind conflict protection** — overlapping active frontend binds are blocked in both UI and API
- **SNI routing (TCP)** — route by TLS SNI hostname, ideal for mail servers behind a single IP
- **Mixed TLS passthrough** — keep selected SNI domains end-to-end encrypted while HAProxy terminates all other domains on the same listener
- **External HTTP-01 forwarding** — route only selected domains' ACME challenges to their own certificate server
- **Host/Path routing (HTTP)** — route by Host header, exact path, or path prefix
- **SSL certificates** — self-signed generation, manual upload, Let's Encrypt HTTP-01 and Cloudflare DNS-01
- **Wildcard certificates** — guided Cloudflare setup, least-privilege token verification and DNS preflight
- **Reusable certificate sets** — named certificate groups shared by multiple TLS frontends, with an explicit default and per-frontend strict SNI
- **Mixed auto-renewal** — every Certbot lineage retains its HTTP-01 or DNS-01 authenticator
- **Config validation** — `haproxy -c` check before applying
- **Config import** — parse existing `haproxy.cfg` and load into the UI (paste, upload file, or read from server); what has no form field is kept in Extra Config or reported
- **Backend TLS verification** — check upstream certificates against the system CAs
- **Managed backups** — configurable retention, exact one-click restore and immutable certificate-list versions
- **HAProxy control** — start / stop / reload / restart from the dashboard
- **Stats page** — configurable HAProxy stats with auth (change the default `admin`/`admin` credentials in Settings)
- **Administrator authentication** — Argon2id passwords, server-side sessions,
  CSRF protection and progressive login throttling
- **Account security** — password changes, active-session review and selective
  session revocation from the user menu
- **Console recovery** — root-only CLI for password reset, unlock and emergency
  session revocation

## Documentation

- [Authentication and account recovery](docs/AUTHENTICATION.md)
- [Command-line reference](docs/CLI.md)
- [Logging and diagnostics](docs/LOGGING.md)
- [Certificates, HTTP-01 and Cloudflare DNS-01](docs/CERTIFICATES.md)
- [Storage, backup retention and restore](docs/STORAGE.md)

## Architecture

```
haproxy-manager/
├── app/
│   ├── main.py            # FastAPI application, security headers, startup
│   ├── server.py          # Production launcher (HTTPS, trusted proxies)
│   ├── routes/            # API endpoints, one module per area
│   ├── acme_server.py     # HTTP-01 challenge mini-server
│   ├── restore.py         # Apply, restore points and rollback
│   ├── models.py          # SQLAlchemy models (Frontend, Backend, Server, Certificate, etc.)
│   ├── schemas.py         # Pydantic request/response schemas
│   ├── haproxy.py         # Config generator, validator, HAProxy control
│   ├── ssl_manager.py     # SSL cert generation, HTTP/DNS ACME and renewal
│   ├── certificate_sets.py # SNI certificate-set validation and ordering
│   ├── config_parser.py   # Import parser for existing haproxy.cfg
│   ├── privileged.py      # Strict client for privileged operations
│   ├── auth.py            # Password policy, sessions and login throttling
│   ├── auth_routes.py     # Login and account security API
│   ├── cli.py             # Root-console account recovery commands
│   ├── migrations.py      # Idempotent SQLite schema migrations
│   └── database.py        # SQLite setup
├── scripts/
│   ├── haproxy-manager-privileged # Root-owned command allowlist helper
│   └── haproxy-managerctl         # Root-only account administration wrapper
├── deploy/
│   ├── haproxy-manager.service     # Hardened, unprivileged systemd service
│   └── haproxy-manager.sudoers     # Permission for the narrow helper only
├── docs/
│   ├── AUTHENTICATION.md            # Login, lockout, sessions and recovery
│   ├── CLI.md                       # Full haproxy-managerctl reference
│   ├── LOGGING.md                   # Journald, HAProxy, audit and ACME logs
│   ├── CERTIFICATES.md              # HTTP-01, DNS-01, wildcard and reusable sets
│   └── STORAGE.md                   # Backup retention, restore and crt-list lifecycle
├── tests/                 # Unit tests for validation, parsing and generation
├── static/
│   ├── index.html         # Single-page app markup
│   ├── css/               # Styles
│   └── js/                # Vanilla JS, one file per page
├── data/
│   ├── certs/             # SSL certificates (PEM files)
│   ├── backups/           # Config backups before each apply
│   └── haproxy_manager.db # SQLite database
├── bootstrap.sh           # Downloads the selected release and starts installation
├── install.sh             # Interactive/idempotent system installer
├── requirements.lock      # Tested, exact Python dependency versions
└── run.sh                 # Dev launcher
```

**Stack:** Python 3.12, FastAPI, SQLAlchemy + SQLite, vanilla JS SPA

## Installation

### One-line install

On Ubuntu or Debian with `systemd`, run:

```bash
curl -fsSL https://raw.githubusercontent.com/waylndru/haproxy-manager-ui/main/bootstrap.sh | sudo bash
```

The installer asks for the Web UI port (default `8888`), shows the selected
settings and asks for confirmation. On a new installation it also creates the
owner account using hidden password input. It installs the application into
`/opt/haproxy-manager`, starts the service, checks `/healthz`, and prints the URL
to open.

For unattended installation:

```bash
curl -fsSL https://raw.githubusercontent.com/waylndru/haproxy-manager-ui/main/bootstrap.sh \
  | sudo bash -s -- --non-interactive --yes --port 8888
```

An unattended installation never generates or prints an administrator
password. Web access remains locked until the owner is created on the server:

```bash
sudo haproxy-managerctl user create
```

Or install from a clone:

```bash
git clone https://github.com/waylndru/haproxy-manager-ui.git
sudo bash haproxy-manager-ui/install.sh
```

If you prefer to inspect the downloaded code before running it:

```bash
curl -fsSLO https://raw.githubusercontent.com/waylndru/haproxy-manager-ui/main/bootstrap.sh
less bootstrap.sh
sudo bash bootstrap.sh
```

The installer will:
1. Download the selected branch/tag to a temporary directory
2. Install system packages: `haproxy`, `python3`, `openssl`, `certbot`
3. Create a Python venv and install pinned dependencies
4. Create the unprivileged `haproxy-manager` service account
5. Install a root-owned helper that accepts only HAProxy/Certbot operations
6. Create a hardened systemd service with auto-start
7. Set up the certbot deploy hook for auto-renewal
8. Start the manager and verify its status endpoint
9. Create the initial owner account or leave unattended installations locked

### Updating

Run the same one-line command again. The installer recognizes an existing
installation, creates a timestamped backup under
`/var/backups/haproxy-manager/`, and preserves `data/` (the database,
certificates and configuration backups). HAProxy configuration is not generated
or applied by installation or update. An installation that still uses plain
HTTP keeps doing so in unattended updates; pass `--tls` to switch.

To install a specific tag or commit, download `bootstrap.sh` and set `HPM_REF`
when running it:

```bash
sudo HPM_REF=v1.0.0 bash bootstrap.sh
```

### Manual install

```bash
apt-get install -y haproxy python3 python3-venv openssl certbot
cd /opt/haproxy-manager
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn sqlalchemy pydantic jinja2 python-multipart aiofiles
mkdir -p data/{certs,backups} /var/www/acme/.well-known/acme-challenge /run/haproxy
```

Manual production setup is discouraged because the service account, sudoers
rule, helper ownership and systemd sandbox must be installed together. Prefer
the bootstrap installer.

### Running

```bash
# Development
./run.sh

# Production (systemd)
systemctl start haproxy-manager
systemctl status haproxy-manager
journalctl -u haproxy-manager -f
```

Web UI: `https://<server-ip>:8888` (self-signed certificate by default, see
[HTTPS](docs/AUTHENTICATION.md#https))

The development launcher binds to `127.0.0.1` by default and refuses to run as
root. Set `HOST` and `PORT` explicitly when needed.

## Security model

- Every administrative page and `/api/` endpoint requires an authenticated
  owner session. Only login state, login, static assets and `/healthz` are
  available without a session.
- Passwords are stored with Argon2id. Session cookies are `HttpOnly`,
  `SameSite=Strict`, have idle and absolute expirations, and are backed by
  hashed random server-side tokens.
- State-changing requests require a per-session CSRF token. Responses also use
  restrictive cache, frame, content-type, referrer and permissions policies.
- The FastAPI/uvicorn process runs as the dedicated, unprivileged
  `haproxy-manager` user.
- Application code and the privileged helper are owned by root and are not
  writable by the service account.
- Changes to `/etc/haproxy`, HAProxy service control and Certbot run through
  `/usr/local/sbin/haproxy-manager-privileged`.
- The helper accepts a fixed command set and bounded stdin, writes atomically
  and rolls back when reload fails. Before HAProxy parses a configuration, the
  helper refuses everything that could run code or cross the privilege boundary
  (Lua, `program`, external checks, extra stats sockets, other users, files the
  service account can write). `haproxy -c` itself runs without root.
- Certificate private keys and combined PEM files use mode `0600`.
- systemd isolates temporary files, home directories, devices, kernel controls
  and read-only system paths.

The Web UI is served over HTTPS unless `HPM_TLS=false`. Restrict port `8888` to
a trusted management network or VPN in any case.

## Administrator account and recovery

The first release uses one `owner` account while keeping the user, role and
session schema ready for future multi-user support.

Passwords must be 10-128 characters, contain no whitespace, and include
uppercase, lowercase, numeric and special characters. Passwords are never
accepted as command-line arguments.

Change the password and optionally revoke other sessions from the avatar menu
in the top-right corner. If the password is lost, use the server console:

```bash
sudo haproxy-managerctl user reset-password admin
```

The command asks whether active sessions should be revoked. Non-ambiguous
variants are:

```bash
sudo haproxy-managerctl user reset-password admin --revoke-sessions
sudo haproxy-managerctl user reset-password admin --keep-sessions
```

Available root-only CLI commands:

```bash
# Create the initial owner interactively
sudo haproxy-managerctl user create

# List users, roles and active/disabled state
sudo haproxy-managerctl user list

# Clear the login blocks of all client addresses without changing the password
sudo haproxy-managerctl user unlock admin

# List active server-side sessions for a user
sudo haproxy-managerctl sessions list admin

# Revoke every active session for a user
sudo haproxy-managerctl sessions revoke admin
```

Failed login attempts are counted per client address in sets of five: attempts
5, 10, 15 and 20 block that address for 5, 10, 30 and 60 minutes. Other
addresses are unaffected, so nobody can lock the owner out. See
[login throttling](docs/AUTHENTICATION.md#login-throttling).

## Tests

```bash
python -m unittest discover -s tests -v
```

CI runs the same suite on Python 3.12. Dependency upgrades should be tested and
then recorded explicitly in `requirements.lock`.

## First steps after install

1. Open the web UI
2. If HAProxy is already running with a config:
   - Go to **Config** -> **Import Config** -> **"Load from /etc/haproxy/haproxy.cfg"**
   - Click **Preview** to check what will be imported
   - Read the warnings: they list what was changed, disabled or left out
   - Click **Import** to load frontends/backends into the UI
3. Create/edit frontends and backends as needed
4. Click **Apply & Reload** to generate config and reload HAProxy

Creating, editing, cloning, enabling, disabling or deleting objects changes only the
manager database. HAProxy configuration is never updated automatically; it changes
only after an explicit action in the **Config** tab.

## Mixed TLS passthrough

The **Passthrough** page is for applications that must own and renew their own
certificates, while sharing a public TLS listener with applications terminated by
HAProxy. Typical targets include Exchange/IIS, a NAS, another reverse proxy, or a
Kubernetes ingress.

For each route choose an existing HTTP frontend with SSL enabled, enter one or
more SNI domains, and configure the target address/port. The manager generates:

```
public :443 TCP/SNI dispatcher
  ├─ selected domains → target :443 without TLS decryption
  └─ all other domains → internal HAProxy TLS termination → existing HTTP rules
```

The internal listener uses `127.0.0.1` and a deterministic private port. It is
generated automatically and is not a user-managed frontend.

When **Forward HTTP-01 ACME challenges** is enabled, requests matching both the
route domain and `/.well-known/acme-challenge/` are sent to the configured HTTP
target before the manager's own ACME backend. Other requests and other domains
are unaffected.

Safety checks reject duplicate/overlapping exact and wildcard SNI domains,
wildcard HTTP-01 routes, loopback targets, missing port-80 listeners, reserved
proxy-name collisions, and deletion of a frontend still used by Passthrough.

Passthrough changes remain database drafts until **Apply** is explicitly used in
the **Config** tab.

## SSL / Let's Encrypt (without downtime)

The system uses **webroot** method — HAProxy stays running during certificate issuance:

```
Certbot --webroot → writes challenge to /var/www/acme/
                                  ↓
Let's Encrypt → HTTP request → HAProxy (port 80)
                                  ↓ ACL: /.well-known/acme-challenge/
                          backend acme_challenge
                                  ↓
                    mini HTTP server (127.0.0.1:8402)
                          serves /var/www/acme/
```

**Prerequisites for Let's Encrypt:**
- An HTTP frontend on port 80 must exist and be active
- Config must be applied to HAProxy before requesting a certificate
- Domain must resolve to this server's IP

**Auto-renewal:** certbot's systemd timer runs twice daily. After renewal, a deploy hook:
1. Rebuilds the combined PEM (cert + key) for HAProxy
2. Runs `systemctl reload haproxy`

## SNI routing example (mail servers)

For multiple mail servers behind one IP on port 443:

1. Create backends: `bk_mail1` (server: 10.0.0.1:993), `bk_mail2` (server: 10.0.0.2:993)
2. Create a TCP frontend on port 443
3. Add routing rules:
   - Type: **SNI**, Match: `mail1.example.com` -> Backend: `bk_mail1`
   - Type: **SNI**, Match: `mail2.example.com` -> Backend: `bk_mail2`
4. Apply & Reload

Generated config:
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

## API

All endpoints are under `/api/`:

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/status` | HAProxy status (running, pid, version) |
| GET | `/api/auth/state` | Whether an owner account is configured |
| POST | `/api/auth/login` | Create an authenticated browser session |
| POST | `/api/auth/logout` | Revoke the current browser session |
| GET | `/api/auth/me` | Current account |
| PUT | `/api/account/profile` | Update the display name |
| PUT | `/api/account/password` | Change password and optionally revoke other sessions |
| GET/DELETE | `/api/account/sessions[/{id}]` | Review or revoke active sessions |
| GET/POST/PUT/DELETE | `/api/frontends[/{id}]` | CRUD frontends |
| GET/POST/PUT/DELETE | `/api/backends[/{id}]` | CRUD backends |
| POST | `/api/frontends/{id}/clone` | Clone as a disabled draft |
| PATCH | `/api/frontends/{id}/enabled` | Save enabled/disabled state without applying config |
| POST | `/api/backends/{id}/clone` | Clone as a disabled draft |
| GET/POST | `/api/passthrough` | List or create mixed TLS passthrough routes |
| PUT/DELETE | `/api/passthrough/{id}` | Update or delete a passthrough route |
| PATCH | `/api/passthrough/{id}/enabled` | Save route enabled/disabled state without applying |
| GET | `/api/frontends/bind-check` | Check an address/port against active frontends |
| POST | `/api/bulk-delete/{frontends,backends}/preview` | Preview and receive a short-lived confirmation token |
| POST | `/api/bulk-delete/{frontends,backends}/confirm` | Confirm an unchanged preview with the exact phrase |
| GET/POST/DELETE | `/api/certificates[/{id}]` | Manage SSL certs |
| POST | `/api/certificates/upload` | Upload PEM cert+key |
| POST | `/api/certificates/renew` | Renew all LE certs |
| GET | `/api/config/generate` | Preview generated config |
| POST | `/api/config/validate` | Validate generated config |
| POST | `/api/config/apply` | Write config to /etc/haproxy/haproxy.cfg |
| POST | `/api/config/apply-and-reload` | Apply + reload HAProxy |
| POST | `/api/haproxy/{start,stop,reload,restart}` | Control HAProxy |
| GET | `/api/backups` | List config backups |
| POST | `/api/backups/{filename}/restore` | Restore from backup |
| GET/PUT | `/api/settings` | Global settings (timeouts, stats, etc.) |
| GET | `/api/import/current` | Read current haproxy.cfg |
| POST | `/api/import/parse` | Parse config text (preview) |
| POST | `/api/import/apply` | Import parsed config into DB |

## Ports used

| Port | Service |
|------|---------|
| 8888 | HAProxy Manager web UI (configurable) |
| 8402 | ACME challenge server (localhost only) |
| 8404 | HAProxy stats page (configurable in Settings) |
| 18000 + frontend ID | Generated localhost-only TLS termination listener when Passthrough is active |

## License

[MIT](LICENSE)
