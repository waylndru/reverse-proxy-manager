# Authentication and account recovery

Reverse Proxy Manager requires a server-side owner account before the Web UI can
be used. Account creation and emergency recovery are deliberately available only
from the server console; the login page does not advertise a recovery path.

The first authentication release supports one `owner` account. The database
schema, role field, account page and server-side sessions are structured so
that additional users and roles can be added later.

## Initial owner creation

The interactive installer offers to create the owner. An unattended
installation remains inaccessible until an administrator runs:

```bash
sudo reverse-proxy-managerctl user create
```

The command prompts for the username, display name and password. Username and
display name can be supplied explicitly:

```bash
sudo reverse-proxy-managerctl user create \
  --username admin \
  --display-name "Administrator"
```

Passwords are never accepted as command-line arguments, so they do not appear
in shell history or the process list.

## Password policy

A password must:

- contain between 10 and 128 characters;
- contain no spaces, tabs, line breaks or other whitespace;
- contain at least one uppercase letter;
- contain at least one lowercase letter;
- contain at least one digit;
- contain at least one special character;
- not match one of the small built-in list of common administrative passwords.

Passwords are stored as Argon2id hashes. Plaintext passwords are not written to
the database, application journal or security-event log.

## Login flow

Only these authentication endpoints are public:

- `GET /api/auth/state` — reports whether an owner has been configured;
- `POST /api/auth/login` — verifies credentials and creates a session.

Every other `/api/` endpoint requires a valid server-side session. Mutating
requests additionally require a matching CSRF token.

After a successful login, the server sets:

- `rpm_session` — an `HttpOnly`, `SameSite=Strict` opaque session cookie;
- `rpm_csrf` — a `SameSite=Strict` CSRF cookie whose value must also be sent in
  the `X-CSRF-Token` header for writes.

Browsers send cookies to every port of a host name. Give the manager a name of
its own, on which no published application runs, so that no application receives
`rpm_session`.

Only hashes of the opaque session and CSRF tokens are stored in SQLite.
Sessions have:

- a seven-day absolute lifetime;
- a twelve-hour idle timeout;
- a five-minute database touch interval to avoid a write on every request.

Set `RPM_COOKIE_SECURE=true` in `/etc/default/reverse-proxy-manager` when the
manager is always reached through HTTPS. With the default `auto` value, the
`Secure` cookie flag follows the request scheme.

## Login throttling

Failed attempts are counted per client address, never per account. Nobody can
lock the owner out by guessing passwords from another address. IPv6 clients are
counted by their `/64` network. Attempts made while an address is blocked are
rejected without checking the password and do not increment the counter.

| Failed attempt | Block duration |
| ---: | ---: |
| 1–4 | No block |
| 5 | 5 minutes |
| 6–9 | No new block after the previous one expires |
| 10 | 10 minutes |
| 15 | 30 minutes |
| 20 and every later group of five | 60 minutes |

The one-hour duration is the maximum. A blocked address receives HTTP
`429 Too Many Requests` with a `Retry-After` header. The answer is the same for
existing, unknown and inactive usernames; other failures receive the generic
HTTP `401` response.

The counter of an address is cleared by a successful login from it and is
forgotten after 24 hours without failures. `user reset-password` and
`user unlock` clear the counters of all addresses:

```bash
sudo reverse-proxy-managerctl user unlock admin
```

Behind a reverse proxy every client would share the proxy's address. List the
proxy in `RPM_TRUSTED_PROXIES` so that its `X-Forwarded-For` header is used.
The header is ignored from any other source.

## HTTPS

The production service (`python -m app.server`) serves HTTPS by default. It is
configured in `/etc/default/reverse-proxy-manager`; restart the service
afterwards:

| Variable | Meaning |
| --- | --- |
| `RPM_TLS` | `true` (default) or `false` for plain HTTP |
| `RPM_TLS_CERT`, `RPM_TLS_KEY` | PEM chain and key to use, readable by the service account |
| `RPM_HOST` | Listen address, default `0.0.0.0` |
| `RPM_TRUSTED_PROXIES` | Comma-separated reverse-proxy addresses |

Without `RPM_TLS_CERT` a self-signed certificate is created in `data/tls/` and
replaced at service start when it expires within 30 days. Browsers show a
warning for it; compare the fingerprint printed by the installer.

New installations use HTTPS. An interactive update asks before switching an
existing HTTP installation; an unattended update keeps HTTP and prints a
warning. `install.sh --tls` and `--no-tls` select the mode explicitly.

## Account page in the Web UI

Open **Settings, Account**. The owner can:

- view the username;
- change the display name;
- change the password;
- choose whether a password change revokes other sessions;
- inspect active sessions, including IP address, User-Agent and last activity;
- revoke another session or the current session;
- sign out.

Changing the password replaces the current session with a new session. Other
sessions are retained or revoked according to the selected option.

## Second factor

**Settings, Account** connects any authenticator application by scanning a
picture. After that the login asks for a six-digit code as well. A code works
once. Eight recovery codes are shown a single time during setup, and each of
them replaces one code from the phone.

If both the phone and the recovery codes are lost, use the server console:

```bash
sudo reverse-proxy-managerctl user disable-second-factor admin
```

## Accounts of visitors

People added on the **People** page can open services behind the sign-in page
and nothing else. They are stored apart from the owner and cannot sign in to the
manager. See [Protection, sign-in page and status page](ACCESS.md).

## Lost-password recovery

Run the reset from a trusted server console:

```bash
sudo reverse-proxy-managerctl user reset-password admin
```

The command validates the new password, clears the failed-attempt counter and
asks whether all active sessions should be revoked. The prompt defaults to
revocation.

For automation or an unambiguous incident-response procedure:

```bash
sudo reverse-proxy-managerctl user reset-password admin --revoke-sessions
sudo reverse-proxy-managerctl user reset-password admin --keep-sessions
```

For a suspected credential compromise, use `--revoke-sessions`.

## Security events

Authentication events are stored in the `security_events` table inside:

```text
/opt/reverse-proxy-manager/data/reverse_proxy_manager.db
```

Recorded event types currently include:

- `login_success`, `login_failed`, `logout`;
- `profile_changed`;
- `password_change_failed`, `password_changed`, `password_reset_cli`;
- `session_revoked`, `sessions_revoked_cli`;
- `user_created_cli`, `user_unlocked_cli`;
- `second_factor_enabled`, `second_factor_disabled`, `second_factor_failed`,
  `second_factor_change_failed`, `second_factor_disabled_cli`;
- `dns_provider_created`, `dns_provider_token_rotated`, `dns_provider_deleted`
  for DNS accounts;
- `portal_login`, `portal_login_failed` for visitors on the sign-in page.

Read them without opening SQLite directly:

```bash
sudo reverse-proxy-managerctl audit list
sudo reverse-proxy-managerctl audit list --username admin
sudo reverse-proxy-managerctl audit list --event login_failed --limit 100
sudo reverse-proxy-managerctl audit list --verbose --json
```

See [CLI reference](CLI.md) for every option and
[Logging and diagnostics](LOGGING.md) for application, web server, Certbot and
system-service logs.

## Security boundaries

- The CLI wrapper is root-only and switches to the unprivileged
  `reverse-proxy-manager` service account for database access.
- Web authentication never writes or applies the web server configuration.
- Frontend/backend edits continue to change only desired state. The live
  configuration changes only after an explicit Apply action.
- Do not expose the manager's port to an untrusted network. Restrict it to a
  management network or VPN even when HTTPS is enabled.
