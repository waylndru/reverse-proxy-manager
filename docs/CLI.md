# Command-line reference

`haproxy-managerctl` is the root-console administration tool for owner
accounts, sessions and the authentication security-event log.

The installer places it at:

```text
/usr/local/sbin/haproxy-managerctl
```

Run it through `sudo`:

```bash
sudo haproxy-managerctl --help
sudo haproxy-managerctl user --help
sudo haproxy-managerctl user reset-password --help
sudo haproxy-managerctl sessions --help
sudo haproxy-managerctl audit --help
sudo haproxy-managerctl audit list --help
```

The wrapper changes to `/opt/haproxy-manager` and runs the Python CLI as the
unprivileged `haproxy-manager` service account. Passwords are prompted on the
terminal and cannot be supplied as arguments.

The installer and updater place this document, the authentication guide and
the logging guide in `/opt/haproxy-manager/docs/`.

## User commands

### `user create`

```bash
sudo haproxy-managerctl user create
sudo haproxy-managerctl user create \
  --username admin \
  --display-name "Administrator"
```

Creates the initial active owner. The command refuses to create another account
while an owner already exists.

### `user list`

```bash
sudo haproxy-managerctl user list
```

Lists username, role and active/disabled state. Client addresses that are
currently blocked from signing in are listed below with their UTC expiration.

### `user reset-password`

```bash
sudo haproxy-managerctl user reset-password USERNAME
sudo haproxy-managerctl user reset-password USERNAME --revoke-sessions
sudo haproxy-managerctl user reset-password USERNAME --keep-sessions
```

Prompts twice for the new password, validates the password policy, clears the
login blocks and failed-attempt counters of all client addresses.

Without a session flag, the command asks:

```text
Revoke all active sessions? [Y/n]:
```

Pressing Enter revokes all sessions.

### `user unlock`

```bash
sudo haproxy-managerctl user unlock USERNAME
```

Clears the login blocks and failed-attempt counters of all client addresses
(they are not tied to an account) without changing the password or revoking sessions.

### `user exists`

```bash
sudo haproxy-managerctl user exists
```

Installer-oriented probe. It prints nothing and exits with status `0` if any
account exists, or status `1` otherwise.

Example:

```bash
if sudo haproxy-managerctl user exists; then
  echo "Owner configured"
fi
```

### `user disable-second-factor`

```bash
sudo haproxy-managerctl user disable-second-factor USERNAME
```

Signs in without one-time codes again, for example after losing the phone. The
password stays the same.

## Copy commands

### `copy restore`

```bash
sudo haproxy-managerctl copy restore FILE
```

Asks for the passphrase, stops the manager, replaces its data with the copy and
starts it again. The web server keeps running with its current configuration until you
sign in and apply the restored one. A wrong passphrase or a damaged file changes
nothing. See [copies on another machine](STORAGE.md#copies-on-another-machine).

## Server commands

### `server status`

```bash
sudo haproxy-managerctl server status
```

Shows the versions of HAProxy, nginx and Caddy and marks the one in use.

### `server use`

```bash
sudo haproxy-managerctl server use haproxy|nginx|caddy [--take-over]
```

Installs the server when it is missing and hands the saved configuration over to
it. Every site is opened before and after; when one stops answering, or the new
server does not start, the previous one returns and the command fails.
`--take-over` also stops an nginx, Caddy, Apache or HAProxy service that is not
run by the manager and holds the ports. See
[HAProxy, nginx and Caddy](SERVERS.md).

## Session commands

### `sessions list`

```bash
sudo haproxy-managerctl sessions list USERNAME
```

Lists non-revoked server-side sessions, newest activity first. Each line
contains the session ID, client IP address, last-seen time in UTC and recorded
User-Agent.

### `sessions revoke`

```bash
sudo haproxy-managerctl sessions revoke USERNAME
```

Revokes every active session for the account and reports the number revoked.
Use this after suspected cookie theft or before handing the server to another
administrator.

## Audit commands

### `audit list`

```bash
sudo haproxy-managerctl audit list
```

Returns the newest authentication security events first. The default limit is
50.

Filters can be combined:

```bash
sudo haproxy-managerctl audit list --username admin
sudo haproxy-managerctl audit list --event login_failed
sudo haproxy-managerctl audit list \
  --username admin \
  --event login_failed \
  --limit 200
```

Available options:

| Option | Effect |
| --- | --- |
| `--username USERNAME` | Match one normalized username |
| `--event EVENT` | Match an exact event type |
| `--limit N` | Return 1–1000 events; default 50 |
| `--verbose` | Include the recorded User-Agent |
| `--json` | Emit JSON Lines, one object per event |

JSON Lines are convenient for scripts:

```bash
sudo haproxy-managerctl audit list --json --limit 100
sudo haproxy-managerctl audit list --json --event login_failed | jq .
```

The audit command is read-only. It does not alter accounts, sessions, HAProxy
desired state or the live HAProxy configuration.

## Exit status

Commands return `0` on success and a non-zero value for invalid input, a
missing user or a refused operation. `user exists` intentionally uses status
`1` to mean that no account has been configured.

For scripts, test the exit status instead of parsing human-readable output.
