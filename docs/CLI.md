# Command-line reference

`reverse-proxy-managerctl` is the root-console administration tool for owner
accounts, sessions, encrypted copies, the web server, joining codes and the
authentication security-event log.

The installer places it at:

```text
/usr/local/sbin/reverse-proxy-managerctl
```

Run it through `sudo`:

```bash
sudo reverse-proxy-managerctl --help
sudo reverse-proxy-managerctl user --help
sudo reverse-proxy-managerctl user reset-password --help
sudo reverse-proxy-managerctl sessions --help
sudo reverse-proxy-managerctl audit --help
sudo reverse-proxy-managerctl audit list --help
```

The wrapper changes to `/opt/reverse-proxy-manager` and runs the Python CLI as
the unprivileged `reverse-proxy-manager` service account. Passwords are prompted
on the terminal and cannot be supplied as arguments.

The installer and updater place this document and the other guides in
`/opt/reverse-proxy-manager/docs/`.

## User commands

### `user create`

```bash
sudo reverse-proxy-managerctl user create
sudo reverse-proxy-managerctl user create \
  --username admin \
  --display-name "Administrator"
```

Creates the initial active owner. The command refuses to create another account
while an owner already exists.

### `user list`

```bash
sudo reverse-proxy-managerctl user list
```

Lists username, role and active/disabled state. Client addresses that are
currently blocked from signing in are listed below with their UTC expiration.

### `user reset-password`

```bash
sudo reverse-proxy-managerctl user reset-password USERNAME
sudo reverse-proxy-managerctl user reset-password USERNAME --revoke-sessions
sudo reverse-proxy-managerctl user reset-password USERNAME --keep-sessions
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
sudo reverse-proxy-managerctl user unlock USERNAME
```

Clears the login blocks and failed-attempt counters of all client addresses
(they are not tied to an account) without changing the password or revoking
sessions.

### `user exists`

```bash
sudo reverse-proxy-managerctl user exists
```

Installer-oriented probe. It prints nothing and exits with status `0` if any
account exists, or status `1` otherwise.

Example:

```bash
if sudo reverse-proxy-managerctl user exists; then
  echo "Owner configured"
fi
```

### `user disable-second-factor`

```bash
sudo reverse-proxy-managerctl user disable-second-factor USERNAME
```

Signs in without one-time codes again, for example after losing the phone. The
password stays the same.

## Copy commands

### `copy restore`

```bash
sudo reverse-proxy-managerctl copy restore FILE
```

Stops the manager, asks for the passphrase, replaces the data with the copy and
starts the manager again, also when the terminal is closed meanwhile. The web server keeps running with its current configuration
until you sign in and apply the restored one. A wrong passphrase or a damaged
file changes nothing. See
[copies on another machine](STORAGE.md#copies-on-another-machine).

## Server commands

### `server status`

```bash
sudo reverse-proxy-managerctl server status
```

Shows the versions of HAProxy, nginx and Caddy and marks the one in use.

### `server use`

```bash
sudo reverse-proxy-managerctl server use haproxy|nginx|caddy [--take-over]
```

Installs the server when it is missing and hands the saved configuration over to
it. Every site is opened before and after; when one stops answering, or the new
server does not start, the previous one returns and the command fails.
`--take-over` also stops an nginx, Caddy, Apache or HAProxy service that is not
run by the manager and holds the ports. See
[HAProxy, nginx and Caddy](SERVERS.md).

## Joining code

### `join-code`

```bash
sudo reverse-proxy-managerctl join-code
```

Prints a code that lets another manager manage this server. Paste it there under
Servers. It works once and for one hour; a new code replaces the one before.
Treat it like a password: whoever has it first gets in.

Only the code goes to standard output, the explanation goes to standard error. The
manager has to run and to be served over HTTPS, and the other server must be able
to reach its port. An owner account is not needed.

The installer prints such a code at the end when it is started with `--managed`. It
then asks nothing and switches an installation with plain HTTP to HTTPS:

```bash
curl -fsSL https://raw.githubusercontent.com/waylndru/reverse-proxy-manager/main/bootstrap.sh \
  | sudo bash -s -- --managed
```

## Session commands

### `sessions list`

```bash
sudo reverse-proxy-managerctl sessions list USERNAME
```

Lists non-revoked server-side sessions, newest activity first. Each line
contains the session ID, client IP address, last-seen time in UTC and recorded
User-Agent.

### `sessions revoke`

```bash
sudo reverse-proxy-managerctl sessions revoke USERNAME
```

Revokes every active session for the account and reports the number revoked.
Use this after suspected cookie theft or before handing the server to another
administrator.

## Audit commands

### `audit list`

```bash
sudo reverse-proxy-managerctl audit list
```

Returns the newest authentication security events first. The default limit is
50.

Filters can be combined:

```bash
sudo reverse-proxy-managerctl audit list --username admin
sudo reverse-proxy-managerctl audit list --event login_failed
sudo reverse-proxy-managerctl audit list \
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
sudo reverse-proxy-managerctl audit list --json --limit 100
sudo reverse-proxy-managerctl audit list --json --event login_failed | jq .
```

The audit command is read-only. It does not alter accounts, sessions, the
desired state or the live configuration.

## Exit status

Commands return `0` on success and a non-zero value for invalid input, a
missing user or a refused operation. `user exists` intentionally uses status
`1` to mean that no account has been configured.

For scripts, test the exit status instead of parsing human-readable output.
