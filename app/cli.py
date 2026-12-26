import argparse
import getpass
import json
import os
import sys

from . import auth, models
from .database import SessionLocal, init_db

SETTINGS = "/etc/default/reverse-proxy-manager"


def _visible(text: str) -> str:
    """Strangers choose some of the recorded names; they must not control the terminal."""
    return "".join(char if char.isprintable() else json.dumps(char)[1:-1] for char in text)


def _new_password() -> str:
    while True:
        first = getpass.getpass("New password: ")
        second = getpass.getpass("Confirm password: ")
        if first != second:
            print("Passwords do not match.", file=sys.stderr)
            continue
        try:
            auth.validate_password(first)
        except auth.PasswordPolicyError as exc:
            print(str(exc), file=sys.stderr)
            continue
        return first


def _confirm_revoke(args) -> bool:
    if args.revoke_sessions:
        return True
    if args.keep_sessions:
        return False
    answer = input("Revoke all active sessions? [Y/n]: ").strip().lower()
    return answer in {"", "y", "yes"}


def create_user(args) -> int:
    with SessionLocal() as db:
        if db.query(models.User).first():
            print("An owner account already exists.", file=sys.stderr)
            return 1
        username_input = args.username or input("Username [admin]: ").strip() or "admin"
        display_input = args.display_name or input("Display name [Administrator]: ").strip() or "Administrator"
        try:
            username = auth.normalize_username(username_input)
            display_name = auth.validate_display_name(display_input)
            password_hash = auth.hash_password(_new_password())
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        now = auth.utcnow()
        user = models.User(
            username=username,
            display_name=display_name,
            password_hash=password_hash,
            role="owner",
            is_active=True,
            failed_login_attempts=0,
            created_at=now,
            updated_at=now,
            password_changed_at=now,
        )
        db.add(user)
        db.flush()
        auth.add_security_event(db, "user_created_cli", user=user)
        db.commit()
        print(f"Owner '{username}' created.")
        return 0


def list_users(_args) -> int:
    with SessionLocal() as db:
        rows = db.query(models.User).order_by(models.User.username).all()
        if not rows:
            print("No users configured.")
            return 0
        now = auth.utcnow()
        for user in rows:
            state = "active" if user.is_active else "disabled"
            print(f"{user.username}\t{user.role}\t{state}")
        for row in db.query(models.LoginThrottle).filter(models.LoginThrottle.locked_until > now):
            print(f"Sign-in from {row.client} is blocked until {row.locked_until} UTC")
        return 0


def users_exist(_args) -> int:
    with SessionLocal() as db:
        return 0 if db.query(models.User.id).first() else 1


def _get_user(db, username: str) -> models.User | None:
    try:
        normalized = auth.normalize_username(username)
    except ValueError:
        return None
    return db.query(models.User).filter(models.User.username == normalized).first()


def reset_password(args) -> int:
    with SessionLocal() as db:
        user = _get_user(db, args.username)
        if not user:
            print("User not found.", file=sys.stderr)
            return 1
        password = _new_password()
        revoke = _confirm_revoke(args)
        user.password_hash = auth.hash_password(password)
        user.password_changed_at = auth.utcnow()
        auth.clear_login_throttles(db)
        revoked = auth.revoke_sessions(db, user.id) if revoke else 0
        auth.add_security_event(
            db,
            "password_reset_cli",
            user=user,
            details={"sessions_revoked": revoked, "kept_sessions": not revoke},
        )
        db.commit()
        print(f"Password for '{user.username}' reset. Sessions revoked: {revoked}.")
        return 0


def unlock_user(args) -> int:
    with SessionLocal() as db:
        user = _get_user(db, args.username)
        if not user:
            print("User not found.", file=sys.stderr)
            return 1
        auth.clear_login_throttles(db)
        auth.add_security_event(db, "user_unlocked_cli", user=user)
        db.commit()
        print("Sign-in blocks cleared for all client addresses.")
        return 0


def disable_second_factor(args) -> int:
    with SessionLocal() as db:
        user = _get_user(db, args.username)
        if not user:
            print("User not found.", file=sys.stderr)
            return 1
        user.totp_secret, user.recovery_codes = "", "[]"
        auth.add_security_event(db, "second_factor_disabled_cli", user=user)
        db.commit()
        print(f"'{user.username}' signs in with the password alone now.")
        return 0


def list_user_sessions(args) -> int:
    with SessionLocal() as db:
        user = _get_user(db, args.username)
        if not user:
            print("User not found.", file=sys.stderr)
            return 1
        rows = (
            db.query(models.UserSession)
            .filter(
                models.UserSession.user_id == user.id,
                models.UserSession.revoked_at.is_(None),
                *auth.still_valid(),
            )
            .order_by(models.UserSession.last_seen_at.desc())
            .all()
        )
        if not rows:
            print("No active sessions.")
            return 0
        for row in rows:
            print(
                f"{row.id}\t{row.ip_address or '-'}\t"
                f"last seen {row.last_seen_at} UTC\t{_visible(row.user_agent or '-')}"
            )
        return 0


def revoke_user_sessions(args) -> int:
    with SessionLocal() as db:
        user = _get_user(db, args.username)
        if not user:
            print("User not found.", file=sys.stderr)
            return 1
        count = auth.revoke_sessions(db, user.id)
        auth.add_security_event(
            db,
            "sessions_revoked_cli",
            user=user,
            details={"sessions_revoked": count},
        )
        db.commit()
        print(f"Sessions revoked: {count}.")
        return 0


def restore_copy(_args) -> int:
    """Reads the copy from standard input: this process cannot open root's files."""
    from . import offsite

    content = sys.stdin.buffer.read()
    try:
        with open("/dev/tty", "w") as terminal:
            passphrase = getpass.getpass("Passphrase of the copy: ", stream=terminal)
        try:
            files = offsite.unpack(content, passphrase)
        except ValueError:
            # Releases before 4.4 cut spaces off the ends when they stored a passphrase.
            if passphrase == passphrase.strip():
                raise
            files = offsite.unpack(content, passphrase.strip())
        written = offsite.restore_files(files)
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Files restored: {len(written)}. Sign in and apply the configuration.")
    print("On a new server, issue the Let's Encrypt certificates again: Certbot cannot renew those from a copy.")
    return 0


def _audit_limit(value: str) -> int:
    limit = int(value)
    if not 1 <= limit <= 1000:
        raise argparse.ArgumentTypeError("limit must be between 1 and 1000")
    return limit


def list_audit_events(args) -> int:
    with SessionLocal() as db:
        query = db.query(models.SecurityEvent)
        if args.username:
            try:
                username = auth.normalize_username(args.username)
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 1
            query = query.filter(models.SecurityEvent.username == username)
        if args.event:
            query = query.filter(models.SecurityEvent.event_type == args.event)
        rows = (
            query.order_by(
                models.SecurityEvent.created_at.desc(),
                models.SecurityEvent.id.desc(),
            )
            .limit(args.limit)
            .all()
        )
        if not rows:
            print("No matching security events.")
            return 0
        for row in rows:
            try:
                details = json.loads(row.details or "{}")
            except json.JSONDecodeError:
                details = {"raw": row.details}
            record = {
                "id": row.id,
                "created_at": f"{row.created_at.isoformat()}Z",
                "event": row.event_type,
                "username": row.username or None,
                "ip_address": row.ip_address or None,
                "details": details,
            }
            if args.verbose:
                record["user_agent"] = row.user_agent or None
            if args.json:
                print(_visible(json.dumps(record, ensure_ascii=False, sort_keys=True)))
                continue
            print(
                f"{record['created_at']}\t{record['event']}\t"
                f"user={_visible(record['username'] or '-')}\t"
                f"ip={record['ip_address'] or '-'}\t"
                f"details={_visible(json.dumps(details, ensure_ascii=False, sort_keys=True))}"
            )
            if args.verbose:
                print(
                    "  user_agent="
                    + _visible(json.dumps(record["user_agent"], ensure_ascii=False))
                )
        return 0


def server_status(args) -> int:
    from . import engines

    live = engines.live()
    for name in engines.NAMES:
        version = engines.version(name) or "not installed"
        print(f"{'*' if name == live else ' '} {engines.LABELS[name]:8} {version}")
    return 0


def server_use(args) -> int:
    from . import changes, engines
    from .privileged import PrivilegedOperationError, run_helper

    if not engines.version(args.name):
        print(f"Installing {engines.LABELS[args.name]}...", flush=True)
        channel = "project" if args.name == "caddy" else "distribution"
        try:
            print(run_helper("engine-install", json_input={"engine": args.name, "channel": channel}, timeout=5460))
        except PrivilegedOperationError as exc:
            print(str(exc), file=sys.stderr)
            return 1
    with SessionLocal() as db:
        row = db.query(models.GlobalConfig).filter_by(key="engine").first()
        if row is None:
            row = models.GlobalConfig(key="engine", value="haproxy")
            db.add(row)
        before, row.value = row.value, args.name
        db.commit()
        problem = ""
        try:
            result = changes.apply(db, take_over=args.take_over)
            if result["rolled_back"]:
                problem = f"Sites stopped answering, the previous server is back: {', '.join(result['broken'])}"
        except ValueError as exc:
            problem = str(exc)
        except BaseException:  # the former server is back, or comes back by itself
            db.rollback()
            row.value = before
            db.commit()
            raise
        if problem:
            row.value = before
            db.commit()
            print(problem, file=sys.stderr)
            return 1
    print(result["message"])
    return 0


def _use_service_settings() -> None:
    """systemd reads the settings for the service only; this process has to do it itself."""
    try:
        with open(SETTINGS, encoding="utf-8") as file:
            lines = [line.strip().partition("=") for line in file]
    except OSError:
        return
    found = {name: value.strip().strip("\"'") for name, _, value in lines}
    for name in ("PORT", "RPM_HOST", "RPM_TLS"):
        os.environ.pop(name, None)  # what the shell of root calls PORT is something else
        if found.get(name):
            os.environ[name] = found[name]


def join_code(_args) -> int:
    from . import nodes

    _use_service_settings()
    host = os.environ.get("RPM_HOST", "").strip()
    address = {"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    try:
        nodes.own_fingerprint = nodes._fingerprint_at(address, int(os.environ.get("PORT", "8888")))
    except (OSError, ValueError):
        if os.environ.get("RPM_TLS", "").lower() in {"", "1", "true", "yes", "on"}:
            print("The manager does not answer. Look at: systemctl status reverse-proxy-manager", file=sys.stderr)
            return 1
    try:
        with SessionLocal() as db:
            code = nodes.invite(db)["code"]
    except nodes.NodeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(code, flush=True)
    print("Paste this code in the other manager under Servers. It works once and for one hour.", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reverse-proxy-managerctl",
        description=(
            "Root-only administration CLI for Reverse Proxy Manager accounts, "
            "sessions and security events."
        ),
        epilog=(
            "Run 'reverse-proxy-managerctl <group> --help' or "
            "'reverse-proxy-managerctl <group> <command> --help' for details."
        ),
    )
    groups = parser.add_subparsers(
        dest="group",
        required=True,
        metavar="{user,sessions,copy,server,join-code,audit}",
    )

    user = groups.add_parser(
        "user",
        help="Create, inspect and recover administrator accounts",
        description="Manage Reverse Proxy Manager administrator accounts.",
    )
    user_actions = user.add_subparsers(dest="action", required=True)
    create = user_actions.add_parser(
        "create",
        help="Create the initial owner account",
        description=(
            "Create the initial owner account. The password is always read "
            "interactively and is never accepted as a command-line argument."
        ),
    )
    create.add_argument("--username", help="Owner username (prompted if omitted)")
    create.add_argument(
        "--display-name",
        help="Display name shown in the Web UI (prompted if omitted)",
    )
    create.set_defaults(handler=create_user)
    listing = user_actions.add_parser(
        "list",
        help="List users, roles, state and blocked client addresses",
    )
    listing.set_defaults(handler=list_users)
    exists = user_actions.add_parser(
        "exists",
        help="Return success when an account exists (installer use)",
    )
    exists.set_defaults(handler=users_exist)
    reset = user_actions.add_parser(
        "reset-password",
        help="Set a new password and clear the login lock",
        description=(
            "Set a new password, clear failed attempts and optionally revoke "
            "active sessions. Without a session flag, revocation is prompted "
            "and defaults to yes."
        ),
    )
    reset.add_argument("username", help="Account username")
    revoke_group = reset.add_mutually_exclusive_group()
    revoke_group.add_argument(
        "--revoke-sessions",
        action="store_true",
        help="Revoke all active sessions without prompting",
    )
    revoke_group.add_argument(
        "--keep-sessions",
        action="store_true",
        help="Keep active sessions without prompting",
    )
    reset.set_defaults(handler=reset_password)
    unlock = user_actions.add_parser(
        "unlock",
        help="Clear failed attempts and blocks of all client addresses",
    )
    unlock.add_argument("username", help="Account username")
    unlock.set_defaults(handler=unlock_user)
    second_factor = user_actions.add_parser(
        "disable-second-factor",
        help="Sign in without one-time codes again, for example after losing the phone",
    )
    second_factor.add_argument("username", help="Account username")
    second_factor.set_defaults(handler=disable_second_factor)

    sessions = groups.add_parser(
        "sessions",
        help="Inspect or revoke server-side login sessions",
        description="Manage active server-side login sessions.",
    )
    session_actions = sessions.add_subparsers(dest="action", required=True)
    session_list = session_actions.add_parser(
        "list",
        help="List active sessions for a user",
    )
    session_list.add_argument("username", help="Account username")
    session_list.set_defaults(handler=list_user_sessions)
    session_revoke = session_actions.add_parser(
        "revoke",
        help="Revoke all active sessions for a user",
    )
    session_revoke.add_argument("username", help="Account username")
    session_revoke.set_defaults(handler=revoke_user_sessions)

    copy = groups.add_parser("copy", help="Bring back an encrypted copy made by the manager")
    copy_actions = copy.add_subparsers(dest="action", required=True)
    copy_restore = copy_actions.add_parser(
        "restore", help="Replace the data of this manager with a copy: copy restore FILE"
    )
    copy_restore.set_defaults(handler=restore_copy)

    server = groups.add_parser("server", help="Show or change the web server: HAProxy, nginx or Caddy")
    server_actions = server.add_subparsers(dest="action", required=True)
    server_actions.add_parser("status", help="Versions; the one in use is marked").set_defaults(handler=server_status)
    use = server_actions.add_parser(
        "use", help="Install a web server if needed and hand the saved configuration over to it"
    )
    use.add_argument("name", choices=("haproxy", "nginx", "caddy"))
    use.add_argument("--take-over", action="store_true", help="Stop another web server that holds the ports")
    use.set_defaults(handler=server_use)

    groups.add_parser(
        "join-code",
        help="Make a code that lets another manager manage this server",
        description=(
            "Print a joining code for the other manager, where it is pasted under Servers. "
            "It works once and for one hour; a new code replaces the one before."
        ),
    ).set_defaults(handler=join_code)

    audit = groups.add_parser(
        "audit",
        help="Read the authentication security-event log",
        description=(
            "Read security events stored in the Reverse Proxy Manager database. "
            "Newest events are returned first."
        ),
    )
    audit_actions = audit.add_subparsers(dest="action", required=True)
    audit_list = audit_actions.add_parser(
        "list",
        help="List recent security events",
    )
    audit_list.add_argument(
        "--username",
        help="Only events recorded for this username",
    )
    audit_list.add_argument(
        "--event",
        help="Only this exact event type, for example login_failed",
    )
    audit_list.add_argument(
        "--limit",
        type=_audit_limit,
        default=50,
        help="Maximum events to return, from 1 to 1000 (default: 50)",
    )
    audit_list.add_argument(
        "--verbose",
        action="store_true",
        help="Include the recorded User-Agent",
    )
    audit_list.add_argument(
        "--json",
        action="store_true",
        help="Emit one JSON object per line",
    )
    audit_list.set_defaults(handler=list_audit_events)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.handler is not restore_copy:
        init_db()
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
