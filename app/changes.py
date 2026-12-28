"""Reviewing, applying and automatically undoing configuration changes."""

import difflib
import json
import math
import re
import threading
import time
from pathlib import Path

from sqlalchemy.orm import Session

from . import dns, engines, journal, models, restore, runtime, sitecheck, storage, trace
from .database import SessionLocal
from .engines import applied
from .locks import FRONTEND_WRITE_LOCK
from .metrics import collector
from .privileged import PrivilegedOperationError, run_helper
from .watch import site_watch

PENDING_PATH = storage.DATA_DIR / "pending.json"
IGNORED_FIELDS = {
    "id", "created_at", "updated_at", "frontend_id", "backend_id", "priority",
    "title", "status_page", "container",
}
NEW_FIELDS = {"udp_timeout": 60}
SECRET_FIELDS = {"stats_pass", "auth_users"}
SETTLE_SECONDS = 1.5
ARRIVED = "moving_done"  # sites of another web server wait for being applied, see moving


def _read_live() -> str:
    return engines.read_live()


def applied_state(live: str) -> dict | None:
    """State of the running configuration, if it was produced by this manager."""
    try:
        state = restore.load_state(restore.APPLIED_DIR / "state.json")
    except restore.RestoreError:
        return None
    return state if state.get("config_sha256") == restore._digest(live.encode("utf-8")) else None


def _listed(value: object) -> object:
    try:
        return json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return value


def _objects(state: dict) -> dict[tuple[str, str], dict]:
    """Flatten a snapshot into named objects a person can recognise."""
    tables = state["tables"]
    names = {row["id"]: row["name"] for row in tables.get("backends", [])}
    certificates = {row["id"]: row["domain"] for row in tables.get("certificates", [])}
    sets = {row["id"]: row["name"] for row in tables.get("certificate_sets", [])}
    objects: dict[tuple[str, str], dict] = {}
    for row in tables.get("backends", []):
        value = {key: item for key, item in row.items() if key not in IGNORED_FIELDS}
        value["auth_users"] = json.loads(row.get("auth_users") or "[]")
        for server in tables.get("servers", []):
            if server["backend_id"] == row["id"]:
                value[f"server {server['name']}"] = {
                    key: item for key, item in server.items()
                    if key not in IGNORED_FIELDS | {"name"}
                }
        objects["service", row["name"]] = value
    for row in tables.get("frontends", []):
        value = {key: item for key, item in row.items() if key not in IGNORED_FIELDS}
        value["default_backend_id"] = names.get(row["default_backend_id"])
        value["ssl_cert_id"] = certificates.get(row.get("ssl_cert_id"))
        value["certificate_set_id"] = sets.get(row.get("certificate_set_id"))
        rules = sorted(
            (rule for rule in tables.get("routing_rules", []) if rule["frontend_id"] == row["id"]),
            key=lambda rule: (rule["priority"], rule["id"]),
        )
        value["rules"] = [
            f"{rule['rule_type']} {rule.get('match_host') or ''}{rule['match_value']} → "
            f"{names.get(rule['backend_id'])}"
            for rule in rules
        ]
        objects["entry", row["name"]] = value
    entries = {row["id"]: row["name"] for row in tables.get("frontends", [])}
    for row in tables.get("passthrough_routes", []):
        value = {key: item for key, item in row.items() if key not in IGNORED_FIELDS}
        value["domains"] = _listed(row.get("domains"))
        value["entry"] = entries.get(row["frontend_id"])
        objects["passthrough", row["name"]] = value
    for row in tables.get("certificate_sets", []):
        members = sorted(
            certificates.get(link["certificate_id"], "?") for link in tables.get("certificate_set_certificates", [])
            if link["certificate_set_id"] == row["id"]
        )
        objects["certificate_set", row["name"]] = {
            "default_certificate_id": certificates.get(row["default_certificate_id"]),
            "certificates": members,
        }
    settings = models.DEFAULT_SETTINGS | {
        row["key"]: row["value"] for row in tables.get("global_config", [])
    }
    for key, value in settings.items():
        if key != "config_backup_limit":
            objects["setting", key] = {"value": value}
    return objects


def compare_states(before: dict, after: dict) -> list[dict]:
    old, new = _objects(before), _objects(after)
    result = []
    for key in sorted(old.keys() | new.keys()):
        kind, name = key
        if key not in old or key not in new:
            result.append({
                "kind": kind, "name": name, "action": "added" if key in new else "removed",
                "fields": [],
            })
            continue
        fields = []
        for field in sorted(old[key].keys() | new[key].keys()):
            left, right = old[key].get(field), new[key].get(field)
            if left == right:
                continue
            # Columns introduced by an update are absent from older snapshots.
            if field not in old[key] and (not right or NEW_FIELDS.get(field) == right):
                continue
            secret = field in SECRET_FIELDS or name in SECRET_FIELDS
            fields.append({
                "field": field,
                "before": "•••" if secret and left else left,
                "after": "•••" if secret and right else right,
            })
        if fields:
            result.append({"kind": kind, "name": name, "action": "changed", "fields": fields})
    return result


def _mask(text: str) -> str:
    lines = []
    for line in text.splitlines():
        # The password may be quoted and contain blanks. In a diff a sign stands in front.
        line = re.sub(r"^([-+ ]?\s*(?:stats auth|user \S+ password)\s).*", r"\1•••", line)
        lines.append(line)
    return "\n".join(lines)


def review(db: Session) -> dict:
    live = _read_live()
    result = {
        "dirty": False, "error": None, "items": None, "diff": "", "pending": pending(),
        "known": False,
    }
    try:
        config, state = restore.generate_consistent(db)
    except ValueError as exc:
        return {**result, "dirty": True, "error": str(exc)}
    result["dirty"] = config != live
    current, chosen = engines.live(), engines.selected(db)
    if current != chosen:
        result["engine"] = {"from": current, "to": chosen, "notes": engines.notes(db, chosen)}
    if result["dirty"] and (current != chosen or not engines.is_running()):
        result["conflicts"] = engines.conflicts(chosen, config)
    applied = applied_state(live)
    result["known"] = applied is not None
    if applied is not None:
        result["items"] = compare_states(applied, state)
    if result["dirty"]:
        # Secrets are masked line by line, so a change of one still shows up.
        diff = difflib.unified_diff(
            live.splitlines() if current == chosen else [], config.splitlines(), "running", "new", lineterm="", n=3
        )
        result["diff"] = _mask("\n".join(diff))
    return result


def _running_tables(db: Session, applied: dict) -> dict:
    """The state that runs, with what has changed since and is no part of a configuration."""
    current = restore.export_state(db)["tables"]
    # Issued certificates and DNS accounts exist outside the database as well.
    tables = {
        **applied["tables"],
        "certificates": current["certificates"],
        "dns_providers": current["dns_providers"],
    }
    restore.forget_missing_certificates(tables)
    # What never reaches the configuration was in force the moment it was saved.
    now = {row["id"]: row for row in current["backends"]}
    tables["backends"] = [
        {**row, **{key: now[row["id"]][key] for key in ("title", "status_page") if row["id"] in now}}
        for row in tables.get("backends", [])
    ]
    tables["global_config"] = restore.keep_backup_limit(tables, current)
    return tables


def discard(db: Session) -> None:
    """Return the saved configuration to what the server is running."""
    applied = applied_state(_read_live())
    if applied is None:
        raise ValueError("The running configuration was not produced from a known saved state")
    tables = _running_tables(db, applied)
    try:
        restore.apply_state(db, {"tables": tables})
        db.query(models.AppSetting).filter_by(key=ARRIVED).delete()
        db.commit()
    except Exception as exc:
        db.rollback()
        raise ValueError(f"Could not discard the changes: {exc}") from exc


def pending() -> dict | None:
    try:
        value = json.loads(PENDING_PATH.read_text(encoding="utf-8"))
        deadline, length = float(value["deadline"]), float(value.get("seconds") or 0)
        if not math.isfinite(deadline):
            return None
        return {"backup": str(value["backup"]), "deadline": deadline, "seconds": length}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def confirm() -> bool:
    with FRONTEND_WRITE_LOCK:
        waiting = pending()
        if waiting is None:
            return False
        before, running = _tables_of(waiting["backup"]), applied.tables()
        PENDING_PATH.unlink(missing_ok=True)
    journal.add_event("confirmed", "good", "configuration")
    if before:
        with SessionLocal() as db:
            dns.forget(db, before, running)
    return True


def _tables_of(backup: str) -> dict:
    """The saved state that belongs to a copy, or nothing if it is unknown."""
    try:
        path = restore.state_path_for(storage.BACKUP_DIR / Path(backup).name)
        return applied.readable(restore.load_state(path)["tables"])
    except restore.RestoreError:
        return {}


def follow_names(db: Session, before: dict, after: dict, final: bool = True) -> list[dict]:
    """DNS records for new names, and none for removed ones as soon as nothing can bring them back.

    The DNS provider may be slow, so this belongs outside of the lock that keeping and undoing wait for."""
    names = dns.follow(db, before, after)
    return names + (dns.forget(db, before, after) or []) if final else names


def prune_backups(limit: int) -> int:
    """Drops old copies, but never the one that a change on trial or a recovery has to return to."""
    if restore.interrupted() is not None:
        return 0
    waiting = pending()
    return storage.prune_backups(limit, {Path(waiting["backup"]).name} if waiting else set())


def installed() -> None:
    """After every installation: a reload empties the tables with blocked clients and revoked passes."""
    runtime.sync(force=True)
    collector.wake()
    site_watch.wake()


def _wait_for_confirmation(backup: str, seconds: float) -> None:
    restore._atomic_write(PENDING_PATH, json.dumps({
        "backup": backup, "deadline": time.time() + seconds, "seconds": seconds,
    }), 0o600)


def _back_to_strangers(backup: str) -> tuple[bool, str]:
    """If only servers of others worked before, they return and there is nothing to install."""
    try:
        returned = json.loads(run_helper("engine-give-back", json_input={"backup": backup, "idle": True}, timeout=150))
    except PrivilegedOperationError as exc:
        return False, str(exc)
    return (True, f"{', '.join(returned['returned'])} is serving again") if returned["returned"] else (False, "")


def _roll_back(backup_name: str, reason: str, announce: bool = True) -> tuple[bool, str]:
    """Reinstall the previous live file. Saved edits stay, so they can be fixed."""
    backup = storage.BACKUP_DIR / Path(backup_name).name
    try:
        config = engines.read_config(backup)
    except OSError as exc:
        message = f"The previous configuration is not available: {exc}"
        if announce:
            journal.add_event("rollback_failed", "critical", "configuration", reason=reason, message=message)
        return False, message
    try:
        state = restore.load_state(restore.state_path_for(backup))
    except restore.RestoreError:
        state = None
    ok, message = _back_to_strangers(backup.name)
    if ok:
        if state is not None:
            restore.record_applied_state(config, state)
    else:
        try:
            ok, answer = restore.apply_generated(config, state, True, engine=engines.of_backup(backup.name))
        except ValueError as exc:
            ok, answer = False, str(exc)
        message = answer if ok or not message else f"{message} {answer}"
    in_place = engines.live() == engines.of_backup(backup.name) and engines.read_live() == config
    if not ok and in_place and " is used by " in message:
        # Nothing was left to undo; the ports may belong to a server that was there before the change.
        ok = True
    installed()
    if ok or announce:
        journal.add_event(
            "rolled_back" if ok else "rollback_failed", "warning" if ok else "critical",
            "configuration", reason=reason, message="" if ok else message,
        )
    if ok:
        try:
            # Servers of others may have been stopped for the ports of the configuration that is gone now.
            run_helper("engine-give-back", json_input={"backup": backup.name}, timeout=150)
        except PrivilegedOperationError as exc:
            message += f" {exc}"
            journal.add_event("rollback_failed", "critical", "configuration", reason=reason, message=str(exc))
    return ok, message


def roll_back_pending(reason: str, announce: bool = True) -> tuple[bool, str]:
    with FRONTEND_WRITE_LOCK:
        waiting = pending()
        if waiting is None:
            return False, "Nothing is waiting for confirmation"
        running = applied.tables()
        ok, message = _roll_back(waiting["backup"], reason, announce)
        # Otherwise it is tried again, unless there is nothing left to return to.
        if ok or not (storage.BACKUP_DIR / Path(waiting["backup"]).name).exists():
            PENDING_PATH.unlink(missing_ok=True)
        previous = applied.tables()
    if ok:
        with SessionLocal() as db:
            follow_names(db, running, previous)
    return ok, message


def finish_interrupted() -> None:
    """Before anything else is installed."""
    mark = restore.interrupted()
    if mark and mark["busy"]:
        raise ValueError("Another change is being applied right now")
    if mark:
        try:
            recover()
        except (PrivilegedOperationError, OSError) as exc:
            raise ValueError(f"An interrupted change could not be undone yet: {exc}") from exc


def put_back() -> str:
    """After an installation that failed half-way; the guard goes on when this does not succeed."""
    mark = restore.interrupted()
    if mark is None or mark["busy"]:
        return ""
    try:
        recover("the new configuration could not be installed completely")
    except Exception as exc:
        print(f"recovery: {type(exc).__name__}: {exc}", flush=True)
    if restore.APPLYING_PATH.exists() or pending() is not None:
        return " The previous configuration returns as soon as the server allows it."
    return " The previous configuration is in place."


def recover(reason: str = "the manager was stopped while it was applying a configuration") -> None:
    """After a crash or a power failure in the middle of an apply: back to what worked before."""
    with FRONTEND_WRITE_LOCK:
        mark = restore.interrupted()
        if mark and mark["busy"]:
            return
        run_helper("recover", timeout=150)
        if mark is None:
            return
        with restore.in_progress():  # stays marked if this is cut off or fails as well
            if pending() is None:
                # The first copy made since then is the configuration that was replaced.
                made = restore.made_since(mark)
                if made:
                    ok, _message = _roll_back(made[0], reason)
                    if not ok:  # tried again like after a trial, and the owner can keep what there is
                        _wait_for_confirmation(made[0], 1)
        restore.APPLYING_PATH.unlink(missing_ok=True)


def _refused(message: str) -> None:
    journal.add_event("apply_failed", "warning", "configuration", message=message[:500])


def _closed_on_purpose(db: Session, items: list[dict]) -> set[str]:
    """Sites that the new configuration itself answers with an error."""
    closed = set()
    for item in items:
        scheme = "https" if item["tls"] else "http"
        expected = trace.trace(
            db, f"{scheme}://{item['host']}:{item['port']}/", live=False, entry=item.get("frontend_id"),
        )
        if expected["outcome"] == "503":
            closed.add(f"{item['host']}:{item['port']}")
    return closed


def apply(
    db: Session,
    *,
    confirm_seconds: int = 0,
    check_sites: bool = True,
    take_over: bool = False,
    finalize=None,
) -> dict:
    """Apply with a before/after check of every published site.

    When a site that worked stops answering, the previous configuration is put
    back at once. With ``confirm_seconds`` it is also put back unless somebody
    confirms in time, which covers losing access to the manager itself.
    """
    with FRONTEND_WRITE_LOCK:
        finish_interrupted()
        if pending() is not None:
            raise ValueError("The previous change is still waiting for confirmation")
        config, state = restore.generate_consistent(db)
        items = sitecheck.targets(db) if check_sites else []
        closed = _closed_on_purpose(db, items)
        before = sitecheck.check_all(items)
        known, server, running = restore._backup_names(), engines.live(), applied.tables()
        backup, rolled_back = None, False
        with restore.in_progress():
            try:
                if pending() is not None:  # of the command line, while the sites were being checked
                    raise ValueError("The previous change is still waiting for confirmation")
                ok, message = restore.apply_generated(config, state, True, take_over=take_over)
                if not ok:
                    _refused(message)
                    raise ValueError(message)
                runtime.sync(force=True)
                created = sorted(restore._backup_names() - known, key=restore.made_at)
                backup = created[-1] if created else None

                sites: list[dict] = []
                if items:
                    time.sleep(SETTLE_SECONDS)
                    sites = sitecheck.compare(before, sitecheck.check_all(items), closed)
                    if any(site["broken"] for site in sites):
                        # One retry tells a slow start from a real failure.
                        time.sleep(2)
                        sites = sitecheck.compare(before, sitecheck.check_all(items), closed)
                broken = [site["site"] for site in sites if site["broken"]]
                if broken and backup:
                    rolled_back, message = _roll_back(backup, f"no answer from {', '.join(broken)}")
                    if not rolled_back:
                        _wait_for_confirmation(backup, 1)  # so that it is tried again
                        raise ValueError(f"Sites stopped answering and the rollback failed: {message}")
                else:
                    journal.add_event(
                        "applied", "good", "configuration", sites=len(sites), backup=backup or "",
                        confirm_seconds=confirm_seconds if backup else 0,
                    )
                    if engines.live() != server:
                        journal.add_event("server_changed", "good", engines.LABELS[engines.live()], before=engines.LABELS[server])
                    if confirm_seconds and backup:
                        _wait_for_confirmation(backup, confirm_seconds)
            except restore.Unsettled as exc:
                _refused(str(exc))
                raise ValueError(f"{exc}{put_back()}") from exc
            except ValueError:  # refused, or already undone
                restore.APPLYING_PATH.unlink(missing_ok=True)
                raise
            except Exception:  # installed, but nobody would look after it any more
                put_back()
                raise
        if not rolled_back:
            db.query(models.AppSetting).filter_by(key=ARRIVED).delete()
            db.commit()
        if finalize and not rolled_back:
            message += finalize(db, config)
        on_trial, tables = bool(confirm_seconds and backup), applied.tables()
        collector.wake()
        site_watch.wake()
    names = [] if rolled_back else follow_names(db, running, tables, final=not on_trial)
    if names and on_trial:
        with FRONTEND_WRITE_LOCK:  # what the DNS took is not taken from the time to decide
            waiting = pending()
            if waiting and waiting["backup"] == backup:
                _wait_for_confirmation(backup, confirm_seconds)
    return {
        "dns": names,
        "ok": not rolled_back, "rolled_back": rolled_back, "message": message,
        "sites": sites, "broken": broken, "pending": pending(),
    }


def follow_containers(db: Session, resolve) -> list[str]:
    """New addresses of containers, for what is saved and for what runs.

    Edits the owner has not applied stay unapplied: the new configuration is made from the state
    that runs, with nothing but the addresses replaced. A trial goes on, and what it may return
    to is put right in the same way afterwards. Returns the names of the services that moved.
    """
    from . import assistant, containers  # which go by this module

    def where(link: str, current: tuple[str, int]) -> tuple[str, int] | None:
        now = resolve(link, current)
        if now and now not in (current, containers.NOWHERE):
            try:  # a container on the network of this machine could come to stand for the manager
                assistant._keep_out(db, *now)
            except ValueError:
                containers.refused.add(now)
                return containers.NOWHERE
        return now

    with FRONTEND_WRITE_LOCK:
        if restore.interrupted() is not None:
            raise ValueError("Another change is being applied right now")
        links = {}
        for server in db.query(models.Server).filter(models.Server.container != ""):
            now = where(server.container, (server.address, server.port))
            links[server.id, server.address, server.port] = server.container
            if now and now != (server.address, server.port):
                server.address, server.port = now
        db.commit()
        known = applied_state(_read_live())
        if known is None:
            return []
        tables, went = _running_tables(db, known), {}
        names = {row["id"]: row["name"] for row in tables.get("backends", [])}
        for index, row in enumerate(tables.get("servers", [])):
            link = row.get("container") or links.get((row["id"], row["address"], row["port"]), "")
            now = where(link, (row["address"], row["port"]))
            if now and now != (row["address"], row["port"]):
                tables["servers"][index] = {**row, "address": now[0], "port": now[1], "container": link}
                went.setdefault(names.get(row["backend_id"], ""), (link.rpartition(":")[0], now))
        if not went:
            return []
        try:
            restore.apply_state(db, {"tables": tables})
            db.flush()
            db.expire_all()
            config, state = engines.generate(db), restore.export_state(db)
        finally:
            db.rollback()
        copies = restore._backup_names()
        try:
            ok, message = restore.apply_generated(config, state, True)
        except Exception as exc:
            raise ValueError(f"{exc}{put_back()}") from exc
        if not ok:
            raise ValueError(message)
        # What was replaced leads nowhere, and a container that starts all over must not push out good copies.
        waiting = pending()
        for name in restore._backup_names() - copies:
            if not waiting or Path(waiting["backup"]).name != name:
                storage.remove_backup_files(storage.BACKUP_DIR / name)
        installed()
    for service, (container, address) in went.items():
        if address == containers.NOWHERE:
            journal.add_event("container_lost", "warning", service, container=container)
        else:
            journal.add_event("container_moved", "info", service, container=container, address=f"{address[0]}:{address[1]}")
    return sorted(went)


class _Guard:
    """Ends trials and finishes what was cut off. A problem with one does not keep the other waiting."""

    def __init__(self) -> None:
        self.recovered = False
        self.failures: dict[str, int] = {}
        self.next_try: dict[str, float] = {}

    def look(self) -> None:
        for name, action in (("recovery", self._recover), ("rollback", self._end_trial)):
            if time.monotonic() < self.next_try.get(name, 0):
                continue
            try:
                action()
                self.failures[name] = 0
            except Exception as exc:  # keep guarding future changes
                self.failures[name] = failures = self.failures.get(name, 0) + 1
                self.next_try[name] = time.monotonic() + min(300, 5 * 2 ** failures)
                print(f"{name} failed, trying again: {type(exc).__name__}: {exc}", flush=True)

    def _recover(self) -> None:
        if not self.recovered or restore.APPLYING_PATH.exists():
            with FRONTEND_WRITE_LOCK:  # whatever is going on here has finished then
                if not self.recovered or restore.APPLYING_PATH.exists():
                    recover()
            self.recovered = True

    def _end_trial(self) -> None:
        waiting = pending()
        if waiting is None:
            return
        left = waiting["deadline"] - time.time()
        if waiting["seconds"] and left > waiting["seconds"] + 5:
            # The clock was set back; nobody should wait a day for it.
            _wait_for_confirmation(waiting["backup"], waiting["seconds"])
        elif left <= 0:
            ok, message = roll_back_pending("not confirmed in time", announce=not self.failures.get("rollback"))
            if not ok and pending() is not None:
                raise RuntimeError(message)


def _guard() -> None:
    guard = _Guard()
    while True:
        time.sleep(1)
        guard.look()


def start_guard() -> None:
    threading.Thread(target=_guard, name="apply-guard", daemon=True).start()
