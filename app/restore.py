"""Restore points: snapshot and restore of the Reverse Proxy Manager desired state.

The database holds the *desired* state, which is normally ahead of the live
configuration: by the time a user presses Apply, the edits being applied are
already committed. A backup of the outgoing configuration must therefore not be
paired with the current database, but with the state that generated it.

``data/applied/`` keeps that state: a snapshot of the configuration tables and
certificates taken when the live configuration was generated, together with the
SHA-256 of that configuration. When the next Apply replaces the live file, the
snapshot is attached to the backup of exactly that file as
``<engine>_<ts>.state.json`` and ``<engine>_<ts>.certs``. If the live file was
changed by anything else, the hashes differ and the backup stays config-only.

Users, sessions and security events are never part of a snapshot.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.orm import Session

from . import engines, ssl_manager, storage

APPLIED_DIR = storage.DATA_DIR / "applied"
APPLYING_PATH = storage.DATA_DIR / "applying.json"
MAX_STATE_BYTES = 10_000_000
# A refusal comes sooner. After this long the helper may have been given up on, and still be at work.
SLOW_SECONDS = 50

# Order used to DELETE rows: children before parents. Inserts run in reverse.
CONFIG_TABLES: tuple[str, ...] = (
    "passthrough_routes",
    "routing_rules",
    "servers",
    "frontend_certificates",
    "certificate_set_certificates",
    "frontends",
    "backends",
    "certificate_sets",
    "certificates",
    "dns_providers",
    "global_config",
)


class RestoreError(ValueError):
    pass


class Unsettled(RestoreError):
    """The installation failed, but something may have changed. The mark stays for ``changes.recover``."""


def state_path_for(config_path: Path) -> Path:
    return config_path.with_suffix(".state.json")


def certs_dir_for(config_path: Path) -> Path:
    return config_path.with_suffix(".certs")


def export_state(db: Session) -> dict:
    tables = {}
    for table in CONFIG_TABLES:
        rows = db.execute(text(f'SELECT * FROM "{table}"')).mappings().all()
        tables[table] = [dict(row) for row in rows]
    return {
        "version": storage.STATE_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tables": tables,
        "certificate_files": [],
    }


def generate_consistent(db: Session) -> tuple[str, dict]:
    """Generate the configuration together with the state it was built from."""
    for _attempt in range(3):
        db.expire_all()
        before = export_state(db)
        config = engines.generate(db)
        if export_state(db)["tables"] == before["tables"]:
            return config, before
    raise RestoreError("Configuration is being edited right now; try again")


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def record_applied_state(config: str, state: dict) -> None:
    """Remember which state (and certificates) produced the live configuration."""
    certs_dir = APPLIED_DIR / "certs"
    certs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    entries = []
    for row in state["tables"].get("certificates", []):
        combined_path = (row.get("combined_path") or "").strip()
        if not combined_path:
            continue
        try:
            data = _safe_cert_path(combined_path).read_bytes()
        except (OSError, RestoreError):
            continue
        digest = _digest(data)
        _atomic_write(certs_dir / f"{digest}.pem", data.decode("utf-8"), 0o600)
        entries.append({
            "certificate_id": row.get("id"),
            "file": f"{digest}.pem",
            "combined_path": combined_path,
            "cert_path": row.get("cert_path") or "",
            "key_path": row.get("key_path") or "",
            "sha256": digest,
        })
    payload = {
        **state,
        "config_sha256": _digest(config.encode("utf-8")),
        "certificate_files": entries,
    }
    _atomic_write(
        APPLIED_DIR / "state.json",
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
        0o600,
    )
    keep = {entry["file"] for entry in entries}
    for path in certs_dir.glob("*.pem"):
        if path.name not in keep:
            path.unlink(missing_ok=True)


def attach_applied_state(backup_path: Path) -> bool:
    """Turn a config backup into a restore point if its state is known."""
    try:
        state = load_state(APPLIED_DIR / "state.json")
        if state.get("config_sha256") != _digest(backup_path.read_bytes()):
            return False
        certs_dir = certs_dir_for(backup_path)
        certs_dir.mkdir(exist_ok=True, mode=0o700)
        for name in {entry["file"] for entry in state["certificate_files"]}:
            shutil.copy2(APPLIED_DIR / "certs" / name, certs_dir / name)
        # Written last: its presence marks the restore point as complete.
        _atomic_write(
            state_path_for(backup_path),
            json.dumps(state, ensure_ascii=False, separators=(",", ":")),
            0o600,
        )
        return True
    except (OSError, RestoreError):
        shutil.rmtree(certs_dir_for(backup_path), ignore_errors=True)
        return False


def _backup_names() -> set[str]:
    return {path.name for path in storage.backup_files()}


def made_at(name: str) -> str:
    """The part of a backup's name that says when, whichever server it belongs to."""
    return name.partition("_")[2]


_installing = 0  # how many of the blocks below this process is in; they hold FRONTEND_WRITE_LOCK


def _process(pid: int) -> str:
    """Number and start time, because numbers are used again."""
    try:
        return f"{pid} {Path(f'/proc/{pid}/stat').read_text().rpartition(')')[2].split()[19]}"
    except (OSError, IndexError):
        return ""


def interrupted() -> dict | None:
    """What the mark says, unless whoever left it is still at work, for example the command line."""
    try:
        mark = json.loads(APPLYING_PATH.read_text(encoding="utf-8"))
        owner = str(mark["process"])
        known = mark.get("known")  # missing in marks of 4.5.0
        mark = {
            "newest": str(mark["newest"]), "known": set(map(str, known)) if isinstance(known, list) else None, "busy": False,
        }
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):
        return {"newest": None, "known": None, "busy": False}
    pid = owner.partition(" ")[0]
    if pid != str(os.getpid()) and pid.isdigit() and _process(int(pid)) == owner:
        mark["busy"] = True
    return mark


@contextmanager
def in_progress():
    """Leaves a mark on the disk while a configuration is being installed.

    If it is still there when the manager starts, the work was cut off by a crash or a power
    failure, and ``changes.recover`` brings the previous configuration back."""
    global _installing
    _installing += 1
    try:
        if _installing == 1:  # otherwise part of something larger, which looks after the mark
            before = interrupted()  # only while that is being undone
            if before and before["busy"]:
                raise RestoreError("Another change is being applied right now")
            if before is None or before["newest"] is None:
                names = _backup_names()
                before = {"newest": max(map(made_at, names), default=""), "known": names}
            mark = {"newest": before["newest"], "process": _process(os.getpid())}
            if before["known"] is not None:
                mark["known"] = sorted(before["known"])
            _atomic_write(APPLYING_PATH, json.dumps(mark), 0o600)
        yield
        if _installing == 1:
            APPLYING_PATH.unlink(missing_ok=True)
    finally:
        _installing -= 1


def made_since(mark: dict) -> list[str]:
    """Copies made after the mark, the first one first. Their names say little when the clock was set back."""
    if mark["known"] is not None:
        names = _backup_names() - mark["known"]
    elif mark["newest"] is not None:
        names = {name for name in _backup_names() if made_at(name) > mark["newest"]}
    else:
        names = set()
    return sorted(names, key=made_at)


def _in_place() -> list | None:
    """Which server runs and what every one of them would read; None if that cannot be said."""
    live = engines.live()
    found: list = [live]
    for name in engines.NAMES:
        try:
            found.append(engines.config_path(name).read_bytes())
        except FileNotFoundError:
            found.append(None)
        except OSError as exc:
            if name == live:
                return None
            found.append(type(exc).__name__)
    return found


def apply_generated(
    config: str, state: dict | None, reload_service: bool, *, engine: str = "", take_over: bool = False,
) -> tuple[bool, str]:
    """Apply a configuration and keep backups paired with their own state.

    False means that everything is as it was before; ``Unsettled`` is raised when that is not certain."""
    with in_progress():
        known, before, started = _backup_names(), _in_place(), time.monotonic()
        ok, message = engines.apply(engine or engines.of_state(state), config, reload_service, take_over)
        for name in _backup_names() - known:
            attach_applied_state(storage.BACKUP_DIR / name)
        if not ok and (before is None or time.monotonic() - started > SLOW_SECONDS or _in_place() != before):
            raise Unsettled(message)
        if ok and state is not None:
            try:
                record_applied_state(config, state)
            except (OSError, ValueError) as exc:
                message += f" Restore point warning: the applied state was not recorded ({exc})."
    return ok, message


def record_live_state_if_unchanged(db: Session) -> None:
    """Adopt an installation whose live configuration matches the database."""
    if interrupted() is not None:
        return  # what is live now is about to be replaced by what was there before
    try:
        live = engines.config_path(engines.live()).read_text(encoding="utf-8")
        state_file = APPLIED_DIR / "state.json"
        if state_file.is_file():
            if load_state(state_file).get("config_sha256") == _digest(live.encode("utf-8")):
                return
        config, state = generate_consistent(db)
        if config == live:
            record_applied_state(config, state)
    except (OSError, ValueError):
        # Only affects whether the next backup can carry a snapshot.
        return


def load_state(path: Path) -> dict:
    if not path.is_file():
        raise RestoreError(f"Restore point snapshot not found: {path.name}")
    if path.stat().st_size > MAX_STATE_BYTES:
        raise RestoreError("Restore point snapshot is too large")
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RestoreError(f"Restore point snapshot is unreadable: {exc}") from exc
    if not isinstance(state, dict) or state.get("version") != storage.STATE_VERSION:
        raise RestoreError("Unsupported restore point snapshot version")
    tables = state.get("tables")
    if not isinstance(tables, dict):
        raise RestoreError("Restore point snapshot has no table data")
    for table in CONFIG_TABLES:
        rows = tables.get(table, [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise RestoreError(f"Restore point snapshot table '{table}' is malformed")
    files = state.get("certificate_files", [])
    if not isinstance(files, list) or any(
        not isinstance(item, dict)
        or not isinstance(item.get("file"), str)
        or not isinstance(item.get("combined_path"), str)
        for item in files
    ):
        raise RestoreError("Restore point certificate metadata is malformed")
    return state


def _table_columns(db: Session, table: str) -> set[str]:
    rows = db.execute(text(f'PRAGMA table_info("{table}")')).all()
    return {row[1] for row in rows}


def forget_missing_certificates(tables: dict) -> None:
    """Drop references to certificates that were deleted since the snapshot."""
    known = {row["id"] for row in tables.get("certificates", [])}
    sets = {row["id"] for row in tables.get("certificate_sets", []) if row["default_certificate_id"] in known}
    tables["certificate_sets"] = [row for row in tables.get("certificate_sets", []) if row["id"] in sets]
    tables["frontend_certificates"] = [
        row for row in tables.get("frontend_certificates", []) if row["certificate_id"] in known
    ]
    tables["certificate_set_certificates"] = [
        row for row in tables.get("certificate_set_certificates", [])
        if row["certificate_id"] in known and row["certificate_set_id"] in sets
    ]
    tables["frontends"] = [
        {
            **row,
            "ssl_cert_id": row.get("ssl_cert_id") if row.get("ssl_cert_id") in known else None,
            "certificate_set_id": row.get("certificate_set_id") if row.get("certificate_set_id") in sets else None,
        }
        for row in tables.get("frontends", [])
    ]


def keep_newer(tables: dict, current: dict, seen: dict | None = None, replaced: set[str] = frozenset()) -> dict:
    """The snapshot with the DNS accounts and certificates as they are now.

    They exist outside the database as well, and Certbot goes on renewing them. Rows that are
    in ``seen`` too are not news. ``replaced`` names certificate files that return with the snapshot.
    """
    result, moved = dict(tables), {}
    for name, same in (("dns_providers", ("credential_ref", "name")), ("certificates", ("combined_path",))):
        rows, now = [dict(row) for row in result.get(name, [])], current.get(name, [])
        taken, twins = {row["id"] for row in rows}, {}
        for key in same:
            for row in now:
                if row["id"] not in twins and row.get(key):
                    used = {twin["id"] for twin in twins.values()}
                    twin = next((item for item in rows if item.get(key) == row[key] and item["id"] not in used), None)
                    if twin:
                        twins[row["id"]] = twin
        free = max([0, *taken, *(row["id"] for row in now)])
        for row in now:
            twin, news = twins.get(row["id"]), row not in (seen or {}).get(name, [])
            if twin is None and not news:
                continue
            number = twin["id"] if twin else row["id"]
            if twin is None and number in taken:
                free += 1
                number = free
            moved[name, row["id"]] = number
            row = {**row, "id": number}
            if row.get("dns_provider_id"):
                row["dns_provider_id"] = moved.get(("dns_providers", row["dns_provider_id"]))
            if twin is None:
                rows.append(row)
            elif news and row.get("combined_path") not in replaced:
                twin.update(row)
        if name == "dns_providers":
            # Accounts that swapped their names since: the one that is gone gives way.
            used = {number for (_name, _id), number in moved.items()}
            for row in [row for row in rows if row["id"] not in used]:
                heir = next((item for item in rows if item is not row and item["name"] == row["name"]), None)
                if heir:
                    rows.remove(row)
                    result["certificates"] = [
                        {**item, "dns_provider_id": heir["id"]} if item.get("dns_provider_id") == row["id"] else item
                        for item in result.get("certificates", [])
                    ]
        result[name] = rows
    return result


def keep_backup_limit(tables: dict, current: dict) -> list[dict]:
    """The settings of a snapshot; how many copies to keep is no part of a configuration."""
    kept = [row for row in current.get("global_config", []) if row["key"] == "config_backup_limit"]
    return [
        row for row in tables.get("global_config", []) if row["key"] != "config_backup_limit"
    ] + [{key: value for key, value in row.items() if key != "id"} for row in kept]


def apply_state(db: Session, state: dict) -> None:
    tables = state.get("tables")
    if not isinstance(tables, dict):
        raise RestoreError("Snapshot has no table data")
    for table in CONFIG_TABLES:
        rows = tables.get(table, [])
        if not isinstance(rows, list):
            raise RestoreError(f"Snapshot table '{table}' is malformed")

    for table in CONFIG_TABLES:
        db.execute(text(f'DELETE FROM "{table}"'))

    for table in reversed(CONFIG_TABLES):
        rows = tables.get(table, [])
        if not rows:
            continue
        columns = _table_columns(db, table)
        for row in rows:
            keys = [column for column in row if column in columns]
            if not keys:
                raise RestoreError(f"Snapshot row for '{table}' has no known columns")
            column_sql = ", ".join(f'"{key}"' for key in keys)
            value_sql = ", ".join(f":{key}" for key in keys)
            db.execute(
                text(f'INSERT INTO "{table}" ({column_sql}) VALUES ({value_sql})'),
                {key: row[key] for key in keys},
            )


def _safe_cert_path(raw_path: str) -> Path:
    cert_root = ssl_manager.CERT_DIR.resolve()
    candidate = Path(os.path.abspath(raw_path))
    if not candidate.is_relative_to(cert_root):
        raise RestoreError(f"Certificate path outside the managed directory: {raw_path}")
    if candidate == cert_root:
        raise RestoreError("Invalid certificate path")
    return candidate


def _split_combined(content: str) -> tuple[str, str]:
    index = content.find("-----BEGIN ")
    while index != -1:
        header_end = content.find("\n", index)
        header = content[index : header_end if header_end != -1 else len(content)]
        if "PRIVATE KEY" in header:
            cert_part = content[:index]
            key_part = content[index:]
            if "BEGIN CERTIFICATE" not in cert_part:
                raise RestoreError("Certificate snapshot does not contain a certificate")
            return cert_part, key_part
        index = content.find("-----BEGIN ", index + 10)
    raise RestoreError("Certificate snapshot does not contain a private key")


def _atomic_write(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, raw_path = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(raw_path)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _installed_certificate_is_current(combined_path: str, snapshot: Path) -> bool:
    """Keep an installed certificate that was renewed after the snapshot."""
    installed = _safe_cert_path(combined_path)
    if not installed.is_file():
        return False
    installed_expiry = ssl_manager.get_cert_expiry(str(installed))
    snapshot_expiry = ssl_manager.get_cert_expiry(str(snapshot))
    if installed_expiry is None or snapshot_expiry is None or installed_expiry < snapshot_expiry:
        return False
    try:
        ssl_manager._validate_cert_pair(installed, installed)
    except ValueError:
        return False
    return True


def _planned_certificate_writes(backup_path: Path, state: dict) -> list[tuple[Path, str, int]]:
    certs_dir = certs_dir_for(backup_path)
    writes: list[tuple[Path, str, int]] = []
    provided: set[str] = set()
    for entry in state.get("certificate_files", []):
        source = certs_dir / Path(entry["file"]).name
        if not source.is_file():
            raise RestoreError(f"Certificate snapshot file is missing: {entry['file']}")
        data = source.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if entry.get("sha256") and digest != entry["sha256"]:
            raise RestoreError(f"Certificate snapshot file is corrupted: {entry['file']}")
        content = data.decode("utf-8")
        cert_part, key_part = _split_combined(content)
        provided.add(entry["combined_path"])
        if _installed_certificate_is_current(entry["combined_path"], source):
            continue
        writes.append((_safe_cert_path(entry["combined_path"]), content, 0o600))
        if entry.get("cert_path"):
            writes.append((_safe_cert_path(entry["cert_path"]), cert_part, 0o644))
        if entry.get("key_path"):
            writes.append((_safe_cert_path(entry["key_path"]), key_part, 0o600))

    for row in state["tables"].get("certificates", []):
        combined_path = (row.get("combined_path") or "").strip()
        if not combined_path or combined_path in provided:
            continue
        if not Path(combined_path).is_file():
            raise RestoreError(
                f"Certificate files for '{row.get('domain') or row.get('id')}' are missing "
                "and are not stored in this restore point"
            )
    return writes


def _restore_files(before_files: dict[Path, tuple[str | None, int | None]]) -> None:
    for path, (previous, mode) in before_files.items():
        try:
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                _atomic_write(path, previous, mode or 0o600)
        except OSError:
            continue


def apply_restore_point(db: Session, backup_path: Path) -> str:
    """Restore desired state and certificate files from a restore point.

    Returns the regenerated configuration that was applied.
    """
    state = load_state(state_path_for(backup_path))
    writes = _planned_certificate_writes(backup_path, state)

    before_files: dict[Path, tuple[str | None, int | None]] = {}
    for path, _content, _mode in writes:
        if path in before_files:
            continue
        if path.is_file():
            before_files[path] = (path.read_text(encoding="utf-8"), path.stat().st_mode & 0o777)
        else:
            before_files[path] = (None, None)

    before_state = export_state(db)

    try:
        for path, content, mode in writes:
            _atomic_write(path, content, mode)
        tables = keep_newer(
            state["tables"], before_state["tables"], replaced={str(path) for path, _content, _mode in writes},
        )
        tables["global_config"] = keep_backup_limit(tables, before_state["tables"])
        apply_state(db, {"tables": tables})
        db.flush()
        db.expire_all()
        generated, engine = engines.generate(db), engines.selected(db)
        restored_state = export_state(db)
        # The check takes seconds, and nobody else can write to the database before this ends.
        db.rollback()
        valid, message = engines.validate(engine, generated)
        if not valid:
            raise RestoreError(
                f"Restored state produces an invalid configuration: {message}"
            )
        restored_state["tables"] = keep_newer(
            restored_state["tables"], export_state(db)["tables"], seen=before_state["tables"],
        )
        apply_state(db, restored_state)
        db.commit()
        db.expire_all()
    except RestoreError:
        db.rollback()
        _restore_files(before_files)
        raise
    except Exception as exc:
        db.rollback()
        _restore_files(before_files)
        raise RestoreError(f"Could not restore desired state: {exc}") from exc

    problem = None
    try:
        ok, message = apply_generated(generated, restored_state, True)
    except Exception as exc:
        ok, message, problem = False, str(exc), exc
    if not ok:
        try:
            # Certificates and DNS accounts may have been added or renewed meanwhile.
            now = export_state(db)["tables"]
            apply_state(db, {"tables": keep_newer(before_state["tables"], now, seen=restored_state["tables"])})
            db.commit()
        except Exception as exc:
            db.rollback()
            print(f"restore: the database could not be rolled back: {type(exc).__name__}: {exc}", flush=True)
        _restore_files(before_files)
        if problem and not isinstance(problem, RestoreError):
            raise problem
        raise (type(problem) if problem else RestoreError)(
            "The web server did not accept the restored configuration; "
            f"database and certificate files were rolled back: {message}"
        )
    return generated
