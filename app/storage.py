"""Where the manager keeps its files, and the backups made before each change."""

import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
BACKUP_DIR = DATA_DIR / "backups"
TMP_DIR = DATA_DIR / "tmp"
CRT_LIST_DIR = DATA_DIR / "certs" / "crt-lists"
# Version 1 snapshots (2026-12) paired a backup with the wrong database state and
# are deliberately not accepted as restore points.
STATE_VERSION = 2
# Of any web server: name, moment and suffix.
BACKUP_RE = re.compile(r"(haproxy|nginx|caddy)_(\d{8})_(\d{6})(?:_(\d{6}))?\.(?:cfg|conf|json)")


def _backup_state_path(config_path: Path) -> Path:
    return config_path.with_suffix(".state.json")


def _backup_certs_dir(config_path: Path) -> Path:
    return config_path.with_suffix(".certs")


def backup_has_state(config_path: Path) -> bool:
    try:
        state = json.loads(_backup_state_path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(state, dict) and state.get("version") == STATE_VERSION


def remove_backup_files(config_path: Path) -> None:
    config_path.unlink(missing_ok=True)
    _backup_state_path(config_path).unlink(missing_ok=True)
    shutil.rmtree(_backup_certs_dir(config_path), ignore_errors=True)


def backup_files() -> list[Path]:
    """Backups of every engine, the newest first."""
    if not BACKUP_DIR.is_dir():
        return []
    return sorted(
        (path for path in BACKUP_DIR.iterdir() if BACKUP_RE.fullmatch(path.name)),
        key=lambda path: path.name.split("_", 1)[1],
        reverse=True,
    )


def get_backups() -> list[dict]:
    backups = []
    for f in backup_files():
        backups.append({
            "filename": f.name,
            "engine": f.name.split("_", 1)[0],
            "path": str(f),
            "size": f.stat().st_size,
            "created": _backup_created_at(f).isoformat(),
            "has_state": backup_has_state(f),
        })
    return backups


def _backup_created_at(path: Path) -> datetime:
    match = BACKUP_RE.fullmatch(path.name)
    if match:
        value = datetime.strptime(
            f"{match.group(2)}{match.group(3)}{match.group(4) or '000000'}",
            "%Y%m%d%H%M%S%f",
        )
        return value.replace(tzinfo=timezone.utc)
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


def prune_backups(limit: int, keep: frozenset[str] | set[str] = frozenset()) -> int:
    if not 5 <= limit <= 500:
        raise ValueError("Config backup limit must be between 5 and 500")
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    deleted = 0
    for path in backup_files()[limit:]:
        if path.name in keep:
            continue
        remove_backup_files(path)
        deleted += 1
    # Remove orphaned restore-point sidecars whose config file is gone.
    remaining = {path.stem for path in backup_files()}
    for sidecar in BACKUP_DIR.glob("*_*.state.json"):
        if sidecar.name.removesuffix(".state.json") not in remaining:
            sidecar.unlink(missing_ok=True)
    for sidecar_dir in BACKUP_DIR.glob("*_*.certs"):
        if sidecar_dir.name.removesuffix(".certs") not in remaining:
            shutil.rmtree(sidecar_dir, ignore_errors=True)
    return deleted


def storage_summary() -> dict:
    backups = get_backups()
    crt_lists = []
    if CRT_LIST_DIR.is_dir():
        for path in sorted(CRT_LIST_DIR.glob("*.txt")):
            crt_lists.append({
                "filename": path.name,
                "size": path.stat().st_size,
            })
    return {
        "config_backup_count": len(backups),
        "config_backup_bytes": sum(item["size"] for item in backups),
        "crt_list_count": len(crt_lists),
        "crt_list_bytes": sum(item["size"] for item in crt_lists),
    }
