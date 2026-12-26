"""Metrics history and event journal, kept apart from the configuration database.

``data/metrics.db`` can be deleted at any time: it holds observations only and
is neither part of restore points nor required for managing the web server.
"""

import functools
import json
import sqlite3
import threading
import time
from collections import deque
from pathlib import Path

from . import storage

DB_PATH: Path = storage.DATA_DIR / "metrics.db"
MINUTE_RETENTION = 48 * 3600
QUARTER_RETENTION = 90 * 86400
EVENT_RETENTION = 180 * 86400
SCHEMA = """
CREATE TABLE IF NOT EXISTS minute (
    ts INTEGER NOT NULL, proxy TEXT NOT NULL,
    req INTEGER NOT NULL, e4 INTEGER NOT NULL, e5 INTEGER NOT NULL,
    bin INTEGER NOT NULL, bout INTEGER NOT NULL,
    ms REAL NOT NULL, conn INTEGER NOT NULL, up REAL,
    PRIMARY KEY (proxy, ts)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS quarter (
    ts INTEGER NOT NULL, proxy TEXT NOT NULL,
    req INTEGER NOT NULL, e4 INTEGER NOT NULL, e5 INTEGER NOT NULL,
    bin INTEGER NOT NULL, bout INTEGER NOT NULL,
    ms REAL NOT NULL, conn INTEGER NOT NULL, up REAL,
    PRIMARY KEY (proxy, ts)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL,
    severity TEXT NOT NULL, subject TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
"""
FIELDS = ("req", "e4", "e5", "bin", "bout", "ms", "conn", "up")

_lock = threading.Lock()
_listeners: list = []
_prepared: Path | None = None
recent: deque = deque(maxlen=200)


def _connect() -> sqlite3.Connection:
    global _prepared
    # The file may be deleted at any time, even while the manager is running.
    new = _prepared != DB_PATH or not DB_PATH.exists()
    if new:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=5)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA synchronous=NORMAL")
        if new:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(SCHEMA)
            _prepared = DB_PATH
    except sqlite3.Error:
        connection.close()
        raise
    return connection


def _healing(function):
    """A damaged file is put aside and a new one begins: observations are not worth an outage."""
    @functools.wraps(function)
    def wrapper(*arguments, **options):
        try:
            return function(*arguments, **options)
        except sqlite3.DatabaseError as exc:
            if getattr(exc, "sqlite_errorcode", 0) & 0xFF not in {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}:
                raise
            damaged = DB_PATH.with_name(f"{DB_PATH.name}.damaged")
            print(f"{DB_PATH.name} is damaged and was put aside as {damaged.name}: {exc}", flush=True)
            for ending in ("-wal", "-shm"):
                DB_PATH.with_name(DB_PATH.name + ending).unlink(missing_ok=True)
            if DB_PATH.exists():
                DB_PATH.replace(damaged)
            return function(*arguments, **options)
    return wrapper


def subscribe(callback) -> None:
    _listeners.append(callback)


@_healing
def _store_event(event: dict) -> int:
    with _lock:
        connection = _connect()
        try:
            with connection:
                return connection.execute(
                    "INSERT INTO events(ts, kind, severity, subject, data) VALUES (?,?,?,?,?)",
                    (event["ts"], event["kind"], event["severity"], event["subject"], json.dumps(event["data"], ensure_ascii=False)),
                ).lastrowid
        finally:
            connection.close()


def add_event(kind: str, severity: str, subject: str, **data) -> dict:
    event = {
        "ts": time.time(), "kind": kind, "severity": severity,
        "subject": subject, "data": data,
    }
    try:
        event["id"] = _store_event(event)
    except (sqlite3.Error, OSError) as exc:  # a full disk must not stop what is being reported
        print(f"journal: {kind} {subject}: {exc}", flush=True)
        event["id"] = recent[-1]["id"] + 1 if recent else 1
    recent.append(event)
    for callback in _listeners:
        callback(event)
    return event


@_healing
def list_events(limit: int = 100, before: int | None = None, subject: str = "", kind: str = "") -> list[dict]:
    query = "SELECT * FROM events WHERE 1"
    arguments: list = []
    if before:
        query += " AND id < ?"
        arguments.append(before)
    if subject:
        query += " AND (subject = ? OR subject LIKE ?)"
        arguments += [subject, f"{subject}/%"]
    if kind:
        query += " AND kind = ?"
        arguments.append(kind)
    connection = _connect()
    try:
        rows = connection.execute(f"{query} ORDER BY id DESC LIMIT ?", (*arguments, limit)).fetchall()
    finally:
        connection.close()
    return [{**dict(row), "data": json.loads(row["data"])} for row in rows]


def newest_id() -> int:
    connection = _connect()
    try:
        return connection.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
    finally:
        connection.close()


@_healing
def events_after(number: int, kinds: list[str], limit: int = 100) -> list[dict]:
    """The latest of the given kinds, oldest first."""
    connection = _connect()
    try:
        rows = connection.execute(
            f"SELECT * FROM events WHERE id > ? AND kind IN ({','.join('?' * len(kinds))}) ORDER BY id DESC LIMIT ?",
            (number, *kinds, limit),
        ).fetchall()
    finally:
        connection.close()
    return [{**dict(row), "data": json.loads(row["data"])} for row in reversed(rows)]


@_healing
def last_kind(kinds: tuple[str, ...], subject: str = "", **data) -> str | None:
    """Which of these events came last, to go on after a restart where the manager stopped."""
    if not DB_PATH.exists():
        return None
    query = f"SELECT kind FROM events WHERE kind IN ({','.join('?' * len(kinds))})"
    arguments: list = [*kinds]
    if subject:
        query += " AND subject = ?"
        arguments.append(subject)
    for field, value in data.items():
        query += " AND json_extract(data, ?) = ?"
        arguments += [f"$.{field}", value]
    try:
        connection = _connect()
        try:
            row = connection.execute(f"{query} ORDER BY id DESC LIMIT 1", arguments).fetchone()
        finally:
            connection.close()
    except (sqlite3.Error, OSError):
        return None
    return row["kind"] if row else None


@_healing
def store_minute(ts: int, rows: dict[str, dict]) -> None:
    with _lock:
        connection = _connect()
        try:
            with connection:
                connection.executemany(
                    "INSERT OR REPLACE INTO minute(ts, proxy, req, e4, e5, bin, bout, ms, conn, up) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    [(ts, proxy, *(row[field] for field in FIELDS)) for proxy, row in rows.items()],
                )
        finally:
            connection.close()


@_healing
def compact(now: float, lookback: int = 7200) -> None:
    """Fold finished quarters of an hour and drop expired rows."""
    boundary = int(now) // 900 * 900
    with _lock:
        connection = _connect()
        try:
            with connection:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO quarter
                    SELECT ts / 900 * 900, proxy, sum(req), sum(e4), sum(e5), sum(bin), sum(bout),
                           CASE WHEN sum(req) > 0 THEN sum(ms * req) / sum(req) ELSE avg(ms) END,
                           max(conn), avg(up)
                    FROM minute WHERE ts >= ? AND ts < ? GROUP BY proxy, ts / 900
                    """,
                    (boundary - lookback, boundary),
                )
                # Only whole quarters: the first call after a start folds all of them again.
                connection.execute("DELETE FROM minute WHERE ts < ?", (boundary - MINUTE_RETENTION,))
                connection.execute("DELETE FROM quarter WHERE ts < ?", (now - QUARTER_RETENTION,))
                connection.execute("DELETE FROM events WHERE ts < ?", (now - EVENT_RETENTION,))
        finally:
            connection.close()


@_healing
def history(proxy: str, seconds: int, points: int = 180) -> dict:
    """Evenly spaced series; missing observations are returned as None."""
    now = int(time.time())
    table, base = ("minute", 60) if seconds <= MINUTE_RETENTION else ("quarter", 900)
    step = max(base, -(-seconds // points // base) * base)
    start = (now - seconds) // step * step
    connection = _connect()
    try:
        rows = connection.execute(
            f"""
            SELECT ts / :step * :step AS bucket, count(*) AS observed, sum(req) AS req, sum(e4) AS e4, sum(e5) AS e5,
                   sum(bin) AS bin, sum(bout) AS bout, max(conn) AS conn, avg(up) AS up,
                   CASE WHEN sum(req) > 0 THEN sum(ms * req) / sum(req) ELSE avg(ms) END AS ms
            FROM {table} WHERE proxy = :proxy AND ts >= :start GROUP BY bucket
            """,
            {"step": step, "proxy": proxy, "start": start},
        ).fetchall()
    finally:
        connection.close()
    # A bucket may be partly observed (the current one always is), so counters are
    # scaled to a full bucket and a chart does not dip at its end.
    found = {}
    for row in rows:
        values = dict(row)
        for field in ("req", "e4", "e5", "bin", "bout"):
            values[field] = round(values[field] * step / base / values["observed"], 2)
        found[row["bucket"]] = values
    times = list(range(start, now + 1, step))
    return {
        "step": step,
        "t": times,
        **{
            field: [found[ts][field] if ts in found else None for ts in times]
            for field in FIELDS
        },
    }


@_healing
def timeline(seconds: int = 86400, step: int = 300) -> dict:
    """What every proxy did in each interval, for looking back on the map.

    ``up`` is the share of the interval a proxy was available and None where it
    was not checked; whole rows are missing where nothing was recorded.
    """
    now = int(time.time())
    start = (now - seconds) // step * step
    connection = _connect()
    try:
        rows = connection.execute(
            """
            SELECT proxy, ts / :step * :step AS bucket, count(*) * 60.0 AS observed,
                   sum(req) AS req, sum(e4) AS e4, sum(e5) AS e5, sum(bout) AS bout, avg(up) AS up
            FROM minute WHERE ts >= :start AND proxy NOT LIKE 'in:%' GROUP BY proxy, bucket
            """,
            {"step": step, "start": start},
        ).fetchall()
    finally:
        connection.close()
    times = list(range(start, now + 1, step))
    proxies: dict[str, dict[str, list]] = {}
    for row in rows:
        name = row["proxy"]
        # A site is only available or not; traffic volume is shown for the total.
        rates = () if name.startswith("site:") else ("req", "bout") if name == "*" else ("req", "e4", "e5")
        series = proxies.setdefault(name, {field: [None] * len(times) for field in (*rates, "up")})
        index = (row["bucket"] - start) // step
        for field in rates:
            series[field][index] = round(row[field] / row["observed"], 2)
        series["up"][index] = None if row["up"] is None else round(row["up"], 2)
    return {"step": step, "t": times, "proxies": proxies}


@_healing
def response_times(window: int) -> dict[str, tuple[float, int, list[float]]]:
    """Current response time, its request count and the quarters of last week."""
    now = int(time.time())
    connection = _connect()
    try:
        current = connection.execute(
            "SELECT proxy, sum(ms * req) / sum(req) AS ms, sum(req) AS req FROM minute "
            "WHERE ts >= ? AND req > 0 GROUP BY proxy", (now - window,),
        ).fetchall()
        usual: dict[str, list[float]] = {}
        for row in connection.execute(
            "SELECT proxy, ms FROM quarter WHERE ts >= ? AND ts < ? AND req > 0",
            (now - 7 * 86400, now - 2 * window),
        ):
            usual.setdefault(row["proxy"], []).append(row["ms"])
    finally:
        connection.close()
    return {row["proxy"]: (row["ms"], row["req"], usual.get(row["proxy"], [])) for row in current}


@_healing
def count_events(since: float) -> dict[str, int]:
    connection = _connect()
    try:
        return dict(connection.execute(
            "SELECT kind, count(*) FROM events WHERE ts >= ? GROUP BY kind", (since,)
        ).fetchall())
    finally:
        connection.close()


@_healing
def availability(days: int = 30) -> dict[str, list[float | None]]:
    """Share of time each proxy was available, one value per day, oldest first."""
    today = int(time.time()) // 86400
    connection = _connect()
    try:
        rows = connection.execute(
            """
            SELECT proxy, ts / 86400 AS day, sum(up * minutes) / sum(minutes) AS up FROM (
                SELECT proxy, ts, up, 15.0 AS minutes FROM quarter WHERE up IS NOT NULL AND ts >= :start
                UNION ALL
                SELECT proxy, ts, up, 1.0 AS minutes FROM minute WHERE up IS NOT NULL
                    AND ts >= (SELECT coalesce(max(ts) + 900, 0) FROM quarter)
            ) GROUP BY proxy, day
            """,
            {"start": (today - days + 1) * 86400},
        ).fetchall()
    finally:
        connection.close()
    result: dict[str, list[float | None]] = {}
    for row in rows:
        index = row["day"] - (today - days + 1)
        if 0 <= index < days:
            result.setdefault(row["proxy"], [None] * days)[index] = round(row["up"], 5)
    return result
