import os
import sqlite3
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, DeclarativeBase

from .migrations import run_migrations

engine = create_engine(
    "sqlite:///data/reverse_proxy_manager.db", connect_args={"check_same_thread": False},
    max_overflow=60,  # more than there are threads, so nobody waits for those who ask the network
)
SessionLocal = sessionmaker(bind=engine)


@event.listens_for(engine, "connect")
def set_sqlite_pragmas(dbapi_connection, _connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA busy_timeout=5000")
    cursor.close()


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _refuse_damaged(path: Path) -> None:
    """An empty manager would look fine, and its first apply would take every site down."""
    used_before = (path.parent / "applied" / "state.json").exists()
    problem = "is missing or empty" if used_before and (not path.exists() or not path.stat().st_size) else ""
    if path.exists() and path.stat().st_size:
        connection = sqlite3.connect(path, timeout=5)
        try:
            answer = connection.execute("PRAGMA quick_check(1)").fetchone()[0]
            problem = "" if answer == "ok" else f"is damaged ({answer})"
        except sqlite3.OperationalError:
            pass  # busy or not readable; opening it properly says why
        except sqlite3.DatabaseError as exc:
            problem = f"is damaged ({exc})"
        finally:
            connection.close()
    if problem:
        raise SystemExit(
            f"The database {path.absolute()} {problem}. The sites keep working. Bring back a copy with "
            "'sudo reverse-proxy-managerctl copy restore FILE', or take the database out of the newest folder "
            "in /var/backups/reverse-proxy-manager."
        )


def init_db():
    path = Path(engine.url.database or "")
    _refuse_damaged(path)
    if path.parent.is_dir() and not path.exists():
        # It holds the keys of the second factor, so nobody else may read it.
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    Base.metadata.create_all(bind=engine)
    run_migrations(engine)
