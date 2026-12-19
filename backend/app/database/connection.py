"""SQLAlchemy database engine, session factory, and initialization helpers."""

from __future__ import annotations

import logging
from pathlib import Path
import shutil
import sqlite3
import subprocess
from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.app.config import get_settings

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    """Declarative base for all SentinelX ORM models."""


def _normalize_database_url(url: str) -> str:
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+psycopg://", 1)
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


def _build_engine():
    settings = get_settings()
    url = _normalize_database_url(settings.DATABASE_URL)
    if url.startswith("sqlite:///"):
        db_file = url.removeprefix("sqlite:///")
        from pathlib import Path

        Path(db_file).parent.mkdir(parents=True, exist_ok=True)
    connect_args = {}
    engine_kwargs = {"pool_pre_ping": True, "future": True}
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
    else:
        engine_kwargs["pool_size"] = settings.DB_POOL_SIZE
        engine_kwargs["max_overflow"] = settings.DB_MAX_OVERFLOW
    engine = create_engine(
        url,
        connect_args=connect_args,
        **engine_kwargs,
    )
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
    return engine


engine = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def backup_database(output_path: str | Path, database_url: str | None = None) -> Path:
    """Create a consistent backup of SQLite (online sqlite3 backup) or PostgreSQL (pg_dump)."""
    settings = get_settings()
    url = _normalize_database_url(database_url or settings.DATABASE_URL)
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    if url.startswith("sqlite:///"):
        src_path = Path(url.removeprefix("sqlite:///"))
        if not src_path.exists():
            raise FileNotFoundError(f"SQLite database file not found: {src_path}")
        with sqlite3.connect(str(src_path)) as src_conn, sqlite3.connect(str(dest)) as dst_conn:
            src_conn.backup(dst_conn)
        return dest

    pg_dump = shutil.which("pg_dump")
    if not pg_dump:
        raise RuntimeError("pg_dump executable not found on PATH; install PostgreSQL client tools.")
    pg_url = url.replace("postgresql+psycopg://", "postgresql://", 1)
    res = subprocess.run([pg_dump, pg_url, "-f", str(dest)], capture_output=True, text=True, shell=False, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f"pg_dump failed: {res.stderr or res.stdout}")
    return dest


def restore_database(backup_path: str | Path, database_url: str | None = None) -> Path:
    """Restore a SQLite or PostgreSQL database from a backup file."""
    settings = get_settings()
    url = _normalize_database_url(database_url or settings.DATABASE_URL)
    src = Path(backup_path)
    if not src.exists():
        raise FileNotFoundError(f"Backup file not found: {src}")

    if url.startswith("sqlite:///"):
        dst_path = Path(url.removeprefix("sqlite:///"))
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        engine.dispose()
        with sqlite3.connect(str(src)) as src_conn, sqlite3.connect(str(dst_path)) as dst_conn:
            src_conn.backup(dst_conn)
        return dst_path

    psql = shutil.which("psql")
    if not psql:
        raise RuntimeError("psql executable not found on PATH; install PostgreSQL client tools.")
    pg_url = url.replace("postgresql+psycopg://", "postgresql://", 1)
    res = subprocess.run([psql, pg_url, "-f", str(src)], capture_output=True, text=True, shell=False, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f"psql restore failed: {res.stderr or res.stdout}")
    return src


def init_db() -> None:
    """Create database tables if they do not exist and seed default security rules."""
    from backend.app.database import models  # noqa: F401
    from prevention.security_rules import DEFAULT_SECURITY_RULES

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        existing_rules = db.query(models.SecurityRuleRecord).count()
        if existing_rules == 0:
            for rule in DEFAULT_SECURITY_RULES:
                db.add(
                    models.SecurityRuleRecord(
                        rule_code=rule.rule_id,
                        name=rule.name,
                        description=rule.description,
                        condition_type=rule.condition_type,
                        threshold=rule.threshold,
                        action=rule.action,
                        is_enabled=rule.enabled,
                    )
                )
            db.commit()
    finally:
        db.close()


def backup_database(output_path: str | Path, database_url: str | None = None) -> Path:
    """Create a consistent backup of SQLite (online sqlite3 backup) or PostgreSQL (pg_dump)."""
    settings = get_settings()
    url = _normalize_database_url(database_url or settings.DATABASE_URL)
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    if url.startswith("sqlite:///"):
        src_path = Path(url.removeprefix("sqlite:///"))
        if not src_path.exists():
            raise FileNotFoundError(f"SQLite database file not found: {src_path}")
        with sqlite3.connect(str(src_path)) as src_conn, sqlite3.connect(str(dest)) as dst_conn:
            src_conn.backup(dst_conn)
        return dest

    pg_dump = shutil.which("pg_dump")
    if not pg_dump:
        raise RuntimeError("pg_dump executable not found on PATH; install PostgreSQL client tools.")
    pg_url = url.replace("postgresql+psycopg://", "postgresql://", 1)
    res = subprocess.run([pg_dump, pg_url, "-f", str(dest)], capture_output=True, text=True, shell=False, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f"pg_dump failed: {res.stderr or res.stdout}")
    return dest


def restore_database(backup_path: str | Path, database_url: str | None = None) -> Path:
    """Restore a SQLite or PostgreSQL database from a backup file."""
    settings = get_settings()
    url = _normalize_database_url(database_url or settings.DATABASE_URL)
    src = Path(backup_path)
    if not src.exists():
        raise FileNotFoundError(f"Backup file not found: {src}")

    if url.startswith("sqlite:///"):
        dst_path = Path(url.removeprefix("sqlite:///"))
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        engine.dispose()
        with sqlite3.connect(str(src)) as src_conn, sqlite3.connect(str(dst_path)) as dst_conn:
            src_conn.backup(dst_conn)
        return dst_path

    psql = shutil.which("psql")
    if not psql:
        raise RuntimeError("psql executable not found on PATH; install PostgreSQL client tools.")
    pg_url = url.replace("postgresql+psycopg://", "postgresql://", 1)
    res = subprocess.run([psql, pg_url, "-f", str(src)], capture_output=True, text=True, shell=False, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f"psql restore failed: {res.stderr or res.stdout}")
    return src
