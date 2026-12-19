"""Tests for environment configuration profiles, production secret validation, and database backup/restore."""

from __future__ import annotations

import sqlite3
import pytest

from backend.app.config import Settings
from backend.app.database.connection import backup_database, restore_database


def test_environment_profile_validation():
    # Development & testing allow ephemeral defaults
    dev = Settings(APP_ENV="development", _env_file=None)
    assert dev.AUTH_REQUIRED is True

    test_cfg = Settings(APP_ENV="testing", _env_file=None)
    assert test_cfg.APP_ENV == "testing"

    # Production rejects weak secret, wildcard CORS, and AUTH_REQUIRED=False
    with pytest.raises(ValueError):
        Settings(APP_ENV="production", SECRET_KEY="short", _env_file=None)

    with pytest.raises(ValueError):
        Settings(
            APP_ENV="production",
            SECRET_KEY="a" * 64,
            AUTH_REQUIRED=False,
            _env_file=None,
        )

    with pytest.raises(ValueError):
        Settings(
            APP_ENV="production",
            SECRET_KEY="a" * 64,
            CORS_ORIGINS="*",
            _env_file=None,
        )

    prod = Settings(
        APP_ENV="production",
        SECRET_KEY="f" * 64,
        CORS_ORIGINS="https://soc.example.com",
        AUTH_REQUIRED=True,
        _env_file=None,
    )
    assert prod.APP_ENV == "production"


def test_sqlite_backup_and_restore_roundtrip(tmp_path):
    src_db = tmp_path / "live.db"
    backup_file = tmp_path / "backups" / "live_backup.db"
    db_url = f"sqlite:///{src_db.as_posix()}"

    with sqlite3.connect(str(src_db)) as conn:
        conn.execute("CREATE TABLE audit_probe (id INTEGER PRIMARY KEY, note TEXT)")
        conn.execute("INSERT INTO audit_probe (note) VALUES ('before-backup')")
        conn.commit()

    out = backup_database(backup_file, database_url=db_url)
    assert out.exists()

    # Mutate live DB after backup
    with sqlite3.connect(str(src_db)) as conn:
        conn.execute("DELETE FROM audit_probe")
        conn.execute("INSERT INTO audit_probe (note) VALUES ('corrupted-state')")
        conn.commit()

    # Restore from backup
    restore_database(backup_file, database_url=db_url)
    with sqlite3.connect(str(src_db)) as conn:
        rows = conn.execute("SELECT note FROM audit_probe").fetchall()
    assert rows == [("before-backup",)]
