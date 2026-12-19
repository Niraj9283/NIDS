"""Pytest configuration and isolated test database fixtures."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

# Ensure project root is importable
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture(scope="session")
def test_db_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("db") / "sentinelx_test.db"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Create a FastAPI TestClient backed by an isolated per-test SQLite DB."""
    db_file = tmp_path / "test_api.db"
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("REPORTS_DIR", str(reports_dir))
    monkeypatch.setenv("AUTH_REQUIRED", "true")

    from backend.app.config import get_settings

    get_settings.cache_clear()

    # Rebuild engine and SessionLocal for the isolated test DB
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker
    from backend.app.database import connection, models

    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(test_engine, "connect")
    def _fk(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    monkeypatch.setattr(connection, "engine", test_engine)
    monkeypatch.setattr(connection, "SessionLocal", TestSessionLocal)

    from backend.app import cli
    from backend.app.routes import auth, monitoring

    monkeypatch.setattr(monitoring, "SessionLocal", TestSessionLocal)
    monkeypatch.setattr(cli, "SessionLocal", TestSessionLocal)
    monkeypatch.setattr(cli, "init_db", lambda: connection.Base.metadata.create_all(bind=test_engine))

    connection.Base.metadata.create_all(bind=test_engine)

    from fastapi.testclient import TestClient
    from backend.app.main import create_app

    app = create_app()

    def _override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[connection.get_db] = _override_get_db

    with TestClient(app) as tc:
        yield tc

    get_settings.cache_clear()


@pytest.fixture()
def super_admin_headers(client):
    """Provision a SUPER_ADMIN via CLI and return Bearer auth headers."""
    from backend.app.cli import create_super_admin

    create_super_admin(
        username="superadmin",
        email="superadmin@example.com",
        full_name="Test Super Admin",
        password="SuperAdminPassword123",
    )
    res = client.post(
        "/api/auth/login",
        json={"email": "superadmin@example.com", "password": "SuperAdminPassword123"},
    )
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}
