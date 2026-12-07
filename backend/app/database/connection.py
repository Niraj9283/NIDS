"""SQLAlchemy database engine, session factory, and initialization helpers."""

from __future__ import annotations

import logging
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
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
    engine = create_engine(
        url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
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
