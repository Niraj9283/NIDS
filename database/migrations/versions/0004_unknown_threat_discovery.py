"""Add threat_discovery_clusters and analyst_discovery_feedback tables.

Revision ID: 0004_unknown_threat_discovery
Revises: 0003_auth_security
Create Date: 2026-12-19
"""
from __future__ import annotations

from alembic import op
from backend.app.database.connection import Base
from backend.app.database import models  # noqa: F401

revision = "0004_unknown_threat_discovery"
down_revision = "0003_auth_security"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    op.drop_table("analyst_discovery_feedback")
    op.drop_table("threat_discovery_clusters")
