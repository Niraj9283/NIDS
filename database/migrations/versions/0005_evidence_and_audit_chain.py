"""Add digital_evidence, audit_checkpoints, hash-chain columns on audit_logs, and incident version.

Revision ID: 0005_evidence_and_audit_chain
Revises: 0004_unknown_threat_discovery
Create Date: 2026-12-19
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from backend.app.database.connection import Base
from backend.app.database import models  # noqa: F401

revision = "0005_evidence_and_audit_chain"
down_revision = "0004_unknown_threat_discovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    inc_cols = {c["name"] for c in inspector.get_columns("incidents")}
    with op.batch_alter_table("incidents") as batch_op:
        if "resolution_reason" not in inc_cols:
            batch_op.add_column(sa.Column("resolution_reason", sa.String(255), nullable=True))
        if "version" not in inc_cols:
            batch_op.add_column(sa.Column("version", sa.Integer(), nullable=False, server_default="1"))

    aud_cols = {c["name"] for c in inspector.get_columns("audit_logs")}
    with op.batch_alter_table("audit_logs") as batch_op:
        if "previous_hash" not in aud_cols:
            batch_op.add_column(sa.Column("previous_hash", sa.String(64), nullable=True))
        if "event_hash" not in aud_cols:
            batch_op.add_column(sa.Column("event_hash", sa.String(64), nullable=True))

    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    op.drop_table("digital_evidence")
    op.drop_table("audit_checkpoints")
    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.drop_column("event_hash")
        batch_op.drop_column("previous_hash")
    with op.batch_alter_table("incidents") as batch_op:
        batch_op.drop_column("version")
        batch_op.drop_column("resolution_reason")
