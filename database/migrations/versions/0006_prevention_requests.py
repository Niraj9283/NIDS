"""Add prevention_requests table and outcome/verified columns on prevention_history.

Revision ID: 0006_prevention_requests
Revises: 0005_evidence_and_audit_chain
Create Date: 2026-12-19
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from backend.app.database.connection import Base
from backend.app.database import models  # noqa: F401

revision = "0006_prevention_requests"
down_revision = "0005_evidence_and_audit_chain"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    hist_cols = {c["name"] for c in inspector.get_columns("prevention_history")}
    with op.batch_alter_table("prevention_history") as batch_op:
        if "outcome" not in hist_cols:
            batch_op.add_column(sa.Column("outcome", sa.String(length=24), nullable=False, server_default="SUCCESS"))
        if "verified" not in hist_cols:
            batch_op.add_column(sa.Column("verified", sa.Boolean(), nullable=False, server_default=sa.false()))

    if "prevention_requests" not in inspector.get_table_names():
        Base.metadata.create_all(bind=bind, tables=[models.PreventionRequest.__table__])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "prevention_requests" in inspector.get_table_names():
        op.drop_table("prevention_requests")
    hist_cols = {c["name"] for c in inspector.get_columns("prevention_history")}
    with op.batch_alter_table("prevention_history") as batch_op:
        if "verified" in hist_cols:
            batch_op.drop_column("verified")
        if "outcome" in hist_cols:
            batch_op.drop_column("outcome")
