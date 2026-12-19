"""Add user security fields, sessions, refresh tokens, verification/reset tokens, and login attempts.

Revision ID: 0003_auth_security
Revises: 0002_expanded_soc
Create Date: 2026-12-19
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from backend.app.database.connection import Base
from backend.app.database import models  # noqa: F401

revision = "0003_auth_security"
down_revision = "0002_expanded_soc"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("users")}

    with op.batch_alter_table("users") as batch_op:
        if "is_verified" not in existing_cols:
            batch_op.add_column(sa.Column("is_verified", sa.Boolean(), nullable=False, server_default=sa.false()))
        if "failed_login_attempts" not in existing_cols:
            batch_op.add_column(sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0"))
        if "locked_until" not in existing_cols:
            batch_op.add_column(sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
        if "password_changed_at" not in existing_cols:
            batch_op.add_column(sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=True))

    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    for tbl in (
        "login_attempts",
        "password_reset_tokens",
        "email_verification_tokens",
        "refresh_tokens",
        "user_sessions",
    ):
        op.drop_table(tbl)

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("password_changed_at")
        batch_op.drop_column("locked_until")
        batch_op.drop_column("failed_login_attempts")
        batch_op.drop_column("is_verified")
