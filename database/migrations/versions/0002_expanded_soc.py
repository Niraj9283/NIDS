"""Add expanded SOC entities (IncidentNotes, Datasets, PreventionHistory, Behaviour, Drift, Audit) and hybrid detection columns.

Revision ID: 0002_expanded_soc
Revises: 0001_initial
Create Date: 2026-12-07
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from backend.app.database.connection import Base
from backend.app.database import models  # noqa: F401

revision = "0002_expanded_soc"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    for tbl in (
        "audit_logs",
        "drift_events",
        "behaviour_baselines",
        "prevention_history",
        "dataset_profiles",
        "datasets",
        "incident_notes",
    ):
        op.drop_table(tbl)
