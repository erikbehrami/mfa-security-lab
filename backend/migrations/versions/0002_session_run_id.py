"""Correlate sessions with experiment runs.

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("sessions")}
    if "run_id" not in columns:
        op.add_column("sessions", sa.Column("run_id", sa.String(length=36), nullable=True))
    indexes = {index["name"] for index in sa.inspect(bind).get_indexes("sessions")}
    if op.f("ix_sessions_run_id") not in indexes:
        op.create_index(op.f("ix_sessions_run_id"), "sessions", ["run_id"], unique=False)


def downgrade() -> None:
    bind = op.get_bind()
    indexes = {index["name"] for index in sa.inspect(bind).get_indexes("sessions")}
    if op.f("ix_sessions_run_id") in indexes:
        op.drop_index(op.f("ix_sessions_run_id"), table_name="sessions")
    columns = {column["name"] for column in sa.inspect(bind).get_columns("sessions")}
    if "run_id" in columns:
        op.drop_column("sessions", "run_id")

