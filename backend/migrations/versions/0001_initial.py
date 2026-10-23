"""Initial MFA Security Lab schema."""

from alembic import op
from mfa_lab import models  # noqa: F401
from mfa_lab.database import Base

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    Base.metadata.create_all(bind=op.get_bind())


def downgrade() -> None:
    Base.metadata.drop_all(bind=op.get_bind())
