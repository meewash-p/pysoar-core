"""Track applied automatic enrichment jobs."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "91dc33770f81"
down_revision = "1f52c8e3b749"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "observables", sa.Column("enrichment_submissions", postgresql.ARRAY(sa.Uuid()))
    )


def downgrade() -> None:
    op.drop_column("observables", "enrichment_submissions")
