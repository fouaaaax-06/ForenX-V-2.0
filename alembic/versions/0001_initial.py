"""Initial ForenX schema.

Creates every table from SQLAlchemy metadata. Safe on an empty database; on an
existing development database created by ``init_db`` run ``alembic stamp head``
instead of ``alembic upgrade head``.

Revision ID: 0001_initial
Revises:
Create Date: 2026-01-01 00:00:00.000000
"""

from __future__ import annotations

from alembic import op

from forenx.app.database import Base
import forenx.app.models  # noqa: F401  (register tables)

# revision identifiers, used by Alembic.
revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    Base.metadata.create_all(bind=op.get_bind())


def downgrade() -> None:
    Base.metadata.drop_all(bind=op.get_bind())
