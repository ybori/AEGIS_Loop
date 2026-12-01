"""repair send digest（AL-019）: AI送信承認が紐付くダイジェスト。

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-30 11:23:54.242309
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("repairs", schema=None) as batch_op:
        batch_op.add_column(sa.Column("send_digest", sa.String(length=64), nullable=True))
        batch_op.create_check_constraint(
            "send_digest",
            "send_digest IS NULL OR (length(send_digest) = 64 "
            "AND send_digest NOT GLOB '*[^0-9a-f]*')",
        )


def downgrade() -> None:
    with op.batch_alter_table("repairs", schema=None) as batch_op:
        batch_op.drop_constraint(op.f("ck_repairs_send_digest"), type_="check")
        batch_op.drop_column("send_digest")
